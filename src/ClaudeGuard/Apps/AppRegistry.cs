using ClaudeGuard.Wfp;

namespace ClaudeGuard.Apps;

/// <summary>
/// The protected set: configured apps plus discovered Claude executables.
/// <list type="bullet">
/// <item>A discovered path, once registered, stays registered while its file exists, even if a
/// later scan no longer matches it (e.g. a signature check failing while the file is being
/// replaced): only removal can unblock, never a transient check (fail closed).</item>
/// <item>A path whose file vanished leaves <see cref="Current"/> at once (so it is not reported
/// as a missing protected executable), but its Block stays in WFP: an in-place update
/// (claude.exe renamed aside, the new one moved in) keeps the path blocked throughout. Only
/// after the file has been gone for <see cref="GoneGrace"/> is its Block due for removal.</item>
/// <item>Configured apps never leave.</item>
/// </list>
/// </summary>
public sealed class AppRegistry
{
    public static readonly TimeSpan GoneGrace = TimeSpan.FromMinutes(10);

    private readonly Lock _gate = new();
    private readonly HashSet<string> _configured;
    private readonly Dictionary<string, DiscoveredApp> _discovered = new(StringComparer.Ordinal);
    private readonly Dictionary<string, DateTime> _gone = new(StringComparer.Ordinal);
    private readonly Func<string, bool> _exists;
    private readonly Func<DateTime> _now;
    private IReadOnlyList<string> _current;
    private IReadOnlyList<string> _notes = [];

    public AppRegistry(IEnumerable<string> configured, Func<string, bool>? exists = null, Func<DateTime>? now = null)
    {
        _configured = configured.Select(AppEgressPolicy.NormalizePath).ToHashSet(StringComparer.Ordinal);
        _exists = exists ?? File.Exists;
        _now = now ?? (() => DateTime.UtcNow);
        _current = [.. _configured.Order(StringComparer.Ordinal)];
    }

    /// <summary>Normalised paths of every protected executable (immutable snapshot).</summary>
    public IReadOnlyList<string> Current => Volatile.Read(ref _current);

    /// <summary>Paths whose Block is kept although their file is gone (grace period running).</summary>
    public IReadOnlyList<string> Lingering
    {
        get
        {
            lock (_gate)
            {
                return [.. _gone.Keys.Order(StringComparer.Ordinal)];
            }
        }
    }

    public IReadOnlyList<string> Notes => Volatile.Read(ref _notes);

    public IReadOnlyList<DiscoveredApp> Discovered
    {
        get
        {
            lock (_gate)
            {
                return [.. _discovered.Values.OrderBy(a => a.Path, StringComparer.OrdinalIgnoreCase)];
            }
        }
    }

    /// <summary>
    /// Why each path is protected, for <c>--status</c>: "configured", the discovery rule and
    /// identity evidence (e.g. "DesktopMsix, PackageFolder"), or the grace period of a path
    /// whose file is gone.
    /// </summary>
    public IReadOnlyDictionary<string, string> Sources()
    {
        lock (_gate)
        {
            var result = new SortedDictionary<string, string>(StringComparer.Ordinal);
            foreach (var path in Volatile.Read(ref _current))
            {
                result[path] = _configured.Contains(path) ? "configured"
                    : _discovered.TryGetValue(path, out var app) ? $"discovered: {app.Kind}, {app.Evidence}"
                    : "discovered";
            }

            foreach (var (path, since) in _gone)
            {
                result[path] = $"file gone since {since:u}; block kept until {since + GoneGrace:u}";
            }

            return result;
        }
    }

    /// <summary>Registers paths from an earlier run (journal) whose files are gone, so their Blocks get the grace period too.</summary>
    public void Remember(IEnumerable<string> previouslyProtected)
    {
        lock (_gate)
        {
            foreach (var path in previouslyProtected.Where(p => !_configured.Contains(p) && !_exists(p)))
            {
                _gone.TryAdd(path, _now());
            }
        }
    }

    /// <summary>
    /// Applies a scan plus Claude processes found running. Returns what changed: paths that
    /// entered <see cref="Current"/>, and paths whose Block may now be deleted.
    /// </summary>
    public RegistryChange Update(DiscoveryResult scan, IEnumerable<DiscoveredApp> running)
    {
        lock (_gate)
        {
            var before = Current;
            foreach (var app in scan.Apps.Concat(running).Where(a => a.Protect))
            {
                var key = AppEgressPolicy.NormalizePath(app.Path);
                _discovered[key] = app;
            }

            var now = _now();
            foreach (var key in _discovered.Keys.ToList())
            {
                if (_exists(_discovered[key].Path))
                {
                    _gone.Remove(key);
                }
                else
                {
                    _gone.TryAdd(key, now);
                }
            }

            var unblock = new List<string>();
            foreach (var (key, since) in _gone.ToList())
            {
                if (_exists(key))
                {
                    _gone.Remove(key); // came back (e.g. the updated binary moved into place)
                    continue;
                }

                if (now - since >= GoneGrace)
                {
                    _gone.Remove(key);
                    _discovered.Remove(key);
                    if (!_configured.Contains(key))
                    {
                        unblock.Add(key);
                    }
                }
            }

            var current = _configured
                .Concat(_discovered.Keys.Where(k => !_gone.ContainsKey(k)))
                .Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
            Volatile.Write(ref _current, current);
            Volatile.Write(ref _notes, scan.Notes.ToList());
            var beforeSet = before.ToHashSet(StringComparer.Ordinal);
            return new RegistryChange(
                [.. current.Where(p => !beforeSet.Contains(p))],
                [.. before.Where(p => !current.Contains(p, StringComparer.Ordinal))],
                unblock);
        }
    }
}

/// <param name="Added">Paths that entered the protected set (must be blocked before anything else).</param>
/// <param name="Left">Paths that left the protected set because their file is gone (their Block stays).</param>
/// <param name="Unblock">Paths gone for the whole grace period: their Block may be deleted.</param>
public sealed record RegistryChange(IReadOnlyList<string> Added, IReadOnlyList<string> Left, IReadOnlyList<string> Unblock)
{
    public bool Any => Added.Count > 0 || Left.Count > 0 || Unblock.Count > 0;
}

/// <summary>Event-driven watch of the discovery folders (no polling); any change signals a rescan.</summary>
public sealed class AppWatcher(Action changed) : IDisposable
{
    private readonly Lock _gate = new();
    private readonly Dictionary<WatchSpec, FileSystemWatcher> _watchers = [];
    private bool _disposed;

    public int Count
    {
        get
        {
            lock (_gate)
            {
                return _watchers.Count;
            }
        }
    }

    /// <summary>Watches exactly these folders: new ones are added, vanished ones dropped. Returns how many were added.</summary>
    public int Sync(IReadOnlyList<WatchSpec> specs)
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return 0;
            }

            var added = 0;

            foreach (var stale in _watchers.Keys.Where(k => !specs.Contains(k)).ToList())
            {
                _watchers[stale].Dispose();
                _watchers.Remove(stale);
            }

            foreach (var spec in specs.Where(s => !_watchers.ContainsKey(s)))
            {
                try
                {
                    var w = new FileSystemWatcher(spec.Directory, spec.Filter)
                    {
                        IncludeSubdirectories = spec.Recursive,
                        // Creations, renames and deletions only: writes to existing files (logs,
                        // caches) do not wake the service.
                        NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName,
                        InternalBufferSize = 16 * 1024,
                    };
                    w.Created += (_, _) => changed();
                    w.Renamed += (_, _) => changed();
                    w.Deleted += (_, _) => changed();
                    w.Error += (_, _) => changed();
                    w.EnableRaisingEvents = true;
                    _watchers[spec] = w;
                    added++;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
                {
                    // Not watchable now; the watchdog rescan still covers it.
                }
            }

            return added;
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            _disposed = true;
            foreach (var w in _watchers.Values)
            {
                w.Dispose();
            }

            _watchers.Clear();
        }
    }
}
