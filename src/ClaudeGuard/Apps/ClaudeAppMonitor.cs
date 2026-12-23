using System.Diagnostics;
using System.Management;
using ClaudeGuard.Wfp.Loopback;

namespace ClaudeGuard.Apps;

/// <summary>
/// Keeps <see cref="AppRegistry"/> in step with what is installed, without polling:
/// <list type="number">
/// <item>Pre-registration: the install folders are watched (ReadDirectoryChangesW); a new or
/// renamed Claude executable triggers a rescan, so its Block normally exists before it is
/// first started.</item>
/// <item>Process-start fallback: a claude.exe started from a location that is not registered
/// is classified (Anthropic signature) and registered when Windows reports the start. Its
/// connections opened before that moment are not affected (WFP blocks new connections);
/// that window is reported, not hidden.</item>
/// <item>The service watchdog rescans as a backstop for missed notifications.</item>
/// </list>
/// </summary>
public sealed class ClaudeAppMonitor : IDisposable
{
    private readonly ClaudeAppDiscovery _discovery;
    private readonly AppRegistry _registry;
    private readonly Func<RegistryChange, Task> _onChange;
    private readonly Action<string> _log;
    private readonly SemaphoreSlim _scanGate = new(1, 1);
    private readonly AppWatcher _watcher;
    private readonly Timer _rescan;
    private ManagementEventWatcher? _starts;
    private DiscoveryResult _last = new([], [], false);
    private bool _disposed;

    public ClaudeAppMonitor(ClaudeAppDiscovery discovery, AppRegistry registry, Func<RegistryChange, Task> onChange, Action<string>? log = null)
    {
        _discovery = discovery;
        _registry = registry;
        _onChange = onChange;
        _log = log ?? (_ => { });
        _rescan = new Timer(_ => _ = ScanAsync("folder change"), null, Timeout.Infinite, Timeout.Infinite);
        _watcher = new AppWatcher(() => Debounce(TimeSpan.FromMilliseconds(300)));
    }

    public int WatchedFolders => _watcher.Count;

    public bool ProcessStartWatchActive => _starts is not null;

    /// <summary>Why the process-start watch could not start, if it could not.</summary>
    public string? ProcessStartWatchProblem { get; private set; }

    public DiscoveryResult LastScan => Volatile.Read(ref _last);

    /// <summary>First scan (synchronous, before the lock is taken), then the watches.</summary>
    public RegistryChange Start()
    {
        var change = ScanCore();
        if (_watcher.Sync(_discovery.WatchSpecs()) > 0)
        {
            Debounce(TimeSpan.FromMilliseconds(300)); // files that arrived before their folder's watch existed
        }

        StartProcessWatch();
        return change;
    }

    /// <summary>Rescans and applies the change (watchdog, folder change, process start).</summary>
    public async Task ScanAsync(string reason)
    {
        if (_disposed)
        {
            return;
        }

        await _scanGate.WaitAsync().ConfigureAwait(false);
        try
        {
            var change = ScanCore();

            // A folder that appeared (e.g. .local\bin on first install) is watched from now on;
            // whatever reached it before its watch existed is caught by one more scan.
            if (_watcher.Sync(_discovery.WatchSpecs()) > 0)
            {
                var again = ScanCore();
                _watcher.Sync(_discovery.WatchSpecs());
                change = new RegistryChange(
                    [.. change.Added.Union(again.Added, StringComparer.Ordinal)],
                    [.. change.Left.Union(again.Left, StringComparer.Ordinal)],
                    [.. change.Unblock.Union(again.Unblock, StringComparer.Ordinal)]);
            }

            if (change.Any)
            {
                _log($"Claude apps changed ({reason}): +{change.Added.Count} -{change.Left.Count} unblock {change.Unblock.Count}");
                await _onChange(change).ConfigureAwait(false);
            }
        }
        catch (Exception ex)
        {
            _log($"Claude app scan failed ({reason}): {ex.Message}");
        }
        finally
        {
            _scanGate.Release();
        }
    }

    private RegistryChange ScanCore()
    {
        var scan = _discovery.Scan();
        Volatile.Write(ref _last, scan);
        var running = RunningClaude(scan);
        if (scan.VerificationPending)
        {
            Debounce(TimeSpan.FromSeconds(10)); // a download in progress: look again when it is complete
        }

        return _registry.Update(scan, running);
    }

    /// <summary>Running claude.exe processes not covered by the scan (started from an unlisted location).</summary>
    private List<DiscoveredApp> RunningClaude(DiscoveryResult scan)
    {
        var result = new List<DiscoveredApp>();
        Process[] processes;
        try
        {
            processes = Process.GetProcessesByName("claude");
        }
        catch (InvalidOperationException)
        {
            return result;
        }

        foreach (var p in processes)
        {
            using (p)
            {
                if (Classify(p.Id, scan) is { } app)
                {
                    result.Add(app);
                }
            }
        }

        return result;
    }

    private DiscoveredApp? Classify(int pid, DiscoveryResult scan)
    {
        var (path, _) = ListenerTable.ProcessImage(pid);
        return path is null ? null : _discovery.ClassifyRunning(path, scan);
    }

    private void StartProcessWatch()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        try
        {
            // Event-driven (kernel process trace), filtered to claude.exe by WMI.
            // (The parser of WqlEventQuery(string) accepts only "SELECT *"; build it from parts.)
            var query = new WqlEventQuery("Win32_ProcessStartTrace", "ProcessName = 'claude.exe'");
            var scope = new ManagementScope(@"\\.\root\cimv2", new ConnectionOptions { EnablePrivileges = true });
            var watcher = new ManagementEventWatcher(scope, query);
            watcher.EventArrived += (_, e) =>
            {
                var pid = Convert.ToInt32(e.NewEvent["ProcessID"], System.Globalization.CultureInfo.InvariantCulture);
                var scan = LastScan;
                if (Classify(pid, scan) is { } app
                    && !_registry.Current.Contains(ClaudeGuard.Wfp.AppEgressPolicy.NormalizePath(app.Path), StringComparer.Ordinal))
                {
                    _log($"Unregistered Claude executable started (pid {pid}); registering it");
                    _ = ScanAsync("process start");
                }
            };
            watcher.Start();
            _starts = watcher;
        }
        catch (Exception ex) when (ex is ManagementException or UnauthorizedAccessException or System.Runtime.InteropServices.COMException or PlatformNotSupportedException)
        {
            ProcessStartWatchProblem = $"{ex.GetType().Name} 0x{ex.HResult:X8}: {ex.Message}";
            _log($"Process-start watch unavailable ({ProcessStartWatchProblem}); unlisted locations are covered by the watchdog rescan only");
        }
    }

    private void Debounce(TimeSpan delay)
    {
        if (!_disposed)
        {
            _rescan.Change(delay, Timeout.InfiniteTimeSpan);
        }
    }

    public void Dispose()
    {
        _disposed = true;
        _starts?.Stop();
        _starts?.Dispose();
        _watcher.Dispose();
        _rescan.Dispose();
    }
}
