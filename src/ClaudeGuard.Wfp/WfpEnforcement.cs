namespace ClaudeGuard.Wfp;

/// <summary>Block state of one protected executable, as BFE reports it.</summary>
public sealed record AppBlockState(string ExecutablePath, bool FileExists, bool V4Blocked, bool V6Blocked)
{
    public bool FullyBlocked => V4Blocked && V6Blocked;
}

/// <summary>
/// A snapshot of what is really enforced right now: every value is queried from BFE,
/// none is remembered. <see cref="Problems"/> lists anything that does not match the
/// intended policy; an empty list is the only state that may be reported as protected.
/// </summary>
public sealed record EnforcementState(
    bool BaseObjectsPresent,
    IReadOnlyList<AppBlockState> Apps,
    IReadOnlyList<WfpFilterInfo> OwnPermits,
    IReadOnlyList<WfpFilterInfo> UnexpectedFilters,
    long PermitGeneration,
    IReadOnlyList<string> Problems)
{
    public bool AllAppsBlocked => BaseObjectsPresent && Apps.All(a => a.FullyBlocked);
}

/// <summary>
/// The WFP enforcement backend the service drives.
/// <para>
/// Blocks live in a static session and are persistent; permits live in one dynamic
/// session owned by this object, so they disappear if the service stops or crashes.
/// Permits are replaced in a single transaction (old ones deleted, new ones added), so
/// a path change never leaves the old path permitted, and a failed change leaves only
/// the blocks. Any permit under our provider that this instance did not add is treated
/// as tampering and removed by <see cref="EnsureLocked"/>.
/// </para>
/// Thread-safe: all public members are serialised.
/// </summary>
public sealed class WfpEnforcement : IDisposable
{
    private readonly Lock _gate = new();
    private readonly WfpPolicyKeys _keys;
    private readonly WfpEngine _static;
    private WfpEngine? _dynamic;
    private HashSet<Guid> _permitKeys = [];
    private long _generation;
    private bool _disposed;

    private WfpEnforcement(WfpPolicyKeys keys, WfpEngine staticEngine)
    {
        _keys = keys;
        _static = staticEngine;
    }

    /// <summary>Opens the static session. Requires Administrator or LocalSystem.</summary>
    public static WfpEnforcement Open(WfpPolicyKeys keys) =>
        new(keys, WfpEngine.Open($"{keys.DisplayName} enforcement", dynamic: false));

    /// <summary>
    /// Lock first: makes sure the base objects and every app's Block exist, removes
    /// permits this instance did not add, then reports the queried state.
    /// Missing executables are reported, not skipped silently.
    /// </summary>
    public EnforcementState EnsureLocked(IReadOnlyCollection<string> protectedApps)
    {
        lock (_gate)
        {
            ThrowIfDisposed();
            AppEgressPolicy.EnsureBaseObjects(_static, _keys);
            foreach (var app in protectedApps)
            {
                if (File.Exists(app))
                {
                    AppEgressPolicy.EnsureAppBlocked(_static, _keys, app);
                }
            }

            var foreign = AppEgressPolicy.QueryFilters(_static, _keys)
                .Where(f => f.Action != WfpAction.Block && !_permitKeys.Contains(f.Key))
                .ToList();
            if (foreign.Count > 0)
            {
                _static.Transaction(() =>
                {
                    foreach (var f in foreign)
                    {
                        _static.DeleteFilter(f.Key);
                    }
                });
            }

            return QueryStateLocked(protectedApps, foreign.Select(f => $"Removed permit not created by this instance: {f.Name} ({f.Key})"));
        }
    }

    /// <summary>
    /// Replaces all permits with ones for <paramref name="apps"/> × <paramref name="paths"/>
    /// in one transaction. An empty <paramref name="paths"/> revokes everything.
    /// Returns the new permit generation.
    /// </summary>
    public long SetPermits(IReadOnlyCollection<string> apps, IReadOnlyCollection<VerifiedPath> paths)
    {
        lock (_gate)
        {
            ThrowIfDisposed();
            var generation = _generation + 1;
            var specs = new List<WfpFilterSpec>();
            foreach (var app in apps)
            {
                if (!File.Exists(app))
                {
                    continue;
                }

                var appId = WfpEngine.GetAppId(app);
                foreach (var path in paths)
                {
                    specs.AddRange(AppEgressPolicy.PermitSpecs(_keys, app, appId, path, $"gen={generation}"));
                }
            }

            if (specs.Count == 0)
            {
                RevokeLocked();
                _generation = generation;
                return generation;
            }

            var engine = _dynamic ??= WfpEngine.Open($"{_keys.DisplayName} permits", dynamic: true);
            var old = _permitKeys;
            try
            {
                engine.Transaction(() =>
                {
                    foreach (var key in old)
                    {
                        engine.DeleteFilter(key);
                    }

                    foreach (var spec in specs)
                    {
                        engine.AddFilter(spec);
                    }
                });
            }
            catch
            {
                // The transaction rolled back, so the old permits would still be in force
                // although the caller no longer trusts them: fail closed instead.
                RevokeLocked();
                throw;
            }

            _permitKeys = specs.Select(s => s.Key).ToHashSet();
            _generation = generation;
            return generation;
        }
    }

    /// <summary>Removes every permit by closing the dynamic session. Blocks stay.</summary>
    public void RevokeAll()
    {
        lock (_gate)
        {
            ThrowIfDisposed();
            RevokeLocked();
        }
    }

    /// <summary>Queries BFE and compares it with the intended policy.</summary>
    public EnforcementState QueryState(IReadOnlyCollection<string> protectedApps)
    {
        lock (_gate)
        {
            ThrowIfDisposed();
            return QueryStateLocked(protectedApps, []);
        }
    }

    /// <summary>Removes every object under our provider (uninstall). Permits go first.</summary>
    public int Uninstall()
    {
        lock (_gate)
        {
            ThrowIfDisposed();
            RevokeLocked();
            return AppEgressPolicy.RemoveAll(_static, _keys);
        }
    }

    /// <summary>Closes both sessions. Permits vanish with the dynamic one; Blocks stay.</summary>
    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            _dynamic?.Dispose();
            _dynamic = null;
            _permitKeys = [];
            _static.Dispose();
        }
    }

    private void RevokeLocked()
    {
        _dynamic?.Dispose();
        _dynamic = null;
        _permitKeys = [];
    }

    private EnforcementState QueryStateLocked(IReadOnlyCollection<string> protectedApps, IEnumerable<string> notes)
    {
        var problems = new List<string>(notes);
        var filters = AppEgressPolicy.QueryFilters(_static, _keys);
        var byKey = filters.ToDictionary(f => f.Key);
        var expectedBlocks = new HashSet<Guid>();
        var apps = new List<AppBlockState>();

        foreach (var app in protectedApps)
        {
            var v4Key = AppEgressPolicy.BlockFilterKey(_keys, app, WfpLayer.AleAuthConnectV4);
            var v6Key = AppEgressPolicy.BlockFilterKey(_keys, app, WfpLayer.AleAuthConnectV6);
            expectedBlocks.Add(v4Key);
            expectedBlocks.Add(v6Key);
            var v4 = IsGoodBlock(v4Key, byKey, problems);
            var v6 = IsGoodBlock(v6Key, byKey, problems);
            var exists = File.Exists(app);
            if (!exists)
            {
                problems.Add($"Protected executable not found: {app}");
            }

            if (!(v4 && v6))
            {
                problems.Add($"Not fully blocked: {app} (IPv4 {(v4 ? "ok" : "missing")}, IPv6 {(v6 ? "ok" : "missing")})");
            }

            apps.Add(new AppBlockState(app, exists, v4, v6));
        }

        var ownPermits = filters.Where(f => _permitKeys.Contains(f.Key)).ToList();
        if (ownPermits.Count != _permitKeys.Count)
        {
            problems.Add($"Expected {_permitKeys.Count} permits, BFE reports {ownPermits.Count}");
        }

        // Blocks for apps no longer registered are kept (fail closed) but reported;
        // permits nobody here added are tampering.
        var unexpected = filters.Where(f => !expectedBlocks.Contains(f.Key) && !_permitKeys.Contains(f.Key)).ToList();
        foreach (var f in unexpected.Where(f => f.Action != WfpAction.Block))
        {
            problems.Add($"Unexpected permit under our provider: {f.Name} ({f.Key})");
        }

        var baseObjects = BaseObjectsPresent();
        if (!baseObjects)
        {
            problems.Add("ClaudeGuard provider/sublayer missing");
        }

        return new EnforcementState(baseObjects, apps, ownPermits, unexpected, _generation, problems);
    }

    /// <summary>
    /// A Block counts only if a by-key lookup and the provider enumeration agree, and it is
    /// still a persistent block in our sublayer (D-022: never trust one query alone).
    /// </summary>
    private bool IsGoodBlock(Guid key, Dictionary<Guid, WfpFilterInfo> enumerated, List<string> problems)
    {
        var direct = _static.GetFilter(key);
        var listed = enumerated.ContainsKey(key);
        if ((direct is null) != !listed)
        {
            problems.Add($"Filter {key}: by-key lookup and enumeration disagree");
            return false;
        }

        return direct is { Action: WfpAction.Block, IsPersistent: true, IsDisabled: false }
            && direct.Sublayer == _keys.Sublayer;
    }

    private bool BaseObjectsPresent() => _static.ProviderExists(_keys.Provider) && _static.SublayerExists(_keys.Sublayer);

    private void ThrowIfDisposed() => ObjectDisposedException.ThrowIf(_disposed, this);
}
