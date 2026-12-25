namespace ClaudeGuard.Wfp;

/// <summary>
/// Block state of one protected executable, as BFE reports it. <see cref="InboundBlocked"/>
/// is null when inbound blocking is off, otherwise whether both inbound Blocks and both
/// loopback Permits are in place.
/// </summary>
public sealed record AppBlockState(string ExecutablePath, bool FileExists, bool V4Blocked, bool V6Blocked, bool? InboundBlocked = null)
{
    public bool FullyBlocked => V4Blocked && V6Blocked && InboundBlocked != false;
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
    private readonly Dictionary<PermitId, Guid[]> _permits = [];
    private long _generation;
    private bool _disposed;
    private bool _blockInbound;

    private WfpEnforcement(WfpPolicyKeys keys, WfpEngine staticEngine)
    {
        _keys = keys;
        _static = staticEngine;
    }

    /// <summary>
    /// D-026: also block inbound connections to protected apps, except loopback. Applied
    /// (added or removed) by the next <see cref="EnsureLocked"/>.
    /// </summary>
    public bool BlockInbound
    {
        get { lock (_gate) { return _blockInbound; } }
        set { lock (_gate) { _blockInbound = value; } }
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
                    AppEgressPolicy.EnsureAppInbound(_static, _keys, app, _blockInbound);
                }
            }

            var inboundPermits = ExpectedInboundPermits(protectedApps);
            var foreign = AppEgressPolicy.QueryFilters(_static, _keys)
                .Where(f => f.Action != WfpAction.Block && !IsOwnPermit(f.Key) && !inboundPermits.Contains(f.Key))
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

    /// <summary>The permit group <see cref="SetPermits(IReadOnlyCollection{string}, IReadOnlyCollection{VerifiedPath})"/> uses.</summary>
    public const string ProxyGroup = "proxy";

    /// <summary>
    /// Sets the permits of the <see cref="ProxyGroup"/> group to <paramref name="apps"/> ×
    /// <paramref name="paths"/>. An empty <paramref name="paths"/> revokes that group.
    /// </summary>
    public long SetPermits(IReadOnlyCollection<string> apps, IReadOnlyCollection<VerifiedPath> paths) =>
        SetPermits(ProxyGroup, apps, paths);

    /// <summary>
    /// Sets one group's permits to <paramref name="apps"/> × <paramref name="paths"/>.
    /// Only the difference is applied, in one transaction: permits that stay are not
    /// touched (their connections are never re-evaluated), removed ones are deleted,
    /// new ones added. Other groups are not touched. If the transaction fails, every
    /// permit of every group is revoked (fail closed) and the exception is rethrown.
    /// Returns the new permit generation.
    /// </summary>
    public long SetPermits(string group, IReadOnlyCollection<string> apps, IReadOnlyCollection<VerifiedPath> paths)
    {
        ArgumentException.ThrowIfNullOrEmpty(group);
        lock (_gate)
        {
            ThrowIfDisposed();
            var desired = new HashSet<PermitId>();
            foreach (var app in apps)
            {
                if (File.Exists(app))
                {
                    foreach (var path in paths)
                    {
                        desired.Add(new PermitId(group, AppEgressPolicy.NormalizePath(app), path));
                    }
                }
            }

            var current = _permits.Keys.Where(k => k.Group == group).ToList();
            var toRemove = current.Where(k => !desired.Contains(k)).ToList();
            var toAdd = desired.Where(k => !_permits.ContainsKey(k)).ToList();
            var generation = _generation + 1;
            if (toRemove.Count == 0 && toAdd.Count == 0)
            {
                return _generation;
            }

            var added = new Dictionary<PermitId, Guid[]>();
            var newSpecs = new List<WfpFilterSpec>();
            var appIds = new Dictionary<string, byte[]>(StringComparer.Ordinal);
            foreach (var id in toAdd)
            {
                if (!appIds.TryGetValue(id.App, out var appId))
                {
                    appIds[id.App] = appId = WfpEngine.GetAppId(id.App);
                }

                var specs = AppEgressPolicy.PermitSpecs(_keys, id.App, appId, id.Path, $"{group} gen={generation}");
                newSpecs.AddRange(specs);
                added[id] = [.. specs.Select(x => x.Key)];
            }

            var engine = _dynamic ??= WfpEngine.Open($"{_keys.DisplayName} permits", dynamic: true);
            try
            {
                engine.Transaction(() =>
                {
                    foreach (var id in toRemove)
                    {
                        foreach (var key in _permits[id])
                        {
                            engine.DeleteFilter(key);
                        }
                    }

                    foreach (var spec in newSpecs)
                    {
                        engine.AddFilter(spec);
                    }
                });
            }
            catch
            {
                RevokeLocked();
                throw;
            }

            foreach (var id in toRemove)
            {
                _permits.Remove(id);
            }

            foreach (var (id, keys) in added)
            {
                _permits[id] = keys;
            }

            if (_permits.Count == 0)
            {
                RevokeLocked();
            }

            _generation = generation;
            return generation;
        }
    }

    /// <summary>The paths currently permitted in one group (as this instance applied them).</summary>
    public IReadOnlyList<VerifiedPath> PermittedPaths(string group)
    {
        lock (_gate)
        {
            return _permits.Keys.Where(k => k.Group == group).Select(k => k.Path).Distinct().ToList();
        }
    }

    /// <summary>Removes one app's persistent blocks (the user stopped protecting it). Returns the number removed.</summary>
    public int RemoveAppBlock(string executablePath)
    {
        lock (_gate)
        {
            ThrowIfDisposed();
            return AppEgressPolicy.RemoveAppBlock(_static, _keys, executablePath);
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
            _permits.Clear();
            _static.Dispose();
        }
    }

    private void RevokeLocked()
    {
        _dynamic?.Dispose();
        _dynamic = null;
        _permits.Clear();
    }

    private bool IsOwnPermit(Guid key) => _permits.Values.Any(keys => keys.Contains(key));

    private HashSet<Guid> ExpectedInboundPermits(IEnumerable<string> apps) =>
        _blockInbound
            ? [.. apps.SelectMany(a => AppEgressPolicy.InboundLayers.Select(l => AppEgressPolicy.InboundLoopbackPermitKey(_keys, a, l)))]
            : [];

    private int OwnPermitCount => _permits.Values.Sum(k => k.Length);

    private EnforcementState QueryStateLocked(IReadOnlyCollection<string> protectedApps, IEnumerable<string> notes)
    {
        var problems = new List<string>(notes);
        var filters = AppEgressPolicy.QueryFilters(_static, _keys);
        var byKey = filters.ToDictionary(f => f.Key);
        var expectedBlocks = new HashSet<Guid>();
        var inboundPermits = ExpectedInboundPermits(protectedApps);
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

            bool? inbound = null;
            if (_blockInbound)
            {
                inbound = true;
                foreach (var layer in AppEgressPolicy.InboundLayers)
                {
                    var blockKey = AppEgressPolicy.InboundBlockKey(_keys, app, layer);
                    var permitKey = AppEgressPolicy.InboundLoopbackPermitKey(_keys, app, layer);
                    expectedBlocks.Add(blockKey);
                    inbound &= IsGoodBlock(blockKey, byKey, problems) && IsGoodLoopbackPermit(permitKey, byKey);
                }

                if (inbound == false)
                {
                    problems.Add($"Inbound not fully blocked: {app}");
                }
            }

            apps.Add(new AppBlockState(app, exists, v4, v6, inbound));
        }

        var ownPermits = filters.Where(f => IsOwnPermit(f.Key)).ToList();
        if (ownPermits.Count != OwnPermitCount)
        {
            problems.Add($"Expected {OwnPermitCount} permits, BFE reports {ownPermits.Count}");
        }

        // Blocks for apps no longer registered are kept (fail closed) but reported;
        // permits nobody here added are tampering.
        var unexpected = filters.Where(f => !expectedBlocks.Contains(f.Key) && !IsOwnPermit(f.Key) && !inboundPermits.Contains(f.Key)).ToList();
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

    /// <summary>The persistent loopback-only inbound Permit is present in our sublayer.</summary>
    private bool IsGoodLoopbackPermit(Guid key, Dictionary<Guid, WfpFilterInfo> enumerated) =>
        enumerated.TryGetValue(key, out var f) && f is { Action: WfpAction.Permit, IsPersistent: true, IsDisabled: false, ConditionCount: 2 }
            && f.Sublayer == _keys.Sublayer;

    private bool BaseObjectsPresent() => _static.ProviderExists(_keys.Provider) && _static.SublayerExists(_keys.Sublayer);

    private sealed record PermitId(string Group, string App, VerifiedPath Path);

    private void ThrowIfDisposed() => ObjectDisposedException.ThrowIf(_disposed, this);
}
