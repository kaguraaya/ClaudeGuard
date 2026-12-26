using ClaudeGuard.Protection;
using ClaudeGuard.Wfp;
using ClaudeGuard.Wfp.Loopback;

namespace ClaudeGuard.Adapters;

/// <summary>
/// v0.2 verifier (the default, Protection:Path:Source = "Adapters"). Turns proxy observations
/// into permits, only on positive evidence:
/// <list type="bullet">
/// <item>TUN: the client's TUN is expected and its adapter is up, AND the core that runs
/// the TUN answered from its own endpoint that it routes through a proxy (mode not
/// "direct"; in global mode, the selection ends at a proxy). Xray's own TUN (v2rayN
/// combination C) has no controller and is never permitted.</item>
/// <item>Local proxy port: owned only by a verified core of that client (path known), and,
/// where a controller exists, the controller does not say DIRECT.</item>
/// </list>
/// Optional (Protection:Path:RuleCheck, default Off): whether the core's rules send a
/// protected app's connections DIRECT (<see cref="RuleCheckMode"/>). In Block mode a client
/// whose core was seen doing so loses its permits until its rules change, its core
/// restarts, or the user asks for a retry; the first such connection has already left
/// before it can be seen (the check reads the core's live connection list).
/// What is not checked (rule-level DIRECT while the check is off, Xray routing, upstream
/// health) is listed in the notes, never assumed. Evidence expires after <c>EvidenceTtlSeconds</c>: mode switches
/// raise no system event, so the controller re-verifies at expiry.
/// </summary>
public sealed class AdapterPathVerifier : IPathVerifier
{
    private readonly Func<PathVerificationOptions> _options;
    private readonly Func<string?, SystemSnapshot> _snapshot;
    private readonly IControllerProbe _probe;
    private readonly Func<string, (V2rayNSettings?, string?)> _readV2rayN;
    private readonly Func<IReadOnlyList<ListenerInfo>> _listeners;
    private readonly Func<uint, ulong> _indexToLuid;
    private readonly Func<DateTime> _now;
    private readonly Func<IReadOnlyCollection<string>> _protectedApps;
    private readonly Func<IReadOnlyList<LocalEndpoint>> _localEndpoints;
    private readonly Func<int, string?> _imagePath;
    private readonly Func<DateTime?> _retryRequestedUtc;
    private readonly Func<(string? Value, string? Problem)> _ruleCheckOverride;
    private readonly Dictionary<ProxyClient, RuleLatch> _latches = [];
    private readonly Func<IReadOnlyList<DnsInterfaceFact>?> _dnsInterfaces;
    private (string Key, DateTime At, IReadOnlyList<DnsInterfaceFact>? Facts)? _dnsCache;

    /// <summary>A client whose core was seen sending a protected app DIRECT (Block mode).</summary>
    private sealed record RuleLatch(int CorePid, DateTime? CoreStart, string? RulesFingerprint, DateTime SinceUtc, int Direct);

    public AdapterPathVerifier(
        Func<PathVerificationOptions> options,
        Func<SystemSnapshot>? snapshot = null,
        IControllerProbe? probe = null,
        Func<string, (V2rayNSettings?, string?)>? readV2rayN = null,
        Func<IReadOnlyList<ListenerInfo>>? listeners = null,
        Func<uint, ulong>? indexToLuid = null,
        Func<DateTime>? now = null,
        Func<IReadOnlyCollection<string>>? protectedApps = null,
        Func<IReadOnlyList<LocalEndpoint>>? localEndpoints = null,
        Func<int, string?>? imagePath = null,
        Func<DateTime?>? retryRequestedUtc = null,
        Func<(string? Value, string? Problem)>? ruleCheckOverride = null,
        Func<IReadOnlyList<DnsInterfaceFact>?>? dnsInterfaces = null)
    {
        _dnsInterfaces = dnsInterfaces ?? (() => SystemTables.ReadDnsServerCounts()?.Select(i => new DnsInterfaceFact(i.IfIndex, i.Up, i.Loopback, i.DnsServers)).ToList());
        _options = options;
        _snapshot = snapshot is null ? SystemSnapshot.Take : _ => snapshot();
        _listeners = listeners ?? ListenerTable.Read;
        _probe = probe ?? new ControllerProbe(listeners: _listeners);
        _readV2rayN = readV2rayN ?? V2rayNClassifier.ReadSettingsFor;
        _indexToLuid = indexToLuid ?? WfpEngine.InterfaceIndexToLuid;
        _now = now ?? (() => DateTime.UtcNow);
        _protectedApps = protectedApps ?? (() => []);
        _localEndpoints = localEndpoints ?? (() => ListenerTable.ReadLocalEndpoints().Select(e => new LocalEndpoint(e.Address, e.Port, e.Udp, e.Pid)).ToList());
        _imagePath = imagePath ?? (pid => ListenerTable.ProcessImage(pid).Path);
        _retryRequestedUtc = retryRequestedUtc ?? RuleCheckRetry.RequestedUtc;
        _ruleCheckOverride = ruleCheckOverride ?? (() => (UserSettings.RuleCheck(out var problem), problem));
    }

    /// <summary>The proxy observations of the latest verification (for the first-use facts snapshot).</summary>
    public IReadOnlyList<ProxyObservation> LastObservations { get; private set; } = [];

    public async Task<PathEvidence> VerifyAsync(CancellationToken cancellationToken)
    {
        var options = _options();
        // The user's choice (--rule-check, user-settings.json) wins over appsettings.json.
        var (userChoice, settingsProblem) = _ruleCheckOverride();
        var mode = RuleCheckModes.Parse(userChoice ?? options.RuleCheck);
        var request = mode == RuleCheckMode.Off ? null
            : new RuleCheckRequest(_protectedApps().ToHashSet(StringComparer.OrdinalIgnoreCase), _localEndpoints, _imagePath)
            {
                WantRulesFingerprint = _latches.Count > 0,
                NativeToWin32 = RuleCheckRequest.SystemNativeToWin32(),
            };
        if (mode != RuleCheckMode.Block)
        {
            _latches.Clear();
        }

        var (custom, customProblem) = CustomCoreSpec.From(options.CustomCore);
        var snapshot = _snapshot(custom?.ProcessName);
        var observations = await ProxyObserver.ObserveAsync(snapshot, _probe, _readV2rayN, cancellationToken, request, custom).ConfigureAwait(false);
        LastObservations = observations;
        var ttl = TimeSpan.FromSeconds(Math.Clamp(options.EvidenceTtlSeconds, 2, 60));
        var (blocks, ruleNotes) = EvaluateRules(mode, observations);
        if (settingsProblem is not null)
        {
            ruleNotes.Add(settingsProblem);
        }

        if (customProblem is not null)
        {
            ruleNotes.Add(customProblem);
        }
        else if (custom is not null && observations.All(o => o.Client != ProxyClient.Custom))
        {
            ruleNotes.Add($"{custom.Label}: not running ({custom.Executable})");
        }

        var evidence = Decide(observations, _listeners(), _indexToLuid, ttl, _now(), blocks, PathPolicy.From(options));
        var dns = DnsExposureCheck.Assess(observations, evidence.Paths, DnsFacts(snapshot), _indexToLuid);
        return evidence with { Notes = [.. evidence.Notes, .. ruleNotes, dns.Note], Dns = dns };
    }

    /// <summary>
    /// The interfaces' DNS-server counts, re-read when the adapter set changes or every 5
    /// minutes (a DHCP change of DNS servers alone shows up within that time). The check is
    /// a hint, so it does not cost a native call on every verification.
    /// </summary>
    private IReadOnlyList<DnsInterfaceFact>? DnsFacts(SystemSnapshot snapshot)
    {
        var key = string.Join(";", snapshot.Adapters.Select(a => $"{a.IfIndex}:{a.Up}").Order());
        var now = _now();
        if (_dnsCache is { } c && c.Key == key && now - c.At < TimeSpan.FromMinutes(5))
        {
            return c.Facts;
        }

        var facts = _dnsInterfaces();
        _dnsCache = (key, now, facts);
        return facts;
    }

    /// <summary>
    /// Turns rule-check results into per-client blocks (Block mode) and notes. Internal for tests.
    /// A failed check never blocks by itself (it is reported); a latch survives a failed check.
    /// </summary>
    internal (IReadOnlyDictionary<ProxyClient, string> Blocks, List<string> Notes) EvaluateRules(RuleCheckMode mode, IReadOnlyList<ProxyObservation> observations)
    {
        var blocks = new Dictionary<ProxyClient, string>();
        var notes = new List<string>();
        if (mode == RuleCheckMode.Off)
        {
            return (blocks, notes);
        }

        var retry = _retryRequestedUtc();
        foreach (var o in observations)
        {
            var name = o.DisplayName;
            var c = o.Controller;
            var core = c is null ? null : o.Cores.FirstOrDefault(p => p.Pid == c.ServerPid);
            var rules = c?.Rules;
            if (c is null)
            {
                notes.Add($"{name}: rule check not possible: no answering controller" + (o.Cores.Any(p => p.Name.Equals("xray", StringComparison.OrdinalIgnoreCase)) ? " (Xray has none)" : ""));
            }
            else if (rules is null && c.RoutesThroughProxy == true)
            {
                notes.Add($"{name}: rule check not run");
            }
            else if (rules?.Problem is { } problem)
            {
                notes.Add($"{name}: rule check failed ({problem}); not treated as DIRECT");
            }
            else if (rules is not null)
            {
                notes.Add($"{name}: {rules.Describe()} (RuleCheck = {mode})");
            }

            if (mode == RuleCheckMode.Warn)
            {
                if (rules is { Direct: > 0 })
                {
                    notes.Add($"{name}: WARNING: the core's rules send {rules.Direct} connection(s) of a protected app DIRECT (RuleCheck = Warn: permit kept)");
                }

                continue;
            }

            // Block mode: keep, release or set the latch.
            if (_latches.TryGetValue(o.Client, out var latch))
            {
                // Release only on positive evidence (D-039): the latched core process is gone
                // (seen in the process snapshot, not inferred from a silent controller), or a
                // check that actually ran shows changed rules or follows a retry request.
                // Missing evidence (no controller, failed check, no fingerprint) keeps the block.
                var latchedCoreRunning = o.Cores.Any(p => p.Pid == latch.CorePid && p.StartUtc == latch.CoreStart);
                var checkRan = rules is { Problem: null };
                var release = !latchedCoreRunning ? "the core exited or restarted"
                    : checkRan && rules!.RulesFingerprint is { } fp && latch.RulesFingerprint is not null && fp != latch.RulesFingerprint ? "its rules changed"
                    : checkRan && retry is { } at && at > latch.SinceUtc ? "a retry was requested"
                    : null;
                if (release is not null && rules is not { Direct: > 0 })
                {
                    _latches.Remove(o.Client);
                    notes.Add($"{name}: rule-check block released ({release}); checking again");
                }
                else if (release is null)
                {
                    if (!checkRan && retry is { } pending && pending > latch.SinceUtc)
                    {
                        notes.Add($"{name}: a retry was requested, but the rule check could not run: block kept until a check runs");
                    }

                    blocks[o.Client] = $"{name}: blocked by the rule check since {latch.SinceUtc:u}: the core's rules sent {latch.Direct} connection(s) of a protected app DIRECT. Released when its rules change, the core restarts, or 'ClaudeGuard.exe --rule-check retry'.";
                    continue;
                }
            }

            if (rules is { Direct: > 0 } && core is not null)
            {
                _latches[o.Client] = new RuleLatch(core.Pid, core.StartUtc, rules.RulesFingerprint, _now(), rules.Direct);
                blocks[o.Client] = $"{name}: blocked by the rule check: the core's rules send {rules.Direct} connection(s) of a protected app DIRECT (RuleCheck = Block). Released when its rules change, the core restarts, or 'ClaudeGuard.exe --rule-check retry'.";
            }
        }

        return (blocks, notes);
    }

    /// <summary>v2rayN with sing-box as its only core: sing-box does the routing, so its controller decides.</summary>
    private static bool SingBoxRoutes(ProxyObservation o) =>
        o.Client == ProxyClient.V2rayN
        && o.Cores.Any(p => p.Name.StartsWith("sing-box", StringComparison.OrdinalIgnoreCase))
        && !o.Cores.Any(p => p.Name.Equals("xray", StringComparison.OrdinalIgnoreCase));

    public static PathEvidence Decide(
        IReadOnlyList<ProxyObservation> observations,
        IReadOnlyList<ListenerInfo> listeners,
        Func<uint, ulong> indexToLuid,
        TimeSpan ttl,
        DateTime now,
        IReadOnlyDictionary<ProxyClient, string>? ruleBlocks = null,
        PathPolicy? policy = null)
    {
        if (observations.Count == 0)
        {
            return PathEvidence.None("No supported proxy client running (Clash Verge Rev, v2rayN, or the configured custom core): protected apps stay blocked.");
        }

        var paths = new List<VerifiedPath>();
        var owners = new List<(int, DateTime?)>();
        var fingerprint = new List<string>();
        var notes = new List<string>();
        var withheld = new HashSet<string>();

        foreach (var o in observations)
        {
            var name = o.DisplayName;
            notes.Add($"{name}: {o.Verdict} ({o.Combination}); checked: {o.Checked}");
            var c = o.Controller;
            var controllerCore = c is null ? null : o.Cores.FirstOrDefault(p => p.Pid == c.ServerPid && p.Path is not null);
            var proxied = c?.RoutesThroughProxy == true && controllerCore is not null;
            var mode = c?.Mode?.ToLowerInvariant() ?? "?";

            if (policy is not null && !policy.AllowsClient(o.Client.ToString()))
            {
                notes.Add($"{name}: not an approved client (Protection:Path:Clients): its paths are not used");
                withheld.Add(WithheldReason.Client);
                continue;
            }

            if (o.Verdict == PathVerdict.CoreDirect)
            {
                notes.Add($"{name}: the core routes DIRECT (mode {mode}): no permit");
                withheld.Add(WithheldReason.Direct);
                continue;
            }

            if (ruleBlocks is not null && ruleBlocks.TryGetValue(o.Client, out var ruleBlock))
            {
                notes.Add(ruleBlock + " No permit.");
                withheld.Add(WithheldReason.RuleCheck);
                continue;
            }

            // TUN path.
            if (o.Verdict == PathVerdict.TunUp && o.TunAdapter is { Up: true } tun)
            {
                // Clash: the controller reports TUN on. v2rayN: its settings' combination puts the
                // TUN on the controller's core. Custom: the controller reports TUN on, or reports
                // nothing about TUN and the adapter is the one the user configured.
                var tunByController = o.Client switch
                {
                    ProxyClient.ClashVergeRev => c?.TunEnabled == true,
                    ProxyClient.Custom => c is not null && c.TunEnabled != false,
                    _ => o.Combination is TunCombination.SingBox or TunCombination.XrayWithSingBoxTun,
                };
                if (proxied && tunByController)
                {
                    var luid = indexToLuid(tun.IfIndex);
                    paths.Add(new VerifiedPath.Interface(luid));
                    owners.Add((controllerCore!.Pid, controllerCore.StartUtc));
                    fingerprint.Add($"tun:{o.Client}:{tun.Alias}:{luid:X}:{controllerCore.Pid}@{controllerCore.StartUtc?.Ticks}:{mode}");
                    notes.Add($"{name}: TUN '{tun.Alias}' permitted (core pid {controllerCore.Pid}, mode {mode})");
                }
                else
                {
                    notes.Add($"{name}: TUN '{tun.Alias}' is up but not permitted: "
                        + (c is null ? "the TUN core's controller did not answer" : !proxied ? $"the controller does not confirm proxy routing (mode {mode})" : "the controller does not report TUN on"));
                }
            }

            if (c is { RoutesThroughProxy: false })
            {
                withheld.Add(WithheldReason.Direct);
            }

            // Local proxy ports.
            if (c is not null && !proxied)
            {
                if (o.ProxyPorts.Count > 0)
                {
                    notes.Add($"{name}: local proxy port(s) not permitted: the controller does not confirm proxy routing (mode {mode})");
                }
            }
            else if (c is null && (o.Client is ProxyClient.ClashVergeRev or ProxyClient.Custom || SingBoxRoutes(o)))
            {
                // The routing core has a controller but it did not answer: its mode is unknown.
                notes.Add($"{name}: the routing core's controller did not answer: local proxy ports not permitted");
            }
            else
            {
                // Clash: the core that answered. v2rayN: its cores with a known path (Xray has
                // no controller; its routing stays "not checked").
                List<CoreProcess> verifiedCores = o.Client is ProxyClient.ClashVergeRev or ProxyClient.Custom
                    ? [controllerCore!]
                    : o.Cores.Where(p => p.Path is not null).ToList();
                var corePids = verifiedCores.Select(p => p.Pid).ToHashSet();
                foreach (var port in o.ProxyPorts.Distinct())
                {
                    var portOwners = listeners.Where(l => l.Port == port && l.AcceptsLoopback).ToList();
                    if (portOwners.Count == 0)
                    {
                        notes.Add($"{name}: nothing listens on loopback port {port}");
                        continue;
                    }

                    if (portOwners.Any(l => !corePids.Contains(l.Pid)))
                    {
                        notes.Add($"{name}: loopback port {port} is owned by another process: not permitted");
                        continue;
                    }

                    paths.Add(new VerifiedPath.LoopbackProxy(port));
                    foreach (var l in portOwners)
                    {
                        owners.Add((l.Pid, l.StartTimeUtc));
                    }

                    fingerprint.Add($"lo:{o.Client}:{port}:" + string.Join(",", portOwners.Select(l => $"{l.Pid}@{l.StartTimeUtc?.Ticks}").Distinct().Order()) + $":{mode}");
                    notes.Add($"{name}: loopback port {port} permitted (owned by the client's core)");
                }
            }

            notes.AddRange(o.Unknowns.Select(u => $"{name}: not checked: {u}"));
        }

        // Re-verify at expiry: every TTL while a permit depends on the evidence, and while a
        // controller answers but refuses (mode direct, TUN off): switching back is a controller
        // change no network event reports, and Claude should get its path back within one TTL.
        // Otherwise (client without an answering controller) less often; core starts and
        // network events re-verify at once anyway.
        var controllerAnswered = observations.Any(o => o.Controller is not null);
        var expires = now + (paths.Count > 0 || controllerAnswered ? ttl : TimeSpan.FromTicks(Math.Min(ttl.Ticks * 3, TimeSpan.FromSeconds(30).Ticks)));
        return paths.Count == 0
            ? new PathEvidence([], string.Empty, "adapters", notes) { ExpiresUtc = expires, Withheld = [.. withheld.Order()] }
            : new PathEvidence(paths, string.Join("|", fingerprint), "adapters (v0.2)", notes) { Owners = owners.Distinct().ToList(), ExpiresUtc = expires, Withheld = [.. withheld.Order()] };
    }
}

/// <summary>Chooses the verifier per call from Protection:Path:Source, so a configuration change applies without a restart.</summary>
public sealed class SelectingPathVerifier(Func<PathVerificationOptions> options, IPathVerifier configured, IPathVerifier adapters, Func<IReadOnlyList<ClaudeGuard.Wfp.Loopback.AdapterFacts>?>? adapterFacts = null) : IPathVerifier
{
    /// <summary>The user's approved network form (Protection:Path:Require) applies to both sources; it only removes paths.</summary>
    public async Task<PathEvidence> VerifyAsync(CancellationToken cancellationToken)
    {
        var o = options();
        var evidence = await (o.UsesAdapters ? adapters.VerifyAsync(cancellationToken) : configured.VerifyAsync(cancellationToken)).ConfigureAwait(false);
        var policy = PathPolicy.From(o);
        // Each step only removes paths: network form / clients, approved networks, then the user's emergency block.
        // Last, observe mode (an administrator's time-boxed choice, off unless started) replaces
        // the decision with a permit for any destination and records what it would have been.
        var scoped = NetworkScope.From(o).Apply(policy.Apply(evidence), adapterFacts ?? ClaudeGuard.Wfp.Loopback.SystemTables.ReadAdapterFacts);
        var result = ObserveMode.Apply(UserHold.Apply(scoped), DateTime.UtcNow);
        return !o.UsesAdapters && policy.Clients is not null
            ? result with { Notes = [.. result.Notes, "Protection:Path:Clients applies to the Adapters source only"] }
            : result;
    }
}
