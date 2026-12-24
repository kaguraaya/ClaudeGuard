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
/// What is not checked (rule-level DIRECT, Xray routing, upstream health) is listed in the
/// notes, never assumed. Evidence expires after <c>EvidenceTtlSeconds</c>: mode switches
/// raise no system event, so the controller re-verifies at expiry.
/// </summary>
public sealed class AdapterPathVerifier : IPathVerifier
{
    private readonly Func<PathVerificationOptions> _options;
    private readonly Func<SystemSnapshot> _snapshot;
    private readonly IControllerProbe _probe;
    private readonly Func<string, (V2rayNSettings?, string?)> _readV2rayN;
    private readonly Func<IReadOnlyList<ListenerInfo>> _listeners;
    private readonly Func<uint, ulong> _indexToLuid;
    private readonly Func<DateTime> _now;

    public AdapterPathVerifier(
        Func<PathVerificationOptions> options,
        Func<SystemSnapshot>? snapshot = null,
        IControllerProbe? probe = null,
        Func<string, (V2rayNSettings?, string?)>? readV2rayN = null,
        Func<IReadOnlyList<ListenerInfo>>? listeners = null,
        Func<uint, ulong>? indexToLuid = null,
        Func<DateTime>? now = null)
    {
        _options = options;
        _snapshot = snapshot ?? SystemSnapshot.Take;
        _listeners = listeners ?? ListenerTable.Read;
        _probe = probe ?? new ControllerProbe(listeners: _listeners);
        _readV2rayN = readV2rayN ?? V2rayNClassifier.ReadSettingsFor;
        _indexToLuid = indexToLuid ?? WfpEngine.InterfaceIndexToLuid;
        _now = now ?? (() => DateTime.UtcNow);
    }

    public async Task<PathEvidence> VerifyAsync(CancellationToken cancellationToken)
    {
        var snapshot = _snapshot();
        var observations = await ProxyObserver.ObserveAsync(snapshot, _probe, _readV2rayN, cancellationToken).ConfigureAwait(false);
        var ttl = TimeSpan.FromSeconds(Math.Clamp(_options().EvidenceTtlSeconds, 2, 60));
        return Decide(observations, _listeners(), _indexToLuid, ttl, _now());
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
        DateTime now)
    {
        if (observations.Count == 0)
        {
            return PathEvidence.None("No supported proxy client running (Clash Verge Rev, v2rayN): protected apps stay blocked.");
        }

        var paths = new List<VerifiedPath>();
        var owners = new List<(int, DateTime?)>();
        var fingerprint = new List<string>();
        var notes = new List<string>();

        foreach (var o in observations)
        {
            var name = o.Client == ProxyClient.ClashVergeRev ? "Clash Verge Rev" : "v2rayN";
            notes.Add($"{name}: {o.Verdict} ({o.Combination}); checked: {o.Checked}");
            var c = o.Controller;
            var controllerCore = c is null ? null : o.Cores.FirstOrDefault(p => p.Pid == c.ServerPid && p.Path is not null);
            var proxied = c?.RoutesThroughProxy == true && controllerCore is not null;
            var mode = c?.Mode?.ToLowerInvariant() ?? "?";

            if (o.Verdict == PathVerdict.CoreDirect)
            {
                notes.Add($"{name}: the core routes DIRECT (mode {mode}): no permit");
                continue;
            }

            // TUN path.
            if (o.Verdict == PathVerdict.TunUp && o.TunAdapter is { Up: true } tun)
            {
                var tunByController = o.Client == ProxyClient.ClashVergeRev ? c?.TunEnabled == true : o.Combination is TunCombination.SingBox or TunCombination.XrayWithSingBoxTun;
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

            // Local proxy ports.
            if (c is not null && !proxied)
            {
                if (o.ProxyPorts.Count > 0)
                {
                    notes.Add($"{name}: local proxy port(s) not permitted: the controller does not confirm proxy routing (mode {mode})");
                }
            }
            else if (c is null && (o.Client == ProxyClient.ClashVergeRev || SingBoxRoutes(o)))
            {
                // The routing core has a controller but it did not answer: its mode is unknown.
                notes.Add($"{name}: the routing core's controller did not answer: local proxy ports not permitted");
            }
            else
            {
                // Clash: the core that answered. v2rayN: its cores with a known path (Xray has
                // no controller; its routing stays "not checked").
                List<CoreProcess> verifiedCores = o.Client == ProxyClient.ClashVergeRev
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
            ? new PathEvidence([], string.Empty, "adapters", notes) { ExpiresUtc = expires }
            : new PathEvidence(paths, string.Join("|", fingerprint), "adapters (v0.2)", notes) { Owners = owners.Distinct().ToList(), ExpiresUtc = expires };
    }
}

/// <summary>Chooses the verifier per call from Protection:Path:Source, so a configuration change applies without a restart.</summary>
public sealed class SelectingPathVerifier(Func<PathVerificationOptions> options, IPathVerifier configured, IPathVerifier adapters) : IPathVerifier
{
    public Task<PathEvidence> VerifyAsync(CancellationToken cancellationToken) =>
        options().UsesAdapters ? adapters.VerifyAsync(cancellationToken) : configured.VerifyAsync(cancellationToken);
}
