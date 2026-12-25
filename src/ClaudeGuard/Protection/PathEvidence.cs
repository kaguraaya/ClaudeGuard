using System.Net;
using System.Net.NetworkInformation;
using ClaudeGuard.Wfp;
using ClaudeGuard.Wfp.Loopback;

namespace ClaudeGuard.Protection;

/// <summary>
/// What a verifier found. <see cref="Fingerprint"/> identifies the exact evidence (LUIDs,
/// port owners with process start times); a permit stays only while it is unchanged.
/// </summary>
public sealed record PathEvidence(IReadOnlyList<VerifiedPath> Paths, string Fingerprint, string Source, IReadOnlyList<string> Notes)
{
    /// <summary>Observe mode: what would have been decided without it (null otherwise).</summary>
    public ObservedDecision? Observed { get; init; }

    /// <summary>Processes the evidence depends on (pid, start time); their exit triggers re-verification.</summary>
    public IReadOnlyList<(int Pid, DateTime? StartUtc)> Owners { get; init; } = [];

    /// <summary>If set, the evidence may not justify a permit after this time; the service re-verifies then.</summary>
    public DateTime? ExpiresUtc { get; init; }

    /// <summary>
    /// Why verified or observed paths were not used (codes from <see cref="WithheldReason"/>):
    /// the status uses it to tell "no path" apart from "a path exists but is not allowed".
    /// </summary>
    public IReadOnlyList<string> Withheld { get; init; } = [];

    /// <summary>D-025 read-only DNS check (Adapters source); not part of the fingerprint.</summary>
    public ClaudeGuard.Adapters.DnsExposure? Dns { get; init; }

    public static PathEvidence None(string why) => new([], string.Empty, "none", [why]);

    public bool HasPath => Paths.Count > 0;
}

public interface IPathVerifier
{
    Task<PathEvidence> VerifyAsync(CancellationToken cancellationToken);
}

/// <summary>
/// v0.1 verifier driven by configuration ("lab" evidence). It checks that the configured
/// TUN interface exists and is up, and that a configured loopback proxy port is owned
/// only by a configured proxy core. It does **not** prove that the proxy routes traffic
/// through a working, non-direct upstream; that is v0.2 (adapters, DIRECT detection), and
/// the status says so.
/// </summary>
public sealed class ConfiguredPathVerifier : IPathVerifier
{
    private readonly Func<PathVerificationOptions> _options;
    private readonly Func<IReadOnlyList<ListenerInfo>> _listeners;
    private readonly Func<IEnumerable<(string Alias, bool Up, uint IfIndex)>> _interfaces;
    private readonly Func<uint, ulong> _indexToLuid;

    public ConfiguredPathVerifier(
        Func<PathVerificationOptions> options,
        Func<IReadOnlyList<ListenerInfo>>? listeners = null,
        Func<IEnumerable<(string Alias, bool Up, uint IfIndex)>>? interfaces = null,
        Func<uint, ulong>? indexToLuid = null)
    {
        _options = options;
        _listeners = listeners ?? ListenerTable.Read;
        _interfaces = interfaces ?? SystemInterfaces;
        _indexToLuid = indexToLuid ?? WfpEngine.InterfaceIndexToLuid;
    }

    public Task<PathEvidence> VerifyAsync(CancellationToken cancellationToken)
    {
        var o = _options();
        if (o.TunInterfaceAliases.Count == 0 && o.LoopbackProxyPorts.Count == 0)
        {
            return Task.FromResult(PathEvidence.None("No path verifier configured: protected apps stay blocked (proxy adapters arrive in v0.2)."));
        }

        var paths = new List<VerifiedPath>();
        var owners = new List<(int, DateTime?)>();
        var fingerprint = new List<string>();
        var notes = new List<string>();

        if (o.TunInterfaceAliases.Count > 0)
        {
            var interfaces = _interfaces().ToList();
            foreach (var alias in o.TunInterfaceAliases)
            {
                var match = interfaces.Where(i => string.Equals(i.Alias, alias, StringComparison.Ordinal)).ToList();
                if (match.Count != 1 || !match[0].Up)
                {
                    notes.Add(match.Count == 0 ? $"Interface '{alias}' not found" : match.Count > 1 ? $"Interface alias '{alias}' is ambiguous" : $"Interface '{alias}' is not up");
                    continue;
                }

                var luid = _indexToLuid(match[0].IfIndex);
                paths.Add(new VerifiedPath.Interface(luid));
                fingerprint.Add($"if:{alias}:{luid:X}");
                notes.Add($"Interface '{alias}' up (LUID {luid:X}); routing through a working proxy upstream not verified (v0.2)");
            }
        }

        if (o.LoopbackProxyPorts.Count > 0)
        {
            var cores = new HashSet<string>(o.ProxyCoreExecutables.Select(Normalize), StringComparer.OrdinalIgnoreCase);
            var listeners = _listeners();
            foreach (var port in o.LoopbackProxyPorts)
            {
                var portOwners = listeners.Where(l => l.Port == port && l.AcceptsLoopback).ToList();
                if (portOwners.Count == 0)
                {
                    notes.Add($"Nothing listens on loopback port {port}");
                    continue;
                }

                var stranger = portOwners.FirstOrDefault(l => l.ImagePath is null || !cores.Contains(Normalize(l.ImagePath)));
                if (stranger is not null)
                {
                    notes.Add($"Port {port} is owned by {(stranger.ImagePath ?? $"PID {stranger.Pid}")}, not a configured proxy core");
                    continue;
                }

                paths.Add(new VerifiedPath.LoopbackProxy(port));
                foreach (var l in portOwners)
                {
                    owners.Add((l.Pid, l.StartTimeUtc));
                }

                fingerprint.Add($"lo:{port}:" + string.Join(",", portOwners.Select(l => $"{l.Pid}@{l.StartTimeUtc?.Ticks}").Distinct().Order()));
                notes.Add($"Loopback port {port} owned by a configured proxy core; upstream and DIRECT rules not verified (v0.2)");
            }
        }

        return Task.FromResult(paths.Count == 0
            ? new PathEvidence([], string.Empty, "configured", notes)
            : new PathEvidence(paths, string.Join("|", fingerprint), "configured (lab)", notes) { Owners = owners.Distinct().ToList() });
    }

    internal static IEnumerable<(string Alias, bool Up, uint IfIndex)> SystemInterfaces() =>
        ClaudeGuard.Wfp.Loopback.SystemTables.ReadAdapters() ?? FrameworkInterfaces();

    /// <summary>The framework's view (fallback; ~10 ms of CPU per call because of GetIPProperties).</summary>
    internal static IEnumerable<(string Alias, bool Up, uint IfIndex)> FrameworkInterfaces()
    {
        foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
        {
            uint index;
            try
            {
                var props = ni.GetIPProperties();
                index = (uint)(ni.Supports(NetworkInterfaceComponent.IPv4) ? props.GetIPv4Properties().Index : props.GetIPv6Properties().Index);
            }
            catch (NetworkInformationException)
            {
                continue;
            }

            yield return (ni.Name, ni.OperationalStatus == OperationalStatus.Up, index);
        }
    }

    private static string Normalize(string path) => path.Replace('/', '\\').TrimEnd('\\');
}

/// <summary>Codes for <see cref="PathEvidence.Withheld"/>.</summary>
public static class WithheldReason
{
    /// <summary>Protection:Path:Require did not approve the path type.</summary>
    public const string Policy = "policy";

    /// <summary>Protection:Path:Clients did not list the client.</summary>
    public const string Client = "client";

    /// <summary>The core routes DIRECT (mode direct or global DIRECT selection).</summary>
    public const string Direct = "direct";

    /// <summary>The optional rule check blocked the client.</summary>
    public const string RuleCheck = "rule-check";

    /// <summary>The user's emergency block (control op hold).</summary>
    public const string Hold = "hold";
}

/// <summary>Why protected apps are blocked, for the status and the tray (one stable code).</summary>
public static class BlockCause
{
    public const string None = "";
    public const string Fault = "fault";
    public const string Starting = "starting";
    public const string Settling = "settling";
    public const string RuleCheck = "rule-check";
    public const string Direct = "direct-routing";
    public const string NotApproved = "not-approved";
    public const string NoVerifiedPath = "no-verified-path";
    public const string Held = "held";

    public static string Of(ProtectionStatus status) => status.State switch
    {
        ProtectionState.PathPermitted or ProtectionState.Observing => None,
        ProtectionState.Fault => Fault,
        ProtectionState.Starting => Starting,
        _ when status.Evidence.Withheld.Contains(WithheldReason.Hold) => Held,
        _ when status.Evidence.HasPath => Settling,
        _ when status.Evidence.Withheld.Contains(WithheldReason.RuleCheck) => RuleCheck,
        _ when status.Evidence.Withheld.Contains(WithheldReason.Direct) => Direct,
        _ when status.Evidence.Withheld.Contains(WithheldReason.Policy) || status.Evidence.Withheld.Contains(WithheldReason.Client) => NotApproved,
        _ => NoVerifiedPath,
    };
}

/// <summary>What ClaudeGuard would decide if observe mode were off (paths described, never addresses).</summary>
public sealed record ObservedDecision(DateTime UntilUtc, bool WouldPermit, IReadOnlyList<string> WouldUse, IReadOnlyList<string> Withheld, string BlockCause)
{
    /// <summary>The paths that would be permitted (for the first-use connection counts).</summary>
    public IReadOnlyList<ClaudeGuard.Wfp.VerifiedPath> WouldPaths { get; init; } = [];
}
