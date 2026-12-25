using ClaudeGuard.Wfp.Loopback;

namespace ClaudeGuard.Protection;

/// <summary>Configuration section "Protection" (v0.1 WFP backend).</summary>
public sealed class ProtectionOptions
{
    public const string SectionName = "Protection";

    /// <summary>
    /// "Wfp" (default): per-application WFP enforcement; global DNS / IPv6 / firewall
    /// defaults are never touched. "Legacy": the inherited upstream kill switch, which
    /// rewrites machine-wide settings and kills processes; kept only for comparison and
    /// will be removed. Anything else is treated as "Wfp".
    /// </summary>
    public string Backend { get; set; } = "Wfp";

    /// <summary>
    /// Full paths of the executables to protect: listed apps are blocked unless a verified
    /// path permits them. Claude Desktop and Claude Code can also be found automatically
    /// (<see cref="Discovery"/>, on by default).
    /// </summary>
    public List<string> ProtectedApps { get; set; } = [];

    /// <summary>Automatic discovery of native Claude Desktop / Claude Code executables (on by default, D-037/D-038).</summary>
    public ClaudeGuard.Apps.DiscoveryOptions Discovery { get; set; } = new();

    public PathVerificationOptions Path { get; set; } = new();

    /// <summary>
    /// After evidence changes, how long it must stay the same before a new permit is
    /// granted (debounces flapping networks). Revocation never waits.
    /// </summary>
    public int StabilityWindowMs { get; set; } = 1500;

    /// <summary>Low-frequency watchdog: re-verify and re-check the real WFP state.</summary>
    public int WatchdogSeconds { get; set; } = 60;

    /// <summary>
    /// D-026: also block inbound connections to protected apps (persistent, like the
    /// outbound Block); loopback inbound (OAuth callbacks, local tools) stays allowed.
    /// Off until the listeners of Claude Desktop / Claude Code have been inventoried on a
    /// real installation.
    /// </summary>
    public bool BlockInbound { get; set; }

    /// <summary>
    /// Local control pipe for the tray and CLI (status, early re-check; rule-check changes
    /// for elevated administrators only). Local, authenticated callers only.
    /// </summary>
    public bool ControlPipe { get; set; } = true;

    /// <summary>
    /// Long-run log: one "Heartbeat" line with the service's own CPU, memory, handles,
    /// threads, GC and log size every this many minutes (0 = off). Read back with
    /// <c>ClaudeGuard.exe --log-summary</c>.
    /// </summary>
    public int HeartbeatMinutes { get; set; } = 15;

    public LoopbackSettings Loopback { get; set; } = new();

    public bool UsesLegacyBackend => string.Equals(Backend, "Legacy", StringComparison.OrdinalIgnoreCase);
}

/// <summary>
/// v0.1 path verification is configuration-based ("lab" evidence) until the proxy
/// adapters of v0.2 exist. Empty = no path is ever verified = protected apps stay blocked.
/// </summary>
public sealed class PathVerificationOptions
{
    /// <summary>
    /// "Adapters" (default since v0.2, D-036/D-038): evidence from Clash Verge Rev / v2rayN
    /// observation and their local controllers; the lists below are then ignored.
    /// "Configured": only the lists below (manual setup, or a client without an adapter).
    /// Anything else is treated as "Configured" (with empty lists nothing is permitted).
    /// </summary>
    public string Source { get; set; } = "Adapters";

    /// <summary>Adapter evidence is re-taken after this many seconds (mode switches raise no system event). 2–60.</summary>
    public int EvidenceTtlSeconds { get; set; } = 5;

    public bool UsesAdapters => string.Equals(Source, "Adapters", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Optional rule-level check (S3c): "Off" (default), "Warn" or "Block". When on, the
    /// service reads the proxy core's live connection list through the controller it already
    /// uses, looks only at the connections of protected apps (process path, local socket and
    /// carrying outbound; never hosts or destinations) and finds out whether a rule sends
    /// them DIRECT. Turn on with <c>ClaudeGuard.exe --rule-check warn|block</c>, which
    /// explains the trade-offs first. Adapters source only.
    /// </summary>
    public string RuleCheck { get; set; } = "Off";

    /// <summary>
    /// The network form the user approves (v4 §3.1): "Any" (default: a verified TUN or local
    /// proxy port), "Tun" (TUN only: when the TUN is off or unverified, protected apps are
    /// blocked; there is no fall-back to the system proxy port) or "LocalProxy" (local proxy
    /// port only). Any other value permits nothing.
    /// </summary>
    public string Require { get; set; } = "Any";

    /// <summary>
    /// Only these proxy clients may give a permit ("ClashVergeRev", "V2rayN", "Custom"). Empty = any
    /// supported client. With several clients running, the others are reported, never used.
    /// </summary>
    public List<string> Clients { get; set; } = [];

    /// <summary>
    /// Optional approved local networks (CIDR, IPv4/IPv6): when set, Claude is permitted only
    /// while an active non-tunnel adapter with a gateway has an address in one of them (home /
    /// office). A local fact: it cannot prove the public exit. Empty = not checked.
    /// </summary>
    public List<string> LocalNetworks { get; set; } = [];

    /// <summary>
    /// Optional approved TUN networks (CIDR): when set, a TUN path counts only if that adapter's
    /// address or gateway is in one of them (your own tunnel). Local proxy ports are not affected.
    /// </summary>
    public List<string> TunNetworks { get; set; } = [];

    /// <summary>
    /// Optional: one proxy core the built-in adapters do not know (another Mihomo GUI, an older
    /// FlClash, a core started by hand). Off while <see cref="CustomCoreOptions.Executable"/> is
    /// empty. Its paths get the same checks as the built-in clients (Adapters source only).
    /// </summary>
    public CustomCoreOptions CustomCore { get; set; } = new();

    /// <summary>Exact interface aliases (e.g. a TUN adapter's name) that count as a verified path while up.</summary>
    public List<string> TunInterfaceAliases { get; set; } = [];

    /// <summary>Loopback proxy ports that count as a verified path while owned by a listed core.</summary>
    public List<ushort> LoopbackProxyPorts { get; set; } = [];

    /// <summary>Full paths of the proxy cores allowed to own <see cref="LoopbackProxyPorts"/>.</summary>
    public List<string> ProxyCoreExecutables { get; set; } = [];
}

/// <summary>
/// A user-specified proxy core (v0.3, v4 §4). Positive evidence only: a process runs from
/// exactly <see cref="Executable"/>; its Clash-compatible controller is reached at
/// <see cref="Controller"/> and is served by that process (pipe server PID or loopback port
/// owner); the controller says traffic goes through a proxy. Controllers that need a secret
/// are not supported (secrets are never read).
/// </summary>
public sealed class CustomCoreOptions
{
    /// <summary>Shown in the status ("Custom core 'Name'").</summary>
    public string Name { get; set; } = "Custom";

    /// <summary>Full path of the core executable, e.g. C:\Program Files\SomeClient\mihomo.exe. Empty = off.</summary>
    public string Executable { get; set; } = "";

    /// <summary>"pipe:NAME" (a named pipe served by the core) or "127.0.0.1:PORT" (a loopback port owned only by the core).</summary>
    public string Controller { get; set; } = "";

    /// <summary>The core's TUN adapter alias, if the controller does not report it (Mihomo reports tun.device; sing-box does not).</summary>
    public string? TunAdapter { get; set; }

    /// <summary>Local proxy ports, if the controller does not report them; each must be owned only by the core.</summary>
    public List<ushort> ProxyPorts { get; set; } = [];
}

public sealed class LoopbackSettings
{
    /// <summary>"Strict" (default, D-027) or "Balanced" (explicit compatibility mode).</summary>
    public string Mode { get; set; } = "Strict";

    public int RefreshSeconds { get; set; } = 5;

    public List<ushort> AllowedPorts { get; set; } = [];

    public List<string> AllowedPrograms { get; set; } = [];

    public List<string> ExtraForwarders { get; set; } = [];

    public bool GenericRuntimesNeedApproval { get; set; }

    public LoopbackOptions ToOptions() => new()
    {
        Mode = string.Equals(Mode, "Balanced", StringComparison.OrdinalIgnoreCase) ? LoopbackMode.Balanced : LoopbackMode.Strict,
        RefreshInterval = TimeSpan.FromSeconds(RefreshSeconds),
        AllowedPorts = AllowedPorts,
        AllowedPrograms = AllowedPrograms,
        ExtraForwarders = ExtraForwarders,
        GenericRuntimesNeedApproval = GenericRuntimesNeedApproval,
    };
}
