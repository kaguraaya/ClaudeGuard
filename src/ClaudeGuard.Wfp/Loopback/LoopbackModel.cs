using System.Net;

namespace ClaudeGuard.Wfp.Loopback;

/// <summary>How Claude's connections to other local services are decided (D-020).</summary>
public enum LoopbackMode
{
    /// <summary>
    /// Default (D-027). Only the verified proxy port, ports the user added, and ports
    /// opened by programs the user added. Nothing is decided automatically.
    /// </summary>
    Strict,

    /// <summary>
    /// Compatibility mode the user must choose explicitly ("middle route", D-020/D-024).
    /// Unknown ports stay blocked until checked; a port is permitted only while every
    /// program listening on it is classified as ordinary (not a proxy, tunnel or port
    /// forwarder). Classification is by executable name and there is a re-bind window
    /// between listener-table reads: see docs/loopback-policy.md.
    /// </summary>
    Balanced,
}

/// <summary>User-facing loopback settings. Every list is matched case-insensitively.</summary>
public sealed record LoopbackOptions
{
    public LoopbackMode Mode { get; init; } = LoopbackMode.Strict;

    /// <summary>
    /// How often the listener table is re-read. Windows does not announce new listeners,
    /// so this bounds how long a new IDE/MCP port waits before Claude may use it, and how
    /// long a socket closed and re-opened by a still-running process goes unnoticed.
    /// Process exit is detected immediately regardless. Clamped to 1–60 s.
    /// </summary>
    public TimeSpan RefreshInterval { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>Ports always permitted, whoever listens. The user's explicit choice.</summary>
    public IReadOnlyList<ushort> AllowedPorts { get; init; } = [];

    /// <summary>
    /// Programs (full paths) whose listening ports are permitted, in both modes, whatever
    /// port they pick. Solves IDE ports that change on every start.
    /// </summary>
    public IReadOnlyList<string> AllowedPrograms { get; init; } = [];

    /// <summary>Extra executable names (without .exe) to treat as forwarders.</summary>
    public IReadOnlyList<string> ExtraForwarders { get; init; } = [];

    /// <summary>
    /// When true, listeners run by general-purpose runtimes (node, python, java, ...) need
    /// to be in <see cref="AllowedPrograms"/>. Off by default because HTTP MCP servers and
    /// dev servers are usually such runtimes; the status always flags them.
    /// </summary>
    public bool GenericRuntimesNeedApproval { get; init; }

    /// <summary>
    /// Strict mode with no allowed port or program can permit nothing, so the listener
    /// table need not be read at all (the default configuration: zero periodic work).
    /// </summary>
    public bool NothingToCheck => Mode == LoopbackMode.Strict && AllowedPorts.Count == 0 && AllowedPrograms.Count == 0;

    public TimeSpan EffectiveRefreshInterval =>
        RefreshInterval < TimeSpan.FromSeconds(1) ? TimeSpan.FromSeconds(1)
        : RefreshInterval > TimeSpan.FromSeconds(60) ? TimeSpan.FromSeconds(60)
        : RefreshInterval;
}

/// <summary>One TCP listening socket, from the system listener table.</summary>
/// <param name="ImagePath">Full image path; null when the process could not be queried.</param>
/// <param name="StartTimeUtc">Process creation time; with the PID it identifies the process.</param>
public sealed record ListenerInfo(IPAddress Address, ushort Port, int Pid, string? ImagePath, DateTime? StartTimeUtc)
{
    /// <summary>True if a connection to 127.0.0.1 or ::1 on <see cref="Port"/> can land on this socket.</summary>
    public bool AcceptsLoopback =>
        Address.Equals(IPAddress.Loopback) || Address.Equals(IPAddress.Any)
        || Address.Equals(IPAddress.IPv6Loopback) || Address.Equals(IPAddress.IPv6Any);
}

public enum ListenerClass
{
    /// <summary>An ordinary program (IDE, MCP server, database, ...).</summary>
    Ordinary,

    /// <summary>A general-purpose runtime (node, python, ...): could be anything.</summary>
    GenericRuntime,

    /// <summary>A proxy core, tunnel, reverse proxy or port forwarder.</summary>
    Forwarder,

    /// <summary>The process could not be identified.</summary>
    Unknown,
}

public enum PortVerdict
{
    Permit,
    Block,
}

/// <summary>The decision for one port, with the reason shown in status and logs.</summary>
public sealed record PortDecision(ushort Port, PortVerdict Verdict, string Reason, IReadOnlyList<ListenerInfo> Listeners);
