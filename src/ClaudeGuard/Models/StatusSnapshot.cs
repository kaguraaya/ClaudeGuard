namespace ClaudeGuard.Models;

/// <summary>
/// Written by the service to `%ProgramData%\ClaudeGuard\status.json` after every
/// health evaluation. This is the entire IPC contract between the Windows Service and
/// the Tray app - the Tray only ever reads this file (plus the log file, plus
/// Windows's own ServiceController for process-level service status); it never
/// computes health/lockdown state itself.
/// </summary>
public sealed class StatusSnapshot
{
    public DateTime LastCheckUtc { get; set; }

    public bool VpnHealthy { get; set; }

    public string? VpnAdapterName { get; set; }

    public string? VpnAdapterDescription { get; set; }

    public IReadOnlyList<string> FailureReasons { get; set; } = Array.Empty<string>();

    public bool DnsLockedDown { get; set; }

    public bool IPv6Locked { get; set; }

    public bool FirewallLockedDown { get; set; }

    public bool ClaudeRunning { get; set; }

    public string? PublicIp { get; set; }

    public string? CountryCode { get; set; }
}
