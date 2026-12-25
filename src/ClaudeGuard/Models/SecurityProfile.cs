namespace ClaudeGuard.Models;

/// <summary>
/// A named, user-editable set of policy toggles deciding which health-check failures
/// actually block Claude. Health information (what CheckHealthAsync measured) is
/// always fully collected and reported regardless of these flags - only the BLOCKING
/// decision is gated by them. See VpnDetectionService.EvaluatePolicy.
/// </summary>
public sealed class SecurityProfile
{
    public string Name { get; set; } = "Default";

    /// <summary>Adapter Found / Adapter Up / IPv4 Address / Gateway.</summary>
    public bool RequireVpnAdapter { get; set; } = true;

    /// <summary>Internet connectivity probe succeeds via the VPN adapter.</summary>
    public bool RequireVpnTunnel { get; set; } = true;

    /// <summary>The OS default route goes through the VPN adapter.</summary>
    public bool RequireVpnRoute { get; set; } = true;

    /// <summary>
    /// Distinct toggle from RequireVpnRoute for split-tunnel setups where only
    /// Claude's own traffic is meant to go through the VPN (enforced by the firewall
    /// allow/deny rules) rather than the machine's entire default route - currently
    /// evaluated against the same Default Route measurement as RequireVpnRoute, since
    /// that is the only route-awareness this build has, but kept as its own flag so a
    /// split-tunnel profile can disable "whole-machine route through VPN" while still
    /// requiring "Claude's route is confined" once per-process routing is available.
    /// </summary>
    public bool RequireClaudeTrafficThroughVpn { get; set; } = true;

    public bool RequireDnsProtection { get; set; } = true;

    public bool RequireIPv6Protection { get; set; } = true;

    /// <summary>Block only when the public IP resolves specifically to a blocked country (e.g. Iran).</summary>
    public bool BlockOnIranGeoIp { get; set; } = true;

    /// <summary>Block when the observed public egress IP changes between evaluations.</summary>
    public bool BlockOnPublicIpChange { get; set; }

    /// <summary>Block when every configured GeoIP provider is unreachable (country truly unknown).</summary>
    public bool BlockOnGeoIpFailure { get; set; } = true;

    /// <summary>Matches the security level ClaudeGuard enforced before this policy system existed.</summary>
    public static SecurityProfile CreateDefault() => new() { Name = "Default" };

    /// <summary>
    /// Split-tunnel-friendly: only Claude's traffic needs to be confined to the VPN:
    /// the machine's public IP legitimately reflects the local ISP/country, so the
    /// country/GeoIP-outage checks are informational only, not blocking.
    /// </summary>
    public static SecurityProfile CreateCompanyVpn() => new()
    {
        Name = "Company VPN",
        RequireVpnAdapter = true,
        RequireVpnTunnel = true,
        RequireVpnRoute = true,
        RequireClaudeTrafficThroughVpn = true,
        RequireDnsProtection = true,
        RequireIPv6Protection = true,
        BlockOnIranGeoIp = false,
        BlockOnPublicIpChange = false,
        BlockOnGeoIpFailure = false
    };

    /// <summary>Full-tunnel personal VPN: also enforces the country/IP-stability checks.</summary>
    public static SecurityProfile CreatePersonalVpn() => new()
    {
        Name = "Personal VPN",
        RequireVpnAdapter = true,
        RequireVpnTunnel = true,
        RequireVpnRoute = true,
        RequireClaudeTrafficThroughVpn = true,
        RequireDnsProtection = true,
        RequireIPv6Protection = true,
        BlockOnIranGeoIp = true,
        BlockOnPublicIpChange = false,
        BlockOnGeoIpFailure = true
    };
}
