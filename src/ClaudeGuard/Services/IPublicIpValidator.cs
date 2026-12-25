using System.Net;

namespace ClaudeGuard.Services;

/// <summary>
/// <paramref name="Ok"/> is the pre-policy-system verdict (kept for the "All GeoIP
/// providers failing closed" behavior existing callers still rely on). The policy
/// engine (VpnDetectionService.EvaluatePolicy) instead inspects
/// <paramref name="CountryBlocked"/> and <paramref name="ProvidersUnreachable"/>
/// individually so "public IP is in a blocked country" and "GeoIP providers are
/// unreachable" can be enabled/disabled as separate rules.
/// </summary>
public sealed record PublicIpCheckResult(
    bool Ok,
    string? PublicIp,
    string? CountryCode,
    string? Reason,
    bool CountryBlocked = false,
    bool ProvidersUnreachable = false,
    bool IpChanged = false);

public interface IPublicIpValidator
{
    /// <summary>
    /// Determines the current public egress IP and its country, trying multiple
    /// providers (falling through on failure/timeout) and caching the result for a
    /// short, configurable window so the 10s watchdog doesn't hammer external services.
    /// Failing every provider is treated as a failed (fail-closed) check.
    /// </summary>
    /// <param name="sourceAddress">
    /// When provided (the resolved VPN adapter's own local IPv4 address), every
    /// outbound request this check makes is socket-bound to originate from that
    /// address, forcing it out through the VPN adapter specifically. This matters on
    /// multi-adapter machines (VPN + Hyper-V/WSL/Docker/etc. virtual adapters):
    /// confirming the VPN adapter owns the interface for the generic 0.0.0.0 default
    /// route does not guarantee every individual destination IP routes the same way -
    /// a more specific route to one of these provider IPs could still egress via a
    /// different adapter, silently measuring the wrong network path and reporting
    /// that adapter's real IP/country instead of the VPN's. Pass null to check via
    /// whatever the OS's ambient routing picks (e.g. when no adapter is confirmed yet).
    /// </param>
    Task<PublicIpCheckResult> CheckAsync(IPAddress? sourceAddress, CancellationToken cancellationToken);
}
