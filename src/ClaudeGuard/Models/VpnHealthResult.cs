using System.Net.NetworkInformation;

namespace ClaudeGuard.Models;

/// <summary>
/// One named step of the health evaluation (e.g. "Adapter Found", "Default Route",
/// "Country") with its own pass/fail outcome and the concrete values that were
/// checked, so the full decision chain can be logged clearly instead of just the
/// final healthy/unhealthy verdict.
/// </summary>
public sealed record HealthCheckStep(string Name, bool Passed, string Detail);

public sealed class VpnHealthResult
{
    public bool Healthy { get; init; }

    public NetworkInterface? Adapter { get; init; }

    public List<string> FailureReasons { get; init; } = new();

    public List<string> VpnDnsServers { get; init; } = new();

    /// <summary>Every check step evaluated, in order, up to and including the one that failed (if any).</summary>
    public List<HealthCheckStep> Steps { get; init; } = new();

    public static VpnHealthResult Unhealthy(string reason, NetworkInterface? adapter = null, List<HealthCheckStep>? steps = null) => new()
    {
        Healthy = false,
        Adapter = adapter,
        FailureReasons = new List<string> { reason },
        Steps = steps ?? new List<HealthCheckStep>()
    };

    public static VpnHealthResult Success(NetworkInterface adapter, List<string> vpnDnsServers, List<HealthCheckStep>? steps = null) => new()
    {
        Healthy = true,
        Adapter = adapter,
        VpnDnsServers = vpnDnsServers,
        Steps = steps ?? new List<HealthCheckStep>()
    };
}
