using ClaudeGuard.Models;
using Xunit;

namespace ClaudeGuard.Tests;

public class VpnHealthResultTests
{
    [Fact]
    public void Unhealthy_SetsHealthyFalse_AndCarriesReason()
    {
        var result = VpnHealthResult.Unhealthy("adapter down");

        Assert.False(result.Healthy);
        Assert.Null(result.Adapter);
        Assert.Contains("adapter down", result.FailureReasons);
    }

    [Fact]
    public void Success_SetsHealthyTrue_AndCarriesDnsServers()
    {
        var dnsServers = new List<string> { "10.0.0.1" };

        // Success() requires a real NetworkInterface; use the loopback interface (always
        // present) purely as a non-null placeholder to exercise the DTO's own logic.
        var loopback = System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces()
            .First(n => n.NetworkInterfaceType == System.Net.NetworkInformation.NetworkInterfaceType.Loopback);

        var result = VpnHealthResult.Success(loopback, dnsServers);

        Assert.True(result.Healthy);
        Assert.Empty(result.FailureReasons);
        Assert.Equal(dnsServers, result.VpnDnsServers);
    }
}
