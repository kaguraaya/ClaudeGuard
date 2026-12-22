using ClaudeGuard.Tray.Services;
using Xunit;

namespace ClaudeGuard.Tray.Tests;

public class AdapterAutoDetectorTests
{
    [Theory]
    [InlineData("Fortinet SSL VPN Virtual Ethernet Adapter", "")]
    [InlineData("", "WireGuard Tunnel")]
    [InlineData("Cisco AnyConnect Secure Mobility Client Virtual Adapter", "")]
    [InlineData("", "Tailscale")]
    [InlineData("Palo Alto Networks GlobalProtect Virtual Adapter", "")]
    public void DetectVendor_MatchesKnownVendorKeyword(string description, string friendlyName)
    {
        var result = AdapterAutoDetector.DetectVendor(description, friendlyName);
        Assert.NotNull(result);
    }

    [Theory]
    [InlineData("Intel(R) Wi-Fi 6 AX201", "Wi-Fi")]
    [InlineData("Realtek PCIe GbE Family Controller", "Ethernet")]
    public void DetectVendor_UnrelatedAdapters_DoNotMatch(string description, string friendlyName)
    {
        var result = AdapterAutoDetector.DetectVendor(description, friendlyName);
        Assert.Null(result);
    }
}
