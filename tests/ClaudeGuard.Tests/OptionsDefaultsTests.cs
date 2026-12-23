using ClaudeGuard.Options;
using Xunit;

namespace ClaudeGuard.Tests;

/// <summary>
/// Pins the safe-by-default configuration values so a future edit cannot silently
/// weaken the kill switch's out-of-the-box posture (e.g. removing Iran from the
/// blocked-country default, or defaulting DNS to something other than loopback).
/// </summary>
public class OptionsDefaultsTests
{
    [Fact]
    public void VpnOptions_DefaultsFailClosedFriendly()
    {
        var options = new VpnOptions();

        Assert.Contains("IR", options.BlockedCountryCodes);
        Assert.True(options.GeoIpProviders.Count > 1, "Should have more than one GeoIP provider so a single outage doesn't block health checks");
        Assert.True(options.PublicIpProviders.Count > 1);
        Assert.True(options.WatchdogIntervalSeconds > 0);
    }

    [Fact]
    public void DnsGuardOptions_DefaultKillSwitchIsLoopback()
    {
        var options = new DnsGuardOptions();

        Assert.Single(options.KillSwitchDns);
        Assert.Equal("127.0.0.1", options.KillSwitchDns[0]);
    }

    [Fact]
    public void ClaudeOptions_DefaultAutoRestartEnabled()
    {
        var options = new ClaudeOptions();

        Assert.True(options.AutoRestart);
        Assert.Contains("Claude", options.ProcessNames);
    }

    [Fact]
    public void ClaudeOptions_KillProcessOnBreachDefaultsTrue()
    {
        // Killing the Claude process tree when the VPN becomes unhealthy is the
        // historical, fail-closed default - the opt-out (block-only mode) must never
        // become the shipped default.
        var options = new ClaudeOptions();

        Assert.True(options.KillProcessOnBreach);
    }

    [Fact]
    public void VpnOptions_VpnClientExecutables_DefaultsEmpty()
    {
        // No vendor should be assumed out of the box - appsettings.json ships an
        // example (Fortinet), but the code default must not silently bake in any
        // particular VPN vendor's executable names.
        var options = new VpnOptions();

        Assert.Empty(options.VpnClientExecutables);
    }

    [Fact]
    public void PathSource_DefaultsToConfigured_AdapterEvidenceIsOptIn()
    {
        var path = new ClaudeGuard.Protection.PathVerificationOptions();
        Assert.Equal("Configured", path.Source);
        Assert.False(path.UsesAdapters);
        Assert.Equal(5, path.EvidenceTtlSeconds);

        // The shipped configuration keeps it that way.
        var shipped = Path.Combine(AppContext.BaseDirectory, "appsettings.json");
        Assert.True(File.Exists(shipped), shipped);
        using var doc = System.Text.Json.JsonDocument.Parse(File.ReadAllText(shipped), new System.Text.Json.JsonDocumentOptions { CommentHandling = System.Text.Json.JsonCommentHandling.Skip });
        Assert.Equal("Configured", doc.RootElement.GetProperty("Protection").GetProperty("Path").GetProperty("Source").GetString());
    }

    [Fact]
    public void ClaudeDiscovery_IsOptIn_IdeExtensionsExcluded()
    {
        var d = new ClaudeGuard.Protection.ProtectionOptions().Discovery;
        Assert.False(d.Enabled);
        Assert.False(d.IncludeIdeExtensions);

        var shipped = Path.Combine(AppContext.BaseDirectory, "appsettings.json");
        using var doc = System.Text.Json.JsonDocument.Parse(File.ReadAllText(shipped), new System.Text.Json.JsonDocumentOptions { CommentHandling = System.Text.Json.JsonCommentHandling.Skip });
        var discovery = doc.RootElement.GetProperty("Protection").GetProperty("Discovery");
        Assert.False(discovery.GetProperty("Enabled").GetBoolean());
        Assert.False(discovery.GetProperty("IncludeIdeExtensions").GetBoolean());
    }
}
