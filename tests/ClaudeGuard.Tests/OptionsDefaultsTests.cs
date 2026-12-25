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
    public void PathSource_DefaultsToAdapters_TtlFiveSeconds()
    {
        // D-038: adapter evidence by default; TTL stays 5 s until the v0.3 resource measurement.
        var path = new ClaudeGuard.Protection.PathVerificationOptions();
        Assert.Equal("Adapters", path.Source);
        Assert.True(path.UsesAdapters);
        Assert.Equal(5, path.EvidenceTtlSeconds);

        // The shipped configuration says the same.
        var shipped = Path.Combine(AppContext.BaseDirectory, "appsettings.json");
        Assert.True(File.Exists(shipped), shipped);
        using var doc = System.Text.Json.JsonDocument.Parse(File.ReadAllText(shipped), new System.Text.Json.JsonDocumentOptions { CommentHandling = System.Text.Json.JsonCommentHandling.Skip });
        Assert.Equal("Adapters", doc.RootElement.GetProperty("Protection").GetProperty("Path").GetProperty("Source").GetString());
        Assert.Equal(5, doc.RootElement.GetProperty("Protection").GetProperty("Path").GetProperty("EvidenceTtlSeconds").GetInt32());
    }

    [Fact]
    public void RuleCheck_IsOffInTheShippedConfiguration()
    {
        var shipped = Path.Combine(AppContext.BaseDirectory, "appsettings.json");
        using var doc = System.Text.Json.JsonDocument.Parse(File.ReadAllText(shipped), new System.Text.Json.JsonDocumentOptions { CommentHandling = System.Text.Json.JsonCommentHandling.Skip });
        Assert.Equal("Off", doc.RootElement.GetProperty("Protection").GetProperty("Path").GetProperty("RuleCheck").GetString());
    }

    [Fact]
    public void NetworkPolicy_DefaultsToAnyVerifiedPath_InCodeAndShippedConfiguration()
    {
        var code = new ClaudeGuard.Protection.PathVerificationOptions();
        Assert.Equal("Any", code.Require);
        Assert.Empty(code.Clients);
        var shipped = Path.Combine(AppContext.BaseDirectory, "appsettings.json");
        using var doc = System.Text.Json.JsonDocument.Parse(File.ReadAllText(shipped), new System.Text.Json.JsonDocumentOptions { CommentHandling = System.Text.Json.JsonCommentHandling.Skip });
        var path = doc.RootElement.GetProperty("Protection").GetProperty("Path");
        Assert.Equal("Any", path.GetProperty("Require").GetString());
        Assert.Equal(0, path.GetProperty("Clients").GetArrayLength());
    }

    [Fact]
    public void ControlPipe_IsOnInCodeAndShippedConfiguration()
    {
        Assert.True(new ClaudeGuard.Protection.ProtectionOptions().ControlPipe);
        var shipped = Path.Combine(AppContext.BaseDirectory, "appsettings.json");
        using var doc = System.Text.Json.JsonDocument.Parse(File.ReadAllText(shipped), new System.Text.Json.JsonDocumentOptions { CommentHandling = System.Text.Json.JsonCommentHandling.Skip });
        Assert.True(doc.RootElement.GetProperty("Protection").GetProperty("ControlPipe").GetBoolean());
    }

    [Fact]
    public void InboundBlock_IsOffUntilListenersAreInventoried()
    {
        Assert.False(new ClaudeGuard.Protection.ProtectionOptions().BlockInbound);
        var shipped = Path.Combine(AppContext.BaseDirectory, "appsettings.json");
        using var doc = System.Text.Json.JsonDocument.Parse(File.ReadAllText(shipped), new System.Text.Json.JsonDocumentOptions { CommentHandling = System.Text.Json.JsonCommentHandling.Skip });
        Assert.False(doc.RootElement.GetProperty("Protection").GetProperty("BlockInbound").GetBoolean());
    }

    [Fact]
    public void ClaudeDiscovery_OnByDefault_IdeExtensionsExcluded()
    {
        var d = new ClaudeGuard.Protection.ProtectionOptions().Discovery;
        Assert.True(d.Enabled);
        Assert.False(d.IncludeIdeExtensions);

        var shipped = Path.Combine(AppContext.BaseDirectory, "appsettings.json");
        using var doc = System.Text.Json.JsonDocument.Parse(File.ReadAllText(shipped), new System.Text.Json.JsonDocumentOptions { CommentHandling = System.Text.Json.JsonCommentHandling.Skip });
        var discovery = doc.RootElement.GetProperty("Protection").GetProperty("Discovery");
        Assert.True(discovery.GetProperty("Enabled").GetBoolean());
        Assert.False(discovery.GetProperty("IncludeIdeExtensions").GetBoolean());
    }
}
