using System.Text.Json.Nodes;
using ClaudeGuard.Tray.Models;
using ClaudeGuard.Tray.Services;
using Xunit;

namespace ClaudeGuard.Tray.Tests;

public class ControlStatusMapperTests
{
    private static JsonObject Response(string state, string? ruleCheck = "Off") => new()
    {
        ["ok"] = true,
        ["ruleCheck"] = ruleCheck,
        ["status"] = new JsonObject
        {
            ["utc"] = "2026-12-24T18:00:00Z",
            ["state"] = state,
            ["reason"] = "verified path permitted",
            ["evidence"] = new JsonObject { ["paths"] = new JsonArray("TUN 'Meta' (if 12)") },
            ["enforcement"] = new JsonObject { ["allAppsBlocked"] = true },
            ["problems"] = new JsonArray("p1"),
        },
    };

    [Theory]
    [InlineData("PathPermitted", TrayState.Protected)]
    [InlineData("Blocked", TrayState.LockdownActive)]
    [InlineData("Starting", TrayState.Connecting)]
    [InlineData("Fault", TrayState.Fault)]
    [InlineData("SomethingNew", TrayState.Fault)]
    public void States_Map_UnknownIsAFault_NeverProtected(string state, TrayState expected)
    {
        var view = ControlStatusMapper.Map(Response(state));
        Assert.Equal(expected, view.State);
        Assert.Equal(expected == TrayState.Protected, view.Snapshot!.VpnHealthy);
        Assert.True(view.Snapshot.FirewallLockedDown);
        Assert.Equal(["verified path permitted", "p1"], view.Snapshot.FailureReasons);
        Assert.Equal("TUN 'Meta' (if 12)", view.Snapshot.VpnAdapterName);
        Assert.Equal("Off", view.RuleCheck);
    }

    [Fact]
    public void NoStatusYet_IsConnecting()
    {
        var view = ControlStatusMapper.Map(new JsonObject { ["ok"] = true, ["status"] = null, ["ruleCheck"] = "Block" });
        Assert.Equal(TrayState.Connecting, view.State);
        Assert.Equal("Block", view.RuleCheck);
    }

    [Fact]
    public void RefusedOrMalformed_IsAFault()
    {
        Assert.Equal(TrayState.Fault, ControlStatusMapper.Map(new JsonObject { ["ok"] = false, ["error"] = "denied" }).State);
        Assert.Equal(TrayState.Fault, ControlStatusMapper.Map([]).State);
        Assert.Equal(TrayState.Fault, ControlStatusMapper.Map(new JsonObject { ["ok"] = "true", ["status"] = new JsonObject { ["state"] = "PathPermitted" } }).State);
        var noState = ControlStatusMapper.Map(new JsonObject { ["ok"] = true, ["status"] = new JsonObject() });
        Assert.Equal(TrayState.Fault, noState.State);
        Assert.False(noState.Snapshot!.VpnHealthy);
    }
}
