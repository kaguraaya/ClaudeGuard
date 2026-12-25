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

    [InlineData("Observing")]
    [Theory]
    public void ObserveMode_IsShownAsNotProtected_WithWhatWouldHappen(string state)
    {
        var response = Response(state);
        // Without the observe details the state cannot be shown truthfully: a fault.
        Assert.Equal(TrayState.Fault, ControlStatusMapper.Map(response).State);

        response["status"]!["observe"] = new JsonObject
        {
            ["untilUtc"] = "2026-12-24T20:00:00Z", ["wouldPermit"] = false, ["wouldUse"] = new JsonArray(), ["wouldBlockCause"] = "direct-routing",
        };
        var view = ControlStatusMapper.Map(response);
        Assert.Equal(TrayState.Observing, view.State);
        Assert.False(view.Snapshot!.VpnHealthy);
        Assert.Equal(new DateTime(2026, 12, 24, 20, 0, 0, DateTimeKind.Utc), view.Details!.ObserveUntilUtc);
        Assert.Equal("Would block: the proxy routes DIRECT", view.Details.ObserveSummary);
        Assert.Contains("NOT protected", TrayIconFactory.Tooltip(TrayState.Observing), StringComparison.Ordinal);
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

    [Fact]
    public void Settings_AreMapped_AndAnUnchosenNetworkFormIsSeen()
    {
        var r = Response("Blocked");
        r["status"]!["settings"] = new JsonObject
        {
            ["require"] = "Tun",
            ["clients"] = new JsonArray("V2rayN"),
            ["ruleCheck"] = "Warn",
            ["blockInbound"] = true,
            ["customCore"] = new JsonObject { ["name"] = "M", ["executable"] = @"C:\c\m.exe", ["controller"] = "pipe:m", ["proxyPorts"] = new JsonArray(7890) },
            ["heartbeatMinutes"] = 15,
            ["chosen"] = new JsonArray("clients"),
        };
        var s = ControlStatusMapper.Map(r).Settings!;
        Assert.Equal("Tun", s.Require);
        Assert.Equal(["V2rayN"], s.Clients);
        Assert.True(s.BlockInbound);
        Assert.Equal("7890", s.CorePorts);
        Assert.True(s.NetworkFormUnchosen);
        Assert.Null(ControlStatusMapper.Map(Response("Blocked")).Settings); // an older service
    }
}
