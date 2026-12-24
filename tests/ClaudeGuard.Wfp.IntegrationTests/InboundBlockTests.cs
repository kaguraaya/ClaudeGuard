using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using Xunit;

namespace ClaudeGuard.Wfp.IntegrationTests;

/// <summary>
/// D-026: inbound Block at ALE_AUTH_RECV_ACCEPT with a loopback-only Permit, against the
/// real BFE. The protected probe listens; this (unprotected) test process connects.
/// <para>
/// Not covered here: a connection from another machine. On one machine every connection
/// to the machine's own addresses carries WFP's IS_LOOPBACK flag, so the test proves the
/// inbound Block bites by removing the loopback Permit, and that the Permit lets loopback
/// through. Whether a real remote peer is refused needs a second host (VM, D-026).
/// </para>
/// </summary>
[Collection(WfpCollection.Name)]
public sealed class InboundBlockTests : IDisposable
{
    private static readonly WfpPolicyKeys Keys = new(
        new Guid("d1f0a6c2-58e3-4b7a-a1c4-9e2b7f3d6a50"),
        new Guid("d1f0a6c2-58e3-4b7a-a1c4-9e2b7f3d6a51"),
        "ClaudeGuard inbound test");

    private readonly string[] _apps = [Environment2.ProbePath];
    private readonly WfpEnforcement? _enforcement;
    private readonly List<Process> _listeners = [];

    public InboundBlockTests()
    {
        Environment2.RequireWfp();
        using (var cleanup = WfpEngine.Open("ClaudeGuard inbound test cleanup", dynamic: false))
        {
            AppEgressPolicy.RemoveAll(cleanup, Keys);
        }

        _enforcement = WfpEnforcement.Open(Keys);
        _enforcement.BlockInbound = true;
    }

    private WfpEnforcement E => _enforcement!;

    public void Dispose()
    {
        foreach (var p in _listeners)
        {
            if (!p.HasExited)
            {
                p.Kill();
            }

            p.Dispose();
        }

        if (_enforcement is null)
        {
            return;
        }

        _enforcement.Uninstall();
        _enforcement.Dispose();
    }

    [Fact]
    public void BlockInbound_AddsBlockAndLoopbackPermit_StateIsClean()
    {
        var state = E.EnsureLocked(_apps);
        Environment2.Observe(nameof(BlockInbound_AddsBlockAndLoopbackPermit_StateIsClean), "state", state);
        Assert.Empty(state.Problems);
        Assert.True(state.AllAppsBlocked);
        Assert.True(state.Apps[0].InboundBlocked);
        Assert.Empty(state.UnexpectedFilters);

        using var engine = WfpEngine.Open("check", dynamic: false);
        var filters = AppEgressPolicy.QueryFilters(engine, Keys);
        Assert.Equal(6, filters.Count); // outbound v4/v6 + inbound block v4/v6 + loopback permit v4/v6
        Assert.All(filters, f => Assert.True(f.IsPersistent));
        Assert.Equal(2, filters.Count(f => f.Layer.IsInbound() && f.Action == WfpAction.Permit));
    }

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("::1")]
    public void LoopbackInbound_StillAccepted(string address)
    {
        E.EnsureLocked(_apps);
        var port = Listen(IPAddress.Parse(address));
        Assert.True(Connect(IPAddress.Parse(address), port), $"loopback connection to the protected app refused ({address})");
    }

    [Theory]
    [InlineData("127.0.0.1", WfpLayer.AleAuthRecvAcceptV4)]
    [InlineData("::1", WfpLayer.AleAuthRecvAcceptV6)]
    public void InboundBlock_Bites_WithoutTheLoopbackPermit_AndEnsureLockedRepairs(string address, WfpLayer layer)
    {
        E.EnsureLocked(_apps);
        var ip = IPAddress.Parse(address);
        var port = Listen(ip);
        using (var engine = WfpEngine.Open("tamper", dynamic: false))
        {
            Assert.True(engine.DeleteFilter(AppEgressPolicy.InboundLoopbackPermitKey(Keys, _apps[0], layer)));
        }

        Assert.False(Connect(ip, port), "inbound Block did not refuse the connection");
        var broken = E.QueryState(_apps);
        Environment2.Observe(nameof(InboundBlock_Bites_WithoutTheLoopbackPermit_AndEnsureLockedRepairs), "problems", broken.Problems);
        Assert.False(broken.Apps[0].InboundBlocked);
        Assert.False(broken.AllAppsBlocked);

        var repaired = E.EnsureLocked(_apps);
        Assert.Empty(repaired.Problems);
        Assert.True(Connect(ip, port), "loopback still refused after repair");
    }

    [Fact]
    public void TurningItOff_RemovesTheInboundFilters()
    {
        E.EnsureLocked(_apps);
        E.BlockInbound = false;
        var state = E.EnsureLocked(_apps);
        Assert.Empty(state.Problems);
        Assert.Null(state.Apps[0].InboundBlocked);
        using var engine = WfpEngine.Open("check", dynamic: false);
        Assert.Equal(2, AppEgressPolicy.QueryFilters(engine, Keys).Count);
    }

    [Fact]
    public void InboundBlock_SurvivesTheEnforcementSession()
    {
        using (var other = WfpEnforcement.Open(Keys))
        {
            other.BlockInbound = true;
            other.EnsureLocked(_apps);
        } // what a service stop does: the static session ends

        using var engine = WfpEngine.Open("check", dynamic: false);
        var inbound = AppEgressPolicy.QueryFilters(engine, Keys).Where(f => f.Layer.IsInbound()).ToList();
        Assert.Equal(4, inbound.Count);
    }

    private int Listen(IPAddress address)
    {
        var psi = new ProcessStartInfo(Environment2.ProbePath) { RedirectStandardOutput = true, UseShellExecute = false };
        psi.ArgumentList.Add("listen");
        psi.ArgumentList.Add(address.ToString());
        psi.ArgumentList.Add("0");
        var p = Process.Start(psi)!;
        _listeners.Add(p);
        var line = p.StandardOutput.ReadLine() ?? throw new InvalidOperationException("listener printed nothing");
        return Environment2.ParsePort(line);
    }

    private static bool Connect(IPAddress address, int port)
    {
        using var client = new TcpClient(address.AddressFamily);
        try
        {
            return client.ConnectAsync(address, port).Wait(3000) && client.Connected;
        }
        catch (AggregateException)
        {
            return false;
        }
    }
}
