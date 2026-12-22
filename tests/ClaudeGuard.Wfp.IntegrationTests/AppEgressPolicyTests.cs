using System.Diagnostics;
using System.Net;
using Xunit;

namespace ClaudeGuard.Wfp.IntegrationTests;

/// <summary>
/// v0.1 M1 prototype checks for the "persistent block + dynamic permit" design, run
/// against the real Base Filtering Engine with real connections. All tests live in this
/// one class on purpose: xUnit runs the tests of a class one after another, and they
/// share the machine-wide filter table.
/// </summary>
public sealed class AppEgressPolicyTests : IDisposable
{
    private readonly WfpPolicyKeys _keys = WfpPolicyKeys.Test;
    private readonly WfpEngine? _engine;
    private readonly string _probe = Environment2.ProbePath;

    public AppEgressPolicyTests()
    {
        Environment2.RequireWfp();
        _engine = WfpEngine.Open("ClaudeGuard integration tests", dynamic: false);

        // Start from a clean slate even if an earlier run crashed mid-test.
        AppEgressPolicy.RemoveAll(_engine, _keys);
        AppEgressPolicy.EnsureBaseObjects(_engine, _keys);
    }

    private WfpEngine Engine => _engine!;

    public void Dispose()
    {
        if (_engine is null)
        {
            return;
        }

        AppEgressPolicy.RemoveAll(_engine, _keys);
        _engine.Dispose();
    }

    public static TheoryData<string> Loopbacks => new() { "127.0.0.1", "::1" };

    [Theory]
    [MemberData(nameof(Loopbacks))]
    public void Control_ProbeConnectsWhenNoPolicyApplies(string address)
    {
        using var echo = new EchoServer(IPAddress.Parse(address));
        var r = Environment2.Tcp(echo.EndPoint);
        Assert.True(r.Ok, $"control connection failed: {r.SocketError}");
    }

    [Theory]
    [MemberData(nameof(Loopbacks))]
    public void Block_StopsTcpConnect(string address)
    {
        using var echo = new EchoServer(IPAddress.Parse(address));
        var sw = Stopwatch.StartNew();
        Assert.Equal(2, AppEgressPolicy.EnsureAppBlocked(Engine, _keys, _probe));
        Environment2.Observe(nameof(Block_StopsTcpConnect), "ensureAppBlockedMs", sw.ElapsedMilliseconds);

        var r = Environment2.Tcp(echo.EndPoint);
        Environment2.Observe(nameof(Block_StopsTcpConnect), $"blockedConnect[{address}]", r);
        Assert.False(r.Ok);
    }

    [Fact]
    public void Block_IsPersistentHardAndIdempotent()
    {
        AppEgressPolicy.EnsureAppBlocked(Engine, _keys, _probe);
        Assert.Equal(0, AppEgressPolicy.EnsureAppBlocked(Engine, _keys, _probe));

        var filters = AppEgressPolicy.QueryFilters(Engine, _keys);
        Environment2.Observe(nameof(Block_IsPersistentHardAndIdempotent), "filters", filters);
        Assert.Equal(2, filters.Count);
        Assert.All(filters, f =>
        {
            Assert.Equal(WfpAction.Block, f.Action);
            Assert.True(f.IsPersistent);
            Assert.Equal(_keys.Sublayer, f.Sublayer);
        });
        Assert.Contains(filters, f => f.Key == AppEgressPolicy.BlockFilterKey(_keys, _probe, WfpLayer.AleAuthConnectV4));
        Assert.Contains(filters, f => f.Key == AppEgressPolicy.BlockFilterKey(_keys, _probe, WfpLayer.AleAuthConnectV6));
    }

    [Fact]
    public void Block_StopsUdp()
    {
        using var echo = new UdpEchoServer(IPAddress.Loopback);
        var before = Environment2.RunProbe("udp", "127.0.0.1", echo.Port.ToString(), "1500");
        Assert.True(before.Ok, $"UDP control failed: {before.SocketError}");

        AppEgressPolicy.EnsureAppBlocked(Engine, _keys, _probe);
        var after = Environment2.RunProbe("udp", "127.0.0.1", echo.Port.ToString(), "1500");
        Environment2.Observe(nameof(Block_StopsUdp), "blockedUdp", after);
        Assert.False(after.Ok);
    }

    [Theory]
    [MemberData(nameof(Loopbacks))]
    public void LoopbackProxyPermit_AllowsOnlyThatPort(string address)
    {
        using var proxy = new EchoServer(IPAddress.Parse(address));
        using var other = new EchoServer(IPAddress.Parse(address));
        AppEgressPolicy.EnsureAppBlocked(Engine, _keys, _probe);

        using var dynamicEngine = WfpEngine.Open("ClaudeGuard integration tests (permits)", dynamic: true);
        var sw = Stopwatch.StartNew();
        AppEgressPolicy.PermitLoopbackProxy(dynamicEngine, _keys, _probe, (ushort)proxy.EndPoint.Port);
        Environment2.Observe(nameof(LoopbackProxyPermit_AllowsOnlyThatPort), "permitLoopbackMs", sw.ElapsedMilliseconds);

        var toProxy = Environment2.Tcp(proxy.EndPoint);
        var toOther = Environment2.Tcp(other.EndPoint);
        Environment2.Observe(nameof(LoopbackProxyPermit_AllowsOnlyThatPort), $"toProxy[{address}]", toProxy);
        Environment2.Observe(nameof(LoopbackProxyPermit_AllowsOnlyThatPort), $"toOther[{address}]", toOther);
        Assert.True(toProxy.Ok, $"permitted port refused: {toProxy.SocketError}");
        Assert.False(toOther.Ok);
    }

    [Fact]
    public void Permit_VanishesWhenDynamicSessionCloses()
    {
        using var proxy = new EchoServer(IPAddress.Loopback);
        AppEgressPolicy.EnsureAppBlocked(Engine, _keys, _probe);

        using (var dynamicEngine = WfpEngine.Open("ClaudeGuard integration tests (permits)", dynamic: true))
        {
            AppEgressPolicy.PermitLoopbackProxy(dynamicEngine, _keys, _probe, (ushort)proxy.EndPoint.Port);
            Assert.True(Environment2.Tcp(proxy.EndPoint).Ok);
            Assert.Equal(4, AppEgressPolicy.QueryFilters(Engine, _keys).Count);
        }

        Assert.False(Environment2.Tcp(proxy.EndPoint).Ok);
        var remaining = AppEgressPolicy.QueryFilters(Engine, _keys);
        Assert.Equal(2, remaining.Count);
        Assert.All(remaining, f => Assert.Equal(WfpAction.Block, f.Action));
    }

    [Fact]
    public void Permit_VanishesWhenOwningProcessIsKilled_BlockStays()
    {
        using var proxy = new EchoServer(IPAddress.Loopback);
        AppEgressPolicy.EnsureAppBlocked(Engine, _keys, _probe);

        using var holder = new PermitHolder(_keys, _probe, proxy.EndPoint.Port);
        Assert.True(Environment2.Tcp(proxy.EndPoint).Ok, "permit from holder process did not apply");

        var sw = Stopwatch.StartNew();
        holder.Kill();

        // BFE removes a dead client's dynamic session when its RPC connection runs down.
        var filters = AppEgressPolicy.QueryFilters(Engine, _keys);
        while (filters.Count > 2 && sw.ElapsedMilliseconds < 10_000)
        {
            Thread.Sleep(50);
            filters = AppEgressPolicy.QueryFilters(Engine, _keys);
        }

        Environment2.Observe(nameof(Permit_VanishesWhenOwningProcessIsKilled_BlockStays), "permitGoneAfterKillMs", sw.ElapsedMilliseconds);
        Assert.Equal(2, filters.Count);
        Assert.All(filters, f => Assert.Equal(WfpAction.Block, f.Action));
        Assert.False(Environment2.Tcp(proxy.EndPoint).Ok);
    }

    [Fact]
    public void ExistingConnection_IsCutWhenPermitIsRemoved()
    {
        using var proxy = new EchoServer(IPAddress.Loopback);
        AppEgressPolicy.EnsureAppBlocked(Engine, _keys, _probe);

        using var dynamicEngine = WfpEngine.Open("ClaudeGuard integration tests (permits)", dynamic: true);
        AppEgressPolicy.PermitLoopbackProxy(dynamicEngine, _keys, _probe, (ushort)proxy.EndPoint.Port);

        using var held = new HeldConnection(proxy.EndPoint);
        Assert.True(held.Connect.Ok, $"held connect failed: {held.Connect.SocketError}");
        Assert.True(held.Ping().Ok, "ping on a permitted connection failed");

        dynamicEngine.Dispose();
        var after = held.Ping();
        var again = held.Ping();
        Environment2.Observe(nameof(ExistingConnection_IsCutWhenPermitIsRemoved), "pingAfterPermitRemoved", new[] { after, again });
        Assert.False(after.Ok && again.Ok, "established connection kept working after its permit was removed");
    }

    [Fact]
    public void InterfacePermit_MatchesLoopbackInterface()
    {
        using var echo = new EchoServer(IPAddress.Loopback);
        AppEgressPolicy.EnsureAppBlocked(Engine, _keys, _probe);

        var loopbackLuid = WfpEngine.InterfaceIndexToLuid((uint)System.Net.NetworkInformation.NetworkInterface.LoopbackInterfaceIndex);
        Environment2.Observe(nameof(InterfacePermit_MatchesLoopbackInterface), "loopbackLuid", loopbackLuid.ToString("X"));

        using var dynamicEngine = WfpEngine.Open("ClaudeGuard integration tests (permits)", dynamic: true);
        AppEgressPolicy.PermitInterface(dynamicEngine, _keys, _probe, loopbackLuid);

        var r = Environment2.Tcp(echo.EndPoint);
        Environment2.Observe(nameof(InterfacePermit_MatchesLoopbackInterface), "connectViaPermittedInterface", r);
        Assert.True(r.Ok, $"interface permit did not match loopback traffic: {r.SocketError}");
    }

    [Fact]
    public void RemoveAll_LeavesNothingBehind()
    {
        AppEgressPolicy.EnsureAppBlocked(Engine, _keys, _probe);
        Assert.Equal(2, AppEgressPolicy.RemoveAll(Engine, _keys));
        Assert.Empty(AppEgressPolicy.QueryFilters(Engine, _keys));

        using var echo = new EchoServer(IPAddress.Loopback);
        Assert.True(Environment2.Tcp(echo.EndPoint).Ok, "probe still blocked after RemoveAll");

        // Base objects are really gone: creating them again must add, not find, them.
        Assert.True(Engine.AddProvider(_keys.Provider, "probe", "probe", persistent: false));
        Engine.DeleteProvider(_keys.Provider);
        AppEgressPolicy.EnsureBaseObjects(Engine, _keys);
    }

    [Fact]
    public void AppId_IsLowerCaseDevicePath()
    {
        var id = WfpEngine.GetAppId(_probe);
        var text = System.Text.Encoding.Unicode.GetString(id).TrimEnd('\0');
        Environment2.Observe(nameof(AppId_IsLowerCaseDevicePath), "appId", text);
        Assert.StartsWith(@"\device\", text);
        Assert.EndsWith("claudeguard.testprobe.exe", text);
    }
}
