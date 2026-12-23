using System.Buffers.Binary;
using System.Net;
using ClaudeGuard.Wfp.Loopback;
using Xunit;

namespace ClaudeGuard.Tests;

public class LoopbackPolicyTests
{
    private static readonly IReadOnlySet<ushort> None = new HashSet<ushort>();
    private static readonly LoopbackOptions Balanced = new() { Mode = LoopbackMode.Balanced };

    private static ListenerInfo L(ushort port, string? image, int pid = 1000, IPAddress? address = null) =>
        new(address ?? IPAddress.Loopback, port, pid, image, new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc));

    private static PortDecision One(IEnumerable<ListenerInfo> listeners, LoopbackOptions? options = null, IReadOnlySet<ushort>? excluded = null, IReadOnlySet<ushort>? portProxy = null) =>
        Assert.Single(LoopbackPolicy.Decide(listeners, options ?? Balanced, excluded ?? None, portProxy ?? None));

    [Fact]
    public void Default_IsStrict()
    {
        Assert.Equal(LoopbackMode.Strict, new LoopbackOptions().Mode);
        var d = Assert.Single(LoopbackPolicy.Decide([L(5000, @"C:\code\Code.exe")], new LoopbackOptions(), None, None));
        Assert.Equal(PortVerdict.Block, d.Verdict);
    }

    [Fact]
    public void NothingToCheck_OnlyForStrictWithEmptyAllowLists()
    {
        Assert.True(new LoopbackOptions().NothingToCheck);
        Assert.False(new LoopbackOptions { AllowedPorts = [6000] }.NothingToCheck);
        Assert.False(new LoopbackOptions { AllowedPrograms = [@"C:\code\Code.exe"] }.NothingToCheck);
        Assert.False(Balanced.NothingToCheck);
    }

    [Fact]
    public void OrdinaryProgram_IsPermitted() =>
        Assert.Equal(PortVerdict.Permit, One([L(5000, @"C:\Program Files\Microsoft VS Code\Code.exe")]).Verdict);

    [Theory]
    [InlineData(@"C:\tools\mihomo.exe")]
    [InlineData(@"C:\Program Files\Clash Verge\verge-mihomo.exe")]
    [InlineData(@"C:\v2rayN\bin\xray\xray.exe")]
    [InlineData(@"C:\v2rayN\bin\sing_box\sing-box.exe")]
    [InlineData(@"C:\Windows\System32\OpenSSH\ssh.exe")]
    [InlineData(@"C:\frp\frpc.exe")]
    [InlineData(@"C:\Program Files\WSL\wslrelay.exe")]
    public void Forwarders_AreBlocked(string image)
    {
        var d = One([L(7000, image)]);
        Assert.Equal(PortVerdict.Block, d.Verdict);
        Assert.Contains("forwarder", d.Reason);
    }

    [Fact]
    public void UnidentifiedProcess_IsBlocked() =>
        Assert.Equal(PortVerdict.Block, One([L(7000, null, pid: 1234)]).Verdict);

    [Fact]
    public void HttpSys_Pid4_IsOrdinary() =>
        Assert.Equal(PortVerdict.Permit, One([L(5357, null, pid: 4, address: IPAddress.Any)]).Verdict);

    [Fact]
    public void PortProxyPort_IsBlockedWhoeverListens()
    {
        var d = One([L(8080, @"C:\Windows\System32\svchost.exe")], portProxy: new HashSet<ushort> { 8080 });
        Assert.Equal(PortVerdict.Block, d.Verdict);
    }

    [Fact]
    public void GenericRuntime_IsPermittedButFlagged_ByDefault()
    {
        var d = One([L(3000, @"C:\Program Files\nodejs\node.exe")]);
        Assert.Equal(PortVerdict.Permit, d.Verdict);
        Assert.Contains("general-purpose runtime", d.Reason);
    }

    [Fact]
    public void GenericRuntime_NeedsApproval_WhenConfigured()
    {
        var options = Balanced with { GenericRuntimesNeedApproval = true };
        Assert.Equal(PortVerdict.Block, One([L(3000, @"C:\node\node.exe")], options).Verdict);
        options = options with { AllowedPrograms = [@"C:\node\node.exe"] };
        Assert.Equal(PortVerdict.Permit, One([L(3000, @"C:\node\node.exe")], options).Verdict);
    }

    [Fact]
    public void SharedPort_WithAForwarder_IsBlocked()
    {
        var d = One(
        [
            L(9000, @"C:\code\Code.exe", pid: 1, address: IPAddress.Any),
            L(9000, @"C:\tools\gost.exe", pid: 2, address: IPAddress.Loopback),
        ]);
        Assert.Equal(PortVerdict.Block, d.Verdict);
    }

    [Fact]
    public void SameProcess_OnV4AndV6_IsNotTreatedAsShared() =>
        Assert.Equal(PortVerdict.Permit, One(
        [
            L(9000, @"C:\code\Code.exe", address: IPAddress.Loopback),
            L(9000, @"C:\code\Code.exe", address: IPAddress.IPv6Loopback),
        ]).Verdict);

    [Fact]
    public void ListenerNotReachableViaLoopback_IsIgnored() =>
        Assert.Empty(LoopbackPolicy.Decide([L(9000, @"C:\x\Code.exe", address: IPAddress.Parse("192.168.1.5"))], Balanced, None, None));

    [Fact]
    public void ExcludedPort_IsLeftToTheProxyGroup() =>
        Assert.Empty(LoopbackPolicy.Decide([L(7897, @"C:\x\verge-mihomo.exe")], Balanced, new HashSet<ushort> { 7897 }, None));

    [Fact]
    public void Strict_BlocksOrdinaryPrograms()
    {
        var strict = Balanced with { Mode = LoopbackMode.Strict };
        var d = One([L(5000, @"C:\code\Code.exe")], strict);
        Assert.Equal(PortVerdict.Block, d.Verdict);
        Assert.Contains("strict", d.Reason);
    }

    [Fact]
    public void Strict_PermitsUserProgramOnAnyPort_AndUserPorts()
    {
        var strict = Balanced with { Mode = LoopbackMode.Strict, AllowedPrograms = [@"C:/code/Code.exe"], AllowedPorts = [6000] };
        var decisions = LoopbackPolicy.Decide([L(51234, @"C:\code\Code.exe"), L(5000, @"C:\other\app.exe")], strict, None, None);
        Assert.Equal(PortVerdict.Permit, decisions.Single(d => d.Port == 51234).Verdict);
        Assert.Equal(PortVerdict.Block, decisions.Single(d => d.Port == 5000).Verdict);
        Assert.Equal(PortVerdict.Permit, decisions.Single(d => d.Port == 6000).Verdict); // allowed although nobody listens yet
    }

    [Fact]
    public void UserAllowedProgram_OverridesForwarderClass()
    {
        var options = Balanced with { AllowedPrograms = [@"C:\Program Files\WSL\wslrelay.exe"] };
        Assert.Equal(PortVerdict.Permit, One([L(8000, @"C:\Program Files\WSL\wslrelay.exe")], options).Verdict);
    }

    [Fact]
    public void ExtraForwarders_AreHonoured() =>
        Assert.Equal(PortVerdict.Block, One([L(8000, @"C:\x\myrelay.exe")], Balanced with { ExtraForwarders = ["MyRelay"] }).Verdict);

    [Fact]
    public void RefreshInterval_IsClamped()
    {
        Assert.Equal(TimeSpan.FromSeconds(1), (Balanced with { RefreshInterval = TimeSpan.Zero }).EffectiveRefreshInterval);
        Assert.Equal(TimeSpan.FromSeconds(60), (Balanced with { RefreshInterval = TimeSpan.FromHours(1) }).EffectiveRefreshInterval);
        Assert.Equal(TimeSpan.FromSeconds(5), Balanced.EffectiveRefreshInterval);
    }

    [Fact]
    public void ListenerTable_ParsesV4AndV6Rows()
    {
        var v4 = new byte[4 + 24];
        BinaryPrimitives.WriteUInt32LittleEndian(v4, 1);
        IPAddress.Loopback.GetAddressBytes().CopyTo(v4, 4 + 4);
        BinaryPrimitives.WriteUInt16BigEndian(v4.AsSpan(4 + 8), 7897);
        BinaryPrimitives.WriteUInt32LittleEndian(v4.AsSpan(4 + 20), 4242);

        var v6 = new byte[4 + 56];
        BinaryPrimitives.WriteUInt32LittleEndian(v6, 1);
        IPAddress.IPv6Loopback.GetAddressBytes().CopyTo(v6, 4);
        BinaryPrimitives.WriteUInt16BigEndian(v6.AsSpan(4 + 20), 443);
        BinaryPrimitives.WriteUInt32LittleEndian(v6.AsSpan(4 + 52), 77);

        var rows = new List<(IPAddress, ushort, int)>();
        ListenerTable.Parse(v4, 2, rows);
        ListenerTable.Parse(v6, 23, rows);
        Assert.Equal((IPAddress.Loopback, (ushort)7897, 4242), rows[0]);
        Assert.Equal((IPAddress.IPv6Loopback, (ushort)443, 77), rows[1]);
    }
}
