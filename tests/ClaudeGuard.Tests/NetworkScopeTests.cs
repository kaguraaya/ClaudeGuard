using System.Net;
using ClaudeGuard.Protection;
using ClaudeGuard.Wfp;
using ClaudeGuard.Wfp.Loopback;
using Xunit;

namespace ClaudeGuard.Tests;

public sealed class NetworkScopeTests
{
    private const ulong Wifi = 0x47000000000001, Tun = 0x83000000000002;

    private static AdapterFacts Adapter(ulong luid, uint type, string ip, string? gateway, bool up = true) =>
        new(luid, up, type, [IPAddress.Parse(ip)], gateway is null ? [] : [IPAddress.Parse(gateway)]);

    private static readonly AdapterFacts Home = Adapter(Wifi, 71, "192.168.1.23", "192.168.1.1");
    private static readonly AdapterFacts MihomoTun = Adapter(Tun, 53, "198.18.0.1", null);

    private static PathEvidence Both() => new(
        [new VerifiedPath.LoopbackProxy(7897), new VerifiedPath.Interface(Tun)], "fp", "Clash Verge Rev", ["verified"]);

    private static NetworkScope Scope(string[]? local = null, string[]? tun = null) =>
        NetworkScope.From(new PathVerificationOptions { LocalNetworks = [.. local ?? []], TunNetworks = [.. tun ?? []] });

    [Fact]
    public void NotConfigured_ChangesNothing_AndReadsNoAdapter()
    {
        var e = Both();
        Assert.Same(e, Scope().Apply(e, () => throw new InvalidOperationException("must not read")));
    }

    [Fact]
    public void OnAnApprovedNetwork_KeepsThePaths_WithoutNamingTheAddress()
    {
        var result = Scope(local: ["192.168.1.0/24"]).Apply(Both(), () => [Home, MihomoTun]);
        Assert.Equal(2, result.Paths.Count);
        Assert.Contains(result.Notes, n => n.Contains("on 192.168.1.0/24", StringComparison.Ordinal) && n.Contains("cannot prove the public exit", StringComparison.Ordinal));
        Assert.DoesNotContain(result.Notes, n => n.Contains("192.168.1.23", StringComparison.Ordinal) || n.Contains("192.168.1.1 ", StringComparison.Ordinal));
        Assert.NotEqual("fp", result.Fingerprint); // a changed scope re-applies the permits
    }

    [Fact]
    public void ElsewhereOrUnknown_WithholdsEverything()
    {
        var cafe = Adapter(Wifi, 71, "10.20.30.40", "10.20.30.1");
        var away = Scope(local: ["192.168.1.0/24"]).Apply(Both(), () => [cafe, MihomoTun]);
        Assert.False(away.HasPath);
        Assert.Contains(WithheldReason.Policy, away.Withheld);
        Assert.DoesNotContain(away.Notes, n => n.Contains("10.20.30", StringComparison.Ordinal));

        Assert.False(Scope(local: ["192.168.1.0/24"]).Apply(Both(), () => null).HasPath); // adapters unreadable
    }

    [Fact]
    public void TheTunItself_NoGateway_OrDown_DoesNotCountAsTheLocalNetwork()
    {
        var scope = Scope(local: ["198.18.0.0/16", "192.168.1.0/24"]);
        Assert.False(scope.Apply(Both(), () => [MihomoTun with { Gateways = [IPAddress.Parse("198.18.0.2")] }]).HasPath);
        Assert.False(scope.Apply(Both(), () => [Home with { Gateways = [] }]).HasPath);
        Assert.False(scope.Apply(Both(), () => [Home with { Up = false }]).HasPath);
    }

    [Fact]
    public void TunNetworks_DropOnlyATunOutsideThem()
    {
        var mine = Scope(tun: ["198.18.0.0/15"]).Apply(Both(), () => [Home, MihomoTun]);
        Assert.Equal(2, mine.Paths.Count);

        var other = Scope(tun: ["100.64.0.0/10"]).Apply(Both(), () => [Home, MihomoTun]);
        Assert.Equal([new VerifiedPath.LoopbackProxy(7897)], other.Paths); // the local proxy port is not affected
        Assert.Contains(other.Notes, n => n.Contains("1 TUN path(s) not on 100.64.0.0/10", StringComparison.Ordinal));

        var tunOnly = new PathEvidence([new VerifiedPath.Interface(Tun)], "fp", "v2rayN", []);
        Assert.False(Scope(tun: ["100.64.0.0/10"]).Apply(tunOnly, () => [MihomoTun]).HasPath);
    }

    [Fact]
    public void AnInvalidEntry_PermitsNothing()
    {
        var scope = Scope(local: ["192.168.1.0/24", "home wifi"]);
        var result = scope.Apply(Both(), () => [Home]);
        Assert.False(result.HasPath);
        Assert.Contains(result.Notes, n => n.Contains("'home wifi' is not a network", StringComparison.Ordinal));
    }

    [Fact]
    public void Cli_ParsesNetworks_NeedsConfirmation_AndRejectsGarbage()
    {
        var (changes, error) = SettingsCli.Parse(["local-networks=192.168.1.0/24, fd00::/8,10.0.0.7"], new CustomCoreOptions());
        Assert.Null(error);
        var c = Assert.Single(changes);
        Assert.Equal(UserSettings.LocalNetworksKey, c.Key);
        Assert.Equal("[\"192.168.1.0/24\",\"fd00::/8\",\"10.0.0.7/32\"]", c.Value!.ToJsonString());
        Assert.Equal(SettingsCli.NetworksNotice, c.Notice);

        Assert.Null(SettingsCli.Parse(["tun-networks=none"], new CustomCoreOptions()).Changes[0].Notice);
        Assert.Null(SettingsCli.Parse(["tun-networks=default"], new CustomCoreOptions()).Changes[0].Value);
        Assert.NotNull(SettingsCli.Parse(["local-networks=192.168.1.0/33"], new CustomCoreOptions()).Error);
        Assert.NotNull(SettingsCli.Parse(["local-networks=192.168.1.0/+8"], new CustomCoreOptions()).Error);
        Assert.Equal("[\"192.168.1.0/24\",\"fd12:3400::/24\",\"0.0.0.0/0\"]",
            SettingsCli.Parse(["local-networks=192.168.1.23/24,fd12:3456::1/24,1.2.3.4/0"], new CustomCoreOptions()).Changes[0].Value!.ToJsonString());
    }
}
