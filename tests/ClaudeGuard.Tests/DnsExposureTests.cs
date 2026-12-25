using System.Text;
using ClaudeGuard.Adapters;
using ClaudeGuard.Protection;
using ClaudeGuard.Wfp;
using Xunit;

namespace ClaudeGuard.Tests;

public class DnsExposureTests
{
    private static readonly DateTime T = new(2026, 12, 25, 0, 0, 0, DateTimeKind.Utc);

    private static ulong Luid(uint index) => 0x1000 + index;

    private static readonly DnsInterfaceFact Wifi = new(5, true, false, 2);
    private static readonly DnsInterfaceFact Tun = new(20, true, false, 1);
    private static readonly DnsInterfaceFact Loop = new(1, true, true, 0);
    private static readonly DnsInterfaceFact DownLan = new(7, false, false, 1);

    private static ProxyObservation Clash(bool? strict, bool? hijack)
    {
        var c = new ControllerFact("mihomo-pipe", "x", 10, "v1.19", "rule", true, "Meta", [7897], SelectionOutcome.NotApplicable) { TunStrictRoute = strict, TunDnsHijack = hijack };
        return ClashVergeRevClassifier.Classify(new SystemSnapshot([new CoreProcess("verge-mihomo", 10, T, @"C:\x\verge-mihomo.exe", "1")], [new NetworkAdapterFact("Meta", true, 20)], T), null, c)!;
    }

    private static readonly VerifiedPath[] TunPath = [new VerifiedPath.Interface(Luid(20))];

    [Fact]
    public void StrictRouteWithHijack_TheCoreBlocksDnsOutsideTheTun()
    {
        var d = DnsExposureCheck.Assess([Clash(true, true)], TunPath, [Wifi, Tun, Loop, DownLan], Luid);
        Assert.Equal(DnsExposure.CoreBlocksDns, d.Verdict);
        Assert.Equal(1, d.OtherInterfacesWithDns); // the Wi-Fi; not the TUN, loopback or a down adapter
        Assert.Contains("over HTTPS/TLS", d.Note, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(false, true)]
    [InlineData(true, false)]
    public void StrictRouteOrHijackOff_NamesMayLeak(bool strict, bool hijack)
    {
        var d = DnsExposureCheck.Assess([Clash(strict, hijack)], TunPath, [Wifi, Tun], Luid);
        Assert.Equal(DnsExposure.NamesMayLeak, d.Verdict);
        Assert.False(d.CoreBlocksDnsOutsideTun);
        Assert.Contains("strict route or DNS hijack is off", d.Note, StringComparison.Ordinal);
    }

    [Fact]
    public void NotReported_IsUnknownNotSafe()
    {
        var d = DnsExposureCheck.Assess([Clash(null, null)], TunPath, [Wifi, Tun], Luid);
        Assert.Equal(DnsExposure.NamesMayLeak, d.Verdict);
        Assert.Null(d.CoreBlocksDnsOutsideTun);
    }

    [Fact]
    public void NoOtherDnsServers_NothingToLeakTo()
    {
        Assert.Equal(DnsExposure.NoOtherDnsServers, DnsExposureCheck.Assess([Clash(false, false)], TunPath, [Tun, Loop, DownLan, new DnsInterfaceFact(6, true, false, 0)], Luid).Verdict);
    }

    [Fact]
    public void LocalProxyOrBlocked_SaysAppsResolvingThemselvesUseTheDnsClient()
    {
        var d = DnsExposureCheck.Assess([], [new VerifiedPath.LoopbackProxy(7897)], [Wifi], Luid);
        Assert.Equal(DnsExposure.NamesMayLeak, d.Verdict);
        Assert.Contains("No TUN is permitted", d.Note, StringComparison.Ordinal);
    }

    [Fact]
    public void Unreadable_IsUnknown() => Assert.Equal(DnsExposure.Unknown, DnsExposureCheck.Assess([], [], null, Luid).Verdict);

    [Fact]
    public void MihomoConfigs_StrictRouteAndHijack_AbsentMeansOff()
    {
        var on = ClashApiJson.ParseConfigs(Encoding.UTF8.GetBytes("""{"mode":"rule","tun":{"enable":true,"device":"Meta","strict-route":true,"dns-hijack":["any:53","tcp://any:53"],"auto-route":true}}"""))!.Value;
        Assert.True(on.StrictRoute);
        Assert.True(on.DnsHijack);
        Assert.Equal("Meta", on.TunDevice);

        var off = ClashApiJson.ParseConfigs(Encoding.UTF8.GetBytes("""{"mode":"rule","tun":{"enable":true,"device":"Meta","dns-hijack":[]},"mixed-port":7897}"""))!.Value;
        Assert.False(off.StrictRoute);
        Assert.False(off.DnsHijack);
        Assert.Equal([(ushort)7897], off.Ports);

        var singBox = ClashApiJson.ParseConfigs(Encoding.UTF8.GetBytes("""{"mode":"Rule","tun":null}"""))!.Value;
        Assert.Null(singBox.StrictRoute);
        Assert.Null(singBox.DnsHijack);
    }

    [Fact]
    public async Task Verifier_AddsTheDnsNote_AndRereadsOnlyWhenAdaptersChange()
    {
        var reads = 0;
        var adapters = new List<NetworkAdapterFact> { new("Wi-Fi", true, 5) };
        var verifier = new AdapterPathVerifier(() => new PathVerificationOptions(), () => new SystemSnapshot([], [.. adapters], T),
            new ControllerClassificationTests.RecordingProbe(), _ => (null, null), () => [], Luid, () => T,
            dnsInterfaces: () => { reads++; return [Wifi]; });
        var e = await verifier.VerifyAsync(TestContext.Current.CancellationToken);
        await verifier.VerifyAsync(TestContext.Current.CancellationToken);
        Assert.Equal(1, reads);
        Assert.Equal(DnsExposure.NamesMayLeak, e.Dns!.Verdict);
        Assert.Contains(e.Notes, n => n.StartsWith("DNS: ", StringComparison.Ordinal));
        Assert.Equal(string.Empty, e.Fingerprint); // the DNS check never affects permits

        adapters.Add(new NetworkAdapterFact("Meta", true, 20));
        await verifier.VerifyAsync(TestContext.Current.CancellationToken);
        Assert.Equal(2, reads);
    }
}
