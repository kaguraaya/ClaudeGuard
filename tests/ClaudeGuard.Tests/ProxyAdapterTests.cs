using System.Text;
using ClaudeGuard.Adapters;
using Xunit;

namespace ClaudeGuard.Tests;

public class V2rayNConfigReaderTests
{
    private const string Sample = """
        // comment allowed
        {
          "IndexId": "node-123",
          "Inbound": [
            { "LocalPort": 10808, "Protocol": "socks", "UdpEnabled": true, "User": "secret-user", "Pass": "secret-pass", "AllowLANConn": false }
          ],
          "WebDavItem": { "Url": "https://dav.example", "UserName": "u", "Password": "p" },
          "TunModeItem": { "EnableTun": true, "StrictRoute": true, "Stack": "gvisor", "Mtu": 9000, "EnableLegacyProtect": false, "RouteExcludeAddress": ["1.2.3.4/32"] },
          "CoreBasicItem": { "LogEnabled": false },
        }
        """;

    [Fact]
    public void KeepsOnlyWhitelistedFields()
    {
        var s = V2rayNConfigReader.Parse(Encoding.UTF8.GetBytes(Sample), out var problem);
        Assert.Null(problem);
        Assert.NotNull(s);
        Assert.True(s.EnableTun);
        Assert.True(s.StrictRoute);
        Assert.False(s.EnableLegacyProtect);
        Assert.False(s.AutoRoute);
        Assert.Equal([("socks", 10808)], s.Inbounds);

        // Nothing outside the whitelist can surface: the record has no field for it.
        var text = s.ToString();
        Assert.DoesNotContain("secret", text, StringComparison.Ordinal);
        Assert.DoesNotContain("dav.example", text, StringComparison.Ordinal);
        Assert.DoesNotContain("1.2.3.4", text, StringComparison.Ordinal);
    }

    [Fact]
    public void LegacyProtectDefaultsToTrue_LikeV2rayN()
    {
        var s = V2rayNConfigReader.Parse("\uFEFF{\"TunModeItem\":{\"EnableTun\":true}}"u8.ToArray(), out _);
        Assert.NotNull(s);
        Assert.True(s.EnableLegacyProtect);
    }

    [Fact]
    public void Utf8BomIsAccepted()
    {
        var bytes = new byte[] { 0xEF, 0xBB, 0xBF }.Concat("{\"TunModeItem\":{\"EnableTun\":true}}"u8.ToArray()).ToArray();
        Assert.True(V2rayNConfigReader.Parse(bytes, out _)!.EnableTun);
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("[1,2]")]
    [InlineData("{\"TunModeItem\":{\"EnableTun\":")]
    public void InvalidInput_ReturnsNullWithReason(string json)
    {
        Assert.Null(V2rayNConfigReader.Parse(Encoding.UTF8.GetBytes(json), out var problem));
        Assert.NotNull(problem);
    }

    [Fact]
    public void WrongValueTypes_AreIgnored()
    {
        var s = V2rayNConfigReader.Parse("{\"TunModeItem\":{\"EnableTun\":\"yes\"},\"Inbound\":[{\"Protocol\":7,\"LocalPort\":\"x\"}]}"u8.ToArray(), out var problem);
        Assert.Null(problem);
        Assert.False(s!.EnableTun);
        Assert.Empty(s.Inbounds);
    }
}

public class ProxyClassifierTests
{
    private static readonly DateTime T = new(2026, 12, 23, 0, 0, 0, DateTimeKind.Utc);
    private const string Dir = @"C:\Tools\v2rayN";

    private static CoreProcess P(string name, string? path = null) => new(name, name.Length * 100, T, path, "1.0");

    private static SystemSnapshot Snap(IEnumerable<CoreProcess> processes, params NetworkAdapterFact[] adapters) => new(processes.ToList(), adapters, T);

    private static NetworkAdapterFact A(string alias, bool up, uint index) => new(alias, up, index);

    private static V2rayNSettings Settings(bool tun = true, bool legacy = true) => new(tun, true, false, legacy, false, [("socks", 10808)]);

    private static ProxyObservation V2(SystemSnapshot s, V2rayNSettings? settings) =>
        V2rayNClassifier.Classify(s, _ => (settings, settings is null ? "unreadable" : null))!;

    private static CoreProcess Gui => P("v2rayN", Dir + @"\v2rayN.exe");

    [Fact]
    public void NothingRunning_NoObservation()
    {
        Assert.Null(V2rayNClassifier.Classify(Snap([]), _ => (null, null)));
        Assert.Null(ClashVergeRevClassifier.Classify(Snap([])));
    }

    [Fact]
    public void V2rayN_SingBoxOnly_IsCombinationA()
    {
        var o = V2(Snap([Gui, P("sing-box", Dir + @"\bin\sing_box\sing-box.exe")], A("singbox_tun", true, 12)), Settings());
        Assert.Equal(TunCombination.SingBox, o.Combination);
        Assert.Equal(PathVerdict.TunUp, o.Verdict);
        Assert.Equal(12u, o.TunAdapter!.IfIndex);
        Assert.Contains(o.Unknowns, u => u.Contains("DIRECT", StringComparison.Ordinal));
    }

    [Fact]
    public void V2rayN_XrayPlusSingBox_IsCombinationB()
    {
        var o = V2(Snap([Gui, P("xray", Dir + @"\bin\xray\xray.exe"), P("sing-box", Dir + @"\bin\sing_box\sing-box.exe")], A("singbox_tun", true, 12)), Settings());
        Assert.Equal(TunCombination.XrayWithSingBoxTun, o.Combination);
        Assert.Equal(PathVerdict.TunUp, o.Verdict);
    }

    [Fact]
    public void V2rayN_FrontTunCoreFailed_MainCoreStillRunning_IsDown()
    {
        // The known v2rayN failure: sing-box TUN core failed, Xray keeps serving the local port.
        var o = V2(Snap([Gui, P("xray", Dir + @"\bin\xray\xray.exe")], A("singbox_tun", true, 12)), Settings(legacy: true));
        Assert.Equal(TunCombination.XrayWithSingBoxTun, o.Combination);
        Assert.Equal(PathVerdict.TunExpectedButDown, o.Verdict);
        Assert.Contains(o.Facts, f => f.Contains("sing-box TUN core is not", StringComparison.Ordinal));
    }

    [Fact]
    public void V2rayN_XrayNativeTun_IsCombinationC()
    {
        var o = V2(Snap([Gui, P("xray", Dir + @"\bin\xray\xray.exe")], A("xray_tun", true, 15)), Settings(legacy: false));
        Assert.Equal(TunCombination.XrayTun, o.Combination);
        Assert.Equal(PathVerdict.TunUp, o.Verdict);
    }

    [Fact]
    public void V2rayN_TunAdapterDown_IsDown()
    {
        var o = V2(Snap([Gui, P("xray", Dir + @"\bin\xray\xray.exe")], A("xray_tun", false, 15)), Settings(legacy: false));
        Assert.Equal(PathVerdict.TunExpectedButDown, o.Verdict);
    }

    [Fact]
    public void V2rayN_TunDisabled_IsSystemProxyOnly()
    {
        var o = V2(Snap([Gui, P("xray", Dir + @"\bin\xray\xray.exe")]), Settings(tun: false));
        Assert.Equal(TunCombination.None, o.Combination);
        Assert.Equal(PathVerdict.SystemProxyOnly, o.Verdict);
    }

    [Fact]
    public void V2rayN_SettingsUnreadable_IsUnknown()
    {
        var o = V2(Snap([Gui, P("xray", Dir + @"\bin\xray\xray.exe")], A("xray_tun", true, 15)), null);
        Assert.Equal(PathVerdict.Unknown, o.Verdict);
        Assert.Contains("unreadable", o.Unknowns);
    }

    [Fact]
    public void V2rayN_CoresOfAnotherInstallation_AreNotAttributed()
    {
        var o = V2(Snap([Gui, P("sing-box", @"D:\Other\sing-box.exe")], A("singbox_tun", true, 12)), Settings());
        Assert.Empty(o.Cores);
        Assert.Equal(PathVerdict.NotRunning, o.Verdict);
    }

    [Fact]
    public void Clash_TunUp()
    {
        var o = ClashVergeRevClassifier.Classify(Snap([P("clash-verge"), P("verge-mihomo"), P("clash-verge-service")], A("Meta", true, 20)))!;
        Assert.Equal(TunCombination.Mihomo, o.Combination);
        Assert.Equal(PathVerdict.TunUp, o.Verdict);
        Assert.Contains(o.Unknowns, u => u.Contains("controller", StringComparison.Ordinal));
    }

    [Fact]
    public void Clash_NoTunAdapter_IsUnknownNotSafe()
    {
        var o = ClashVergeRevClassifier.Classify(Snap([P("clash-verge"), P("verge-mihomo")]))!;
        Assert.Equal(PathVerdict.Unknown, o.Verdict);
        Assert.Contains(o.Facts, f => f.Contains("service not running", StringComparison.Ordinal));
    }

    [Fact]
    public void Clash_CustomDevice()
    {
        var o = ClashVergeRevClassifier.Classify(Snap([P("verge-mihomo-alpha")], A("MyTun", true, 21)), "MyTun")!;
        Assert.Equal(PathVerdict.TunUp, o.Verdict);
    }

    [Fact]
    public void Clash_GuiWithoutCore_IsNotRunning()
    {
        var o = ClashVergeRevClassifier.Classify(Snap([P("clash-verge")], A("Meta", true, 20)))!;
        Assert.Equal(PathVerdict.NotRunning, o.Verdict);
    }
}
