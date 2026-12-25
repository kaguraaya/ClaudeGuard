using System.Text.Json.Nodes;
using ClaudeGuard.Protection;
using Xunit;

namespace ClaudeGuard.Tests;

public class SettingsTests
{
    private static readonly CustomCoreOptions NoCore = new();

    private static IReadOnlyList<SettingsChange> Ok(params string[] a)
    {
        var (changes, error) = SettingsCli.Parse(a, NoCore);
        Assert.Null(error);
        return changes;
    }

    private static string Fails(params string[] a)
    {
        var (changes, error) = SettingsCli.Parse(a, NoCore);
        Assert.Empty(changes);
        return Assert.IsType<string>(error);
    }

    [Fact]
    public void Require_CanonicalValues_AndNoticesForWhatCanCutClaudeOff()
    {
        var c = Ok("require=TUN");
        Assert.Equal("Tun", c.Single().Value!.GetValue<string>());
        Assert.Equal(SettingsCli.RequireTunNotice, c.Single().Notice);
        Assert.Null(Ok("require=any").Single().Notice);
        Assert.Null(Ok("require=default").Single().Value); // removed: appsettings.json again
        Assert.Contains("require must be", Fails("require=vpn"), StringComparison.Ordinal);
    }

    [Fact]
    public void Clients_KnownNamesOnly_AllMeansEmptyList()
    {
        var c = Ok("clients=clashvergerev, custom,ClashVergeRev").Single();
        Assert.Equal("[\"ClashVergeRev\",\"Custom\"]", c.Value!.ToJsonString());
        Assert.Equal(SettingsCli.ClientsNotice, c.Notice);
        Assert.Equal("[]", Ok("clients=all").Single().Value!.ToJsonString());
        Assert.Contains("not a supported client", Fails("clients=Clash"), StringComparison.Ordinal);
    }

    [Fact]
    public void OneBadValue_ChangesNothing()
    {
        Assert.Contains("unknown setting", Fails("require=tun", "loopback=balanced"), StringComparison.Ordinal);
        Assert.Contains("key=value", Fails("require"), StringComparison.Ordinal);
        Assert.Equal("nothing to set", Fails());
    }

    [Fact]
    public void RuleCheckAndInbound_ShowTheirNotices()
    {
        Assert.Equal(RuleCheckCli.RiskNotice, Ok("rule-check=block").Single().Notice);
        Assert.Null(Ok("rule-check=off").Single().Notice);
        Assert.True(Ok("block-inbound=on").Single().Value!.GetValue<bool>());
        Assert.Equal(SettingsCli.BlockInboundNotice, Ok("block-inbound=on").Single().Notice);
        Assert.Null(Ok("block-inbound=off").Single().Notice);
    }

    [Fact]
    public void CustomCore_FieldsMergeIntoTheCurrentCore_AndAreCheckedLikeTheService()
    {
        var current = new CustomCoreOptions { Name = "Mine", Executable = @"C:\Cores\mihomo.exe", Controller = "127.0.0.1:9090" };
        var (changes, error) = SettingsCli.Parse(["custom-core.controller=pipe:mihomo-ctl", "custom-core.ports=7890, 7890,7891", "custom-core.tun="], current);
        Assert.Null(error);
        var node = changes.Single().Value!.AsObject();
        Assert.Equal("Mine", node["name"]!.GetValue<string>());
        Assert.Equal(@"C:\Cores\mihomo.exe", node["executable"]!.GetValue<string>());
        Assert.Equal("pipe:mihomo-ctl", node["controller"]!.GetValue<string>());
        Assert.Equal("[7890,7891]", node["proxyPorts"]!.ToJsonString());
        Assert.Equal(SettingsCli.CustomCoreNotice, changes.Single().Notice);

        Assert.Contains("custom core not used", Fails(@"custom-core.executable=C:\Cores\..\evil.exe", "custom-core.controller=127.0.0.1:9090"), StringComparison.Ordinal);
        Assert.Contains("custom core not used", Fails(@"custom-core.executable=C:\Cores\m.exe", "custom-core.controller=192.168.1.2:9090"), StringComparison.Ordinal);
        Assert.Contains("not a port", Fails("custom-core.ports=0"), StringComparison.Ordinal);
        Assert.Equal("", Ok("custom-core=off").Single().Value!["executable"]!.GetValue<string>());
    }

    [Theory]
    [InlineData("simple", "simple")]
    [InlineData(@"custom-core.executable=C:\Program Files\x\core.exe", @"""custom-core.executable=C:\Program Files\x\core.exe""")]
    [InlineData(@"a b\", @"""a b\\""")]
    [InlineData(@"say ""hi""", @"""say \""hi\""""")]
    [InlineData("", @"""""")]
    public void Quote_FollowsWindowsRules(string arg, string expected) => Assert.Equal(expected, SettingsCli.Quote(arg));

    [Fact]
    public void UserSettingsFile_WhitelistedKeysOnly_WrongTypesReported()
    {
        var s = UserSettings.Parse("""
            { "ruleCheck": "Warn", "require": "Tun", "clients": ["V2rayN"], "blockInbound": true,
              "customCore": { "name": "X", "executable": "C:\\c\\m.exe", "controller": "pipe:m", "proxyPorts": [7890] },
              "loopback": "Balanced", "requireChangedUtc": "2026-12-25T00:00:00Z" }
            """);
        Assert.Null(s.Problem);
        Assert.Equal(["ruleCheck", "require", "clients", "blockInbound", "customCore"], s.Chosen);
        Assert.Equal([(ushort)7890], s.CustomCore!.ProxyPorts);

        var bad = UserSettings.Parse("""{ "require": 1, "clients": "V2rayN", "blockInbound": "yes" }""");
        Assert.Empty(bad.Chosen);
        foreach (var key in new[] { "require", "clients", "blockInbound" })
        {
            Assert.Contains(key, bad.Problem, StringComparison.Ordinal);
        }

        Assert.NotNull(UserSettings.Parse("[]").Problem);
    }

    [Fact]
    public void Overlay_ReplacesListsWhole_AndKeepsWhatTheUserDidNotChoose()
    {
        var o = new ProtectionOptions { BlockInbound = false };
        o.Path.Clients = ["ClashVergeRev", "V2rayN"];
        o.Path.Require = "Any";
        UserSettingsOverlay.Apply(o, UserSettingsSnapshot.Empty with { Clients = ["Custom"], BlockInbound = true });
        Assert.Equal(["Custom"], o.Path.Clients);
        Assert.True(o.BlockInbound);
        Assert.Equal("Any", o.Path.Require);

        var report = SettingsReport.From(o, UserSettingsSnapshot.Empty with { Clients = ["Custom"], BlockInbound = true });
        Assert.Equal(["clients", "blockInbound"], report.Chosen);
        Assert.DoesNotContain("require", report.Chosen); // the tray asks for a first choice only then
    }

    [Fact]
    public async Task Cli_RefusesWithoutYes_WhenANoticeApplies()
    {
        var output = new StringWriter();
        var code = await SettingsCli.RunAsync(["--settings", "set", "require=tun"], new StringReader("no\n"), output, () => new ProtectionOptions(), () => DateTime.UtcNow);
        Assert.Equal(1, code);
        Assert.Contains("TUN only", output.ToString(), StringComparison.Ordinal);
        Assert.Contains("Not changed", output.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Cli_Show_PrintsTheEffectiveSettings()
    {
        var output = new StringWriter();
        var options = new ProtectionOptions();
        options.Path.Require = "LocalProxy";
        Assert.Equal(0, await SettingsCli.RunAsync(["--settings"], TextReader.Null, output, () => options, () => DateTime.UtcNow));
        Assert.Contains("\"require\": \"LocalProxy\"", output.ToString(), StringComparison.Ordinal);
    }
}

public class SettingsDraftTests
{
    private static readonly SettingsDraft Default = new("Any", [], "Off", false, "Custom", "", "", "", "", 15, [], null);

    [Fact]
    public void FromStatus_ReadsTheServiceReport()
    {
        var report = ClaudeGuard.Protection.SettingsReport.From(
            new ProtectionOptions { BlockInbound = true, Path = { Require = "Tun", Clients = ["V2rayN"], CustomCore = { Name = "M", Executable = @"C:\c\m.exe", Controller = "pipe:m", ProxyPorts = [7890, 7891] } } },
            UserSettingsSnapshot.Empty with { Require = "Tun" });
        var node = System.Text.Json.JsonSerializer.SerializeToNode(report);
        var d = SettingsDraft.FromStatus(node)!;
        Assert.Equal("Tun", d.Require);
        Assert.Equal(["V2rayN"], d.Clients);
        Assert.True(d.BlockInbound);
        Assert.Equal("7890,7891", d.CorePorts);
        Assert.False(d.NetworkFormUnchosen);
        Assert.Null(SettingsDraft.FromStatus(null));
    }

    [Fact]
    public void Assignments_OnlyWhatChanged_AndTheyPassTheCliChecks()
    {
        Assert.Empty(SettingsDraft.Assignments(Default with { Chosen = ["require"] }, Default with { Chosen = ["require"] }));
        // First choice of the default is still recorded.
        Assert.Equal(["require=any"], SettingsDraft.Assignments(Default, Default with { Chosen = ["require"] }));

        var desired = Default with
        {
            Chosen = ["require"],
            Require = "Tun",
            Clients = ["ClashVergeRev"],
            BlockInbound = true,
            CoreName = "Mine",
            CoreExecutable = @"C:\Program Files\Core\mihomo.exe",
            CoreController = "127.0.0.1:9090",
            CorePorts = "7890 7891",
            LocalNetworks = "192.168.1.0/24, fd00::/8",
        };
        var args = SettingsDraft.Assignments(Default, desired);
        Assert.Contains("local-networks=192.168.1.0/24,fd00::/8", args);
        Assert.DoesNotContain(args, a => a.StartsWith("tun-networks", StringComparison.Ordinal));
        Assert.Equal(["local-networks=none"], SettingsDraft.Assignments(desired, desired with { LocalNetworks = " " }));
        Assert.Contains("require=tun", args);
        Assert.Contains("clients=ClashVergeRev", args);
        Assert.Contains("block-inbound=on", args);
        Assert.Contains("custom-core.ports=7890,7891", args);
        var (changes, error) = SettingsCli.Parse(args, new CustomCoreOptions());
        Assert.Null(error);
        Assert.Equal(5, changes.Count); // require, clients, inbound, core, local networks

        // Ticking every client again = all.
        Assert.Equal(["clients=all"], SettingsDraft.Assignments(Default with { Chosen = ["require"], Clients = ["V2rayN"] }, Default with { Chosen = ["require"], Clients = [.. PathPolicy.KnownClients] }));
        Assert.Equal(["custom-core=off"], SettingsDraft.Assignments(desired, desired with { CoreExecutable = " " }).Where(a => a.StartsWith("custom", StringComparison.Ordinal)));
    }

    [Fact]
    public void Matches_ComparesWhatTheServiceReports()
    {
        var desired = Default with { Chosen = ["require"], Require = "Tun" };
        Assert.True(SettingsDraft.Matches(desired with { Chosen = ["require", "clients"] }, desired));
        Assert.False(SettingsDraft.Matches(Default, desired));
    }
}

[Collection("UserSettingsFile")]
public sealed class UserSettingsLiveTests : IDisposable
{
    private readonly string _saved = ClaudeGuard.Protection.ProtectionFiles.Directory;
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "cg-settings-" + Guid.NewGuid().ToString("N"));

    public UserSettingsLiveTests() => ClaudeGuard.Protection.ProtectionFiles.Directory = _dir;

    public void Dispose()
    {
        ClaudeGuard.Protection.ProtectionFiles.Directory = _saved;
        ClaudeGuard.Protection.UserSettings.CheckForChange();
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { }
    }

    [Fact]
    public void ServiceWiring_SeesAWrittenFile_AndRecomputesTheOptions()
    {
        var services = new Microsoft.Extensions.DependencyInjection.ServiceCollection();
        Microsoft.Extensions.DependencyInjection.OptionsServiceCollectionExtensions.Configure<ClaudeGuard.Protection.ProtectionOptions>(services, _ => { });
        Microsoft.Extensions.DependencyInjection.ServiceCollectionServiceExtensions.AddSingleton<Microsoft.Extensions.Options.IPostConfigureOptions<ClaudeGuard.Protection.ProtectionOptions>, ClaudeGuard.Protection.UserSettingsOverlay>(services);
        Microsoft.Extensions.DependencyInjection.ServiceCollectionServiceExtensions.AddSingleton<Microsoft.Extensions.Options.IOptionsChangeTokenSource<ClaudeGuard.Protection.ProtectionOptions>, ClaudeGuard.Protection.UserSettingsChangeTokenSource>(services);
        using var provider = Microsoft.Extensions.DependencyInjection.ServiceCollectionContainerBuilderExtensions.BuildServiceProvider(services);
        var monitor = Microsoft.Extensions.DependencyInjection.ServiceProviderServiceExtensions.GetRequiredService<Microsoft.Extensions.Options.IOptionsMonitor<ClaudeGuard.Protection.ProtectionOptions>>(provider);

        ClaudeGuard.Protection.UserSettings.CheckForChange(); // the service's first look: no file
        Assert.Equal("Any", monitor.CurrentValue.Path.Require);
        var changes = 0;
        using var subscription = Microsoft.Extensions.Options.OptionsMonitorExtensions.OnChange(monitor, _ => changes++);

        // Another process writes the file (no in-process notification), then the service checks.
        Directory.CreateDirectory(_dir);
        File.WriteAllText(ClaudeGuard.Protection.UserSettings.FilePath, """{ "require": "Tun", "blockInbound": true }""");
        ClaudeGuard.Protection.UserSettings.RestrictToAdmins(ClaudeGuard.Protection.UserSettings.FilePath); // as --settings set leaves it
        ClaudeGuard.Protection.UserSettings.CheckForChange();

        Assert.True(changes >= 1);
        Assert.Null(ClaudeGuard.Protection.UserSettings.Current().Problem);
        Assert.Equal("Tun", monitor.CurrentValue.Path.Require);
        Assert.True(monitor.CurrentValue.BlockInbound);
        Assert.Contains("require", ClaudeGuard.Protection.UserSettings.Current().Chosen);
    }
}
