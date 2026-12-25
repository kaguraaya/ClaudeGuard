using ClaudeGuard.Apps;
using ClaudeGuard.Wfp;
using Xunit;

namespace ClaudeGuard.Tests;

/// <summary>A throw-away folder tree standing in for Program Files and user profiles.</summary>
internal sealed class FakeMachine : IDisposable
{
    public FakeMachine()
    {
        Directory.CreateDirectory(WindowsApps);
        Directory.CreateDirectory(Profile);
    }

    public string Root { get; } = Path.Combine(Path.GetTempPath(), "cg-disc-" + Guid.NewGuid().ToString("N"));

    public string WindowsApps => Path.Combine(Root, "Program Files", "WindowsApps");

    public string Profile => Path.Combine(Root, "Users", "alice");

    public string MachineWinGet => Path.Combine(Root, "Program Files", "WinGet", "Packages");

    public HashSet<string> Signed { get; } = new(StringComparer.OrdinalIgnoreCase);

    public DiscoveryRoots Roots => new(WindowsApps, [Profile], [MachineWinGet]);

    public ClaudeAppDiscovery Discovery(DiscoveryOptions? options = null) =>
        new(Roots, p => Signed.Contains(p) ? new SignerInfo(true, "CN=\"Anthropic, PBC\", O=\"Anthropic, PBC\", C=US", null) : new SignerInfo(false, null, "not signed"), options ?? new DiscoveryOptions { Enabled = true });

    public string File(params string[] parts)
    {
        var path = Path.Combine([Root, .. parts]);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        System.IO.File.WriteAllText(path, "x");
        return path;
    }

    public string InProfile(params string[] parts) => File(["Users", "alice", .. parts]);

    public void Dispose()
    {
        try { Directory.Delete(Root, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }
}

public class ClaudeDiscoveryTests
{
    private static DiscoveredApp Only(DiscoveryResult r, ClaudeAppKind kind) => Assert.Single(r.Apps, a => a.Kind == kind);

    [Fact]
    public void Msix_OnlyTheAnthropicPublisherFolder()
    {
        using var m = new FakeMachine();
        var real = m.File("Program Files", "WindowsApps", "Claude_1.9255.2.0_x64__pzs8sxrjxfjjc", "app", "claude.exe");
        m.File("Program Files", "WindowsApps", "Claude_1.0.0.0_x64__someoneelse", "app", "claude.exe");
        m.File("Program Files", "WindowsApps", "Other_1.0_x64__pzs8sxrjxfjjc", "app", "claude.exe");

        var r = m.Discovery().Scan();
        var app = Only(r, ClaudeAppKind.DesktopMsix);
        Assert.Equal(real, app.Path);
        Assert.Equal(IdentityEvidence.PackageFolder, app.Evidence);
        Assert.True(app.Protect);
        Assert.Single(r.Apps);
    }

    [Fact]
    public void LegacyDesktop_VersionFolders_Launcher_AndUpdater()
    {
        using var m = new FakeMachine();
        var v1 = m.InProfile("AppData", "Local", "AnthropicClaude", "app-0.14.10", "claude.exe");
        var v2 = m.InProfile("AppData", "Local", "AnthropicClaude", "app-0.14.11", "claude.exe");
        var stub = m.InProfile("AppData", "Local", "AnthropicClaude", "claude.exe");
        var upd = m.InProfile("AppData", "Local", "AnthropicClaude", "Update.exe");

        var r = m.Discovery().Scan();
        Assert.Equal(new[] { stub, v1, v2 }.Order(StringComparer.Ordinal), r.Apps.Where(a => a.Kind == ClaudeAppKind.DesktopLegacy).Select(a => a.Path).Order(StringComparer.Ordinal));
        Assert.Equal(upd, Only(r, ClaudeAppKind.DesktopLegacyUpdater).Path);
        Assert.All(r.Apps, a => Assert.True(a.Protect));
    }

    [Fact]
    public void NativeCli_FixedPath_Backups_AndSignedVersions()
    {
        using var m = new FakeMachine();
        var cli = m.InProfile(".local", "bin", "claude.exe");
        var old = m.InProfile(".local", "bin", "claude.exe.old.1766400000000");
        var signed = m.InProfile(".local", "share", "claude", "versions", "2.1.286");
        var unsigned = m.InProfile(".local", "share", "claude", "versions", "2.1.285");
        m.InProfile(".local", "share", "claude", "versions", ".lock");
        m.Signed.Add(signed);

        var r = m.Discovery().Scan();
        Assert.Equal(cli, Only(r, ClaudeAppKind.CodeNative).Path);
        Assert.Equal(old, Only(r, ClaudeAppKind.CodeNativeBackup).Path);
        var version = Only(r, ClaudeAppKind.CodeNativeVersion);
        Assert.Equal(signed, version.Path);
        Assert.Equal(IdentityEvidence.AnthropicSignature, version.Evidence);
        Assert.DoesNotContain(r.Apps, a => a.Path == unsigned);
        Assert.Contains(r.Notes, n => n.Contains("2.1.285", StringComparison.Ordinal));
        Assert.DoesNotContain(r.Notes, n => n.Contains(".lock", StringComparison.Ordinal));
    }

    [Fact]
    public void DesktopCodeCopy_NeedsTheSignature_AndSkipsCaches()
    {
        using var m = new FakeMachine();
        var copy = m.InProfile("AppData", "Roaming", "Claude", "claude-code", "2.1.286", "claude.exe");
        var msixCopy = m.InProfile("AppData", "Local", "Packages", "Claude_pzs8sxrjxfjjc", "LocalCache", "Roaming", "Claude", "claude-code", "2.1.290", "claude.exe");
        var helper = m.InProfile("AppData", "Roaming", "Claude", "bin", "helper.exe");
        var cached = m.InProfile("AppData", "Roaming", "Claude", "Cache", "claude.exe");
        var unsignedCopy = m.InProfile("AppData", "Roaming", "Claude", "claude-code", "2.1.287", "claude.exe");
        m.Signed.UnionWith([copy, msixCopy, helper, cached]);

        var r = m.Discovery().Scan();
        var copies = r.Apps.Where(a => a.Kind == ClaudeAppKind.DesktopCodeCopy).ToList();
        Assert.Contains(copies, a => a.Path == copy && a.Protect);
        Assert.Contains(copies, a => a.Path == msixCopy && a.Protect);
        Assert.Contains(copies, a => a.Path == helper && !a.Protect && a.Note is not null);
        Assert.DoesNotContain(copies, a => a.Path == cached);
        Assert.DoesNotContain(copies, a => a.Path == unsignedCopy);
        Assert.True(r.VerificationPending); // the unsigned copy was just written: maybe a download in progress
    }

    [Fact]
    public void WinGet_UserAndMachine()
    {
        using var m = new FakeMachine();
        var user = m.InProfile("AppData", "Local", "Microsoft", "WinGet", "Packages", "Anthropic.ClaudeCode_Microsoft.Winget.Source_8wekyb3d8bbwe", "claude.exe");
        var machine = m.File("Program Files", "WinGet", "Packages", "Anthropic.ClaudeCode_Microsoft.Winget.Source_8wekyb3d8bbwe", "claude.exe");
        m.InProfile("AppData", "Local", "Microsoft", "WinGet", "Packages", "Someone.ClaudeCode_x", "claude.exe");

        var r = m.Discovery().Scan();
        Assert.Equal(new[] { machine, user }.Order(StringComparer.Ordinal), r.Apps.Where(a => a.Kind == ClaudeAppKind.CodeWinGet).Select(a => a.Path).Order(StringComparer.Ordinal));
    }

    [Fact]
    public void IdeExtension_ReportedButNotProtected_UnlessEnabled()
    {
        using var m = new FakeMachine();
        var ext = m.InProfile(".vscode", "extensions", "anthropic.claude-code-2.1.286-win32-x64", "resources", "native-binary", "claude.exe");

        var off = Only(m.Discovery().Scan(), ClaudeAppKind.CodeIdeExtension);
        Assert.False(off.Protect);
        Assert.Contains("IncludeIdeExtensions", off.Note, StringComparison.Ordinal);

        var on = Only(m.Discovery(new DiscoveryOptions { Enabled = true, IncludeIdeExtensions = true }).Scan(), ClaudeAppKind.CodeIdeExtension);
        Assert.True(on.Protect);
        Assert.Equal(ext, on.Path);
    }

    [Fact]
    public void NpmInstall_IsReported_NodeIsNeverProtected()
    {
        using var m = new FakeMachine();
        m.InProfile("AppData", "Roaming", "npm", "claude.cmd");
        m.InProfile("AppData", "Roaming", "npm", "node_modules", "@anthropic-ai", "claude-code", "cli.js");

        var r = m.Discovery().Scan();
        Assert.Empty(r.Apps);
        Assert.Contains(r.Notes, n => n.Contains("node.exe", StringComparison.Ordinal) && n.Contains("not protected", StringComparison.Ordinal));
    }

    [Fact]
    public void ClassifyRunning_SignedClaudeAnywhere_OtherNamesNever()
    {
        using var m = new FakeMachine();
        var odd = m.File("Tools", "claude.exe");
        var unsigned = m.File("Tools2", "claude.exe");
        var other = m.File("Tools3", "node.exe");
        m.Signed.UnionWith([odd, other]);
        var d = m.Discovery();
        var scan = d.Scan();

        var app = d.ClassifyRunning(odd, scan);
        Assert.NotNull(app);
        Assert.Equal(ClaudeAppKind.RunningOther, app.Kind);
        Assert.Null(d.ClassifyRunning(unsigned, scan));
        Assert.Null(d.ClassifyRunning(other, scan));
    }

    [Fact]
    public void WatchSpecs_ExistingFolders_ElseNearestAncestorWithinTheProfile()
    {
        using var m = new FakeMachine();
        Directory.CreateDirectory(Path.Combine(m.Profile, ".local", "bin"));
        var specs = m.Discovery().WatchSpecs();

        Assert.Contains(new WatchSpec(Path.Combine(m.Profile, ".local", "bin"), "claude.exe*", false), specs);
        Assert.Contains(new WatchSpec(m.WindowsApps, "claude.exe", true), specs);
        // .local\share does not exist yet: watch .local for "share" to appear.
        Assert.Contains(new WatchSpec(Path.Combine(m.Profile, ".local"), "share", false), specs);
        // AppData does not exist: the profile folder is watched for it, nothing above the profile.
        Assert.Contains(new WatchSpec(m.Profile, "AppData", false), specs);
        Assert.All(specs, s => Assert.StartsWith(m.Root, s.Directory, StringComparison.Ordinal));
        Assert.DoesNotContain(specs, s => s.Directory == Path.Combine(m.Root, "Users"));
    }

    [Theory]
    [InlineData("CN=\"Anthropic, PBC\", O=\"Anthropic, PBC\", L=San Francisco, S=California, C=US", "Anthropic, PBC")]
    [InlineData("CN=Anthropic, O=Other", "Anthropic")]
    [InlineData("O=\"Anthropic, PBC\"", null)]
    public void SignerCommonName(string subject, string? expected) =>
        Assert.Equal(expected, new SignerInfo(true, subject, null).CommonName);
}

public class AppRegistryTests
{
    private const string Configured = @"C:\Tools\configured.exe";

    private sealed class Clock
    {
        public DateTime Now { get; set; } = new(2026, 12, 23, 0, 0, 0, DateTimeKind.Utc);
    }

    private static DiscoveryResult Scan(params string[] paths) =>
        new([.. paths.Select(p => new DiscoveredApp(p, ClaudeAppKind.CodeNative, IdentityEvidence.KnownLocation, true))], [], false);

    private static string N(string p) => AppEgressPolicy.NormalizePath(p);

    [Fact]
    public void ConfiguredAlwaysPresent_DiscoveredAdded()
    {
        var disk = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { @"C:\a\claude.exe" };
        var r = new AppRegistry([Configured], disk.Contains);
        Assert.Equal([N(Configured)], r.Current);

        var change = r.Update(Scan(@"C:\a\claude.exe"), []);
        Assert.Equal([N(@"C:\a\claude.exe")], change.Added);
        Assert.Contains(N(Configured), r.Current);
        Assert.Contains(N(@"C:\a\claude.exe"), r.Current);
    }

    [Fact]
    public void InPlaceUpdate_PathNeverUnblocked()
    {
        var disk = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { @"C:\u\.local\bin\claude.exe" };
        var clock = new Clock();
        var r = new AppRegistry([], disk.Contains, () => clock.Now);
        r.Update(Scan(@"C:\u\.local\bin\claude.exe"), []);

        // Renamed aside: the old path is momentarily absent, the backup appears.
        disk.Clear();
        disk.Add(@"C:\u\.local\bin\claude.exe.old.1");
        var mid = r.Update(Scan(@"C:\u\.local\bin\claude.exe.old.1"), []);
        Assert.Equal([N(@"C:\u\.local\bin\claude.exe")], mid.Left);
        Assert.Empty(mid.Unblock); // the Block stays in WFP
        Assert.Contains(N(@"C:\u\.local\bin\claude.exe"), r.Lingering);

        // The new binary moved into place: back in the set, never unblocked.
        disk.Add(@"C:\u\.local\bin\claude.exe");
        clock.Now += TimeSpan.FromSeconds(1);
        var after = r.Update(Scan(@"C:\u\.local\bin\claude.exe", @"C:\u\.local\bin\claude.exe.old.1"), []);
        Assert.Contains(N(@"C:\u\.local\bin\claude.exe"), after.Added);
        Assert.Empty(r.Lingering);
        Assert.Empty(after.Unblock);
    }

    [Fact]
    public void Removed_UnblockedOnlyAfterTheGracePeriod()
    {
        var disk = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { @"C:\x\claude.exe" };
        var clock = new Clock();
        var r = new AppRegistry([], disk.Contains, () => clock.Now);
        r.Update(Scan(@"C:\x\claude.exe"), []);

        disk.Clear();
        Assert.Empty(r.Update(Scan(), []).Unblock);
        clock.Now += AppRegistry.GoneGrace - TimeSpan.FromSeconds(1);
        Assert.Empty(r.Update(Scan(), []).Unblock);
        clock.Now += TimeSpan.FromSeconds(1);
        Assert.Equal([N(@"C:\x\claude.exe")], r.Update(Scan(), []).Unblock);
        Assert.Empty(r.Lingering);
        Assert.Empty(r.Current);
    }

    [Fact]
    public void StillOnDisk_ButNoLongerMatched_StaysProtected()
    {
        // e.g. the signature check fails while the file is being replaced: never an unblock.
        var disk = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { @"C:\x\claude.exe" };
        var r = new AppRegistry([], disk.Contains);
        r.Update(Scan(@"C:\x\claude.exe"), []);
        var change = r.Update(Scan(), []);
        Assert.False(change.Any);
        Assert.Equal([N(@"C:\x\claude.exe")], r.Current);
    }

    [Fact]
    public void Sources_SayWhyEachPathIsProtected()
    {
        var disk = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { Configured, @"C:\a\claude.exe" };
        var clock = new Clock();
        var r = new AppRegistry([Configured], disk.Contains, () => clock.Now);
        r.Update(Scan(@"C:\a\claude.exe"), []);
        var s = r.Sources();
        Assert.Equal("configured", s[N(Configured)]);
        Assert.StartsWith("discovered: ", s[N(@"C:\a\claude.exe")], StringComparison.Ordinal);

        disk.Remove(@"C:\a\claude.exe");
        r.Update(Scan(), []);
        Assert.StartsWith("file gone since ", r.Sources()[N(@"C:\a\claude.exe")], StringComparison.Ordinal);
    }

    [Fact]
    public void Remembered_GoneAppsFromTheJournal_GetTheGracePeriod_ConfiguredNever()
    {
        var clock = new Clock();
        var r = new AppRegistry([Configured], _ => false, () => clock.Now);
        r.Remember([N(@"C:\old\claude.exe"), N(Configured)]);
        Assert.Equal([N(@"C:\old\claude.exe")], r.Lingering);
        clock.Now += AppRegistry.GoneGrace;
        Assert.Equal([N(@"C:\old\claude.exe")], r.Update(Scan(), []).Unblock);
        Assert.Equal([N(Configured)], r.Current);
    }

    [Fact]
    public void NotProtected_IsNeverRegistered()
    {
        var r = new AppRegistry([], _ => true);
        var scan = new DiscoveryResult([new DiscoveredApp(@"C:\ext\claude.exe", ClaudeAppKind.CodeIdeExtension, IdentityEvidence.KnownLocation, false)], [], false);
        Assert.False(r.Update(scan, []).Any);
        Assert.Empty(r.Current);
    }
}
