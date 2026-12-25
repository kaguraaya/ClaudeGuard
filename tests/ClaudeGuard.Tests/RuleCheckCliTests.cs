using ClaudeGuard.Adapters;
using ClaudeGuard.Protection;
using Xunit;

namespace ClaudeGuard.Tests;

/// <summary>Uses a private ProtectionFiles.Directory (serialised with the other classes that change it).</summary>
[Collection("UserSettingsFile")]
public sealed class RuleCheckCliTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "cg-rulecheck-" + Guid.NewGuid().ToString("N"));
    private readonly string _saved = ProtectionFiles.Directory;
    private static readonly DateTime T = new(2026, 12, 24, 0, 0, 0, DateTimeKind.Utc);

    public RuleCheckCliTests()
    {
        ProtectionFiles.Directory = _dir;
    }

    public void Dispose()
    {
        ProtectionFiles.Directory = _saved;
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { }
    }

    private static (int Code, string Output) Run(string input, params string[] args)
    {
        var output = new StringWriter();
        var code = RuleCheckCli.Run(["--rule-check", .. args], new StringReader(input), output, () => T);
        return (code, output.ToString());
    }

    [Fact]
    public void TurningOn_ShowsTheRisksAndNeedsYes()
    {
        var (code, output) = Run("no\n", "block");
        Assert.Equal(1, code);
        Assert.Contains("只能事后发现", output);
        Assert.Contains("Type YES", output);
        Assert.False(File.Exists(UserSettings.FilePath));
        Assert.Null(UserSettings.RuleCheck(out _));

        (code, output) = Run("YES\n", "block");
        Assert.Equal(0, code);
        Assert.Equal("Block", UserSettings.RuleCheck(out var problem));
        Assert.Null(problem);
    }

    [Fact]
    public void Yes_SkipsThePromptButStillPrintsTheNotice()
    {
        var (code, output) = Run("", "warn", "--yes");
        Assert.Equal(0, code);
        Assert.Contains("读取范围", output);
        Assert.Equal("Warn", UserSettings.RuleCheck(out _));
    }

    [Fact]
    public void Off_NeedsNoConfirmation_AndStatusReportsIt()
    {
        Run("", "block", "--yes");
        var (code, _) = Run("", "off");
        Assert.Equal(0, code);
        Assert.Equal(RuleCheckMode.Off, RuleCheckModes.Parse(UserSettings.RuleCheck(out _)));
        Assert.Contains("Rule check: Off", Run("").Output);
    }

    [Fact]
    public void Retry_TouchesTheMarker()
    {
        Assert.Null(RuleCheckRetry.RequestedUtc());
        Assert.Equal(0, Run("", "retry").Code);
        Assert.NotNull(RuleCheckRetry.RequestedUtc());
    }

    [Fact]
    public void Windows_AFileOthersCouldWriteIsIgnored_TheCliMakesItAdminOnly()
    {
        if (!OperatingSystem.IsWindows())
        {
            return; // ACLs exist only on Windows; CI runs this test there
        }

        Directory.CreateDirectory(_dir);
        File.WriteAllText(UserSettings.FilePath, """{"ruleCheck":"Off"}""");
        var info = new FileInfo(UserSettings.FilePath);
        var acl = info.GetAccessControl();
        acl.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
            new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.BuiltinUsersSid, null),
            System.Security.AccessControl.FileSystemRights.Modify, System.Security.AccessControl.AccessControlType.Allow));
        info.SetAccessControl(acl);
        Assert.False(UserSettings.IsAdminOnly(UserSettings.FilePath, out var why));
        Assert.NotNull(why);

        Run("", "warn", "--yes");
        Assert.True(UserSettings.IsAdminOnly(UserSettings.FilePath, out why), why);
        Assert.Equal("Warn", UserSettings.RuleCheck(out var problem));
        Assert.Null(problem);
    }

    [Fact]
    public void OtherKeysInTheFileAreKept()
    {
        Directory.CreateDirectory(_dir);
        File.WriteAllText(UserSettings.FilePath, """{"future":"x"}""");
        Run("", "warn", "--yes");
        Assert.Contains("\"future\"", File.ReadAllText(UserSettings.FilePath));
    }
}
