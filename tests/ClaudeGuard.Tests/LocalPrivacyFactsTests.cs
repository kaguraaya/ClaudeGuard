using ClaudeGuard.Privacy;
using Xunit;

namespace ClaudeGuard.Tests;

public sealed class LocalPrivacyFactsTests
{
    [Fact]
    public void FindsKnownToolsByCommand_AndNothingElse()
    {
        var files = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            Path.Combine("npm", "ccusage.cmd"),
            Path.Combine("py", "cmonitor.exe"),
            Path.Combine("py", "ccm.exe"), // too generic a name: not used
        };
        var tools = LocalPrivacyFacts.FindTools(["npm", " py ", "", "npm"], files.Contains);
        Assert.Equal(["ccusage", "cmonitor"], tools.Select(t => t.Command));
        Assert.Empty(LocalPrivacyFacts.FindTools(["py"], p => p.EndsWith("ccm.exe", StringComparison.Ordinal)));
        Assert.Empty(LocalPrivacyFacts.FindTools(["x"], _ => throw new UnauthorizedAccessException()));
    }

    [Fact]
    public void Location_ReadsOnlyConsentValues_AndNamesNoPath()
    {
        var values = new Dictionary<string, string>
        {
            ["HKLM|" + LocalPrivacyFacts.ConsentStore] = "Allow",
            ["HKCU|" + LocalPrivacyFacts.ConsentStore] = "Deny",
            ["HKCU|" + LocalPrivacyFacts.ConsentStore + @"\Claude_pzs8sxrjxfjjc"] = "Deny",
            ["HKCU|" + LocalPrivacyFacts.ConsentStore + @"\NonPackaged\C:#Users#someone#AppData#Local#AnthropicClaude#claude.exe"] = "Allow",
        };
        var location = LocalPrivacyFacts.ReadLocation(
            (hive, key) => values.GetValueOrDefault(hive + "|" + key),
            (hive, key) => key.EndsWith("NonPackaged", StringComparison.Ordinal)
                ? ["C:#Users#someone#AppData#Local#AnthropicClaude#claude.exe", "C:#Tools#other.exe"]
                : ["Microsoft.WindowsMaps_8wekyb3d8bbwe", "Claude_pzs8sxrjxfjjc"]);

        Assert.Equal("Allow", location.Device);
        Assert.Null(location.DesktopApps);
        Assert.Equal(["Claude (Store app): off", "claude.exe (desktop app): on"], location.ClaudeEntries);

        var notes = string.Join("\n", LocalPrivacyFacts.Notes([], location));
        Assert.Contains("location services on; apps off; desktop apps not set", notes);
        Assert.DoesNotContain("someone", notes);
        Assert.Contains("neither changes nor fakes location", notes);
    }

    [Fact]
    public void ToolNote_SaysWhatClaudeGuardDoesNotDo()
    {
        var note = LocalPrivacyFacts.Notes([new ThirdPartyTool("ccusage (npm)", "ccusage", @"C:\npm\ccusage.cmd")], null)[0];
        Assert.Contains("not a protected Claude program", note);
        Assert.DoesNotContain(@"C:\npm", note); // the note names the tool, not where it is
    }
}
