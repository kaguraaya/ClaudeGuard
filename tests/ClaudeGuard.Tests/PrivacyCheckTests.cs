using System.Text;
using ClaudeGuard.Privacy;
using Xunit;

namespace ClaudeGuard.Tests;

public class PrivacyCheckTests
{
    private static (IReadOnlySet<string> Set, string? Problem) Parse(string json) => ClaudeCodePrivacyCheck.ParseSettingsEnv(Encoding.UTF8.GetBytes(json));

    [Fact]
    public void SettingsEnv_ReadsOnlyTheKnownNames_AndNoValues()
    {
        var (set, problem) = Parse("""
            {
              // comments are allowed in settings.json
              "model": "x",
              "env": {
                "ANTHROPIC_AUTH_TOKEN": "sk-secret-value",
                "DISABLE_TELEMETRY": "0",
                "DISABLE_ERROR_REPORTING": "",
                "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": 1,
                "nested": { "DISABLE_ERROR_REPORTING": "1" }
              },
              "permissions": { "allow": ["Read(~/.zshrc)"] },
            }
            """);
        Assert.Null(problem);
        // "0" still switches it off (documented); empty and non-string values do not count.
        Assert.Equal([ClaudeCodePrivacyCheck.DisableTelemetry], set);
    }

    [Theory]
    [InlineData("not json", "not valid JSON")]
    [InlineData("[1]", "not a JSON object")]
    public void SettingsEnv_BadFile_IsAProblemNotACrash(string json, string expected) =>
        Assert.Contains(expected, Parse(json).Problem, StringComparison.Ordinal);

    [Fact]
    public void Assess_NamesWhereEachSwitchIsSet_AndHintsOnlyWhenSomethingIsOn()
    {
        string? None(string _) => null;
        var on = ClaudeCodePrivacyCheck.Assess(None, None, None, new HashSet<string>(), null);
        Assert.False(on.TelemetryOff);
        Assert.False(on.ErrorReportsOff);
        Assert.StartsWith("To turn them off", on.Notes[0], StringComparison.Ordinal);

        var off = ClaudeCodePrivacyCheck.Assess(
            n => n == ClaudeCodePrivacyCheck.DisableNonessential ? "false" : null,
            n => n == ClaudeCodePrivacyCheck.DisableTelemetry ? "1" : null,
            None,
            new HashSet<string> { ClaudeCodePrivacyCheck.DisableTelemetry },
            null);
        Assert.True(off.TelemetryOff);
        Assert.True(off.ErrorReportsOff);
        Assert.DoesNotContain(off.Notes, n => n.StartsWith("To turn them off", StringComparison.Ordinal));
        Assert.Equal([SwitchSource.UserEnvironment, SwitchSource.UserSettings], off.Switches.Single(s => s.Variable == ClaudeCodePrivacyCheck.DisableTelemetry).SetIn);
    }

    [Fact]
    public void ErrorReportingAlone_LeavesUsageMetricsOn()
    {
        var r = ClaudeCodePrivacyCheck.Assess(n => n == ClaudeCodePrivacyCheck.DisableErrorReporting ? "1" : null, _ => null, _ => null, new HashSet<string>(), null);
        Assert.False(r.TelemetryOff);
        Assert.True(r.ErrorReportsOff);
    }

    [Fact]
    public void MissingFile_IsNotAProblem() =>
        Assert.Equal((0, (string?)null), (ClaudeCodePrivacyCheck.ReadSettingsEnv(Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"), "settings.json")) is var r ? (r.Set.Count, r.Problem) : default));
}
