using System.Text.Json.Nodes;
using ClaudeGuard.Tray.Models;
using ClaudeGuard.Tray.Services;
using Xunit;

namespace ClaudeGuard.Tray.Tests;

public class ClaudeDesktopClassifyTests
{
    [Theory]
    [InlineData(@"C:\Program Files\WindowsApps\Claude_1.0.0.0_x64__pzs8sxrjxfjjc\app\claude.exe", ClaudeDesktopKind.Msix)]
    [InlineData(@"C:\Users\u\AppData\Local\AnthropicClaude\app-0.9.1\claude.exe", ClaudeDesktopKind.Legacy)]
    [InlineData(@"C:\Users\u\AppData\Local\AnthropicClaude\claude.exe", ClaudeDesktopKind.Legacy)]
    // The Claude Code CLI shares the process name: never treated as Desktop.
    [InlineData(@"C:\Users\u\.local\bin\claude.exe", ClaudeDesktopKind.NotDesktop)]
    [InlineData(@"C:\Users\u\AppData\Local\Microsoft\WinGet\Packages\Anthropic.ClaudeCode_x\claude.exe", ClaudeDesktopKind.NotDesktop)]
    // A look-alike package from another publisher, or another file in the folder.
    [InlineData(@"C:\Program Files\WindowsApps\Claude_1.0.0.0_x64__otherpublisher\app\claude.exe", ClaudeDesktopKind.NotDesktop)]
    [InlineData(@"C:\Users\u\AppData\Local\AnthropicClaude\Update.exe", ClaudeDesktopKind.NotDesktop)]
    [InlineData(@"C:\Temp\AnthropicClaude-fake\claude.exe", ClaudeDesktopKind.NotDesktop)]
    [InlineData(null, ClaudeDesktopKind.NotDesktop)]
    public void OnlyDesktopInstallFoldersCount(string? path, ClaudeDesktopKind expected) =>
        Assert.Equal(expected, ClaudeProcessHelper.Classify(path));

    [Fact]
    public void LegacyLauncher_IsTheRootClaudeExe()
    {
        // Windows paths (the tray tests run on Windows).
        Assert.Equal(@"C:\Users\u\AppData\Local\AnthropicClaude\claude.exe",
            ClaudeProcessHelper.LegacyLauncher(@"C:\Users\u\AppData\Local\AnthropicClaude\app-0.9.1\claude.exe"));
        Assert.Null(ClaudeProcessHelper.LegacyLauncher(@"C:\Users\u\.local\bin\claude.exe"));
    }
}

public class StatusFileAndWindowTests
{
    private static readonly DateTime Now = new(2026, 12, 25, 4, 0, 0, DateTimeKind.Utc);

    private static string Doc(string state, DateTime utc, bool allBlocked = true) => new JsonObject
    {
        ["utc"] = utc.ToString("O"),
        ["state"] = state,
        ["reason"] = "r",
        ["generation"] = 7,
        ["evidence"] = new JsonObject { ["source"] = "adapters (v0.2)", ["paths"] = new JsonArray("TUN 'Meta'"), ["notes"] = new JsonArray("Clash Verge Rev: not checked: upstream") },
        ["enforcement"] = new JsonObject
        {
            ["allAppsBlocked"] = allBlocked,
            ["apps"] = new JsonArray(
                new JsonObject { ["path"] = @"C:\a\claude.exe", ["ipv4Blocked"] = true, ["ipv6Blocked"] = true },
                new JsonObject { ["path"] = @"C:\b\claude.exe", ["ipv4Blocked"] = true, ["ipv6Blocked"] = allBlocked }),
        },
        ["problems"] = new JsonArray(),
    }.ToJsonString();

    [Fact]
    public void FreshFile_MapsLikeThePipe_ButStale_IsNeverProtected()
    {
        var fresh = ControlStatusMapper.MapStatusFile(Doc("PathPermitted", Now.AddSeconds(-30)), Now);
        Assert.Equal(TrayState.Protected, fresh.State);
        Assert.Equal(2, fresh.Details!.AppsTotal);
        Assert.Equal([@"C:\a\claude.exe", @"C:\b\claude.exe"], fresh.Details.AppPaths);

        var stale = ControlStatusMapper.MapStatusFile(Doc("PathPermitted", Now.AddMinutes(-5)), Now);
        Assert.Equal(TrayState.ServiceUnavailable, stale.State);
        Assert.Null(stale.Snapshot);
        Assert.Equal(TrayState.Fault, ControlStatusMapper.MapStatusFile("{not json", Now).State);
        Assert.Equal(TrayState.Fault, ControlStatusMapper.MapStatusFile("[]", Now).State);
    }

    [Fact]
    public void Window_ShowsWfpFactsAndNotes_NotInheritedHealth()
    {
        var view = ControlStatusMapper.MapStatusFile(Doc("Blocked", Now, allBlocked: false), Now);
        var text = StatusWindowText.From(new PolledStatus(view.State, view.Snapshot, System.ServiceProcess.ServiceControllerStatus.Running, null, view.Reason, Live: false, view.Details));
        Assert.StartsWith("Blocked", text.State, StringComparison.Ordinal);
        Assert.Contains("generation 7", text.State, StringComparison.Ordinal);
        Assert.Contains("1 of 2", text.Apps, StringComparison.Ordinal);
        Assert.Contains("NOT all blocked", text.Apps, StringComparison.Ordinal);
        Assert.Contains("not live", text.Source, StringComparison.Ordinal);
        Assert.Contains("not checked: upstream", text.Notes, StringComparison.Ordinal);
        Assert.Equal("Unknown", text.RuleCheck);
    }

    [Theory]
    [InlineData("not-approved", "network policy")]
    [InlineData("direct-routing", "DIRECT")]
    [InlineData("rule-check", "rule check")]
    [InlineData("no-verified-path", "no verified path")]
    [InlineData(null, "no verified path")]
    public void Tooltip_SaysWhyItIsBlocked(string? cause, string expected)
    {
        var text = TrayIconFactory.Tooltip(TrayState.LockdownActive, null, cause);
        Assert.Contains(expected, text, StringComparison.Ordinal);
        Assert.True(text.Length <= 127);
    }
}
