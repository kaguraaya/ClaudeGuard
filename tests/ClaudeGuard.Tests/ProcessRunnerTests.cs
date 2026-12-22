using ClaudeGuard.Interop;
using Xunit;

namespace ClaudeGuard.Tests;

public class ProcessRunnerTests
{
    [Theory]
    [InlineData("plain", "plain")]
    [InlineData("O'Brien", "O''Brien")]
    [InlineData("it's a 'test'", "it''s a ''test''")]
    [InlineData("", "")]
    public void PowerShellSingleQuoteEscape_DoublesEmbeddedQuotes(string input, string expected)
    {
        Assert.Equal(expected, ProcessRunner.PowerShellSingleQuoteEscape(input));
    }

    [Fact]
    public void BuildPowerShellArgs_WrapsScriptInNonInteractiveInvocation()
    {
        var args = ProcessRunner.BuildPowerShellArgs("Get-Process");

        Assert.Contains("-NoProfile", args);
        Assert.Contains("-NonInteractive", args);
        Assert.Contains("-ExecutionPolicy Bypass", args);
        Assert.Contains("Get-Process", args);
    }
}
