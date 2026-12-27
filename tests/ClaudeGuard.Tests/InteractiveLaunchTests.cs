using Xunit;

namespace ClaudeGuard.Tests;

public sealed class InteractiveLaunchTests
{
    [Theory]
    [InlineData(true, new string[0], true)]          // the service manager starts it
    [InlineData(false, new string[0], false)]        // double-clicked: no backend
    [InlineData(false, new[] { "--console" }, true)] // developer console run
    [InlineData(false, new[] { "--CONSOLE" }, true)]
    [InlineData(false, new[] { "--unknown" }, false)]
    public void TheBackendRunsOnlyUnderTheServiceManagerOrWithConsole(bool isService, string[] args, bool allowed) =>
        Assert.Equal(allowed, InteractiveLaunch.BackendAllowed(args, isService));

    [Fact]
    public void TheMessageSaysWhatTheFileIsAndWhereTheTrayIs_InBothLanguages()
    {
        Assert.Contains("background service", InteractiveLaunch.Message, StringComparison.Ordinal);
        Assert.Contains("Start menu", InteractiveLaunch.Message, StringComparison.Ordinal);
        Assert.Contains("开始菜单", InteractiveLaunch.Message, StringComparison.Ordinal);
        Assert.Equal(2, InteractiveLaunch.ExitCode);
    }
}
