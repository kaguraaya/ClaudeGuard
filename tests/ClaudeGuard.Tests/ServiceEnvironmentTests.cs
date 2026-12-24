using System.Text.RegularExpressions;
using Xunit;

namespace ClaudeGuard.Tests;

/// <summary>
/// The service's registry environment (v0.3 footprint: a 4 MB gen0 GC budget) is set by
/// both install routes and by the CI scripts that stand in for them; they must agree.
/// </summary>
public class ServiceEnvironmentTests
{
    private const string Expected = "DOTNET_GCgen0size=400000";

    private static string RepoFile(string relative)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "ClaudeGuard.sln")))
        {
            dir = dir.Parent;
        }

        Assert.NotNull(dir);
        return File.ReadAllText(Path.Combine(dir!.FullName, relative));
    }

    [Theory]
    [InlineData("installer/ClaudeGuard.iss")]
    [InlineData("install.ps1")]
    [InlineData("scripts/ci/service-lifecycle.ps1")]
    [InlineData("scripts/soak/Invoke-Soak.ps1")]
    public void EveryRouteSetsTheSameGcBudget(string file)
    {
        var text = RepoFile(file);
        var values = Regex.Matches(text, @"DOTNET_GCgen0size=[0-9A-Fa-fx]+").Select(m => m.Value).Distinct().ToList();
        Assert.Equal([Expected], values);
    }

    [Fact]
    public void BudgetIsFourMegabytesInHex()
    {
        Assert.Equal(4 * 1024 * 1024, Convert.ToInt32(Expected.Split('=')[1], 16));
    }
}
