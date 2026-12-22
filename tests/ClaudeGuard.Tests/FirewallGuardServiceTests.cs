using ClaudeGuard.Services;
using Xunit;

namespace ClaudeGuard.Tests;

/// <summary>
/// Regression coverage for a real incident: embedding a raw file path (containing '|'
/// as a separator, backslashes, spaces) directly into a Windows Firewall rule
/// Name/DisplayName caused every New-NetFirewallRule call for a VPN client allow rule
/// or a Claude/Node application-block rule to fail outright ("The name contains
/// invalid characters, or is an invalid length" / the equivalent COM ArgumentException),
/// silently weakening protection while flooding the log.
/// </summary>
public class FirewallGuardServiceTests
{
    [Theory]
    [InlineData(@"C:\Program Files\Fortinet\FortiClient\FortiSSLVPNdaemon.exe")]
    [InlineData(@"C:\Program Files\WindowsApps\Claude_1.0.0.0_x64__abc123\app\Claude.exe")]
    [InlineData("simple.exe")]
    public void SanitizeForRuleName_NeverProducesCharactersFirewallRejects(string input)
    {
        var sanitized = FirewallGuardService.SanitizeForRuleName(input);

        Assert.DoesNotContain('|', sanitized);
        Assert.DoesNotContain('\\', sanitized);
        Assert.DoesNotContain('/', sanitized);
        Assert.DoesNotContain(' ', sanitized);
        Assert.DoesNotContain(':', sanitized);
        Assert.NotEmpty(sanitized);
    }

    [Fact]
    public void SanitizeForRuleName_DifferentPaths_ProduceDifferentNames()
    {
        var a = FirewallGuardService.SanitizeForRuleName(@"C:\Program Files\A\App.exe");
        var b = FirewallGuardService.SanitizeForRuleName(@"C:\Program Files\B\App.exe");

        Assert.NotEqual(a, b);
    }
}
