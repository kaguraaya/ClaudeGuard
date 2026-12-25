using ClaudeGuard.Interop;
using Xunit;

namespace ClaudeGuard.Tests;

public class AdapterPatternMatcherTests
{
    [Theory]
    [InlineData("Fortinet SSL VPN Virtual Ethernet Adapter", "Fortinet")]
    [InlineData("fortinet ssl vpn virtual ethernet adapter", "Fortinet")] // case-insensitive
    [InlineData("Fortinet SSL VPN Virtual Ethernet Adapter #2", "Fortinet")] // Windows-renamed instance
    [InlineData("WireGuard Tunnel", "WireGuard")]
    public void IsMatch_PlainSubstringPattern_MatchesRegardlessOfCaseOrSuffix(string input, string pattern)
    {
        Assert.True(AdapterPatternMatcher.IsMatch(input, new[] { pattern }));
    }

    [Theory]
    [InlineData("Ethernet 2")]
    [InlineData("Ethernet 3")] // Windows renamed the adapter, alias no longer matches
    [InlineData("Wi-Fi")]
    [InlineData("Tailscale")]
    public void IsMatch_UnrelatedAdapterNames_DoNotMatchVpnPatterns(string input)
    {
        var patterns = new[] { "Fortinet", "SSL VPN", "NetMod", "WireGuard" };
        Assert.False(AdapterPatternMatcher.IsMatch(input, patterns));
    }

    [Fact]
    public void IsMatch_RegexPattern_MatchesAsRegex()
    {
        var patterns = new[] { "^Fortinet SSL VPN.*Adapter( #\\d+)?$" };

        Assert.True(AdapterPatternMatcher.IsMatch("Fortinet SSL VPN Virtual Ethernet Adapter", patterns));
        Assert.True(AdapterPatternMatcher.IsMatch("Fortinet SSL VPN Virtual Ethernet Adapter #2", patterns));
        Assert.False(AdapterPatternMatcher.IsMatch("Some Other Fortinet SSL VPN Adapter", patterns));
    }

    [Fact]
    public void IsMatch_InvalidRegexSyntax_FallsBackToLiteralSubstring()
    {
        // "(unbalanced" is not valid regex syntax but is still a reasonable literal
        // adapter-name fragment someone might configure.
        var patterns = new[] { "NetMod (unbalanced" };
        Assert.True(AdapterPatternMatcher.IsMatch("NetMod (unbalanced Adapter", patterns));
    }

    [Fact]
    public void IsMatch_EmptyOrNullInput_NeverMatches()
    {
        Assert.False(AdapterPatternMatcher.IsMatch("", new[] { "Fortinet" }));
        Assert.False(AdapterPatternMatcher.IsMatch(null!, new[] { "Fortinet" }));
    }

    [Fact]
    public void IsMatch_NoPatterns_ReturnsFalse()
    {
        Assert.False(AdapterPatternMatcher.IsMatch("Fortinet SSL VPN", Array.Empty<string>()));
    }
}
