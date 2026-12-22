using ClaudeGuard.Models;
using Xunit;

namespace ClaudeGuard.Tests;

public class SecurityProfileTests
{
    [Fact]
    public void DefaultProfile_MatchesPreviousHardcodedSecurityLevel()
    {
        var profile = SecurityProfile.CreateDefault();

        Assert.True(profile.RequireVpnAdapter);
        Assert.True(profile.RequireVpnTunnel);
        Assert.True(profile.RequireVpnRoute);
        Assert.True(profile.RequireClaudeTrafficThroughVpn);
        Assert.True(profile.RequireDnsProtection);
        Assert.True(profile.RequireIPv6Protection);
        Assert.True(profile.BlockOnIranGeoIp);
        Assert.True(profile.BlockOnGeoIpFailure);

        // Not part of the original hardcoded behavior - opt-in only.
        Assert.False(profile.BlockOnPublicIpChange);
    }

    [Fact]
    public void CompanyVpnProfile_IgnoresPublicIpCountrySignals_ForSplitTunnelSetups()
    {
        var profile = SecurityProfile.CreateCompanyVpn();

        Assert.True(profile.RequireVpnAdapter);
        Assert.True(profile.RequireVpnRoute);
        Assert.False(profile.BlockOnIranGeoIp);
        Assert.False(profile.BlockOnGeoIpFailure);
        Assert.False(profile.BlockOnPublicIpChange);
    }

    [Fact]
    public void SecurityPolicyConfig_GetActiveProfile_FallsBackToFirstProfile_WhenActiveNameMissing()
    {
        var config = new SecurityPolicyConfig
        {
            ActiveProfile = "Does Not Exist",
            Profiles = new List<SecurityProfile> { SecurityProfile.CreateCompanyVpn() }
        };

        var active = config.GetActiveProfile();

        Assert.Equal("Company VPN", active.Name);
    }
}
