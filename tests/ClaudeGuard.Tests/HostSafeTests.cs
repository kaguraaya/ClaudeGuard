using System.Net;
using ClaudeGuard.HostSafe;
using Xunit;

namespace ClaudeGuard.Tests;

public class HostSafeTests
{
    [Theory]
    [InlineData("127.0.0.1", "loopback")]
    [InlineData("::1", "loopback")]
    [InlineData("0.0.0.0", "any-v4")]
    [InlineData("10.1.2.3", "private-v4")]
    [InlineData("172.20.0.1", "private-v4")]
    [InlineData("172.32.0.1", "public-v4")]
    [InlineData("192.168.1.1", "private-v4")]
    [InlineData("198.18.0.5", "fakeip-v4(198.18/15)")]
    [InlineData("198.20.0.5", "public-v4")]
    [InlineData("169.254.1.1", "linklocal-v4")]
    [InlineData("100.64.0.1", "cgnat-v4")]
    [InlineData("8.8.8.8", "public-v4")]
    [InlineData("::", "any-v6")]
    [InlineData("fe80::1", "linklocal-v6")]
    [InlineData("fd00::1", "ula-v6")]
    [InlineData("2001:db8::1", "public-v6")]
    [InlineData("::ffff:192.168.0.1", "private-v4")]
    public void AddressClass_NeverReturnsTheAddress(string ip, string expected)
    {
        var c = AddressClass.Of(IPAddress.Parse(ip));
        Assert.Equal(expected, c);
        Assert.DoesNotContain(ip, c, StringComparison.Ordinal);
    }

    [Fact]
    public void ProtectedApps_AreReadFromConfig_OtherFieldsIgnored()
    {
        var path = Path.Combine(Path.GetTempPath(), $"cg-hs-{Guid.NewGuid():N}.json");
        File.WriteAllText(path, """
            // comment
            { "Protection": { "ProtectedApps": [ "C:\\a\\claude.exe", 5, "C:\\b\\Claude.exe" ], "Backend": "Wfp" }, "Other": { "Secret": "x" }, }
            """);
        try
        {
            Assert.Equal([@"C:\a\claude.exe", @"C:\b\Claude.exe"], HostSafeDiagnostics.ProtectedAppsFromConfig(path));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("{\"Protection\":{\"ProtectedApps\":\"x\"}}")]
    [InlineData("{}")]
    public void ProtectedApps_BadOrMissing_IsEmpty(string json)
    {
        var path = Path.Combine(Path.GetTempPath(), $"cg-hs-{Guid.NewGuid():N}.json");
        File.WriteAllText(path, json);
        try
        {
            Assert.Empty(HostSafeDiagnostics.ProtectedAppsFromConfig(path));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void ProtectedApps_MissingFile_IsEmpty() =>
        Assert.Empty(HostSafeDiagnostics.ProtectedAppsFromConfig(Path.Combine(Path.GetTempPath(), "does-not-exist-cg.json")));
}
