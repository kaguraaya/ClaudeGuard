using ClaudeGuard.Interop;

namespace ClaudeGuard.Tray.Services;

/// <summary>
/// Built-in vendor keyword list for pre-selecting a likely VPN adapter in the
/// selector UI. Purely a UI convenience/hint (higher confidence = pre-selected,
/// otherwise the user picks manually) - it never feeds into the service's own health
/// checks or firewall logic.
/// </summary>
public static class AdapterAutoDetector
{
    public static readonly IReadOnlyList<string> KnownVpnVendorKeywords = new[]
    {
        "Fortinet",
        "WireGuard",
        "OpenVPN",
        "Tailscale",
        "Cisco AnyConnect",
        "AnyConnect",
        "GlobalProtect",
        "SonicWall",
        "Palo Alto",
        "AWS Client VPN",
        "Azure VPN",
        "SoftEther",
        "NetMod"
    };

    /// <summary>Returns the matched vendor keyword, or null if none matched.</summary>
    public static string? DetectVendor(string description, string friendlyName)
    {
        foreach (var keyword in KnownVpnVendorKeywords)
        {
            if (AdapterPatternMatcher.IsMatch(description, new[] { keyword }) ||
                AdapterPatternMatcher.IsMatch(friendlyName, new[] { keyword }))
            {
                return keyword;
            }
        }

        return null;
    }
}
