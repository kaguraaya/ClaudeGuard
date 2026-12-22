namespace ClaudeGuard.Tray.Models;

public sealed class AdapterInfo
{
    public string FriendlyName { get; set; } = string.Empty;

    public string InterfaceDescription { get; set; } = string.Empty;

    public string InterfaceType { get; set; } = string.Empty;

    public string InterfaceStatus { get; set; } = string.Empty;

    public string Manufacturer { get; set; } = "Unknown";

    public string MacAddress { get; set; } = string.Empty;

    public int InterfaceIndex { get; set; } = -1;

    public string InterfaceGuid { get; set; } = string.Empty;

    public string IPv4Address { get; set; } = string.Empty;

    public string IPv6Address { get; set; } = string.Empty;

    public string Gateway { get; set; } = string.Empty;

    public string DnsServers { get; set; } = string.Empty;

    public string DriverDescription { get; set; } = "Unknown";

    /// <summary>Vendor-keyword auto-detection result - not a security decision, purely a UI hint/pre-selection.</summary>
    public bool IsLikelyVpn { get; set; }

    public string MatchedVendorHint { get; set; } = string.Empty;

    public string IconGlyph { get; set; } = "\U0001F310"; // globe (generic) fallback
}
