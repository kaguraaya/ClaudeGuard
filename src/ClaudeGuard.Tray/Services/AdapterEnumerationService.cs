using System.Management;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using ClaudeGuard.Tray.Models;
using Serilog;

namespace ClaudeGuard.Tray.Services;

/// <summary>
/// Enumerates every network adapter using .NET's NetworkInterface API (the same API
/// the service itself uses for adapter matching) plus WMI Win32_NetworkAdapter for the
/// manufacturer/driver fields .NET does not expose, correlated by MAC address. Purely
/// read-only presentation logic for the Tray's adapter selector UI - it never mutates
/// anything and is not part of the service's own health-check path.
/// </summary>
public static class AdapterEnumerationService
{
    public static List<AdapterInfo> EnumerateAll()
    {
        Log.Debug("EnumerateAll: starting adapter enumeration");
        var wmiByMac = LoadWmiAdapterInfo();

        List<NetworkInterface> nics;
        try
        {
            nics = NetworkInterface.GetAllNetworkInterfaces()
                .Where(nic => nic.NetworkInterfaceType != NetworkInterfaceType.Loopback)
                .ToList();
        }
        catch (Exception ex)
        {
            Log.Error(ex, "EnumerateAll: NetworkInterface.GetAllNetworkInterfaces() failed");
            return new List<AdapterInfo>();
        }

        var result = nics
            .Select(nic => BuildInfo(nic, wmiByMac))
            .OrderByDescending(a => a.IsLikelyVpn)
            .ThenBy(a => a.FriendlyName)
            .ToList();

        Log.Information("EnumerateAll: found {Count} adapter(s), {VpnCount} flagged as likely-VPN", result.Count, result.Count(a => a.IsLikelyVpn));
        if (result.Count == 0)
        {
            Log.Warning("EnumerateAll: zero adapters returned by NetworkInterface.GetAllNetworkInterfaces() (excluding loopback) - this is why the selector UI would show an empty list");
        }

        return result;
    }

    private static AdapterInfo BuildInfo(NetworkInterface nic, Dictionary<string, (string Manufacturer, string DriverDescription)> wmiByMac)
    {
        var ipProps = nic.GetIPProperties();
        var mac = nic.GetPhysicalAddress().ToString();

        var ipv4 = ipProps.UnicastAddresses.FirstOrDefault(a => a.Address.AddressFamily == AddressFamily.InterNetwork)?.Address.ToString() ?? string.Empty;
        var ipv6 = ipProps.UnicastAddresses.FirstOrDefault(a => a.Address.AddressFamily == AddressFamily.InterNetworkV6)?.Address.ToString() ?? string.Empty;
        var gateway = ipProps.GatewayAddresses.FirstOrDefault(g => g.Address.AddressFamily == AddressFamily.InterNetwork)?.Address.ToString() ?? string.Empty;
        var dns = string.Join(", ", ipProps.DnsAddresses.Select(a => a.ToString()));

        int index = -1;
        try { index = ipProps.GetIPv4Properties().Index; }
        catch (NetworkInformationException)
        {
            try { index = ipProps.GetIPv6Properties().Index; } catch (NetworkInformationException) { /* leave -1 */ }
        }

        var vendorMatch = AdapterAutoDetector.DetectVendor(nic.Description, nic.Name);
        var (manufacturer, driverDescription) = wmiByMac.TryGetValue(NormalizeMac(mac), out var wmiInfo) ? wmiInfo : ("Unknown", "Unknown");

        var info = new AdapterInfo
        {
            FriendlyName = nic.Name,
            InterfaceDescription = nic.Description,
            InterfaceType = nic.NetworkInterfaceType.ToString(),
            InterfaceStatus = nic.OperationalStatus.ToString(),
            Manufacturer = manufacturer,
            MacAddress = mac,
            InterfaceIndex = index,
            InterfaceGuid = nic.Id,
            IPv4Address = ipv4,
            IPv6Address = ipv6,
            Gateway = gateway,
            DnsServers = dns,
            DriverDescription = driverDescription,
            IsLikelyVpn = vendorMatch is not null,
            MatchedVendorHint = vendorMatch ?? string.Empty
        };

        info.IconGlyph = ChooseIcon(info, nic.NetworkInterfaceType);
        return info;
    }

    private static string ChooseIcon(AdapterInfo info, NetworkInterfaceType type)
    {
        if (info.IsLikelyVpn)
        {
            return "\U0001F512"; // 🔒 VPN
        }

        return type switch
        {
            NetworkInterfaceType.Wireless80211 => "\U0001F5F0", // best-effort Wi-Fi glyph (🛜 U+1F6DC not universally rendered - fallback kept simple)
            NetworkInterfaceType.Ethernet or NetworkInterfaceType.GigabitEthernet or NetworkInterfaceType.FastEthernetT => "\U0001F5A7", // 🖧 Ethernet
            NetworkInterfaceType.Tunnel or NetworkInterfaceType.Ppp => "\U0001F310", // 🌐 virtual/tunnel adapter
            _ => "\U0001F310"
        };
    }

    private static Dictionary<string, (string Manufacturer, string DriverDescription)> LoadWmiAdapterInfo()
    {
        var result = new Dictionary<string, (string, string)>(StringComparer.OrdinalIgnoreCase);
        try
        {
            // Bound how long WMI is allowed to take - without this, a slow/hung WMI
            // service can block the entire adapter list from ever appearing (looks
            // like "no adapters shown" from the UI, when it's actually just stuck
            // waiting on this call). Everything below already degrades to "Unknown"
            // manufacturer/driver on failure; a timeout is just another failure mode.
            using var searcher = new ManagementObjectSearcher(
                "SELECT MACAddress, Manufacturer, Name FROM Win32_NetworkAdapter WHERE MACAddress IS NOT NULL");
            searcher.Options.Timeout = TimeSpan.FromSeconds(5);
            using var collection = searcher.Get();
            foreach (ManagementBaseObject obj in collection)
            {
                using (obj)
                {
                    try
                    {
                        var mac = Convert.ToString(obj["MACAddress"]);
                        var manufacturer = Convert.ToString(obj["Manufacturer"]) ?? "Unknown";
                        var name = Convert.ToString(obj["Name"]) ?? "Unknown";
                        if (!string.IsNullOrEmpty(mac))
                        {
                            result[NormalizeMac(mac)] = (manufacturer, name);
                        }
                    }
                    catch (Exception ex)
                    {
                        Log.Debug(ex, "LoadWmiAdapterInfo: skipping malformed WMI adapter entry");
                    }
                }
            }
        }
        catch (Exception ex)
        {
            Log.Warning(ex, "LoadWmiAdapterInfo: WMI query failed or timed out - manufacturer/driver fields will show as 'Unknown', adapter list itself is unaffected");
        }

        Log.Debug("LoadWmiAdapterInfo: loaded {Count} WMI adapter record(s)", result.Count);
        return result;
    }

    private static string NormalizeMac(string mac) => mac.Replace(":", "").Replace("-", "").Trim().ToUpperInvariant();
}
