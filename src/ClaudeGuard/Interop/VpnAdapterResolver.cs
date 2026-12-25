using System.Net.NetworkInformation;
using ClaudeGuard.Models;

namespace ClaudeGuard.Interop;

/// <summary>
/// Re-resolves a structured <see cref="VpnAdapterSelection"/> against the CURRENT
/// (freshly re-enumerated, never cached) adapter list, trying each identifier in order
/// of stability: GUID, then MAC address, then InterfaceDescription, then
/// InterfaceIndex, then the last-known friendly alias. Any one surviving is enough to
/// find the adapter again after Windows renames it.
/// </summary>
public static class VpnAdapterResolver
{
    public static NetworkInterface? Resolve(VpnAdapterSelection selection, IReadOnlyList<NetworkInterface> currentAdapters)
    {
        if (selection.IsEmpty)
        {
            return null;
        }

        if (!string.IsNullOrEmpty(selection.Guid))
        {
            var byGuid = currentAdapters.FirstOrDefault(a => string.Equals(a.Id, selection.Guid, StringComparison.OrdinalIgnoreCase));
            if (byGuid is not null)
            {
                return byGuid;
            }
        }

        if (!string.IsNullOrEmpty(selection.MacAddress))
        {
            var byMac = currentAdapters.FirstOrDefault(a => string.Equals(NormalizeMac(a.GetPhysicalAddress().ToString()), NormalizeMac(selection.MacAddress), StringComparison.OrdinalIgnoreCase));
            if (byMac is not null)
            {
                return byMac;
            }
        }

        if (!string.IsNullOrEmpty(selection.Description))
        {
            var byDescription = currentAdapters.FirstOrDefault(a => string.Equals(a.Description, selection.Description, StringComparison.OrdinalIgnoreCase));
            if (byDescription is not null)
            {
                return byDescription;
            }
        }

        if (selection.InterfaceIndex >= 0)
        {
            var byIndex = currentAdapters.FirstOrDefault(a => TryGetInterfaceIndex(a) == selection.InterfaceIndex);
            if (byIndex is not null)
            {
                return byIndex;
            }
        }

        if (!string.IsNullOrEmpty(selection.LastKnownAlias))
        {
            var byAlias = currentAdapters.FirstOrDefault(a => string.Equals(a.Name, selection.LastKnownAlias, StringComparison.OrdinalIgnoreCase));
            if (byAlias is not null)
            {
                return byAlias;
            }
        }

        return null;
    }

    private static string NormalizeMac(string mac) => mac.Replace(":", "").Replace("-", "").Trim();

    private static int TryGetInterfaceIndex(NetworkInterface adapter)
    {
        try
        {
            return adapter.GetIPProperties().GetIPv4Properties().Index;
        }
        catch (NetworkInformationException)
        {
            try
            {
                return adapter.GetIPProperties().GetIPv6Properties().Index;
            }
            catch (NetworkInformationException)
            {
                return -1;
            }
        }
    }
}
