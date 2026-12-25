using System.Runtime.InteropServices;

namespace ClaudeGuard.Interop;

/// <summary>
/// P/Invoke wrapper around iphlpapi.dll used to determine which local interface
/// the OS would actually use to reach a destination (i.e. the real default route),
/// independent of what NetworkInterface.GetIPProperties() reports as configured.
/// </summary>
internal static class IpHelper
{
    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern int GetBestInterface(uint dwDestAddr, out int pdwBestIfIndex);

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern int ConvertInterfaceLuidToIndex(in ulong luid, out uint index);

    /// <summary>The interface index of a LUID, or null if there is no such interface.</summary>
    public static int? IndexOfLuid(ulong luid) =>
        OperatingSystem.IsWindows() && ConvertInterfaceLuidToIndex(luid, out var index) == 0 ? (int)index : null;

    /// <summary>
    /// Returns the interface index Windows would use to route to 0.0.0.0 (the default route),
    /// or null if it could not be determined.
    /// </summary>
    public static int? GetDefaultRouteInterfaceIndex()
    {
        // Destination 0.0.0.0 => asks the routing table for the default-route interface.
        int result = GetBestInterface(0, out int ifIndex);
        return result == 0 ? ifIndex : null;
    }
}
