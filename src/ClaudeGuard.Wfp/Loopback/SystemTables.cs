using System.Runtime.InteropServices;

namespace ClaudeGuard.Wfp.Loopback;

/// <summary>
/// Cheap reads of the process list and the network adapter list for the periodic path
/// verification (every few seconds, for the life of the service). The framework's
/// <c>Process.GetProcesses</c> builds an object per process and per thread (~200 KB per
/// call on a CI runner) and <c>NetworkInterface.GetIPProperties</c> costs ~10 ms of CPU per
/// call; these read the same facts with no managed allocation per entry.
/// </summary>
public static unsafe partial class SystemTables
{
    /// <summary>
    /// PIDs of running processes whose image name (without ".exe", case-insensitive) passes
    /// <paramref name="wanted"/>; only the matches allocate. Null if the snapshot failed.
    /// </summary>
    public static List<(int Pid, string Name)>? FindProcesses(Func<ReadOnlySpan<char>, bool> wanted)
    {
        if (!OperatingSystem.IsWindows())
        {
            return null;
        }

        var snapshot = CreateToolhelp32Snapshot(Th32csSnapProcess, 0);
        if (snapshot == -1)
        {
            return null;
        }

        try
        {
            var result = new List<(int, string)>();
            ProcessEntry32W entry = default;
            entry.Size = (uint)sizeof(ProcessEntry32W);
            for (var ok = Process32FirstW(snapshot, ref entry); ok; ok = Process32NextW(snapshot, ref entry))
            {
                var name = ImageName(ref entry);
                if (name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                {
                    name = name[..^4];
                }

                if (!name.IsEmpty && wanted(name))
                {
                    result.Add(((int)entry.ProcessId, name.ToString()));
                }
            }

            return result;
        }
        finally
        {
            ListenerTable.CloseHandle(snapshot);
        }
    }

    private static ReadOnlySpan<char> ImageName(ref ProcessEntry32W entry)
    {
        var all = MemoryMarshal.CreateReadOnlySpan(ref entry.ExeFile[0], 260);
        var end = all.IndexOf('\0');
        return end < 0 ? all : all[..end];
    }

    /// <summary>
    /// Every network adapter with IPv4 or IPv6 enabled, as <c>NetworkInterface.GetAllNetworkInterfaces</c>
    /// lists them, hidden ones included (one <c>GetAdaptersAddresses</c> call): friendly name (alias), operational status up,
    /// and the interface index (the IPv4 index if IPv4 is enabled, else the IPv6 index, as
    /// <c>GetIPv4Properties().Index</c> / <c>GetIPv6Properties().Index</c> give). Null on failure.
    /// </summary>
    public static List<(string Alias, bool Up, uint IfIndex)>? ReadAdapters()
    {
        if (!OperatingSystem.IsWindows())
        {
            return null;
        }

        // Skip unicast, anycast, multicast and DNS server lists (only the adapter rows are
        // read); include hidden interfaces, as the framework does (GAA_FLAG_INCLUDE_ALL_INTERFACES).
        const uint flags = 0x1 | 0x2 | 0x4 | 0x8 | 0x100;
        var size = 16u * 1024;
        for (var attempt = 0; attempt < 4; attempt++)
        {
            var buffer = NativeMemory.Alloc(size);
            try
            {
                var rc = GetAdaptersAddresses(0, flags, 0, buffer, ref size);
                if (rc == ErrorBufferOverflow)
                {
                    continue;
                }

                if (rc == ErrorNoData)
                {
                    return [];
                }

                if (rc != 0)
                {
                    return null;
                }

                var result = new List<(string, bool, uint)>();
                for (var a = (AdapterAddresses*)buffer; a != null; a = a->Next)
                {
                    if ((a->Flags & (Ipv4Enabled | Ipv6Enabled)) == 0)
                    {
                        continue; // no IP at all: the framework's GetIPv4/IPv6Properties fail for these
                    }

                    var alias = a->FriendlyName == null ? string.Empty : new string(a->FriendlyName);
                    var index = (a->Flags & Ipv4Enabled) != 0 ? a->IfIndex : a->Ipv6IfIndex;
                    result.Add((alias, a->OperStatus == IfOperStatusUp, index));
                }

                return result;
            }
            finally
            {
                NativeMemory.Free(buffer);
            }
        }

        return null;
    }

    /// <summary>
    /// Per interface: index, up, loopback, and how many DNS servers Windows has for it (the
    /// IPv6 placeholders fec0:0:0:ffff::1-3 that Windows sets when none is configured are not
    /// counted). Addresses are not returned. Null if the call failed or not on Windows.
    /// </summary>
    public static List<(uint IfIndex, bool Up, bool Loopback, int DnsServers)>? ReadDnsServerCounts()
    {
        if (!OperatingSystem.IsWindows())
        {
            return null;
        }

        // Skip unicast, anycast and multicast lists; keep DNS servers; include hidden interfaces.
        const uint flags = 0x1 | 0x2 | 0x4 | 0x100;
        var size = 16u * 1024;
        for (var attempt = 0; attempt < 4; attempt++)
        {
            var buffer = NativeMemory.Alloc(size);
            try
            {
                var rc = GetAdaptersAddresses(0, flags, 0, buffer, ref size);
                if (rc == ErrorBufferOverflow)
                {
                    continue;
                }

                if (rc == ErrorNoData)
                {
                    return [];
                }

                if (rc != 0)
                {
                    return null;
                }

                var result = new List<(uint, bool, bool, int)>();
                for (var a = (AdapterAddresses*)buffer; a != null; a = a->Next)
                {
                    var count = 0;
                    // IP_ADAPTER_DNS_SERVER_ADDRESS: Next @8, SOCKET_ADDRESS { sockaddr* @16 }.
                    for (var d = (byte*)a->FirstDnsServerAddress; d != null && count < 64; d = *(byte**)(d + 8))
                    {
                        var sa = *(byte**)(d + 16);
                        if (sa != null && !IsPlaceholderV6(sa))
                        {
                            count++;
                        }
                    }

                    var index = (a->Flags & Ipv4Enabled) != 0 ? a->IfIndex : a->Ipv6IfIndex;
                    result.Add((index, a->OperStatus == IfOperStatusUp, a->IfType == IfTypeSoftwareLoopback, count));
                }

                return result;
            }
            finally
            {
                NativeMemory.Free(buffer);
            }
        }

        return null;
    }

    /// <summary>
    /// Per interface: LUID, up, interface type, unicast addresses and gateways (one
    /// <c>GetAdaptersAddresses</c> call). For the approved-network check only: the addresses
    /// are compared in memory and never logged. Null if the call failed or not on Windows.
    /// </summary>
    public static List<AdapterFacts>? ReadAdapterFacts()
    {
        if (!OperatingSystem.IsWindows())
        {
            return null;
        }

        // Skip anycast, multicast and DNS servers; include gateways and hidden interfaces.
        const uint flags = 0x2 | 0x4 | 0x8 | 0x80 | 0x100;
        var size = 16u * 1024;
        for (var attempt = 0; attempt < 4; attempt++)
        {
            var buffer = NativeMemory.Alloc(size);
            try
            {
                var rc = GetAdaptersAddresses(0, flags, 0, buffer, ref size);
                if (rc == ErrorBufferOverflow)
                {
                    continue;
                }

                if (rc == ErrorNoData)
                {
                    return [];
                }

                if (rc != 0)
                {
                    return null;
                }

                var result = new List<AdapterFacts>();
                for (var a = (AdapterAddresses*)buffer; a != null; a = a->Next)
                {
                    if (a->Length < (uint)sizeof(AdapterAddresses))
                    {
                        return null; // a layout without the LUID: do not guess
                    }

                    // IP_ADAPTER_UNICAST_ADDRESS / IP_ADAPTER_GATEWAY_ADDRESS: Next @8, SOCKET_ADDRESS { sockaddr* @16 }.
                    result.Add(new AdapterFacts(a->Luid, a->OperStatus == IfOperStatusUp, a->IfType,
                        Addresses((byte*)a->FirstUnicastAddress), Addresses((byte*)a->FirstGatewayAddress)));
                }

                return result;
            }
            finally
            {
                NativeMemory.Free(buffer);
            }
        }

        return null;
    }

    private static IReadOnlyList<System.Net.IPAddress> Addresses(byte* first)
    {
        var list = new List<System.Net.IPAddress>();
        for (var e = first; e != null && list.Count < 64; e = *(byte**)(e + 8))
        {
            var sa = *(byte**)(e + 16);
            if (sa == null)
            {
                continue;
            }

            switch (*(ushort*)sa)
            {
                case 2: // AF_INET: sin_addr @4
                    list.Add(new System.Net.IPAddress(new ReadOnlySpan<byte>(sa + 4, 4)));
                    break;
                case 23: // AF_INET6: sin6_addr @8
                    list.Add(new System.Net.IPAddress(new ReadOnlySpan<byte>(sa + 8, 16)));
                    break;
            }
        }

        return list;
    }

    /// <summary>fec0:0:0:ffff::1, ::2, ::3: Windows' default IPv6 DNS servers when none is configured.</summary>
    private static bool IsPlaceholderV6(byte* sockaddr)
    {
        if (*(ushort*)sockaddr != 23)
        {
            return false;
        }

        var addr = sockaddr + 8;
        ReadOnlySpan<byte> prefix = [0xfe, 0xc0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0];
        return new ReadOnlySpan<byte>(addr, 15).SequenceEqual(prefix) && addr[15] is >= 1 and <= 3;
    }

    private const uint IfTypeSoftwareLoopback = 24;
    private const uint Th32csSnapProcess = 0x2;
    private const uint ErrorBufferOverflow = 111;
    private const uint ErrorNoData = 232;
    private const uint Ipv4Enabled = 0x80;
    private const uint Ipv6Enabled = 0x100;
    private const int IfOperStatusUp = 1;

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessEntry32W
    {
        public uint Size;
        public uint Usage;
        public uint ProcessId;
        public nuint DefaultHeapId;
        public uint ModuleId;
        public uint Threads;
        public uint ParentProcessId;
        public int PriClassBase;
        public uint Flags;
        public fixed char ExeFile[260];
    }

    /// <summary>The leading fields of IP_ADAPTER_ADDRESSES_LH, up to Luid (stable since Windows Vista).</summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct AdapterAddresses
    {
        public uint Length;
        public uint IfIndex;
        public AdapterAddresses* Next;
        public byte* AdapterName;
        public void* FirstUnicastAddress;
        public void* FirstAnycastAddress;
        public void* FirstMulticastAddress;
        public void* FirstDnsServerAddress;
        public char* DnsSuffix;
        public char* Description;
        public char* FriendlyName;
        public fixed byte PhysicalAddress[8];
        public uint PhysicalAddressLength;
        public uint Flags;
        public uint Mtu;
        public uint IfType;
        public int OperStatus;
        public uint Ipv6IfIndex;
        public fixed uint ZoneIndices[16];
        public void* FirstPrefix;
        public ulong TransmitLinkSpeed;
        public ulong ReceiveLinkSpeed;
        public void* FirstWinsServerAddress;
        public void* FirstGatewayAddress;
        public uint Ipv4Metric;
        public uint Ipv6Metric;
        public ulong Luid;
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial nint CreateToolhelp32Snapshot(uint flags, uint processId);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool Process32FirstW(nint snapshot, ref ProcessEntry32W entry);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool Process32NextW(nint snapshot, ref ProcessEntry32W entry);

    [LibraryImport("iphlpapi.dll")]
    private static partial uint GetAdaptersAddresses(uint family, uint flags, nint reserved, void* addresses, ref uint size);
}

/// <summary>One interface's local facts for the approved-network check (never logged).</summary>
public sealed record AdapterFacts(ulong Luid, bool Up, uint IfType, IReadOnlyList<System.Net.IPAddress> Unicast, IReadOnlyList<System.Net.IPAddress> Gateways)
{
    public const uint SoftwareLoopback = 24;
    public const uint PropVirtual = 53;
    public const uint Tunnel = 131;
}
