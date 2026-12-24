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

    /// <summary>The leading fields of IP_ADAPTER_ADDRESSES_LH (stable since Windows XP SP1 / Vista).</summary>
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
