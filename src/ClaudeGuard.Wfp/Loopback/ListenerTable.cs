using System.Buffers.Binary;
using System.Net;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace ClaudeGuard.Wfp.Loopback;

/// <summary>
/// Reads the system TCP listener table (GetExtendedTcpTable) and the owning processes'
/// image paths; for the optional rule check also local TCP/UDP endpoints. Only local
/// addresses, ports, PIDs, image paths and start times are read; nothing about remote
/// peers, payloads or other users' data.
/// </summary>
public static unsafe partial class ListenerTable
{
    private const int AfInet = 2;
    private const int AfInet6 = 23;
    private const int TcpTableOwnerPidListener = 3;
    private const int TcpTableOwnerPidAll = 5;
    private const int UdpTableOwnerPid = 1;
    private const uint ErrorInsufficientBuffer = 122;
    private const uint ProcessQueryLimitedInformation = 0x1000;
    private const uint Synchronize = 0x00100000;

    /// <summary>Every TCP listener (IPv4 and IPv6) with its owning process.</summary>
    public static IReadOnlyList<ListenerInfo> Read()
    {
        var raw = new List<(IPAddress Address, ushort Port, int Pid)>();
        ReadFamily(AfInet, raw);
        ReadFamily(AfInet6, raw);

        var processes = new Dictionary<int, (string? Path, DateTime? Start)>();
        var result = new List<ListenerInfo>(raw.Count);
        foreach (var (address, port, pid) in raw)
        {
            if (!processes.TryGetValue(pid, out var info))
            {
                processes[pid] = info = QueryProcess(pid);
            }

            result.Add(new ListenerInfo(address, port, pid, info.Path, info.Start));
        }

        return result;
    }

    /// <summary>
    /// Every local TCP endpoint (any state) and UDP endpoint with its owning PID: addresses
    /// and ports only, nothing about the remote side. Used by the optional rule check to
    /// tell which process a proxy core's connection came from.
    /// </summary>
    public static IReadOnlyList<(IPAddress Address, ushort Port, bool Udp, int Pid)> ReadLocalEndpoints()
    {
        var tcp = new List<(IPAddress, ushort, int)>();
        ReadFamily(AfInet, tcp, TcpTableOwnerPidAll, udp: false);
        ReadFamily(AfInet6, tcp, TcpTableOwnerPidAll, udp: false);
        var udp = new List<(IPAddress, ushort, int)>();
        ReadFamily(AfInet, udp, UdpTableOwnerPid, udp: true);
        ReadFamily(AfInet6, udp, UdpTableOwnerPid, udp: true);
        var result = new List<(IPAddress, ushort, bool, int)>(tcp.Count + udp.Count);
        result.AddRange(tcp.Select(t => (t.Item1, t.Item2, false, t.Item3)));
        result.AddRange(udp.Select(u => (u.Item1, u.Item2, true, u.Item3)));
        return result;
    }

    /// <summary>
    /// Every TCP connection (any state but listening) and UDP endpoint with its owning PID, for
    /// the first-use connection counts (<c>ClaudeConnections</c>). Of the remote side only the
    /// port of a loopback connection is kept (that is the local proxy's port): remote
    /// addresses are read by the API but never stored or passed on.
    /// </summary>
    public static IReadOnlyList<ConnectionRow> ReadConnections()
    {
        var rows = new List<ConnectionRow>();
        ReadConnectionFamily(AfInet, rows, udp: false);
        ReadConnectionFamily(AfInet6, rows, udp: false);
        ReadConnectionFamily(AfInet, rows, udp: true);
        ReadConnectionFamily(AfInet6, rows, udp: true);
        return rows;
    }

    private static void ReadConnectionFamily(int family, List<ConnectionRow> into, bool udp)
    {
        var tableClass = udp ? UdpTableOwnerPid : TcpTableOwnerPidAll;
        uint size = 0;
        var rc = Table(null, ref size, family, tableClass, udp);
        if (rc != ErrorInsufficientBuffer && rc != 0)
        {
            throw new System.ComponentModel.Win32Exception((int)rc, "GetExtendedTcpTable");
        }

        for (var attempt = 0; attempt < 4; attempt++)
        {
            size += 1024;
            var buffer = (byte*)NativeMemory.Alloc(size);
            try
            {
                rc = Table(buffer, ref size, family, tableClass, udp);
                if (rc == ErrorInsufficientBuffer)
                {
                    continue;
                }

                if (rc != 0)
                {
                    throw new System.ComponentModel.Win32Exception((int)rc, "GetExtendedTcpTable");
                }

                var span = new ReadOnlySpan<byte>(buffer, (int)size);
                if (udp)
                {
                    var list = new List<(IPAddress, ushort, int)>();
                    ParseUdp(span, family, list);
                    into.AddRange(list.Select(u => new ConnectionRow(u.Item1, u.Item2, null, ConnState.Udp, u.Item3)));
                }
                else
                {
                    ParseConnections(span, family, into);
                }

                return;
            }
            finally
            {
                NativeMemory.Free(buffer);
            }
        }

        throw new InvalidOperationException("GetExtendedTcpTable kept growing");
    }

    /// <summary>Parses the OWNER_PID_ALL tables with state; listeners are skipped. Internal for tests.</summary>
    internal static void ParseConnections(ReadOnlySpan<byte> table, int family, List<ConnectionRow> into)
    {
        var count = BinaryPrimitives.ReadUInt32LittleEndian(table);
        var v4 = family == AfInet;
        var rowSize = v4 ? 24 : 56;
        for (var i = 0; i < count; i++)
        {
            var row = table.Slice(4 + (i * rowSize), rowSize);
            IPAddress local, remote;
            ushort localPort, remotePort;
            uint state;
            int pid;
            if (v4)
            {
                state = BinaryPrimitives.ReadUInt32LittleEndian(row);
                local = new IPAddress(row.Slice(4, 4));
                localPort = PortFromDword(row.Slice(8, 4));
                remote = new IPAddress(row.Slice(12, 4));
                remotePort = PortFromDword(row.Slice(16, 4));
                pid = (int)BinaryPrimitives.ReadUInt32LittleEndian(row.Slice(20, 4));
            }
            else
            {
                local = new IPAddress(row[..16]);
                localPort = PortFromDword(row.Slice(20, 4));
                remote = new IPAddress(row.Slice(24, 16));
                remotePort = PortFromDword(row.Slice(44, 4));
                state = BinaryPrimitives.ReadUInt32LittleEndian(row.Slice(48, 4));
                pid = (int)BinaryPrimitives.ReadUInt32LittleEndian(row.Slice(52, 4));
            }

            var tcpState = state switch { 2 => ConnState.Listen, 3 => ConnState.SynSent, 5 => ConnState.Established, _ => ConnState.Other };
            if (tcpState == ConnState.Listen)
            {
                continue;
            }

            into.Add(new ConnectionRow(local, localPort, IPAddress.IsLoopback(remote) ? remotePort : null, tcpState, pid));
        }
    }

    /// <summary>
    /// Ports that <c>netsh interface portproxy</c> listens on (iphlpsvc forwards them). Read
    /// from the service's configuration in the registry; empty if none are configured.
    /// </summary>
    public static IReadOnlySet<ushort> PortProxyPorts()
    {
        var ports = new HashSet<ushort>();
        foreach (var kind in new[] { "v4tov4", "v4tov6", "v6tov4", "v6tov6" })
        {
            using var key = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\PortProxy\{kind}\tcp");
            if (key is null)
            {
                continue;
            }

            foreach (var name in key.GetValueNames())
            {
                // Value name: "<listenaddress>/<listenport>"
                var slash = name.LastIndexOf('/');
                if (slash >= 0 && ushort.TryParse(name.AsSpan(slash + 1), out var port))
                {
                    ports.Add(port);
                }
            }
        }

        return ports;
    }

    /// <summary>
    /// Opens a handle that becomes signalled when the process exits. Null if the process is
    /// gone or cannot be opened. The caller disposes it.
    /// </summary>
    public static ProcessExitHandle? OpenExitHandle(int pid, DateTime? expectedStartUtc)
    {
        var h = OpenProcess(Synchronize | ProcessQueryLimitedInformation, false, (uint)pid);
        if (h == 0)
        {
            return null;
        }

        // A PID can be reused: only trust the handle if it is still the same process.
        if (expectedStartUtc is not null && StartTime(h) != expectedStartUtc)
        {
            CloseHandle(h);
            return null;
        }

        return new ProcessExitHandle(h);
    }

    private static void ReadFamily(int family, List<(IPAddress, ushort, int)> into) =>
        ReadFamily(family, into, TcpTableOwnerPidListener, udp: false);

    private static uint Table(void* buffer, ref uint size, int family, int tableClass, bool udp) =>
        udp ? GetExtendedUdpTable(buffer, ref size, false, family, tableClass, 0) : GetExtendedTcpTable(buffer, ref size, false, family, tableClass, 0);

    private static void ReadFamily(int family, List<(IPAddress, ushort, int)> into, int tableClass, bool udp)
    {
        uint size = 0;
        var rc = Table(null, ref size, family, tableClass, udp);
        if (rc != ErrorInsufficientBuffer && rc != 0)
        {
            throw new System.ComponentModel.Win32Exception((int)rc, "GetExtendedTcpTable");
        }

        for (var attempt = 0; attempt < 4; attempt++)
        {
            size += 1024; // the table can grow between the two calls
            var buffer = (byte*)NativeMemory.Alloc(size);
            try
            {
                rc = Table(buffer, ref size, family, tableClass, udp);
                if (rc == ErrorInsufficientBuffer)
                {
                    continue;
                }

                if (rc != 0)
                {
                    throw new System.ComponentModel.Win32Exception((int)rc, "GetExtendedTcpTable");
                }

                if (udp)
                {
                    ParseUdp(new ReadOnlySpan<byte>(buffer, (int)size), family, into);
                }
                else
                {
                    Parse(new ReadOnlySpan<byte>(buffer, (int)size), family, into);
                }

                return;
            }
            finally
            {
                NativeMemory.Free(buffer);
            }
        }

        throw new InvalidOperationException("GetExtendedTcpTable kept growing");
    }

    /// <summary>Parses MIB_TCPTABLE_OWNER_PID / MIB_TCP6TABLE_OWNER_PID. Internal for tests.</summary>
    internal static void Parse(ReadOnlySpan<byte> table, int family, List<(IPAddress, ushort, int)> into)
    {
        var count = BinaryPrimitives.ReadUInt32LittleEndian(table);
        if (family == AfInet)
        {
            // MIB_TCPROW_OWNER_PID: state, localAddr, localPort, remoteAddr, remotePort, pid (6 × DWORD)
            const int rowSize = 24;
            for (var i = 0; i < count; i++)
            {
                var row = table.Slice(4 + (i * rowSize), rowSize);
                var address = new IPAddress(row.Slice(4, 4));
                var port = PortFromDword(row.Slice(8, 4));
                var pid = (int)BinaryPrimitives.ReadUInt32LittleEndian(row.Slice(20, 4));
                into.Add((address, port, pid));
            }
        }
        else
        {
            // MIB_TCP6ROW_OWNER_PID: localAddr[16], localScopeId, localPort, remoteAddr[16],
            // remoteScopeId, remotePort, state, pid
            const int rowSize = 56;
            for (var i = 0; i < count; i++)
            {
                var row = table.Slice(4 + (i * rowSize), rowSize);
                var address = new IPAddress(row[..16]);
                var port = PortFromDword(row.Slice(20, 4));
                var pid = (int)BinaryPrimitives.ReadUInt32LittleEndian(row.Slice(52, 4));
                into.Add((address, port, pid));
            }
        }
    }

    /// <summary>Parses MIB_UDPTABLE_OWNER_PID / MIB_UDP6TABLE_OWNER_PID. Internal for tests.</summary>
    internal static void ParseUdp(ReadOnlySpan<byte> table, int family, List<(IPAddress, ushort, int)> into)
    {
        var count = BinaryPrimitives.ReadUInt32LittleEndian(table);
        if (family == AfInet)
        {
            // MIB_UDPROW_OWNER_PID: localAddr, localPort, pid (3 × DWORD)
            const int rowSize = 12;
            for (var i = 0; i < count; i++)
            {
                var row = table.Slice(4 + (i * rowSize), rowSize);
                into.Add((new IPAddress(row[..4]), PortFromDword(row.Slice(4, 4)), (int)BinaryPrimitives.ReadUInt32LittleEndian(row.Slice(8, 4))));
            }
        }
        else
        {
            // MIB_UDP6ROW_OWNER_PID: localAddr[16], localScopeId, localPort, pid
            const int rowSize = 28;
            for (var i = 0; i < count; i++)
            {
                var row = table.Slice(4 + (i * rowSize), rowSize);
                into.Add((new IPAddress(row[..16]), PortFromDword(row.Slice(20, 4)), (int)BinaryPrimitives.ReadUInt32LittleEndian(row.Slice(24, 4))));
            }
        }
    }

    /// <summary>The port is in network byte order in the low 16 bits of the DWORD.</summary>
    private static ushort PortFromDword(ReadOnlySpan<byte> dword) => BinaryPrimitives.ReadUInt16BigEndian(dword[..2]);

    /// <summary>A process's image path (Win32 form) and start time; nulls if it is gone or cannot be opened.</summary>
    public static (string? Path, DateTime? Start) ProcessImage(int pid) => QueryProcess(pid);

    private static (string? Path, DateTime? Start) QueryProcess(int pid)
    {
        if (pid is 0 or 4)
        {
            return (null, null);
        }

        var h = OpenProcess(ProcessQueryLimitedInformation, false, (uint)pid);
        if (h == 0)
        {
            return (null, null);
        }

        try
        {
            var buffer = stackalloc char[1024];
            var length = 1024u;
            var path = QueryFullProcessImageNameW(h, 0, buffer, ref length) ? new string(buffer, 0, (int)length) : null;
            return (path, StartTime(h));
        }
        finally
        {
            CloseHandle(h);
        }
    }

    /// <summary>
    /// NT device name of each drive letter ("\Device\HarddiskVolume3" -> "C:"), for turning
    /// native image paths (QueryFullProcessImageNameW flag 1, which older Mihomo and sing-box
    /// report) into Win32 paths. Empty off Windows.
    /// </summary>
    public static IReadOnlyDictionary<string, string> DosDeviceMap()
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (!OperatingSystem.IsWindows())
        {
            return map;
        }

        var buffer = stackalloc char[1024];
        for (var letter = 'A'; letter <= 'Z'; letter++)
        {
            var drive = $"{letter}:";
            var n = QueryDosDeviceW(drive, buffer, 1024);
            if (n > 0)
            {
                // The first of the NUL-separated targets is the current one.
                var target = new string(buffer);
                if (target.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase))
                {
                    map.TryAdd(target, drive);
                }
            }
        }

        return map;
    }

    /// <summary>"\Device\HarddiskVolume3\x\a.exe" -> "C:\x\a.exe" with <paramref name="map"/>; null if no device matches.</summary>
    public static string? NativeToWin32(string path, IReadOnlyDictionary<string, string> map)
    {
        foreach (var (device, drive) in map)
        {
            if (path.Length > device.Length && path[device.Length] == '\\' && path.StartsWith(device, StringComparison.OrdinalIgnoreCase))
            {
                return drive + path[device.Length..];
            }
        }

        return null;
    }

    private static DateTime? StartTime(nint process) =>
        GetProcessTimes(process, out var creation, out _, out _, out _) ? DateTime.FromFileTimeUtc(creation) : null;

    [LibraryImport("iphlpapi.dll")]
    private static partial uint GetExtendedTcpTable(void* table, ref uint size, [MarshalAs(UnmanagedType.Bool)] bool order, int family, int tableClass, uint reserved);

    [LibraryImport("iphlpapi.dll")]
    private static partial uint GetExtendedUdpTable(void* table, ref uint size, [MarshalAs(UnmanagedType.Bool)] bool order, int family, int tableClass, uint reserved);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial nint OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, uint pid);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool QueryFullProcessImageNameW(nint process, uint flags, char* name, ref uint size);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetProcessTimes(nint process, out long creation, out long exit, out long kernel, out long user);

    [LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    private static partial uint QueryDosDeviceW(string deviceName, char* targetPath, uint max);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool CloseHandle(nint handle);
}

public enum ConnState { Established, SynSent, Other, Listen, Udp }

/// <summary>One connection: local end, the remote port only when the peer is loopback, state, owner.</summary>
public sealed record ConnectionRow(IPAddress Local, ushort LocalPort, ushort? LoopbackRemotePort, ConnState State, int Pid);

/// <summary>A process handle usable with <see cref="ThreadPool.RegisterWaitForSingleObject(WaitHandle, WaitOrTimerCallback, object?, int, bool)"/>.</summary>
public sealed class ProcessExitHandle : WaitHandle
{
    internal ProcessExitHandle(nint handle)
    {
        SafeWaitHandle = new Microsoft.Win32.SafeHandles.SafeWaitHandle(handle, ownsHandle: true);
    }
}
