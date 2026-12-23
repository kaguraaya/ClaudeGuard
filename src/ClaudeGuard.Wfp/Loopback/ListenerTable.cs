using System.Buffers.Binary;
using System.Net;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace ClaudeGuard.Wfp.Loopback;

/// <summary>
/// Reads the system TCP listener table (GetExtendedTcpTable, listeners only) and the
/// owning processes' image paths. Only addresses, ports, PIDs, image paths and start
/// times are read; nothing about connections, payloads or other users' data.
/// </summary>
public static unsafe partial class ListenerTable
{
    private const int AfInet = 2;
    private const int AfInet6 = 23;
    private const int TcpTableOwnerPidListener = 3;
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

    private static void ReadFamily(int family, List<(IPAddress, ushort, int)> into)
    {
        uint size = 0;
        var rc = GetExtendedTcpTable(null, ref size, false, family, TcpTableOwnerPidListener, 0);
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
                rc = GetExtendedTcpTable(buffer, ref size, false, family, TcpTableOwnerPidListener, 0);
                if (rc == ErrorInsufficientBuffer)
                {
                    continue;
                }

                if (rc != 0)
                {
                    throw new System.ComponentModel.Win32Exception((int)rc, "GetExtendedTcpTable");
                }

                Parse(new ReadOnlySpan<byte>(buffer, (int)size), family, into);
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

    private static DateTime? StartTime(nint process) =>
        GetProcessTimes(process, out var creation, out _, out _, out _) ? DateTime.FromFileTimeUtc(creation) : null;

    [LibraryImport("iphlpapi.dll")]
    private static partial uint GetExtendedTcpTable(void* table, ref uint size, [MarshalAs(UnmanagedType.Bool)] bool order, int family, int tableClass, uint reserved);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial nint OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, uint pid);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool QueryFullProcessImageNameW(nint process, uint flags, char* name, ref uint size);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetProcessTimes(nint process, out long creation, out long exit, out long kernel, out long user);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool CloseHandle(nint handle);
}

/// <summary>A process handle usable with <see cref="ThreadPool.RegisterWaitForSingleObject(WaitHandle, WaitOrTimerCallback, object?, int, bool)"/>.</summary>
public sealed class ProcessExitHandle : WaitHandle
{
    internal ProcessExitHandle(nint handle)
    {
        SafeWaitHandle = new Microsoft.Win32.SafeHandles.SafeWaitHandle(handle, ownsHandle: true);
    }
}
