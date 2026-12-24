using System.Runtime.InteropServices;

namespace ClaudeGuard.Wfp;

public enum NetworkChangeKind
{
    /// <summary>An IP interface was added, deleted or changed (e.g. a TUN adapter came up).</summary>
    Interface,

    /// <summary>A route was added, deleted or changed (e.g. a more specific route via the physical NIC).</summary>
    Route,

    /// <summary>A unicast address was added, deleted or changed.</summary>
    Address,
}

public enum NetworkChangeType
{
    Parameter = 0,
    Added = 1,
    Deleted = 2,
    Initial = 3,
}

/// <summary>One native network notification; the interface index is 0 when Windows sent no row.</summary>
public readonly record struct NetworkNotification(NetworkChangeKind Kind, NetworkChangeType Type, uint InterfaceIndex);

/// <summary>
/// Windows' own network change notifications (IP Helper: NotifyIpInterfaceChange,
/// NotifyRouteChange2, NotifyUnicastIpAddressChange), IPv4 and IPv6. Event-driven, no
/// polling, no external commands. Unlike .NET's NetworkChange (address changes only),
/// route-only changes and interface state changes are reported too. The callbacks arrive
/// on an IP Helper thread, so they only queue to the thread pool.
/// </summary>
public sealed unsafe partial class NetworkNotifications : IDisposable
{
    private const ushort AfUnspec = 0;

    private readonly Action<NetworkNotification> _handler;
    private readonly List<nint> _handles = [];
    private readonly Lock _gate = new();
    private GCHandle _self;
    private bool _disposed;
    private long _count;

    private NetworkNotifications(Action<NetworkNotification> handler)
    {
        _handler = handler;
    }

    /// <summary>Notifications received since start (for diagnostics).</summary>
    public long Count => Interlocked.Read(ref _count);

    public static NetworkNotifications Start(Action<NetworkNotification> handler)
    {
        ArgumentNullException.ThrowIfNull(handler);
        var n = new NetworkNotifications(handler);
        n._self = GCHandle.Alloc(n);
        try
        {
            var context = (void*)GCHandle.ToIntPtr(n._self);
            nint h;
            Check("NotifyIpInterfaceChange", IpHlp.NotifyIpInterfaceChange(AfUnspec, &OnInterface, context, 0, &h));
            n._handles.Add(h);
            Check("NotifyRouteChange2", IpHlp.NotifyRouteChange2(AfUnspec, &OnRoute, context, 0, &h));
            n._handles.Add(h);
            Check("NotifyUnicastIpAddressChange", IpHlp.NotifyUnicastIpAddressChange(AfUnspec, &OnAddress, context, 0, &h));
            n._handles.Add(h);
        }
        catch
        {
            n.Dispose();
            throw;
        }

        return n;
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;

            // CancelMibChangeNotify2 waits for running callbacks, so the context is freed last.
            foreach (var h in _handles)
            {
                IpHlp.CancelMibChangeNotify2(h);
            }

            _handles.Clear();
            if (_self.IsAllocated)
            {
                _self.Free();
            }
        }
    }

    private static void Check(string api, uint result)
    {
        if (result != 0)
        {
            throw new System.ComponentModel.Win32Exception((int)result, $"{api} failed (0x{result:X8})");
        }
    }

    // Row layouts (netioapi.h, x64 and x86 alike): the interface index follows the 8-byte
    // aligned NET_LUID. MIB_IPINTERFACE_ROW: Family, LUID @8, index @16.
    // MIB_IPFORWARD_ROW2: LUID @0, index @8. MIB_UNICASTIPADDRESS_ROW: SOCKADDR_INET (28) @0, LUID @32, index @40.
    [UnmanagedCallersOnly]
    private static void OnInterface(void* context, byte* row, int type) => Queue(context, NetworkChangeKind.Interface, type, row, 16);

    [UnmanagedCallersOnly]
    private static void OnRoute(void* context, byte* row, int type) => Queue(context, NetworkChangeKind.Route, type, row, 8);

    [UnmanagedCallersOnly]
    private static void OnAddress(void* context, byte* row, int type) => Queue(context, NetworkChangeKind.Address, type, row, 40);

    private static void Queue(void* context, NetworkChangeKind kind, int type, byte* row, int indexOffset)
    {
        try
        {
            if (GCHandle.FromIntPtr((nint)context).Target is not NetworkNotifications self || self._disposed)
            {
                return;
            }

            Interlocked.Increment(ref self._count);
            var index = row is null ? 0u : *(uint*)(row + indexOffset);
            var change = new NetworkNotification(kind, (NetworkChangeType)type, index);
            ThreadPool.UnsafeQueueUserWorkItem(static s => s.Self.Dispatch(s.Change), (Self: self, Change: change), preferLocal: false);
        }
        catch
        {
            // Never let an exception cross back into the IP Helper thread.
        }
    }

    private void Dispatch(NetworkNotification change)
    {
        if (_disposed)
        {
            return;
        }

        try
        {
            _handler(change);
        }
        catch
        {
            // The service re-checks state on its own schedule.
        }
    }

    private static partial class IpHlp
    {
        [LibraryImport("iphlpapi.dll")]
        public static partial uint NotifyIpInterfaceChange(ushort family, delegate* unmanaged<void*, byte*, int, void> callback, void* context, byte initialNotification, nint* handle);

        [LibraryImport("iphlpapi.dll")]
        public static partial uint NotifyRouteChange2(ushort family, delegate* unmanaged<void*, byte*, int, void> callback, void* context, byte initialNotification, nint* handle);

        [LibraryImport("iphlpapi.dll")]
        public static partial uint NotifyUnicastIpAddressChange(ushort family, delegate* unmanaged<void*, byte*, int, void> callback, void* context, byte initialNotification, nint* handle);

        [LibraryImport("iphlpapi.dll")]
        public static partial uint CancelMibChangeNotify2(nint handle);
    }
}
