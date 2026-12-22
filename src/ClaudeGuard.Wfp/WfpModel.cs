using System.Net;
using System.Net.Sockets;
using ClaudeGuard.Wfp.Native;

namespace ClaudeGuard.Wfp;

/// <summary>The WFP layers ClaudeGuard filters at.</summary>
public enum WfpLayer
{
    /// <summary>ALE_AUTH_CONNECT_V4: outbound TCP connect / first UDP send, IPv4.</summary>
    AleAuthConnectV4,

    /// <summary>ALE_AUTH_CONNECT_V6: outbound TCP connect / first UDP send, IPv6.</summary>
    AleAuthConnectV6,
}

public enum WfpAction
{
    Block,
    Permit,
}

[Flags]
public enum WfpFilterOptions : uint
{
    None = 0,

    /// <summary>Survives service exit and reboot (BFE reloads it before user logon).</summary>
    Persistent = FwpConstants.FilterFlagPersistent,

    /// <summary>
    /// "Hard" decision: a filter in a lower-weight sublayer cannot override it.
    /// </summary>
    ClearActionRight = FwpConstants.FilterFlagClearActionRight,
}

/// <summary>One filter condition. Conditions on different fields are ANDed by WFP.</summary>
public abstract record WfpCondition
{
    /// <summary>Process image identity, as returned by <see cref="WfpEngine.GetAppId"/>.</summary>
    public static WfpCondition AppId(byte[] appId) => new AppIdCondition(appId);

    /// <summary>Local interface the traffic uses (NET_LUID value).</summary>
    public static WfpCondition LocalInterface(ulong luid) => new LocalInterfaceCondition(luid);

    /// <summary>
    /// Interface the traffic is sent out of (NET_LUID value). With weak-host sending,
    /// packets with one interface's local address can leave through another, so a
    /// "through this interface" permit must check both.
    /// </summary>
    public static WfpCondition NextHopInterface(ulong luid) => new NextHopInterfaceCondition(luid);

    public static WfpCondition RemoteAddress(IPAddress address) => new RemoteAddressCondition(address);

    public static WfpCondition RemotePort(ushort port) => new RemotePortCondition(port);

    public static WfpCondition Protocol(ProtocolType protocol) => new ProtocolCondition((byte)protocol);
}

public sealed record AppIdCondition(byte[] Value) : WfpCondition;

public sealed record LocalInterfaceCondition(ulong Luid) : WfpCondition;

public sealed record NextHopInterfaceCondition(ulong Luid) : WfpCondition;

public sealed record RemoteAddressCondition(IPAddress Address) : WfpCondition;

public sealed record RemotePortCondition(ushort Port) : WfpCondition;

public sealed record ProtocolCondition(byte Number) : WfpCondition;

/// <summary>Everything needed to add one filter.</summary>
public sealed record WfpFilterSpec(
    Guid Key,
    string Name,
    WfpLayer Layer,
    Guid Provider,
    Guid Sublayer,
    WfpAction Action,
    byte Weight,
    WfpFilterOptions Options,
    IReadOnlyList<WfpCondition> Conditions,
    string? Description = null);

/// <summary>A filter as WFP reports it (queried, not remembered).</summary>
public sealed record WfpFilterInfo(
    Guid Key,
    ulong Id,
    string Name,
    WfpLayer Layer,
    Guid Sublayer,
    WfpAction? Action,
    uint Flags,
    int ConditionCount)
{
    public bool IsPersistent => (Flags & FwpConstants.FilterFlagPersistent) != 0;

    public bool IsDisabled => (Flags & FwpConstants.FilterFlagDisabled) != 0;
}

internal static class WfpLayerExtensions
{
    public static Guid ToGuid(this WfpLayer layer) => layer switch
    {
        WfpLayer.AleAuthConnectV4 => FwpGuids.LayerAleAuthConnectV4,
        WfpLayer.AleAuthConnectV6 => FwpGuids.LayerAleAuthConnectV6,
        _ => throw new ArgumentOutOfRangeException(nameof(layer)),
    };

    public static WfpLayer? FromGuid(Guid guid) =>
        guid == FwpGuids.LayerAleAuthConnectV4 ? WfpLayer.AleAuthConnectV4 :
        guid == FwpGuids.LayerAleAuthConnectV6 ? WfpLayer.AleAuthConnectV6 :
        null;

    public static AddressFamily Family(this WfpLayer layer) =>
        layer == WfpLayer.AleAuthConnectV4 ? AddressFamily.InterNetwork : AddressFamily.InterNetworkV6;
}

/// <summary>A network path ClaudeGuard has verified and may let protected apps use.</summary>
public abstract record VerifiedPath
{
    /// <summary>A local proxy listening on loopback (TCP 127.0.0.1 / ::1, this port).</summary>
    public sealed record LoopbackProxy(ushort Port) : VerifiedPath;

    /// <summary>
    /// A local service (IDE, MCP server, ...) listening on loopback: TCP 127.0.0.1 / ::1,
    /// this port. Granted only while the listener that was checked still owns the port.
    /// </summary>
    public sealed record LoopbackService(ushort Port) : VerifiedPath;

    /// <summary>Traffic leaving through one interface, e.g. the proxy client's TUN adapter.</summary>
    public sealed record Interface(ulong Luid) : VerifiedPath;
}
