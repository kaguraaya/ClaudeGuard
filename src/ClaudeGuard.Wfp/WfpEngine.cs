using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using ClaudeGuard.Wfp.Native;

namespace ClaudeGuard.Wfp;

/// <summary>
/// One session with the Base Filtering Engine.
/// <para>
/// A <b>static</b> session can add persistent objects; they stay in force after the
/// session closes, after the process dies and across reboots. A <b>dynamic</b> session
/// cannot add persistent objects, and BFE deletes everything it added as soon as the
/// session ends for any reason, including the process crashing. ClaudeGuard keeps its
/// blocks in a static session and its permits in a dynamic one, so losing the service
/// can only ever remove permits.
/// </para>
/// Calls on one instance are serialised; WFP transactions are per session.
/// </summary>
public sealed unsafe class WfpEngine : IDisposable
{
    private readonly Lock _gate = new();
    private nint _handle;

    private WfpEngine(nint handle, bool dynamic)
    {
        _handle = handle;
        IsDynamic = dynamic;
    }

    public bool IsDynamic { get; }

    /// <summary>Opens a session. Requires Administrator or LocalSystem.</summary>
    public static WfpEngine Open(string sessionName, bool dynamic)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("WFP is only available on Windows.");
        }

        if (IntPtr.Size != 8)
        {
            throw new PlatformNotSupportedException("ClaudeGuard.Wfp only supports 64-bit processes.");
        }

        using var arena = new NativeArena(256 + NativeArena.SizeFor(sessionName));
        var session = arena.Alloc<FWPM_SESSION0>();
        session->displayData.name = arena.String(sessionName);
        session->flags = dynamic ? FwpConstants.SessionFlagDynamic : 0;
        // Bounded wait for the BFE transaction lock instead of INFINITE, so a wedged
        // transaction elsewhere surfaces as an error rather than hanging the service.
        session->txnWaitTimeoutInMSec = 10_000;

        var result = FwpNative.FwpmEngineOpen0(null, FwpConstants.RpcCAuthnWinNT, null, session, out var handle);
        WfpException.ThrowIfFailed(result, "FwpmEngineOpen0");
        return new WfpEngine(handle, dynamic);
    }

    /// <summary>Runs <paramref name="body"/> in one WFP transaction: all of it applies, or none.</summary>
    public void Transaction(Action body)
    {
        lock (_gate)
        {
            var h = Handle;
            WfpException.ThrowIfFailed(FwpNative.FwpmTransactionBegin0(h, 0), "FwpmTransactionBegin0");
            try
            {
                body();
                WfpException.ThrowIfFailed(FwpNative.FwpmTransactionCommit0(h), "FwpmTransactionCommit0");
            }
            catch
            {
                FwpNative.FwpmTransactionAbort0(h);
                throw;
            }
        }
    }

    /// <summary>Adds a provider. Returns false if one with this key already exists.</summary>
    public bool AddProvider(Guid key, string name, string description, bool persistent)
    {
        using var arena = new NativeArena(256 + NativeArena.SizeFor(name) + NativeArena.SizeFor(description));
        var p = arena.Alloc<FWPM_PROVIDER0>();
        p->providerKey = key;
        p->displayData.name = arena.String(name);
        p->displayData.description = arena.String(description);
        p->flags = persistent ? FwpConstants.ProviderFlagPersistent : 0;
        lock (_gate)
        {
            return AddResult(FwpNative.FwpmProviderAdd0(Handle, p, null), "FwpmProviderAdd0");
        }
    }

    /// <summary>Adds a sublayer. Returns false if one with this key already exists.</summary>
    public bool AddSublayer(Guid key, Guid provider, string name, string description, ushort weight, bool persistent)
    {
        using var arena = new NativeArena(256 + NativeArena.SizeFor(name) + NativeArena.SizeFor(description));
        var s = arena.Alloc<FWPM_SUBLAYER0>();
        var providerKey = arena.Alloc<Guid>();
        *providerKey = provider;
        s->subLayerKey = key;
        s->displayData.name = arena.String(name);
        s->displayData.description = arena.String(description);
        s->flags = persistent ? FwpConstants.SublayerFlagPersistent : 0;
        s->providerKey = providerKey;
        s->weight = weight;
        lock (_gate)
        {
            return AddResult(FwpNative.FwpmSubLayerAdd0(Handle, s, null), "FwpmSubLayerAdd0");
        }
    }

    /// <summary>Adds a filter and returns its run-time filter ID.</summary>
    public ulong AddFilter(WfpFilterSpec spec)
    {
        ArgumentNullException.ThrowIfNull(spec);
        if (IsDynamic && (spec.Options & WfpFilterOptions.Persistent) != 0)
        {
            throw new InvalidOperationException("A dynamic session cannot add persistent filters.");
        }

        if (spec.Weight > 15)
        {
            throw new ArgumentOutOfRangeException(nameof(spec), "Filter weight is a 0-15 weight range index.");
        }

        using var arena = new NativeArena(EstimateSize(spec));
        var f = arena.Alloc<FWPM_FILTER0>();
        var providerKey = arena.Alloc<Guid>();
        *providerKey = spec.Provider;

        f->filterKey = spec.Key;
        f->displayData.name = arena.String(spec.Name);
        f->displayData.description = arena.String(spec.Description);
        f->flags = (uint)spec.Options;
        f->providerKey = providerKey;
        f->layerKey = spec.Layer.ToGuid();
        f->subLayerKey = spec.Sublayer;
        f->weight.type = FwpDataType.UInt8;
        f->weight.value = spec.Weight;
        f->action.type = spec.Action == WfpAction.Block ? FwpConstants.ActionBlock : FwpConstants.ActionPermit;

        var count = spec.Conditions.Count;
        if (count > 0)
        {
            var conditions = arena.Alloc<FWPM_FILTER_CONDITION0>(count);
            for (var i = 0; i < count; i++)
            {
                Encode(spec.Conditions[i], spec.Layer, &conditions[i], arena);
            }

            f->numFilterConditions = (uint)count;
            f->filterCondition = conditions;
        }

        ulong id;
        lock (_gate)
        {
            WfpException.ThrowIfFailed(FwpNative.FwpmFilterAdd0(Handle, f, null, &id), $"FwpmFilterAdd0({spec.Name})");
        }

        return id;
    }

    /// <summary>Deletes a filter. Returns false if it did not exist.</summary>
    public bool DeleteFilter(Guid key)
    {
        lock (_gate)
        {
            return DeleteResult(FwpNative.FwpmFilterDeleteByKey0(Handle, &key), FwpErrors.FilterNotFound, "FwpmFilterDeleteByKey0");
        }
    }

    public bool DeleteSublayer(Guid key)
    {
        lock (_gate)
        {
            return DeleteResult(FwpNative.FwpmSubLayerDeleteByKey0(Handle, &key), FwpErrors.SublayerNotFound, "FwpmSubLayerDeleteByKey0");
        }
    }

    public bool DeleteProvider(Guid key)
    {
        lock (_gate)
        {
            return DeleteResult(FwpNative.FwpmProviderDeleteByKey0(Handle, &key), FwpErrors.ProviderNotFound, "FwpmProviderDeleteByKey0");
        }
    }

    /// <summary>True if a provider with this key exists.</summary>
    public bool ProviderExists(Guid key)
    {
        FWPM_PROVIDER0* p = null;
        lock (_gate)
        {
            var result = FwpNative.FwpmProviderGetByKey0(Handle, &key, &p);
            if (result is FwpErrors.ProviderNotFound or FwpErrors.NotFound)
            {
                return false;
            }

            WfpException.ThrowIfFailed(result, "FwpmProviderGetByKey0");
        }

        FwpNative.FwpmFreeMemory0((void**)&p);
        return true;
    }

    /// <summary>True if a sublayer with this key exists.</summary>
    public bool SublayerExists(Guid key)
    {
        FWPM_SUBLAYER0* s = null;
        lock (_gate)
        {
            var result = FwpNative.FwpmSubLayerGetByKey0(Handle, &key, &s);
            if (result is FwpErrors.SublayerNotFound or FwpErrors.NotFound)
            {
                return false;
            }

            WfpException.ThrowIfFailed(result, "FwpmSubLayerGetByKey0");
        }

        FwpNative.FwpmFreeMemory0((void**)&s);
        return true;
    }

    /// <summary>Queries BFE for one filter by key. Null if it does not exist.</summary>
    public WfpFilterInfo? GetFilter(Guid key)
    {
        FWPM_FILTER0* filter = null;
        lock (_gate)
        {
            var result = FwpNative.FwpmFilterGetByKey0(Handle, &key, &filter);
            if (result == FwpErrors.FilterNotFound)
            {
                return null;
            }

            WfpException.ThrowIfFailed(result, "FwpmFilterGetByKey0");
        }

        try
        {
            return ToInfo(filter);
        }
        finally
        {
            FwpNative.FwpmFreeMemory0((void**)&filter);
        }
    }

    /// <summary>Lists every filter a provider owns at a layer, including disabled ones.</summary>
    public IReadOnlyList<WfpFilterInfo> EnumerateFilters(Guid provider, WfpLayer layer)
    {
        var list = new List<WfpFilterInfo>();
        var template = new FWPM_FILTER_ENUM_TEMPLATE0
        {
            providerKey = &provider,
            layerKey = layer.ToGuid(),
            enumType = FwpConstants.FilterEnumOverlapping,
            flags = FwpConstants.FilterEnumFlagIncludeBootTime | FwpConstants.FilterEnumFlagIncludeDisabled,
            actionMask = 0xFFFFFFFF,
        };

        lock (_gate)
        {
            var h = Handle;
            WfpException.ThrowIfFailed(FwpNative.FwpmFilterCreateEnumHandle0(h, &template, out var enumHandle), "FwpmFilterCreateEnumHandle0");
            try
            {
                while (true)
                {
                    FWPM_FILTER0** entries = null;
                    WfpException.ThrowIfFailed(FwpNative.FwpmFilterEnum0(h, enumHandle, 64, &entries, out var returned), "FwpmFilterEnum0");
                    try
                    {
                        for (var i = 0; i < returned; i++)
                        {
                            // The template's provider filter is applied by BFE; checked again
                            // here so a misbehaving template can never make us touch others.
                            if (entries[i]->providerKey != null && *entries[i]->providerKey == provider)
                            {
                                list.Add(ToInfo(entries[i]));
                            }
                        }
                    }
                    finally
                    {
                        if (entries != null)
                        {
                            FwpNative.FwpmFreeMemory0((void**)&entries);
                        }
                    }

                    if (returned < 64)
                    {
                        break;
                    }
                }
            }
            finally
            {
                FwpNative.FwpmFilterDestroyEnumHandle0(h, enumHandle);
            }
        }

        return list;
    }

    /// <summary>
    /// WFP's identity for an executable: its NT device path, lower-cased, as UTF-16 bytes
    /// including the terminator. The file must exist.
    /// </summary>
    public static byte[] GetAppId(string executablePath)
    {
        ArgumentException.ThrowIfNullOrEmpty(executablePath);
        FWP_BYTE_BLOB* blob = null;
        WfpException.ThrowIfFailed(FwpNative.FwpmGetAppIdFromFileName0(executablePath, &blob), $"FwpmGetAppIdFromFileName0({executablePath})");
        try
        {
            return new ReadOnlySpan<byte>(blob->data, checked((int)blob->size)).ToArray();
        }
        finally
        {
            FwpNative.FwpmFreeMemory0((void**)&blob);
        }
    }

    /// <summary>Converts an interface index to its NET_LUID value.</summary>
    public static ulong InterfaceIndexToLuid(uint interfaceIndex)
    {
        var result = IpHlpNative.ConvertInterfaceIndexToLuid(interfaceIndex, out var luid);
        WfpException.ThrowIfFailed(result, "ConvertInterfaceIndexToLuid");
        return luid;
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_handle != 0)
            {
                FwpNative.FwpmEngineClose0(_handle);
                _handle = 0;
            }
        }
    }

    private nint Handle => _handle != 0 ? _handle : throw new ObjectDisposedException(nameof(WfpEngine));

    /// <summary>Raw session handle for subscriptions. Callers must not outlive the engine.</summary>
    internal nint SessionHandle => Handle;

    private static bool AddResult(uint result, string operation)
    {
        if (result == FwpErrors.AlreadyExists)
        {
            return false;
        }

        WfpException.ThrowIfFailed(result, operation);
        return true;
    }

    private static bool DeleteResult(uint result, uint notFound, string operation)
    {
        if (result == notFound || result == FwpErrors.NotFound)
        {
            return false;
        }

        WfpException.ThrowIfFailed(result, operation);
        return true;
    }

    internal static nuint EstimateSize(WfpFilterSpec spec)
    {
        nuint size = 512 + NativeArena.SizeFor(spec.Name) + NativeArena.SizeFor(spec.Description);
        foreach (var c in spec.Conditions)
        {
            size += 64;
            if (c is AppIdCondition app)
            {
                size += (nuint)app.Value.Length + 8;
            }
        }

        return size;
    }

    internal static void Encode(WfpCondition condition, WfpLayer layer, FWPM_FILTER_CONDITION0* c, NativeArena arena)
    {
        c->matchType = FwpMatchType.Equal;
        switch (condition)
        {
            case AppIdCondition app:
            {
                var blob = arena.Alloc<FWP_BYTE_BLOB>();
                blob->size = (uint)app.Value.Length;
                blob->data = arena.Bytes(app.Value);
                c->fieldKey = FwpGuids.ConditionAleAppId;
                c->conditionValue.type = FwpDataType.ByteBlob;
                c->conditionValue.value = (ulong)blob;
                break;
            }

            case LocalInterfaceCondition or NextHopInterfaceCondition:
            {
                var luid = arena.Alloc<ulong>();
                (*luid, c->fieldKey) = condition switch
                {
                    LocalInterfaceCondition l => (l.Luid, FwpGuids.ConditionIpLocalInterface),
                    NextHopInterfaceCondition n => (n.Luid, FwpGuids.ConditionIpNextHopInterface),
                    _ => throw new NotSupportedException(),
                };
                c->conditionValue.type = FwpDataType.UInt64;
                c->conditionValue.value = (ulong)luid;
                break;
            }

            case RemoteAddressCondition remote:
            {
                if (remote.Address.AddressFamily != layer.Family())
                {
                    throw new ArgumentException($"Address {remote.Address} does not match layer {layer}.");
                }

                c->fieldKey = FwpGuids.ConditionIpRemoteAddress;
                if (layer.Family() == AddressFamily.InterNetwork)
                {
                    c->conditionValue.type = FwpDataType.UInt32;
                    c->conditionValue.value = ToHostOrderV4(remote.Address);
                }
                else
                {
                    Span<byte> bytes = stackalloc byte[16];
                    remote.Address.TryWriteBytes(bytes, out _);
                    c->conditionValue.type = FwpDataType.ByteArray16;
                    c->conditionValue.value = (ulong)arena.Bytes(bytes);
                }

                break;
            }

            case RemotePortCondition port:
                c->fieldKey = FwpGuids.ConditionIpRemotePort;
                c->conditionValue.type = FwpDataType.UInt16;
                c->conditionValue.value = port.Port;
                break;

            case ProtocolCondition protocol:
                c->fieldKey = FwpGuids.ConditionIpProtocol;
                c->conditionValue.type = FwpDataType.UInt8;
                c->conditionValue.value = protocol.Number;
                break;

            case FlagsCondition flags:
                c->fieldKey = FwpGuids.ConditionFlags;
                c->matchType = FwpMatchType.FlagsAllSet;
                c->conditionValue.type = FwpDataType.UInt32;
                c->conditionValue.value = flags.Flags;
                break;

            default:
                throw new NotSupportedException(condition.GetType().Name);
        }
    }

    /// <summary>WFP takes IPv4 addresses as a host-order UINT32.</summary>
    internal static uint ToHostOrderV4(IPAddress address)
    {
        Span<byte> b = stackalloc byte[4];
        address.TryWriteBytes(b, out _);
        return (uint)(b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3]);
    }

    private static WfpFilterInfo ToInfo(FWPM_FILTER0* f)
    {
        var name = f->displayData.name != null ? new string(f->displayData.name) : string.Empty;
        var layer = WfpLayerExtensions.FromGuid(f->layerKey) ?? throw new InvalidOperationException($"Unexpected layer {f->layerKey}");
        WfpAction? action = f->action.type switch
        {
            FwpConstants.ActionBlock => WfpAction.Block,
            FwpConstants.ActionPermit => WfpAction.Permit,
            _ => null,
        };
        return new WfpFilterInfo(f->filterKey, f->filterId, name, layer, f->subLayerKey, action, f->flags, (int)f->numFilterConditions);
    }
}
