// Declarations for the user-mode Windows Filtering Platform API (fwpuclnt.dll).
//
// Struct layouts are the 64-bit (x64 / ARM64) layouts from fwpmtypes.h / fwptypes.h.
// Where a struct contains a union that forces 8-byte alignment after a 4-byte-aligned
// member, LayoutKind.Explicit with the real offsets is used instead of Sequential.
// The offsets match the ones the WireGuard for Windows project (MIT) verified with
// unsafe.Offsetof against the Windows SDK headers. Sizes are asserted in unit tests.
// ClaudeGuard only ships 64-bit builds; WfpEngine refuses to run in a 32-bit process.

using System.Runtime.InteropServices;

namespace ClaudeGuard.Wfp.Native;

internal enum FwpDataType : uint
{
    Empty = 0,
    UInt8 = 1,
    UInt16 = 2,
    UInt32 = 3,
    UInt64 = 4,
    ByteArray16 = 11,
    ByteBlob = 12,
    Sid = 13,
    SecurityDescriptor = 14,
    V4AddrMask = 0x100,
    V6AddrMask = 0x101,
    Range = 0x102,
}

internal enum FwpMatchType : uint
{
    Equal = 0,
    Greater = 1,
    Less = 2,
    GreaterOrEqual = 3,
    LessOrEqual = 4,
    Range = 5,
    FlagsAllSet = 6,
    FlagsAnySet = 7,
    FlagsNoneSet = 8,
    EqualCaseInsensitive = 9,
    NotEqual = 10,
}

internal static class FwpConstants
{
    public const uint ActionFlagTerminating = 0x00001000;
    public const uint ActionBlock = 0x00000001 | ActionFlagTerminating;
    public const uint ActionPermit = 0x00000002 | ActionFlagTerminating;

    public const uint FilterFlagPersistent = 0x00000001;
    public const uint FilterFlagBootTime = 0x00000002;
    public const uint FilterFlagClearActionRight = 0x00000008;
    public const uint FilterFlagDisabled = 0x00000020;

    /// <summary>FWP_CONDITION_FLAG_IS_LOOPBACK: traffic to an address of this machine.</summary>
    public const uint ConditionFlagIsLoopback = 0x00000001;

    public const uint ProviderFlagPersistent = 0x00000001;
    public const uint SublayerFlagPersistent = 0x00000001;
    public const uint SessionFlagDynamic = 0x00000001;

    public const uint SubscriptionFlagNotifyOnAdd = 0x00000001;
    public const uint SubscriptionFlagNotifyOnDelete = 0x00000002;
    public const uint ChangeAdd = 1;
    public const uint ChangeDelete = 2;

    public const uint RpcCAuthnWinNT = 10;
    public const uint Infinite = 0xFFFFFFFF;

    // FWP_FILTER_ENUM_TYPE / FWP_FILTER_ENUM_FLAG_* (fwpmtypes.h). Note 0x4 is
    // BOOTTIME_ONLY, which returns no ordinary filters at all.
    public const uint FilterEnumOverlapping = 1;
    public const uint FilterEnumFlagBootTimeOnly = 0x00000004;
    public const uint FilterEnumFlagIncludeBootTime = 0x00000008;
    public const uint FilterEnumFlagIncludeDisabled = 0x00000010;
}

/// <summary>Well-known layer and condition GUIDs (fwpmu.h).</summary>
internal static class FwpGuids
{
    public static readonly Guid LayerAleAuthConnectV4 = new("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    public static readonly Guid LayerAleAuthConnectV6 = new("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
    public static readonly Guid LayerAleAuthRecvAcceptV4 = new("e1cd9fe7-f4b5-4273-96c0-592e487b8650");
    public static readonly Guid LayerAleAuthRecvAcceptV6 = new("a3b42c97-9f04-4672-b87e-cee9c483257f");

    public static readonly Guid ConditionAleAppId = new("d78e1e87-8644-4ea5-9437-d809ecefc971");
    public static readonly Guid ConditionIpLocalInterface = new("4cd62a49-59c3-4969-b7f3-bda5d32890a4");
    public static readonly Guid ConditionIpNextHopInterface = new("93ae8f5b-7f6f-4719-98c8-14e97429ef04");
    public static readonly Guid ConditionIpRemoteAddress = new("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
    public static readonly Guid ConditionIpRemotePort = new("c35a604d-d22b-4e1a-91b4-68f674ee674b");
    public static readonly Guid ConditionIpProtocol = new("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");
    public static readonly Guid ConditionFlags = new("632ce23b-5167-435c-86d7-e903684aa80c");
}

/// <summary>FWP_E_* and Win32 codes the wrapper handles explicitly.</summary>
internal static class FwpErrors
{
    public const uint Success = 0;
    public const uint AccessDenied = 5;
    public const uint FilterNotFound = 0x80320003;
    public const uint ProviderNotFound = 0x80320005;
    public const uint SublayerNotFound = 0x80320007;
    public const uint NotFound = 0x80320008;
    public const uint AlreadyExists = 0x80320009;
    public const uint InUse = 0x8032000A;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct FWPM_DISPLAY_DATA0
{
    public char* name;
    public char* description;
}

[StructLayout(LayoutKind.Sequential)]
internal unsafe struct FWP_BYTE_BLOB
{
    public uint size;
    public byte* data;
}

/// <summary>
/// FWP_VALUE0 / FWP_CONDITION_VALUE0. The union holds 8/16/32-bit integers inline and
/// everything else (UINT64, byte arrays, blobs, address masks, ranges) by pointer.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal struct FWP_VALUE0
{
    public FwpDataType type;
    public ulong value;
}

[StructLayout(LayoutKind.Sequential)]
internal struct FWPM_FILTER_CONDITION0
{
    public Guid fieldKey;
    public FwpMatchType matchType;
    public FWP_VALUE0 conditionValue;
}

[StructLayout(LayoutKind.Sequential)]
internal struct FWPM_ACTION0
{
    public uint type;
    public Guid filterType; // union with calloutKey
}

[StructLayout(LayoutKind.Explicit, Size = 200)]
internal unsafe struct FWPM_FILTER0
{
    [FieldOffset(0)] public Guid filterKey;
    [FieldOffset(16)] public FWPM_DISPLAY_DATA0 displayData;
    [FieldOffset(32)] public uint flags;
    [FieldOffset(40)] public Guid* providerKey;
    [FieldOffset(48)] public FWP_BYTE_BLOB providerData;
    [FieldOffset(64)] public Guid layerKey;
    [FieldOffset(80)] public Guid subLayerKey;
    [FieldOffset(96)] public FWP_VALUE0 weight;
    [FieldOffset(112)] public uint numFilterConditions;
    [FieldOffset(120)] public FWPM_FILTER_CONDITION0* filterCondition;
    [FieldOffset(128)] public FWPM_ACTION0 action;
    [FieldOffset(152)] public Guid providerContextKey; // union with UINT64 rawContext
    [FieldOffset(168)] public Guid* reserved;
    [FieldOffset(176)] public ulong filterId;
    [FieldOffset(184)] public FWP_VALUE0 effectiveWeight;
}

[StructLayout(LayoutKind.Explicit, Size = 72)]
internal unsafe struct FWPM_SESSION0
{
    [FieldOffset(0)] public Guid sessionKey;
    [FieldOffset(16)] public FWPM_DISPLAY_DATA0 displayData;
    [FieldOffset(32)] public uint flags;
    [FieldOffset(36)] public uint txnWaitTimeoutInMSec;
    [FieldOffset(40)] public uint processId;
    [FieldOffset(48)] public void* sid;
    [FieldOffset(56)] public char* username;
    [FieldOffset(64)] public int kernelMode;
}

[StructLayout(LayoutKind.Explicit, Size = 72)]
internal unsafe struct FWPM_SUBLAYER0
{
    [FieldOffset(0)] public Guid subLayerKey;
    [FieldOffset(16)] public FWPM_DISPLAY_DATA0 displayData;
    [FieldOffset(32)] public uint flags;
    [FieldOffset(40)] public Guid* providerKey;
    [FieldOffset(48)] public FWP_BYTE_BLOB providerData;
    [FieldOffset(64)] public ushort weight;
}

[StructLayout(LayoutKind.Explicit, Size = 64)]
internal unsafe struct FWPM_PROVIDER0
{
    [FieldOffset(0)] public Guid providerKey;
    [FieldOffset(16)] public FWPM_DISPLAY_DATA0 displayData;
    [FieldOffset(32)] public uint flags;
    [FieldOffset(40)] public FWP_BYTE_BLOB providerData;
    [FieldOffset(56)] public char* serviceName;
}

[StructLayout(LayoutKind.Explicit, Size = 72)]
internal unsafe struct FWPM_FILTER_ENUM_TEMPLATE0
{
    [FieldOffset(0)] public Guid* providerKey;
    [FieldOffset(8)] public Guid layerKey;
    [FieldOffset(24)] public uint enumType;
    [FieldOffset(28)] public uint flags;
    [FieldOffset(32)] public void* providerContextTemplate;
    [FieldOffset(40)] public uint numFilterConditions;
    [FieldOffset(48)] public FWPM_FILTER_CONDITION0* filterCondition;
    [FieldOffset(56)] public uint actionMask;
    [FieldOffset(64)] public Guid* calloutKey;
}

[StructLayout(LayoutKind.Explicit, Size = 32)]
internal unsafe struct FWPM_FILTER_SUBSCRIPTION0
{
    [FieldOffset(0)] public FWPM_FILTER_ENUM_TEMPLATE0* enumTemplate;
    [FieldOffset(8)] public uint flags;
    [FieldOffset(12)] public Guid sessionKey;
}

[StructLayout(LayoutKind.Explicit, Size = 32)]
internal struct FWPM_FILTER_CHANGE0
{
    [FieldOffset(0)] public uint changeType;
    [FieldOffset(4)] public Guid filterKey;
    [FieldOffset(24)] public ulong filterId;
}

internal static unsafe partial class FwpNative
{
    private const string Fwpuclnt = "fwpuclnt.dll";

    [LibraryImport(Fwpuclnt)]
    public static partial uint FwpmEngineOpen0(char* serverName, uint authnService, void* authIdentity, FWPM_SESSION0* session, out nint engineHandle);

    [LibraryImport(Fwpuclnt)]
    public static partial uint FwpmEngineClose0(nint engineHandle);

    [LibraryImport(Fwpuclnt)]
    public static partial uint FwpmTransactionBegin0(nint engineHandle, uint flags);

    [LibraryImport(Fwpuclnt)]
    public static partial uint FwpmTransactionCommit0(nint engineHandle);

    [LibraryImport(Fwpuclnt)]
    public static partial uint FwpmTransactionAbort0(nint engineHandle);

    [LibraryImport(Fwpuclnt)]
    public static partial uint FwpmProviderAdd0(nint engineHandle, FWPM_PROVIDER0* provider, void* sd);

    [LibraryImport(Fwpuclnt)]
    public static partial uint FwpmProviderDeleteByKey0(nint engineHandle, Guid* key);

    [LibraryImport(Fwpuclnt)]
    public static partial uint FwpmProviderGetByKey0(nint engineHandle, Guid* key, FWPM_PROVIDER0** provider);

    [LibraryImport(Fwpuclnt)]
    public static partial uint FwpmSubLayerGetByKey0(nint engineHandle, Guid* key, FWPM_SUBLAYER0** subLayer);

    [LibraryImport(Fwpuclnt)]
    public static partial uint FwpmSubLayerAdd0(nint engineHandle, FWPM_SUBLAYER0* subLayer, void* sd);

    [LibraryImport(Fwpuclnt)]
    public static partial uint FwpmSubLayerDeleteByKey0(nint engineHandle, Guid* key);

    [LibraryImport(Fwpuclnt)]
    public static partial uint FwpmFilterAdd0(nint engineHandle, FWPM_FILTER0* filter, void* sd, ulong* id);

    [LibraryImport(Fwpuclnt)]
    public static partial uint FwpmFilterDeleteByKey0(nint engineHandle, Guid* key);

    [LibraryImport(Fwpuclnt)]
    public static partial uint FwpmFilterGetByKey0(nint engineHandle, Guid* key, FWPM_FILTER0** filter);

    [LibraryImport(Fwpuclnt)]
    public static partial uint FwpmFilterCreateEnumHandle0(nint engineHandle, FWPM_FILTER_ENUM_TEMPLATE0* enumTemplate, out nint enumHandle);

    [LibraryImport(Fwpuclnt)]
    public static partial uint FwpmFilterEnum0(nint engineHandle, nint enumHandle, uint numEntriesRequested, FWPM_FILTER0*** entries, out uint numEntriesReturned);

    [LibraryImport(Fwpuclnt)]
    public static partial uint FwpmFilterDestroyEnumHandle0(nint engineHandle, nint enumHandle);

    [LibraryImport(Fwpuclnt)]
    public static partial uint FwpmFilterSubscribeChanges0(nint engineHandle, FWPM_FILTER_SUBSCRIPTION0* subscription, delegate* unmanaged<void*, FWPM_FILTER_CHANGE0*, void> callback, void* context, out nint changeHandle);

    [LibraryImport(Fwpuclnt)]
    public static partial uint FwpmFilterUnsubscribeChanges0(nint engineHandle, nint changeHandle);

    [LibraryImport(Fwpuclnt, StringMarshalling = StringMarshalling.Utf16)]
    public static partial uint FwpmGetAppIdFromFileName0(string fileName, FWP_BYTE_BLOB** appId);

    [LibraryImport(Fwpuclnt)]
    public static partial void FwpmFreeMemory0(void** p);
}

internal static partial class IpHlpNative
{
    [LibraryImport("iphlpapi.dll")]
    public static partial uint ConvertInterfaceIndexToLuid(uint interfaceIndex, out ulong interfaceLuid);
}
