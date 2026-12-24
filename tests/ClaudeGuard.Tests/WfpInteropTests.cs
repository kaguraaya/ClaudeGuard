using System.Net;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using ClaudeGuard.Wfp;
using ClaudeGuard.Wfp.Native;
using Xunit;

namespace ClaudeGuard.Tests;

/// <summary>
/// Checks the parts of the WFP wrapper that do not need Windows: native struct layout
/// (64-bit), condition encoding and deterministic filter keys.
/// </summary>
public unsafe class WfpInteropTests
{
    [Fact]
    public void StructSizes_Match64BitWindowsHeaders()
    {
        Assert.Equal(8, IntPtr.Size);
        Assert.Equal(16, Unsafe.SizeOf<FWPM_DISPLAY_DATA0>());
        Assert.Equal(16, Unsafe.SizeOf<FWP_BYTE_BLOB>());
        Assert.Equal(16, Unsafe.SizeOf<FWP_VALUE0>());
        Assert.Equal(40, Unsafe.SizeOf<FWPM_FILTER_CONDITION0>());
        Assert.Equal(20, Unsafe.SizeOf<FWPM_ACTION0>());
        Assert.Equal(200, Unsafe.SizeOf<FWPM_FILTER0>());
        Assert.Equal(72, Unsafe.SizeOf<FWPM_SESSION0>());
        Assert.Equal(72, Unsafe.SizeOf<FWPM_SUBLAYER0>());
        Assert.Equal(64, Unsafe.SizeOf<FWPM_PROVIDER0>());
        Assert.Equal(72, Unsafe.SizeOf<FWPM_FILTER_ENUM_TEMPLATE0>());
    }

    [Fact]
    public void SequentialStructOffsets_MatchHeaders()
    {
        Assert.Equal(8, Marshal.OffsetOf<FWP_BYTE_BLOB>(nameof(FWP_BYTE_BLOB.data)).ToInt32());
        Assert.Equal(8, Marshal.OffsetOf<FWP_VALUE0>(nameof(FWP_VALUE0.value)).ToInt32());
        Assert.Equal(16, Marshal.OffsetOf<FWPM_FILTER_CONDITION0>(nameof(FWPM_FILTER_CONDITION0.matchType)).ToInt32());
        Assert.Equal(24, Marshal.OffsetOf<FWPM_FILTER_CONDITION0>(nameof(FWPM_FILTER_CONDITION0.conditionValue)).ToInt32());
        Assert.Equal(4, Marshal.OffsetOf<FWPM_ACTION0>(nameof(FWPM_ACTION0.filterType)).ToInt32());
    }

    [Fact]
    public void FilterEnumFlags_MatchHeaders()
    {
        // Regression: 0x4 is BOOTTIME_ONLY; using it as "include boot-time" made every
        // enumeration come back empty, so cleanup silently deleted nothing.
        Assert.Equal(0x4u, FwpConstants.FilterEnumFlagBootTimeOnly);
        Assert.Equal(0x8u, FwpConstants.FilterEnumFlagIncludeBootTime);
        Assert.Equal(0x10u, FwpConstants.FilterEnumFlagIncludeDisabled);
    }

    [Fact]
    public void Ipv4Address_IsEncodedInHostOrderInline()
    {
        var c = EncodeOne(WfpCondition.RemoteAddress(IPAddress.Loopback), WfpLayer.AleAuthConnectV4, out var arena);
        using (arena)
        {
            Assert.Equal(FwpGuids.ConditionIpRemoteAddress, c.fieldKey);
            Assert.Equal(FwpDataType.UInt32, c.conditionValue.type);
            Assert.Equal(0x7F000001UL, c.conditionValue.value);
        }
    }

    [Fact]
    public void Ipv6Address_IsEncodedAsPointerTo16NetworkOrderBytes()
    {
        var c = EncodeOne(WfpCondition.RemoteAddress(IPAddress.IPv6Loopback), WfpLayer.AleAuthConnectV6, out var arena);
        using (arena)
        {
            Assert.Equal(FwpDataType.ByteArray16, c.conditionValue.type);
            var bytes = new ReadOnlySpan<byte>((void*)c.conditionValue.value, 16).ToArray();
            Assert.Equal(IPAddress.IPv6Loopback.GetAddressBytes(), bytes);
        }
    }

    [Fact]
    public void AddressFamily_MustMatchLayer()
    {
        Assert.Throws<ArgumentException>(() =>
        {
            EncodeOne(WfpCondition.RemoteAddress(IPAddress.IPv6Loopback), WfpLayer.AleAuthConnectV4, out var arena);
            arena.Dispose();
        });
    }

    [Fact]
    public void PortAndProtocol_AreInline()
    {
        var port = EncodeOne(WfpCondition.RemotePort(7897), WfpLayer.AleAuthConnectV4, out var a1);
        var proto = EncodeOne(WfpCondition.Protocol(System.Net.Sockets.ProtocolType.Tcp), WfpLayer.AleAuthConnectV4, out var a2);
        using (a1)
        using (a2)
        {
            Assert.Equal(FwpDataType.UInt16, port.conditionValue.type);
            Assert.Equal(7897UL, port.conditionValue.value);
            Assert.Equal(FwpDataType.UInt8, proto.conditionValue.type);
            Assert.Equal(6UL, proto.conditionValue.value);
        }
    }

    [Fact]
    public void LoopbackFlag_IsEncodedAsFlagsAllSetUInt32()
    {
        var c = EncodeOne(WfpCondition.IsLoopback(), WfpLayer.AleAuthRecvAcceptV6, out var arena);
        using (arena)
        {
            Assert.Equal(new Guid("632ce23b-5167-435c-86d7-e903684aa80c"), c.fieldKey);
            Assert.Equal(FwpMatchType.FlagsAllSet, c.matchType);
            Assert.Equal(FwpDataType.UInt32, c.conditionValue.type);
            Assert.Equal(1UL, c.conditionValue.value);
        }
    }

    [Fact]
    public void InboundLayers_MapToTheirGuidsAndFamilies()
    {
        Assert.Equal(new Guid("e1cd9fe7-f4b5-4273-96c0-592e487b8650"), WfpLayer.AleAuthRecvAcceptV4.ToGuid());
        Assert.Equal(new Guid("a3b42c97-9f04-4672-b87e-cee9c483257f"), WfpLayer.AleAuthRecvAcceptV6.ToGuid());
        Assert.Equal(WfpLayer.AleAuthRecvAcceptV4, WfpLayerExtensions.FromGuid(WfpLayer.AleAuthRecvAcceptV4.ToGuid()));
        Assert.Equal(System.Net.Sockets.AddressFamily.InterNetwork, WfpLayer.AleAuthRecvAcceptV4.Family());
        Assert.Equal(System.Net.Sockets.AddressFamily.InterNetworkV6, WfpLayer.AleAuthRecvAcceptV6.Family());
        var v4 = EncodeOne(WfpCondition.RemoteAddress(IPAddress.Loopback), WfpLayer.AleAuthRecvAcceptV4, out var arena);
        using (arena)
        {
            Assert.Equal(FwpDataType.UInt32, v4.conditionValue.type);
        }
    }

    [Fact]
    public void InterfaceLuid_IsEncodedAsPointerToUInt64()
    {
        var c = EncodeOne(WfpCondition.LocalInterface(0x0006_0000_0100_0000UL), WfpLayer.AleAuthConnectV4, out var arena);
        using (arena)
        {
            Assert.Equal(FwpGuids.ConditionIpLocalInterface, c.fieldKey);
            Assert.Equal(FwpDataType.UInt64, c.conditionValue.type);
            Assert.Equal(0x0006_0000_0100_0000UL, *(ulong*)c.conditionValue.value);
        }
    }

    [Fact]
    public void NextHopLuid_IsEncodedAsPointerToUInt64()
    {
        var c = EncodeOne(WfpCondition.NextHopInterface(0x18000000000000UL), WfpLayer.AleAuthConnectV6, out var arena);
        using (arena)
        {
            Assert.Equal(new Guid("93ae8f5b-7f6f-4719-98c8-14e97429ef04"), c.fieldKey);
            Assert.Equal(FwpDataType.UInt64, c.conditionValue.type);
            Assert.Equal(0x18000000000000UL, *(ulong*)c.conditionValue.value);
        }
    }

    [Fact]
    public void AppId_IsEncodedAsByteBlob()
    {
        var appId = System.Text.Encoding.Unicode.GetBytes("\\device\\harddiskvolume3\\x\\claude.exe\0");
        var c = EncodeOne(WfpCondition.AppId(appId), WfpLayer.AleAuthConnectV6, out var arena);
        using (arena)
        {
            Assert.Equal(FwpGuids.ConditionAleAppId, c.fieldKey);
            Assert.Equal(FwpDataType.ByteBlob, c.conditionValue.type);
            var blob = (FWP_BYTE_BLOB*)c.conditionValue.value;
            Assert.Equal((uint)appId.Length, blob->size);
            Assert.Equal(appId, new ReadOnlySpan<byte>(blob->data, appId.Length).ToArray());
        }
    }

    [Fact]
    public void DeterministicGuid_IsStableVersion8AndInputSensitive()
    {
        var ns = new Guid("43951802-eb82-4b39-bd6a-05d5c05f40f1");
        var a = DeterministicGuid.Create(ns, "a");
        Assert.Equal(a, DeterministicGuid.Create(ns, "a"));
        Assert.NotEqual(a, DeterministicGuid.Create(ns, "b"));
        Assert.NotEqual(a, DeterministicGuid.Create(Guid.NewGuid(), "a"));
        Assert.Equal(8, a.Version);
        Assert.Equal('8', a.ToString()[14]);
    }

    [Fact]
    public void BlockFilterKey_IgnoresPathCaseAndDiffersPerLayerAndPolicy()
    {
        var keys = WfpPolicyKeys.CreateRandom("t");
        var v4 = AppEgressPolicy.BlockFilterKey(keys, "/opt/claude/claude.exe", WfpLayer.AleAuthConnectV4);
        Assert.Equal(v4, AppEgressPolicy.BlockFilterKey(keys, "/OPT/Claude/CLAUDE.EXE", WfpLayer.AleAuthConnectV4));
        Assert.NotEqual(v4, AppEgressPolicy.BlockFilterKey(keys, "/opt/claude/claude.exe", WfpLayer.AleAuthConnectV6));
        Assert.NotEqual(v4, AppEgressPolicy.BlockFilterKey(WfpPolicyKeys.CreateRandom("t"), "/opt/claude/claude.exe", WfpLayer.AleAuthConnectV4));
    }

    [Fact]
    public void ProductionKeys_AreFixedAndDistinct()
    {
        Assert.Equal(new Guid("5bc8688b-6840-4e71-99a6-8af204c23dcd"), WfpPolicyKeys.Production.Provider);
        Assert.NotEqual(WfpPolicyKeys.Production.Provider, WfpPolicyKeys.Production.Sublayer);
    }

    private static FWPM_FILTER_CONDITION0 EncodeOne(WfpCondition condition, WfpLayer layer, out NativeArena arena)
    {
        arena = new NativeArena(4096);
        var c = arena.Alloc<FWPM_FILTER_CONDITION0>();
        try
        {
            WfpEngine.Encode(condition, layer, c, arena);
        }
        catch
        {
            arena.Dispose();
            throw;
        }

        return *c;
    }
}

/// <summary>The pure filter-spec builders behind the enforcement backend.</summary>
public class AppEgressPolicySpecTests
{
    private static readonly byte[] AppId = System.Text.Encoding.Unicode.GetBytes("\\device\\x\\claude.exe\0");
    private readonly WfpPolicyKeys _keys = WfpPolicyKeys.CreateRandom("t");

    [Fact]
    public void BlockSpecs_ArePersistentHardLowestWeightOnBothLayers()
    {
        var specs = AppEgressPolicy.BlockSpecs(_keys, "/opt/claude.exe", AppId);
        Assert.Equal([WfpLayer.AleAuthConnectV4, WfpLayer.AleAuthConnectV6], specs.Select(s => s.Layer));
        Assert.All(specs, s =>
        {
            Assert.Equal(WfpAction.Block, s.Action);
            Assert.Equal(AppEgressPolicy.BlockWeight, s.Weight);
            Assert.Equal(WfpFilterOptions.Persistent | WfpFilterOptions.ClearActionRight, s.Options);
            Assert.Equal(_keys.Provider, s.Provider);
            Assert.Equal(_keys.Sublayer, s.Sublayer);
            var app = Assert.IsType<AppIdCondition>(Assert.Single(s.Conditions));
            Assert.Equal(AppId, app.Value);
            Assert.Equal(AppEgressPolicy.BlockFilterKey(_keys, "/opt/claude.exe", s.Layer), s.Key);
        });
    }

    [Fact]
    public void InboundSpecs_HardBlockAndPersistentLoopbackPermitPerFamily()
    {
        var specs = AppEgressPolicy.InboundSpecs(_keys, "/opt/claude.exe", AppId);
        Assert.Equal(4, specs.Count);
        Assert.All(specs, s => Assert.True(s.Layer.IsInbound()));
        foreach (var layer in new[] { WfpLayer.AleAuthRecvAcceptV4, WfpLayer.AleAuthRecvAcceptV6 })
        {
            var block = Assert.Single(specs, s => s.Layer == layer && s.Action == WfpAction.Block);
            Assert.Equal(WfpFilterOptions.Persistent | WfpFilterOptions.ClearActionRight, block.Options);
            Assert.Equal(AppEgressPolicy.BlockWeight, block.Weight);
            Assert.IsType<AppIdCondition>(Assert.Single(block.Conditions));
            Assert.Equal(AppEgressPolicy.InboundBlockKey(_keys, "/opt/claude.exe", layer), block.Key);

            var permit = Assert.Single(specs, s => s.Layer == layer && s.Action == WfpAction.Permit);
            Assert.Equal(WfpFilterOptions.Persistent, permit.Options);
            Assert.True(permit.Weight > block.Weight);
            Assert.Contains(permit.Conditions, c => c is FlagsCondition { Flags: 1 });
            Assert.Contains(permit.Conditions, c => c is AppIdCondition);
            Assert.Equal(AppEgressPolicy.InboundLoopbackPermitKey(_keys, "/opt/claude.exe", layer), permit.Key);
        }
    }

    [Fact]
    public void InboundKeys_AreStableAndDistinctFromOutbound()
    {
        var a = AppEgressPolicy.InboundBlockKey(_keys, "/opt/claude.exe", WfpLayer.AleAuthRecvAcceptV4);
        Assert.Equal(a, AppEgressPolicy.InboundBlockKey(_keys, "/opt/claude.exe", WfpLayer.AleAuthRecvAcceptV4));
        var all = new[]
        {
            a,
            AppEgressPolicy.InboundBlockKey(_keys, "/opt/claude.exe", WfpLayer.AleAuthRecvAcceptV6),
            AppEgressPolicy.InboundLoopbackPermitKey(_keys, "/opt/claude.exe", WfpLayer.AleAuthRecvAcceptV4),
            AppEgressPolicy.InboundLoopbackPermitKey(_keys, "/opt/claude.exe", WfpLayer.AleAuthRecvAcceptV6),
            AppEgressPolicy.BlockFilterKey(_keys, "/opt/claude.exe", WfpLayer.AleAuthConnectV4),
            AppEgressPolicy.BlockFilterKey(_keys, "/opt/claude.exe", WfpLayer.AleAuthConnectV6),
        };
        Assert.Equal(all.Length, all.Distinct().Count());
    }

    [Fact]
    public void LoopbackPermit_IsDynamicTcpToLoopbackPortPerFamily()
    {
        var specs = AppEgressPolicy.PermitSpecs(_keys, "/opt/claude.exe", AppId, new VerifiedPath.LoopbackProxy(7897), "gen=3");
        Assert.Equal(2, specs.Count);
        Assert.All(specs, s =>
        {
            Assert.Equal(WfpAction.Permit, s.Action);
            Assert.Equal(WfpFilterOptions.None, s.Options);
            Assert.True(s.Weight > AppEgressPolicy.BlockWeight);
            Assert.Contains(s.Conditions, c => c is RemotePortCondition { Port: 7897 });
            Assert.Contains(s.Conditions, c => c is ProtocolCondition { Number: 6 });
            Assert.Contains("gen=3", s.Description);
        });
        Assert.Contains(specs, s => s.Layer == WfpLayer.AleAuthConnectV4 && s.Conditions.OfType<RemoteAddressCondition>().Single().Address.Equals(IPAddress.Loopback));
        Assert.Contains(specs, s => s.Layer == WfpLayer.AleAuthConnectV6 && s.Conditions.OfType<RemoteAddressCondition>().Single().Address.Equals(IPAddress.IPv6Loopback));
    }

    [Fact]
    public void InterfacePermit_MatchesAppAndLuidOnly()
    {
        var specs = AppEgressPolicy.PermitSpecs(_keys, "/opt/claude.exe", AppId, new VerifiedPath.Interface(0x42), "gen=1");
        Assert.All(specs, s =>
        {
            Assert.Equal(3, s.Conditions.Count);
            Assert.Contains(s.Conditions, c => c is LocalInterfaceCondition { Luid: 0x42 });
            Assert.Contains(s.Conditions, c => c is NextHopInterfaceCondition { Luid: 0x42 });
            Assert.Contains(s.Conditions, c => c is AppIdCondition);
        });
    }

    [Fact]
    public void PermitKeys_AreFreshEachTime()
    {
        var a = AppEgressPolicy.PermitSpecs(_keys, "/opt/claude.exe", AppId, new VerifiedPath.Interface(1), "g");
        var b = AppEgressPolicy.PermitSpecs(_keys, "/opt/claude.exe", AppId, new VerifiedPath.Interface(1), "g");
        Assert.Empty(a.Select(s => s.Key).Intersect(b.Select(s => s.Key)));
    }
}

public class WfpSubscriptionLayoutTests
{
    [Fact]
    public void SubscriptionStructs_Match64BitHeaders()
    {
        Assert.Equal(32, System.Runtime.CompilerServices.Unsafe.SizeOf<FWPM_FILTER_SUBSCRIPTION0>());
        Assert.Equal(32, System.Runtime.CompilerServices.Unsafe.SizeOf<FWPM_FILTER_CHANGE0>());
    }
}
