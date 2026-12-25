using System.Net;
using System.Net.Sockets;

namespace ClaudeGuard.Wfp;

/// <summary>
/// The WFP objects one ClaudeGuard policy owns. Production uses <see cref="Production"/>;
/// tests use random keys so they can never touch a real installation.
/// </summary>
public sealed record WfpPolicyKeys(Guid Provider, Guid Sublayer, string DisplayName)
{
    public static WfpPolicyKeys Production { get; } = new(
        new Guid("5bc8688b-6840-4e71-99a6-8af204c23dcd"),
        new Guid("15b0bf96-e4fa-43fb-8983-787c4a88bcb0"),
        "ClaudeGuard");

    /// <summary>Fixed keys for automated tests, so a crashed run can be cleaned up by the next.</summary>
    public static WfpPolicyKeys Test { get; } = new(
        new Guid("d1f0a6c2-58e3-4b7a-a1c4-9e2b7f3d6a10"),
        new Guid("d1f0a6c2-58e3-4b7a-a1c4-9e2b7f3d6a11"),
        "ClaudeGuard test");

    public static WfpPolicyKeys CreateRandom(string displayName) =>
        new(Guid.NewGuid(), Guid.NewGuid(), displayName);
}

/// <summary>
/// Per-application egress policy, built from two kinds of filters in one sublayer:
/// <list type="bullet">
/// <item><b>Block</b> (persistent, hard, weight 0): the app may not open any outbound
/// connection. Added from a static session; outlives the service and reboots.</item>
/// <item><b>Permit</b> (dynamic, weight 10): the app may connect through one verified
/// path - a TUN interface LUID, or a loopback proxy port. Added from a dynamic session;
/// BFE deletes it the moment that session ends, including on a crash.</item>
/// </list>
/// Within a sublayer the highest-weight matching filter decides, so a matching Permit
/// wins over the Block; anything else falls through to the Block.
/// <para>
/// Optional inbound part (D-026, <c>Protection:BlockInbound</c>): at ALE_AUTH_RECV_ACCEPT
/// a persistent Block (weight 0) for the app plus a persistent Permit (weight 10) for
/// loopback only. An outbound Block does not cover connections the app accepts: their
/// replies would leave through the physical adapter, not the proxy.
/// </para>
/// </summary>
public static class AppEgressPolicy
{
    /// <summary>Highest sublayer weight, so our sublayer is evaluated first.</summary>
    public const ushort SublayerWeight = 0xFFFF;

    public const byte BlockWeight = 0;

    public const byte PermitWeight = 10;

    private static readonly Guid BlockKeyNamespace = new("43951802-eb82-4b39-bd6a-05d5c05f40f1");

    internal static readonly WfpLayer[] Layers = [WfpLayer.AleAuthConnectV4, WfpLayer.AleAuthConnectV6];

    internal static readonly WfpLayer[] InboundLayers = [WfpLayer.AleAuthRecvAcceptV4, WfpLayer.AleAuthRecvAcceptV6];

    /// <summary>Every layer a ClaudeGuard filter can live in (queries, watcher, removal).</summary>
    internal static readonly WfpLayer[] AllLayers = [.. Layers, .. InboundLayers];

    private static readonly Guid InboundKeyNamespace = new("8f3c2a61-4d7e-4b19-9a05-6c1e2d7b9f42");

    /// <summary>Creates the persistent provider and sublayer if missing. Static session only.</summary>
    public static void EnsureBaseObjects(WfpEngine engine, WfpPolicyKeys keys)
    {
        RequireStatic(engine);
        if (engine.ProviderExists(keys.Provider) && engine.SublayerExists(keys.Sublayer))
        {
            return;
        }

        engine.Transaction(() =>
        {
            if (!engine.ProviderExists(keys.Provider))
            {
                engine.AddProvider(keys.Provider, keys.DisplayName, $"{keys.DisplayName} per-application egress policy", persistent: true);
            }

            if (!engine.SublayerExists(keys.Sublayer))
            {
                engine.AddSublayer(keys.Sublayer, keys.Provider, $"{keys.DisplayName} filters", "Per-application block and verified-path permits", SublayerWeight, persistent: true);
            }
        });
    }

    /// <summary>The fixed key of the Block filter for an app at a layer.</summary>
    public static Guid BlockFilterKey(WfpPolicyKeys keys, string executablePath, WfpLayer layer) =>
        DeterministicGuid.Create(BlockKeyNamespace, $"{keys.Provider:N}|{layer}|{NormalizePath(executablePath)}");

    /// <summary>The fixed key of an app's inbound Block at an inbound layer.</summary>
    public static Guid InboundBlockKey(WfpPolicyKeys keys, string executablePath, WfpLayer layer) =>
        DeterministicGuid.Create(InboundKeyNamespace, $"{keys.Provider:N}|block|{layer}|{NormalizePath(executablePath)}");

    /// <summary>The fixed key of an app's inbound loopback Permit at an inbound layer.</summary>
    public static Guid InboundLoopbackPermitKey(WfpPolicyKeys keys, string executablePath, WfpLayer layer) =>
        DeterministicGuid.Create(InboundKeyNamespace, $"{keys.Provider:N}|loopback|{layer}|{NormalizePath(executablePath)}");

    /// <summary>
    /// The persistent inbound specs for an app: per inbound layer a hard Block and a
    /// loopback-only Permit. Pure; no BFE access.
    /// </summary>
    public static IReadOnlyList<WfpFilterSpec> InboundSpecs(WfpPolicyKeys keys, string executablePath, byte[] appId)
    {
        var specs = new List<WfpFilterSpec>(InboundLayers.Length * 2);
        var name = Path.GetFileName(executablePath);
        foreach (var layer in InboundLayers)
        {
            specs.Add(new WfpFilterSpec(
                InboundBlockKey(keys, executablePath, layer),
                $"{keys.DisplayName}: block inbound to {name} ({LayerLabel(layer)})",
                layer, keys.Provider, keys.Sublayer, WfpAction.Block, BlockWeight,
                WfpFilterOptions.Persistent | WfpFilterOptions.ClearActionRight,
                [WfpCondition.AppId(appId)],
                executablePath));
            specs.Add(new WfpFilterSpec(
                InboundLoopbackPermitKey(keys, executablePath, layer),
                $"{keys.DisplayName}: permit loopback inbound to {name} ({LayerLabel(layer)})",
                layer, keys.Provider, keys.Sublayer, WfpAction.Permit, PermitWeight,
                WfpFilterOptions.Persistent,
                [WfpCondition.AppId(appId), WfpCondition.IsLoopback()],
                executablePath));
        }

        return specs;
    }

    /// <summary>
    /// Adds an app's missing inbound filters (<paramref name="enabled"/>) or removes them
    /// (not enabled). Static session only. Returns the number of filters changed.
    /// </summary>
    public static int EnsureAppInbound(WfpEngine engine, WfpPolicyKeys keys, string executablePath, bool enabled)
    {
        RequireStatic(engine);
        var changed = 0;
        if (!enabled)
        {
            engine.Transaction(() => changed = DeleteInbound(engine, keys, executablePath));
            return changed;
        }

        var specs = InboundSpecs(keys, executablePath, WfpEngine.GetAppId(executablePath));
        engine.Transaction(() =>
        {
            foreach (var spec in specs)
            {
                if (engine.GetFilter(spec.Key) is null)
                {
                    engine.AddFilter(spec);
                    changed++;
                }
            }
        });
        return changed;
    }

    private static int DeleteInbound(WfpEngine engine, WfpPolicyKeys keys, string executablePath)
    {
        var removed = 0;
        foreach (var layer in InboundLayers)
        {
            removed += engine.DeleteFilter(InboundBlockKey(keys, executablePath, layer)) ? 1 : 0;
            removed += engine.DeleteFilter(InboundLoopbackPermitKey(keys, executablePath, layer)) ? 1 : 0;
        }

        return removed;
    }

    /// <summary>The persistent Block specs for an app (IPv4 and IPv6). Pure; no BFE access.</summary>
    public static IReadOnlyList<WfpFilterSpec> BlockSpecs(WfpPolicyKeys keys, string executablePath, byte[] appId)
    {
        var specs = new List<WfpFilterSpec>(Layers.Length);
        foreach (var layer in Layers)
        {
            specs.Add(new WfpFilterSpec(
                BlockFilterKey(keys, executablePath, layer),
                $"{keys.DisplayName}: block {Path.GetFileName(executablePath)} ({LayerLabel(layer)})",
                layer,
                keys.Provider,
                keys.Sublayer,
                WfpAction.Block,
                BlockWeight,
                WfpFilterOptions.Persistent | WfpFilterOptions.ClearActionRight,
                [WfpCondition.AppId(appId)],
                executablePath));
        }

        return specs;
    }

    /// <summary>Permit specs for one app through one verified path. Pure; no BFE access.</summary>
    public static IReadOnlyList<WfpFilterSpec> PermitSpecs(WfpPolicyKeys keys, string executablePath, byte[] appId, VerifiedPath path, string tag)
    {
        var specs = new List<WfpFilterSpec>(Layers.Length);
        foreach (var layer in Layers)
        {
            IReadOnlyList<WfpCondition> conditions;
            string label;
            switch (path)
            {
                case VerifiedPath.LoopbackProxy or VerifiedPath.LoopbackService:
                {
                    var (port, kind) = path switch
                    {
                        VerifiedPath.LoopbackProxy p => (p.Port, "proxy"),
                        VerifiedPath.LoopbackService s => (s.Port, "local service"),
                        _ => throw new NotSupportedException(),
                    };
                    var loopback = layer == WfpLayer.AleAuthConnectV4 ? IPAddress.Loopback : IPAddress.IPv6Loopback;
                    conditions =
                    [
                        WfpCondition.AppId(appId),
                        WfpCondition.RemoteAddress(loopback),
                        WfpCondition.RemotePort(port),
                        WfpCondition.Protocol(ProtocolType.Tcp),
                    ];
                    label = $"-> {loopback}:{port} ({kind})";
                    break;
                }

                case VerifiedPath.Interface iface:
                    // Both the local address's interface and the outgoing interface must be the
                    // verified one (weak-host sending could otherwise leave elsewhere).
                    conditions = [WfpCondition.AppId(appId), WfpCondition.LocalInterface(iface.Luid), WfpCondition.NextHopInterface(iface.Luid)];
                    label = $"via interface {iface.Luid:X} ({LayerLabel(layer)})";
                    break;

                case VerifiedPath.Unrestricted:
                    conditions = [WfpCondition.AppId(appId)];
                    label = $"any destination (observe mode, {LayerLabel(layer)})";
                    break;

                default:
                    throw new NotSupportedException(path.GetType().Name);
            }

            specs.Add(new WfpFilterSpec(
                Guid.NewGuid(),
                $"{keys.DisplayName}: permit {Path.GetFileName(executablePath)} {label}",
                layer,
                keys.Provider,
                keys.Sublayer,
                WfpAction.Permit,
                PermitWeight,
                WfpFilterOptions.None,
                conditions,
                $"{tag} {executablePath}"));
        }

        return specs;
    }

    /// <summary>
    /// Ensures the persistent Block filters for an app exist (IPv4 and IPv6). Adds only
    /// what is missing; returns the number of filters added.
    /// </summary>
    public static int EnsureAppBlocked(WfpEngine engine, WfpPolicyKeys keys, string executablePath)
    {
        RequireStatic(engine);
        var specs = BlockSpecs(keys, executablePath, WfpEngine.GetAppId(executablePath));
        var added = 0;
        engine.Transaction(() =>
        {
            foreach (var spec in specs)
            {
                if (engine.GetFilter(spec.Key) is null)
                {
                    engine.AddFilter(spec);
                    added++;
                }
            }
        });
        return added;
    }

    /// <summary>Removes an app's Block filters, outbound and inbound. Returns the number removed.</summary>
    public static int RemoveAppBlock(WfpEngine engine, WfpPolicyKeys keys, string executablePath)
    {
        var removed = 0;
        engine.Transaction(() =>
        {
            foreach (var layer in Layers)
            {
                if (engine.DeleteFilter(BlockFilterKey(keys, executablePath, layer)))
                {
                    removed++;
                }
            }

            removed += DeleteInbound(engine, keys, executablePath);
        });
        return removed;
    }

    /// <summary>
    /// Permits an app to reach a loopback proxy port (TCP, 127.0.0.1 and ::1). Dynamic
    /// session only. Returns the keys added.
    /// </summary>
    public static IReadOnlyList<Guid> PermitLoopbackProxy(WfpEngine dynamicEngine, WfpPolicyKeys keys, string executablePath, ushort port) =>
        AddPermits(dynamicEngine, keys, executablePath, new VerifiedPath.LoopbackProxy(port));

    /// <summary>
    /// Permits an app's traffic that leaves through one interface (the verified TUN).
    /// Dynamic session only. Returns the keys added.
    /// </summary>
    public static IReadOnlyList<Guid> PermitInterface(WfpEngine dynamicEngine, WfpPolicyKeys keys, string executablePath, ulong interfaceLuid) =>
        AddPermits(dynamicEngine, keys, executablePath, new VerifiedPath.Interface(interfaceLuid));

    private static IReadOnlyList<Guid> AddPermits(WfpEngine dynamicEngine, WfpPolicyKeys keys, string executablePath, VerifiedPath path)
    {
        RequireDynamic(dynamicEngine);
        var specs = PermitSpecs(keys, executablePath, WfpEngine.GetAppId(executablePath), path, "manual");
        dynamicEngine.Transaction(() =>
        {
            foreach (var spec in specs)
            {
                dynamicEngine.AddFilter(spec);
            }
        });
        return specs.Select(s => s.Key).ToList();
    }

    /// <summary>Every filter this policy owns, as BFE reports it right now.</summary>
    public static IReadOnlyList<WfpFilterInfo> QueryFilters(WfpEngine engine, WfpPolicyKeys keys)
    {
        var all = new List<WfpFilterInfo>();
        foreach (var layer in AllLayers)
        {
            all.AddRange(engine.EnumerateFilters(keys.Provider, layer));
        }

        return all;
    }

    /// <summary>
    /// Deletes every filter under this policy's provider, then the sublayer and provider.
    /// Only objects carrying our provider key are touched. Returns the filters deleted.
    /// </summary>
    public static int RemoveAll(WfpEngine engine, WfpPolicyKeys keys)
    {
        var deleted = 0;
        engine.Transaction(() =>
        {
            foreach (var filter in QueryFilters(engine, keys))
            {
                if (engine.DeleteFilter(filter.Key))
                {
                    deleted++;
                }
            }

            engine.DeleteSublayer(keys.Sublayer);
            engine.DeleteProvider(keys.Provider);
        });
        return deleted;
    }

    public static string NormalizePath(string path) => Path.GetFullPath(path).ToUpperInvariant();

    private static string LayerLabel(WfpLayer layer) => layer.Family() == AddressFamily.InterNetwork ? "IPv4" : "IPv6";

    internal static void RequireStatic(WfpEngine engine)
    {
        if (engine.IsDynamic)
        {
            throw new InvalidOperationException("Persistent policy objects must be added from a static (non-dynamic) session.");
        }
    }

    internal static void RequireDynamic(WfpEngine engine)
    {
        if (!engine.IsDynamic)
        {
            throw new InvalidOperationException("Permits must be added from a dynamic session so they vanish with it.");
        }
    }
}
