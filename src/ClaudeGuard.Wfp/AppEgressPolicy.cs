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
/// </summary>
public static class AppEgressPolicy
{
    /// <summary>Highest sublayer weight, so our sublayer is evaluated first.</summary>
    public const ushort SublayerWeight = 0xFFFF;

    public const byte BlockWeight = 0;

    public const byte PermitWeight = 10;

    private static readonly Guid BlockKeyNamespace = new("43951802-eb82-4b39-bd6a-05d5c05f40f1");

    private static readonly WfpLayer[] Layers = [WfpLayer.AleAuthConnectV4, WfpLayer.AleAuthConnectV6];

    /// <summary>Creates the persistent provider and sublayer if missing. Static session only.</summary>
    public static void EnsureBaseObjects(WfpEngine engine, WfpPolicyKeys keys)
    {
        RequireStatic(engine);
        engine.Transaction(() =>
        {
            engine.AddProvider(keys.Provider, keys.DisplayName, $"{keys.DisplayName} per-application egress policy", persistent: true);
            engine.AddSublayer(keys.Sublayer, keys.Provider, $"{keys.DisplayName} filters", "Per-application block and verified-path permits", SublayerWeight, persistent: true);
        });
    }

    /// <summary>The fixed key of the Block filter for an app at a layer.</summary>
    public static Guid BlockFilterKey(WfpPolicyKeys keys, string executablePath, WfpLayer layer) =>
        DeterministicGuid.Create(BlockKeyNamespace, $"{keys.Provider:N}|{layer}|{NormalizePath(executablePath)}");

    /// <summary>
    /// Ensures the persistent Block filters for an app exist (IPv4 and IPv6). Adds only
    /// what is missing; returns the number of filters added.
    /// </summary>
    public static int EnsureAppBlocked(WfpEngine engine, WfpPolicyKeys keys, string executablePath)
    {
        RequireStatic(engine);
        var appId = WfpEngine.GetAppId(executablePath);
        var added = 0;
        engine.Transaction(() =>
        {
            foreach (var layer in Layers)
            {
                var key = BlockFilterKey(keys, executablePath, layer);
                if (engine.GetFilter(key) is not null)
                {
                    continue;
                }

                engine.AddFilter(new WfpFilterSpec(
                    key,
                    $"{keys.DisplayName}: block {Path.GetFileName(executablePath)} ({LayerLabel(layer)})",
                    layer,
                    keys.Provider,
                    keys.Sublayer,
                    WfpAction.Block,
                    BlockWeight,
                    WfpFilterOptions.Persistent | WfpFilterOptions.ClearActionRight,
                    [WfpCondition.AppId(appId)],
                    executablePath));
                added++;
            }
        });
        return added;
    }

    /// <summary>Removes an app's Block filters. Returns the number removed.</summary>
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
        });
        return removed;
    }

    /// <summary>
    /// Permits an app to reach a loopback proxy port (TCP, 127.0.0.1 and ::1). Dynamic
    /// session only. Returns the keys added.
    /// </summary>
    public static IReadOnlyList<Guid> PermitLoopbackProxy(WfpEngine dynamicEngine, WfpPolicyKeys keys, string executablePath, ushort port)
    {
        RequireDynamic(dynamicEngine);
        var appId = WfpEngine.GetAppId(executablePath);
        var added = new List<Guid>(2);
        dynamicEngine.Transaction(() =>
        {
            foreach (var layer in Layers)
            {
                var loopback = layer == WfpLayer.AleAuthConnectV4 ? IPAddress.Loopback : IPAddress.IPv6Loopback;
                var key = Guid.NewGuid();
                dynamicEngine.AddFilter(new WfpFilterSpec(
                    key,
                    $"{keys.DisplayName}: permit {Path.GetFileName(executablePath)} -> {loopback}:{port}",
                    layer,
                    keys.Provider,
                    keys.Sublayer,
                    WfpAction.Permit,
                    PermitWeight,
                    WfpFilterOptions.None,
                    [
                        WfpCondition.AppId(appId),
                        WfpCondition.RemoteAddress(loopback),
                        WfpCondition.RemotePort(port),
                        WfpCondition.Protocol(ProtocolType.Tcp),
                    ],
                    executablePath));
                added.Add(key);
            }
        });
        return added;
    }

    /// <summary>
    /// Permits an app's traffic that leaves through one interface (the verified TUN).
    /// Dynamic session only. Returns the keys added.
    /// </summary>
    public static IReadOnlyList<Guid> PermitInterface(WfpEngine dynamicEngine, WfpPolicyKeys keys, string executablePath, ulong interfaceLuid)
    {
        RequireDynamic(dynamicEngine);
        var appId = WfpEngine.GetAppId(executablePath);
        var added = new List<Guid>(2);
        dynamicEngine.Transaction(() =>
        {
            foreach (var layer in Layers)
            {
                var key = Guid.NewGuid();
                dynamicEngine.AddFilter(new WfpFilterSpec(
                    key,
                    $"{keys.DisplayName}: permit {Path.GetFileName(executablePath)} via interface {interfaceLuid:X} ({LayerLabel(layer)})",
                    layer,
                    keys.Provider,
                    keys.Sublayer,
                    WfpAction.Permit,
                    PermitWeight,
                    WfpFilterOptions.None,
                    [WfpCondition.AppId(appId), WfpCondition.LocalInterface(interfaceLuid)],
                    executablePath));
                added.Add(key);
            }
        });
        return added;
    }

    /// <summary>Every filter this policy owns, as BFE reports it right now.</summary>
    public static IReadOnlyList<WfpFilterInfo> QueryFilters(WfpEngine engine, WfpPolicyKeys keys)
    {
        var all = new List<WfpFilterInfo>();
        foreach (var layer in Layers)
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

    internal static string NormalizePath(string path) => Path.GetFullPath(path).ToUpperInvariant();

    private static string LayerLabel(WfpLayer layer) => layer == WfpLayer.AleAuthConnectV4 ? "IPv4" : "IPv6";

    private static void RequireStatic(WfpEngine engine)
    {
        if (engine.IsDynamic)
        {
            throw new InvalidOperationException("Persistent policy objects must be added from a static (non-dynamic) session.");
        }
    }

    private static void RequireDynamic(WfpEngine engine)
    {
        if (!engine.IsDynamic)
        {
            throw new InvalidOperationException("Permits must be added from a dynamic session so they vanish with it.");
        }
    }
}
