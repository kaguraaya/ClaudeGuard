using System.Diagnostics;
using System.Text.Json.Serialization;

namespace ClaudeGuard.Adapters;

// v0.2 adapters, first step: read-only observation of what the proxy clients are actually
// running. Nothing here grants permits yet; ProtectionController still uses the configured
// verifier. Sources: process list (name, path, start time, file version), network
// adapters (alias, state, index) and whitelisted configuration fields. No controller,
// secret, node, subscription or connection data is read.

[JsonConverter(typeof(JsonStringEnumConverter<ProxyClient>))]
public enum ProxyClient { ClashVergeRev, V2rayN }

/// <summary>Which core runs the TUN, as observed.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<TunCombination>))]
public enum TunCombination
{
    /// <summary>TUN disabled in the client: system proxy / local ports only.</summary>
    None,
    /// <summary>Clash Verge Rev: Mihomo's own TUN.</summary>
    Mihomo,
    /// <summary>v2rayN combination A: sing-box is the only core and runs the TUN.</summary>
    SingBox,
    /// <summary>v2rayN combination B: Xray main core, sing-box front core runs the TUN (EnableLegacyProtect, default).</summary>
    XrayWithSingBoxTun,
    /// <summary>v2rayN combination C: Xray's own TUN (EnableLegacyProtect off).</summary>
    XrayTun,
    /// <summary>The cores running do not match any known combination.</summary>
    Unknown,
}

[JsonConverter(typeof(JsonStringEnumConverter<PathVerdict>))]
public enum PathVerdict
{
    /// <summary>Client and cores not running.</summary>
    NotRunning,
    /// <summary>TUN expected by the client's settings and its adapter is up. Not proof that Claude's traffic is proxied (rules / DIRECT are separate).</summary>
    TunUp,
    /// <summary>TUN expected but its core or adapter is missing (e.g. v2rayN main core up, sing-box front core failed; Clash Verge Rev turned TUN off).</summary>
    TunExpectedButDown,
    /// <summary>TUN disabled in the client; only a local proxy port exists.</summary>
    SystemProxyOnly,
    /// <summary>Not enough facts (settings unreadable, unknown combination, ...).</summary>
    Unknown,
}

public sealed record CoreProcess(string Name, int Pid, DateTime? StartUtc, string? Path, string? FileVersion);

public sealed record NetworkAdapterFact(string Alias, bool Up, uint IfIndex);

/// <summary>
/// One client's state, in the evidence shape shared by all adapters: actual cores and
/// versions, interface identity, TUN facts, freshness, status source and the reasons a
/// fact is unknown. A generation number is added by whoever consumes the observation.
/// </summary>
public sealed record ProxyObservation(
    ProxyClient Client,
    string? ClientVersion,
    TunCombination Combination,
    PathVerdict Verdict,
    IReadOnlyList<CoreProcess> Cores,
    NetworkAdapterFact? TunAdapter,
    IReadOnlyList<string> Facts,
    IReadOnlyList<string> Unknowns,
    string Source,
    DateTime ObservedUtc);

/// <summary>Read-only system facts the classifiers work from; injectable for tests.</summary>
public sealed record SystemSnapshot(IReadOnlyList<CoreProcess> Processes, IReadOnlyList<NetworkAdapterFact> Adapters, DateTime TakenUtc)
{
    private static readonly HashSet<string> InterestingNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "v2rayN", "xray", "sing-box", "sing-box-client", "mihomo",
        "clash-verge", "verge-mihomo", "verge-mihomo-alpha", "clash-verge-service",
    };

    /// <summary>Only processes with the fixed names above are opened; nothing else is touched.</summary>
    public static SystemSnapshot Take()
    {
        var processes = new List<CoreProcess>();
        foreach (var p in Process.GetProcesses())
        {
            using (p)
            {
                if (!InterestingNames.Contains(p.ProcessName))
                {
                    continue;
                }

                string? path = null, version = null;
                DateTime? start = null;
                try { path = p.MainModule?.FileName; } catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException) { }
                try { start = p.StartTime.ToUniversalTime(); } catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException) { }
                try { version = path is null ? null : FileVersionInfo.GetVersionInfo(path).ProductVersion; } catch (FileNotFoundException) { }
                processes.Add(new CoreProcess(p.ProcessName, p.Id, start, path, version));
            }
        }

        var adapters = ClaudeGuard.Protection.ConfiguredPathVerifier.SystemInterfaces()
            .Select(i => new NetworkAdapterFact(i.Alias, i.Up, i.IfIndex)).ToList();
        return new SystemSnapshot(processes, adapters, DateTime.UtcNow);
    }
}
