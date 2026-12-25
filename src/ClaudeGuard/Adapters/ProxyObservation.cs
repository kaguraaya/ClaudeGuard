using System.Diagnostics;
using System.Text.Json.Serialization;

namespace ClaudeGuard.Adapters;

// v0.2 adapters: read-only observation of what the proxy clients are actually running.
// Sources: process list (name, path, start time, file version), network adapters (alias,
// state, index), whitelisted configuration fields and, since step 2, the cores' local
// Clash-compatible controllers (GET only, whitelisted fields; see ControllerProbe).
// No secret, node, subscription, rule or connection data is read. Observations grant
// permits only through AdapterPathVerifier, and only when Protection:Path:Source is
// "Adapters".

[JsonConverter(typeof(JsonStringEnumConverter<ProxyClient>))]
public enum ProxyClient { ClashVergeRev, V2rayN, Custom }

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
    /// <summary>The user-specified core's TUN (Protection:Path:CustomCore).</summary>
    Custom,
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
    /// <summary>The core runs but its controller says traffic goes out DIRECT (mode "direct", or the global selection ends at DIRECT).</summary>
    CoreDirect,
}

/// <summary>Which kinds of evidence an observation actually checked (D-034: categorical, no numeric confidence).</summary>
[Flags]
[JsonConverter(typeof(JsonStringEnumConverter<EvidenceCheck>))]
public enum EvidenceCheck
{
    None = 0,
    /// <summary>Client and core processes (name, path, start time).</summary>
    Processes = 1,
    /// <summary>The TUN adapter's presence and state.</summary>
    TunAdapter = 2,
    /// <summary>Whitelisted client settings (v2rayN guiNConfig.json).</summary>
    ClientSettings = 4,
    /// <summary>The core's controller answered, from an endpoint owned by the core.</summary>
    Controller = 8,
    /// <summary>Mode ("rule" / "global" / "direct") read from the controller.</summary>
    Mode = 16,
    /// <summary>In global mode: where the selection ends (proxy or DIRECT).</summary>
    GlobalSelection = 32,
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
    DateTime ObservedUtc)
{
    /// <summary>The core's controller, if it answered (whitelisted fields).</summary>
    public ControllerFact? Controller { get; init; }

    /// <summary>What was actually checked; anything not listed is unknown, never assumed.</summary>
    public EvidenceCheck Checked { get; init; }

    /// <summary>Local proxy ports the client exposes (from the controller or whitelisted settings); ownership is checked by the verifier.</summary>
    public IReadOnlyList<ushort> ProxyPorts { get; init; } = [];

    /// <summary>After this time the observation must be taken again before it may justify a permit.</summary>
    public DateTime? ExpiresUtc { get; init; }

    /// <summary>The client's name in notes (set for the user-specified core).</summary>
    public string? Label { get; init; }

    public string DisplayName => Label ?? Client switch
    {
        ProxyClient.ClashVergeRev => "Clash Verge Rev",
        ProxyClient.V2rayN => "v2rayN",
        _ => "Custom core",
    };
}

/// <summary>Read-only system facts the classifiers work from; injectable for tests.</summary>
public sealed record SystemSnapshot(IReadOnlyList<CoreProcess> Processes, IReadOnlyList<NetworkAdapterFact> Adapters, DateTime TakenUtc)
{
    /// <summary>The proxy client and core executables (without .exe) the adapters look at.</summary>
    public static readonly IReadOnlySet<string> InterestingNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "v2rayN", "xray", "sing-box", "sing-box-client", "mihomo",
        "clash-verge", "verge-mihomo", "verge-mihomo-alpha", "clash-verge-service",
    };

    /// <summary>Only processes with the fixed names above are opened; nothing else is touched.</summary>
    public static SystemSnapshot Take() => Take(null);

    /// <summary>
    /// As <see cref="Take()"/>, plus one more executable name (the user-specified core's,
    /// without .exe); still only processes with these exact names are opened.
    /// </summary>
    public static SystemSnapshot Take(string? extraName)
    {
        var processes = new List<CoreProcess>();
        var found = ClaudeGuard.Wfp.Loopback.SystemTables.FindProcesses(name =>
            InterestingLookup.Contains(name) || (extraName is not null && name.Equals(extraName, StringComparison.OrdinalIgnoreCase)));
        if (found is null)
        {
            // Snapshot API failed (or not Windows): the framework's enumeration, same facts.
            found = [];
            foreach (var p in Process.GetProcesses())
            {
                using (p)
                {
                    if (InterestingNames.Contains(p.ProcessName) || (extraName is not null && p.ProcessName.Equals(extraName, StringComparison.OrdinalIgnoreCase)))
                    {
                        found.Add((p.Id, p.ProcessName));
                    }
                }
            }
        }

        var seen = new HashSet<(int, DateTime?)>();
        foreach (var (pid, name) in found)
        {
            var (path, start) = ClaudeGuard.Wfp.Loopback.ListenerTable.ProcessImage(pid);
            seen.Add((pid, start));
            processes.Add(new CoreProcess(name, pid, start, path, path is null ? null : Version(pid, start, path)));
        }

        lock (Versions)
        {
            // Forget processes that are gone (the cache holds only the few running cores).
            foreach (var key in Versions.Keys.Where(k => !seen.Contains(k)).ToList())
            {
                Versions.Remove(key);
            }
        }

        var adapters = (ClaudeGuard.Protection.ConfiguredPathVerifier.SystemInterfaces())
            .Select(i => new NetworkAdapterFact(i.Alias, i.Up, i.IfIndex)).ToList();
        return new SystemSnapshot(processes, adapters, DateTime.UtcNow);
    }

    private static readonly HashSet<string>.AlternateLookup<ReadOnlySpan<char>> InterestingLookup =
        ((HashSet<string>)InterestingNames).GetAlternateLookup<ReadOnlySpan<char>>();

    /// <summary>File version per running core (pid + start time): read once, not every few seconds.</summary>
    private static readonly Dictionary<(int, DateTime?), string?> Versions = [];

    private static string? Version(int pid, DateTime? start, string path)
    {
        lock (Versions)
        {
            if (Versions.TryGetValue((pid, start), out var cached))
            {
                return cached;
            }
        }

        string? version = null;
        try { version = FileVersionInfo.GetVersionInfo(path).ProductVersion; } catch (FileNotFoundException) { }
        lock (Versions)
        {
            Versions[(pid, start)] = version;
        }

        return version;
    }
}
