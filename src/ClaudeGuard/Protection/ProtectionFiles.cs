using System.Text.Json;
using ClaudeGuard.Wfp;

namespace ClaudeGuard.Protection;

/// <summary>
/// Files under %ProgramData%\ClaudeGuard used by the WFP backend. Writes are atomic
/// (temp file + replace). Only a fixed set of fields is written: no proxy configuration, no
/// credentials, no remote addresses. (The first-use timeline, Diagnostics.Timeline, keeps
/// counts of Claude's connections by their local end only.)
/// </summary>
public static class ProtectionFiles
{
    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true };

    public static string Directory { get; set; } =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ClaudeGuard");

    /// <summary>The service log folder (Serilog files guardian-*.log).</summary>
    public static string LogDirectory => Path.Combine(Directory, "logs");

    public static string StatusPath => Path.Combine(Directory, "protection-status.json");

    public static string JournalPath => Path.Combine(Directory, "journal.json");

    /// <summary>Files the inherited upstream backend leaves while its machine-wide changes are in force.</summary>
    public static IReadOnlyList<string> LegacyResidue() =>
        new[] { "dns-backup.json", "ipv6-backup.json", "firewall-backup.json" }
            .Select(f => Path.Combine(Directory, f))
            .Where(File.Exists)
            .ToList();

    public static void WriteStatus(ProtectionStatus status, IReadOnlyList<string> extraNotes, SettingsReport? settings = null) =>
        WriteAtomic(StatusPath, JsonSerializer.Serialize(StatusDocument(status, extraNotes, settings), Json));

    /// <summary>The status as published (file and control pipe): whitelisted fields only.</summary>
    public static object StatusDocument(ProtectionStatus status, IReadOnlyList<string> extraNotes, SettingsReport? settings = null)
    {
        return new
        {
            schema = 1,
            backend = "wfp",
            utc = status.Utc,
            state = status.State.ToString(),
            protectedNow = status.State is ProtectionState.Blocked or ProtectionState.PathPermitted,
            reason = status.Reason,
            blockCause = BlockCause.Of(status),
            hold = UserHold.SinceUtc is { } held ? new { sinceUtc = held } : null, // the user's emergency block
            observe = status.Evidence.Observed is { } o ? new { untilUtc = o.UntilUtc, wouldPermit = o.WouldPermit, wouldUse = o.WouldUse, wouldBlockCause = o.BlockCause, withheld = o.Withheld } : null, // observe mode: not protected
            generation = status.Generation,
            evidence = new
            {
                source = status.Evidence.Source,
                paths = status.Evidence.Paths.Select(Describe).ToList(),
                notes = status.Evidence.Notes,
            },
            dns = status.Evidence.Dns is not { } dns ? null : new
            {
                verdict = dns.Verdict,
                otherInterfacesWithDns = dns.OtherInterfacesWithDns,
                coreBlocksDnsOutsideTun = dns.CoreBlocksDnsOutsideTun,
            },
            enforcement = status.Enforcement is null ? null : new
            {
                baseObjectsPresent = status.Enforcement.BaseObjectsPresent,
                allAppsBlocked = status.Enforcement.AllAppsBlocked,
                apps = status.Enforcement.Apps.Select(a => new { path = a.ExecutablePath, exists = a.FileExists, ipv4Blocked = a.V4Blocked, ipv6Blocked = a.V6Blocked, inboundBlocked = a.InboundBlocked }).ToList(),
                permits = status.Enforcement.OwnPermits.Count,
                permitGeneration = status.Enforcement.PermitGeneration,
            },
            problems = status.Problems,
            notes = extraNotes,
            settings,
            runtime = RuntimeFootprint(),
        };
    }

    /// <summary>
    /// The service's own managed-memory figures (v0.3 footprint work): what the GC holds,
    /// how much has been allocated since start, and how often each generation was collected.
    /// Process-level numbers (private bytes, handles) are read from outside.
    /// </summary>
    internal static object RuntimeFootprint()
    {
        var gc = GC.GetGCMemoryInfo();
        return new
        {
            gcHeapBytes = gc.HeapSizeBytes,
            gcCommittedBytes = gc.TotalCommittedBytes,
            gcFragmentedBytes = gc.FragmentedBytes,
            allocatedBytes = GC.GetTotalAllocatedBytes(),
            gen0 = GC.CollectionCount(0),
            gen1 = GC.CollectionCount(1),
            gen2 = GC.CollectionCount(2),
            serverGc = System.Runtime.GCSettings.IsServerGC,
            latencyMode = System.Runtime.GCSettings.LatencyMode.ToString(),
            gen0SizeSetting = Environment.GetEnvironmentVariable("DOTNET_GCgen0size"),
        };
    }

    public static Journal ReadJournal()
    {
        try
        {
            return File.Exists(JournalPath) ? JsonSerializer.Deserialize<Journal>(File.ReadAllText(JournalPath)) ?? new Journal() : new Journal();
        }
        catch (JsonException)
        {
            return new Journal(); // unreadable journal: start clean, blocks are re-ensured anyway
        }
    }

    public static void WriteJournal(Journal journal) => WriteAtomic(JournalPath, JsonSerializer.Serialize(journal, Json));

    public static string Describe(VerifiedPath path) => path switch
    {
        VerifiedPath.LoopbackProxy p => $"loopback proxy port {p.Port}",
        VerifiedPath.LoopbackService s => $"local service port {s.Port}",
        VerifiedPath.Interface i => $"interface LUID {i.Luid:X}",
        VerifiedPath.Unrestricted => "any destination (observe mode: not protected)",
        _ => path.ToString(),
    };

    private static void WriteAtomic(string path, string content)
    {
        System.IO.Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var temp = path + ".tmp";
        File.WriteAllText(temp, content);
        File.Move(temp, path, overwrite: true);
    }
}

/// <summary>What the WFP backend last enforced, so a restart can tell what changed.</summary>
public sealed class Journal
{
    public int Schema { get; set; } = 1;

    /// <summary>Apps blocked at the last start (normalised paths).</summary>
    public List<string> ProtectedApps { get; set; } = [];

    /// <summary>Why each app is protected (configured / discovery rule and evidence / grace period).</summary>
    public Dictionary<string, string> Sources { get; set; } = [];

    public DateTime? LastStartUtc { get; set; }

    public DateTime? LastCleanStopUtc { get; set; }
}
