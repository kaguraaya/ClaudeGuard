using System.Diagnostics;
using System.Globalization;
using System.Text;

namespace ClaudeGuard.Protection;

/// <summary>
/// Long-run log support (v4 §9 / user 12-25): counters the service keeps, a periodic
/// "Heartbeat" line with its own resource use, and a reader that turns those lines back
/// into first/max/last/slope per metric (<c>--log-summary</c>), so a multi-day run on a
/// real machine can be checked for growth without any test harness.
/// <para>
/// Cost: counters are Interlocked increments; a heartbeat reads one process snapshot and
/// GC figures every <c>HeartbeatMinutes</c> (default 15: about 100 lines, 30 KB a day).
/// Heartbeats carry numbers and the state name only: no paths, hosts, addresses or notes.
/// </para>
/// </summary>
public static class RunLog
{
    public const string Marker = "Heartbeat v=1 ";

    private static long _checks;
    private static long _stateChanges;
    private static long _faults;
    private static long _resumes;

    /// <summary>Every published status (one per verification or enforcement change).</summary>
    public static void CountCheck() => Interlocked.Increment(ref _checks);

    /// <summary>A wake from sleep or hibernation (lets the summary tell sleep from a stalled service).</summary>
    public static void CountResume() => Interlocked.Increment(ref _resumes);

    public static void CountStateChange(bool fault)
    {
        Interlocked.Increment(ref _stateChanges);
        if (fault)
        {
            Interlocked.Increment(ref _faults);
        }
    }

    /// <summary>The heartbeat fields (key=value, space separated; values contain no spaces).</summary>
    public static string Heartbeat(ProtectionStatus? latest, DateTime startedUtc, string? logDirectory)
    {
        using var self = Process.GetCurrentProcess();
        var gc = GC.GetGCMemoryInfo();
        var logBytes = 0L;
        try
        {
            if (logDirectory is not null && Directory.Exists(logDirectory))
            {
                foreach (var f in new DirectoryInfo(logDirectory).EnumerateFiles("guardian-*.log"))
                {
                    logBytes += f.Length;
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            logBytes = -1;
        }

        var c = CultureInfo.InvariantCulture;
        var sb = new StringBuilder(320);
        sb.Append(c, $"upMin={(DateTime.UtcNow - startedUtc).TotalMinutes:0}");
        sb.Append(c, $" state={latest?.State.ToString() ?? "none"}");
        sb.Append(c, $" gen={latest?.Generation ?? 0}");
        sb.Append(c, $" checks={Interlocked.Read(ref _checks)}");
        sb.Append(c, $" changes={Interlocked.Read(ref _stateChanges)}");
        sb.Append(c, $" faults={Interlocked.Read(ref _faults)}");
        sb.Append(c, $" resumes={Interlocked.Read(ref _resumes)}");
        sb.Append(c, $" cpuMs={self.TotalProcessorTime.TotalMilliseconds:0}");
        sb.Append(c, $" privMB={self.PrivateMemorySize64 / 1048576.0:0.00}");
        sb.Append(c, $" wsMB={self.WorkingSet64 / 1048576.0:0.00}");
        sb.Append(c, $" handles={self.HandleCount}");
        sb.Append(c, $" threads={self.Threads.Count}");
        sb.Append(c, $" gcHeapMB={gc.HeapSizeBytes / 1048576.0:0.00}");
        sb.Append(c, $" gcCommitMB={gc.TotalCommittedBytes / 1048576.0:0.00}");
        sb.Append(c, $" allocMB={GC.GetTotalAllocatedBytes() / 1048576.0:0.0}");
        sb.Append(c, $" gc0={GC.CollectionCount(0)} gc1={GC.CollectionCount(1)} gc2={GC.CollectionCount(2)}");
        sb.Append(c, $" logKB={logBytes / 1024}");
        return sb.ToString();
    }

    public sealed record Sample(DateTimeOffset At, IReadOnlyDictionary<string, string> Fields);

    /// <summary>Heartbeat lines from Serilog text lines ("yyyy-MM-dd HH:mm:ss.fff zzz [INF] Heartbeat v=1 ...").</summary>
    public static List<Sample> Parse(IEnumerable<string> lines)
    {
        var samples = new List<Sample>();
        foreach (var line in lines)
        {
            var i = line.IndexOf(Marker, StringComparison.Ordinal);
            if (i < 0 || line.Length < 30
                || !DateTimeOffset.TryParseExact(line[..30], "yyyy-MM-dd HH:mm:ss.fff zzz", CultureInfo.InvariantCulture, DateTimeStyles.None, out var at))
            {
                continue;
            }

            var fields = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var pair in line[(i + Marker.Length)..].Trim().Trim('"').Split(' ', StringSplitOptions.RemoveEmptyEntries))
            {
                var eq = pair.IndexOf('=');
                if (eq > 0)
                {
                    fields[pair[..eq]] = pair[(eq + 1)..];
                }
            }

            samples.Add(new Sample(at, fields));
        }

        return samples;
    }

    public static readonly string[] Metrics = ["privMB", "wsMB", "handles", "threads", "gcHeapMB", "gcCommitMB", "logKB"];

    /// <summary>
    /// Plain-text summary: span, gaps (service not running or machine asleep), CPU share,
    /// allocation rate, and first/max/last/slope per hour for each memory-like metric.
    /// Counters reset at a service restart; spans are computed per run.
    /// </summary>
    public static string Summarize(IReadOnlyList<Sample> samples, TimeSpan interval)
    {
        if (samples.Count < 2)
        {
            return $"{samples.Count} heartbeat line(s): need at least 2 (one every {interval.TotalMinutes:0} min while the service runs).";
        }

        var c = CultureInfo.InvariantCulture;
        var ordered = samples.OrderBy(s => s.At).ToList();
        var sb = new StringBuilder();
        var span = ordered[^1].At - ordered[0].At;
        sb.AppendLine(c, $"Heartbeats: {ordered.Count}, {ordered[0].At:yyyy-MM-dd HH:mm} to {ordered[^1].At:yyyy-MM-dd HH:mm} ({span.TotalHours:0.0} h)");

        // Runs: a restart shows as upMin going down. Gaps: more than twice the interval.
        var runs = 1;
        var gaps = new List<string>();
        double cpuMs = 0, allocMB = 0, hours = 0;
        long checks = 0, changes = 0, faults = 0;
        for (var k = 1; k < ordered.Count; k++)
        {
            var a = ordered[k - 1];
            var b = ordered[k];
            if (Num(b, "upMin") < Num(a, "upMin"))
            {
                runs++;
                gaps.Add($"{a.At:MM-dd HH:mm} -> {b.At:MM-dd HH:mm}: service restarted");
                continue;
            }

            var dt = b.At - a.At;
            if (dt > interval * 2)
            {
                var why = !b.Fields.ContainsKey("resumes") ? "asleep or not scheduled"
                    : Num(b, "resumes") > Num(a, "resumes") ? $"system slept ({Num(b, "resumes") - Num(a, "resumes"):0} wake(s) recorded)"
                    : "no sleep recorded: service stalled, or the clock changed";
                gaps.Add($"{a.At:MM-dd HH:mm} -> {b.At:MM-dd HH:mm}: no heartbeat for {dt.TotalMinutes:0} min ({why})");
            }

            hours += dt.TotalHours;
            cpuMs += Num(b, "cpuMs") - Num(a, "cpuMs");
            allocMB += Num(b, "allocMB") - Num(a, "allocMB");
            checks += (long)(Num(b, "checks") - Num(a, "checks"));
            changes += (long)(Num(b, "changes") - Num(a, "changes"));
            faults += (long)(Num(b, "faults") - Num(a, "faults"));
        }

        sb.AppendLine(c, $"Service runs: {runs}; gaps or restarts: {gaps.Count}");
        foreach (var g in gaps.Take(20))
        {
            sb.AppendLine("  " + g);
        }

        if (hours > 0)
        {
            sb.AppendLine(c, $"CPU: {cpuMs / (hours * 3600000) * 100:0.000}% of one core; allocated {allocMB / (hours * 60):0.000} MB/min");
            sb.AppendLine(c, $"Checks: {checks} ({checks / hours:0} per hour); state changes: {changes}; faults: {faults}");
        }

        sb.AppendLine("Metric       first     max    last   slope/h");
        foreach (var m in Metrics)
        {
            var points = ordered.Where(s => s.Fields.ContainsKey(m)).Select(s => ((s.At - ordered[0].At).TotalHours, Num(s, m))).ToList();
            if (points.Count < 2)
            {
                continue;
            }

            sb.AppendLine(c, $"{m,-10} {points[0].Item2,7:0.##} {points.Max(p => p.Item2),7:0.##} {points[^1].Item2,7:0.##} {Slope(points),9:0.###}");
        }

        sb.AppendLine("A slope near 0 over many hours means no growth; restarts and sleep are listed above.");
        return sb.ToString();
    }

    private static double Num(Sample s, string key) =>
        s.Fields.TryGetValue(key, out var v) && double.TryParse(v, NumberStyles.Float, CultureInfo.InvariantCulture, out var d) ? d : 0;

    private static double Slope(List<(double X, double Y)> p)
    {
        var mx = p.Average(q => q.X);
        var my = p.Average(q => q.Y);
        var den = p.Sum(q => (q.X - mx) * (q.X - mx));
        return den == 0 ? 0 : p.Sum(q => (q.X - mx) * (q.Y - my)) / den;
    }
}
