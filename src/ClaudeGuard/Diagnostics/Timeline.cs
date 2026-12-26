using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using ClaudeGuard.Protection;

namespace ClaudeGuard.Diagnostics;

/// <summary>
/// The first-use timeline (D-061): one JSON line per event in
/// <c>%ProgramData%\ClaudeGuard\timeline.jsonl</c>, so one observe-and-protect session yields
/// the whole history (decisions, their triggers, Claude's connection counts, the user's step
/// marks) and not only the moment the feedback report is made.
/// <para>
/// Bounded: at <see cref="MaxBytes"/> the file becomes <c>timeline.1.jsonl</c> (replacing the
/// previous one), so at most twice that is kept (several days of normal use). Every string
/// passes through <see cref="DiagnosticReport.Redact"/> before it is written: no full paths,
/// no IP addresses. It holds no chat content, hosts, remote addresses, tokens or proxy
/// configuration, because none of them are given to it. Writing never throws.
/// </para>
/// </summary>
public static class Timeline
{
    public const long MaxBytes = 4 * 1024 * 1024;

    private static readonly Lock Gate = new();
    private static readonly Dictionary<string, (DateTime Last, int Suppressed)> Rates = new(StringComparer.Ordinal);

    public static string FilePath => Path.Combine(ProtectionFiles.Directory, "timeline.jsonl");

    public static string PreviousPath => Path.Combine(ProtectionFiles.Directory, "timeline.1.jsonl");

    /// <summary>Clock for tests.</summary>
    internal static Func<DateTime> UtcNow { get; set; } = () => DateTime.UtcNow;

    /// <summary>Appends one event. Strings are redacted; a failed write is dropped (diagnostics must never disturb protection).</summary>
    public static void Write(string kind, JsonObject? fields = null)
    {
        var line = new JsonObject { ["t"] = UtcNow().ToString("o"), ["k"] = kind };
        if (fields is not null)
        {
            foreach (var (key, value) in fields.ToList())
            {
                fields.Remove(key);
                line[key] = Clean(value);
            }
        }

        var text = line.ToJsonString() + "\n";
        lock (Gate)
        {
            try
            {
                Directory.CreateDirectory(ProtectionFiles.Directory);
                var info = new FileInfo(FilePath);
                if (info.Exists && info.Length + text.Length > MaxBytes)
                {
                    File.Move(FilePath, PreviousPath, overwrite: true);
                }

                File.AppendAllText(FilePath, text, Encoding.UTF8);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // dropped
            }
        }
    }

    /// <summary>
    /// An event that can come in bursts (network notifications): written at most once a
    /// second per kind; the next one written carries how many were folded into it.
    /// </summary>
    public static void Trigger(string kind, JsonObject? fields = null)
    {
        int suppressed;
        lock (Gate)
        {
            var now = UtcNow();
            if (Rates.TryGetValue(kind, out var rate) && now - rate.Last < TimeSpan.FromSeconds(1))
            {
                Rates[kind] = (rate.Last, rate.Suppressed + 1);
                return;
            }

            suppressed = rate.Suppressed;
            Rates[kind] = (now, 0);
        }

        fields ??= [];
        if (suppressed > 0)
        {
            fields["folded"] = suppressed;
        }

        Write(kind, fields);
    }

    /// <summary>All lines, oldest first (the previous file, then the current one). Unreadable lines are skipped.</summary>
    public static List<JsonObject> ReadAll()
    {
        var result = new List<JsonObject>();
        foreach (var path in new[] { PreviousPath, FilePath })
        {
            string[] lines;
            try
            {
                if (!File.Exists(path))
                {
                    continue;
                }

                using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using var reader = new StreamReader(stream, Encoding.UTF8);
                lines = reader.ReadToEnd().Split('\n', StringSplitOptions.RemoveEmptyEntries);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                continue;
            }

            foreach (var line in lines)
            {
                try
                {
                    if (JsonNode.Parse(line) is JsonObject o)
                    {
                        result.Add(o);
                    }
                }
                catch (JsonException)
                {
                    // a line cut by a crash
                }
            }
        }

        return result;
    }

    internal static void ResetForTests()
    {
        lock (Gate)
        {
            Rates.Clear();
        }
    }

    private static JsonNode? Clean(JsonNode? node) => node switch
    {
        JsonValue v when v.TryGetValue<string>(out var s) => JsonValue.Create(DiagnosticReport.Redact(s)),
        JsonArray a => new JsonArray([.. a.Select(x => Clean(x?.DeepClone()))]),
        JsonObject o => new JsonObject(o.Select(kv => KeyValuePair.Create(kv.Key, Clean(kv.Value?.DeepClone())))),
        _ => node?.DeepClone(),
    };
}
