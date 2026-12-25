using System.Globalization;
using System.Text.Json.Nodes;

namespace ClaudeGuard.Diagnostics;

/// <summary>
/// Pure: turns the first-use timeline into the figures the next development steps need, so
/// one session answers them without another round: time spent in each state (and, in
/// observe mode, in "would permit" / "would block" by cause), what happened after each step
/// mark, how long a decision took after each kind of trigger, and which way Claude's
/// connections went in each situation.
/// </summary>
public static class TimelineSummary
{
    public static readonly TimeSpan AfterMark = TimeSpan.FromMinutes(3);
    public static readonly TimeSpan TriggerWindow = TimeSpan.FromSeconds(60);

    public static JsonObject Build(IReadOnlyList<JsonObject> events)
    {
        var list = events.Select(e => (At: Time(e), E: e)).Where(x => x.At is not null).Select(x => (At: x.At!.Value, x.E)).OrderBy(x => x.At).ToList();
        var summary = new JsonObject { ["events"] = list.Count };
        if (list.Count == 0)
        {
            return summary;
        }

        summary["fromUtc"] = list[0].At.ToString("o");
        summary["toUtc"] = list[^1].At.ToString("o");
        summary["byKind"] = new JsonObject(list.GroupBy(x => Kind(x.E)).OrderBy(g => g.Key, StringComparer.Ordinal)
            .Select(g => KeyValuePair.Create(g.Key, (JsonNode?)g.Count())));
        summary["serviceStarts"] = list.Count(x => Kind(x.E) == "service-start");
        summary["uncleanPreviousStops"] = list.Count(x => Kind(x.E) == "service-start" && Str(x.E["previousStop"])?.StartsWith("not clean", StringComparison.Ordinal) == true);

        // Time per situation, between consecutive decisions (up to the next service start or the last event).
        var decisions = list.Where(x => Kind(x.E) == "decision").ToList();
        var minutes = new Dictionary<string, double>(StringComparer.Ordinal);
        for (var i = 0; i < decisions.Count; i++)
        {
            var end = i + 1 < decisions.Count ? decisions[i + 1].At : list[^1].At;
            var restart = list.FirstOrDefault(x => x.At > decisions[i].At && x.At < end && Kind(x.E) is "service-stop" or "service-start");
            if (restart.E is not null)
            {
                end = restart.At;
            }

            var key = Situation(decisions[i].E);
            minutes[key] = minutes.GetValueOrDefault(key) + (end - decisions[i].At).TotalMinutes;
        }

        summary["minutesBySituation"] = new JsonObject(minutes.OrderByDescending(kv => kv.Value)
            .Select(kv => KeyValuePair.Create(kv.Key, (JsonNode?)Math.Round(kv.Value, 1))));
        summary["decisionChanges"] = decisions.Count;

        // After each step mark: the situation then, and every decision and connection change in the next 3 minutes.
        summary["marks"] = new JsonArray([.. list.Where(x => Kind(x.E) == "mark").Select(m =>
        {
            var before = decisions.LastOrDefault(d => d.At <= m.At);
            var after = list.Where(x => x.At > m.At && x.At <= m.At + AfterMark && Kind(x.E) is "decision" or "conn" or "suspect").ToList();
            return (JsonNode)new JsonObject
            {
                ["label"] = Str(m.E["label"]),
                ["utc"] = m.At.ToString("o"),
                ["situation"] = before.E is null ? "unknown" : Situation(before.E),
                ["next3Minutes"] = new JsonArray([.. after.Select(x => (JsonNode)new JsonObject
                {
                    ["afterSeconds"] = Math.Round((x.At - m.At).TotalSeconds, 1),
                    ["kind"] = Kind(x.E),
                    ["what"] = Kind(x.E) == "decision" ? Situation(x.E) : Kind(x.E) == "conn" ? Classes(x.E) : Str(x.E["what"]),
                })]),
            };
        })]);

        // Trigger -> next decision change: how fast ClaudeGuard reacted (only changes count, so a trigger that changed nothing has none).
        var latency = new JsonObject();
        foreach (var kind in new[] { "network", "resume", "core-start", "path-owner-exit", "settings", "apps", "control" })
        {
            var delays = list.Where(x => Kind(x.E) == kind)
                .Select(t => decisions.FirstOrDefault(d => d.At >= t.At && d.At - t.At <= TriggerWindow))
                .Zip(list.Where(x => Kind(x.E) == kind))
                .Where(p => p.First.E is not null)
                .Select(p => (p.First.At - p.Second.At).TotalMilliseconds)
                .OrderBy(ms => ms)
                .ToList();
            var count = list.Count(x => Kind(x.E) == kind);
            if (count == 0)
            {
                continue;
            }

            latency[kind] = new JsonObject
            {
                ["count"] = count,
                ["followedByDecisionChange"] = delays.Count,
                ["p50Ms"] = delays.Count == 0 ? null : Math.Round(delays[delays.Count / 2]),
                ["maxMs"] = delays.Count == 0 ? null : Math.Round(delays[^1]),
            };
        }

        summary["reactionAfterTrigger"] = latency;

        // Claude's connections per situation: how many samples showed each class.
        var conns = new Dictionary<string, Dictionary<string, int>>(StringComparer.Ordinal);
        foreach (var c in list.Where(x => Kind(x.E) == "conn"))
        {
            var before = decisions.LastOrDefault(d => d.At <= c.At);
            var situation = before.E is null ? "unknown" : Situation(before.E);
            if (!conns.TryGetValue(situation, out var classes))
            {
                conns[situation] = classes = new Dictionary<string, int>(StringComparer.Ordinal);
            }

            foreach (var (cls, _) in c.E["established"] as JsonObject ?? [])
            {
                classes[cls] = classes.GetValueOrDefault(cls) + 1;
            }
        }

        summary["connectionClassesBySituation"] = new JsonObject(conns.Select(kv => KeyValuePair.Create(kv.Key,
            (JsonNode?)new JsonObject(kv.Value.OrderByDescending(x => x.Value).Select(x => KeyValuePair.Create(x.Key, (JsonNode?)x.Value))))));
        summary["suspects"] = new JsonArray([.. list.Where(x => Kind(x.E) == "suspect").Select(x => (JsonNode)new JsonObject
        {
            ["utc"] = x.At.ToString("o"),
            ["what"] = Str(x.E["what"]),
            ["classes"] = Str(x.E["classes"]),
            ["count"] = x.E["count"]?.DeepClone(),
        })]);
        return summary;
    }

    /// <summary>"Observing, would permit loopback proxy port 7897" / "Blocked (proxy-direct)" / "PathPermitted: interface LUID 1A".</summary>
    public static string Situation(JsonObject decision)
    {
        var state = Str(decision["state"]) ?? "?";
        if (decision["observe"] is JsonObject o)
        {
            return o["wouldPermit"]?.GetValue<bool>() == true
                ? $"Observing, would permit {string.Join(", ", (o["wouldUse"] as JsonArray ?? []).Select(n => n?.ToString()))}"
                : $"Observing, would block ({Str(o["wouldBlockCause"])})";
        }

        return state switch
        {
            "PathPermitted" => $"PathPermitted: {string.Join(", ", (decision["paths"] as JsonArray ?? []).Select(n => n?.ToString()))}",
            "Blocked" => $"Blocked ({Str(decision["blockCause"])})",
            _ => state,
        };
    }

    private static string Classes(JsonObject conn) =>
        string.Join("; ", (conn["established"] as JsonObject ?? []).Select(kv => $"{kv.Key} x{kv.Value}"))
        + (conn["offPath"]?.GetValue<int>() is > 0 and var n ? $" (off path: {n})" : "");

    private static string Kind(JsonObject e) => Str(e["k"]) ?? "?";

    private static DateTime? Time(JsonObject e) =>
        DateTime.TryParse(Str(e["t"]), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var t) ? t.ToUniversalTime() : null;

    private static string? Str(JsonNode? n) => n is JsonValue v ? v.ToString() : n?.ToJsonString();
}
