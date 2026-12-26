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
        summary["incidents"] = Incidents(list);
        summary["facts"] = FactsSummary(list);
        summary["warningsAndErrors"] = new JsonObject
        {
            ["count"] = list.Count(x => Kind(x.E) == "log"),
            ["bySource"] = new JsonObject(list.Where(x => Kind(x.E) == "log").GroupBy(x => Str(x.E["source"]) ?? "?")
                .OrderByDescending(g => g.Count()).Select(g => KeyValuePair.Create(g.Key, (JsonNode?)g.Count()))),
        };
        summary["startupReady"] = new JsonArray([.. list.Where(x => Kind(x.E) == "startup-ready").Select(x => (JsonNode)new JsonObject
        {
            ["utc"] = x.At.ToString("o"),
            ["ms"] = x.E["msSinceServiceStart"]?.DeepClone(),
            ["situation"] = Str(x.E["situation"]),
            ["afterUncleanStop"] = Str(x.E["afterUncleanStop"]),
        })]);
        summary["suspects"] = new JsonArray([.. list.Where(x => Kind(x.E) == "suspect").Select(x => (JsonNode)new JsonObject
        {
            ["utc"] = x.At.ToString("o"),
            ["what"] = Str(x.E["what"]),
            ["classes"] = Str(x.E["classes"]),
            ["count"] = x.E["count"]?.DeepClone(),
        })]);
        return summary;
    }

    /// <summary>
    /// Every incident: what it was, what came just before, what ClaudeGuard did, how it ended,
    /// how long it took, whether it came back within two minutes, and which way Claude's
    /// connections went during it and right after. Plus totals per kind.
    /// </summary>
    private static JsonObject Incidents(List<(DateTime At, JsonObject E)> list)
    {
        // Incident ids restart at 1 with each service run: pair by (run, id).
        var starts = new List<(int Run, (DateTime At, JsonObject E) S)>();
        var ends = new Dictionary<(int, int), (DateTime At, JsonObject E)>();
        var run = 0;
        foreach (var x in list)
        {
            switch (Kind(x.E))
            {
                case "service-start":
                    run++;
                    break;
                case "incident-start":
                    starts.Add((run, x));
                    break;
                case "incident-end" or "incident-open-at-stop":
                    ends.TryAdd((run, Int(x.E["id"]) ?? -1), x);
                    break;
            }
        }
        var items = new JsonArray();
        var byKind = new Dictionary<string, List<(bool Recovered, double? Ms, bool Relapse)>>(StringComparer.Ordinal);
        foreach (var (startRun, start) in starts)
        {
            var id = Int(start.E["id"]) ?? -1;
            ends.TryGetValue((startRun, id), out var end);
            var recovered = end.E is not null && Kind(end.E) == "incident-end";
            var stopAt = end.E is not null ? end.At : list[^1].At;
            var during = list.Where(x => x.At >= start.At && x.At <= stopAt && Kind(x.E) == "conn").ToList();
            var after = recovered ? list.FirstOrDefault(x => x.At > end.At && x.At <= end.At + IncidentTracker.RelapseWindow && Kind(x.E) == "conn") : default;
            var relapse = start.E["relapseOf"] is JsonValue;
            var kind = Str(start.E["kind"]) ?? "?";
            var duration = recovered && end.E!["durationMs"] is JsonValue dv && dv.TryGetValue<long>(out var dms) ? dms : (long?)null;
            items.Add(new JsonObject
            {
                ["id"] = $"{startRun}.{id}",
                ["kind"] = kind,
                ["category"] = Str(start.E["category"]),
                ["observing"] = start.E["observing"]?.DeepClone(),
                ["startUtc"] = start.At.ToString("o"),
                ["situation"] = Str(start.E["situation"]),
                ["reason"] = Str(start.E["reason"]),
                ["likelyTrigger"] = start.E["likelyTrigger"]?.DeepClone(),
                ["relapseOf"] = start.E["relapseOf"]?.DeepClone(),
                ["outcome"] = recovered ? "recovered" : end.E is not null ? "still open when the service stopped" : "still open at the end of the timeline",
                ["durationMs"] = duration,
                ["situationAfter"] = end.E is null ? null : Str(end.E["situationAfter"]),
                ["causes"] = end.E?["causes"]?.DeepClone(),
                ["actions"] = end.E?["actions"]?.DeepClone(),
                ["claudeConnectionsDuring"] = during.Count == 0 ? null : string.Join(" | ", during.Select(c => Classes(c.E)).Distinct()),
                ["claudeConnectionsAfter"] = after.E is null ? null : Classes(after.E),
            });
            if (!byKind.TryGetValue(kind, out var stats))
            {
                byKind[kind] = stats = [];
            }

            stats.Add((recovered, duration, relapse));
        }

        return new JsonObject
        {
            ["count"] = starts.Count,
            ["byKind"] = new JsonObject(byKind.OrderByDescending(kv => kv.Value.Count).Select(kv =>
            {
                var ms = kv.Value.Where(v => v.Ms is not null).Select(v => v.Ms!.Value).OrderBy(v => v).ToList();
                return KeyValuePair.Create(kv.Key, (JsonNode?)new JsonObject
                {
                    ["count"] = kv.Value.Count,
                    ["recovered"] = kv.Value.Count(v => v.Recovered),
                    ["open"] = kv.Value.Count(v => !v.Recovered),
                    ["relapses"] = kv.Value.Count(v => v.Relapse),
                    ["p50Ms"] = ms.Count == 0 ? null : ms[ms.Count / 2],
                    ["maxMs"] = ms.Count == 0 ? null : ms[^1],
                });
            })),
            ["items"] = items,
        };
    }

    /// <summary>The latest facts snapshot, and every proxy client / core version and interface seen over the whole timeline.</summary>
    private static JsonObject? FactsSummary(List<(DateTime At, JsonObject E)> list)
    {
        var all = list.Where(x => Kind(x.E) == "facts").ToList();
        if (all.Count == 0)
        {
            return null;
        }

        var versions = new SortedSet<string>(StringComparer.Ordinal);
        var interfaces = new SortedSet<string>(StringComparer.Ordinal);
        foreach (var (_, f) in all)
        {
            foreach (var p in f["proxies"] as JsonArray ?? [])
            {
                var cores = string.Join(", ", (p?["cores"] as JsonArray ?? []).Select(c => $"{Str(c?["name"])} {Str(c?["version"])}"));
                versions.Add($"{Str(p?["client"])} {Str(p?["clientVersion"])} [{cores}] {Str(p?["combination"])}, mode {Str(p?["controller"]?["mode"])}");
            }

            foreach (var n in f["network"] as JsonArray ?? [])
            {
                interfaces.Add(Str(n?["label"]) ?? "?");
            }
        }

        return new JsonObject
        {
            ["snapshots"] = all.Count,
            ["proxyClientsSeen"] = new JsonArray([.. versions.Select(v => (JsonNode?)v)]),
            ["interfacesSeen"] = new JsonArray([.. interfaces.Select(v => (JsonNode?)v)]),
            ["latest"] = all[^1].E.DeepClone(),
        };
    }

    private static int? Int(JsonNode? n) => n is JsonValue v && v.TryGetValue<int>(out var i) ? i : null;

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
