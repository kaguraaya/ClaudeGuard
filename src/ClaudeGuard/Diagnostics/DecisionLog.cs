using System.Text.Json.Nodes;
using ClaudeGuard.Protection;

namespace ClaudeGuard.Diagnostics;

/// <summary>
/// Writes a "decision" timeline event whenever what ClaudeGuard decides (or, in observe
/// mode, would decide) changes: state, paths, block cause, withheld paths, problems. The
/// re-verification reason ("network change", "resumed from sleep", ...) is included, so
/// with the trigger events the time from a change to the decision can be read off.
/// </summary>
public sealed class DecisionLog
{
    private string _lastKey = "";

    /// <summary>Pure: the comparison key and the event for one status.</summary>
    public static (string Key, JsonObject Event) From(ProtectionStatus s, int protectedApps)
    {
        var o = s.Evidence.Observed;
        var paths = s.Evidence.Paths.Select(ProtectionFiles.Describe).ToList();
        var cause = BlockCause.Of(s);
        var key = string.Join("|",
            s.State,
            string.Join(",", paths),
            cause,
            string.Join(",", s.Evidence.Withheld),
            string.Join(";", s.Problems),
            o is null ? "-" : $"{o.WouldPermit}/{string.Join(",", o.WouldUse)}/{o.BlockCause}/{string.Join(",", o.Withheld)}",
            protectedApps,
            s.Evidence.Dns?.Verdict);
        var e = new JsonObject
        {
            ["state"] = s.State.ToString(),
            ["reason"] = s.Reason,
            ["blockCause"] = cause,
            ["paths"] = new JsonArray([.. paths.Select(p => (JsonNode?)p)]),
            ["source"] = s.Evidence.Source,
            ["withheld"] = new JsonArray([.. s.Evidence.Withheld.Select(w => (JsonNode?)w.ToString())]),
            ["notes"] = new JsonArray([.. s.Evidence.Notes.Select(n => (JsonNode?)(n.Length > 400 ? n[..400] + "…" : n))]),
            ["problems"] = new JsonArray([.. s.Problems.Select(p => (JsonNode?)p)]),
            ["dns"] = s.Evidence.Dns?.Verdict.ToString(),
            ["protectedApps"] = protectedApps,
            ["generation"] = s.Generation,
        };
        if (o is not null)
        {
            e["observe"] = new JsonObject
            {
                ["untilUtc"] = o.UntilUtc.ToString("o"),
                ["wouldPermit"] = o.WouldPermit,
                ["wouldUse"] = new JsonArray([.. o.WouldUse.Select(w => (JsonNode?)w)]),
                ["wouldBlockCause"] = o.BlockCause,
                ["withheld"] = new JsonArray([.. o.Withheld.Select(w => (JsonNode?)w)]),
            };
        }

        return (key, e);
    }

    /// <summary>Writes the event if the decision changed; returns whether it did.</summary>
    public bool Record(ProtectionStatus status, int protectedApps)
    {
        var (key, e) = From(status, protectedApps);
        if (key == _lastKey)
        {
            return false;
        }

        _lastKey = key;
        Timeline.Write("decision", e);
        return true;
    }
}
