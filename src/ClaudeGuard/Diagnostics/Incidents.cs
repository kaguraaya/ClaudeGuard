using System.Text.Json.Nodes;
using ClaudeGuard.Protection;

namespace ClaudeGuard.Diagnostics;

/// <summary>
/// Incidents for the first-use data (D-062): every time things go from working to not
/// working, an incident opens with what was seen (situation, cause, the likely trigger that
/// came just before), collects what ClaudeGuard did about it (permit revoked or granted, lock
/// checked or repaired, re-verifications, causes in turn), and closes when it works again,
/// with how long it took and the situation after. A new incident within two minutes of the
/// previous one's end is marked as a relapse. Written as "incident-start" / "incident-end"
/// timeline events and as log lines, so the report can say: what went wrong, how it was
/// handled, and whether it recovered and stayed recovered.
/// <para>
/// "Working" is PathPermitted, or in observe mode "would permit". A block the user asked for
/// (emergency block) or a policy chose (network not approved, path not allowed by the
/// settings) is an incident too, of category "user" or "policy", so it is not mistaken for
/// a fault; everything else is category "protection" or "fault".
/// </para>
/// </summary>
public sealed class IncidentTracker(Action<string>? log = null)
{
    public static readonly TimeSpan RelapseWindow = TimeSpan.FromMinutes(2);
    public static readonly TimeSpan TriggerLookback = TimeSpan.FromSeconds(15);
    private const int MaxActions = 30;

    private readonly Lock _gate = new();
    private readonly List<(DateTime At, string Kind, string? Detail)> _triggers = [];
    private Incident? _open;
    private Incident? _offPath;
    private DateTime? _lastEndUtc;
    private int _lastEndId;
    private int _nextId = 1;
    private bool _ready;
    private DateTime _startedUtc = DateTime.UtcNow;
    private string? _uncleanStop;

    private sealed class Incident
    {
        public int Id;
        public string Kind = "";
        public string Category = "";
        public DateTime StartUtc;
        public bool Observing;
        public string Situation = "";
        public JsonArray Causes = [];
        public JsonArray Actions = [];
        public int Reverifications;
    }

    public void OnServiceStart(DateTime utc, string previousStop)
    {
        lock (_gate)
        {
            _startedUtc = utc;
            _ready = false;
            _uncleanStop = previousStop.StartsWith("not clean", StringComparison.Ordinal) ? previousStop : null;
        }
    }

    /// <summary>Something that may cause a change (network, resume, core start, owner exit, filter change, settings, apps, control).</summary>
    public void OnTrigger(DateTime utc, string kind, string? detail = null)
    {
        lock (_gate)
        {
            // A WFP filter change is mostly ClaudeGuard's own permit or block being written: it is
            // kept as an action (it also shows a lock repair) but never named as the likely trigger.
            if (kind != FilterChange)
            {
                _triggers.Add((utc, kind, detail));
                _triggers.RemoveAll(t => utc - t.At > TriggerLookback);
            }

            if (_open is { } i)
            {
                AddAction(i, utc, "trigger", detail is null ? kind : $"{kind}: {detail}");
            }
        }
    }

    /// <summary>A message from the protection engine (permit granted / revoked, lock repaired, app changes).</summary>
    public void OnEngine(DateTime utc, string message)
    {
        lock (_gate)
        {
            if (_open is { } i)
            {
                AddAction(i, utc, "engine", message);
            }
        }
    }

    public void OnDecision(ProtectionStatus s, DateTime utc)
    {
        lock (_gate)
        {
            var observed = s.Evidence.Observed;
            var working = s.State == ProtectionState.PathPermitted || (s.State == ProtectionState.Observing && observed?.WouldPermit == true);
            var cause = s.State == ProtectionState.Fault ? "fault"
                : s.State == ProtectionState.Observing ? (observed?.WouldPermit == true ? BlockCause.None : observed?.BlockCause ?? "unknown")
                : s.State == ProtectionState.Starting ? "starting"
                : BlockCause.Of(s);
            var situation = Situation(s);

            if (!_ready && working)
            {
                _ready = true;
                Timeline.Write("startup-ready", new JsonObject
                {
                    ["msSinceServiceStart"] = Ms(_startedUtc, utc),
                    ["situation"] = situation,
                    ["afterUncleanStop"] = _uncleanStop,
                });
                log?.Invoke($"Ready {Ms(_startedUtc, utc)} ms after the service started: {situation}");
            }

            if (working)
            {
                if (_open is { } done)
                {
                    Close(done, utc, situation, s.Reason);
                    _open = null;
                }

                return;
            }

            if (s.State == ProtectionState.Starting)
            {
                return;
            }

            if (_open is null)
            {
                // Before the first "working" after a start, a not-working state is the startup
                // itself, not an incident, unless the start followed a crash.
                if (!_ready && _uncleanStop is null && cause is not "fault")
                {
                    return;
                }

                _open = Open(utc, cause, s, situation);
                return;
            }

            _open.Reverifications++;
            if (_open.Situation != situation)
            {
                _open.Situation = situation;
                _open.Causes.AddIfRoom(new JsonObject { ["afterMs"] = Ms(_open.StartUtc, utc), ["situation"] = situation, ["reason"] = s.Reason });
            }
        }
    }

    /// <summary>Claude's connections while ClaudeGuard permits (or would): off-path ones open an incident of their own.</summary>
    public void OnConnections(DateTime utc, ClaudeConnections.Sample sample, bool permitting, string situation)
    {
        lock (_gate)
        {
            if (permitting && sample.OffPath > 0 && _offPath is null)
            {
                _offPath = new Incident
                {
                    Id = _nextId++, Kind = "connections-off-path", Category = "protection", StartUtc = utc, Situation = situation,
                };
                Timeline.Write("incident-start", new JsonObject
                {
                    ["id"] = _offPath.Id, ["kind"] = _offPath.Kind, ["category"] = _offPath.Category, ["situation"] = situation,
                    ["offPath"] = sample.OffPath, ["connections"] = sample.ToJson(),
                });
                log?.Invoke($"Incident #{_offPath.Id} (connections-off-path): Claude has {sample.OffPath} connection(s) outside the verified path while {situation}");
            }
            else if (_offPath is { } o && (sample.OffPath == 0 || !permitting))
            {
                Close(o, utc, situation, sample.OffPath == 0 ? "no connection outside the verified path any more" : "ClaudeGuard no longer permits");
                _offPath = null;
            }
        }
    }

    /// <summary>At a service stop: open incidents are written as such (the report shows them as unresolved).</summary>
    public void OnServiceStop(DateTime utc)
    {
        lock (_gate)
        {
            foreach (var i in new[] { _open, _offPath }.OfType<Incident>())
            {
                Timeline.Write("incident-open-at-stop", new JsonObject
                {
                    ["id"] = i.Id, ["kind"] = i.Kind, ["category"] = i.Category, ["openForMs"] = Ms(i.StartUtc, utc),
                    ["situation"] = i.Situation, ["causes"] = i.Causes.DeepClone(), ["actions"] = i.Actions.DeepClone(),
                });
            }

            _open = _offPath = null;
        }
    }

    private Incident Open(DateTime utc, string cause, ProtectionStatus s, string situation)
    {
        var i = new Incident
        {
            Id = _nextId++,
            Kind = cause,
            Category = Category(cause),
            StartUtc = utc,
            Observing = s.State == ProtectionState.Observing,
            Situation = situation,
        };
        var trigger = _triggers.LastOrDefault(t => utc - t.At <= TriggerLookback && t.At <= utc);
        // A block the user asked for is not a relapse, whatever came before it.
        var relapse = i.Category != "user" && _lastEndUtc is { } end && utc - end <= RelapseWindow ? _lastEndId : (int?)null;
        Timeline.Write("incident-start", new JsonObject
        {
            ["id"] = i.Id,
            ["kind"] = i.Kind,
            ["category"] = i.Category,
            ["observing"] = i.Observing,
            ["situation"] = situation,
            ["reason"] = s.Reason,
            ["problems"] = new JsonArray([.. s.Problems.Select(p => (JsonNode?)p)]),
            ["notes"] = new JsonArray([.. s.Evidence.Notes.Take(8).Select(n => (JsonNode?)(n.Length > 300 ? n[..300] + "…" : n))]),
            ["likelyTrigger"] = trigger.Kind is null ? null : new JsonObject { ["kind"] = trigger.Kind, ["detail"] = trigger.Detail, ["msBefore"] = Ms(trigger.At, utc) },
            ["relapseOf"] = relapse,
            ["afterUncleanStop"] = !_ready ? _uncleanStop : null,
        });
        log?.Invoke($"Incident #{i.Id} ({i.Category}: {i.Kind}){(relapse is { } r ? $", relapse of #{r}" : "")}: {situation}; {s.Reason}"
            + (trigger.Kind is null ? "" : $"; likely trigger: {trigger.Kind} {Ms(trigger.At, utc)} ms before"));
        return i;
    }

    private void Close(Incident i, DateTime utc, string situationAfter, string reason)
    {
        var ms = Ms(i.StartUtc, utc);
        Timeline.Write("incident-end", new JsonObject
        {
            ["id"] = i.Id,
            ["kind"] = i.Kind,
            ["category"] = i.Category,
            ["observing"] = i.Observing,
            ["outcome"] = "recovered",
            ["durationMs"] = ms,
            ["situationAfter"] = situationAfter,
            ["reason"] = reason,
            ["reverifications"] = i.Reverifications,
            ["causes"] = i.Causes.DeepClone(),
            ["actions"] = i.Actions.DeepClone(),
        });
        log?.Invoke($"Incident #{i.Id} ({i.Kind}) recovered after {ms} ms: {situationAfter}");
        if (i.Kind != "connections-off-path")
        {
            _lastEndUtc = utc;
            _lastEndId = i.Id;
        }
    }

    public const string FilterChange = "filter-change";

    /// <summary>Adds an action; the same action again right after is counted, not repeated.</summary>
    private static void AddAction(Incident i, DateTime utc, string key, string text)
    {
        if (i.Actions.Count > 0 && i.Actions[^1] is JsonObject last && last[key] is JsonValue v && v.GetValue<string>() == text)
        {
            last["times"] = (last["times"]?.GetValue<int>() ?? 1) + 1;
            last["lastAfterMs"] = Ms(i.StartUtc, utc);
            return;
        }

        i.Actions.AddIfRoom(new JsonObject { ["afterMs"] = Ms(i.StartUtc, utc), [key] = text });
    }

    public static string Category(string cause) => cause switch
    {
        BlockCause.Held => "user",
        BlockCause.NotApproved => "policy",
        BlockCause.Fault => "fault",
        _ => "protection",
    };

    public static string Situation(ProtectionStatus s)
    {
        if (s.Evidence.Observed is { } o)
        {
            return o.WouldPermit ? $"observing, would permit {string.Join(", ", o.WouldUse)}" : $"observing, would block ({o.BlockCause})";
        }

        return s.State switch
        {
            ProtectionState.PathPermitted => $"permitted: {string.Join(", ", s.Evidence.Paths.Select(ProtectionFiles.Describe))}",
            ProtectionState.Blocked => $"blocked ({BlockCause.Of(s)})",
            _ => s.State.ToString(),
        };
    }

    private static long Ms(DateTime from, DateTime to) => (long)Math.Round(Math.Max(0, (to - from).TotalMilliseconds));
}

internal static class JsonArrayExtensions
{
    public static void AddIfRoom(this JsonArray array, JsonNode node, int max = 30)
    {
        if (array.Count < max)
        {
            array.Add(node);
        }
        else if (array.Count == max)
        {
            array.Add(new JsonObject { ["more"] = "further entries not kept" });
        }
    }
}
