using System.Text.Json.Nodes;
using ClaudeGuard.Models;
using ClaudeGuard.Tray.Models;

namespace ClaudeGuard.Tray.Services;

/// <summary>What the tray shows, taken from the service's control-pipe status (no decision of its own).</summary>
public sealed record ControlView(TrayState State, StatusSnapshot? Snapshot, string? RuleCheck, string? Reason, ProtectionDetails? Details = null, ClaudeGuard.Protection.SettingsDraft? Settings = null);

/// <summary>
/// The service's own facts for the status window: the verified paths, the WFP query of the
/// protected apps (not an inferred "healthy"), and the notes that say what was and was not checked.
/// </summary>
public sealed record ProtectionDetails(
    string? State,
    long? Generation,
    DateTime? Utc,
    string? EvidenceSource,
    IReadOnlyList<string> Paths,
    int AppsTotal,
    int AppsBlocked,
    bool? AllAppsBlocked,
    IReadOnlyList<string> Problems,
    IReadOnlyList<string> Notes,
    IReadOnlyList<string> AppPaths,
    string? BlockCause = null,
    bool Held = false,
    DateTime? ObserveUntilUtc = null,
    string? ObserveSummary = null);

/// <summary>
/// Maps the control pipe's <c>status</c> response to the tray's states. A state the
/// tray does not know, or a missing one, is shown as a fault: never as protected.
/// </summary>
public static class ControlStatusMapper
{
    public static ControlView Map(JsonObject response)
    {
        var ruleCheck = Text(response["ruleCheck"]);
        if (response["ok"] is not JsonValue ok || !ok.TryGetValue<bool>(out var isOk) || !isOk)
        {
            return new ControlView(TrayState.Fault, null, ruleCheck, Text(response["message"]) ?? "the service refused the status request");
        }

        if (response["status"] is not JsonObject status)
        {
            // Running, first check not finished yet.
            return new ControlView(TrayState.Connecting, null, ruleCheck, "first check in progress");
        }

        var state = Text(status["state"]);
        var reason = Text(status["reason"]);
        var trayState = state switch
        {
            "PathPermitted" => TrayState.Protected,
            "Blocked" => TrayState.LockdownActive,
            "Starting" => TrayState.Connecting,
            "Observing" when status["observe"] is JsonObject => TrayState.Observing,
            _ => TrayState.Fault,
        };

        var problems = status["problems"] is JsonArray p ? p.Select(Text).OfType<string>().ToList() : [];
        var paths = status["evidence"]?["paths"] is JsonArray a ? a.Select(Text).OfType<string>().ToList() : [];
        var snapshot = new StatusSnapshot
        {
            LastCheckUtc = status["utc"] is JsonValue u && u.TryGetValue<DateTime>(out var utc) ? utc.ToUniversalTime() : DateTime.UtcNow,
            VpnHealthy = trayState == TrayState.Protected,
            VpnAdapterName = paths.Count > 0 ? string.Join(", ", paths) : null,
            FailureReasons = [.. (reason is null ? [] : new[] { reason }), .. problems],
            FirewallLockedDown = status["enforcement"]?["allAppsBlocked"] is JsonValue b && b.TryGetValue<bool>(out var blocked) && blocked,
        };
        var apps = status["enforcement"]?["apps"] as JsonArray;
        var details = new ProtectionDetails(
            state,
            status["generation"] is JsonValue g && g.TryGetValue<long>(out var gen) ? gen : null,
            status["utc"] is JsonValue u2 && u2.TryGetValue<DateTime>(out var at) ? at.ToUniversalTime() : null,
            Text(status["evidence"]?["source"]),
            paths,
            apps?.Count ?? 0,
            apps?.Count(a => Flag(a?["ipv4Blocked"]) && Flag(a?["ipv6Blocked"])) ?? 0,
            status["enforcement"]?["allAppsBlocked"] is JsonValue ab && ab.TryGetValue<bool>(out var all) ? all : null,
            problems,
            [.. (status["evidence"]?["notes"] is JsonArray n ? n.Select(Text).OfType<string>() : []), .. (status["notes"] is JsonArray m ? m.Select(Text).OfType<string>() : [])],
            apps is null ? [] : apps.Select(a => Text(a?["path"])).OfType<string>().ToList(),
            Text(status["blockCause"]),
            status["hold"] is JsonObject,
            DateTime.TryParse(Text(status["observe"]?["untilUtc"]), System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.RoundtripKind, out var until) ? until.ToUniversalTime() : null,
            ObserveSummary(status["observe"] as JsonObject));
        return new ControlView(trayState, snapshot, ruleCheck, reason, details, ClaudeGuard.Protection.SettingsDraft.FromStatus(status["settings"]));
    }

    /// <summary>"Would permit: ..." or "Would block: ..." for observe mode; null when it is off.</summary>
    public static string? ObserveSummary(JsonObject? observe)
    {
        if (observe is null)
        {
            return null;
        }

        var wouldUse = observe["wouldUse"] is JsonArray w ? w.Select(Text).OfType<string>().ToList() : [];
        return Flag(observe["wouldPermit"])
            ? $"Would permit: {string.Join(", ", wouldUse)}"
            : $"Would block: {TrayIconFactory.BlockedText(Text(observe["wouldBlockCause"]))["Blocked: ".Length..]}";
    }

    /// <summary>The service republishes its status file at least every minute; older than this is not current.</summary>
    public static readonly TimeSpan StatusFileStaleAfter = TimeSpan.FromMinutes(2);

    /// <summary>
    /// The status file (fallback when no control pipe answers): same document, shown as not
    /// live. Unreadable is a fault; stale says the service stopped reporting (never protected).
    /// </summary>
    public static ControlView MapStatusFile(string json, DateTime nowUtc)
    {
        JsonObject? status;
        try
        {
            status = JsonNode.Parse(json) as JsonObject;
        }
        catch (System.Text.Json.JsonException)
        {
            status = null;
        }

        if (status is null)
        {
            return new ControlView(TrayState.Fault, null, null, "status file unreadable");
        }

        var view = Map(new JsonObject { ["ok"] = true, ["status"] = status.DeepClone() });
        var utc = view.Details?.Utc;
        if (utc is null || nowUtc - utc.Value > StatusFileStaleAfter)
        {
            return view with { State = TrayState.ServiceUnavailable, Reason = "the service stopped reporting (status file is stale)", Snapshot = null };
        }

        return view;
    }

    private static bool Flag(JsonNode? node) => node is JsonValue v && v.TryGetValue<bool>(out var b) && b;

    private static string? Text(JsonNode? node) =>
        node is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;
}
