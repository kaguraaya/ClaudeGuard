using System.Text.Json.Nodes;
using ClaudeGuard.Models;
using ClaudeGuard.Tray.Models;

namespace ClaudeGuard.Tray.Services;

/// <summary>What the tray shows, taken from the service's control-pipe status (no decision of its own).</summary>
public sealed record ControlView(TrayState State, StatusSnapshot? Snapshot, string? RuleCheck, string? Reason);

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
        return new ControlView(trayState, snapshot, ruleCheck, reason);
    }

    private static string? Text(JsonNode? node) =>
        node is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;
}
