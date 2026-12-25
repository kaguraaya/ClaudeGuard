using System.Text.Json;
using System.Text.Json.Nodes;
using ClaudeGuard.Adapters;

namespace ClaudeGuard.Control;

/// <summary>
/// The local control channel between the service and the tray / CLI (named pipe
/// <see cref="PipeName"/>). Fixed requests only, one per connection, one JSON line each way.
/// Anyone who may connect (local, authenticated) can read the status and ask for an early
/// re-check; changing the rule check or lifting its block needs an elevated administrator,
/// decided from the caller's own token on the service side, never from the request.
/// </summary>
public static class ControlProtocol
{
    public const string PipeName = "ClaudeGuard.Control.v1";
    public const int MaxRequestBytes = 4096;
    public const int MaxResponseBytes = 1024 * 1024;
    public static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(2);

    public const string Status = "status";
    public const string Recheck = "recheck";
    public const string RuleCheck = "rule-check";
    public const string RuleCheckRetry = "rule-check-retry";
    public const string Hold = "hold";
    public const string Release = "release";
    public const string Observe = "observe";
    public const string Mark = "mark";

    /// <summary>The risk notice shown before observe mode starts (CLI and tray show the same words).</summary>
    public const string ObserveRisk =
        "Observe mode turns protection OFF for the time you choose (1 to 24 hours).\n"
        + "While it runs, Claude can reach the network directly, even if your proxy or TUN is down or bypassed,\n"
        + "and your real address may be exposed. ClaudeGuard only reports what it would have permitted or blocked.\n"
        + "Use it once, to check that ClaudeGuard recognises your Claude apps and your proxy client, before you rely on it.\n"
        + "It ends by itself when the time is up, when you end it (tray, or ClaudeGuard.exe --observe stop), or when an emergency block is engaged.";
}

/// <summary>Who sent a request, as the pipe server determined it (not as the client claims).</summary>
public sealed record ControlCaller(bool IsAdministrator, string? User, int ProcessId)
{
    /// <summary>Why the caller could not be identified, if it could not (shown in a refusal).</summary>
    public string? Problem { get; init; }

    /// <summary>"PC\user, not an elevated administrator" or the identification problem, for a refusal.</summary>
    public string Describe() => Problem is not null
        ? $"the caller could not be identified ({Problem})"
        : $"caller {User ?? "?"} is not an elevated administrator";
}

/// <summary>Turns one request into one response. No I/O of its own: the actions are given.</summary>
public sealed class ControlHandler(
    Func<object?> status,
    Action recheck,
    Action<RuleCheckMode> setRuleCheck,
    Action requestRetry,
    Func<DateTime> utcNow,
    Action<string> audit,
    Func<RuleCheckMode>? ruleCheckMode = null,
    Action? onRequest = null,
    Action<bool>? setHold = null,
    Func<int?, DateTime?>? setObserve = null,
    Action<string>? mark = null)
{
    /// <summary>A first-use step mark: short text from letters, digits, spaces and . _ : # - ( ) only.</summary>
    public static bool ValidMark(string? label) =>
        label is { Length: >= 1 and <= 60 } && label.All(c => char.IsLetterOrDigit(c) || c is ' ' or '.' or '_' or ':' or '#' or '-' or '(' or ')');

    /// <summary>An early re-check is honoured at most this often (a local user cannot keep the service busy).</summary>
    public static readonly TimeSpan RecheckInterval = TimeSpan.FromSeconds(2);

    private readonly Lock _gate = new();
    private DateTime _lastRecheckUtc = DateTime.MinValue;
    private DateTime _lastMarkUtc = DateTime.MinValue;

    public JsonObject Handle(ReadOnlySpan<byte> request, ControlCaller caller)
    {
        string? op, mode, label;
        bool riskAccepted;
        try
        {
            var reader = new Utf8JsonReader(request, new JsonReaderOptions { MaxDepth = 4 });
            using var doc = JsonDocument.ParseValue(ref reader);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return Error("bad-request", "the request must be a JSON object");
            }

            op = Text(root, "op");
            mode = Text(root, "mode");
            label = Text(root, "label");
            riskAccepted = root.TryGetProperty("riskAccepted", out var r) && r.ValueKind == JsonValueKind.True;
        }
        catch (JsonException)
        {
            return Error("bad-request", "the request is not valid JSON");
        }

        // Cheap (the service passes one stat call on user-settings.json) and not rate-limited:
        // a CLI that wrote the settings right after another re-check still gets them applied.
        onRequest?.Invoke();

        switch (op)
        {
            case ControlProtocol.Status:
                return Ok(new JsonObject
                {
                    ["status"] = JsonSerializer.SerializeToNode(status()),
                    ["ruleCheck"] = ruleCheckMode?.Invoke().ToString(),
                });

            case ControlProtocol.Recheck:
                return Ok(new JsonObject { ["started"] = TryRecheck(force: false) });

            case ControlProtocol.RuleCheck:
            {
                if (!caller.IsAdministrator)
                {
                    return Error("denied", $"changing the rule check needs an elevated administrator; {caller.Describe()}");
                }

                RuleCheckMode parsed;
                switch (mode?.ToLowerInvariant())
                {
                    case "off": parsed = RuleCheckMode.Off; break;
                    case "warn": parsed = RuleCheckMode.Warn; break;
                    case "block": parsed = RuleCheckMode.Block; break;
                    default: return Error("bad-request", "mode must be off, warn or block");
                }

                if (parsed != RuleCheckMode.Off && !riskAccepted)
                {
                    return Error("risk-not-accepted", "show the rule check's risk notice and send riskAccepted: true");
                }

                try
                {
                    setRuleCheck(parsed);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    return Error("failed", $"could not store the setting ({ex.GetType().Name})");
                }

                audit($"rule check set to {parsed} by {caller.User ?? "?"} (pid {caller.ProcessId})");
                TryRecheck(force: true);
                return Ok(new JsonObject { ["ruleCheck"] = parsed.ToString() });
            }

            case ControlProtocol.RuleCheckRetry:
            {
                if (!caller.IsAdministrator)
                {
                    return Error("denied", $"lifting a rule-check block needs an elevated administrator; {caller.Describe()}");
                }

                try
                {
                    requestRetry();
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    return Error("failed", $"could not set the retry marker ({ex.GetType().Name})");
                }

                audit($"rule-check retry requested by {caller.User ?? "?"} (pid {caller.ProcessId})");
                TryRecheck(force: true);
                return Ok([]);
            }

            case ControlProtocol.Hold:
            case ControlProtocol.Release:
            {
                // Any local user: holding only adds a block, and releasing returns to the normal
                // fail-closed policy (a verified, approved path is still needed). Audited.
                if (setHold is null)
                {
                    return Error("unknown-op", "this service has no emergency block");
                }

                var hold = op == ControlProtocol.Hold;
                try
                {
                    setHold(hold);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    return Error("failed", $"could not store the emergency block ({ex.GetType().Name})");
                }

                audit($"emergency block {(hold ? "engaged" : "released")} by {caller.User ?? "?"} (pid {caller.ProcessId})");
                TryRecheck(force: true); // both apply at once (a release would otherwise wait for the watchdog when the 2 s limit drops it)
                return Ok(new JsonObject { ["held"] = hold });
            }

            case ControlProtocol.Observe:
            {
                if (setObserve is null)
                {
                    return Error("unknown-op", "this service has no observe mode");
                }

                int? hours = null;
                if (mode?.ToLowerInvariant() != "stop")
                {
                    // Starting lowers protection: elevated administrators only, after the risk notice.
                    if (!caller.IsAdministrator)
                    {
                        return Error("denied", $"starting observe mode needs an elevated administrator; {caller.Describe()}");
                    }

                    if (!ClaudeGuard.Protection.ObserveMode.TryParseHours(mode, out var h))
                    {
                        return Error("bad-request", "mode must be stop, or the number of hours from 1 to 24");
                    }

                    if (!riskAccepted)
                    {
                        return Error("risk-not-accepted", "show the observe-mode risk notice and send riskAccepted: true");
                    }

                    hours = h;
                }

                DateTime? until;
                try
                {
                    until = setObserve(hours); // ending it only restores protection: any local user (audited)
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    return Error("failed", $"could not store observe mode ({ex.GetType().Name}); protection unchanged");
                }

                audit(hours is { } started
                    ? $"OBSERVE MODE STARTED for {started} h (protection off until {until:u}) by {caller.User ?? "?"} (pid {caller.ProcessId})"
                    : $"observe mode ended by {caller.User ?? "?"} (pid {caller.ProcessId})");
                TryRecheck(force: true);
                return Ok(new JsonObject { ["observing"] = until is not null, ["untilUtc"] = until?.ToString("o") });
            }

            case ControlProtocol.Mark:
            {
                // A note in the first-use timeline ("step 4", "something looked wrong"): any
                // local user, no effect on protection. Rate-limited like a re-check.
                if (mark is null)
                {
                    return Error("unknown-op", "this service has no first-use timeline");
                }

                if (!ValidMark(label))
                {
                    return Error("bad-request", "label: 1 to 60 letters, digits, spaces or . _ : # - ( )");
                }

                lock (_gate)
                {
                    var now = utcNow();
                    if (now - _lastMarkUtc < TimeSpan.FromMilliseconds(500))
                    {
                        return Error("busy", "one mark per half second");
                    }

                    _lastMarkUtc = now;
                }

                mark(label!);
                return Ok(new JsonObject { ["marked"] = label });
            }

            default:
                return Error("unknown-op", "op must be status, recheck, rule-check, rule-check-retry, hold, release, observe or mark");
        }
    }

    private bool TryRecheck(bool force)
    {
        lock (_gate)
        {
            var now = utcNow();
            if (!force && now - _lastRecheckUtc < RecheckInterval)
            {
                return false;
            }

            _lastRecheckUtc = now;
        }

        recheck();
        return true;
    }

    private static string? Text(JsonElement root, string name) =>
        root.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static JsonObject Ok(JsonObject body)
    {
        body["ok"] = true;
        return body;
    }

    private static JsonObject Error(string code, string message) =>
        new() { ["ok"] = false, ["error"] = code, ["message"] = message };
}
