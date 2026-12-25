using System.Text.Json;
using System.Text.Json.Nodes;

namespace ClaudeGuard.Control;

/// <summary>
/// <c>ClaudeGuard.exe --observe start [hours] [--yes]</c> | <c>stop</c> | <c>status</c> | <c>mark TEXT</c>.
/// Start turns protection off for 1 to 24 hours (default 2), after the risk notice and an
/// explicit "yes". The service refuses a start from anyone but an elevated administrator.
/// Stop restores protection and works from any account. Mark writes a note into the
/// first-use timeline ("step 4", "looked wrong"), any account, no effect on protection.
/// </summary>
public static class ObserveCli
{
    public const int DefaultHours = 2;

    public static async Task<int> RunAsync(string[] args, TextReader input, TextWriter output, Func<JsonObject, Task<JsonObject>>? send = null)
    {
        send ??= request => ControlClient.SendAsync(request);
        var i = Array.FindIndex(args, a => string.Equals(a, "--observe", StringComparison.OrdinalIgnoreCase));
        var verb = i >= 0 && i + 1 < args.Length ? args[i + 1].ToLowerInvariant() : "status";
        var hoursText = i >= 0 && i + 2 < args.Length && !args[i + 2].StartsWith("--", StringComparison.Ordinal) ? args[i + 2] : null;

        JsonObject request;
        switch (verb)
        {
            case "start":
            {
                var hours = DefaultHours;
                if (hoursText is not null && !Protection.ObserveMode.TryParseHours(hoursText, out hours))
                {
                    output.WriteLine("Hours must be a whole number from 1 to 24.");
                    return 2;
                }

                output.WriteLine(ControlProtocol.ObserveRisk);
                output.WriteLine();
                if (!args.Contains("--yes", StringComparer.OrdinalIgnoreCase))
                {
                    output.Write($"Turn protection off for {hours} hour(s)? Type yes to continue: ");
                    if (!string.Equals(input.ReadLine()?.Trim(), "yes", StringComparison.OrdinalIgnoreCase))
                    {
                        output.WriteLine("Not started. Protection unchanged.");
                        return 1;
                    }
                }

                request = new JsonObject { ["op"] = ControlProtocol.Observe, ["mode"] = hours.ToString(System.Globalization.CultureInfo.InvariantCulture), ["riskAccepted"] = true };
                break;
            }

            case "stop":
                request = new JsonObject { ["op"] = ControlProtocol.Observe, ["mode"] = "stop" };
                break;

            case "status":
                request = new JsonObject { ["op"] = ControlProtocol.Status };
                break;

            case "mark":
            {
                var label = string.Join(' ', args.Skip(i + 2).TakeWhile(a => !a.StartsWith("--", StringComparison.Ordinal)));
                if (!ControlHandler.ValidMark(label))
                {
                    output.WriteLine("Usage: ClaudeGuard.exe --observe mark <text> (1 to 60 letters, digits, spaces or . _ : # - ( ))");
                    return 2;
                }

                request = new JsonObject { ["op"] = ControlProtocol.Mark, ["label"] = label };
                break;
            }

            default:
                output.WriteLine("Usage: ClaudeGuard.exe --observe start [hours 1-24, default 2] [--yes] | stop | status | mark <text>");
                return 2;
        }

        JsonObject response;
        try
        {
            response = await send(request).ConfigureAwait(false);
        }
        catch (ControlException ex)
        {
            output.WriteLine($"Control pipe: {ex.Message}");
            return 3;
        }

        if (response["ok"]?.GetValue<bool>() != true)
        {
            output.WriteLine($"Refused ({response["error"]}): {response["message"]}");
            return 1;
        }

        if (verb == "mark")
        {
            output.WriteLine($"Marked in the timeline: {response["marked"]}");
            return 0;
        }

        if (verb == "status")
        {
            var observe = response["status"]?["observe"];
            output.WriteLine(observe is null
                ? "Observe mode is off: protection applies."
                : $"OBSERVE MODE until {observe["untilUtc"]} (UTC): protected apps are NOT blocked.\n"
                  + (observe["wouldPermit"]?.GetValue<bool>() == true
                      ? $"Without it ClaudeGuard would permit: {string.Join(", ", (observe["wouldUse"] as JsonArray ?? []).Select(n => n?.ToString()))}"
                      : $"Without it ClaudeGuard would block (reason: {observe["wouldBlockCause"]})"));
            return 0;
        }

        output.WriteLine(response["observing"]?.GetValue<bool>() == true
            ? $"Observe mode on until {response["untilUtc"]} (UTC). Protection is OFF until then. End it early with: ClaudeGuard.exe --observe stop"
            : "Observe mode off: protection applies again.");
        return 0;
    }
}
