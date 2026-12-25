using System.Text.Json;
using System.Text.Json.Nodes;

namespace ClaudeGuard.Control;

/// <summary>
/// <c>--control status</c> prints the running service's live status through the control
/// pipe; <c>--control recheck</c> asks it to re-verify now; <c>--control hold</c> / <c>release</c>
/// engage or lift the user's emergency block (no permit while held). None of them can lower
/// protection; all refuse to talk to a pipe that is not served by the ClaudeGuard service.
/// </summary>
public static class ControlCli
{
    public static async Task<int> RunAsync(string[] args, TextWriter output)
    {
        var i = Array.FindIndex(args, a => string.Equals(a, "--control", StringComparison.OrdinalIgnoreCase));
        var op = i >= 0 && i + 1 < args.Length ? args[i + 1].ToLowerInvariant() : "status";
        if (op is not (ControlProtocol.Status or ControlProtocol.Recheck or ControlProtocol.Hold or ControlProtocol.Release))
        {
            output.WriteLine("Usage: ClaudeGuard.exe --control status | recheck | hold | release");
            return 2;
        }

        try
        {
            var response = await ControlClient.SendAsync(new JsonObject { ["op"] = op }).ConfigureAwait(false);
            output.WriteLine(response.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
            return response["ok"]?.GetValue<bool>() == true ? 0 : 1;
        }
        catch (ControlException ex)
        {
            output.WriteLine($"Control pipe: {ex.Message}");
            return 3;
        }
    }

    /// <summary>Best effort: ask the running service to apply a just-changed setting now.</summary>
    public static async Task<bool> NudgeAsync()
    {
        try
        {
            var response = await ControlClient.SendAsync(new JsonObject { ["op"] = ControlProtocol.Recheck }, timeout: TimeSpan.FromSeconds(2)).ConfigureAwait(false);
            return response["ok"]?.GetValue<bool>() == true;
        }
        catch (ControlException)
        {
            return false;
        }
    }
}
