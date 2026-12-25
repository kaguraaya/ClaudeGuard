using System.Diagnostics;
using System.Text.Json.Nodes;

namespace ClaudeGuard.Apps;

/// <summary>A running process whose image is one of the protected Claude executables.</summary>
public sealed record ClaudeProcess(int Pid, string Path, bool HasWindow);

/// <summary>What the emergency exit may do to processes: nothing else (no trees, no other names).</summary>
public interface IClaudeProcessActions
{
    /// <summary>Running processes whose image path is exactly one of <paramref name="protectedPaths"/>; plus how many same-named processes could not be checked.</summary>
    (IReadOnlyList<ClaudeProcess> Found, int Unreadable) Running(IReadOnlyCollection<string> protectedPaths);

    /// <summary>Asks the process's main window to close (a user can still cancel in Claude).</summary>
    bool AskToClose(int pid);

    bool HasExited(int pid);

    /// <summary>Ends this one process (never its children).</summary>
    string? Kill(int pid);
}

public sealed record EmergencyBlock(bool Confirmed, IReadOnlyList<string> ProtectedPaths, string? Problem);

public sealed record EmergencyClose(
    IReadOnlyList<ClaudeProcess> Closed,
    IReadOnlyList<ClaudeProcess> Remaining,
    IReadOnlyList<ClaudeProcess> Forced,
    IReadOnlyList<string> Failures,
    int Unreadable);

/// <summary>
/// User-authorised emergency exit (v0.3 work package B, task book: forced termination only as
/// a separate, explicitly authorised emergency action). Order and limits:
/// 1. block first: the service is asked to hold (no permit), and nothing is closed until its
///    live status shows the hold with zero permits;
/// 2. only processes whose image path is one of the service's protected apps;
/// 3. a graceful close (window close) first; a forced end only when separately confirmed;
/// 4. never a process tree: commands Claude started keep running;
/// 5. nothing is started afterwards, and the hold stays until the user releases it.
/// Runs as the user (tray or CLI): the service itself never ends a process.
/// </summary>
public sealed class EmergencyExit(Func<JsonObject, Task<JsonObject>> send, IClaudeProcessActions processes, Func<TimeSpan, Task> delay)
{
    public async Task<EmergencyBlock> BlockAsync(TimeSpan timeout)
    {
        JsonObject response;
        try
        {
            response = await send(new JsonObject { ["op"] = Control.ControlProtocol.Hold }).ConfigureAwait(false);
        }
        catch (Control.ControlException ex)
        {
            return new EmergencyBlock(false, [], $"the service is not reachable ({ex.Message}); nothing was closed");
        }

        if (response["ok"]?.GetValue<bool>() != true)
        {
            return new EmergencyBlock(false, [], $"the service refused the emergency block ({response["message"]?.GetValue<string>() ?? response["error"]?.GetValue<string>() ?? "no reason"}); nothing was closed");
        }

        var waited = TimeSpan.Zero;
        var step = TimeSpan.FromMilliseconds(250);
        while (true)
        {
            JsonObject status;
            try
            {
                status = await send(new JsonObject { ["op"] = Control.ControlProtocol.Status }).ConfigureAwait(false);
            }
            catch (Control.ControlException ex)
            {
                return new EmergencyBlock(false, [], $"the block could not be confirmed ({ex.Message}); nothing was closed");
            }

            if (Confirmed(status["status"], out var paths))
            {
                return new EmergencyBlock(true, paths, null);
            }

            if (waited >= timeout)
            {
                return new EmergencyBlock(false, [], $"the service did not confirm the block within {timeout.TotalSeconds:0} s; nothing was closed");
            }

            await delay(step).ConfigureAwait(false);
            waited += step;
        }
    }

    /// <summary>The executable's file name, for messages (Windows paths, on any OS).</summary>
    public static string FileName(string path) => path[(path.LastIndexOfAny(['\\', '/']) + 1)..];

    /// <summary>Hold reported and no permit left: Claude cannot connect anywhere.</summary>
    public static bool Confirmed(JsonNode? status, out IReadOnlyList<string> protectedPaths)
    {
        protectedPaths = [];
        if (status?["hold"] is null || status["enforcement"] is not JsonObject enforcement
            || enforcement["permits"]?.GetValue<int>() is not 0 || enforcement["allAppsBlocked"]?.GetValue<bool>() != true)
        {
            return false;
        }

        protectedPaths = enforcement["apps"] is JsonArray apps
            ? apps.Select(a => a?["path"]?.GetValue<string>()).OfType<string>().ToList()
            : [];
        return true;
    }

    /// <summary>Graceful close, then (only with <paramref name="force"/>) a forced end of what is left.</summary>
    public async Task<EmergencyClose> CloseAsync(IReadOnlyCollection<string> protectedPaths, bool force, TimeSpan grace)
    {
        var (found, unreadable) = processes.Running(protectedPaths);
        foreach (var p in found.Where(p => p.HasWindow))
        {
            processes.AskToClose(p.Pid);
        }

        var waited = TimeSpan.Zero;
        var step = TimeSpan.FromMilliseconds(250);
        while (found.Any(p => p.HasWindow && !processes.HasExited(p.Pid)) && waited < grace)
        {
            await delay(step).ConfigureAwait(false);
            waited += step;
        }

        var closed = found.Where(p => processes.HasExited(p.Pid)).ToList();
        var remaining = found.Where(p => !processes.HasExited(p.Pid)).ToList();
        var forced = new List<ClaudeProcess>();
        var failures = new List<string>();
        if (force)
        {
            foreach (var p in remaining)
            {
                if (processes.Kill(p.Pid) is { } error)
                {
                    failures.Add($"{FileName(p.Path)} (pid {p.Pid}): {error}");
                }
                else
                {
                    forced.Add(p);
                }
            }

            remaining = remaining.Except(forced).ToList();
        }

        return new EmergencyClose(closed, remaining, forced, failures, unreadable);
    }
}

/// <summary>The real process actions (this user's processes; others cannot be read or ended without rights).</summary>
public sealed class ClaudeProcessActions : IClaudeProcessActions
{
    public (IReadOnlyList<ClaudeProcess> Found, int Unreadable) Running(IReadOnlyCollection<string> protectedPaths)
    {
        var wanted = new HashSet<string>(protectedPaths.Select(Normalize), StringComparer.OrdinalIgnoreCase);
        var names = protectedPaths.Select(System.IO.Path.GetFileNameWithoutExtension).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase);
        var found = new List<ClaudeProcess>();
        var unreadable = 0;
        foreach (var name in names)
        {
            foreach (var p in Process.GetProcessesByName(name))
            {
                using (p)
                {
                    try
                    {
                        var path = p.MainModule?.FileName;
                        if (path is not null && wanted.Contains(Normalize(path)))
                        {
                            found.Add(new ClaudeProcess(p.Id, path, p.MainWindowHandle != IntPtr.Zero));
                        }
                    }
                    catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException)
                    {
                        unreadable++; // another user's or an elevated process: not touched
                    }
                }
            }
        }

        return (found, unreadable);
    }

    public bool AskToClose(int pid)
    {
        try
        {
            using var p = Process.GetProcessById(pid);
            return p.CloseMainWindow();
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
        {
            return false;
        }
    }

    public bool HasExited(int pid)
    {
        try
        {
            using var p = Process.GetProcessById(pid);
            return p.HasExited;
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
        {
            return true;
        }
        catch (System.ComponentModel.Win32Exception)
        {
            return false;
        }
    }

    public string? Kill(int pid)
    {
        try
        {
            using var p = Process.GetProcessById(pid);
            p.Kill(entireProcessTree: false);
            return null;
        }
        catch (ArgumentException)
        {
            return null; // already gone
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException or NotSupportedException)
        {
            return ex.Message;
        }
    }

    private static string Normalize(string path)
    {
        try
        {
            return System.IO.Path.GetFullPath(path);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return path;
        }
    }
}
