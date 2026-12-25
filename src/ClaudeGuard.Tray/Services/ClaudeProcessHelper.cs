using System.Diagnostics;
using Serilog;

namespace ClaudeGuard.Tray.Services;

/// <summary>What kind of Claude executable a path is, as far as the tray may act on it.</summary>
public enum ClaudeDesktopKind
{
    /// <summary>Not Claude Desktop (the Claude Code CLI, Desktop's Code copy, anything else): never touched.</summary>
    NotDesktop,

    /// <summary>MSIX package: WindowsApps\Claude_&lt;ver&gt;_&lt;arch&gt;__pzs8sxrjxfjjc\...</summary>
    Msix,

    /// <summary>Legacy installer: %LOCALAPPDATA%\AnthropicClaude\app-&lt;ver&gt;\claude.exe (launcher one folder up).</summary>
    Legacy,
}

/// <summary>
/// User-requested convenience actions on Claude Desktop only. Rules (v4 §3.1/§5):
/// only processes whose image path is Claude Desktop's own install folder are touched
/// (never the Claude Code CLI, which shares the process name claude.exe, and never a
/// process tree: commands Claude started stay); a graceful close is tried first, and a
/// forced close happens only after the user confirms it separately; nothing is launched
/// or logged in automatically. Makes no security decision: the service's WFP filters
/// decide whether Claude can connect, whatever happens here.
/// </summary>
public static class ClaudeProcessHelper
{
    public static ClaudeDesktopKind Classify(string? path)
    {
        if (string.IsNullOrEmpty(path) || !path.EndsWith("claude.exe", StringComparison.OrdinalIgnoreCase))
        {
            return ClaudeDesktopKind.NotDesktop;
        }

        if (path.Contains(@"\WindowsApps\Claude_", StringComparison.OrdinalIgnoreCase)
            && path.Contains("__pzs8sxrjxfjjc\\", StringComparison.OrdinalIgnoreCase))
        {
            return ClaudeDesktopKind.Msix;
        }

        // ...\AnthropicClaude\app-<ver>\claude.exe, or the launcher ...\AnthropicClaude\claude.exe.
        var dir = Path.GetDirectoryName(path) ?? "";
        var parent = Path.GetFileName(dir);
        if (parent.Equals("AnthropicClaude", StringComparison.OrdinalIgnoreCase)
            || (parent.StartsWith("app-", StringComparison.OrdinalIgnoreCase)
                && Path.GetFileName(Path.GetDirectoryName(dir) ?? "").Equals("AnthropicClaude", StringComparison.OrdinalIgnoreCase)))
        {
            return ClaudeDesktopKind.Legacy;
        }

        return ClaudeDesktopKind.NotDesktop;
    }

    /// <summary>The legacy launcher for a legacy Desktop path (the MSIX app cannot be started by path).</summary>
    public static string? LegacyLauncher(string path)
    {
        if (Classify(path) != ClaudeDesktopKind.Legacy)
        {
            return null;
        }

        var dir = Path.GetDirectoryName(path)!;
        var root = Path.GetFileName(dir).Equals("AnthropicClaude", StringComparison.OrdinalIgnoreCase) ? dir : Path.GetDirectoryName(dir)!;
        return Path.Combine(root, "claude.exe");
    }

    /// <summary>Running Claude Desktop processes of this user (path-checked; the CLI is excluded).</summary>
    public static List<(Process Process, string Path)> DesktopProcesses()
    {
        var result = new List<(Process, string)>();
        foreach (var p in Process.GetProcessesByName("claude"))
        {
            string? path = null;
            try
            {
                path = p.MainModule?.FileName;
            }
            catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException)
            {
                // Another user's process or exiting: not ours to touch.
            }

            if (Classify(path) != ClaudeDesktopKind.NotDesktop)
            {
                result.Add((p, path!));
            }
            else
            {
                p.Dispose();
            }
        }

        return result;
    }

    /// <summary>Asks Claude Desktop's windows to close (as the close button would) and waits.</summary>
    public static async Task<bool> CloseGracefullyAsync(TimeSpan wait)
    {
        var procs = DesktopProcesses();
        try
        {
            foreach (var (p, _) in procs)
            {
                try
                {
                    if (p.MainWindowHandle != IntPtr.Zero)
                    {
                        p.CloseMainWindow();
                    }
                }
                catch (InvalidOperationException)
                {
                    // Exited already.
                }
            }
        }
        finally
        {
            foreach (var (p, _) in procs)
            {
                p.Dispose();
            }
        }

        var deadline = DateTime.UtcNow + wait;
        while (DateTime.UtcNow < deadline)
        {
            await Task.Delay(500);
            var left = DesktopProcesses();
            var any = left.Count > 0;
            left.ForEach(l => l.Process.Dispose());
            if (!any)
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>Ends Claude Desktop's own processes only (not their child trees). Only after the user confirmed it.</summary>
    public static int ForceCloseDesktop()
    {
        var count = 0;
        foreach (var (p, path) in DesktopProcesses())
        {
            using (p)
            {
                try
                {
                    p.Kill(entireProcessTree: false);
                    count++;
                    Log.Information("Force-closed Claude Desktop process {Pid} ({Path})", p.Id, path);
                }
                catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException)
                {
                    Log.Debug(ex, "Could not end Claude Desktop process {Pid} (may be exiting)", p.Id);
                }
            }
        }

        return count;
    }

    /// <summary>
    /// Starts Claude Desktop when it is not running, from a legacy-installer path the service
    /// protects. Returns null when started, otherwise why not (the user starts it themselves).
    /// </summary>
    public static string? StartDesktop(IEnumerable<string> protectedPaths)
    {
        var running = DesktopProcesses();
        var isRunning = running.Count > 0;
        running.ForEach(r => r.Process.Dispose());
        if (isRunning)
        {
            return "Claude Desktop is already running.";
        }

        var launcher = protectedPaths.Select(LegacyLauncher).OfType<string>().FirstOrDefault(File.Exists);
        if (launcher is null)
        {
            return protectedPaths.Any(p => Classify(p) == ClaudeDesktopKind.Msix)
                ? "Start Claude from the Start menu (the Store version cannot be started by path)."
                : "Claude Desktop was not found among the protected apps: start it yourself.";
        }

        try
        {
            Process.Start(new ProcessStartInfo(launcher) { UseShellExecute = true })?.Dispose();
            Log.Information("Started Claude Desktop: {Launcher}", launcher);
            return null;
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            Log.Warning(ex, "Starting Claude Desktop failed: {Launcher}", launcher);
            return $"Starting Claude failed: {ex.Message}";
        }
    }
}
