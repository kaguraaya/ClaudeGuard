namespace ClaudeGuard.Tray.Services;

/// <summary>
/// Start-up pieces of the tray that must work for a normal (not elevated) user before
/// anything else (v0.3.3, field report: the tray never appeared and left no log). The
/// service's log folder under %ProgramData% is administrators-only, so the tray logs there
/// only if it can write there, and otherwise to %LOCALAPPDATA%\ClaudeGuard\logs. A failure
/// to start is shown and written to %LOCALAPPDATA%\ClaudeGuard\tray-startup-error.txt.
/// </summary>
public static class TrayStartup
{
    /// <summary>The logon shortcut passes this: start quietly. Without it (Start menu, desktop, installer) the status window opens.</summary>
    public const string BackgroundFlag = "--background";

    /// <summary>Per user session: one tray. A second start asks the first to show its status window.</summary>
    public const string MutexName = @"Local\ClaudeGuard.Tray";
    public const string ShowEventName = @"Local\ClaudeGuard.Tray.Show";

    public static string UserDir =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ClaudeGuard");

    public static string UserLogsDir => Path.Combine(UserDir, "logs");

    public static string StartupErrorFile => Path.Combine(UserDir, "tray-startup-error.txt");

    /// <summary>The first folder of <paramref name="candidates"/> that can be created and written, or null.</summary>
    public static string? FirstWritable(IEnumerable<string> candidates)
    {
        foreach (var dir in candidates)
        {
            try
            {
                Directory.CreateDirectory(dir);
                var probe = Path.Combine(dir, $".tray-write-test-{Environment.ProcessId}");
                using (new FileStream(probe, FileMode.Create, FileAccess.Write, FileShare.None, 1, FileOptions.DeleteOnClose))
                {
                }

                return dir;
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or NotSupportedException or System.Security.SecurityException)
            {
            }
        }

        return null;
    }

    /// <summary>Writes the start-up failure where a normal user can find it. Never throws.</summary>
    public static string? RecordFailure(Exception ex)
    {
        try
        {
            Directory.CreateDirectory(UserDir);
            File.WriteAllText(StartupErrorFile,
                $"ClaudeGuard tray failed to start at {DateTime.Now:yyyy-MM-dd HH:mm:ss zzz}{Environment.NewLine}" +
                $"Version {typeof(TrayStartup).Assembly.GetName().Version}, Windows {Environment.OSVersion.Version}, .NET {Environment.Version}{Environment.NewLine}{Environment.NewLine}{ex}");
            return StartupErrorFile;
        }
        catch (Exception inner) when (inner is UnauthorizedAccessException or IOException or System.Security.SecurityException)
        {
            return null;
        }
    }
}
