namespace ClaudeGuard.Tray.Services;

public static class GuardianPaths
{
    public static string ProgramDataDir =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ClaudeGuard");

    public static string LogsDir => Path.Combine(ProgramDataDir, "logs");

    public static string TodaysLogFile => Path.Combine(LogsDir, $"guardian-{DateTime.Now:yyyyMMdd}.log");

    /// <summary>Where the tray writes its own log: the service's log folder when writable, else %LOCALAPPDATA%\ClaudeGuard\logs (set at start-up).</summary>
    public static string TrayLogsDir { get; set; } = LogsDir;

    /// <summary>The Tray app's OWN log (separate from the service's guardian-*.log) - see App.xaml.cs.</summary>
    public static string TodaysTrayLogFile => Path.Combine(TrayLogsDir, $"tray-{DateTime.Now:yyyyMMdd}.log");

    public static string BackupsDir => Path.Combine(ProgramDataDir, "Backups");

    public static string KnownClaudePathsFile => Path.Combine(ProgramDataDir, "known-process-paths.json");

    public static string LastDiagnosticsFile => Path.Combine(ProgramDataDir, "last-diagnostics.json");

    public static string? AppSettingsFile()
    {
        var installedPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "ClaudeGuard", "appsettings.json");
        if (File.Exists(installedPath))
        {
            return installedPath;
        }

        var sideBySide = Path.Combine(AppContext.BaseDirectory, "appsettings.json");
        return File.Exists(sideBySide) ? sideBySide : null;
    }
}
