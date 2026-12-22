using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Nodes;
using Serilog;

namespace ClaudeGuard.Tray.Services;

/// <summary>
/// "Restart Claude" is a plain user-requested process-management convenience action -
/// it makes no security decision (it does not decide whether Claude is *allowed* to
/// run, that is entirely the service's job) - so it is implemented here directly
/// rather than by shelling out to the guardian executable.
/// </summary>
public static class ClaudeProcessHelper
{
    public static bool RestartClaude()
    {
        var rootName = ReadConfiguredRootProcessName();
        var exePath = FindKnownClaudePath();

        Log.Information("RestartClaude: rootName={RootName}, knownExePath={ExePath}", rootName, exePath ?? "(none)");

        int killedCount = 0;
        try
        {
            foreach (var process in Process.GetProcessesByName(rootName))
            {
                using (process)
                {
                    try
                    {
                        process.Kill(entireProcessTree: true);
                        killedCount++;
                    }
                    catch (Exception ex)
                    {
                        Log.Debug(ex, "RestartClaude: failed to kill pid {Pid} (may already be exiting)", process.Id);
                    }
                }
            }
        }
        catch (Exception ex)
        {
            Log.Warning(ex, "RestartClaude: failed to enumerate processes named {RootName}", rootName);
        }

        Log.Information("RestartClaude: terminated {Count} process(es) named {RootName}", killedCount, rootName);

        if (exePath is null || !File.Exists(exePath))
        {
            Log.Warning("RestartClaude: no known/valid executable path to relaunch - known path file may be empty (Claude has never run while the service was watching) or the app was moved/uninstalled");
            return false;
        }

        try
        {
            Process.Start(new ProcessStartInfo(exePath) { UseShellExecute = true });
            Log.Information("RestartClaude: relaunched {ExePath}", exePath);
            return true;
        }
        catch (Exception ex)
        {
            Log.Error(ex, "RestartClaude: failed to launch {ExePath}", exePath);
            return false;
        }
    }

    private static string ReadConfiguredRootProcessName()
    {
        try
        {
            var appSettingsPath = GuardianPaths.AppSettingsFile();
            if (appSettingsPath is not null)
            {
                var json = JsonNode.Parse(File.ReadAllText(appSettingsPath));
                var names = json?["Claude"]?["ProcessNames"]?.AsArray();
                var first = names?.FirstOrDefault()?.GetValue<string>();
                if (!string.IsNullOrWhiteSpace(first))
                {
                    return first.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? first[..^4] : first;
                }
            }
            else
            {
                Log.Debug("ReadConfiguredRootProcessName: appsettings.json not found, defaulting to 'Claude'");
            }
        }
        catch (Exception ex)
        {
            Log.Warning(ex, "ReadConfiguredRootProcessName: failed to read appsettings.json, defaulting to 'Claude'");
        }

        return "Claude";
    }

    private static string? FindKnownClaudePath()
    {
        try
        {
            if (!File.Exists(GuardianPaths.KnownClaudePathsFile))
            {
                Log.Debug("FindKnownClaudePath: {File} does not exist yet", GuardianPaths.KnownClaudePathsFile);
                return null;
            }

            var paths = JsonSerializer.Deserialize<List<string>>(File.ReadAllText(GuardianPaths.KnownClaudePathsFile)) ?? new();
            var found = paths.FirstOrDefault(File.Exists);
            if (found is null)
            {
                Log.Debug("FindKnownClaudePath: {Count} known path(s) recorded, none currently exist on disk", paths.Count);
            }

            return found;
        }
        catch (Exception ex)
        {
            Log.Warning(ex, "FindKnownClaudePath: failed to read/parse {File}", GuardianPaths.KnownClaudePathsFile);
            return null;
        }
    }
}
