using Serilog;

namespace ClaudeGuard.Tray.Services;

/// <summary>
/// Finds ClaudeGuard.exe - install.ps1 publishes the Tray app to the same
/// directory as the service, so the common case is "next to me", with the standard
/// install path as a fallback.
/// </summary>
public static class GuardianLocator
{
    public static string? FindExecutablePath()
    {
        var candidates = new[]
        {
            Path.Combine(AppContext.BaseDirectory, "ClaudeGuard.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "ClaudeGuard", "ClaudeGuard.exe")
        };

        var found = candidates.FirstOrDefault(File.Exists);
        if (found is null)
        {
            Log.Error("FindExecutablePath: ClaudeGuard.exe not found in any candidate location: {Candidates}", string.Join(", ", candidates));
        }
        else
        {
            Log.Debug("FindExecutablePath: resolved to {Path}", found);
        }

        return found;
    }
}
