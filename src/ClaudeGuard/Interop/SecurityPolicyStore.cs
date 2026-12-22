using System.Text.Json;
using ClaudeGuard.Models;

namespace ClaudeGuard.Interop;

/// <summary>
/// Loads/saves the user-editable Claude Security Policy (profiles + active profile)
/// to `%ProgramData%\ClaudeGuard\security-policy.json`. Shared between the
/// service (read-only, re-read on every health evaluation - see
/// VpnDetectionService.EvaluatePolicy) and the Tray app's policy editor (read+write),
/// exactly like VpnAdapterSelectionStore. Deliberately not routed through
/// appsettings.json/IOptionsMonitor: profile switching from the Tray must take effect
/// on the very next evaluation without requiring an elevated config-file write or a
/// service restart.
/// </summary>
public static class SecurityPolicyStore
{
    public static string FilePath
    {
        get
        {
            var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            return Path.Combine(programData, "ClaudeGuard", "security-policy.json");
        }
    }

    public static SecurityPolicyConfig Load()
    {
        try
        {
            if (File.Exists(FilePath))
            {
                var json = File.ReadAllText(FilePath);
                var config = JsonSerializer.Deserialize<SecurityPolicyConfig>(json);
                if (config is not null && config.Profiles.Count > 0)
                {
                    return config;
                }
            }
        }
        catch
        {
            // Corrupt/unreadable - fall back to the built-in defaults (matches the
            // pre-policy-system security level) rather than block on a bad file.
        }

        return new SecurityPolicyConfig();
    }

    public static void Save(SecurityPolicyConfig config)
    {
        var directory = Path.GetDirectoryName(FilePath);
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        var json = JsonSerializer.Serialize(config, new JsonSerializerOptions { WriteIndented = true });
        File.WriteAllText(FilePath, json);
    }
}
