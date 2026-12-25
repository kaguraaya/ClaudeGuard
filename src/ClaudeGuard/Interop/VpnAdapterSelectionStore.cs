using System.Text.Json;
using ClaudeGuard.Models;

namespace ClaudeGuard.Interop;

/// <summary>
/// Loads/saves the structured VPN adapter selection to
/// `%ProgramData%\ClaudeGuard\vpn-adapter.json`. Shared between the service
/// (read-only, at adapter-resolution time) and the Tray app's adapter selector UI
/// (read+write). Deliberately a thin, dependency-free static helper so the Tray
/// project does not need to pull in the full service DI/options stack just to read or
/// write one small JSON file.
/// </summary>
public static class VpnAdapterSelectionStore
{
    public static string FilePath
    {
        get
        {
            var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            return Path.Combine(programData, "ClaudeGuard", "vpn-adapter.json");
        }
    }

    public static VpnAdapterSelection Load()
    {
        try
        {
            if (File.Exists(FilePath))
            {
                var json = File.ReadAllText(FilePath);
                return JsonSerializer.Deserialize<VpnAdapterSelection>(json) ?? new VpnAdapterSelection();
            }
        }
        catch
        {
            // Corrupt/unreadable - treat as "no selection", callers fall back to legacy pattern matching.
        }

        return new VpnAdapterSelection();
    }

    public static void Save(VpnAdapterSelection selection)
    {
        var directory = Path.GetDirectoryName(FilePath);
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        var json = JsonSerializer.Serialize(selection, new JsonSerializerOptions { WriteIndented = true });
        File.WriteAllText(FilePath, json);
    }
}
