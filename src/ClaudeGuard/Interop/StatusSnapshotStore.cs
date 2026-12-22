using System.Text.Json;
using ClaudeGuard.Models;

namespace ClaudeGuard.Interop;

/// <summary>
/// Loads/saves the service's status snapshot to
/// `%ProgramData%\ClaudeGuard\status.json` - the entire IPC contract between the
/// Windows Service (writer) and the Tray app (reader). A thin, dependency-free static
/// helper for the same reason as <see cref="VpnAdapterSelectionStore"/>.
/// </summary>
public static class StatusSnapshotStore
{
    public static string FilePath
    {
        get
        {
            var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            return Path.Combine(programData, "ClaudeGuard", "status.json");
        }
    }

    public static void Save(StatusSnapshot snapshot)
    {
        var directory = Path.GetDirectoryName(FilePath);
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        var json = JsonSerializer.Serialize(snapshot, new JsonSerializerOptions { WriteIndented = true });

        // Write to a temp file then move, so a reader never sees a half-written file.
        var tempPath = FilePath + ".tmp";
        File.WriteAllText(tempPath, json);
        File.Copy(tempPath, FilePath, overwrite: true);
        File.Delete(tempPath);
    }

    public static StatusSnapshot? Load()
    {
        try
        {
            if (!File.Exists(FilePath))
            {
                return null;
            }

            var json = File.ReadAllText(FilePath);
            return JsonSerializer.Deserialize<StatusSnapshot>(json);
        }
        catch
        {
            return null;
        }
    }
}
