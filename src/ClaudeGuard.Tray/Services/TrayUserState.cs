using System.Text.Json;
using System.Text.Json.Nodes;
using Serilog;

namespace ClaudeGuard.Tray.Services;

/// <summary>
/// The tray's own per-user memory (<c>%LOCALAPPDATA%\ClaudeGuard\tray-state.json</c>): what it
/// has already asked. Not a setting: protection never reads it.
/// </summary>
public static class TrayUserState
{
    private static string FilePath => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ClaudeGuard", "tray-state.json");

    public static bool NetworkFormOffered
    {
        get => Read()["networkFormOffered"] is JsonValue v && v.TryGetValue<bool>(out var b) && b;
        set => Write("networkFormOffered", value);
    }

    private static JsonObject Read()
    {
        try
        {
            return File.Exists(FilePath) ? JsonNode.Parse(File.ReadAllText(FilePath)) as JsonObject ?? [] : [];
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            Log.Warning(ex, "Tray state unreadable; treated as empty");
            return [];
        }
    }

    private static void Write(string key, bool value)
    {
        try
        {
            var root = Read();
            root[key] = value;
            Directory.CreateDirectory(Path.GetDirectoryName(FilePath)!);
            File.WriteAllText(FilePath, root.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Log.Warning(ex, "Tray state not saved");
        }
    }
}
