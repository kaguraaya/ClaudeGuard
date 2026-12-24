using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace ClaudeGuard.Protection;

/// <summary>
/// Settings the user changes through ClaudeGuard itself (the CLI now, the tray later),
/// kept in <c>%ProgramData%\ClaudeGuard\user-settings.json</c> so an upgrade (which replaces
/// appsettings.json) keeps them. Only whitelisted keys are read, and only from a file that
/// only SYSTEM and Administrators can change: a file anyone else could have written is
/// ignored, so the file cannot be used to weaken protection.
/// </summary>
public static class UserSettings
{
    public const string RuleCheckKey = "ruleCheck";

    public static string FilePath => Path.Combine(ProtectionFiles.Directory, "user-settings.json");

    private static readonly object Gate = new();
    private static DateTime _cachedStamp = DateTime.MinValue;
    private static (string? Value, string? Problem) _cached;

    /// <summary>The user's rule-check choice, or null (use appsettings.json). Re-read only when the file changes.</summary>
    public static string? RuleCheck(out string? problem)
    {
        lock (Gate)
        {
            DateTime stamp;
            try
            {
                stamp = File.Exists(FilePath) ? File.GetLastWriteTimeUtc(FilePath) : DateTime.MinValue;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                stamp = DateTime.MinValue;
            }

            if (stamp != _cachedStamp)
            {
                _cachedStamp = stamp;
                _cached = stamp == DateTime.MinValue ? (null, null) : Read(RuleCheckKey);
            }

            problem = _cached.Problem;
            return _cached.Value;
        }
    }

    private static (string?, string?) Read(string key)
    {
        try
        {
            if (!IsAdminOnly(FilePath, out var why))
            {
                return (null, $"user-settings.json ignored: {why}");
            }

            var node = JsonNode.Parse(File.ReadAllText(FilePath)) as JsonObject;
            return node?[key] is JsonValue v && v.TryGetValue<string>(out var s) ? (s, null) : (null, null);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or InvalidOperationException)
        {
            return (null, $"user-settings.json unreadable ({ex.GetType().Name})");
        }
    }

    /// <summary>Writes one key (merged into the existing file) and makes the file admin-only.</summary>
    public static void Set(string key, string value, DateTime utc)
    {
        Directory.CreateDirectory(ProtectionFiles.Directory);
        JsonObject root;
        try
        {
            root = File.Exists(FilePath) ? JsonNode.Parse(File.ReadAllText(FilePath)) as JsonObject ?? [] : [];
        }
        catch (JsonException)
        {
            root = [];
        }

        root[key] = value;
        root[key + "ChangedUtc"] = utc.ToString("o");
        var tmp = FilePath + ".tmp";
        File.WriteAllText(tmp, root.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
        File.Move(tmp, FilePath, overwrite: true);
        RestrictToAdmins(FilePath);
        lock (Gate)
        {
            _cachedStamp = DateTime.MinValue.AddTicks(1); // force a re-read
        }
    }

    // Created on first use, on Windows only (the SID types throw elsewhere).
    private static SecurityIdentifier System => new(WellKnownSidType.LocalSystemSid, null);
    private static SecurityIdentifier Admins => new(WellKnownSidType.BuiltinAdministratorsSid, null);

    private static void RestrictToAdmins(string path)
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        var security = new FileSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new FileSystemAccessRule(System, FileSystemRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(Admins, FileSystemRights.FullControl, AccessControlType.Allow));
        security.SetOwner(Admins);
        new FileInfo(path).SetAccessControl(security);
    }

    /// <summary>Owner is SYSTEM or Administrators and no one else is allowed to write. Non-Windows: true (tests).</summary>
    internal static bool IsAdminOnly(string path, out string? why)
    {
        why = null;
        if (!OperatingSystem.IsWindows())
        {
            return true;
        }

        var security = new FileInfo(path).GetAccessControl();
        var owner = security.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
        if (owner is null || !(owner.Equals(System) || owner.Equals(Admins)))
        {
            why = $"owned by {owner?.Value ?? "unknown"}, not SYSTEM or Administrators";
            return false;
        }

        const FileSystemRights write = FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.WriteExtendedAttributes
            | FileSystemRights.WriteAttributes | FileSystemRights.Delete | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
        foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            if (rule.AccessControlType == AccessControlType.Allow && (rule.FileSystemRights & write) != 0
                && rule.IdentityReference is SecurityIdentifier sid && !(sid.Equals(System) || sid.Equals(Admins)))
            {
                why = $"{sid.Value} may change it";
                return false;
            }
        }

        return true;
    }
}
