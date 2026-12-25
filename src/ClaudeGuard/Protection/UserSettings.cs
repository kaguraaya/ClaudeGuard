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
public sealed record UserSettingsSnapshot(
    string? RuleCheck,
    string? Require,
    IReadOnlyList<string>? Clients,
    bool? BlockInbound,
    CustomCoreOptions? CustomCore,
    string? Problem)
{
    public static readonly UserSettingsSnapshot Empty = new(null, null, null, null, null, null);

    /// <summary>Approved local networks (CIDR); null = appsettings.json applies.</summary>
    public IReadOnlyList<string>? LocalNetworks { get; init; }

    /// <summary>Approved TUN networks (CIDR); null = appsettings.json applies.</summary>
    public IReadOnlyList<string>? TunNetworks { get; init; }

    /// <summary>Heartbeat interval in minutes (0 = off); null = appsettings.json applies.</summary>
    public int? HeartbeatMinutes { get; init; }

    /// <summary>The keys the user has chosen (the rest come from appsettings.json).</summary>
    public IReadOnlyList<string> Chosen => [
        .. RuleCheck is null ? Array.Empty<string>() : [UserSettings.RuleCheckKey],
        .. Require is null ? Array.Empty<string>() : [UserSettings.RequireKey],
        .. Clients is null ? Array.Empty<string>() : [UserSettings.ClientsKey],
        .. BlockInbound is null ? Array.Empty<string>() : [UserSettings.BlockInboundKey],
        .. CustomCore is null ? Array.Empty<string>() : [UserSettings.CustomCoreKey],
        .. LocalNetworks is null ? Array.Empty<string>() : [UserSettings.LocalNetworksKey],
        .. TunNetworks is null ? Array.Empty<string>() : [UserSettings.TunNetworksKey],
        .. HeartbeatMinutes is null ? Array.Empty<string>() : [UserSettings.HeartbeatKey]];
}

public static class UserSettings
{
    public const string RuleCheckKey = "ruleCheck";
    public const string RequireKey = "require";
    public const string ClientsKey = "clients";
    public const string BlockInboundKey = "blockInbound";
    public const string CustomCoreKey = "customCore";
    public const string LocalNetworksKey = "localNetworks";
    public const string TunNetworksKey = "tunNetworks";
    public const string HeartbeatKey = "heartbeatMinutes";

    /// <summary>Raised (at most once per file change) when <see cref="CheckForChange"/> sees a new file stamp.</summary>
    public static event Action? Changed;

    public static string FilePath => Path.Combine(ProtectionFiles.Directory, "user-settings.json");

    private static readonly object Gate = new();
    private static DateTime _cachedStamp = DateTime.MinValue;
    private static UserSettingsSnapshot _cached = UserSettingsSnapshot.Empty;

    /// <summary>The user's rule-check choice, or null (use appsettings.json). Re-read only when the file changes.</summary>
    public static string? RuleCheck(out string? problem)
    {
        var current = Current();
        problem = current.Problem;
        return current.RuleCheck;
    }

    /// <summary>All whitelisted settings. Re-read only when the file's stamp changes (one stat call otherwise).</summary>
    public static UserSettingsSnapshot Current()
    {
        bool changed;
        UserSettingsSnapshot result;
        lock (Gate)
        {
            var stamp = Stamp();
            changed = stamp != _cachedStamp;
            if (changed)
            {
                _cachedStamp = stamp;
                _cached = stamp == DateTime.MinValue ? UserSettingsSnapshot.Empty : Read();
            }

            result = _cached;
        }

        if (changed)
        {
            Changed?.Invoke();
        }

        return result;
    }

    /// <summary>Cheap check (one stat call) that raises <see cref="Changed"/> when the file changed: watchdog tick and control requests.</summary>
    public static void CheckForChange() => Current();

    private static DateTime Stamp()
    {
        try
        {
            return File.Exists(FilePath) ? File.GetLastWriteTimeUtc(FilePath) : DateTime.MinValue;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return DateTime.MinValue;
        }
    }

    private static UserSettingsSnapshot Read()
    {
        try
        {
            if (!IsAdminOnly(FilePath, out var why))
            {
                return UserSettingsSnapshot.Empty with { Problem = $"user-settings.json ignored: {why}" };
            }

            return Parse(File.ReadAllText(FilePath));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return UserSettingsSnapshot.Empty with { Problem = $"user-settings.json unreadable ({ex.GetType().Name})" };
        }
    }

    /// <summary>Whitelisted keys only; a key with a value of the wrong type is ignored and reported.</summary>
    public static UserSettingsSnapshot Parse(string json)
    {
        JsonObject? root;
        try
        {
            root = JsonNode.Parse(json, documentOptions: new JsonDocumentOptions { MaxDepth = 8 }) as JsonObject;
        }
        catch (JsonException)
        {
            return UserSettingsSnapshot.Empty with { Problem = "user-settings.json unreadable (JsonException)" };
        }

        if (root is null)
        {
            return UserSettingsSnapshot.Empty with { Problem = "user-settings.json is not a JSON object" };
        }

        var bad = new List<string>();
        string? Text(string key)
        {
            if (root[key] is null) return null;
            if (root[key] is JsonValue v && v.TryGetValue<string>(out var s)) return s;
            bad.Add(key);
            return null;
        }

        List<string>? Strings(string key)
        {
            if (root[key] is JsonArray array)
            {
                var list = new List<string>();
                foreach (var item in array)
                {
                    if (item is JsonValue v && v.TryGetValue<string>(out var s)) list.Add(s);
                    else { bad.Add(key); return null; }
                }

                return list;
            }

            if (root[key] is not null) bad.Add(key);
            return null;
        }

        var clients = Strings(ClientsKey);
        var localNetworks = Strings(LocalNetworksKey);
        var tunNetworks = Strings(TunNetworksKey);

        int? heartbeat = null;
        if (root[HeartbeatKey] is JsonValue hb && hb.TryGetValue<int>(out var minutes) && minutes is >= 0 and <= 1440) heartbeat = minutes;
        else if (root[HeartbeatKey] is not null) bad.Add(HeartbeatKey);

        bool? inbound = null;
        if (root[BlockInboundKey] is JsonValue b && b.TryGetValue<bool>(out var flag)) inbound = flag;
        else if (root[BlockInboundKey] is not null) bad.Add(BlockInboundKey);

        CustomCoreOptions? core = null;
        if (root[CustomCoreKey] is JsonObject c)
        {
            try
            {
                core = c.Deserialize<CustomCoreOptions>(new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
            }
            catch (Exception ex) when (ex is JsonException or NotSupportedException or InvalidOperationException)
            {
                bad.Add(CustomCoreKey);
            }
        }
        else if (root[CustomCoreKey] is not null)
        {
            bad.Add(CustomCoreKey);
        }

        return new UserSettingsSnapshot(Text(RuleCheckKey), Text(RequireKey), clients, inbound, core,
            bad.Count == 0 ? null : $"user-settings.json: ignored {string.Join(", ", bad.Distinct())} (wrong type or out of range)")
        {
            LocalNetworks = localNetworks,
            TunNetworks = tunNetworks,
            HeartbeatMinutes = heartbeat,
        };
    }

    /// <summary>Writes one key (merged into the existing file) and makes the file admin-only.</summary>
    public static void Set(string key, string value, DateTime utc) => SetMany(new Dictionary<string, JsonNode?> { [key] = value }, utc);

    /// <summary>
    /// Writes several keys at once (null removes a key: back to appsettings.json), merged
    /// into the existing file, and makes the file admin-only.
    /// </summary>
    public static void SetMany(IReadOnlyDictionary<string, JsonNode?> changes, DateTime utc)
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

        foreach (var (key, value) in changes)
        {
            if (value is null)
            {
                root.Remove(key);
                root.Remove(key + "ChangedUtc");
            }
            else
            {
                root[key] = value.DeepClone();
                root[key + "ChangedUtc"] = utc.ToString("o");
            }
        }

        var tmp = FilePath + ".tmp";
        File.WriteAllText(tmp, root.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
        // Restrict before the move: the file must never be in place with the folder's inherited
        // ACL. The service could read it in that gap, reject it as writable by others, and cache
        // that verdict under a stamp the later ACL change does not alter (a lost settings change).
        RestrictToAdmins(tmp);
        File.Move(tmp, FilePath, overwrite: true);
        lock (Gate)
        {
            _cachedStamp = DateTime.MinValue.AddTicks(1); // force a re-read
        }

        CheckForChange();
    }

    // Created on first use, on Windows only (the SID types throw elsewhere).
    private static SecurityIdentifier System => new(WellKnownSidType.LocalSystemSid, null);
    private static SecurityIdentifier Admins => new(WellKnownSidType.BuiltinAdministratorsSid, null);

    internal static void RestrictToAdmins(string path)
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
