using System.Text.Json;
using System.Text.Json.Nodes;

namespace ClaudeGuard.Protection;

/// <summary>
/// The user's emergency block (v0.3 work package B): while held, no path is permitted,
/// whatever is verified. Only the service writes it (control ops hold / release);
/// it is kept in <c>%ProgramData%\ClaudeGuard\hold.json</c> so a held machine stays held
/// across a service restart until the user releases it. Neither op can lower protection
/// below the normal fail-closed policy, so any local user may send them (audited).
/// </summary>
public static class UserHold
{
    private static readonly Lock Gate = new();
    private static bool _loaded;
    private static DateTime? _sinceUtc;

    public static string FilePath => Path.Combine(ProtectionFiles.Directory, "hold.json");

    /// <summary>When the hold started, or null when there is none.</summary>
    public static DateTime? SinceUtc
    {
        get
        {
            lock (Gate)
            {
                Load();
                return _sinceUtc;
            }
        }
    }

    public static bool Active => SinceUtc is not null;

    /// <summary>Engages the hold (idempotent: the first start time is kept).</summary>
    public static void Engage(DateTime utc)
    {
        lock (Gate)
        {
            Load();
            _sinceUtc ??= utc;
            try
            {
                Directory.CreateDirectory(ProtectionFiles.Directory);
                File.WriteAllText(FilePath, new JsonObject { ["sinceUtc"] = _sinceUtc.Value.ToString("o") }.ToJsonString());
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Held in memory all the same; only the restart persistence is lost.
            }
        }
    }

    public static void Release()
    {
        lock (Gate)
        {
            _loaded = true;
            _sinceUtc = null;
            try
            {
                File.Delete(FilePath);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
            }
        }
    }

    /// <summary>Forget the cached state (tests; a different directory).</summary>
    internal static void Reset()
    {
        lock (Gate)
        {
            _loaded = false;
            _sinceUtc = null;
        }
    }

    private static void Load()
    {
        if (_loaded)
        {
            return;
        }

        _loaded = true;
        try
        {
            if (File.Exists(FilePath))
            {
                // A file that cannot be understood still means "held": fail closed.
                _sinceUtc = JsonNode.Parse(File.ReadAllText(FilePath))?["sinceUtc"]?.GetValue<string>() is { } s && DateTime.TryParse(s, null, System.Globalization.DateTimeStyles.RoundtripKind, out var t)
                    ? t
                    : DateTime.UnixEpoch;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or InvalidOperationException)
        {
            _sinceUtc = DateTime.UnixEpoch;
        }
    }

    /// <summary>Removes every path while held. Never adds one.</summary>
    public static PathEvidence Apply(PathEvidence evidence)
    {
        if (SinceUtc is not { } since)
        {
            return evidence;
        }

        var note = $"Emergency block (held by the user since {since:u}): no permit until it is released (tray, or ClaudeGuard.exe --control release)";
        return new PathEvidence([], string.Empty, evidence.Source, [.. evidence.Notes, note])
        {
            ExpiresUtc = evidence.ExpiresUtc,
            Withheld = [.. evidence.Withheld, WithheldReason.Hold],
            Dns = evidence.Dns,
        };
    }
}
