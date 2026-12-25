using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using ClaudeGuard.Wfp;

namespace ClaudeGuard.Protection;

/// <summary>
/// Observe mode (first real use): for a limited time, at most 24 hours, the protected apps
/// are NOT blocked; status reports what ClaudeGuard would have permitted or blocked. Only an
/// elevated administrator can start it, after the risk notice, through the control pipe.
/// Anyone may end it early, because ending it only restores protection. While it runs the
/// state is <see cref="ProtectionState.Observing"/>, never reported as protected.
///
/// <para>The state lives in <c>%ProgramData%\ClaudeGuard\observe.json</c>, which only
/// SYSTEM or Administrators may write. The persistent blocks stay installed throughout;
/// observe mode only adds a dynamic permit for any destination. When the service stops, the
/// time is up, or the file is missing, unreadable or writable by others, there is no permit
/// and the normal fail-closed policy applies.</para>
/// </summary>
public static class ObserveMode
{
    /// <summary>The longest observe period that can be chosen.</summary>
    public static readonly TimeSpan MaxDuration = TimeSpan.FromHours(24);

    private static readonly Lock Gate = new();
    private static bool _loaded;
    private static Period? _period;

    /// <summary>One observe period (UTC).</summary>
    public sealed record Period(DateTime StartedUtc, DateTime UntilUtc);

    public static string FilePath => Path.Combine(ProtectionFiles.Directory, "observe.json");

    /// <summary>The active period, or null (none, ended, or not trustworthy).</summary>
    public static Period? Current(DateTime nowUtc)
    {
        lock (Gate)
        {
            Load();
            return _period is { } p && p.UntilUtc > nowUtc ? p : null;
        }
    }

    /// <summary>Hours from 1 to 24 (whole hours keep the CLI and tray choice simple).</summary>
    public static bool TryParseHours(string? text, out int hours) =>
        int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out hours) && hours is >= 1 and <= 24;

    /// <summary>Starts (or restarts) a period ending <paramref name="duration"/> from now, capped at 24 h. Service only.</summary>
    public static Period Start(DateTime nowUtc, TimeSpan duration)
    {
        if (duration <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(duration));
        }

        var period = new Period(nowUtc, nowUtc + (duration > MaxDuration ? MaxDuration : duration));
        lock (Gate)
        {
            Directory.CreateDirectory(ProtectionFiles.Directory);
            var temp = FilePath + ".tmp";
            File.WriteAllText(temp, new JsonObject { ["startedUtc"] = period.StartedUtc.ToString("o"), ["untilUtc"] = period.UntilUtc.ToString("o") }.ToJsonString());
            UserSettings.RestrictToAdmins(temp);
            File.Move(temp, FilePath, overwrite: true);
            // Only a period that was stored takes effect: a failed write above throws and
            // leaves protection as it was.
            _loaded = true;
            _period = period;
        }

        return period;
    }

    /// <summary>Ends the period now (idempotent). In memory first, so a failed delete still ends it.</summary>
    public static void Stop()
    {
        lock (Gate)
        {
            _loaded = true;
            _period = null;
            try
            {
                File.Delete(FilePath);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Removed at the next start of the service: an expired or untrusted file never applies.
            }
        }
    }

    /// <summary>Forget the cached state (tests; a different directory).</summary>
    internal static void Reset()
    {
        lock (Gate)
        {
            _loaded = false;
            _period = null;
        }
    }

    private static void Load()
    {
        if (_loaded)
        {
            return;
        }

        _loaded = true;
        _period = null;
        try
        {
            if (!File.Exists(FilePath) || !UserSettings.IsAdminOnly(FilePath, out _))
            {
                return; // fail closed: no file, or one a non-administrator could have written
            }

            var doc = JsonNode.Parse(File.ReadAllText(FilePath));
            if (doc?["startedUtc"]?.GetValue<string>() is { } s && doc["untilUtc"]?.GetValue<string>() is { } u
                && DateTime.TryParse(s, null, DateTimeStyles.RoundtripKind, out var started)
                && DateTime.TryParse(u, null, DateTimeStyles.RoundtripKind, out var until)
                && started.Kind == DateTimeKind.Utc && until.Kind == DateTimeKind.Utc
                && until > started && until - started <= MaxDuration)
            {
                _period = new Period(started, until);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or InvalidOperationException or FormatException)
        {
            _period = null; // fail closed
        }
    }

    /// <summary>
    /// The last step of the verifier chain. While a period is active and the user's emergency
    /// block is not engaged, it replaces the verified paths with one permit for any destination,
    /// and records the decision that would otherwise have been made. Otherwise the evidence is
    /// returned unchanged.
    /// </summary>
    public static PathEvidence Apply(PathEvidence evidence, DateTime nowUtc)
    {
        if (Current(nowUtc) is not { } period)
        {
            return evidence;
        }

        if (evidence.Withheld.Contains(WithheldReason.Hold))
        {
            return evidence with { Notes = [.. evidence.Notes, "Observe mode is paused while the emergency block is engaged"] };
        }

        var wouldBe = new ProtectionStatus(nowUtc, evidence.HasPath ? ProtectionState.PathPermitted : ProtectionState.Blocked, "observe", 0, evidence, null, []);
        var observed = new ObservedDecision(
            period.UntilUtc,
            evidence.HasPath,
            [.. evidence.Paths.Select(ProtectionFiles.Describe)],
            [.. evidence.Withheld.Select(w => w.ToString())],
            BlockCause.Of(wouldBe))
        {
            WouldPaths = evidence.Paths,
        };
        var note = $"OBSERVE MODE until {period.UntilUtc:u}: protected apps are NOT blocked. Without it ClaudeGuard would "
            + (evidence.HasPath ? $"permit {string.Join(", ", observed.WouldUse)}" : $"block them ({observed.BlockCause})");
        var expires = evidence.ExpiresUtc is { } e && e < period.UntilUtc ? e : period.UntilUtc;
        return new PathEvidence([new VerifiedPath.Unrestricted()], $"observe:{period.UntilUtc:o}", evidence.Source, [.. evidence.Notes, note])
        {
            ExpiresUtc = expires, // re-verifies when the evidence goes stale, and ends the permit when the period ends
            Owners = evidence.Owners,
            Dns = evidence.Dns,
            Observed = observed,
        };
    }
}
