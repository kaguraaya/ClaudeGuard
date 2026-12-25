using System.Text.Json;
using Microsoft.Win32;

namespace ClaudeGuard.Privacy;

/// <summary>Where a switch was found (never its value).</summary>
public enum SwitchSource { Process, UserEnvironment, MachineEnvironment, UserSettings }

public sealed record PrivacySwitch(string Variable, string Stops, IReadOnlyList<SwitchSource> SetIn)
{
    public bool IsSet => SetIn.Count > 0;
}

public sealed record PrivacyReport(IReadOnlyList<PrivacySwitch> Switches, string? SettingsProblem, IReadOnlyList<string> Notes)
{
    /// <summary>Known third-party usage tools found on this computer (G part 2: found, never run or read).</summary>
    public IReadOnlyList<ThirdPartyTool> ThirdPartyTools { get; init; } = [];

    /// <summary>Windows location consent (read-only); null when not readable (not Windows).</summary>
    public LocationStatus? Location { get; init; }

    /// <summary>Plain-language lines for the tools and the location status.</summary>
    public IReadOnlyList<string> LocalNotes { get; init; } = [];

    public bool TelemetryOff => Switches.Any(s => s.IsSet && s.Variable is ClaudeCodePrivacyCheck.DisableTelemetry or ClaudeCodePrivacyCheck.DisableNonessential);
    public bool ErrorReportsOff => Switches.Any(s => s.IsSet && s.Variable is ClaudeCodePrivacyCheck.DisableErrorReporting or ClaudeCodePrivacyCheck.DisableNonessential);
}

/// <summary>
/// Read-only check of Claude Code's documented telemetry switches (code.claude.com/docs:
/// env-vars, data-usage). Runs as the user, from the CLI, never from the service. It reads
/// three variable names from the process, the user's and the machine's environment, and
/// from the "env" object of the user's settings.json. Any other key is skipped without
/// being read (that file can hold gateway tokens), and values are reduced to "set". It
/// changes nothing. Claude Desktop has no documented switch, so it is not covered.
/// </summary>
public static class ClaudeCodePrivacyCheck
{
    public const string DisableTelemetry = "DISABLE_TELEMETRY";
    public const string DisableErrorReporting = "DISABLE_ERROR_REPORTING";
    public const string DisableNonessential = "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC";

    private static readonly (string Name, string Stops)[] Known =
    [
        (DisableTelemetry, "usage metrics (also feature flags: Remote Control may be unavailable)"),
        (DisableErrorReporting, "error reports"),
        (DisableNonessential, "usage metrics, error reports, auto-updates, release notes, feedback and feature flags"),
    ];

    private const int MaxSettingsBytes = 1 << 20;

    public static PrivacyReport Run()
    {
        var (fromSettings, problem) = ReadSettingsEnv(SettingsPath());
        var tools = LocalPrivacyFacts.FindTools(LocalPrivacyFacts.ToolDirectories(), File.Exists);
        var location = LocalPrivacyFacts.ReadLocation();
        return Assess(
            name => Environment.GetEnvironmentVariable(name),
            name => OperatingSystem.IsWindows() ? Registry.GetValue(@"HKEY_CURRENT_USER\Environment", name, null) as string : null,
            name => OperatingSystem.IsWindows() ? Registry.GetValue(@"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\Environment", name, null) as string : null,
            fromSettings,
            problem) with { ThirdPartyTools = tools, Location = location, LocalNotes = LocalPrivacyFacts.Notes(tools, location) };
    }

    /// <summary>%CLAUDE_CONFIG_DIR%\settings.json if set, else %USERPROFILE%\.claude\settings.json.</summary>
    public static string SettingsPath()
    {
        var dir = Environment.GetEnvironmentVariable("CLAUDE_CONFIG_DIR");
        if (string.IsNullOrWhiteSpace(dir))
        {
            dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".claude");
        }

        return Path.Combine(dir, "settings.json");
    }

    public static PrivacyReport Assess(
        Func<string, string?> process,
        Func<string, string?> userEnvironment,
        Func<string, string?> machineEnvironment,
        IReadOnlySet<string> setInSettings,
        string? settingsProblem)
    {
        // "Set to any non-empty value"; 0 and false also switch these off (documented).
        static bool Set(string? v) => !string.IsNullOrEmpty(v);
        var switches = Known.Select(k =>
        {
            var where = new List<SwitchSource>();
            if (Set(process(k.Name))) where.Add(SwitchSource.Process);
            if (Set(userEnvironment(k.Name))) where.Add(SwitchSource.UserEnvironment);
            if (Set(machineEnvironment(k.Name))) where.Add(SwitchSource.MachineEnvironment);
            if (setInSettings.Contains(k.Name)) where.Add(SwitchSource.UserSettings);
            return new PrivacySwitch(k.Name, k.Stops, where);
        }).ToList();

        var notes = new List<string>
        {
            "Project settings (.claude/settings*.json in each project) and managed settings are not read; they can also set these switches.",
            "Telemetry does not include code, file paths or commands (Claude Code docs). Chats go to Anthropic either way; these switches do not change that.",
            "Claude Desktop has no documented switch for this; it is not checked.",
        };
        var report = new PrivacyReport(switches, settingsProblem, notes);
        if (!report.TelemetryOff || !report.ErrorReportsOff)
        {
            notes.Insert(0, "To turn them off, add the variable (value \"1\") under \"env\" in your user settings.json, or set it as a user environment variable. "
                + $"{DisableNonessential} turns off everything listed but also auto-updates. ClaudeGuard does not change these for you.");
        }

        return report;
    }

    /// <summary>
    /// Which of the three names the settings file's top-level "env" object sets to a non-empty
    /// string. Every other key, and every value, is skipped without being kept.
    /// </summary>
    public static (IReadOnlySet<string> Set, string? Problem) ReadSettingsEnv(string path)
    {
        var none = new HashSet<string>();
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists)
            {
                return (none, null);
            }

            if (info.Length > MaxSettingsBytes)
            {
                return (none, "settings.json is larger than 1 MiB: not read");
            }

            return ParseSettingsEnv(File.ReadAllBytes(path));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return (none, $"settings.json could not be read ({e.GetType().Name})");
        }
    }

    public static (IReadOnlySet<string> Set, string? Problem) ParseSettingsEnv(ReadOnlySpan<byte> json)
    {
        var found = new HashSet<string>();
        try
        {
            var r = new Utf8JsonReader(json, new JsonReaderOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true });
            if (!r.Read() || r.TokenType != JsonTokenType.StartObject)
            {
                return (found, "settings.json is not a JSON object");
            }

            while (r.Read() && r.TokenType == JsonTokenType.PropertyName)
            {
                var isEnv = r.ValueTextEquals("env"u8);
                r.Read();
                if (!isEnv || r.TokenType != JsonTokenType.StartObject)
                {
                    r.Skip();
                    continue;
                }

                while (r.Read() && r.TokenType == JsonTokenType.PropertyName)
                {
                    string? known = null;
                    foreach (var k in Known)
                    {
                        if (r.ValueTextEquals(k.Name))
                        {
                            known = k.Name;
                            break;
                        }
                    }

                    r.Read();
                    // Only whether a known name has a non-empty string; values are not kept.
                    if (known is not null && r.TokenType == JsonTokenType.String && !r.ValueSpan.IsEmpty)
                    {
                        found.Add(known);
                    }
                    else
                    {
                        r.Skip();
                    }
                }
            }

            return (found, null);
        }
        catch (JsonException)
        {
            return (found, "settings.json is not valid JSON");
        }
    }
}
