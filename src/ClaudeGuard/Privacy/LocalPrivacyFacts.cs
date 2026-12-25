using Microsoft.Win32;

namespace ClaudeGuard.Privacy;

/// <summary>A third-party usage tool found on this computer: its name and where its command is (nothing of it is run or read).</summary>
public sealed record ThirdPartyTool(string Name, string Command, string Path);

/// <summary>Windows location consent, as Windows stores it ("Allow", "Deny", or null = not set / not readable).</summary>
public sealed record LocationStatus(string? Device, string? Apps, string? DesktopApps, IReadOnlyList<string> ClaudeEntries)
{
    public static string Describe(string? value) => value switch
    {
        "Allow" => "on",
        "Deny" => "off",
        "Prompt" => "asks",
        null => "not set",
        _ => "unknown",
    };
}

/// <summary>
/// Work package G, part 2: read-only local facts for the privacy check, run as the user.
/// <para>Third-party usage (quota) tools: only whether a known command exists on PATH or
/// in npm's global folder (File.Exists). Nothing is run, and none of their files or
/// data is read.</para>
/// <para>Windows location: the documented consent values under CapabilityAccessManager,
/// for the device, for apps, for desktop apps and for entries whose name contains
/// "claude". Only the "Value" strings are read; a desktop app entry is reported by its
/// file name, never by its full path.</para>
/// Nothing is changed, and ClaudeGuard never fakes a location.
/// </summary>
public static class LocalPrivacyFacts
{
    /// <summary>Known tools (checked against their published packages): name, commands.</summary>
    public static readonly (string Name, string[] Commands)[] KnownTools =
    [
        ("ccusage (npm)", ["ccusage"]),
        ("Claude Code Usage Monitor (pip claude-monitor)", ["claude-monitor", "claude-code-monitor", "cmonitor", "ccmonitor"]),
    ];

    private static readonly string[] Extensions = [".exe", ".cmd", ".ps1", ""];

    public const string ConsentStore = @"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location";

    public static IReadOnlyList<ThirdPartyTool> FindTools(IEnumerable<string> directories, Func<string, bool> exists)
    {
        var found = new List<ThirdPartyTool>();
        var dirs = directories.Where(d => !string.IsNullOrWhiteSpace(d)).Select(d => d.Trim().Trim('"')).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        foreach (var (name, commands) in KnownTools)
        {
            foreach (var command in commands)
            {
                var hit = dirs.SelectMany(d => Extensions.Select(e => System.IO.Path.Combine(d, command + e))).FirstOrDefault(p =>
                {
                    try { return exists(p); }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException) { return false; }
                });
                if (hit is not null)
                {
                    found.Add(new ThirdPartyTool(name, command, hit));
                    break; // one command is enough to say the tool is installed
                }
            }
        }

        return found;
    }

    /// <summary>PATH (process and user) plus npm's default global folder.</summary>
    public static IEnumerable<string> ToolDirectories()
    {
        var path = Environment.GetEnvironmentVariable("PATH") ?? "";
        var user = OperatingSystem.IsWindows() ? Registry.GetValue(@"HKEY_CURRENT_USER\Environment", "Path", null) as string ?? "" : "";
        var npm = System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "npm");
        return [.. path.Split(System.IO.Path.PathSeparator), .. Environment.ExpandEnvironmentVariables(user).Split(System.IO.Path.PathSeparator), npm];
    }

    /// <param name="value">Reads the "Value" string of a key: (hive "HKLM"/"HKCU", subkey).</param>
    /// <param name="subkeys">Lists the subkey names of a key: (hive, subkey).</param>
    public static LocationStatus ReadLocation(Func<string, string, string?> value, Func<string, string, IEnumerable<string>> subkeys)
    {
        var claude = new List<string>();
        foreach (var name in subkeys("HKCU", ConsentStore).Where(n => n.Contains("claude", StringComparison.OrdinalIgnoreCase)))
        {
            claude.Add($"{name.Split('_')[0]} (Store app): {LocationStatus.Describe(value("HKCU", ConsentStore + "\\" + name))}");
        }

        foreach (var name in subkeys("HKCU", ConsentStore + @"\NonPackaged").Where(n => n.Contains("claude", StringComparison.OrdinalIgnoreCase)))
        {
            // NonPackaged entries are executable paths with '#' for '\': report the file name only.
            claude.Add($"{name.Split('#')[^1]} (desktop app): {LocationStatus.Describe(value("HKCU", ConsentStore + @"\NonPackaged\" + name))}");
        }

        return new LocationStatus(value("HKLM", ConsentStore), value("HKCU", ConsentStore), value("HKCU", ConsentStore + @"\NonPackaged"), claude);
    }

    public static LocationStatus? ReadLocation()
    {
        if (!OperatingSystem.IsWindows())
        {
            return null;
        }

        static RegistryKey? Open(string hive, string key) => (hive == "HKLM" ? Registry.LocalMachine : Registry.CurrentUser).OpenSubKey(key, writable: false);
        return ReadLocation(
            (hive, key) =>
            {
                try { using var k = Open(hive, key); return k?.GetValue("Value") as string; }
                catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException) { return null; }
            },
            (hive, key) =>
            {
                try { using var k = Open(hive, key); return k?.GetSubKeyNames() ?? []; }
                catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException) { return []; }
            });
    }

    public static IReadOnlyList<string> Notes(IReadOnlyList<ThirdPartyTool> tools, LocationStatus? location)
    {
        var notes = new List<string>();
        foreach (var t in tools)
        {
            notes.Add($"Third-party usage tool found: {t.Name} ('{t.Command}'). Not made by Anthropic or ClaudeGuard, and not a protected Claude program: ClaudeGuard does not control its network access and reads none of its data. Check what it reads and sends before trusting it.");
        }

        if (location is null)
        {
            notes.Add("Windows location: not readable here.");
        }
        else
        {
            var claude = location.ClaudeEntries.Count == 0 ? "Claude has not asked for location" : "Claude: " + string.Join("; ", location.ClaudeEntries);
            notes.Add($"Windows location (read-only): location services {LocationStatus.Describe(location.Device)}; apps {LocationStatus.Describe(location.Apps)}; desktop apps {LocationStatus.Describe(location.DesktopApps)}; {claude}.");
        }

        notes.Add("ClaudeGuard neither changes nor fakes location. Windows gives a location only to apps that ask for it and are allowed; a website or service still sees the IP address of your network exit (your proxy path), whatever these settings are.");
        return notes;
    }
}
