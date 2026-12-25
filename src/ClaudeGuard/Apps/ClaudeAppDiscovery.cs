using System.Text.Json.Serialization;
using Microsoft.Win32;

namespace ClaudeGuard.Apps;

[JsonConverter(typeof(JsonStringEnumConverter<ClaudeAppKind>))]
public enum ClaudeAppKind
{
    /// <summary>Claude Desktop, MSIX package (current installer): WindowsApps\Claude_&lt;ver&gt;_&lt;arch&gt;__pzs8sxrjxfjjc\app\claude.exe.</summary>
    DesktopMsix,
    /// <summary>Claude Desktop, legacy Squirrel install: %LOCALAPPDATA%\AnthropicClaude\app-&lt;ver&gt;\claude.exe and its launcher.</summary>
    DesktopLegacy,
    /// <summary>The legacy install's updater (Squirrel Update.exe): it contacts Anthropic for updates.</summary>
    DesktopLegacyUpdater,
    /// <summary>The copy of Claude Code that Desktop downloads for its Code tab (location not documented; found by signature).</summary>
    DesktopCodeCopy,
    /// <summary>Claude Code CLI, native installer: %USERPROFILE%\.local\bin\claude.exe (updated in place).</summary>
    CodeNative,
    /// <summary>The previous claude.exe renamed aside during an update (claude.exe.old.&lt;timestamp&gt;).</summary>
    CodeNativeBackup,
    /// <summary>A version kept under %USERPROFILE%\.local\share\claude\versions.</summary>
    CodeNativeVersion,
    /// <summary>Claude Code CLI installed by WinGet (Anthropic.ClaudeCode).</summary>
    CodeWinGet,
    /// <summary>Claude Code bundled in an IDE extension (outside the 1.0 scope; protected only if enabled).</summary>
    CodeIdeExtension,
    /// <summary>An Anthropic-signed claude.exe seen running from a location not listed above.</summary>
    RunningOther,
}

/// <summary>Why an executable is taken to be Claude.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<IdentityEvidence>))]
public enum IdentityEvidence
{
    /// <summary>Inside the MSIX package folder of publisher id pzs8sxrjxfjjc under WindowsApps (writable only by the system).</summary>
    PackageFolder,
    /// <summary>At the exact location the official installer uses.</summary>
    KnownLocation,
    /// <summary>Valid Authenticode signature by "Anthropic, PBC".</summary>
    AnthropicSignature,
}

public sealed record DiscoveredApp(string Path, ClaudeAppKind Kind, IdentityEvidence Evidence, bool Protect, string? Note = null);

public sealed record DiscoveryResult(IReadOnlyList<DiscoveredApp> Apps, IReadOnlyList<string> Notes, bool VerificationPending)
{
    public IEnumerable<string> ProtectedPaths => Apps.Where(a => a.Protect).Select(a => a.Path);
}

/// <summary>Where to look: per-user profile folders and the machine-wide package roots.</summary>
public sealed record DiscoveryRoots(string WindowsApps, IReadOnlyList<string> ProfileDirs, IReadOnlyList<string> MachineWinGetPackages)
{
    /// <summary>Real user profiles from the registry (S-1-5-21-…); system profiles are skipped.</summary>
    public static DiscoveryRoots FromSystem()
    {
        var profiles = new List<string>();
        if (OperatingSystem.IsWindows())
        {
            using var list = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList");
            foreach (var sid in list?.GetSubKeyNames() ?? [])
            {
                if (!sid.StartsWith("S-1-5-21-", StringComparison.Ordinal) || sid.EndsWith(".bak", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                using var key = list!.OpenSubKey(sid);
                if (key?.GetValue("ProfileImagePath") is string dir && Directory.Exists(Environment.ExpandEnvironmentVariables(dir)))
                {
                    profiles.Add(Environment.ExpandEnvironmentVariables(dir));
                }
            }
        }

        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        return new DiscoveryRoots(
            Path.Combine(programFiles, "WindowsApps"),
            profiles,
            [Path.Combine(programFiles, "WinGet", "Packages")]);
    }
}

public sealed class DiscoveryOptions
{
    /// <summary>On by default (D-037/D-038): discovered Claude executables join the protected set.</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>Also protect Claude Code bundled in IDE extensions (outside the 1.0 scope).</summary>
    public bool IncludeIdeExtensions { get; set; }
}

/// <summary>
/// Finds native Claude Desktop and Claude Code executables by fixed rules (no broad disk
/// scan): the MSIX package folder, the installers' own locations, and, only where the
/// location is not documented (Desktop's Code copy, kept versions), a valid Anthropic
/// signature. Shared runtimes (node.exe for the npm install) are never protected: that
/// would block every Node program.
/// </summary>
public sealed class ClaudeAppDiscovery(DiscoveryRoots roots, Func<string, SignerInfo> verify, DiscoveryOptions options)
{
    public const string MsixPublisherId = "pzs8sxrjxfjjc";
    public const string AnthropicSigner = "Anthropic, PBC";

    /// <summary>Electron profile folders that never hold executables; skipped when looking for Desktop's Code copy.</summary>
    private static readonly HashSet<string> SkipDirs = new(StringComparer.OrdinalIgnoreCase)
    {
        "Cache", "Code Cache", "GPUCache", "DawnCache", "DawnGraphiteCache", "DawnWebGPUCache", "GrShaderCache", "ShaderCache",
        "IndexedDB", "Local Storage", "Session Storage", "Service Worker", "blob_storage", "WebStorage", "shared_proto_db",
        "Crashpad", "logs", "Partitions", "VideoDecodeStats", "Network", "Dictionaries", "sentry",
    };

    private static readonly EnumerationOptions Flat = new() { IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint | FileAttributes.Offline, MatchCasing = MatchCasing.CaseInsensitive };

    public static ClaudeAppDiscovery ForSystem(DiscoveryOptions options) => new(DiscoveryRoots.FromSystem(), AuthenticodeSigner.Verify, options);

    public DiscoveryResult Scan()
    {
        var apps = new List<DiscoveredApp>();
        var notes = new List<string>();
        var pending = false;

        // Desktop, MSIX.
        foreach (var dir in Dirs(roots.WindowsApps, "Claude_*"))
        {
            if (Path.GetFileName(dir).EndsWith("__" + MsixPublisherId, StringComparison.OrdinalIgnoreCase)
                && FileIn(Path.Combine(dir, "app"), "claude.exe") is { } exe)
            {
                apps.Add(new DiscoveredApp(exe, ClaudeAppKind.DesktopMsix, IdentityEvidence.PackageFolder, true));
            }
        }

        foreach (var profile in roots.ProfileDirs)
        {
            var local = Path.Combine(profile, "AppData", "Local");
            var roaming = Path.Combine(profile, "AppData", "Roaming");

            // Desktop, legacy Squirrel.
            var squirrel = Path.Combine(local, "AnthropicClaude");
            foreach (var dir in Dirs(squirrel, "app-*"))
            {
                if (FileIn(dir, "claude.exe") is { } exe)
                {
                    apps.Add(new DiscoveredApp(exe, ClaudeAppKind.DesktopLegacy, IdentityEvidence.KnownLocation, true));
                }
            }

            if (FileIn(squirrel, "claude.exe") is { } stub)
            {
                apps.Add(new DiscoveredApp(stub, ClaudeAppKind.DesktopLegacy, IdentityEvidence.KnownLocation, true, "launcher"));
            }

            if (FileIn(squirrel, "Update.exe") is { } updater)
            {
                apps.Add(new DiscoveredApp(updater, ClaudeAppKind.DesktopLegacyUpdater, IdentityEvidence.KnownLocation, true));
            }

            // Desktop's own copy of Claude Code (location undocumented): Anthropic-signed executables in Desktop's data folders.
            foreach (var data in new[] { Path.Combine(roaming, "Claude"), Path.Combine(local, "Packages", "Claude_" + MsixPublisherId, "LocalCache", "Roaming", "Claude") })
            {
                foreach (var exe in ExecutablesUnder(data, depth: 4))
                {
                    pending |= AddSigned(apps, notes, exe, ClaudeAppKind.DesktopCodeCopy);
                }
            }

            // Claude Code, native installer.
            var bin = Path.Combine(profile, ".local", "bin");
            if (FileIn(bin, "claude.exe") is { } cli)
            {
                apps.Add(new DiscoveredApp(cli, ClaudeAppKind.CodeNative, IdentityEvidence.KnownLocation, true));
            }

            foreach (var backup in Files(bin, "claude.exe.old.*"))
            {
                apps.Add(new DiscoveredApp(backup, ClaudeAppKind.CodeNativeBackup, IdentityEvidence.KnownLocation, true));
            }

            foreach (var version in ExecutablesUnder(Path.Combine(profile, ".local", "share", "claude", "versions"), depth: 2, anyExtension: true)
                         .Where(f => f.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || char.IsDigit(Path.GetFileName(f)[0])))
            {
                pending |= AddSigned(apps, notes, version, ClaudeAppKind.CodeNativeVersion, anyName: true);
            }

            // Claude Code, WinGet (per user).
            AddWinGet(apps, Path.Combine(local, "Microsoft", "WinGet", "Packages"));

            // IDE extensions (reported; protected only if enabled).
            foreach (var ext in new[] { ".vscode", ".vscode-insiders", ".cursor", ".windsurf" })
            {
                foreach (var dir in Dirs(Path.Combine(profile, ext, "extensions"), "anthropic.claude-code-*"))
                {
                    if (FileIn(Path.Combine(dir, "resources", "native-binary"), "claude.exe") is { } exe)
                    {
                        apps.Add(new DiscoveredApp(exe, ClaudeAppKind.CodeIdeExtension, IdentityEvidence.KnownLocation, options.IncludeIdeExtensions,
                            options.IncludeIdeExtensions ? null : "IDE extension: outside the default scope (Protection:Discovery:IncludeIdeExtensions)"));
                    }
                }
            }

            // npm install: runs under node.exe, a shared runtime.
            if (FileIn(Path.Combine(roaming, "npm"), "claude.cmd") is not null
                || Directory.Exists(Path.Combine(roaming, "npm", "node_modules", "@anthropic-ai", "claude-code")))
            {
                notes.Add("Claude Code installed with npm runs under node.exe, a shared runtime: not protected (protecting node.exe would block every Node program). Use the native installer.");
            }
        }

        foreach (var root in roots.MachineWinGetPackages)
        {
            AddWinGet(apps, root);
        }

        var unique = apps.GroupBy(a => a.Path, StringComparer.OrdinalIgnoreCase).Select(g => g.First()).ToList();
        return new DiscoveryResult(unique, notes, pending);
    }

    /// <summary>Classifies a running process's image: by the rules above, else an Anthropic-signed claude.exe anywhere.</summary>
    public DiscoveredApp? ClassifyRunning(string imagePath, DiscoveryResult scan)
    {
        var known = scan.Apps.FirstOrDefault(a => string.Equals(a.Path, imagePath, StringComparison.OrdinalIgnoreCase));
        if (known is not null)
        {
            return known;
        }

        if (!Path.GetFileName(imagePath).Equals("claude.exe", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var signer = verify(imagePath);
        return signer.Valid && signer.CommonName == AnthropicSigner
            ? new DiscoveredApp(imagePath, ClaudeAppKind.RunningOther, IdentityEvidence.AnthropicSignature, true, "found running before it was registered")
            : null;
    }

    /// <summary>Folders whose changes may add or remove a Claude executable (only those that exist).</summary>
    public IReadOnlyList<WatchSpec> WatchSpecs()
    {
        var specs = new List<WatchSpec> { new(roots.WindowsApps, "claude.exe", Recursive: true) };
        foreach (var profile in roots.ProfileDirs)
        {
            var local = Path.Combine(profile, "AppData", "Local");
            var roaming = Path.Combine(profile, "AppData", "Roaming");
            specs.Add(new(Path.Combine(local, "AnthropicClaude"), "*.exe", Recursive: true));
            specs.Add(new(Path.Combine(roaming, "Claude"), "*.exe", Recursive: true));
            specs.Add(new(Path.Combine(local, "Packages", "Claude_" + MsixPublisherId, "LocalCache", "Roaming", "Claude"), "*.exe", Recursive: true));
            specs.Add(new(Path.Combine(profile, ".local", "bin"), "claude.exe*", Recursive: false));
            specs.Add(new(Path.Combine(profile, ".local", "share", "claude", "versions"), "*", Recursive: true));
            specs.Add(new(Path.Combine(local, "Microsoft", "WinGet", "Packages"), "claude.exe", Recursive: true));
        }

        specs.AddRange(roots.MachineWinGetPackages.Select(r => new WatchSpec(r, "claude.exe", Recursive: true)));

        // A folder that does not exist yet (Claude not installed): watch the nearest existing
        // ancestor, non-recursively, for the next folder of the path to appear. Never above
        // the profile or Program Files folder.
        var stops = roots.ProfileDirs.Append(Path.GetDirectoryName(roots.WindowsApps) ?? roots.WindowsApps)
            .Select(Trim).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var result = new List<WatchSpec>();
        foreach (var spec in specs)
        {
            if (Directory.Exists(spec.Directory))
            {
                result.Add(spec);
                continue;
            }

            var child = Trim(spec.Directory);
            var parent = Path.GetDirectoryName(child);
            while (parent is not null && !Directory.Exists(parent) && !stops.Contains(Trim(parent)))
            {
                child = parent;
                parent = Path.GetDirectoryName(child);
            }

            if (parent is not null && Directory.Exists(parent) && IsWithin(parent, stops))
            {
                result.Add(new WatchSpec(parent, Path.GetFileName(child), Recursive: false));
            }
        }

        return result.Distinct().ToList();
    }

    private static string Trim(string p) => p.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

    private static bool IsWithin(string dir, HashSet<string> stops) =>
        stops.Any(s => Trim(dir).Equals(s, StringComparison.OrdinalIgnoreCase)
            || Trim(dir).StartsWith(s + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase));

    private void AddWinGet(List<DiscoveredApp> apps, string packages)
    {
        foreach (var dir in Dirs(packages, "Anthropic.ClaudeCode_*"))
        {
            foreach (var exe in ExecutablesUnder(dir, depth: 2).Where(e => Path.GetFileName(e).Equals("claude.exe", StringComparison.OrdinalIgnoreCase)))
            {
                apps.Add(new DiscoveredApp(exe, ClaudeAppKind.CodeWinGet, IdentityEvidence.KnownLocation, true));
            }
        }
    }

    /// <summary>Adds an executable if it carries a valid Anthropic signature. Returns true if it may still be being written.</summary>
    private bool AddSigned(List<DiscoveredApp> apps, List<string> notes, string path, ClaudeAppKind kind, bool anyName = false)
    {
        var named = anyName || Path.GetFileName(path).StartsWith("claude", StringComparison.OrdinalIgnoreCase);
        var signer = verify(path);
        if (signer.Valid && signer.CommonName == AnthropicSigner)
        {
            apps.Add(new DiscoveredApp(path, kind, IdentityEvidence.AnthropicSignature,
                Protect: named,
                Note: named ? null : "Anthropic-signed, not a known Claude component: reported only"));
            return false;
        }

        if (!signer.Valid && named)
        {
            // A download in progress fails verification until it is complete: look again soon.
            var recent = DateTime.UtcNow - SafeLastWrite(path) < TimeSpan.FromMinutes(2);
            notes.Add($"{kind}: '{Path.GetFileName(path)}' not verified ({signer.Problem}){(recent ? "; checking again shortly" : "; not protected automatically")}");
            return recent;
        }

        return false;
    }

    private static DateTime SafeLastWrite(string path)
    {
        try { return File.GetLastWriteTimeUtc(path); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return DateTime.MinValue; }
    }

    private static IEnumerable<string> Dirs(string root, string pattern)
    {
        try { return Directory.Exists(root) ? Directory.GetDirectories(root, pattern, Flat) : []; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return []; }
    }

    private static IEnumerable<string> Files(string root, string pattern)
    {
        try { return Directory.Exists(root) ? Directory.GetFiles(root, pattern, Flat) : []; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return []; }
    }

    private static string? FileIn(string dir, string name) => Files(dir, name).FirstOrDefault();

    private static IEnumerable<string> ExecutablesUnder(string root, int depth, bool anyExtension = false)
    {
        if (!Directory.Exists(root))
        {
            yield break;
        }

        foreach (var f in Files(root, anyExtension ? "*" : "*.exe"))
        {
            yield return f;
        }

        if (depth <= 1)
        {
            yield break;
        }

        foreach (var d in Dirs(root, "*"))
        {
            if (SkipDirs.Contains(Path.GetFileName(d)))
            {
                continue;
            }

            foreach (var f in ExecutablesUnder(d, depth - 1, anyExtension))
            {
                yield return f;
            }
        }
    }
}

public sealed record WatchSpec(string Directory, string Filter, bool Recursive);
