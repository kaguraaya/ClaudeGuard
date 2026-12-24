using System.Security.Cryptography;
using System.Text.Json;

namespace ClaudeGuard.Adapters;

/// <summary>The whitelisted fields of v2rayN's guiNConfig.json; nothing else is kept.</summary>
public sealed record V2rayNSettings(
    bool EnableTun,
    bool AutoRoute,
    bool StrictRoute,
    bool EnableLegacyProtect,
    bool EnableIPv6Address,
    IReadOnlyList<(string Protocol, int LocalPort)> Inbounds);

/// <summary>
/// Streams guiNConfig.json and keeps only <see cref="V2rayNSettings"/>. Every other value
/// (inbound user/password, WebDAV settings, ...) is skipped without being turned into a
/// string, and the file buffer is zeroed afterwards. Nodes and subscriptions live in
/// v2rayN's database, which is never opened.
/// </summary>
public static class V2rayNConfigReader
{
    private static readonly JsonReaderOptions ReaderOptions = new() { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true };

    public static V2rayNSettings? ReadFile(string path, out string? problem)
    {
        byte[] bytes;
        try
        {
            bytes = File.ReadAllBytes(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            problem = $"guiNConfig.json not readable ({ex.GetType().Name})";
            return null;
        }

        try
        {
            return Parse(bytes, out problem);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    public static V2rayNSettings? Parse(ReadOnlySpan<byte> json, out string? problem)
    {
        problem = null;
        bool enableTun = false, autoRoute = false, strictRoute = false, legacyProtect = true, ipv6 = false;
        var inbounds = new List<(string, int)>();
        try
        {
            var r = new Utf8JsonReader(json.StartsWith((ReadOnlySpan<byte>)[0xEF, 0xBB, 0xBF]) ? json[3..] : json, ReaderOptions);
            if (!r.Read() || r.TokenType != JsonTokenType.StartObject)
            {
                problem = "guiNConfig.json is not a JSON object";
                return null;
            }

            while (r.Read() && r.TokenType == JsonTokenType.PropertyName)
            {
                if (r.ValueTextEquals("TunModeItem"u8) || r.ValueTextEquals("tunModeItem"u8))
                {
                    r.Read();
                    if (r.TokenType != JsonTokenType.StartObject) { r.Skip(); continue; }
                    while (r.Read() && r.TokenType == JsonTokenType.PropertyName)
                    {
                        var which = Is(ref r, "EnableTun") ? 1 : Is(ref r, "AutoRoute") ? 2 : Is(ref r, "StrictRoute") ? 3
                            : Is(ref r, "EnableLegacyProtect") ? 4 : Is(ref r, "EnableIPv6Address") ? 5 : 0;
                        r.Read();
                        if (which > 0 && r.TokenType is JsonTokenType.True or JsonTokenType.False)
                        {
                            var v = r.GetBoolean();
                            switch (which)
                            {
                                case 1: enableTun = v; break;
                                case 2: autoRoute = v; break;
                                case 3: strictRoute = v; break;
                                case 4: legacyProtect = v; break;
                                default: ipv6 = v; break;
                            }
                        }
                        else
                        {
                            r.Skip();
                        }
                    }
                }
                else if (r.ValueTextEquals("Inbound"u8) || r.ValueTextEquals("inbound"u8))
                {
                    r.Read();
                    if (r.TokenType != JsonTokenType.StartArray) { r.Skip(); continue; }
                    while (r.Read() && r.TokenType == JsonTokenType.StartObject)
                    {
                        string? protocol = null;
                        int port = 0;
                        while (r.Read() && r.TokenType == JsonTokenType.PropertyName)
                        {
                            if (Is(ref r, "Protocol"))
                            {
                                r.Read();
                                protocol = r.TokenType == JsonTokenType.String ? r.GetString() : null;
                                if (r.TokenType != JsonTokenType.String) r.Skip();
                            }
                            else if (Is(ref r, "LocalPort"))
                            {
                                r.Read();
                                if (r.TokenType != JsonTokenType.Number || !r.TryGetInt32(out port)) { port = 0; r.Skip(); }
                            }
                            else
                            {
                                r.Read();
                                r.Skip();
                            }
                        }

                        if (protocol is not null && port is > 0 and < 65536)
                        {
                            inbounds.Add((protocol, port));
                        }
                    }
                }
                else
                {
                    r.Read();
                    r.Skip();
                }
            }
        }
        catch (JsonException)
        {
            problem = "guiNConfig.json is not valid JSON";
            return null;
        }

        return new V2rayNSettings(enableTun, autoRoute, strictRoute, legacyProtect, ipv6, inbounds);
    }

    private static bool Is(ref Utf8JsonReader r, string name)
    {
        // Property names are PascalCase in v2rayN's file; accept camelCase too. Names are
        // compared without materialising the value that follows.
        Span<byte> buffer = stackalloc byte[32];
        var n = System.Text.Encoding.ASCII.GetBytes(name, buffer);
        if (r.ValueTextEquals(buffer[..n]))
        {
            return true;
        }

        buffer[0] = (byte)char.ToLowerInvariant((char)buffer[0]);
        return r.ValueTextEquals(buffer[..n]);
    }
}

/// <summary>
/// Classifies v2rayN's TUN combination from the cores actually running (the node's core
/// type lives in v2rayN's database, which is not read) and the TUN settings.
/// </summary>
public static class V2rayNClassifier
{
    public const string SingBoxTunAlias = "singbox_tun";
    public const string XrayTunAlias = "xray_tun";

    /// <summary>v2rayN's default socks/mixed port when its settings carry none.</summary>
    public const int DefaultSocksPort = 10808;

    /// <summary>
    /// The port v2rayN itself uses for sing-box's Clash API: socks port + 5 (api2), plus one
    /// while TUN is on (v2rayN AppManager.StatePort2). v2rayN moves it to a random free port
    /// when that one is busy; the probe then finds a stranger or nothing and the controller
    /// stays unknown. No other port is ever tried.
    /// </summary>
    public static ushort ControllerPort(V2rayNSettings s)
    {
        var socks = s.Inbounds.FirstOrDefault(i => i.Protocol.Equals("socks", StringComparison.OrdinalIgnoreCase)).LocalPort;
        return (ushort)Math.Clamp((socks > 0 ? socks : DefaultSocksPort) + 5 + (s.EnableTun ? 1 : 0), 1, 65535);
    }

    /// <summary>The sing-box core started by v2rayN (if exactly one runs) and v2rayN's settings.</summary>
    public static (CoreProcess? SingBox, V2rayNSettings? Settings) SingBoxCoreAndSettings(SystemSnapshot snapshot, Func<string, (V2rayNSettings? Settings, string? Problem)> readSettings)
    {
        var (gui, guiDir, cores) = Find(snapshot);
        var singBox = cores.Where(c => c.Name.StartsWith("sing-box", StringComparison.OrdinalIgnoreCase)).ToList();
        if (gui is null || guiDir is null || singBox.Count != 1)
        {
            return (null, null);
        }

        return (singBox[0], readSettings(guiDir).Settings);
    }

    private static (CoreProcess? Gui, string? GuiDir, List<CoreProcess> Cores) Find(SystemSnapshot snapshot)
    {
        var gui = snapshot.Processes.FirstOrDefault(p => p.Name.Equals("v2rayN", StringComparison.OrdinalIgnoreCase));
        var guiDir = gui?.Path is { } gp ? WinPath.Directory(gp) : null;

        // Cores started by this v2rayN live under <StartupPath>\bin\. Without the GUI's path,
        // any xray / sing-box counts, and the observation says so.
        var cores = snapshot.Processes.Where(p => IsCore(p.Name) && (guiDir is null || p.Path is null || WinPath.IsUnder(p.Path, guiDir + "\\bin"))).ToList();
        return (gui, guiDir, cores);
    }

    public static ProxyObservation? Classify(
        SystemSnapshot snapshot,
        Func<string, (V2rayNSettings? Settings, string? Problem)> readSettings,
        ControllerFact? singBoxController = null,
        string? singBoxControllerProblem = null)
    {
        var (gui, guiDir, cores) = Find(snapshot);
        if (gui is null && cores.Count == 0)
        {
            return null;
        }

        var check = EvidenceCheck.Processes;
        if (singBoxController is not null && !cores.Any(c => c.Pid == singBoxController.ServerPid && c.Name.StartsWith("sing-box", StringComparison.OrdinalIgnoreCase)))
        {
            singBoxControllerProblem = "controller answered from a process that is not v2rayN's sing-box core";
            singBoxController = null;
        }

        var facts = new List<string>();
        var unknowns = new List<string>();
        if (gui is null)
        {
            unknowns.Add("v2rayN GUI not running; cores attributed by name only");
        }
        else if (gui.Path is null)
        {
            unknowns.Add("v2rayN path not readable; cores attributed by name only");
        }

        var settings = default(V2rayNSettings);
        if (guiDir is not null)
        {
            var (s, problem) = readSettings(guiDir);
            settings = s;
            if (problem is not null)
            {
                unknowns.Add(problem);
            }
            else if (s is not null)
            {
                check |= EvidenceCheck.ClientSettings;
            }
        }

        var xray = cores.Any(c => c.Name.Equals("xray", StringComparison.OrdinalIgnoreCase));
        var singBox = cores.Any(c => c.Name.StartsWith("sing-box", StringComparison.OrdinalIgnoreCase));
        facts.Add($"cores: {(cores.Count == 0 ? "none" : string.Join(", ", cores.Select(c => c.Name + (c.FileVersion is null ? "" : " " + c.FileVersion))))}");

        TunCombination combination;
        PathVerdict verdict;
        NetworkAdapterFact? tun = null;
        string? expectedAlias = null;

        if (cores.Count == 0)
        {
            combination = TunCombination.Unknown;
            verdict = PathVerdict.NotRunning;
            facts.Add("v2rayN runs but no core is running");
        }
        else if (settings is null)
        {
            combination = singBox && !xray ? TunCombination.SingBox : TunCombination.Unknown;
            verdict = PathVerdict.Unknown;
        }
        else if (!settings.EnableTun)
        {
            combination = TunCombination.None;
            verdict = PathVerdict.SystemProxyOnly;
            facts.Add("TUN disabled in v2rayN");
        }
        else
        {
            facts.Add($"TUN enabled; strictRoute={settings.StrictRoute}; legacyProtect={settings.EnableLegacyProtect}");
            if (singBox && !xray)
            {
                combination = TunCombination.SingBox;
                expectedAlias = SingBoxTunAlias;
            }
            else if (xray && singBox)
            {
                combination = TunCombination.XrayWithSingBoxTun;
                expectedAlias = SingBoxTunAlias;
            }
            else if (xray && settings.EnableLegacyProtect)
            {
                // v2rayN keeps the main core running when the front TUN core fails to start.
                combination = TunCombination.XrayWithSingBoxTun;
                expectedAlias = SingBoxTunAlias;
                facts.Add("Xray main core running but the sing-box TUN core is not: TUN is down while the local proxy still works");
            }
            else if (xray)
            {
                combination = TunCombination.XrayTun;
                expectedAlias = XrayTunAlias;
            }
            else
            {
                combination = TunCombination.Unknown;
            }

            if (expectedAlias is null)
            {
                verdict = PathVerdict.Unknown;
                unknowns.Add("running cores do not match a known TUN combination");
            }
            else
            {
                var matches = snapshot.Adapters.Where(a => a.Alias.Equals(expectedAlias, StringComparison.OrdinalIgnoreCase)).ToList();
                tun = matches.Count == 1 ? matches[0] : null;
                check |= EvidenceCheck.TunAdapter;
                var coreForTun = combination == TunCombination.XrayTun ? xray : singBox;
                verdict = coreForTun && tun is { Up: true } ? PathVerdict.TunUp : PathVerdict.TunExpectedButDown;
                facts.Add(matches.Count switch
                {
                    0 => $"adapter '{expectedAlias}' not present",
                    1 => $"adapter '{expectedAlias}' {(tun!.Up ? "up" : "down")} (index {tun.IfIndex})",
                    _ => $"adapter alias '{expectedAlias}' is ambiguous",
                });
            }
        }

        var proxyPorts = new List<ushort>();
        if (settings is not null)
        {
            var socks = settings.Inbounds.FirstOrDefault(i => i.Protocol.Equals("socks", StringComparison.OrdinalIgnoreCase));
            if (socks.LocalPort > 0)
            {
                proxyPorts.Add((ushort)socks.LocalPort);
                facts.Add($"configured mixed (socks/http) port {socks.LocalPort}");
            }
        }

        if (singBox)
        {
            if (singBoxController is null)
            {
                unknowns.Add($"sing-box controller not available ({singBoxControllerProblem ?? "not queried"}): its mode unknown");
            }
            else
            {
                check |= EvidenceCheck.Controller | (singBoxController.Mode is null ? 0 : EvidenceCheck.Mode)
                    | (singBoxController.GlobalSelection is SelectionOutcome.Proxied or SelectionOutcome.Direct ? EvidenceCheck.GlobalSelection : 0);
                facts.Add(ClashVergeRevClassifier.Describe(singBoxController));
                if (singBoxController.RoutesThroughProxy == false)
                {
                    verdict = PathVerdict.CoreDirect;
                }
                else if (singBoxController.RoutesThroughProxy is null)
                {
                    unknowns.Add("sing-box mode not reported or its global selection could not be followed");
                }
            }
        }

        if (xray)
        {
            unknowns.Add("Xray has no read-only controller: its routing (DIRECT rules) is not checked");
        }
        else if (singBoxController?.Rules is { } rules)
        {
            facts.Add(rules.Describe());
        }
        else if (verdict is PathVerdict.TunUp or PathVerdict.SystemProxyOnly)
        {
            unknowns.Add("whether a routing rule sends Claude's connections DIRECT is not checked (Protection:Path:RuleCheck is Off)");
        }

        return new ProxyObservation(ProxyClient.V2rayN, gui?.FileVersion, combination, verdict, cores, tun, facts, unknowns,
            "processes + adapters + guiNConfig.json (whitelisted fields)" + (singBoxController is null ? "" : " + sing-box controller (loopback)"), snapshot.TakenUtc)
        {
            Controller = singBoxController,
            Checked = check,
            ProxyPorts = proxyPorts,
        };
    }

    /// <summary>guiNConfig.json lives in the program folder, or under %LOCALAPPDATA%\v2rayN when that is not writable.</summary>
    public static (V2rayNSettings?, string?) ReadSettingsFor(string guiDir)
    {
        var candidates = new List<string> { guiDir + "\\guiConfigs\\guiNConfig.json" };
        var local = Environment.GetEnvironmentVariable("LOCALAPPDATA");
        if (!string.IsNullOrEmpty(local))
        {
            candidates.Add(Path.Combine(local, "v2rayN", "guiConfigs", "guiNConfig.json"));
        }

        var path = candidates.FirstOrDefault(File.Exists);
        if (path is null)
        {
            return (null, "guiNConfig.json not found (it may be under the user's %LOCALAPPDATA%, which the service cannot resolve)");
        }

        var s = V2rayNConfigReader.ReadFile(path, out var problem);
        return (s, problem);
    }

    private static bool IsCore(string name) =>
        name.Equals("xray", StringComparison.OrdinalIgnoreCase) || name.StartsWith("sing-box", StringComparison.OrdinalIgnoreCase);

}

/// <summary>Windows path helpers that behave the same on any host (unit tests run on Linux too).</summary>
internal static class WinPath
{
    public static string? Directory(string path)
    {
        var i = path.LastIndexOfAny(['\\', '/']);
        return i <= 0 ? null : path[..i];
    }

    public static bool IsUnder(string path, string dir)
    {
        var d = dir.Replace('/', '\\').TrimEnd('\\') + "\\";
        return path.Replace('/', '\\').StartsWith(d, StringComparison.OrdinalIgnoreCase);
    }
}
