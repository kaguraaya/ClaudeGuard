using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using ClaudeGuard.Adapters;

namespace ClaudeGuard.Protection;

/// <summary>One parsed change: the user-settings key, its new value (null = back to appsettings.json) and what to tell the user first.</summary>
public sealed record SettingsChange(string Key, JsonNode? Value, string? Notice);

/// <summary>
/// <c>ClaudeGuard.exe --settings [show]</c> and
/// <c>--settings set key=value [key=value ...] [--yes]</c>: the settings the tray's settings
/// window changes, in one elevated call. Every value is checked before anything is written;
/// one bad value changes nothing. Changes that can cut Claude off, or that make ClaudeGuard
/// read something new, show their notice first and need "YES" (the tray shows the same
/// notices and then passes --yes).
/// </summary>
public static class SettingsCli
{
    public const string RequireTunNotice = """
        只允许 TUN / TUN only:
        TUN 关闭、失效或未被验证时，Claude 断网，不会回退到系统代理端口。
        If the TUN is off, fails or cannot be verified, Claude is cut off; it never falls back to the system proxy port.
        """;

    public const string RequireLocalProxyNotice = """
        只允许本机代理端口 / Local proxy port only:
        已验证的 TUN 不再放行 Claude；Claude 只能通过已验证的本机代理端口（系统代理）联网。
        A verified TUN no longer permits Claude; it may only use a verified local proxy port (system proxy).
        """;

    public const string ClientsNotice = """
        限定代理客户端 / Approved clients only:
        未选中的客户端即使路径已经验证也不放行 Claude。
        A client you did not tick never permits Claude, even with a verified path.
        """;

    public const string BlockInboundNotice = """
        阻断入站（D-026，可选） / Block inbound connections (optional):
        受保护的 Claude 程序只接受来自本机的连接，其他来源的入站连接一律拒绝。Claude Desktop / Claude Code
        在真实安装上会监听哪些端口尚未盘点（登录回调等本机回环连接不受影响）；若某功能需要外部主动连入，开启后会失效。
        Protected Claude programs accept connections from this machine only. Their listeners have not been
        inventoried on a real installation yet (loopback, e.g. sign-in callbacks, is unaffected); a feature that
        needs another host to connect in would stop working.
        """;

    public const string CustomCoreNotice = """
        用户指定核心 / User-specified core:
        ClaudeGuard 会只读地查询该核心自己的控制器（GET 版本、模式、TUN 与端口；开启规则检查时还有连接列表），
        并核验控制器确实属于该路径的程序。不会读取订阅、节点或密钥；需要密钥的控制器不受支持。
        ClaudeGuard queries this core's own controller read-only (version, mode, TUN and ports; the connection
        list too if the rule check is on) and verifies the controller belongs to that executable. It never reads
        subscriptions, nodes or secrets; a controller that needs a secret is not supported.
        """;

    public const string NetworksNotice = """
        批准网络（本机判断） / Approved networks (checked on this computer):
        只有本机网卡地址（或 TUN 的地址/网关）在你列出的网段内时才放行 Claude；离开这些网络时 Claude 断网。
        这只检查本机地址，无法证明公网出口；ClaudeGuard 不会为此发出任何外部请求，地址也不会写入日志。
        Claude is permitted only while this computer's adapter address (or the TUN's address or gateway) is in a
        network you listed; elsewhere Claude is cut off. It checks local addresses only and cannot prove the
        public exit; no external request is made for it and addresses are not logged.
        """;

    public static async Task<int> RunAsync(string[] args, TextReader input, TextWriter output, Func<ProtectionOptions> effective, Func<DateTime> now)
    {
        var i = Array.FindIndex(args, a => string.Equals(a, "--settings", StringComparison.OrdinalIgnoreCase));
        var rest = args.Skip(i + 1).ToList();
        var verb = rest.FirstOrDefault()?.ToLowerInvariant();
        if (verb is null or "show" or "--json")
        {
            var report = SettingsReport.From(effective(), UserSettings.Current());
            output.WriteLine(JsonSerializer.Serialize(report, new JsonSerializerOptions { WriteIndented = true }));
            return 0;
        }

        if (verb != "set")
        {
            output.WriteLine(Usage);
            return 2;
        }

        var yes = rest.Contains("--yes", StringComparer.OrdinalIgnoreCase);
        var assignments = rest.Skip(1).Where(a => !a.StartsWith("--", StringComparison.Ordinal)).ToList();
        var (changes, error) = Parse(assignments, effective().Path.CustomCore);
        if (error is not null)
        {
            output.WriteLine($"Not changed: {error}");
            output.WriteLine(Usage);
            return 2;
        }

        var notices = changes.Select(c => c.Notice).OfType<string>().Distinct().ToList();
        if (notices.Count > 0)
        {
            foreach (var n in notices)
            {
                output.WriteLine(n);
                output.WriteLine();
            }

            if (!yes)
            {
                output.Write("输入 YES 应用以上更改 / Type YES to apply: ");
                if (!string.Equals(input.ReadLine()?.Trim(), "YES", StringComparison.OrdinalIgnoreCase))
                {
                    output.WriteLine("未更改 / Not changed.");
                    return 1;
                }
            }
        }

        try
        {
            UserSettings.SetMany(changes.ToDictionary(c => c.Key, c => c.Value), now());
        }
        catch (UnauthorizedAccessException)
        {
            output.WriteLine("Access denied: run as Administrator.");
            return 5;
        }
        catch (IOException ex)
        {
            output.WriteLine($"Not changed: could not write user-settings.json ({ex.Message})");
            return 6;
        }

        foreach (var c in changes)
        {
            output.WriteLine($"{c.Key}: {(c.Value is null ? "back to appsettings.json" : c.Value.ToJsonString())}");
        }

        var applied = await Control.ControlCli.NudgeAsync().ConfigureAwait(false);
        output.WriteLine(applied
            ? "Saved. The running service applies it now (check with --control status)."
            : "Saved. The service is not reachable now; it applies the settings when it runs.");
        return 0;
    }

    public const string Usage = """
        Usage: ClaudeGuard.exe --settings [show]
               ClaudeGuard.exe --settings set key=value [key=value ...] [--yes]
          require=any|tun|localproxy|default
          clients=all|default|ClashVergeRev,V2rayN,Custom
          rule-check=off|warn|block|default
          block-inbound=on|off|default
          custom-core=off|default
          custom-core.name=TEXT  custom-core.executable=C:\path\core.exe
          custom-core.controller=pipe:NAME|127.0.0.1:PORT  custom-core.tun=ALIAS|  custom-core.ports=7890,7891|
          local-networks=192.168.1.0/24,fd00::/8|none|default
          tun-networks=198.18.0.0/16|none|default
          heartbeat=off|MINUTES (5-1440)|default
        "default" removes your choice (appsettings.json applies again).
        """;

    /// <summary>Parses and checks every assignment; any error = no change at all.</summary>
    public static (IReadOnlyList<SettingsChange> Changes, string? Error) Parse(IReadOnlyList<string> assignments, CustomCoreOptions currentCore)
    {
        if (assignments.Count == 0)
        {
            return ([], "nothing to set");
        }

        var changes = new Dictionary<string, SettingsChange>(StringComparer.Ordinal);
        CustomCoreOptions? core = null;
        var coreTouched = false;
        foreach (var a in assignments)
        {
            var eq = a.IndexOf('=');
            if (eq <= 0)
            {
                return ([], $"'{a}' is not key=value");
            }

            var key = a[..eq].Trim().ToLowerInvariant();
            var value = a[(eq + 1)..].Trim();
            var lower = value.ToLowerInvariant();
            switch (key)
            {
                case "require":
                    changes[UserSettings.RequireKey] = lower switch
                    {
                        "any" => new(UserSettings.RequireKey, "Any", null),
                        "tun" => new(UserSettings.RequireKey, "Tun", RequireTunNotice),
                        "localproxy" => new(UserSettings.RequireKey, "LocalProxy", RequireLocalProxyNotice),
                        "default" => new(UserSettings.RequireKey, null, null),
                        _ => null!,
                    };
                    if (changes[UserSettings.RequireKey] is null) return ([], "require must be any, tun, localproxy or default");
                    break;

                case "clients":
                    if (lower == "default")
                    {
                        changes[UserSettings.ClientsKey] = new(UserSettings.ClientsKey, null, null);
                        break;
                    }

                    if (lower is "all" or "")
                    {
                        changes[UserSettings.ClientsKey] = new(UserSettings.ClientsKey, new JsonArray(), null);
                        break;
                    }

                    var list = new JsonArray();
                    foreach (var part in value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                    {
                        var known = PathPolicy.KnownClients.FirstOrDefault(k => k.Equals(part, StringComparison.OrdinalIgnoreCase));
                        if (known is null) return ([], $"'{part}' is not a supported client ({string.Join(", ", PathPolicy.KnownClients)})");
                        if (!list.Any(n => n!.GetValue<string>() == known)) list.Add(known);
                    }

                    changes[UserSettings.ClientsKey] = new(UserSettings.ClientsKey, list, list.Count < PathPolicy.KnownClients.Length ? ClientsNotice : null);
                    break;

                case "rule-check":
                    changes[UserSettings.RuleCheckKey] = lower switch
                    {
                        "off" => new(UserSettings.RuleCheckKey, "Off", null),
                        "warn" => new(UserSettings.RuleCheckKey, "Warn", RuleCheckCli.RiskNotice),
                        "block" => new(UserSettings.RuleCheckKey, "Block", RuleCheckCli.RiskNotice),
                        "default" => new(UserSettings.RuleCheckKey, null, null),
                        _ => null!,
                    };
                    if (changes[UserSettings.RuleCheckKey] is null) return ([], "rule-check must be off, warn, block or default");
                    break;

                case "block-inbound":
                    changes[UserSettings.BlockInboundKey] = lower switch
                    {
                        "on" or "true" => new(UserSettings.BlockInboundKey, true, BlockInboundNotice),
                        "off" or "false" => new(UserSettings.BlockInboundKey, false, null),
                        "default" => new(UserSettings.BlockInboundKey, null, null),
                        _ => null!,
                    };
                    if (changes[UserSettings.BlockInboundKey] is null) return ([], "block-inbound must be on, off or default");
                    break;

                case "custom-core":
                    if (lower is not ("off" or "default")) return ([], "custom-core must be off or default (set its fields with custom-core.<field>=...)");
                    // off: an explicit empty core (also overrides one in appsettings.json); default: your choice removed.
                    changes[UserSettings.CustomCoreKey] = new(UserSettings.CustomCoreKey, lower == "off" ? JsonSerializer.SerializeToNode(new CustomCoreOptions(), CoreJson) : null, null);
                    core = null;
                    coreTouched = false;
                    break;

                case "custom-core.name":
                case "custom-core.executable":
                case "custom-core.controller":
                case "custom-core.tun":
                case "custom-core.ports":
                    core ??= Copy(currentCore);
                    coreTouched = true;
                    switch (key)
                    {
                        case "custom-core.name":
                            if (value.Length is 0 or > 40 || value.Any(char.IsControl)) return ([], "custom-core.name must be 1-40 printable characters");
                            core.Name = value;
                            break;
                        case "custom-core.executable": core.Executable = value; break;
                        case "custom-core.controller": core.Controller = value; break;
                        case "custom-core.tun": core.TunAdapter = value.Length == 0 ? null : value; break;
                        default:
                            var ports = new List<ushort>();
                            foreach (var part in value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                            {
                                if (!ushort.TryParse(part, out var port) || port == 0) return ([], $"'{part}' is not a port (1-65535)");
                                ports.Add(port);
                            }

                            core.ProxyPorts = [.. ports.Distinct()];
                            break;
                    }

                    break;

                case "heartbeat":
                    if (lower == "default")
                    {
                        changes[UserSettings.HeartbeatKey] = new(UserSettings.HeartbeatKey, null, null);
                    }
                    else if (lower is "off" or "0")
                    {
                        changes[UserSettings.HeartbeatKey] = new(UserSettings.HeartbeatKey, 0, null);
                    }
                    else if (int.TryParse(lower, System.Globalization.NumberStyles.None, null, out var heartbeat) && heartbeat is >= 5 and <= 1440)
                    {
                        changes[UserSettings.HeartbeatKey] = new(UserSettings.HeartbeatKey, heartbeat, null);
                    }
                    else
                    {
                        return ([], "heartbeat must be off, a number of minutes from 5 to 1440, or default");
                    }

                    break;

                case "local-networks":
                case "tun-networks":
                    var settingKey = key == "local-networks" ? UserSettings.LocalNetworksKey : UserSettings.TunNetworksKey;
                    if (lower == "default")
                    {
                        changes[settingKey] = new(settingKey, null, null);
                        break;
                    }

                    var networks = new JsonArray();
                    if (lower is not ("none" or ""))
                    {
                        var problems = new List<string>();
                        foreach (var n in NetworkScope.Parse(value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries), settingKey, problems))
                        {
                            if (!networks.Any(x => x!.GetValue<string>() == n.ToString())) networks.Add(n.ToString());
                        }

                        if (problems.Count > 0) return ([], problems[0]);
                        if (networks.Count > 32) return ([], $"{key}: at most 32 networks");
                    }

                    changes[settingKey] = new(settingKey, networks, networks.Count > 0 ? NetworksNotice : null);
                    break;

                default:
                    return ([], $"unknown setting '{key}'");
            }
        }

        if (coreTouched && core is not null)
        {
            if (core.TunAdapter is { Length: > 64 }) return ([], "custom-core.tun is too long");
            var (_, problem) = CustomCoreSpec.From(core);
            if (problem is not null) return ([], problem);
            changes[UserSettings.CustomCoreKey] = new(UserSettings.CustomCoreKey, JsonSerializer.SerializeToNode(core, CoreJson),
                string.IsNullOrWhiteSpace(core.Executable) ? null : CustomCoreNotice);
        }

        return ([.. changes.Values], null);
    }

    private static readonly JsonSerializerOptions CoreJson = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };

    private static CustomCoreOptions Copy(CustomCoreOptions c) => new()
    {
        Name = c.Name,
        Executable = c.Executable,
        Controller = c.Controller,
        TunAdapter = c.TunAdapter,
        ProxyPorts = [.. c.ProxyPorts],
    };

    /// <summary>
    /// Builds a Windows command line from arguments (CommandLineToArgvW rules): each
    /// argument is quoted when needed, backslashes before a quote are doubled.
    /// </summary>
    public static string JoinArguments(IEnumerable<string> args) => string.Join(' ', args.Select(Quote));

    public static string Quote(string arg)
    {
        if (arg.Length > 0 && !arg.Any(c => c is ' ' or '\t' or '"' or '\n'))
        {
            return arg;
        }

        var sb = new StringBuilder("\"");
        var backslashes = 0;
        foreach (var c in arg)
        {
            if (c == '\\')
            {
                backslashes++;
                continue;
            }

            if (c == '"')
            {
                sb.Append('\\', backslashes * 2 + 1).Append('"');
            }
            else
            {
                sb.Append('\\', backslashes).Append(c);
            }

            backslashes = 0;
        }

        return sb.Append('\\', backslashes * 2).Append('"').ToString();
    }
}
