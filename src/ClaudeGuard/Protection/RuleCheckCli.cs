using ClaudeGuard.Adapters;

namespace ClaudeGuard.Protection;

/// <summary>
/// <c>ClaudeGuard.exe --rule-check [status|off|warn|block|retry] [--yes]</c>. Turning the check
/// on shows what it reads, what it cannot do and what it costs, and needs an explicit "yes".
/// The tray (v0.3) will show the same <see cref="RiskNotice"/> before its switch.
/// </summary>
public static class RuleCheckCli
{
    public const string RiskNotice = """
        ============================================================================
        规则级直连检查（可选，默认关闭） / Rule-level DIRECT check (optional, off by default)
        ============================================================================
        开启前请了解：

        1. 读取范围：ClaudeGuard 会通过代理核心的本地控制接口（与现在已在使用的是同一个：
           Clash Verge Rev 的命名管道 / v2rayN sing-box 的本机端口）读取“当前连接列表”。
           这份列表包含本机所有程序的连接（含域名和目标地址）。ClaudeGuard 只在内存里逐条
           查看受保护程序（Claude）的连接，只取进程路径、本地端口和承载它的出站类型；其他
           程序的连接以及所有域名、目标地址都不解析、不保存、不写日志，读完立即清零。
           Block 模式发现直连后，还会读取规则列表并只计算一个哈希（不保存规则内容），用来
           判断你是否已经改了规则。不会读取订阅、节点配置或控制器密钥。

        2. 只能事后发现：它看的是已经建立的连接。第一条被规则直连的 Claude 连接在被发现之前
           已经发出（最多一个检查周期，默认 5 秒）。它是补充检查，不能代替正确的代理规则。

        3. 可能误断网（Block 模式）：如果你有意让 Claude 的某些连接直连，Claude 会被断网，
           直到规则改变、代理核心重启，或执行 ClaudeGuard.exe --rule-check retry。
           Warn 模式只提示、不断网。

        4. 支持范围：Clash Verge Rev（Mihomo 核心）、v2rayN 的 sing-box 核心。v2rayN 的
           Xray 核心没有控制接口，无法检查（状态里会写明）。控制接口设了密码时也无法检查，
           ClaudeGuard 不会去读密码。

        5. 占用：每个检查周期多一次本机请求；本机连接很多时 CPU 和内存会略有增加
           （实测数据见 README “Rule check”）。

        In short: reads the proxy core's live connection list through the controller
        ClaudeGuard already uses; looks only at Claude's connections (process path, local
        port, carrying outbound type); never keeps hosts, destinations, rules, nodes or
        secrets. Detects after the fact (the first DIRECT connection has already left).
        Block mode can cut Claude off until the rules change, the core restarts, or
        '--rule-check retry'. Xray (v2rayN) cannot be checked.
        ============================================================================
        """;

    public static int Run(string[] args, TextReader input, TextWriter output, Func<DateTime> now)
    {
        var i = Array.FindIndex(args, a => string.Equals(a, "--rule-check", StringComparison.OrdinalIgnoreCase));
        var verb = i >= 0 && i + 1 < args.Length && !args[i + 1].StartsWith("--", StringComparison.Ordinal) ? args[i + 1].ToLowerInvariant() : "status";
        var yes = args.Contains("--yes", StringComparer.OrdinalIgnoreCase);

        switch (verb)
        {
            case "status":
            {
                var user = UserSettings.RuleCheck(out var problem);
                output.WriteLine($"Rule check: {(user is null ? "Off (default; appsettings.json Protection:Path:RuleCheck applies)" : RuleCheckModes.Parse(user).ToString())}");
                if (problem is not null) output.WriteLine(problem);
                output.WriteLine("Change with: ClaudeGuard.exe --rule-check off | warn | block | retry");
                return 0;
            }

            case "off":
                return Write(RuleCheckMode.Off, output, now);

            case "warn":
            case "block":
            {
                var mode = verb == "warn" ? RuleCheckMode.Warn : RuleCheckMode.Block;
                output.WriteLine(RiskNotice);
                if (!yes)
                {
                    output.Write($"输入 YES 开启 {mode} 模式 / Type YES to turn on {mode}: ");
                    var answer = input.ReadLine();
                    if (!string.Equals(answer?.Trim(), "YES", StringComparison.OrdinalIgnoreCase))
                    {
                        output.WriteLine("未更改 / Not changed.");
                        return 1;
                    }
                }

                return Write(mode, output, now);
            }

            case "retry":
                try
                {
                    RuleCheckRetry.Request();
                    output.WriteLine("Retry requested: a Block-mode rule-check block is released at the next check (and set again if the rules still send Claude DIRECT).");
                    return 0;
                }
                catch (UnauthorizedAccessException)
                {
                    output.WriteLine("Access denied: run as Administrator.");
                    return 5;
                }

            default:
                output.WriteLine("Usage: ClaudeGuard.exe --rule-check [status|off|warn|block|retry] [--yes]");
                return 2;
        }
    }

    private static int Write(RuleCheckMode mode, TextWriter output, Func<DateTime> now)
    {
        try
        {
            UserSettings.Set(UserSettings.RuleCheckKey, mode.ToString(), now());
            output.WriteLine($"Rule check set to {mode}. The running service applies it at its next check (within seconds); no restart needed.");
            return 0;
        }
        catch (UnauthorizedAccessException)
        {
            output.WriteLine("Access denied: run as Administrator.");
            return 5;
        }
    }
}
