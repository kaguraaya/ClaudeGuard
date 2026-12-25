using System.Text.Json.Nodes;

namespace ClaudeGuard.Apps;

/// <summary><c>--emergency-exit [--force] [--yes]</c>: block Claude, then close it (see <see cref="EmergencyExit"/>).</summary>
public static class EmergencyExitCli
{
    public const string Notice = """
        紧急退出 / Emergency exit:
        1. 先阻断：服务立即撤销 Claude 的全部放行，确认后才关闭任何进程。阻断一直保持，直到你解除（托盘或 --control release）。
           Block first: the service revokes every permit for Claude; nothing is closed before that is confirmed. The block stays until you release it (tray, or --control release).
        2. 只关闭受保护的 Claude 程序（按完整路径），先请求窗口关闭；--force 才强制结束剩下的进程，未保存的内容会丢失。
           Only the protected Claude executables (by full path) are closed, by asking their windows first; --force ends what is left, losing unsaved work.
        3. 不结束进程树：Claude 启动的命令继续运行。之后不会自动启动 Claude。
           No process tree is ended: commands Claude started keep running. Claude is not started again.
        """;

    public static async Task<int> RunAsync(string[] args, TextReader input, TextWriter output, EmergencyExit exit)
    {
        var force = args.Contains("--force", StringComparer.OrdinalIgnoreCase);
        output.WriteLine(Notice);
        if (!args.Contains("--yes", StringComparer.OrdinalIgnoreCase))
        {
            output.Write("Type YES to continue: ");
            if (!string.Equals(input.ReadLine()?.Trim(), "YES", StringComparison.Ordinal))
            {
                output.WriteLine("Not done: nothing was changed.");
                return 1;
            }
        }

        var block = await exit.BlockAsync(TimeSpan.FromSeconds(10)).ConfigureAwait(false);
        if (!block.Confirmed)
        {
            output.WriteLine($"Not done: {block.Problem}");
            return 4;
        }

        output.WriteLine("Blocked: the service holds Claude with no permit.");
        var result = await exit.CloseAsync(block.ProtectedPaths, force, TimeSpan.FromSeconds(10)).ConfigureAwait(false);
        foreach (var p in result.Closed) output.WriteLine($"closed: {EmergencyExit.FileName(p.Path)} (pid {p.Pid})");
        foreach (var p in result.Forced) output.WriteLine($"ended (forced): {EmergencyExit.FileName(p.Path)} (pid {p.Pid})");
        foreach (var f in result.Failures) output.WriteLine($"could not end: {f}");
        foreach (var p in result.Remaining)
        {
            output.WriteLine($"still running: {EmergencyExit.FileName(p.Path)} (pid {p.Pid}){(p.HasWindow ? "" : " - no window to close (e.g. the Claude Code CLI)")}; it is blocked; --force ends it");
        }

        if (result.Unreadable > 0)
        {
            output.WriteLine($"{result.Unreadable} same-named process(es) of another user or elevated could not be checked and were not touched; they are blocked like every protected app.");
        }

        if (result.Closed.Count + result.Forced.Count + result.Remaining.Count == 0)
        {
            output.WriteLine("No protected Claude process was running.");
        }

        return result.Remaining.Count == 0 && result.Failures.Count == 0 ? 0 : 7;
    }

    public static EmergencyExit Default() => new(
        request => Control.ControlClient.SendAsync(request, timeout: TimeSpan.FromSeconds(3)),
        new ClaudeProcessActions(),
        Task.Delay);
}
