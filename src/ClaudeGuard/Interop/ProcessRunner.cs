using System.Diagnostics;

namespace ClaudeGuard.Interop;

internal static class ProcessRunner
{
    public sealed record Result(int ExitCode, string StdOut, string StdErr);

    /// <summary>
    /// Escapes a value for embedding inside a PowerShell single-quoted string literal
    /// ('...'). PowerShell single-quoted strings are fully literal (no variable/subexpression
    /// expansion), so the only special case is doubling an embedded single quote.
    /// </summary>
    public static string PowerShellSingleQuoteEscape(string value) => value.Replace("'", "''");

    public static string BuildPowerShellArgs(string script) =>
        $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"{script.Replace("\"", "\\\"")}\"";

    public static async Task<Result> RunAsync(string fileName, string arguments, CancellationToken cancellationToken, int timeoutMs = 15000)
    {
        var psi = new ProcessStartInfo
        {
            FileName = fileName,
            Arguments = arguments,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
            WindowStyle = ProcessWindowStyle.Hidden
        };

        using var process = new Process { StartInfo = psi };
        process.Start();

        var stdOutTask = process.StandardOutput.ReadToEndAsync(cancellationToken);
        var stdErrTask = process.StandardError.ReadToEndAsync(cancellationToken);

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(timeoutMs);

        try
        {
            await process.WaitForExitAsync(cts.Token);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            TryKill(process);
            return new Result(-1, string.Empty, $"'{fileName} {arguments}' timed out after {timeoutMs}ms");
        }

        var stdOut = await stdOutTask;
        var stdErr = await stdErrTask;
        return new Result(process.ExitCode, stdOut, stdErr);
    }

    private static void TryKill(Process process)
    {
        try
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
            }
        }
        catch
        {
            // best effort
        }
    }
}
