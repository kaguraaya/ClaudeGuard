using System.Diagnostics;
using Serilog;

namespace ClaudeGuard.Tray.Services;

public sealed record CliInvocationResult(bool Launched, int ExitCode, string StdOut, string StdErr);

/// <summary>
/// The ONLY way the Tray app triggers a protection-affecting action: launching
/// ClaudeGuard.exe itself with a recovery/diagnostic CLI flag as a child
/// process. All actual DNS/firewall/IPv6 mutation logic lives in that executable
/// (the same guard services the Windows Service uses) - the Tray never implements
/// any of it directly, exactly as required. This class only shells out and reports
/// what happened.
/// </summary>
public static class GuardianCliInvoker
{
    /// <summary>
    /// Runs a CLI mode non-elevated, capturing stdout/stderr. Suitable for read-only
    /// operations that don't strictly require elevation to produce a useful result
    /// (the process itself still degrades gracefully and reports "not elevated" in
    /// its own checks if relevant).
    /// </summary>
    public static async Task<CliInvocationResult> RunAsync(string arguments, TimeSpan timeout)
    {
        var exePath = GuardianLocator.FindExecutablePath();
        if (exePath is null)
        {
            Log.Error("RunAsync('{Args}'): ClaudeGuard.exe could not be located", arguments);
            return new CliInvocationResult(false, -1, string.Empty, "ClaudeGuard.exe could not be located.");
        }

        Log.Information("Launching (non-elevated): {ExePath} {Args}", exePath, arguments);

        var psi = new ProcessStartInfo(exePath, arguments)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };

        try
        {
            using var process = new Process { StartInfo = psi };
            process.Start();

            var stdOutTask = process.StandardOutput.ReadToEndAsync();
            var stdErrTask = process.StandardError.ReadToEndAsync();

            using var cts = new CancellationTokenSource(timeout);
            try
            {
                await process.WaitForExitAsync(cts.Token);
            }
            catch (OperationCanceledException)
            {
                Log.Error("RunAsync('{Args}') timed out after {Timeout}s - killing process tree", arguments, timeout.TotalSeconds);
                try { process.Kill(entireProcessTree: true); } catch (Exception ex) { Log.Debug(ex, "Failed to kill timed-out process"); }
                return new CliInvocationResult(true, -1, string.Empty, $"Timed out after {timeout.TotalSeconds:0}s");
            }

            var stdOut = await stdOutTask;
            var stdErr = await stdErrTask;
            Log.Information("RunAsync('{Args}') exited with code {ExitCode}", arguments, process.ExitCode);
            if (!string.IsNullOrWhiteSpace(stdErr))
            {
                Log.Warning("RunAsync('{Args}') stderr: {StdErr}", arguments, stdErr);
            }

            return new CliInvocationResult(true, process.ExitCode, stdOut, stdErr);
        }
        catch (Exception ex)
        {
            Log.Error(ex, "RunAsync('{Args}') failed to launch or run", arguments);
            return new CliInvocationResult(false, -1, string.Empty, ex.Message);
        }
    }

    /// <summary>
    /// Runs a CLI mode elevated (UAC prompt via Verb=runas). Windows does not allow
    /// redirecting stdout/stderr for a ShellExecute-launched elevated process, so only
    /// the exit code is available here - callers that need structured output from an
    /// elevated run (e.g. diagnostics) read the corresponding file the CLI mode also
    /// writes (see Program.cs's --diagnostics handling).
    /// </summary>
    public static async Task<CliInvocationResult> RunElevatedAsync(string arguments, TimeSpan timeout)
    {
        var exePath = GuardianLocator.FindExecutablePath();
        if (exePath is null)
        {
            Log.Error("RunElevatedAsync('{Args}'): ClaudeGuard.exe could not be located", arguments);
            return new CliInvocationResult(false, -1, string.Empty, "ClaudeGuard.exe could not be located.");
        }

        Log.Information("Launching (elevated): {ExePath} {Args}", exePath, arguments);

        var psi = new ProcessStartInfo(exePath, arguments)
        {
            UseShellExecute = true,
            Verb = "runas",
            CreateNoWindow = true,
            WindowStyle = ProcessWindowStyle.Hidden
        };

        try
        {
            using var process = Process.Start(psi);
            if (process is null)
            {
                Log.Error("RunElevatedAsync('{Args}'): Process.Start returned null", arguments);
                return new CliInvocationResult(false, -1, string.Empty, "Failed to start the elevated process.");
            }

            using var cts = new CancellationTokenSource(timeout);
            try
            {
                await process.WaitForExitAsync(cts.Token);
            }
            catch (OperationCanceledException)
            {
                Log.Error("RunElevatedAsync('{Args}') timed out after {Timeout}s", arguments, timeout.TotalSeconds);
                return new CliInvocationResult(true, -1, string.Empty, $"Timed out after {timeout.TotalSeconds:0}s");
            }

            Log.Information("RunElevatedAsync('{Args}') exited with code {ExitCode}", arguments, process.ExitCode);
            return new CliInvocationResult(true, process.ExitCode, string.Empty, string.Empty);
        }
        catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            // ERROR_CANCELLED - user declined the UAC prompt.
            Log.Warning("RunElevatedAsync('{Args}'): UAC elevation prompt was cancelled by the user", arguments);
            return new CliInvocationResult(false, -1, string.Empty, "The UAC elevation prompt was cancelled by the user.");
        }
        catch (Exception ex)
        {
            Log.Error(ex, "RunElevatedAsync('{Args}') failed to launch or run", arguments);
            return new CliInvocationResult(false, -1, string.Empty, ex.Message);
        }
    }
}
