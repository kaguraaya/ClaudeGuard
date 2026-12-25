using System.Diagnostics;
using System.ServiceProcess;
using Serilog;

namespace ClaudeGuard.Tray.Services;

/// <summary>
/// Thin wrapper around Windows's own service control (ServiceController for
/// read-only status queries, `sc.exe` shelled elevated for start/stop/restart). This
/// is service *management*, not protection logic - it never decides whether the VPN
/// is healthy or whether to lock anything down, it only starts/stops the process that
/// does.
/// </summary>
public static class ServiceControlHelper
{
    private const string ServiceName = "ClaudeGuard";

    public static ServiceControllerStatus? GetStatus()
    {
        try
        {
            using var controller = new ServiceController(ServiceName);
            return controller.Status;
        }
        catch (Exception ex)
        {
            Log.Debug(ex, "GetStatus: service not installed or inaccessible");
            return null; // not installed, or inaccessible
        }
    }

    public static bool IsInstalled()
    {
        try
        {
            using var controller = new ServiceController(ServiceName);
            _ = controller.Status;
            return true;
        }
        catch (Exception ex)
        {
            Log.Debug(ex, "IsInstalled check failed");
            return false;
        }
    }

    public static async Task<bool> RestartAsync()
    {
        return await RunElevatedScScriptAsync("stop", "start");
    }

    public static async Task<bool> StartAsync()
    {
        return await RunElevatedScScriptAsync("start");
    }

    public static async Task<bool> StopAsync()
    {
        return await RunElevatedScScriptAsync("stop");
    }

    private static async Task<bool> RunElevatedScScriptAsync(params string[] scVerbs)
    {
        // A single elevated PowerShell invocation issuing the requested sc.exe verbs
        // in sequence, so only one UAC prompt is shown for e.g. a restart (stop+start).
        var commands = string.Join("; ", scVerbs.Select(v => $"sc.exe {v} {ServiceName}; Start-Sleep -Seconds 2"));
        var psi = new ProcessStartInfo("powershell.exe", $"-NoProfile -NonInteractive -Command \"{commands}\"")
        {
            UseShellExecute = true,
            Verb = "runas",
            WindowStyle = ProcessWindowStyle.Hidden
        };

        Log.Information("Launching elevated sc.exe sequence: {Verbs}", string.Join(",", scVerbs));

        try
        {
            using var process = Process.Start(psi);
            if (process is null)
            {
                Log.Error("Process.Start returned null for elevated sc.exe sequence: {Verbs}", string.Join(",", scVerbs));
                return false;
            }

            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            try
            {
                await process.WaitForExitAsync(cts.Token);
            }
            catch (OperationCanceledException)
            {
                Log.Error("Elevated sc.exe sequence timed out after 30s: {Verbs}", string.Join(",", scVerbs));
                return false;
            }

            Log.Information("Elevated sc.exe sequence {Verbs} exited with code {ExitCode}", string.Join(",", scVerbs), process.ExitCode);
            return process.ExitCode == 0;
        }
        catch (System.ComponentModel.Win32Exception ex)
        {
            // Typically Win32 error 1223 (ERROR_CANCELLED) - user declined the UAC prompt.
            Log.Warning(ex, "Elevated sc.exe sequence {Verbs} could not be launched (UAC declined or launch failed)", string.Join(",", scVerbs));
            return false;
        }
    }
}
