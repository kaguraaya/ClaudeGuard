using System.Diagnostics;
using System.ServiceProcess;
using Microsoft.Extensions.Logging;

namespace ClaudeGuard.Services;

public sealed class PanicResetService : IPanicResetService
{
    private readonly IDnsGuardService _dnsGuardService;
    private readonly IIPv6GuardService _ipv6GuardService;
    private readonly IFirewallGuardService _firewallGuardService;
    private readonly ILogger<PanicResetService> _logger;

    public PanicResetService(
        IDnsGuardService dnsGuardService,
        IIPv6GuardService ipv6GuardService,
        IFirewallGuardService firewallGuardService,
        ILogger<PanicResetService> logger)
    {
        _dnsGuardService = dnsGuardService;
        _ipv6GuardService = ipv6GuardService;
        _firewallGuardService = firewallGuardService;
        _logger = logger;
    }

    public async Task<PanicResetResult> RunAsync(CancellationToken cancellationToken)
    {
        var steps = new List<string>();
        bool success = true;

        try
        {
            await _dnsGuardService.RestoreAsync(null, cancellationToken);
            steps.Add("DNS configuration restored");
        }
        catch (Exception ex)
        {
            success = false;
            steps.Add($"DNS restore FAILED: {ex.Message}");
            _logger.LogError(ex, "Panic reset: DNS restore failed");
        }

        try
        {
            await _ipv6GuardService.RestoreAsync(cancellationToken);
            steps.Add("IPv6 bindings restored");
        }
        catch (Exception ex)
        {
            success = false;
            steps.Add($"IPv6 restore FAILED: {ex.Message}");
            _logger.LogError(ex, "Panic reset: IPv6 restore failed");
        }

        try
        {
            await _firewallGuardService.RemoveAllRulesAsync(cancellationToken);
            steps.Add("Firewall rules removed and profile defaults restored");
        }
        catch (Exception ex)
        {
            success = false;
            steps.Add($"Firewall restore FAILED: {ex.Message}");
            _logger.LogError(ex, "Panic reset: firewall restore failed");
        }

        try
        {
            DeleteStaleRuntimeState();
            steps.Add("Stale runtime state cleared");
        }
        catch (Exception ex)
        {
            steps.Add($"Could not clear all stale runtime state (non-critical): {ex.Message}");
            _logger.LogWarning(ex, "Panic reset: could not clear stale runtime state");
        }

        try
        {
            FlushDnsCache();
            steps.Add("DNS cache flushed");
        }
        catch (Exception ex)
        {
            steps.Add($"DNS flush failed (non-critical): {ex.Message}");
            _logger.LogWarning(ex, "Panic reset: DNS flush failed");
        }

        try
        {
            await RestartDnsClientServiceAsync(cancellationToken);
            steps.Add("Windows DNS Client service restarted");
        }
        catch (Exception ex)
        {
            steps.Add($"Could not restart the DNS Client service (non-critical): {ex.Message}");
            _logger.LogWarning(ex, "Panic reset: could not restart DNS Client service");
        }

        _logger.LogWarning("Panic reset completed. Success={Success}. Steps: {Steps}", success, string.Join(" | ", steps));

        return new PanicResetResult(success, steps);
    }

    /// <summary>
    /// Deletes cached path lists (rediscovered fresh the next time the relevant
    /// process runs) and any leftover lock marker files. Deliberately does NOT touch
    /// dns-backup.json / ipv6-backup.json / firewall-backup.json here - those are
    /// already correctly cleared by the RestoreAsync/RemoveAllRulesAsync calls above
    /// as part of their own normal restore logic.
    /// </summary>
    private static void DeleteStaleRuntimeState()
    {
        var stateDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ClaudeGuard");
        foreach (var file in new[] { "known-process-paths.json", "known-vpn-client-paths.json" })
        {
            var path = Path.Combine(stateDir, file);
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
    }

    private static void FlushDnsCache()
    {
        var psi = new ProcessStartInfo("ipconfig", "/flushdns")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        using var process = Process.Start(psi);
        process?.WaitForExit(5000);
    }

    /// <summary>
    /// Restarting the Windows DNS Client (Dnscache) service clears any resolver-level
    /// state beyond a plain cache flush. This is the extent of "restart networking if
    /// necessary" implemented here - actual network adapters are never disabled/
    /// re-enabled or reset, since that risks cutting off connectivity entirely, which
    /// would be the opposite of what an emergency recovery tool should ever do. No
    /// reboot is performed or required.
    /// </summary>
    private static async Task RestartDnsClientServiceAsync(CancellationToken cancellationToken)
    {
        using var controller = new ServiceController("Dnscache");
        if (controller.Status != ServiceControllerStatus.Running)
        {
            return;
        }

        await Task.Run(() =>
        {
            controller.Stop();
            controller.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(10));
            controller.Start();
            controller.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(10));
        }, cancellationToken);
    }
}
