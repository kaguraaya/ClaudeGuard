using ClaudeGuard.Interop;
using Microsoft.Extensions.Logging;

namespace ClaudeGuard.Services;

public sealed class BackupBundleService : IBackupBundleService
{
    private readonly ILogger<BackupBundleService> _logger;
    private readonly string _backupsRoot;

    public BackupBundleService(ILogger<BackupBundleService> logger)
    {
        _logger = logger;
        var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        _backupsRoot = Path.Combine(programData, "ClaudeGuard", "Backups");
        Directory.CreateDirectory(_backupsRoot);
    }

    public async Task<string> CreateSnapshotAsync(CancellationToken cancellationToken)
    {
        var timestamp = DateTime.UtcNow; // caller-provided clock in tests; fine to use directly here (not inside a Workflow script)
        var snapshotDir = Path.Combine(_backupsRoot, timestamp.ToString("yyyyMMdd-HHmmss'Z'"));
        Directory.CreateDirectory(snapshotDir);

        var exports = new (string File, string Script)[]
        {
            ("dns.json", "Get-DnsClientServerAddress | ConvertTo-Json -Depth 4"),
            ("ipv6.json", "Get-NetAdapterBinding -ComponentID ms_tcpip6 | Select-Object Name,Enabled | ConvertTo-Json -Depth 4"),
            ("firewall-rules.json", "Get-NetFirewallRule -DisplayName 'ClaudeGuard_*' -ErrorAction SilentlyContinue | Select-Object DisplayName,Enabled,Direction,Action | ConvertTo-Json -Depth 4"),
            ("firewall-profiles.json", "Get-NetFirewallProfile | Select-Object Name,DefaultOutboundAction,DefaultInboundAction | ConvertTo-Json -Depth 4"),
            ("adapters.json", "Get-NetIPConfiguration -Detailed | ConvertTo-Json -Depth 6"),
            ("routes.json", "Get-NetRoute | Select-Object ifIndex,DestinationPrefix,NextHop,RouteMetric | ConvertTo-Json -Depth 4")
        };

        foreach (var (file, script) in exports)
        {
            try
            {
                var result = await ProcessRunner.RunAsync("powershell.exe", ProcessRunner.BuildPowerShellArgs(script), cancellationToken);
                await File.WriteAllTextAsync(Path.Combine(snapshotDir, file), result.StdOut, cancellationToken);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to capture {File} for backup snapshot {SnapshotDir}", file, snapshotDir);
            }
        }

        _logger.LogInformation("Created backup snapshot at {SnapshotDir}", snapshotDir);
        return snapshotDir;
    }

    public IReadOnlyList<BackupSnapshotInfo> ListSnapshots()
    {
        if (!Directory.Exists(_backupsRoot))
        {
            return Array.Empty<BackupSnapshotInfo>();
        }

        return Directory.GetDirectories(_backupsRoot)
            .Select(d => new BackupSnapshotInfo(d, Directory.GetCreationTimeUtc(d)))
            .OrderByDescending(s => s.CreatedUtc)
            .ToList();
    }

    public async Task RestoreSnapshotAsync(string snapshotPath, CancellationToken cancellationToken)
    {
        if (!Directory.Exists(snapshotPath))
        {
            throw new DirectoryNotFoundException($"Backup snapshot not found: {snapshotPath}");
        }

        _logger.LogWarning("Restoring from backup snapshot {SnapshotPath}", snapshotPath);

        // Firewall: always safe to fully clear ClaudeGuard's own rules and put
        // every profile's DefaultOutboundAction back to NotConfigured (the Windows
        // default) regardless of what the snapshot recorded, since NotConfigured is
        // the universally-safe "just let traffic flow normally" state.
        var clearScript =
            "Get-NetFirewallRule -DisplayName 'ClaudeGuard_*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue; " +
            "Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultOutboundAction NotConfigured";
        await ProcessRunner.RunAsync("powershell.exe", ProcessRunner.BuildPowerShellArgs(clearScript), cancellationToken);

        // DNS: reset every adapter back to DHCP-assigned DNS - the universally-safe
        // default for a recovery tool (an administrator who had custom static DNS can
        // reapply it manually; guessing wrong from a snapshot risks re-creating a
        // leak, which a recovery tool must never do).
        var dnsResetScript = "Get-NetAdapter | ForEach-Object { Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ResetServerAddresses -ErrorAction SilentlyContinue }";
        await ProcessRunner.RunAsync("powershell.exe", ProcessRunner.BuildPowerShellArgs(dnsResetScript), cancellationToken);

        // IPv6: re-enable on every adapter (the safe default - re-disabling based on a
        // possibly-stale snapshot risks reintroducing exactly the "adapter left in an
        // unknown state" problem this restore is meant to fix).
        var ipv6ResetScript = "Get-NetAdapter | ForEach-Object { Enable-NetAdapterBinding -Name $_.Name -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue }";
        await ProcessRunner.RunAsync("powershell.exe", ProcessRunner.BuildPowerShellArgs(ipv6ResetScript), cancellationToken);

        await ProcessRunner.RunAsync("ipconfig", "/flushdns", cancellationToken);

        _logger.LogInformation("Backup snapshot restore complete: firewall cleared, DNS reset to DHCP, IPv6 re-enabled on all adapters. " +
            "Route table entries in the snapshot were NOT replayed (see IBackupBundleService remarks).");
    }
}
