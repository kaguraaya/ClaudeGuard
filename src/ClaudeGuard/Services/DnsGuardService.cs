using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Text.Json;
using ClaudeGuard.Interop;
using ClaudeGuard.Models;
using ClaudeGuard.Options;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace ClaudeGuard.Services;

public sealed class DnsGuardService : IDnsGuardService, IDisposable
{
    private readonly DnsGuardOptions _dnsOptions;
    private readonly IVpnDetectionService _vpnDetectionService;
    private readonly ILogger<DnsGuardService> _logger;
    private readonly string _backupFilePath;
    private readonly SemaphoreSlim _lock = new(1, 1);

    public DnsGuardService(IOptionsMonitor<DnsGuardOptions> dnsOptions, IVpnDetectionService vpnDetectionService, ILogger<DnsGuardService> logger)
    {
        _dnsOptions = dnsOptions.CurrentValue;
        _vpnDetectionService = vpnDetectionService;
        _logger = logger;
        _backupFilePath = Environment.ExpandEnvironmentVariables(_dnsOptions.BackupFilePath);
    }

    public async Task LockdownAsync(NetworkInterface? vpnAdapter, CancellationToken cancellationToken)
    {
        await _lock.WaitAsync(cancellationToken);
        try
        {
            var state = LoadBackup();
            var nonVpnAdapters = _vpnDetectionService.GetNonVpnAdapters(vpnAdapter);

            var freshBackup = new List<AdapterDnsBackup>(state.Adapters);

            // Only adapters not already backed up/locked down need any work - this is
            // what keeps repeated (e.g. watchdog-triggered) calls a no-op. Each new
            // adapter's netsh calls are independent, so run them concurrently rather
            // than one-at-a-time - with a dozen+ real adapters, sequential netsh
            // shell-outs left a multi-second window where later adapters in the list
            // were still unprotected.
            var newAdapters = nonVpnAdapters
                .Where(a => state.Adapters.All(b => b.InterfaceId != a.Id))
                .Where(a =>
                {
                    if (IsSafeAdapterName(a.Name))
                    {
                        return true;
                    }

                    _logger.LogError("Refusing to touch DNS on adapter with suspicious name: {Name}", a.Name);
                    return false;
                })
                .ToList();

            if (newAdapters.Count > 0)
            {
                var results = await Task.WhenAll(newAdapters.Select(async adapter =>
                {
                    var backup = await CaptureCurrentDnsAsync(adapter, cancellationToken);
                    await SetKillSwitchDnsAsync(adapter, cancellationToken);
                    return backup;
                }));

                freshBackup.AddRange(results);
            }

            state.Adapters = freshBackup;
            state.LockedDown = true;
            SaveBackup(state);

            if (newAdapters.Count > 0)
            {
                FlushDnsCache();
                _logger.LogWarning("DNS kill switch engaged on {Count} non-VPN adapter(s)", newAdapters.Count);
            }
        }
        finally
        {
            _lock.Release();
        }
    }

    public async Task RestoreAsync(NetworkInterface? vpnAdapter, CancellationToken cancellationToken)
    {
        await _lock.WaitAsync(cancellationToken);
        try
        {
            var state = LoadBackup();
            if (!state.LockedDown || state.Adapters.Count == 0)
            {
                return;
            }

            var currentAdapters = NetworkInterface.GetAllNetworkInterfaces();
            var currentAdaptersById = currentAdapters.ToDictionary(a => a.Id, a => a);

            var restoreTargets = new List<(NetworkInterface Adapter, AdapterDnsBackup Backup)>();
            foreach (var backup in state.Adapters)
            {
                var adapter = ResolveAdapter(backup.InterfaceId, backup.InterfaceName, backup.InterfaceIndex, currentAdaptersById, currentAdapters);
                if (adapter is null)
                {
                    _logger.LogWarning("Cannot restore DNS for adapter {Name} - no longer present (matched neither GUID, alias, nor interface index)", backup.InterfaceName);
                    continue;
                }

                restoreTargets.Add((adapter, backup));
            }

            // Independent per adapter - restore concurrently rather than serially.
            await Task.WhenAll(restoreTargets.Select(t => RestoreAdapterDnsAsync(t.Adapter, t.Backup, cancellationToken)));

            state.LockedDown = false;
            state.Adapters.Clear();
            SaveBackup(state);

            FlushDnsCache();
            _logger.LogInformation("DNS configuration restored on all non-VPN adapters");
        }
        finally
        {
            _lock.Release();
        }
    }

    public void FlushDnsCache()
    {
        try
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
            _logger.LogInformation("DNS cache flushed (ipconfig /flushdns)");
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to flush DNS cache");
        }
    }

    public void Dispose() => _lock.Dispose();

    /// <summary>
    /// Adapter friendly names come from the OS, but they are still embedded directly
    /// into a netsh command-line argument string, so reject anything containing a
    /// quote character that could otherwise break out of the quoted argument and
    /// inject additional netsh switches. Legitimate Windows adapter names cannot
    /// contain '"' anyway, so this never rejects a real adapter.
    /// </summary>
    private static bool IsSafeAdapterName(string name) => !string.IsNullOrWhiteSpace(name) && !name.Contains('"');

    /// <summary>
    /// Re-resolves a backed-up adapter against the CURRENT (freshly re-enumerated,
    /// never cached) adapter list using three independent identifiers in order: GUID
    /// (stable across renames), friendly alias, then IPv4/IPv6 interface index. Any
    /// one of the three surviving is enough to find the adapter again after a rename
    /// or other network change.
    /// </summary>
    private static NetworkInterface? ResolveAdapter(
        string interfaceId,
        string interfaceName,
        int interfaceIndex,
        Dictionary<string, NetworkInterface> currentAdaptersById,
        NetworkInterface[] currentAdapters)
    {
        if (currentAdaptersById.TryGetValue(interfaceId, out var byGuid))
        {
            return byGuid;
        }

        var byName = currentAdapters.FirstOrDefault(a => a.Name == interfaceName);
        if (byName is not null)
        {
            return byName;
        }

        if (interfaceIndex >= 0)
        {
            return currentAdapters.FirstOrDefault(a => TryGetInterfaceIndex(a.GetIPProperties()) == interfaceIndex);
        }

        return null;
    }

    private async Task<AdapterDnsBackup> CaptureCurrentDnsAsync(NetworkInterface adapter, CancellationToken cancellationToken)
    {
        var ipProps = adapter.GetIPProperties();
        var currentServers = ipProps.DnsAddresses.Select(a => a.ToString()).ToList();

        bool wasDhcp = await IsDhcpAssignedDnsAsync(adapter, cancellationToken);

        return new AdapterDnsBackup
        {
            InterfaceId = adapter.Id,
            InterfaceName = adapter.Name,
            InterfaceIndex = TryGetInterfaceIndex(ipProps),
            WasDhcp = wasDhcp,
            DnsServers = currentServers
        };
    }

    private static int TryGetInterfaceIndex(IPInterfaceProperties ipProps)
    {
        try
        {
            return ipProps.GetIPv4Properties().Index;
        }
        catch (NetworkInformationException)
        {
            try
            {
                return ipProps.GetIPv6Properties().Index;
            }
            catch (NetworkInformationException)
            {
                return -1;
            }
        }
    }

    private static async Task<bool> IsDhcpAssignedDnsAsync(NetworkInterface adapter, CancellationToken cancellationToken)
    {
        var result = await ProcessRunner.RunAsync("netsh", $"interface ipv4 show dnsservers name=\"{adapter.Name}\"", cancellationToken);
        return result.StdOut.Contains("DHCP", StringComparison.OrdinalIgnoreCase);
    }

    private async Task SetKillSwitchDnsAsync(NetworkInterface adapter, CancellationToken cancellationToken)
    {
        var servers = _dnsOptions.KillSwitchDns;
        if (servers.Count == 0)
        {
            servers = new List<string> { "127.0.0.1" };
        }

        var first = servers[0];
        var setResult = await ProcessRunner.RunAsync(
            "netsh",
            $"interface ipv4 set dnsservers name=\"{adapter.Name}\" source=static address={first} register=none validate=no",
            cancellationToken);

        if (setResult.ExitCode != 0)
        {
            _logger.LogWarning("Failed to set kill-switch DNS on {Adapter}: {Error}", adapter.Name, setResult.StdErr);
        }

        for (int i = 1; i < servers.Count; i++)
        {
            await ProcessRunner.RunAsync(
                "netsh",
                $"interface ipv4 add dnsservers name=\"{adapter.Name}\" address={servers[i]} index={i + 1} validate=no",
                cancellationToken);
        }
    }

    private async Task RestoreAdapterDnsAsync(NetworkInterface adapter, AdapterDnsBackup backup, CancellationToken cancellationToken)
    {
        if (backup.WasDhcp)
        {
            await ProcessRunner.RunAsync("netsh", $"interface ipv4 set dnsservers name=\"{adapter.Name}\" source=dhcp", cancellationToken);
            return;
        }

        if (backup.DnsServers.Count == 0)
        {
            await ProcessRunner.RunAsync("netsh", $"interface ipv4 set dnsservers name=\"{adapter.Name}\" source=dhcp", cancellationToken);
            return;
        }

        await ProcessRunner.RunAsync(
            "netsh",
            $"interface ipv4 set dnsservers name=\"{adapter.Name}\" source=static address={backup.DnsServers[0]} register=none validate=no",
            cancellationToken);

        for (int i = 1; i < backup.DnsServers.Count; i++)
        {
            await ProcessRunner.RunAsync(
                "netsh",
                $"interface ipv4 add dnsservers name=\"{adapter.Name}\" address={backup.DnsServers[i]} index={i + 1} validate=no",
                cancellationToken);
        }
    }

    private DnsBackupState LoadBackup()
    {
        try
        {
            if (File.Exists(_backupFilePath))
            {
                var json = File.ReadAllText(_backupFilePath);
                return JsonSerializer.Deserialize<DnsBackupState>(json) ?? new DnsBackupState();
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to load DNS backup state from {Path}", _backupFilePath);
        }

        return new DnsBackupState();
    }

    private void SaveBackup(DnsBackupState state)
    {
        try
        {
            var directory = Path.GetDirectoryName(_backupFilePath);
            if (!string.IsNullOrEmpty(directory))
            {
                Directory.CreateDirectory(directory);
            }

            var json = JsonSerializer.Serialize(state, new JsonSerializerOptions { WriteIndented = true });
            File.WriteAllText(_backupFilePath, json);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to save DNS backup state to {Path}", _backupFilePath);
        }
    }
}
