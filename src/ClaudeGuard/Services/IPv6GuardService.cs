using System.Net.NetworkInformation;
using System.Text.Json;
using ClaudeGuard.Interop;
using ClaudeGuard.Models;
using ClaudeGuard.Options;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace ClaudeGuard.Services;

/// <summary>
/// Disables the IPv6 binding on non-VPN adapters while the VPN is unhealthy, so a
/// dual-stack leak (traffic escaping over IPv6 while only IPv4 is tunneled) is not
/// possible. Uses the built-in NetAdapter PowerShell module (Disable/Enable-NetAdapterBinding)
/// which ships with Windows 8 / Server 2012 and later.
/// </summary>
public sealed class IPv6GuardService : IIPv6GuardService, IDisposable
{
    private const string ComponentId = "ms_tcpip6";

    private readonly IVpnDetectionService _vpnDetectionService;
    private readonly ILogger<IPv6GuardService> _logger;
    private readonly string _stateFilePath;
    private readonly SemaphoreSlim _lock = new(1, 1);

    public IPv6GuardService(IOptionsMonitor<IPv6Options> options, IVpnDetectionService vpnDetectionService, ILogger<IPv6GuardService> logger)
    {
        _vpnDetectionService = vpnDetectionService;
        _logger = logger;
        _stateFilePath = Environment.ExpandEnvironmentVariables(options.CurrentValue.StateFilePath);
    }

    public async Task DisableOnNonVpnAdaptersAsync(NetworkInterface? vpnAdapter, CancellationToken cancellationToken)
    {
        await _lock.WaitAsync(cancellationToken);
        try
        {
            var state = LoadState();
            var nonVpnAdapters = _vpnDetectionService.GetNonVpnAdapters(vpnAdapter);
            var freshBackup = new List<AdapterIPv6Backup>(state.Adapters);

            // Only adapters we haven't already backed up/disabled need any work - this
            // is what keeps repeated (e.g. watchdog-triggered) calls a no-op.
            var newAdapters = nonVpnAdapters
                .Where(a => state.Adapters.All(b => b.InterfaceId != a.Id))
                .ToList();

            if (newAdapters.Count > 0)
            {
                // A single batched PowerShell invocation instead of one process per
                // adapter - with a dozen+ real-world adapters, per-adapter shell-outs
                // took 10+ seconds end to end, leaving a real window where a newly
                // appeared adapter was briefly unprotected. One call for the query,
                // one for the disable, regardless of adapter count.
                var enabledByName = await GetIPv6EnabledStatesAsync(newAdapters.Select(a => a.Name).ToList(), cancellationToken);

                foreach (var adapter in newAdapters)
                {
                    freshBackup.Add(new AdapterIPv6Backup
                    {
                        InterfaceId = adapter.Id,
                        InterfaceName = adapter.Name,
                        InterfaceIndex = TryGetInterfaceIndex(adapter),
                        WasEnabled = enabledByName.TryGetValue(adapter.Name, out var enabled) && enabled
                    });
                }

                await SetIPv6BindingBatchAsync(newAdapters.Select(a => a.Name).ToList(), enabled: false, cancellationToken);
            }

            state.Adapters = freshBackup;
            state.Disabled = true;
            SaveState(state);

            if (newAdapters.Count > 0)
            {
                _logger.LogWarning("IPv6 disabled on {Count} non-VPN adapter(s) to prevent leaks", newAdapters.Count);
            }
        }
        finally
        {
            _lock.Release();
        }
    }

    public async Task RestoreAsync(CancellationToken cancellationToken)
    {
        await _lock.WaitAsync(cancellationToken);
        try
        {
            var state = LoadState();
            if (!state.Disabled || state.Adapters.Count == 0)
            {
                return;
            }

            var currentAdapters = NetworkInterface.GetAllNetworkInterfaces();
            var currentAdaptersById = currentAdapters.ToDictionary(a => a.Id, a => a);

            var toReEnable = new List<string>();
            foreach (var backup in state.Adapters)
            {
                var adapter = ResolveAdapter(backup.InterfaceId, backup.InterfaceName, backup.InterfaceIndex, currentAdaptersById, currentAdapters);
                if (adapter is null)
                {
                    _logger.LogWarning("Cannot restore IPv6 for adapter {Name} - no longer present (matched neither GUID, alias, nor interface index)", backup.InterfaceName);
                    continue;
                }

                if (backup.WasEnabled)
                {
                    // Use the CURRENT alias (adapter.Name), not the possibly-stale
                    // backed-up one, since the adapter may have been renamed since lockdown.
                    toReEnable.Add(adapter.Name);
                }
            }

            await SetIPv6BindingBatchAsync(toReEnable, enabled: true, cancellationToken);

            state.Disabled = false;
            state.Adapters.Clear();
            SaveState(state);

            _logger.LogInformation("IPv6 configuration restored on all non-VPN adapters");
        }
        finally
        {
            _lock.Release();
        }
    }

    /// <summary>
    /// Queries the ms_tcpip6 binding state for every given adapter in one PowerShell
    /// invocation. Missing entries (query failure, adapter vanished mid-call) are
    /// simply absent from the returned map - callers treat "unknown" as "assume it was
    /// enabled" (the safer default to restore later) via TryGetValue's default(bool).
    /// </summary>
    private async Task<Dictionary<string, bool>> GetIPv6EnabledStatesAsync(IReadOnlyList<string> adapterNames, CancellationToken cancellationToken)
    {
        var map = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        if (adapterNames.Count == 0)
        {
            return map;
        }

        var quoted = adapterNames.Select(n => $"'{ProcessRunner.PowerShellSingleQuoteEscape(n)}'");
        var script = $"Get-NetAdapterBinding -Name @({string.Join(",", quoted)}) -ComponentID {ComponentId} | Select-Object Name,Enabled | ConvertTo-Json -Compress";
        var result = await ProcessRunner.RunAsync("powershell.exe", ProcessRunner.BuildPowerShellArgs(script), cancellationToken);

        if (result.ExitCode != 0 || string.IsNullOrWhiteSpace(result.StdOut))
        {
            _logger.LogWarning("Failed to query IPv6 binding state for [{Adapters}]: {Error}", string.Join(", ", adapterNames), result.StdErr);
            return map;
        }

        try
        {
            var trimmed = result.StdOut.Trim();
            using var doc = JsonDocument.Parse(trimmed);

            // ConvertTo-Json returns a single object (not an array) when there is
            // exactly one result, and an array otherwise.
            var elements = doc.RootElement.ValueKind == JsonValueKind.Array
                ? doc.RootElement.EnumerateArray()
                : new[] { doc.RootElement }.AsEnumerable();

            foreach (var element in elements)
            {
                var name = element.GetProperty("Name").GetString();
                if (name is not null)
                {
                    map[name] = element.GetProperty("Enabled").GetBoolean();
                }
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Could not parse IPv6 binding state response for [{Adapters}]", string.Join(", ", adapterNames));
        }

        return map;
    }

    private async Task SetIPv6BindingBatchAsync(IReadOnlyList<string> adapterNames, bool enabled, CancellationToken cancellationToken)
    {
        if (adapterNames.Count == 0)
        {
            return;
        }

        var verb = enabled ? "Enable-NetAdapterBinding" : "Disable-NetAdapterBinding";
        var quoted = adapterNames.Select(n => $"'{ProcessRunner.PowerShellSingleQuoteEscape(n)}'");
        var script = $"{verb} -Name @({string.Join(",", quoted)}) -ComponentID {ComponentId} -Confirm:$false";
        var result = await ProcessRunner.RunAsync("powershell.exe", ProcessRunner.BuildPowerShellArgs(script), cancellationToken);

        if (result.ExitCode != 0)
        {
            _logger.LogError("Failed to {Verb} on [{Adapters}]: {Error}", verb, string.Join(", ", adapterNames), result.StdErr);
        }
    }

    public void Dispose() => _lock.Dispose();

    private static int TryGetInterfaceIndex(NetworkInterface adapter)
    {
        try
        {
            return adapter.GetIPProperties().GetIPv4Properties().Index;
        }
        catch (NetworkInformationException)
        {
            try
            {
                return adapter.GetIPProperties().GetIPv6Properties().Index;
            }
            catch (NetworkInformationException)
            {
                return -1;
            }
        }
    }

    /// <summary>
    /// Re-resolves a backed-up adapter against the CURRENT (freshly re-enumerated)
    /// adapter list using three independent identifiers in order: GUID (stable across
    /// renames), friendly alias, then interface index. Any one surviving is enough to
    /// find the adapter again after a rename or other network change.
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
            return currentAdapters.FirstOrDefault(a => TryGetInterfaceIndex(a) == interfaceIndex);
        }

        return null;
    }

    private IPv6BackupState LoadState()
    {
        try
        {
            if (File.Exists(_stateFilePath))
            {
                var json = File.ReadAllText(_stateFilePath);
                return JsonSerializer.Deserialize<IPv6BackupState>(json) ?? new IPv6BackupState();
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to load IPv6 backup state from {Path}", _stateFilePath);
        }

        return new IPv6BackupState();
    }

    private void SaveState(IPv6BackupState state)
    {
        try
        {
            var directory = Path.GetDirectoryName(_stateFilePath);
            if (!string.IsNullOrEmpty(directory))
            {
                Directory.CreateDirectory(directory);
            }

            var json = JsonSerializer.Serialize(state, new JsonSerializerOptions { WriteIndented = true });
            File.WriteAllText(_stateFilePath, json);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to save IPv6 backup state to {Path}", _stateFilePath);
        }
    }
}
