using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text.Json;
using ClaudeGuard.Options;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace ClaudeGuard.Services;

public sealed class VpnClientDiscoveryService : IVpnClientDiscoveryService
{
    private readonly VpnOptions _options;
    private readonly ILogger<VpnClientDiscoveryService> _logger;
    private readonly string _knownPathsFile;
    private readonly ConcurrentDictionary<string, byte> _knownPaths = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _saveLock = new();

    public VpnClientDiscoveryService(IOptionsMonitor<VpnOptions> options, ILogger<VpnClientDiscoveryService> logger)
    {
        _options = options.CurrentValue;
        _logger = logger;

        var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        var stateDir = Path.Combine(programData, "ClaudeGuard");
        Directory.CreateDirectory(stateDir);
        _knownPathsFile = Path.Combine(stateDir, "known-vpn-client-paths.json");

        LoadKnownPaths();
    }

    public void RefreshFromRunningProcesses()
    {
        bool discoveredAny = false;

        foreach (var configuredName in _options.VpnClientExecutables)
        {
            var name = StripExeSuffix(configuredName);
            if (string.IsNullOrWhiteSpace(name))
            {
                continue;
            }

            foreach (var process in SafeGetProcessesByName(name))
            {
                using (process)
                {
                    var path = SafeGetExePath(process);
                    if (path is not null && _knownPaths.TryAdd(path, 1))
                    {
                        discoveredAny = true;
                        _logger.LogInformation("Discovered VPN client executable: {Path}", path);
                    }
                }
            }
        }

        if (discoveredAny)
        {
            SaveKnownPaths();
        }
    }

    public IReadOnlyCollection<string> GetKnownExecutablePaths()
    {
        // Prune paths that no longer exist (e.g. the VPN client was updated/reinstalled
        // to a new location) so a stale allow rule never lingers indefinitely.
        var stale = _knownPaths.Keys.Where(p => !File.Exists(p)).ToList();
        if (stale.Count > 0)
        {
            foreach (var path in stale)
            {
                _knownPaths.TryRemove(path, out _);
            }

            SaveKnownPaths();
        }

        return _knownPaths.Keys.ToList();
    }

    private static IEnumerable<Process> SafeGetProcessesByName(string name)
    {
        try
        {
            return Process.GetProcessesByName(name);
        }
        catch
        {
            return Enumerable.Empty<Process>();
        }
    }

    private static string? SafeGetExePath(Process process)
    {
        try
        {
            return process.MainModule?.FileName;
        }
        catch
        {
            return null;
        }
    }

    private static string StripExeSuffix(string name) =>
        name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? name[..^4] : name;

    private void LoadKnownPaths()
    {
        try
        {
            if (File.Exists(_knownPathsFile))
            {
                var json = File.ReadAllText(_knownPathsFile);
                var paths = JsonSerializer.Deserialize<List<string>>(json) ?? new List<string>();
                foreach (var p in paths.Where(File.Exists))
                {
                    _knownPaths.TryAdd(p, 1);
                }
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to load known VPN client paths from {Path}", _knownPathsFile);
        }
    }

    private void SaveKnownPaths()
    {
        lock (_saveLock)
        {
            try
            {
                var json = JsonSerializer.Serialize(_knownPaths.Keys.ToList(), new JsonSerializerOptions { WriteIndented = true });
                File.WriteAllText(_knownPathsFile, json);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to save known VPN client paths to {Path}", _knownPathsFile);
            }
        }
    }
}
