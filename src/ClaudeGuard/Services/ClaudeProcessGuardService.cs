using System.Collections.Concurrent;
using System.Diagnostics;
using System.Management;
using System.Text.Json;
using ClaudeGuard.Options;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace ClaudeGuard.Services;

/// <summary>
/// Watches for Claude / Node process launches via a WMI process-start trace (event
/// driven, no polling) and enforces the "Claude cannot run without a healthy VPN"
/// guarantee: kills Claude and everything it spawned the instant the VPN goes
/// unhealthy, and restarts Claude automatically once it is healthy again.
/// </summary>
public sealed class ClaudeProcessGuardService : IClaudeProcessGuardService, IDisposable
{
    private readonly ClaudeOptions _options;
    private readonly ILogger<ClaudeProcessGuardService> _logger;
    private readonly string _knownPathsFile;
    private readonly string _rootProcessName;
    private readonly HashSet<string> _childProcessNames;

    private readonly ConcurrentDictionary<int, byte> _trackedRootPids = new();
    private readonly ConcurrentDictionary<string, byte> _knownPaths = new(StringComparer.OrdinalIgnoreCase);

    private volatile bool _vpnHealthy;
    private volatile bool _wasRunningBeforeKill;
    private string? _lastKnownRootExePath;

    private ManagementEventWatcher? _startWatcher;

    public ClaudeProcessGuardService(IOptionsMonitor<ClaudeOptions> options, ILogger<ClaudeProcessGuardService> logger)
    {
        _options = options.CurrentValue;
        _logger = logger;
        _knownPathsFile = Path.Combine(GetStateDirectory(), "known-process-paths.json");

        var names = _options.ProcessNames.Count > 0 ? _options.ProcessNames : new List<string> { "Claude", "node" };
        _rootProcessName = StripExeSuffix(names[0]);
        _childProcessNames = names.Skip(1).Select(StripExeSuffix).ToHashSet(StringComparer.OrdinalIgnoreCase);

        LoadKnownPaths();
    }

    public void SetHealthState(bool healthy) => _vpnHealthy = healthy;

    public void StartWatching()
    {
        try
        {
            // Deliberately unfiltered (no WQL WHERE on ProcessName): WMI/WQL string
            // comparison case-sensitivity is not something worth depending on for a
            // security control, so every process start is matched here instead, in
            // code, with an explicit OrdinalIgnoreCase comparison ("Claude.exe" and
            // "claude.exe" must both be caught). The handler below is cheap and bails
            // out immediately for the overwhelming majority of unrelated processes.
            var query = new WqlEventQuery("SELECT * FROM Win32_ProcessStartTrace");

            _startWatcher = new ManagementEventWatcher(query);
            _startWatcher.EventArrived += OnProcessStarted;
            _startWatcher.Start();

            var allNames = new[] { _rootProcessName }.Concat(_childProcessNames);
            _logger.LogInformation("Process guard watching for: {Names}", string.Join(", ", allNames));
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to start WMI process-start watcher; new processes will only be caught on VPN state transitions");
        }
    }

    private void OnProcessStarted(object sender, EventArrivedEventArgs e)
    {
        using var newEvent = e.NewEvent;
        try
        {
            var processId = Convert.ToInt32(newEvent.Properties["ProcessID"].Value);
            var processName = Convert.ToString(newEvent.Properties["ProcessName"].Value) ?? string.Empty;
            var name = StripExeSuffix(processName);

            if (string.Equals(name, _rootProcessName, StringComparison.OrdinalIgnoreCase))
            {
                // Always track + record the path (the firewall application-block rules
                // need every known Claude executable path regardless of kill mode), but
                // only kill on sight when KillProcessOnBreach is on.
                _trackedRootPids[processId] = 1;
                RecordPathIfAvailable(processId);

                if (!_vpnHealthy && _options.KillProcessOnBreach)
                {
                    _logger.LogWarning("{Process} (pid {Pid}) started while VPN is unhealthy - terminating immediately", processName, processId);
                    KillProcessTree(processId);
                }
            }
            else if (_childProcessNames.Contains(name))
            {
                PruneExitedRootPids();
                if (IsDescendantOfTrackedRoot(processId))
                {
                    RecordPathIfAvailable(processId);

                    if (!_vpnHealthy && _options.KillProcessOnBreach)
                    {
                        _logger.LogWarning("{Process} (pid {Pid}) spawned by Claude while VPN is unhealthy - terminating immediately", processName, processId);
                        KillProcessTree(processId);
                    }
                }
            }
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Error handling process-start event");
        }
    }

    public IReadOnlyCollection<string> GetKnownApplicationPaths()
    {
        // Prune paths whose file no longer exists (e.g. Claude was updated/reinstalled
        // to a new location) so an old, stale path doesn't linger in the firewall
        // allow/block rule set forever. The current path is always rediscovered from
        // the live process the next time it starts (see RecordPathIfAvailable) -
        // nothing here is a hardcoded path.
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

    /// <summary>
    /// Builds an explicit process tree from a single WMI snapshot (ProcessId,
    /// ParentProcessId, Name for every running process) rather than relying on
    /// .NET's built-in Process.Kill(entireProcessTree: true), which walks parent
    /// links using its own internal algorithm that can miss a descendant that was
    /// reparented after its immediate parent already exited. Every candidate is
    /// re-verified against the live process (name still matches what the snapshot
    /// observed) immediately before being killed, narrowing the PID-reuse race window
    /// to the time between the snapshot and the kill call for that specific PID -
    /// this is what guarantees only the Claude root and its real descendants are
    /// terminated, never an unrelated process that happens to share a name (e.g. a
    /// developer's unrelated "node.exe").
    /// </summary>
    public Task TerminateAsync(CancellationToken cancellationToken)
    {
        var rootProcesses = SafeGetProcessesByName(_rootProcessName).ToList();
        if (rootProcesses.Count == 0)
        {
            return Task.CompletedTask;
        }

        if (!_options.KillProcessOnBreach)
        {
            // Block-only mode: never kill Claude. The network-wide default-deny
            // lockdown (FirewallGuardService) already blocks every packet that isn't
            // explicitly allowed (VPN client / VPN adapter), and the application-block
            // rules below are defense in depth - so all we need to do here is make
            // sure every currently-running Claude executable path is known to the
            // firewall rule set. Nothing is terminated and nothing is remembered for
            // auto-restart.
            foreach (var root in rootProcesses)
            {
                using (root)
                {
                    var path = SafeGetExePath(root);
                    if (path is not null)
                    {
                        RememberPath(path);
                        _lastKnownRootExePath = path;
                    }
                }
            }

            _logger.LogWarning(
                "VPN unhealthy but Claude:Process:KillProcessOnBreach is off - NOT terminating {RootName} process tree; " +
                "its traffic stays blocked by the firewall lockdown until the VPN reconnects",
                _rootProcessName);

            return Task.CompletedTask;
        }

        var snapshot = SnapshotAllProcesses();
        var childrenByParent = snapshot.ToLookup(p => p.ParentPid);
        var snapshotByPid = snapshot
            .GroupBy(p => p.Pid)
            .ToDictionary(g => g.Key, g => g.First());

        var toKill = new HashSet<int>();

        foreach (var root in rootProcesses)
        {
            using (root)
            {
                toKill.Add(root.Id);
                foreach (var descendantPid in CollectDescendantPids(root.Id, childrenByParent))
                {
                    toKill.Add(descendantPid);
                }

                _lastKnownRootExePath ??= SafeGetExePath(root);
                if (_lastKnownRootExePath is not null)
                {
                    RememberPath(_lastKnownRootExePath);
                }
            }
        }

        foreach (var pid in toKill)
        {
            KillVerifiedPid(pid, snapshotByPid);
        }

        _logger.LogWarning(
            "Terminated {RootName} process tree ({Count} process(es): root + verified descendants) due to unhealthy VPN",
            _rootProcessName, toKill.Count);

        _wasRunningBeforeKill = true;
        return Task.CompletedTask;
    }

    private static HashSet<int> CollectDescendantPids(int rootPid, ILookup<int, ProcessSnapshot> childrenByParent)
    {
        var result = new HashSet<int>();
        var queue = new Queue<int>();
        queue.Enqueue(rootPid);

        while (queue.Count > 0)
        {
            var current = queue.Dequeue();
            foreach (var child in childrenByParent[current])
            {
                if (result.Add(child.Pid))
                {
                    queue.Enqueue(child.Pid);
                }
            }
        }

        return result;
    }

    private void KillVerifiedPid(int pid, Dictionary<int, ProcessSnapshot> snapshotByPid)
    {
        try
        {
            using var process = Process.GetProcessById(pid);
            if (process.HasExited)
            {
                return;
            }

            // PID-reuse guard: if the live process's name no longer matches what the
            // snapshot observed a moment ago, this PID was recycled to an unrelated
            // process between the snapshot and now - do not kill it.
            if (snapshotByPid.TryGetValue(pid, out var expected) &&
                !string.Equals(process.ProcessName, StripExeSuffix(expected.Name), StringComparison.OrdinalIgnoreCase))
            {
                _logger.LogWarning(
                    "Skipping pid {Pid}: process identity changed since the snapshot was taken (PID reuse) - expected {Expected}, found {Actual}",
                    pid, expected.Name, process.ProcessName);
                return;
            }

            process.Kill();
        }
        catch (ArgumentException)
        {
            // Already exited.
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Failed to kill pid {Pid}", pid);
        }
    }

    private sealed record ProcessSnapshot(int Pid, int ParentPid, string Name);

    private static List<ProcessSnapshot> SnapshotAllProcesses()
    {
        var results = new List<ProcessSnapshot>();
        try
        {
            using var searcher = new ManagementObjectSearcher("SELECT ProcessId, ParentProcessId, Name FROM Win32_Process");
            using var collection = searcher.Get();
            foreach (ManagementBaseObject obj in collection)
            {
                using (obj)
                {
                    try
                    {
                        results.Add(new ProcessSnapshot(
                            Convert.ToInt32(obj["ProcessId"]),
                            Convert.ToInt32(obj["ParentProcessId"]),
                            Convert.ToString(obj["Name"]) ?? string.Empty));
                    }
                    catch
                    {
                        // Skip a malformed/inaccessible entry - the rest of the snapshot is still usable.
                    }
                }
            }
        }
        catch
        {
            // WMI unavailable - callers get an empty snapshot and fall back to just
            // killing the root processes themselves (no descendants discoverable).
        }

        return results;
    }

    public async Task RestartIfNeededAsync(CancellationToken cancellationToken)
    {
        if (!_wasRunningBeforeKill || !_options.AutoRestart)
        {
            _wasRunningBeforeKill = false;
            return;
        }

        if (string.IsNullOrEmpty(_lastKnownRootExePath) || !File.Exists(_lastKnownRootExePath))
        {
            _logger.LogWarning("Cannot auto-restart {Process}: executable path unknown or missing", _rootProcessName);
            _wasRunningBeforeKill = false;
            return;
        }

        try
        {
            await Task.Delay(TimeSpan.FromSeconds(Math.Max(0, _options.RestartDelaySeconds)), cancellationToken);

            var psi = new ProcessStartInfo(_lastKnownRootExePath)
            {
                UseShellExecute = true
            };
            Process.Start(psi);
            _logger.LogInformation("Restarted {Process} now that the VPN is healthy again", _rootProcessName);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to auto-restart {Process}", _rootProcessName);
        }
        finally
        {
            _wasRunningBeforeKill = false;
        }
    }

    private void RecordPathIfAvailable(int processId)
    {
        try
        {
            using var process = Process.GetProcessById(processId);
            var path = SafeGetExePath(process);
            if (path is not null)
            {
                RememberPath(path);
                if (string.Equals(StripExeSuffix(process.ProcessName), _rootProcessName, StringComparison.OrdinalIgnoreCase))
                {
                    _lastKnownRootExePath = path;
                }
            }
        }
        catch
        {
            // Process may have already exited; nothing to record.
        }
    }

    private bool IsDescendantOfTrackedRoot(int pid)
    {
        if (_trackedRootPids.IsEmpty)
        {
            return false;
        }

        int currentPid = pid;
        for (int depth = 0; depth < 8; depth++)
        {
            int? parentPid = GetParentProcessId(currentPid);
            if (parentPid is null)
            {
                return false;
            }

            if (_trackedRootPids.ContainsKey(parentPid.Value))
            {
                return true;
            }

            currentPid = parentPid.Value;
        }

        return false;
    }

    private static int? GetParentProcessId(int pid)
    {
        try
        {
            using var searcher = new ManagementObjectSearcher($"SELECT ParentProcessId FROM Win32_Process WHERE ProcessId = {pid}");
            using var results = searcher.Get();
            foreach (ManagementBaseObject obj in results)
            {
                using (obj)
                {
                    return Convert.ToInt32(obj["ParentProcessId"]);
                }
            }
        }
        catch
        {
            // ignore
        }

        return null;
    }

    private void PruneExitedRootPids()
    {
        foreach (var pid in _trackedRootPids.Keys.ToList())
        {
            if (!IsProcessAlive(pid))
            {
                _trackedRootPids.TryRemove(pid, out _);
            }
        }
    }

    private static bool IsProcessAlive(int pid)
    {
        try
        {
            using var p = Process.GetProcessById(pid);
            return !p.HasExited;
        }
        catch
        {
            return false;
        }
    }

    private void KillProcessTree(int pid)
    {
        try
        {
            using var process = Process.GetProcessById(pid);
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
            }
        }
        catch (ArgumentException)
        {
            // Already exited.
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Failed to kill process tree for pid {Pid}", pid);
        }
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

    private void RememberPath(string path)
    {
        if (_knownPaths.TryAdd(path, 1))
        {
            SaveKnownPaths();
        }
    }

    private static string GetStateDirectory()
    {
        var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        var dir = Path.Combine(programData, "ClaudeGuard");
        Directory.CreateDirectory(dir);
        return dir;
    }

    private void LoadKnownPaths()
    {
        try
        {
            if (File.Exists(_knownPathsFile))
            {
                var json = File.ReadAllText(_knownPathsFile);
                var paths = JsonSerializer.Deserialize<List<string>>(json) ?? new List<string>();
                foreach (var p in paths)
                {
                    _knownPaths.TryAdd(p, 1);
                }
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to load known process paths from {Path}", _knownPathsFile);
        }
    }

    private void SaveKnownPaths()
    {
        try
        {
            var json = JsonSerializer.Serialize(_knownPaths.Keys.ToList(), new JsonSerializerOptions { WriteIndented = true });
            File.WriteAllText(_knownPathsFile, json);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to save known process paths to {Path}", _knownPathsFile);
        }
    }

    public void Dispose()
    {
        try
        {
            _startWatcher?.Stop();
            _startWatcher?.Dispose();
        }
        catch
        {
            // best effort
        }
    }
}
