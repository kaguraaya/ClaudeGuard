namespace ClaudeGuard.Services;

public interface IVpnClientDiscoveryService
{
    /// <summary>
    /// Scans currently running processes for the configured VPN client executable
    /// names and remembers any newly-discovered full paths (persisted, so the VPN
    /// client is still recognized on a later run even if it isn't running at that
    /// exact moment - e.g. it hasn't been launched yet after a reboot). Never relies
    /// on a hardcoded install path - if the client is reinstalled to a new location
    /// after an update, the next time it runs its new path is picked up automatically.
    /// </summary>
    void RefreshFromRunningProcesses();

    /// <summary>
    /// Every executable path ever observed for the configured VPN client process
    /// names, pruned of paths that no longer exist on disk.
    /// </summary>
    IReadOnlyCollection<string> GetKnownExecutablePaths();
}
