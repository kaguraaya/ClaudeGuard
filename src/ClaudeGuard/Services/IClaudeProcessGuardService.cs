namespace ClaudeGuard.Services;

public interface IClaudeProcessGuardService
{
    /// <summary>
    /// Starts listening for new Claude/Node process launches (WMI process-start
    /// trace) so they can be killed on sight while the VPN is unhealthy.
    /// </summary>
    void StartWatching();

    /// <summary>
    /// Informs the guard of the current VPN health so newly-observed processes
    /// are judged correctly without needing a round-trip back to the worker.
    /// </summary>
    void SetHealthState(bool healthy);

    /// <summary>
    /// Terminates Claude and every child process (Node instances it spawned).
    /// Remembers whether Claude was running so it can be restarted later.
    /// </summary>
    Task TerminateAsync(CancellationToken cancellationToken);

    /// <summary>
    /// Restarts Claude if it was running at the time it was last terminated by this guard.
    /// </summary>
    Task RestartIfNeededAsync(CancellationToken cancellationToken);

    /// <summary>
    /// All executable paths ever observed for the configured process names, used to
    /// scope firewall block rules (including paths for processes not currently running).
    /// </summary>
    IReadOnlyCollection<string> GetKnownApplicationPaths();
}
