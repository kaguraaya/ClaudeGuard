namespace ClaudeGuard.Options;

public sealed class ClaudeOptions
{
    public const string SectionName = "Claude";

    /// <summary>
    /// ProcessNames[0] is the tracked "root" process (Claude itself); every other
    /// entry is a "child" name only killed/blocked when it's a verified descendant of
    /// a tracked root process (see ClaudeProcessGuardService) - so an unrelated
    /// process that happens to share one of these names (e.g. someone's own "node.exe"
    /// dev server) is never touched. "cowork-svc" is Claude Code's coworking/session
    /// helper process, which needs the same protection as any other Claude-spawned
    /// child process.
    /// </summary>
    public List<string> ProcessNames { get; set; } = new() { "Claude", "node", "cowork-svc" };

    /// <summary>
    /// When true (default) the process guard kills the Claude process tree the moment
    /// the VPN becomes unhealthy, exactly as it always has. When false, Claude is
    /// NEVER killed by the guard: its traffic is still blocked by the firewall
    /// application-block rules on top of the network-wide default-deny lockdown, and
    /// the Tray notifies the user the VPN is disconnected, but the process itself
    /// keeps running until the VPN reconnects. Auto-restart is meaningless in this
    /// mode (nothing is ever killed, so nothing is ever restarted).
    /// </summary>
    public bool KillProcessOnBreach { get; set; } = true;

    public bool AutoRestart { get; set; } = true;

    public int RestartDelaySeconds { get; set; } = 3;
}
