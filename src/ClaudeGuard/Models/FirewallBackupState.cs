namespace ClaudeGuard.Models;

public sealed class FirewallBackupState
{
    public bool LockedDown { get; set; }

    /// <summary>Profile name ("Domain"/"Private"/"Public") -> original DefaultOutboundAction ("Allow"/"Block"/"NotConfigured").</summary>
    public Dictionary<string, string> OriginalDefaultOutboundActionByProfile { get; set; } = new();
}
