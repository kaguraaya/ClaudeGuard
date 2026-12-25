namespace ClaudeGuard.Services;

public sealed record BackupSnapshotInfo(string Path, DateTime CreatedUtc);

public interface IBackupBundleService
{
    /// <summary>
    /// Captures a complete, timestamped snapshot of everything ClaudeGuard is
    /// about to change - DNS, IPv6 bindings, firewall rules/profile defaults it
    /// created, current adapter IP configuration, and the routing table (captured for
    /// forensic reference only - see RestoreSnapshotAsync) - under
    /// %ProgramData%\ClaudeGuard\Backups\&lt;timestamp&gt;\. Called once per
    /// lockdown episode (not on every watchdog tick).
    /// </summary>
    Task<string> CreateSnapshotAsync(CancellationToken cancellationToken);

    /// <summary>
    /// Lists all snapshots, newest first.
    /// </summary>
    IReadOnlyList<BackupSnapshotInfo> ListSnapshots();

    /// <summary>
    /// Restores DNS, IPv6, and firewall state from a specific snapshot. Route table
    /// entries captured in the snapshot are NOT automatically replayed - blindly
    /// rewriting the routing table risks cutting off connectivity entirely, which
    /// would defeat the purpose of a recovery tool; routes.json in the snapshot is
    /// kept for diagnostic/forensic reference only.
    /// </summary>
    Task RestoreSnapshotAsync(string snapshotPath, CancellationToken cancellationToken);
}
