using ClaudeGuard.Models;

namespace ClaudeGuard.Services;

public interface IDiagnosticsService
{
    /// <summary>
    /// Runs the full diagnostic sweep: Firewall, DNS, VPN, Adapter, Service,
    /// Permissions, Event Log, Configuration. Read-only - never mutates anything.
    /// Used by both `ClaudeGuard.exe --diagnostics` and (indirectly, via that
    /// same CLI invocation) the Tray app's "Run Diagnostics" / "Validate Selected
    /// Adapter" buttons.
    /// </summary>
    Task<DiagnosticsReport> RunAsync(CancellationToken cancellationToken);
}
