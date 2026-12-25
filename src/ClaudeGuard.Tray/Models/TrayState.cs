namespace ClaudeGuard.Tray.Models;

/// <summary>
/// The four tray icon states. Computed purely from what the service already reports
/// (status.json + Windows's own service status) - the Tray never decides health
/// itself, it only renders what the guardian process/service told it.
/// </summary>
public enum TrayState
{
    /// <summary>Service unavailable - not installed, not running, or status.json missing/stale.</summary>
    ServiceUnavailable,

    /// <summary>Service running, VPN not yet confirmed healthy but no failure observed yet (transient/startup).</summary>
    Connecting,

    /// <summary>Service running, VPN unhealthy - lockdown is actively engaged.</summary>
    LockdownActive,

    /// <summary>Service running, VPN healthy - normal operation.</summary>
    Protected,

    /// <summary>
    /// The service reports that its block could not be established or verified, or its
    /// answer could not be understood, or the control pipe is not served by the service.
    /// Never shown as protected.
    /// </summary>
    Fault,

    /// <summary>
    /// Observe mode (first-use check, chosen by an administrator for 1-24 h): the protected
    /// apps are NOT blocked; the service only reports what it would have done. Not protected.
    /// </summary>
    Observing
}
