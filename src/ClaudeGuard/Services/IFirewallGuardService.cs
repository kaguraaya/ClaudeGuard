using System.Net.NetworkInformation;

namespace ClaudeGuard.Services;

public interface IFirewallGuardService
{
    /// <summary>
    /// The true network-based kill switch. Sets every firewall profile's
    /// DefaultOutboundAction to Block (so any traffic not covered by an explicit Allow
    /// rule is blocked, on every adapter) and adds explicit Allow rules for the VPN
    /// adapter itself and for the configured VPN client executables, so the VPN client
    /// can always redial and the tunnel's own traffic is never blocked once it exists.
    ///
    /// This deliberately does NOT use an interface-scoped Block rule as the primary
    /// mechanism: Windows Firewall's explicit Block rules always take precedence over
    /// explicit Allow rules for the same traffic, regardless of creation order or
    /// rule specificity, so a block rule scoped to the physical adapters would also
    /// block the VPN client's own reconnection traffic on those same adapters with no
    /// way for a competing Allow rule to override it - a permanent deadlock. The
    /// profile default action is the lowest-precedence fallback (only applied when no
    /// explicit rule matches at all), so explicit Allow rules reliably win against it.
    /// Reconciles idempotently - a call where nothing changed since last time touches
    /// nothing.
    /// </summary>
    Task ApplyLockdownAsync(NetworkInterface? vpnAdapter, IReadOnlyCollection<string> vpnClientExecutablePaths, CancellationToken cancellationToken);

    /// <summary>
    /// Defense-in-depth on top of the lockdown: reconciles per-application
    /// outbound-block rules for the given executable paths (Claude.exe and any Node
    /// processes it spawned). Adds missing rules, removes stale ones.
    /// </summary>
    void ApplyApplicationBlock(IReadOnlyCollection<string> applicationPaths);

    /// <summary>
    /// Removes every rule this service ever created and restores each firewall
    /// profile's DefaultOutboundAction to its original (pre-lockdown) value.
    /// </summary>
    Task RemoveAllRulesAsync(CancellationToken cancellationToken);
}
