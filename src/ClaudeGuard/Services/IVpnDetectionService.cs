using System.Net.NetworkInformation;
using ClaudeGuard.Models;

namespace ClaudeGuard.Services;

public interface IVpnDetectionService
{
    /// <summary>
    /// Finds the network adapter matching configured VPN patterns, regardless of
    /// how the adapter has been renamed by the user or the VPN client.
    /// </summary>
    NetworkInterface? FindVpnAdapter();

    /// <summary>
    /// Runs the full VPN health checklist: adapter present, up, has IPv4 + gateway,
    /// carries the default route, has working internet connectivity, resolves DNS
    /// through the VPN's own DNS servers, and the public egress IP is not in a
    /// blocked country (e.g. Iran).
    /// </summary>
    Task<VpnHealthResult> CheckHealthAsync(CancellationToken cancellationToken);

    /// <summary>
    /// All currently enabled, operational adapters that are NOT the VPN adapter.
    /// Used by the DNS / IPv6 kill switch to know what to lock down.
    /// </summary>
    IReadOnlyList<NetworkInterface> GetNonVpnAdapters(NetworkInterface? vpnAdapter);
}
