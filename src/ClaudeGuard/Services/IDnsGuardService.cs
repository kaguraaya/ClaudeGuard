using System.Net.NetworkInformation;

namespace ClaudeGuard.Services;

public interface IDnsGuardService
{
    /// <summary>
    /// Backs up current DNS configuration (first call only) and forces every
    /// non-VPN adapter's DNS servers to the configured kill-switch address(es)
    /// so no DNS query can escape outside the tunnel.
    /// </summary>
    Task LockdownAsync(NetworkInterface? vpnAdapter, CancellationToken cancellationToken);

    /// <summary>
    /// Restores each non-VPN adapter's DNS configuration from backup (DHCP or the
    /// original static servers) now that the VPN is healthy again.
    /// </summary>
    Task RestoreAsync(NetworkInterface? vpnAdapter, CancellationToken cancellationToken);

    void FlushDnsCache();
}
