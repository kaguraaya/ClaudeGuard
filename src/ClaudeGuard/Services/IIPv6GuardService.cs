using System.Net.NetworkInformation;

namespace ClaudeGuard.Services;

public interface IIPv6GuardService
{
    Task DisableOnNonVpnAdaptersAsync(NetworkInterface? vpnAdapter, CancellationToken cancellationToken);

    Task RestoreAsync(CancellationToken cancellationToken);
}
