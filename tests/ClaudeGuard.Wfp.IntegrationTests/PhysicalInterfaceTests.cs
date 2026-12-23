using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using Xunit;

namespace ClaudeGuard.Wfp.IntegrationTests;

/// <summary>
/// Interface permits (the TUN path) on a real, independent interface: the runner's
/// physical NIC that carries the default route. A permit for that NIC lets the protected
/// app reach an external host; a permit for another interface does not; the NIC permit
/// does not open loopback. IPv4 and IPv6 are tested separately; IPv6 is skipped (and
/// recorded) when the runner has no IPv6 route.
/// </summary>
[Collection(WfpCollection.Name)]
public sealed class PhysicalInterfaceTests : IDisposable
{
    private static readonly WfpPolicyKeys Keys = new(
        new Guid("d1f0a6c2-58e3-4b7a-a1c4-9e2b7f3d6a80"),
        new Guid("d1f0a6c2-58e3-4b7a-a1c4-9e2b7f3d6a81"),
        "ClaudeGuard physical interface test");

    private readonly string[] _apps = [Environment2.ProbePath];
    private readonly WfpEnforcement? _enforcement;

    public PhysicalInterfaceTests()
    {
        Environment2.RequireWfp();
        using (var cleanup = WfpEngine.Open("ClaudeGuard physical interface test cleanup", dynamic: false))
        {
            AppEgressPolicy.RemoveAll(cleanup, Keys);
        }

        _enforcement = WfpEnforcement.Open(Keys);
    }

    public void Dispose()
    {
        if (_enforcement is null)
        {
            return;
        }

        _enforcement.Uninstall();
        _enforcement.Dispose();
    }

    [Fact]
    public void IPv4_PermitOnDefaultRouteNic_ReachesExternal_OtherInterfaceDoesNot() =>
        Run(AddressFamily.InterNetwork, new IPEndPoint(IPAddress.Parse("1.1.1.1"), 443));

    [Fact]
    public void IPv6_PermitOnDefaultRouteNic_ReachesExternal_OtherInterfaceDoesNot() =>
        Run(AddressFamily.InterNetworkV6, new IPEndPoint(IPAddress.Parse("2606:4700:4700::1111"), 443));

    private void Run(AddressFamily family, IPEndPoint target)
    {
        var name = family == AddressFamily.InterNetwork ? "IPv4" : "IPv6";
        var nic = DefaultRouteInterface(family, target.Address);
        Environment2.Observe(nameof(PhysicalInterfaceTests), $"{name}.defaultRouteNic", nic is null ? "none" : new { nic.Value.Name, nic.Value.Index });
        Assert.SkipWhen(nic is null, $"No {name} route on this runner: {name} interface permit not verified here.");

        var baseline = Environment2.Tcp(target, 5000);
        Environment2.Observe(nameof(PhysicalInterfaceTests), $"{name}.baselineUnblocked", baseline);
        Assert.SkipUnless(baseline.Ok, $"{target} unreachable even without ClaudeGuard: {name} interface permit not verified here.");

        var e = _enforcement!;
        e.EnsureLocked(_apps);
        Assert.False(Environment2.Tcp(target, 3000).Ok, "blocked app reached the external host");

        var nicLuid = WfpEngine.InterfaceIndexToLuid((uint)nic!.Value.Index);
        var loopbackLuid = WfpEngine.InterfaceIndexToLuid((uint)NetworkInterface.LoopbackInterfaceIndex);
        Environment2.Observe(nameof(PhysicalInterfaceTests), $"{name}.luids", new { nic = nicLuid.ToString("X"), loopback = loopbackLuid.ToString("X") });

        // Permit for another interface (loopback): the external connection stays blocked.
        e.SetPermits(_apps, [new VerifiedPath.Interface(loopbackLuid)]);
        var other = Environment2.Tcp(target, 3000);
        Environment2.Observe(nameof(PhysicalInterfaceTests), $"{name}.permitOtherInterface", other);
        Assert.False(other.Ok, "a permit for another interface matched traffic leaving through the NIC");

        // Permit for the NIC itself (local interface == next-hop interface == NIC).
        e.SetPermits(_apps, [new VerifiedPath.Interface(nicLuid)]);
        var permitted = Environment2.Tcp(target, 5000);
        Environment2.Observe(nameof(PhysicalInterfaceTests), $"{name}.permitNic", permitted);
        Assert.True(permitted.Ok, $"NIC permit did not match: {permitted.SocketError}");

        // The NIC permit does not open loopback.
        using var echo = new EchoServer(family == AddressFamily.InterNetwork ? IPAddress.Loopback : IPAddress.IPv6Loopback);
        var loop = Environment2.Tcp(echo.EndPoint);
        Environment2.Observe(nameof(PhysicalInterfaceTests), $"{name}.loopbackWithNicPermit", loop);
        Assert.False(loop.Ok, "NIC permit opened loopback");

        e.RevokeAll();
        Assert.False(Environment2.Tcp(target, 3000).Ok, "revoked permit still matched");
    }

    /// <summary>The interface the OS picks for <paramref name="target"/> (no packet is sent: UDP connect only selects a route).</summary>
    private static (string Name, int Index)? DefaultRouteInterface(AddressFamily family, IPAddress target)
    {
        IPAddress local;
        try
        {
            using var s = new Socket(family, SocketType.Dgram, ProtocolType.Udp);
            s.Connect(target, 443);
            local = ((IPEndPoint)s.LocalEndPoint!).Address;
        }
        catch (SocketException)
        {
            return null;
        }

        foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
        {
            var props = ni.GetIPProperties();
            if (!props.UnicastAddresses.Any(u => u.Address.Equals(local)))
            {
                continue;
            }

            var index = family == AddressFamily.InterNetwork ? props.GetIPv4Properties().Index : props.GetIPv6Properties().Index;
            return (ni.Name, index);
        }

        return null;
    }
}
