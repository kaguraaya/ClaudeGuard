using System.Diagnostics;
using System.Net;
using ClaudeGuard.Protection;
using Xunit;

namespace ClaudeGuard.Wfp.IntegrationTests;

/// <summary>
/// The service's state machine against the real BFE: lock first, permit only a verified
/// path that stayed stable, revoke the moment the evidence changes, and keep the blocks
/// when the owner of the permits goes away (service stop or crash).
/// The "proxy core" is this test process, which owns the loopback port.
/// </summary>
[Collection(WfpCollection.Name)]
public sealed class ProtectionControllerIntegrationTests : IDisposable
{
    private static readonly WfpPolicyKeys Keys = new(
        new Guid("d1f0a6c2-58e3-4b7a-a1c4-9e2b7f3d6a70"),
        new Guid("d1f0a6c2-58e3-4b7a-a1c4-9e2b7f3d6a71"),
        "ClaudeGuard controller test");

    private readonly string[] _apps = [AppEgressPolicy.NormalizePath(Environment2.ProbePath)];

    public ProtectionControllerIntegrationTests()
    {
        Environment2.RequireWfp();
        Cleanup();
    }

    public void Dispose() => Cleanup();

    private static void Cleanup()
    {
        using var engine = WfpEngine.Open("ClaudeGuard controller test cleanup", dynamic: false);
        AppEgressPolicy.RemoveAll(engine, Keys);
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task VerifiedPath_IsPermitted_ThenRevokedWhenEvidenceChanges_AndBlocksOutliveTheOwner()
    {
        using var echo = new EchoServer(IPAddress.Loopback);
        var port = (ushort)echo.EndPoint.Port;
        var path = new PathVerificationOptions { LoopbackProxyPorts = [port], ProxyCoreExecutables = [Environment.ProcessPath!] };

        var enforcement = WfpEnforcement.Open(Keys);
        try
        {
            var controller = new ProtectionController(
                new WfpEnforcementAdapter(enforcement),
                new ConfiguredPathVerifier(() => path),
                () => _apps,
                TimeSpan.FromMilliseconds(200));

            // Before start: nothing permits the probe; after start the lock is checked first.
            await controller.StartAsync(Ct);
            Environment2.Observe(nameof(VerifiedPath_IsPermitted_ThenRevokedWhenEvidenceChanges_AndBlocksOutliveTheOwner), "afterStart", new { controller.Status.State, controller.Status.Reason, controller.Status.Problems });
            Assert.Equal(ProtectionState.PathPermitted, controller.Status.State);
            Assert.True(Environment2.Tcp(echo.EndPoint).Ok);

            using var held = new HeldConnection(echo.EndPoint);
            Assert.True(held.Connect.Ok);

            // Evidence changes: the port's owner is no longer a trusted core.
            path = new PathVerificationOptions { LoopbackProxyPorts = [port], ProxyCoreExecutables = [@"C:\nowhere\mihomo.exe"] };
            var sw = Stopwatch.StartNew();
            await controller.ReevaluateAsync("test", Ct);
            sw.Stop();
            Environment2.Observe(nameof(VerifiedPath_IsPermitted_ThenRevokedWhenEvidenceChanges_AndBlocksOutliveTheOwner), "revokeMs", sw.ElapsedMilliseconds);
            Assert.Equal(ProtectionState.Blocked, controller.Status.State);
            Assert.False(Environment2.Tcp(echo.EndPoint).Ok);
            Assert.False(held.Ping().Ok);

            // Trusted again: granted again after the stability window.
            path = new PathVerificationOptions { LoopbackProxyPorts = [port], ProxyCoreExecutables = [Environment.ProcessPath!] };
            await controller.ReevaluateAsync("test", Ct);
            Assert.Equal(ProtectionState.PathPermitted, controller.Status.State);
            Assert.True(Environment2.Tcp(echo.EndPoint).Ok);
        }
        finally
        {
            // Service stop / crash: the dynamic session closes with its owner.
            enforcement.Dispose();
        }

        using var after = WfpEnforcement.Open(Keys);
        var state = after.QueryState(_apps);
        Environment2.Observe(nameof(VerifiedPath_IsPermitted_ThenRevokedWhenEvidenceChanges_AndBlocksOutliveTheOwner), "afterOwnerGone", new { state.AllAppsBlocked, permits = state.OwnPermits.Count });
        Assert.True(state.AllAppsBlocked);
        Assert.Empty(state.OwnPermits);
        Assert.False(Environment2.Tcp(echo.EndPoint).Ok);
        Assert.True(after.Uninstall() > 0);
    }

    [Fact]
    public async Task NoVerifier_StaysBlocked()
    {
        using var echo = new EchoServer(IPAddress.Loopback);
        using var enforcement = WfpEnforcement.Open(Keys);
        var controller = new ProtectionController(
            new WfpEnforcementAdapter(enforcement),
            new ConfiguredPathVerifier(() => new PathVerificationOptions()),
            () => _apps,
            TimeSpan.FromMilliseconds(100));
        await controller.StartAsync(Ct);
        Assert.Equal(ProtectionState.Blocked, controller.Status.State);
        Assert.False(Environment2.Tcp(echo.EndPoint).Ok);
        enforcement.Uninstall();
    }
}
