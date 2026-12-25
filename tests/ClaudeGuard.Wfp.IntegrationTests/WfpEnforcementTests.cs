using System.Net;
using Xunit;

namespace ClaudeGuard.Wfp.IntegrationTests;

/// <summary>
/// v0.1 M2: the enforcement backend the service drives, against the real BFE.
/// Uses its own fixed test keys so it never meets <see cref="AppEgressPolicyTests"/>' objects.
/// </summary>
[Collection(WfpCollection.Name)]
public sealed class WfpEnforcementTests : IDisposable
{
    private static readonly WfpPolicyKeys Keys = new(
        new Guid("d1f0a6c2-58e3-4b7a-a1c4-9e2b7f3d6a30"),
        new Guid("d1f0a6c2-58e3-4b7a-a1c4-9e2b7f3d6a31"),
        "ClaudeGuard enforcement test");

    private readonly string[] _apps = [Environment2.ProbePath];
    private readonly WfpEnforcement? _enforcement;

    public WfpEnforcementTests()
    {
        Environment2.RequireWfp();
        using (var cleanup = WfpEngine.Open("ClaudeGuard enforcement test cleanup", dynamic: false))
        {
            AppEgressPolicy.RemoveAll(cleanup, Keys);
        }

        _enforcement = WfpEnforcement.Open(Keys);
    }

    private WfpEnforcement E => _enforcement!;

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
    public void EnsureLocked_BlocksAndReportsCleanState()
    {
        var state = E.EnsureLocked(_apps);
        Environment2.Observe(nameof(EnsureLocked_BlocksAndReportsCleanState), "state", state);
        Assert.Empty(state.Problems);
        Assert.True(state.AllAppsBlocked);

        using var echo = new EchoServer(IPAddress.Loopback);
        Assert.False(Environment2.Tcp(echo.EndPoint).Ok);
    }

    [Fact]
    public void EnsureLocked_IsIdempotent()
    {
        E.EnsureLocked(_apps);
        var again = E.EnsureLocked(_apps);
        Assert.Empty(again.Problems);
        using var engine = WfpEngine.Open("check", dynamic: false);
        Assert.Equal(2, AppEgressPolicy.QueryFilters(engine, Keys).Count);
    }

    [Fact]
    public void QueryState_DetectsDeletedBlock_AndEnsureLockedRepairsIt()
    {
        E.EnsureLocked(_apps);
        using (var engine = WfpEngine.Open("tamper", dynamic: false))
        {
            Assert.True(engine.DeleteFilter(AppEgressPolicy.BlockFilterKey(Keys, _apps[0], WfpLayer.AleAuthConnectV6)));
        }

        var broken = E.QueryState(_apps);
        Environment2.Observe(nameof(QueryState_DetectsDeletedBlock_AndEnsureLockedRepairsIt), "problems", broken.Problems);
        Assert.False(broken.AllAppsBlocked);
        Assert.True(broken.Apps[0].V4Blocked);
        Assert.False(broken.Apps[0].V6Blocked);
        Assert.NotEmpty(broken.Problems);

        var repaired = E.EnsureLocked(_apps);
        Assert.True(repaired.AllAppsBlocked);
        Assert.Empty(repaired.Problems);
    }

    [Fact]
    public void SetPermits_SwitchesPathAtomically()
    {
        using var a = new EchoServer(IPAddress.Loopback);
        using var b = new EchoServer(IPAddress.Loopback);
        E.EnsureLocked(_apps);

        var g1 = E.SetPermits(_apps, [new VerifiedPath.LoopbackProxy((ushort)a.EndPoint.Port)]);
        Assert.True(Environment2.Tcp(a.EndPoint).Ok);
        Assert.False(Environment2.Tcp(b.EndPoint).Ok);

        var g2 = E.SetPermits(_apps, [new VerifiedPath.LoopbackProxy((ushort)b.EndPoint.Port)]);
        Assert.True(g2 > g1);
        Assert.False(Environment2.Tcp(a.EndPoint).Ok, "old path still permitted after switch");
        Assert.True(Environment2.Tcp(b.EndPoint).Ok);

        var state = E.QueryState(_apps);
        Assert.Empty(state.Problems);
        Assert.Equal(2, state.OwnPermits.Count);
        Assert.Equal(g2, state.PermitGeneration);
    }

    [Fact]
    public void RevokeAll_LeavesOnlyBlocks()
    {
        using var a = new EchoServer(IPAddress.Loopback);
        E.EnsureLocked(_apps);
        E.SetPermits(_apps, [new VerifiedPath.LoopbackProxy((ushort)a.EndPoint.Port)]);
        Assert.True(Environment2.Tcp(a.EndPoint).Ok);

        E.RevokeAll();
        Assert.False(Environment2.Tcp(a.EndPoint).Ok);
        var state = E.QueryState(_apps);
        Assert.Empty(state.OwnPermits);
        Assert.True(state.AllAppsBlocked);
        Assert.Empty(state.Problems);
    }

    [Fact]
    public void ForeignPermitUnderOurProvider_IsRemovedAndReported()
    {
        using var a = new EchoServer(IPAddress.Loopback);
        E.EnsureLocked(_apps);

        // Someone else (here: another dynamic session) adds a permit under our provider.
        using var intruder = WfpEngine.Open("intruder", dynamic: true);
        AppEgressPolicy.PermitLoopbackProxy(intruder, Keys, _apps[0], (ushort)a.EndPoint.Port);
        Assert.True(Environment2.Tcp(a.EndPoint).Ok, "intruder permit did not apply (test setup)");

        var seen = E.QueryState(_apps);
        Assert.Contains(seen.Problems, p => p.Contains("Unexpected permit"));

        var state = E.EnsureLocked(_apps);
        Environment2.Observe(nameof(ForeignPermitUnderOurProvider_IsRemovedAndReported), "problems", state.Problems);
        Assert.Contains(state.Problems, p => p.Contains("Removed permit"));
        Assert.False(Environment2.Tcp(a.EndPoint).Ok, "foreign permit survived EnsureLocked");
        Assert.DoesNotContain(E.QueryState(_apps).Problems, p => p.Contains("Unexpected permit"));
    }

    [Fact]
    public void DisposingTheBackend_DropsPermitsKeepsBlocks()
    {
        using var a = new EchoServer(IPAddress.Loopback);
        var second = WfpEnforcement.Open(Keys);
        second.EnsureLocked(_apps);
        second.SetPermits(_apps, [new VerifiedPath.LoopbackProxy((ushort)a.EndPoint.Port)]);
        Assert.True(Environment2.Tcp(a.EndPoint).Ok);

        second.Dispose(); // what a service stop does
        Assert.False(Environment2.Tcp(a.EndPoint).Ok);
        var state = E.QueryState(_apps);
        Assert.True(state.AllAppsBlocked);
        Assert.Empty(state.OwnPermits);
    }

    [Fact]
    public void MissingExecutable_IsReportedNotIgnored()
    {
        var missing = Path.Combine(Path.GetTempPath(), "claudeguard-does-not-exist.exe");
        var state = E.EnsureLocked([.. _apps, missing]);
        Assert.Contains(state.Problems, p => p.Contains("not found"));
        Assert.False(state.AllAppsBlocked);
    }

    [Fact]
    public void Uninstall_RemovesEverythingAndStateSaysSo()
    {
        E.EnsureLocked(_apps);
        E.Uninstall();
        var state = E.QueryState(_apps);
        Assert.False(state.BaseObjectsPresent);
        Assert.False(state.AllAppsBlocked);

        using var echo = new EchoServer(IPAddress.Loopback);
        Assert.True(Environment2.Tcp(echo.EndPoint).Ok);
    }
}
