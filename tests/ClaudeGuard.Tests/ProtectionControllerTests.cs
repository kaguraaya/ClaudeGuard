using System.Net;
using ClaudeGuard.Protection;
using ClaudeGuard.Wfp;
using ClaudeGuard.Wfp.Loopback;
using Xunit;

namespace ClaudeGuard.Tests;

public class ProtectionControllerTests
{
    private static readonly IReadOnlyCollection<string> Apps = [@"C:\APP\CLAUDE.EXE"];
    private static readonly PathEvidence Port7890 = new([new VerifiedPath.LoopbackProxy(7890)], "lo:7890:1@1", "test", []);
    private static readonly PathEvidence Port7891 = new([new VerifiedPath.LoopbackProxy(7891)], "lo:7891:1@1", "test", []);

    private sealed class FakeEnforcement : IEnforcement
    {
        public List<string> Calls { get; } = [];

        public bool Intact { get; set; } = true;

        public Exception? FailSetPermits { get; set; }

        public IReadOnlyCollection<VerifiedPath> Permitted { get; private set; } = [];

        public EnforcementState EnsureLocked(IReadOnlyCollection<string> apps)
        {
            Calls.Add("lock");
            return State();
        }

        public long SetPermits(string group, IReadOnlyCollection<string> apps, IReadOnlyCollection<VerifiedPath> paths)
        {
            Calls.Add(paths.Count == 0 ? "revoke" : "grant:" + string.Join(",", paths));
            if (FailSetPermits is not null)
            {
                Permitted = [];
                throw FailSetPermits;
            }

            Permitted = paths;
            return Calls.Count;
        }

        public EnforcementState QueryState(IReadOnlyCollection<string> apps) => State();

        private EnforcementState State() => new(
            true,
            [new AppBlockState(Apps.First(), true, Intact, true)],
            [],
            [],
            0,
            Intact ? [] : ["IPv4 block missing"]);
    }

    private sealed class FakeVerifier : IPathVerifier
    {
        public PathEvidence Next { get; set; } = PathEvidence.None("none");

        public Action? OnVerify { get; set; }

        public Task<PathEvidence> VerifyAsync(CancellationToken cancellationToken)
        {
            OnVerify?.Invoke();
            return Task.FromResult(Next);
        }
    }

    private static (ProtectionController C, FakeEnforcement E, FakeVerifier V) Create(Func<TimeSpan, CancellationToken, Task>? delay = null)
    {
        var e = new FakeEnforcement();
        var v = new FakeVerifier();
        var c = new ProtectionController(e, v, () => Apps, TimeSpan.FromMilliseconds(1500), delay: delay ?? ((_, _) => Task.CompletedTask));
        return (c, e, v);
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task APermitForAnyDestination_IsPublishedAsObserving_NeverAsPathPermitted()
    {
        var (c, e, v) = Create();
        v.Next = new PathEvidence([new VerifiedPath.Unrestricted()], "observe:x", "test", []);
        await c.StartAsync(Ct);
        Assert.Equal(ProtectionState.Observing, c.Status.State);
        Assert.Contains(e.Calls, x => x.StartsWith("grant:", StringComparison.Ordinal));

        await c.ReevaluateAsync("unchanged", Ct); // same fingerprint: stays observing, no new grant
        Assert.Equal(ProtectionState.Observing, c.Status.State);

        v.Next = Port7890; // observe mode over: back to the normal verified permit
        await c.ReevaluateAsync("observe over", Ct);
        Assert.Equal(ProtectionState.PathPermitted, c.Status.State);
    }

    [Fact]
    public async Task Start_LocksBeforeVerifying()
    {
        var (c, e, v) = Create();
        v.OnVerify = () => e.Calls.Add("verify");
        await c.StartAsync(Ct);
        Assert.Equal("lock", e.Calls[0]);
        Assert.Equal("verify", e.Calls[1]);
        Assert.Equal(ProtectionState.Blocked, c.Status.State);
    }

    [Fact]
    public async Task ExpiredEvidence_NeverGrants_AndRevokesAnExistingPermit()
    {
        var (c, e, v) = Create();
        v.Next = Port7890 with { ExpiresUtc = DateTime.UtcNow.AddMinutes(1) };
        await c.StartAsync(Ct);
        Assert.Equal(ProtectionState.PathPermitted, c.Status.State);

        // A verification that took longer than its evidence lives (e.g. a hung controller).
        v.Next = Port7890 with { ExpiresUtc = DateTime.UtcNow.AddSeconds(-1) };
        await c.ReevaluateAsync("test", Ct);
        Assert.Equal(ProtectionState.Blocked, c.Status.State);
        Assert.Empty(c.PermittedProxyPorts);
        Assert.Contains(c.Status.Evidence.Notes, n => n.Contains("expired", StringComparison.Ordinal));
        Assert.Equal("revoke", e.Calls[^1]);
    }

    [Fact]
    public async Task AppsChanged_LocksFirst_ThenExtendsTheCurrentPermit()
    {
        var (c, e, v) = Create();
        v.Next = Port7890;
        await c.StartAsync(Ct);
        e.Calls.Clear();

        await c.AppsChangedAsync("test", Ct);
        Assert.Equal(["lock", "grant:LoopbackProxy { Port = 7890 }"], e.Calls);
        Assert.Equal(ProtectionState.PathPermitted, c.Status.State);
    }

    [Fact]
    public async Task AppsChanged_WithoutPermit_OnlyLocks()
    {
        var (c, e, _) = Create();
        await c.StartAsync(Ct);
        e.Calls.Clear();

        await c.AppsChangedAsync("test", Ct);
        Assert.Equal(["lock"], e.Calls);
        Assert.Equal(ProtectionState.Blocked, c.Status.State);
    }

    [Fact]
    public async Task AppsChanged_LockNotIntact_RevokesInsteadOfExtending()
    {
        var (c, e, v) = Create();
        v.Next = Port7890;
        await c.StartAsync(Ct);
        e.Calls.Clear();
        e.Intact = false;

        await c.AppsChangedAsync("test", Ct);
        Assert.Equal(["lock", "revoke"], e.Calls);
        Assert.Equal(ProtectionState.Fault, c.Status.State);
        Assert.Empty(c.PermittedProxyPorts);
    }

    [Fact]
    public async Task StablePath_IsGranted_AfterSecondVerification()
    {
        var (c, e, v) = Create();
        v.Next = Port7890;
        await c.StartAsync(Ct);
        Assert.Equal(ProtectionState.PathPermitted, c.Status.State);
        Assert.Contains(e.Calls, x => x.StartsWith("grant:", StringComparison.Ordinal));
        Assert.Equal([(ushort)7890], c.PermittedProxyPorts.ToArray());
    }

    [Fact]
    public async Task UnchangedEvidence_KeepsPermit_WithoutChurn()
    {
        var (c, e, v) = Create();
        v.Next = Port7890;
        await c.StartAsync(Ct);
        var before = e.Calls.Count;
        await c.ReevaluateAsync("test", Ct);
        Assert.Equal(before, e.Calls.Count);
        Assert.Equal(ProtectionState.PathPermitted, c.Status.State);
    }

    [Fact]
    public async Task ChangedEvidence_RevokesBeforeWaiting()
    {
        var delays = 0;
        var (c, e, v) = Create(delay: (_, _) =>
        {
            delays++;
            return Task.CompletedTask;
        });
        v.Next = Port7890;
        await c.StartAsync(Ct);
        e.Calls.Clear();
        var delaysBefore = delays;

        // The stability delay of the new evaluation must come after the revoke.
        var revokedBeforeDelay = false;
        v.Next = Port7891;
        v.OnVerify = () => revokedBeforeDelay = revokedBeforeDelay || (e.Calls.Contains("revoke") && delays > delaysBefore);
        await c.ReevaluateAsync("test", Ct);
        Assert.Equal("revoke", e.Calls[0]);
        Assert.True(revokedBeforeDelay);
        Assert.Equal(ProtectionState.PathPermitted, c.Status.State);
        Assert.Equal([(ushort)7891], c.PermittedProxyPorts.ToArray());
    }

    [Fact]
    public async Task PathGone_RevokesAndStaysBlocked()
    {
        var (c, e, v) = Create();
        v.Next = Port7890;
        await c.StartAsync(Ct);
        v.Next = PathEvidence.None("gone");
        await c.ReevaluateAsync("test", Ct);
        Assert.Equal("revoke", e.Calls[^1]);
        Assert.Empty(e.Permitted);
        Assert.Equal(ProtectionState.Blocked, c.Status.State);
        Assert.Empty(c.PermittedProxyPorts);
    }

    [Fact]
    public async Task PathChangingDuringStabilityWindow_IsNotGranted()
    {
        var (c, e, v) = Create();
        var calls = 0;
        v.OnVerify = () => v.Next = ++calls % 2 == 1 ? Port7890 : Port7891;
        await c.StartAsync(Ct);
        Assert.DoesNotContain(e.Calls, x => x.StartsWith("grant:", StringComparison.Ordinal));
        Assert.Equal(ProtectionState.Blocked, c.Status.State);
    }

    [Fact]
    public async Task SupersededEvaluation_NeverGrants()
    {
        var gate = new TaskCompletionSource();
        var first = true;
        var (c, e, v) = Create(delay: (_, _) =>
        {
            if (first)
            {
                first = false;
                return gate.Task;
            }

            return Task.CompletedTask;
        });
        v.Next = Port7890;
        var older = c.ReevaluateAsync("older", Ct); // waits in its stability window
        v.Next = PathEvidence.None("gone");
        await c.ReevaluateAsync("newer", Ct);        // newer generation: no path
        v.Next = Port7890;                           // the path is back by the time the old one wakes
        gate.SetResult();
        await older;
        Assert.DoesNotContain(e.Calls, x => x.StartsWith("grant:", StringComparison.Ordinal));
        Assert.Equal(ProtectionState.Blocked, c.Status.State);
    }

    [Fact]
    public async Task GrantFailure_IsFault_AndNothingPermitted()
    {
        var (c, e, v) = Create();
        e.FailSetPermits = new InvalidOperationException("transaction aborted");
        v.Next = Port7890;
        await c.StartAsync(Ct);
        Assert.Equal(ProtectionState.Fault, c.Status.State);
        Assert.Empty(e.Permitted);
        Assert.Empty(c.PermittedProxyPorts);
    }

    [Fact]
    public async Task BrokenLock_RefusesToGrant_AndReportsFault()
    {
        var (c, e, v) = Create();
        e.Intact = false;
        v.Next = Port7890;
        await c.StartAsync(Ct);
        Assert.DoesNotContain(e.Calls, x => x.StartsWith("grant:", StringComparison.Ordinal));
        Assert.Equal(ProtectionState.Fault, c.Status.State);
    }

    [Fact]
    public async Task RepairedLock_LeavesFault()
    {
        var (c, e, _) = Create();
        e.Intact = false;
        await c.StartAsync(Ct);
        Assert.Equal(ProtectionState.Fault, c.Status.State);
        e.Intact = true;
        await c.RepairLockAsync("test", Ct);
        Assert.Equal(ProtectionState.Blocked, c.Status.State);
    }
}

public class ExpiryTimerTests
{
    [Fact]
    public async Task FiresOnce_AtTheScheduledTime_AndCanBeCancelledOrReplaced()
    {
        var fired = 0;
        using var timer = new ExpiryTimer(() => { Interlocked.Increment(ref fired); return Task.CompletedTask; });
        timer.Schedule(DateTime.UtcNow.AddMilliseconds(100));
        await Task.Delay(600, TestContext.Current.CancellationToken);
        Assert.Equal(1, fired);

        timer.Schedule(DateTime.UtcNow.AddMilliseconds(200));
        timer.Schedule(null);
        await Task.Delay(500, TestContext.Current.CancellationToken);
        Assert.Equal(1, fired);

        timer.Schedule(DateTime.UtcNow.AddSeconds(30));
        timer.Schedule(DateTime.UtcNow.AddSeconds(-1));
        await Task.Delay(300, TestContext.Current.CancellationToken);
        Assert.Equal(2, fired);
    }
}

public class ConfiguredPathVerifierTests
{
    private const string Core = @"C:\Proxy\mihomo.exe";

    private static ListenerInfo L(ushort port, string? image, int pid = 10) =>
        new(IPAddress.Loopback, port, pid, image, new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc));

    private static Task<PathEvidence> Verify(PathVerificationOptions o, IReadOnlyList<ListenerInfo>? listeners = null, IEnumerable<(string, bool, uint)>? interfaces = null) =>
        new ConfiguredPathVerifier(() => o, () => listeners ?? [], () => interfaces ?? [], i => 0x1000 + i).VerifyAsync(CancellationToken.None);

    [Fact]
    public async Task NothingConfigured_NoPath()
    {
        var e = await Verify(new PathVerificationOptions());
        Assert.False(e.HasPath);
        Assert.Contains("v0.2", e.Notes[0], StringComparison.Ordinal);
    }

    [Fact]
    public async Task PortOwnedByConfiguredCore_IsPath()
    {
        var e = await Verify(new() { LoopbackProxyPorts = [7890], ProxyCoreExecutables = [Core] }, [L(7890, Core)]);
        var p = Assert.Single(e.Paths);
        Assert.Equal(new VerifiedPath.LoopbackProxy(7890), p);
    }

    [Fact]
    public async Task PortAlsoOwnedByStranger_IsNotPath()
    {
        var e = await Verify(new() { LoopbackProxyPorts = [7890], ProxyCoreExecutables = [Core] }, [L(7890, Core), L(7890, @"C:\x\socat.exe", 11)]);
        Assert.False(e.HasPath);
    }

    [Fact]
    public async Task UnidentifiedOwner_IsNotPath()
    {
        var e = await Verify(new() { LoopbackProxyPorts = [7890], ProxyCoreExecutables = [Core] }, [L(7890, null)]);
        Assert.False(e.HasPath);
    }

    [Fact]
    public async Task CoreRestart_ChangesFingerprint()
    {
        var o = new PathVerificationOptions { LoopbackProxyPorts = [7890], ProxyCoreExecutables = [Core] };
        var a = await Verify(o, [L(7890, Core, pid: 10)]);
        var b = await Verify(o, [L(7890, Core, pid: 20)]);
        Assert.NotEqual(a.Fingerprint, b.Fingerprint);
    }

    [Fact]
    public async Task InterfaceUp_IsPath_DownOrMissingOrAmbiguous_IsNot()
    {
        var o = new PathVerificationOptions { TunInterfaceAliases = ["Mihomo"] };
        Assert.Equal(new VerifiedPath.Interface(0x1000 + 7), Assert.Single((await Verify(o, interfaces: [("Mihomo", true, 7u)])).Paths));
        Assert.False((await Verify(o, interfaces: [("Mihomo", false, 7u)])).HasPath);
        Assert.False((await Verify(o, interfaces: [("Ethernet", true, 3u)])).HasPath);
        Assert.False((await Verify(o, interfaces: [("Mihomo", true, 7u), ("Mihomo", true, 8u)])).HasPath);
    }

    [Fact]
    public void LoopbackSettings_DefaultToStrict()
    {
        Assert.Equal(LoopbackMode.Strict, new LoopbackSettings().ToOptions().Mode);
        Assert.Equal(LoopbackMode.Balanced, new LoopbackSettings { Mode = "balanced" }.ToOptions().Mode);
        Assert.Equal(LoopbackMode.Strict, new LoopbackSettings { Mode = "nonsense" }.ToOptions().Mode);
    }
}
