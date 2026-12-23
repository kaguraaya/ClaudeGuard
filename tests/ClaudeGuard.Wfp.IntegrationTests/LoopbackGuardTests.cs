using System.Diagnostics;
using System.Net;
using ClaudeGuard.Wfp.Loopback;
using Xunit;

namespace ClaudeGuard.Wfp.IntegrationTests;

/// <summary>D-020 middle route against the real BFE and the real listener table.</summary>
[Collection(WfpCollection.Name)]
public sealed class LoopbackGuardTests : IDisposable
{
    private static readonly WfpPolicyKeys Keys = new(
        new Guid("d1f0a6c2-58e3-4b7a-a1c4-9e2b7f3d6a50"),
        new Guid("d1f0a6c2-58e3-4b7a-a1c4-9e2b7f3d6a51"),
        "ClaudeGuard loopback test");

    // Slow timer on purpose: anything that happens faster was event-driven.
    private static readonly LoopbackOptions Slow = new() { Mode = LoopbackMode.Balanced, RefreshInterval = TimeSpan.FromSeconds(60) };

    private readonly string[] _apps = [Environment2.ProbePath];
    private readonly WfpEnforcement? _enforcement;
    private readonly List<string> _log = [];

    public LoopbackGuardTests()
    {
        Environment2.RequireWfp();
        using (var cleanup = WfpEngine.Open("ClaudeGuard loopback test cleanup", dynamic: false))
        {
            AppEgressPolicy.RemoveAll(cleanup, Keys);
        }

        _enforcement = WfpEnforcement.Open(Keys);
        _enforcement.EnsureLocked(_apps);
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

    private LoopbackGuard NewGuard(LoopbackOptions options, params ushort[] excluded) =>
        new(E, options, () => _apps, () => excluded.ToHashSet(), m => { lock (_log) { _log.Add(m); } });

    [Fact]
    public void UncheckedPort_IsBlocked_UntilTheGuardHasClassifiedIt()
    {
        using var echo = new EchoServer(IPAddress.Loopback); // listener: this test process (ordinary)
        Assert.False(Environment2.Tcp(echo.EndPoint).Ok, "a port nobody checked must be blocked");

        using var guard = NewGuard(Slow);
        guard.Start();
        var d = guard.Decisions.Single(x => x.Port == echo.EndPoint.Port);
        Environment2.Observe(nameof(UncheckedPort_IsBlocked_UntilTheGuardHasClassifiedIt), "decision", d.Reason);
        Assert.Equal(PortVerdict.Permit, d.Verdict);
        Assert.True(Environment2.Tcp(echo.EndPoint).Ok);
    }

    [Fact]
    public void ForwarderListener_StaysBlocked()
    {
        using var echo = new EchoServer(IPAddress.Loopback);
        var self = Path.GetFileNameWithoutExtension(Environment.ProcessPath!);
        using var guard = NewGuard(Slow with { ExtraForwarders = [self] });
        guard.Start();
        var d = guard.Decisions.Single(x => x.Port == echo.EndPoint.Port);
        Assert.Equal(PortVerdict.Block, d.Verdict);
        Assert.False(Environment2.Tcp(echo.EndPoint).Ok);
    }

    [Fact]
    public void StrictMode_BlocksUntilUserAllowsTheProgram()
    {
        using var echo = new EchoServer(IPAddress.Loopback);
        using var guard = NewGuard(Slow with { Mode = LoopbackMode.Strict });
        guard.Start();
        Assert.False(Environment2.Tcp(echo.EndPoint).Ok);

        guard.UpdateOptions(guard.Options with { AllowedPrograms = [Environment.ProcessPath!] });
        Assert.True(Environment2.Tcp(echo.EndPoint).Ok);
    }

    [Fact]
    public void DefaultStrict_WithNothingAllowed_NeverReadsTheListenerTable()
    {
        var reads = 0;
        using var echo = new EchoServer(IPAddress.Loopback);
        using var guard = new LoopbackGuard(E, new LoopbackOptions { RefreshInterval = TimeSpan.FromSeconds(1) }, () => _apps, () => new HashSet<ushort>(), readListeners: () =>
        {
            Interlocked.Increment(ref reads);
            return ListenerTable.Read();
        });
        guard.Start();
        Thread.Sleep(2500);
        Assert.Equal(0, Volatile.Read(ref reads));
        Assert.False(Environment2.Tcp(echo.EndPoint).Ok);

        // Allowing a program starts the checks.
        guard.UpdateOptions(guard.Options with { AllowedPrograms = [Environment.ProcessPath!] });
        Assert.True(Environment2.Tcp(echo.EndPoint).Ok);
        Assert.True(Volatile.Read(ref reads) >= 1);
    }

    [Fact]
    public void ListenerExit_RevokesAtOnce_WithoutWaitingForTheTimer()
    {
        using var listener = ListenerProcess.Start();
        var ep = new IPEndPoint(IPAddress.Loopback, listener.Port);
        using var guard = NewGuard(Slow);
        guard.Start();
        Assert.True(Environment2.Tcp(ep).Ok);

        var revoked = new ManualResetEventSlim();
        guard.Refreshed += decisions =>
        {
            if (!E.PermittedPaths(LoopbackGuard.Group).Contains(new VerifiedPath.LoopbackService(listener.Port)))
            {
                revoked.Set();
            }
        };

        var sw = Stopwatch.StartNew();
        listener.Kill();
        Assert.True(revoked.Wait(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken), "permit not revoked after listener exit");
        Environment2.Observe(nameof(ListenerExit_RevokesAtOnce_WithoutWaitingForTheTimer), "exitToRevokeMs", sw.ElapsedMilliseconds);

        // Someone else takes the same port: still blocked until classified, and a
        // forwarder there would stay blocked.
        using var takeover = new EchoServer(IPAddress.Loopback, listener.Port);
        Assert.False(Environment2.Tcp(ep).Ok, "port taken over after owner exit must not inherit the permit");
    }

    [Fact]
    public void ReclassifiedPort_CutsExistingConnection()
    {
        using var echo = new EchoServer(IPAddress.Loopback);
        using var guard = NewGuard(Slow);
        guard.Start();
        using var held = new HeldConnection(echo.EndPoint);
        Assert.True(held.Connect.Ok);
        Assert.True(held.Ping().Ok);

        var self = Path.GetFileNameWithoutExtension(Environment.ProcessPath!);
        guard.UpdateOptions(guard.Options with { ExtraForwarders = [self] });
        var ping = held.Ping();
        Environment2.Observe(nameof(ReclassifiedPort_CutsExistingConnection), "pingAfterRevoke", ping);
        Assert.False(ping.Ok, "existing connection survived revocation");
    }

    [Fact]
    public void LoopbackChanges_DoNotDisturbTheProxyPermit()
    {
        using var proxy = new EchoServer(IPAddress.Loopback);
        E.SetPermits(_apps, [new VerifiedPath.LoopbackProxy((ushort)proxy.EndPoint.Port)]);
        using var held = new HeldConnection(proxy.EndPoint);
        Assert.True(held.Ping().Ok);

        using var other = new EchoServer(IPAddress.Loopback);
        using var guard = NewGuard(Slow, (ushort)proxy.EndPoint.Port);
        guard.Start();
        guard.UpdateOptions(guard.Options with { Mode = LoopbackMode.Strict });
        guard.UpdateOptions(guard.Options with { Mode = LoopbackMode.Balanced });
        Assert.True(held.Ping().Ok, "proxy connection was disturbed by loopback permit changes");
        Assert.DoesNotContain(guard.Decisions, d => d.Port == proxy.EndPoint.Port);
        Assert.Empty(E.QueryState(_apps).Problems);
    }

    [Fact]
    public void ListenerTable_SeesOwnListenerWithImagePath()
    {
        using var echo = new EchoServer(IPAddress.Loopback);
        var mine = ListenerTable.Read().Where(l => l.Port == echo.EndPoint.Port).ToList();
        var row = Assert.Single(mine);
        Assert.Equal(Environment.ProcessId, row.Pid);
        Assert.Equal(Environment.ProcessPath, row.ImagePath, ignoreCase: true);
        Assert.NotNull(row.StartTimeUtc);
    }

    private sealed class ListenerProcess : IDisposable
    {
        private readonly Process _process;

        private ListenerProcess(Process process, int port)
        {
            _process = process;
            Port = (ushort)port;
        }

        public ushort Port { get; }

        public static ListenerProcess Start()
        {
            var psi = new ProcessStartInfo(Environment2.ProbePath) { RedirectStandardOutput = true, UseShellExecute = false };
            foreach (var a in new[] { "listen", "127.0.0.1", "0" })
            {
                psi.ArgumentList.Add(a);
            }

            var p = Process.Start(psi)!;
            var line = p.StandardOutput.ReadLineAsync();
            if (!line.Wait(15_000) || line.Result is null)
            {
                p.Kill();
                throw new InvalidOperationException("listener did not start");
            }

            var port = System.Text.Json.JsonDocument.Parse(line.Result).RootElement.GetProperty("port").GetInt32();
            return new ListenerProcess(p, port);
        }

        public void Kill()
        {
            if (!_process.HasExited)
            {
                _process.Kill();
                _process.WaitForExit(10_000);
            }
        }

        public void Dispose()
        {
            Kill();
            _process.Dispose();
        }
    }
}
