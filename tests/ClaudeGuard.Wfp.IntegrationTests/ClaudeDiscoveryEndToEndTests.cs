using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using ClaudeGuard.Apps;
using ClaudeGuard.Protection;
using Xunit;

namespace ClaudeGuard.Wfp.IntegrationTests;

/// <summary>
/// v0.2 Claude identity end to end against the real BFE and the real file-system and
/// process-start notifications. The "Claude Code CLI" is a copy of the test probe named
/// claude.exe in a throw-away profile folder; nothing outside the temp folder is scanned.
/// </summary>
[Collection(WfpCollection.Name)]
public sealed class ClaudeDiscoveryEndToEndTests : IDisposable
{
    private static readonly WfpPolicyKeys Keys = new(
        new Guid("d1f0a6c2-58e3-4b7a-a1c4-9e2b7f3d6a90"),
        new Guid("d1f0a6c2-58e3-4b7a-a1c4-9e2b7f3d6a91"),
        "ClaudeGuard discovery test");

    // Not under %TEMP%: on CI runners it is an 8.3 short path, while Windows reports a
    // process image by its long path.
    private readonly string _root = Path.Combine(AppContext.BaseDirectory, "cg-claude-" + Guid.NewGuid().ToString("N"));
    private readonly List<Process> _processes = [];
    private readonly TcpListener _proxy = new(IPAddress.Loopback, 0);
    private readonly TcpListener _other = new(IPAddress.Loopback, 0);

    public ClaudeDiscoveryEndToEndTests()
    {
        Environment2.RequireWfp();
        Cleanup();
        Directory.CreateDirectory(Profile);
        Directory.CreateDirectory(WindowsApps);
        _proxy.Start();
        _other.Start();
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private string Profile => Path.Combine(_root, "Users", "alice");

    private string WindowsApps => Path.Combine(_root, "Program Files", "WindowsApps");

    private IPEndPoint ProxyEp => (IPEndPoint)_proxy.LocalEndpoint;

    private IPEndPoint OtherEp => (IPEndPoint)_other.LocalEndpoint;

    /// <summary>The proxy port is the verified path; any other destination stays blocked.</summary>
    private sealed class FixedPath(ushort port) : IPathVerifier
    {
        public Task<PathEvidence> VerifyAsync(CancellationToken cancellationToken) =>
            Task.FromResult(new PathEvidence([new VerifiedPath.LoopbackProxy(port)], $"lo:{port}", "test", []));
    }

    private (ClaudeAppMonitor Monitor, AppRegistry Registry, ProtectionController Controller, WfpEnforcement Enforcement) Start(Func<string, SignerInfo> verify)
    {
        var registry = new AppRegistry([]);
        var discovery = new ClaudeAppDiscovery(new DiscoveryRoots(WindowsApps, [Profile], []), verify, new DiscoveryOptions { Enabled = true });
        var enforcement = WfpEnforcement.Open(Keys);
        var controller = new ProtectionController(new WfpEnforcementAdapter(enforcement), new FixedPath((ushort)ProxyEp.Port), () => registry.Current, TimeSpan.Zero);
        var monitor = new ClaudeAppMonitor(discovery, registry, _ => controller.AppsChangedAsync("test", Ct));
        monitor.Start();
        controller.StartAsync(Ct).GetAwaiter().GetResult();
        return (monitor, registry, controller, enforcement);
    }

    /// <summary>Copies the probe (and its runtime files) into <paramref name="dir"/>, the executable named <paramref name="exeName"/>.</summary>
    private static string InstallProbeAs(string dir, string exeName)
    {
        var probeDir = Path.GetDirectoryName(Environment2.ProbePath)!;
        Directory.CreateDirectory(dir);
        foreach (var f in Directory.GetFiles(probeDir).Where(f => !f.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)))
        {
            File.Copy(f, Path.Combine(dir, Path.GetFileName(f)), overwrite: true);
        }

        // The executable last, under a temporary name, then renamed: an installer's atomic move.
        var exe = Path.Combine(dir, exeName);
        var tmp = exe + ".partial";
        File.Copy(Environment2.ProbePath, tmp, overwrite: true);
        File.Move(tmp, exe, overwrite: true);
        return exe;
    }

    private static ProbeResult Connect(string exe, IPEndPoint ep)
    {
        using var p = Process.Start(new ProcessStartInfo(exe, ["tcp", ep.Address.ToString(), ep.Port.ToString(), "3000"])
        {
            RedirectStandardOutput = true,
            UseShellExecute = false,
        })!;
        var output = p.StandardOutput.ReadToEnd();
        p.WaitForExit(20_000);
        return ProbeResult.Parse(output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Last());
    }

    private static async Task<long> WaitUntil(Func<bool> condition, int timeoutMs = 15_000)
    {
        var sw = Stopwatch.StartNew();
        while (!condition())
        {
            if (sw.ElapsedMilliseconds > timeoutMs)
            {
                return -1;
            }

            await Task.Delay(20, Ct);
        }

        return sw.ElapsedMilliseconds;
    }

    private static bool Blocked(WfpEnforcement e, string path) =>
        e.QueryState([AppEgressPolicy.NormalizePath(path)]).Apps.Single().FullyBlocked;

    [Fact]
    public async Task NewCli_IsBlockedBeforeItsFirstStart_AndStaysBlockedAcrossAnInPlaceUpdate()
    {
        var (monitor, registry, controller, enforcement) = Start(AuthenticodeSigner.Verify);
        using var m = monitor;
        using var e = enforcement;
        Assert.Empty(registry.Current);

        // Install: .local\bin does not exist yet (the profile folder is watched for it).
        var bin = Path.Combine(Profile, ".local", "bin");
        var cli = InstallProbeAs(bin, "claude.exe");
        var ms = await WaitUntil(() => registry.Current.Contains(AppEgressPolicy.NormalizePath(cli)) && Blocked(e, cli));
        Environment2.Observe(nameof(NewCli_IsBlockedBeforeItsFirstStart_AndStaysBlockedAcrossAnInPlaceUpdate), "installToBlockMs", ms);
        Assert.True(ms >= 0, "the new claude.exe was not registered");
        Assert.Equal(ProtectionState.PathPermitted, controller.Status.State);

        // First start: only the verified path is reachable.
        Assert.False(Connect(cli, OtherEp).Ok);
        Assert.True(Connect(cli, ProxyEp).Ok);

        // In-place update: the running binary is renamed aside, the new one moved in.
        var backup = cli + ".old.1766400000000";
        File.Move(cli, backup);
        Assert.True(Blocked(e, cli)); // path-based Block survives the file's absence
        InstallProbeAs(bin, "claude.exe");
        var both = await WaitUntil(() => registry.Current.Contains(AppEgressPolicy.NormalizePath(cli)) && registry.Current.Contains(AppEgressPolicy.NormalizePath(backup)) && Blocked(e, backup));
        Environment2.Observe(nameof(NewCli_IsBlockedBeforeItsFirstStart_AndStaysBlockedAcrossAnInPlaceUpdate), "updateRegisteredMs", both);
        Assert.True(both >= 0);
        Assert.True(Blocked(e, cli));
        Assert.False(Connect(cli, OtherEp).Ok);
        Assert.False(Connect(backup, OtherEp).Ok);
        Assert.True(Connect(cli, ProxyEp).Ok);

        // The backup is deleted: it leaves the set (no "missing executable" fault), its Block lingers.
        File.Delete(backup);
        Assert.True(await WaitUntil(() => !registry.Current.Contains(AppEgressPolicy.NormalizePath(backup))) >= 0);
        Assert.Contains(AppEgressPolicy.NormalizePath(backup), registry.Lingering);
        Assert.True(Blocked(e, backup));
        await controller.RepairLockAsync("test", Ct);
        Assert.Equal(ProtectionState.PathPermitted, controller.Status.State);
    }

    [Fact]
    public async Task ProcessStartFallback_RegistersASignedClaudeStartedFromAnUnlistedFolder()
    {
        var unlisted = Path.Combine(_root, "elsewhere");
        var exe = InstallProbeAs(unlisted, "claude.exe");

        // The probe is not Anthropic-signed; stand in for the signature check on this one path only.
        var (monitor, registry, _, enforcement) = Start(p => string.Equals(p, exe, StringComparison.OrdinalIgnoreCase)
            ? new SignerInfo(true, "CN=\"Anthropic, PBC\", O=\"Anthropic, PBC\"", null)
            : AuthenticodeSigner.Verify(p));
        using var m = monitor;
        using var e = enforcement;
        Environment2.Observe(nameof(ProcessStartFallback_RegistersASignedClaudeStartedFromAnUnlistedFolder), "processStartWatch", new { monitor.ProcessStartWatchActive, monitor.ProcessStartWatchProblem });
        Assert.True(monitor.ProcessStartWatchActive);
        Assert.Empty(registry.Current);

        // A long-running instance: registered when Windows reports its start.
        var sw = Stopwatch.StartNew();
        var p = Process.Start(new ProcessStartInfo(exe, ["listen", "127.0.0.1", "0"]) { RedirectStandardOutput = true, UseShellExecute = false })!;
        _processes.Add(p);
        var ms = await WaitUntil(() => registry.Current.Contains(AppEgressPolicy.NormalizePath(exe)) && Blocked(e, exe));
        Environment2.Observe(nameof(ProcessStartFallback_RegistersASignedClaudeStartedFromAnUnlistedFolder), "startToBlockMs", new { ms, total = sw.ElapsedMilliseconds });
        Assert.True(ms >= 0, "the unlisted claude.exe was not registered after it started");
        Assert.Equal(ClaudeAppKind.RunningOther, Assert.Single(registry.Discovered).Kind);
        Assert.False(Connect(exe, OtherEp).Ok);

        // An unsigned claude.exe elsewhere is never registered (not Claude).
        var stranger = InstallProbeAs(Path.Combine(_root, "stranger"), "claude.exe");
        var q = Process.Start(new ProcessStartInfo(stranger, ["listen", "127.0.0.1", "0"]) { RedirectStandardOutput = true, UseShellExecute = false })!;
        _processes.Add(q);
        await Task.Delay(1500, Ct);
        await monitor.ScanAsync("test");
        Assert.DoesNotContain(AppEgressPolicy.NormalizePath(stranger), registry.Current);
    }

    public void Dispose()
    {
        foreach (var p in _processes)
        {
            try
            {
                if (!p.HasExited)
                {
                    p.Kill();
                    p.WaitForExit(10_000);
                }
            }
            catch (InvalidOperationException)
            {
            }

            p.Dispose();
        }

        _proxy.Stop();
        _other.Stop();
        Cleanup();
        try { Directory.Delete(_root, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    private static void Cleanup()
    {
        using var engine = WfpEngine.Open("ClaudeGuard discovery test cleanup", dynamic: false);
        AppEgressPolicy.RemoveAll(engine, Keys);
    }
}
