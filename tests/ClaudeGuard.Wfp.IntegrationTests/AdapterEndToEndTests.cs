using System.Diagnostics;
using System.Net;
using ClaudeGuard.Adapters;
using ClaudeGuard.Protection;
using Xunit;

namespace ClaudeGuard.Wfp.IntegrationTests;

/// <summary>
/// v0.2 adapter evidence end to end against the real BFE. The "Mihomo core" is a copy of
/// the test probe named verge-mihomo.exe: a real process (found by the real process
/// snapshot) that owns a real loopback proxy port and serves a Clash-style controller on
/// a real named pipe. The real verifier, probe, listener table and WFP enforcement decide.
/// A mode switch to "direct" raises no system event; re-verification must revoke at once.
/// </summary>
[Collection(WfpCollection.Name)]
public sealed class AdapterEndToEndTests : IDisposable
{
    private static readonly WfpPolicyKeys Keys = new(
        new Guid("d1f0a6c2-58e3-4b7a-a1c4-9e2b7f3d6a80"),
        new Guid("d1f0a6c2-58e3-4b7a-a1c4-9e2b7f3d6a81"),
        "ClaudeGuard adapter test");

    private readonly string[] _apps = [AppEgressPolicy.NormalizePath(Environment2.ProbePath)];
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "cg-fake-mihomo-" + Guid.NewGuid().ToString("N"));
    private readonly string _pipe = $"{ControllerProbe.PipePrefix}-cgtest-{Guid.NewGuid():N}";
    private Process? _core;

    public AdapterEndToEndTests()
    {
        Environment2.RequireWfp();
        Cleanup();
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private string ModeFile => Path.Combine(_dir, "mode.txt");

    private ushort StartFakeCore()
    {
        var probeDir = Path.GetDirectoryName(Environment2.ProbePath)!;
        Directory.CreateDirectory(_dir);
        foreach (var f in Directory.GetFiles(probeDir))
        {
            var name = Path.GetFileName(f);
            File.Copy(f, Path.Combine(_dir, name.Equals("ClaudeGuard.TestProbe.exe", StringComparison.OrdinalIgnoreCase) ? "verge-mihomo.exe" : name));
        }

        File.WriteAllText(ModeFile, "rule");
        var psi = new ProcessStartInfo(Path.Combine(_dir, "verge-mihomo.exe")) { RedirectStandardOutput = true, UseShellExecute = false };
        foreach (var a in new[] { "fake-clash", _pipe, ModeFile })
        {
            psi.ArgumentList.Add(a);
        }

        _core = Process.Start(psi)!;
        var line = _core.StandardOutput.ReadLineAsync(Ct).AsTask();
        if (!line.Wait(15_000, Ct) || line.Result is null)
        {
            throw new InvalidOperationException("fake core did not start");
        }

        return (ushort)System.Text.Json.JsonDocument.Parse(line.Result).RootElement.GetProperty("port").GetInt32();
    }

    [Fact]
    public async Task ClashEvidence_Permits_ModeDirectRevokes_CoreExitRevokes()
    {
        var port = StartFakeCore();
        var proxyPort = new IPEndPoint(IPAddress.Loopback, port);
        var options = new PathVerificationOptions { Source = "Adapters", EvidenceTtlSeconds = 5 };

        // Only our test pipe is considered, whatever else runs on the machine.
        var verifier = new AdapterPathVerifier(() => options, probe: new ControllerProbe(pipeNames: () => [_pipe]));

        var direct = await verifier.VerifyAsync(Ct);
        Environment2.Observe(nameof(ClashEvidence_Permits_ModeDirectRevokes_CoreExitRevokes), "evidence", new { direct.Paths, direct.Fingerprint, direct.Notes, direct.ExpiresUtc });
        Assert.Equal([new VerifiedPath.LoopbackProxy(port)], direct.Paths);
        Assert.Contains(direct.Owners, o => o.Pid == _core!.Id);
        Assert.NotNull(direct.ExpiresUtc);

        var enforcement = WfpEnforcement.Open(Keys);
        try
        {
            var controller = new ProtectionController(new WfpEnforcementAdapter(enforcement), verifier, () => _apps, TimeSpan.FromMilliseconds(200));
            await controller.StartAsync(Ct);
            Assert.Equal(ProtectionState.PathPermitted, controller.Status.State);
            Assert.True(Environment2.Tcp(proxyPort).Ok);

            // The user switches the core to DIRECT: no system event, only re-verification.
            File.WriteAllText(ModeFile, "direct");
            var sw = Stopwatch.StartNew();
            await controller.ReevaluateAsync("evidence expired", Ct);
            Environment2.Observe(nameof(ClashEvidence_Permits_ModeDirectRevokes_CoreExitRevokes), "directRevokeMs", sw.ElapsedMilliseconds);
            Assert.Equal(ProtectionState.Blocked, controller.Status.State);
            Assert.Contains(controller.Status.Evidence.Notes, n => n.Contains("DIRECT", StringComparison.Ordinal));
            Assert.False(Environment2.Tcp(proxyPort).Ok);

            File.WriteAllText(ModeFile, "rule");
            await controller.ReevaluateAsync("evidence expired", Ct);
            Assert.Equal(ProtectionState.PathPermitted, controller.Status.State);
            Assert.True(Environment2.Tcp(proxyPort).Ok);

            // The core exits: its pipe and port are gone.
            _core!.Kill();
            await _core.WaitForExitAsync(Ct);
            await controller.ReevaluateAsync("path owner exited", Ct);
            Assert.Equal(ProtectionState.Blocked, controller.Status.State);
            Assert.False(Environment2.Tcp(proxyPort).Ok);
        }
        finally
        {
            enforcement.Dispose();
        }
    }

    [Fact]
    public async Task Impostor_PipeNotServedByTheCore_IsNotEvidence()
    {
        var port = StartFakeCore();

        // The test process serves a second pipe with the same prefix; it is not a core.
        var impostorName = $"{ControllerProbe.PipePrefix}-cgtest-impostor-{Guid.NewGuid():N}";
        await using var impostor = new System.IO.Pipes.NamedPipeServerStream(impostorName, System.IO.Pipes.PipeDirection.InOut, 1,
            System.IO.Pipes.PipeTransmissionMode.Byte, System.IO.Pipes.PipeOptions.Asynchronous);
        _ = impostor.WaitForConnectionAsync(Ct);

        var options = new PathVerificationOptions { Source = "Adapters" };
        var verifier = new AdapterPathVerifier(() => options, probe: new ControllerProbe(pipeNames: () => [impostorName]));
        var e = await verifier.VerifyAsync(Ct);
        Environment2.Observe(nameof(Impostor_PipeNotServedByTheCore_IsNotEvidence), "evidence", new { e.Paths, e.Notes });
        Assert.False(e.HasPath);
        Assert.Contains(e.Notes, n => n.Contains("not a running Mihomo core", StringComparison.Ordinal));
        _ = port;
    }

    public void Dispose()
    {
        if (_core is { HasExited: false })
        {
            _core.Kill();
            _core.WaitForExit(10_000);
        }

        _core?.Dispose();
        Cleanup();
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    private static void Cleanup()
    {
        using var engine = WfpEngine.Open("ClaudeGuard adapter test cleanup", dynamic: false);
        AppEgressPolicy.RemoveAll(engine, Keys);
    }
}
