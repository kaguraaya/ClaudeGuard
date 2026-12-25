using System.Net;
using ClaudeGuard.Adapters;
using ClaudeGuard.Protection;
using ClaudeGuard.Wfp;
using ClaudeGuard.Wfp.Loopback;
using Xunit;

namespace ClaudeGuard.Tests;

[Collection("UserSettingsFile")] // reads the global user settings and the user hold
public class CustomCoreTests
{
    private static readonly DateTime T = new(2026, 12, 25, 0, 0, 0, DateTimeKind.Utc);
    private static readonly TimeSpan Ttl = TimeSpan.FromSeconds(5);
    private const string Exe = @"C:\Program Files\OtherClient\core\mihomo.exe";

    private static ulong Luid(uint index) => 0x1000 + index;

    private static ListenerInfo L(ushort port, int pid) => new(IPAddress.Loopback, port, pid, "x", T);

    private static CoreProcess Core(int pid = 40, string path = Exe) => new("mihomo", pid, T, path, "1.19");

    private static CustomCoreSpec Spec(string controller = "pipe:other-mihomo", string? tun = null, params ushort[] ports) =>
        CustomCoreSpec.From(new CustomCoreOptions { Name = "Other", Executable = Exe, Controller = controller, TunAdapter = tun, ProxyPorts = [.. ports] }).Spec!;

    private static ControllerFact Mihomo(string mode = "rule", bool? tun = true, string? device = "OtherTun", int pid = 40, params ushort[] ports) =>
        new("custom-pipe", "other-mihomo", pid, "v1.19", mode, tun, device, ports, SelectionOutcome.NotApplicable);

    private static SystemSnapshot Snap(bool tunUp = true, params CoreProcess[] cores) =>
        new(cores.Length == 0 ? [Core()] : cores, tunUp ? [new NetworkAdapterFact("OtherTun", true, 30)] : [], T);

    private static PathEvidence Decide(ProxyObservation? o, params ListenerInfo[] listeners) =>
        AdapterPathVerifier.Decide(o is null ? [] : [o], listeners, Luid, Ttl, T);

    [Theory]
    [InlineData("pipe:other-mihomo", "other-mihomo", null)]
    [InlineData("127.0.0.1:9090", null, (ushort)9090)]
    [InlineData("localhost:9097", null, (ushort)9097)]
    public void Spec_AcceptsAPipeOrALoopbackPort(string controller, string? pipe, ushort? port)
    {
        var (spec, problem) = CustomCoreSpec.From(new CustomCoreOptions { Executable = Exe, Controller = controller });
        Assert.Null(problem);
        Assert.Equal(pipe, spec!.PipeName);
        Assert.Equal(port, spec.ControllerPort);
        Assert.Equal("mihomo", spec.ProcessName);
    }

    [Theory]
    [InlineData(Exe, "192.168.1.2:9090")]          // never a LAN address
    [InlineData(Exe, "http://127.0.0.1:9090")]
    [InlineData(Exe, "pipe:bad name")]
    [InlineData(Exe, "")]
    [InlineData(@"mihomo.exe", "pipe:x")]          // not a full path
    [InlineData(@"C:\cores\mihomo", "pipe:x")]     // not an .exe
    [InlineData(@"C:\cores\*.exe", "pipe:x")]
    [InlineData(@"C:\cores\..\mihomo.exe", "pipe:x")]
    public void Spec_RejectsAnythingElse_AndSaysSo(string exe, string controller)
    {
        var (spec, problem) = CustomCoreSpec.From(new CustomCoreOptions { Executable = exe, Controller = controller });
        Assert.Null(spec);
        Assert.Contains("custom core not used", problem, StringComparison.Ordinal);
    }

    [Fact]
    public void Spec_EmptyExecutable_IsOff() => Assert.Equal((null, null), CustomCoreSpec.From(new CustomCoreOptions()));

    [Fact]
    public void OnlyAProcessFromTheExactPathCounts()
    {
        Assert.Null(CustomCoreClassifier.Classify(Snap(true, Core(path: @"C:\Users\x\Downloads\mihomo.exe")), Spec(), Mihomo(), null));
        Assert.NotNull(CustomCoreClassifier.Classify(Snap(true, Core(path: Exe.ToUpperInvariant())), Spec(), Mihomo(), null));
    }

    [Fact]
    public void TunAndPorts_PermittedOnPositiveEvidence()
    {
        var o = CustomCoreClassifier.Classify(Snap(), Spec(), Mihomo(ports: 7890), null);
        var e = Decide(o, L(7890, 40));
        Assert.Equal([new VerifiedPath.Interface(Luid(30)), new VerifiedPath.LoopbackProxy(7890)], e.Paths);
        Assert.Contains(e.Notes, n => n.StartsWith("Custom core 'Other': TUN 'OtherTun' permitted", StringComparison.Ordinal));
        Assert.Contains("tun:Custom:", e.Fingerprint, StringComparison.Ordinal);
    }

    [Fact]
    public void WithoutAnsweringController_NothingIsPermitted()
    {
        var o = CustomCoreClassifier.Classify(Snap(), Spec(tun: "OtherTun", ports: 7890), null, "pipe 'other-mihomo' not found");
        var e = Decide(o, L(7890, 40));
        Assert.False(e.HasPath);
        Assert.Contains(e.Notes, n => n.Contains("controller not available", StringComparison.Ordinal));
    }

    [Fact]
    public void ControllerFromAnotherProcess_IsRejected()
    {
        var o = CustomCoreClassifier.Classify(Snap(), Spec(), Mihomo(pid: 999, ports: 7890), null);
        Assert.Null(o!.Controller);
        Assert.False(Decide(o, L(7890, 40)).HasPath);
    }

    [Theory]
    [InlineData("direct")]
    public void DirectMode_NoPermit_AndTheCauseIsRecorded(string mode)
    {
        var e = Decide(CustomCoreClassifier.Classify(Snap(), Spec(), Mihomo(mode, ports: 7890), null), L(7890, 40));
        Assert.False(e.HasPath);
        Assert.Contains(WithheldReason.Direct, e.Withheld);
    }

    [Fact]
    public void PortOwnedBySomeoneElse_NotPermitted()
    {
        var e = Decide(CustomCoreClassifier.Classify(Snap(false), Spec(ports: 7890), Mihomo(tun: false, device: null), null), L(7890, 40), L(7890, 77));
        Assert.False(e.HasPath);
        Assert.Contains(e.Notes, n => n.Contains("owned by another process", StringComparison.Ordinal));
    }

    [Fact]
    public void ConfiguredTunAlias_MustNotContradictTheController()
    {
        var o = CustomCoreClassifier.Classify(Snap(), Spec(tun: "SomethingElse"), Mihomo(), null);
        Assert.False(Decide(o).HasPath);
        Assert.Contains(o!.Unknowns, u => u.Contains("not the configured 'SomethingElse'", StringComparison.Ordinal));
    }

    [Fact]
    public void ControllerSilentAboutTun_UsesTheConfiguredAlias_AndSaysItIsNotConfirmed()
    {
        // sing-box's Clash API reports the mode but not TUN.
        var o = CustomCoreClassifier.Classify(Snap(), Spec(tun: "OtherTun"), Mihomo(tun: null, device: null), null);
        var e = Decide(o);
        Assert.Equal([new VerifiedPath.Interface(Luid(30))], e.Paths);
        Assert.Contains(o!.Unknowns, u => u.Contains("not confirmed by the core", StringComparison.Ordinal));
    }

    [Fact]
    public void ControllerSaysTunOff_ConfiguredAliasIsNotUsed()
    {
        var o = CustomCoreClassifier.Classify(Snap(), Spec(tun: "OtherTun"), Mihomo(tun: false, device: null), null);
        Assert.False(Decide(o).HasPath);
    }

    [Fact]
    public async Task Verifier_AsksOnlyTheConfiguredPipe_OfTheCoreProcess()
    {
        var probe = new ControllerClassificationTests.RecordingProbe { NamedPipe = Mihomo(ports: 7890) };
        var options = new PathVerificationOptions { CustomCore = new CustomCoreOptions { Name = "Other", Executable = Exe, Controller = "pipe:other-mihomo" } };
        var verifier = new AdapterPathVerifier(() => options, () => Snap(), probe, _ => (null, null), () => [L(7890, 40)], Luid, () => T);
        var e = await verifier.VerifyAsync(TestContext.Current.CancellationToken);
        var call = Assert.Single(probe.NamedPipeCalls);
        Assert.Equal("other-mihomo", call.Item1);
        Assert.Equal([40], call.Item2);
        Assert.Empty(probe.PipeCorePids);   // no Clash Verge Rev core: its pipes are not touched
        Assert.True(e.HasPath);

        options.Clients = ["ClashVergeRev"];
        var refused = await new SelectingPathVerifier(() => options, verifier, verifier).VerifyAsync(TestContext.Current.CancellationToken);
        Assert.False(refused.HasPath);
        Assert.Contains(WithheldReason.Client, refused.Withheld);
    }

    [Fact]
    public async Task LoopbackController_WithTwoProcessesFromThePath_OnlyThePortOwnerCounts()
    {
        // Real probe: the controller port's owner decides which process may answer; the other
        // process from the same path owns the proxy port, so that port is not permitted.
        var listeners = new[] { L(9090, 41), L(7890, 40) };
        var probe = new ControllerProbe(pipeNames: () => [], listeners: () => listeners);
        var options = new PathVerificationOptions { CustomCore = new CustomCoreOptions { Executable = Exe, Controller = "127.0.0.1:9090" } };
        var verifier = new AdapterPathVerifier(() => options, () => Snap(false, Core(40), Core(41)), probe, _ => (null, null), () => listeners, Luid, () => T);
        var e = await verifier.VerifyAsync(TestContext.Current.CancellationToken);
        Assert.False(e.HasPath); // nothing really listens on 9090 here: no answer, nothing permitted
        Assert.Contains(e.Notes, n => n.Contains("controller not available", StringComparison.Ordinal) && n.Contains("not owned (only) by the core", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Verifier_SaysWhenTheCustomCoreIsNotRunning_OrMisconfigured()
    {
        var probe = new ControllerClassificationTests.RecordingProbe();
        var options = new PathVerificationOptions { CustomCore = new CustomCoreOptions { Executable = Exe, Controller = "pipe:x" } };
        var verifier = new AdapterPathVerifier(() => options, () => new SystemSnapshot([], [], T), probe, _ => (null, null), () => [], Luid, () => T);
        var e = await verifier.VerifyAsync(TestContext.Current.CancellationToken);
        Assert.Contains(e.Notes, n => n.Contains("Custom core 'Custom': not running", StringComparison.Ordinal));
        Assert.Empty(probe.NamedPipeCalls);

        options.CustomCore.Controller = "10.0.0.1:9090";
        e = await verifier.VerifyAsync(TestContext.Current.CancellationToken);
        Assert.Contains(e.Notes, n => n.Contains("custom core not used", StringComparison.Ordinal));
    }
}
