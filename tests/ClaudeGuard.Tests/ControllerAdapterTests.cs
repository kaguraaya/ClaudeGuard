using System.Net;
using System.Net.Sockets;
using System.Text;
using ClaudeGuard.Adapters;
using ClaudeGuard.Protection;
using ClaudeGuard.Wfp;
using ClaudeGuard.Wfp.Loopback;
using Xunit;

namespace ClaudeGuard.Tests;

public class ClashApiJsonTests
{
    [Fact]
    public void Configs_KeepsOnlyWhitelistedFields()
    {
        // Shape of Mihomo's /configs, including fields that must never surface.
        var json = """
            {"port":0,"socks-port":7891,"redir-port":0,"tproxy-port":0,"mixed-port":7897,
             "authentication":["secret-user:secret-pass"],"skip-auth-prefixes":["127.0.0.1/8"],
             "lan-allowed-ips":["10.1.2.3/32"],"allow-lan":false,"bind-address":"*",
             "mode":"rule","log-level":"info","ipv6":true,
             "tun":{"enable":true,"device":"Meta","stack":"mixed","dns-hijack":["any:53"],"auto-route":true,"route-exclude-address":["9.9.9.9/32"]},
             "interface-name":"","geox-url":{"mmdb":"https://geo.example/x"}}
            """;
        var c = ClashApiJson.ParseConfigs(Encoding.UTF8.GetBytes(json))!.Value;
        Assert.Equal("rule", c.Mode);
        Assert.True(c.TunEnabled);
        Assert.Equal("Meta", c.TunDevice);
        Assert.Equal([(ushort)7891, 7897], c.Ports.Order().ToArray());

        var fact = new ControllerFact("mihomo-pipe", "verge-mihomo-x", 1, "v1.19", c.Mode, c.TunEnabled, c.TunDevice, c.Ports, SelectionOutcome.NotApplicable);
        var text = fact.ToString();
        foreach (var leaked in new[] { "secret", "10.1.2.3", "9.9.9.9", "geo.example" })
        {
            Assert.DoesNotContain(leaked, text, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void Configs_SingBoxShape()
    {
        // sing-box reports ports 0 and tun null; only the mode matters.
        var json = """{"port":0,"socks-port":0,"redir-port":0,"tproxy-port":0,"mixed-port":0,"allow-lan":false,"bind-address":"*","mode":"Rule","mode-list":["Rule","Global","Direct"],"log-level":"error","ipv6":false,"tun":null}""";
        var c = ClashApiJson.ParseConfigs(Encoding.UTF8.GetBytes(json))!.Value;
        Assert.Equal("Rule", c.Mode);
        Assert.Null(c.TunEnabled);
        Assert.Empty(c.Ports);
    }

    [Theory]
    [InlineData("""{"version":"sing-box 1.12.0","premium":true,"meta":true}""", "sing-box 1.12.0")]
    [InlineData("""{"meta":true,"version":"v1.19.17"}""", "v1.19.17")]
    [InlineData("""{"hello":"world"}""", null)]
    [InlineData("""not json""", null)]
    [InlineData("""["version"]""", null)]
    public void Version(string json, string? expected) =>
        Assert.Equal(expected, ClashApiJson.ParseVersion(Encoding.UTF8.GetBytes(json)));

    [Fact]
    public void Proxy_OnlyTypeAndNow()
    {
        var json = """{"all":["node-a","node-b"],"history":[{"time":"x","delay":10}],"name":"GLOBAL","now":"Auto","type":"Selector","udp":true}""";
        Assert.Equal(("Selector", "Auto"), ClashApiJson.ParseProxy(Encoding.UTF8.GetBytes(json)));
    }

    [Theory]
    [InlineData("rule", SelectionOutcome.NotApplicable, true)]
    [InlineData("Rule", SelectionOutcome.NotApplicable, true)]
    [InlineData("direct", SelectionOutcome.NotApplicable, false)]
    [InlineData("Direct", SelectionOutcome.NotApplicable, false)]
    [InlineData("global", SelectionOutcome.Proxied, true)]
    [InlineData("global", SelectionOutcome.Direct, false)]
    [InlineData("global", SelectionOutcome.Unknown, null)]
    [InlineData(null, SelectionOutcome.NotApplicable, null)]
    public void RoutesThroughProxy(string? mode, SelectionOutcome selection, bool? expected) =>
        Assert.Equal(expected, new ControllerFact("k", "e", 1, "v", mode, null, null, [], selection).RoutesThroughProxy);
}

/// <summary>Real HTTP over loopback TCP against a fake controller in this process (works on any OS).</summary>
public sealed class ControllerProbeLoopbackTests : IDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly Dictionary<string, string> _routes = new();
    private readonly List<string> _requests = [];
    private readonly CancellationTokenSource _cts = new();

    public ControllerProbeLoopbackTests()
    {
        _listener.Start();
        _ = Serve();
    }

    private ushort Port => (ushort)((IPEndPoint)_listener.LocalEndpoint).Port;

    private static int Me => Environment.ProcessId;

    private IReadOnlyList<ListenerInfo> Owners(params int[] pids) =>
        pids.Select(p => new ListenerInfo(IPAddress.Loopback, Port, p, "x", null)).ToList();

    private async Task Serve()
    {
        while (!_cts.IsCancellationRequested)
        {
            TcpClient client;
            try { client = await _listener.AcceptTcpClientAsync(_cts.Token); }
            catch { return; }

            _ = Task.Run(async () =>
            {
                using (client)
                {
                    var stream = client.GetStream();
                    var reader = new StreamReader(stream, Encoding.ASCII);
                    while (await reader.ReadLineAsync() is { Length: > 0 } line)
                    {
                        var path = line.Split(' ')[1];
                        lock (_requests) _requests.Add(line);
                        while (await reader.ReadLineAsync() is { Length: > 0 }) { }
                        var found = _routes.TryGetValue(path, out var body);
                        body ??= "{}";
                        var bytes = Encoding.UTF8.GetBytes(body);
                        var head = $"HTTP/1.1 {(found ? "200 OK" : "404 Not Found")}\r\nContent-Type: application/json\r\nContent-Length: {bytes.Length}\r\n\r\n";
                        await stream.WriteAsync(Encoding.ASCII.GetBytes(head));
                        await stream.WriteAsync(bytes);
                    }
                }
            });
        }
    }

    [Fact]
    public async Task ReadsWhitelistedFacts_WithGetOnly()
    {
        _routes["/version"] = """{"version":"sing-box 1.12.0"}""";
        _routes["/configs"] = """{"mode":"Rule","mixed-port":0}""";
        var probe = new ControllerProbe(listeners: () => Owners(Me));
        var (fact, problem) = await probe.QueryLoopbackApiAsync(Me, Port, TestContext.Current.CancellationToken);
        Assert.Null(problem);
        Assert.NotNull(fact);
        Assert.Equal("sing-box 1.12.0", fact.Version);
        Assert.Equal(Me, fact.ServerPid);
        Assert.True(fact.RoutesThroughProxy);
        Assert.All(_requests, r => Assert.StartsWith("GET ", r, StringComparison.Ordinal));
    }

    [Fact]
    public async Task PortOwnedBySomeoneElse_IsNeverContacted()
    {
        _routes["/version"] = """{"version":"x"}""";
        var probe = new ControllerProbe(listeners: () => Owners(Me + 1));
        var (fact, problem) = await probe.QueryLoopbackApiAsync(Me, Port, TestContext.Current.CancellationToken);
        Assert.Null(fact);
        Assert.Contains("not owned", problem, StringComparison.Ordinal);
        Assert.Empty(_requests);

        var shared = new ControllerProbe(listeners: () => Owners(Me, Me + 1));
        (fact, _) = await shared.QueryLoopbackApiAsync(Me, Port, TestContext.Current.CancellationToken);
        Assert.Null(fact);
        Assert.Empty(_requests);
    }

    [Fact]
    public async Task NotAController_IsRejected()
    {
        var probe = new ControllerProbe(listeners: () => Owners(Me));
        var (fact, problem) = await probe.QueryLoopbackApiAsync(Me, Port, TestContext.Current.CancellationToken);
        Assert.Null(fact);
        Assert.NotNull(problem);
    }

    [Theory]
    [InlineData("Direct", SelectionOutcome.Direct)]
    [InlineData("Vmess", SelectionOutcome.Proxied)]
    [InlineData("LoadBalance", SelectionOutcome.Unknown)]
    public async Task GlobalMode_FollowsTheSelection(string finalType, SelectionOutcome expected)
    {
        _routes["/version"] = """{"version":"v1.19"}""";
        _routes["/configs"] = """{"mode":"global","tun":{"enable":true}}""";
        _routes["/proxies/GLOBAL"] = """{"type":"Selector","now":"My Group"}""";
        _routes["/proxies/My%20Group"] = """{"type":"URLTest","now":"node 1"}""";
        _routes["/proxies/node%201"] = $$"""{"type":"{{finalType}}","name":"node 1"}""";
        var probe = new ControllerProbe(listeners: () => Owners(Me));
        var (fact, _) = await probe.QueryLoopbackApiAsync(Me, Port, TestContext.Current.CancellationToken);
        Assert.NotNull(fact);
        Assert.Equal(expected, fact.GlobalSelection);
        Assert.Equal(expected switch { SelectionOutcome.Proxied => true, SelectionOutcome.Direct => false, _ => (bool?)null }, fact.RoutesThroughProxy);
        Assert.DoesNotContain("node", fact.ToString(), StringComparison.Ordinal);
    }

    public void Dispose()
    {
        _cts.Cancel();
        _listener.Stop();
        _cts.Dispose();
    }
}

public class ControllerClassificationTests
{
    private static readonly DateTime T = new(2026, 12, 23, 0, 0, 0, DateTimeKind.Utc);
    private const string Dir = @"C:\Tools\v2rayN";

    private static CoreProcess P(string name, int pid, string? path = @"C:\x\core.exe") => new(name, pid, T, path, "1.0");

    private static SystemSnapshot Snap(IEnumerable<CoreProcess> processes, params NetworkAdapterFact[] adapters) => new(processes.ToList(), adapters, T);

    private static ControllerFact Mihomo(string mode = "rule", bool? tun = true, string? device = null, SelectionOutcome sel = SelectionOutcome.NotApplicable, int pid = 10, params ushort[] ports) =>
        new("mihomo-pipe", "verge-mihomo-sidecar-release-x", pid, "v1.19", mode, tun, device, ports, sel);

    private static ControllerFact SingBox(string mode = "Rule", int pid = 20) =>
        new("clash-api-loopback", "127.0.0.1:10814", pid, "sing-box 1.12.0", mode, null, null, [], SelectionOutcome.NotApplicable);

    private static readonly CoreProcess ClashCore = P("verge-mihomo", 10);

    [Fact]
    public void Clash_ControllerConfirmsTun_RemovesAssumptions()
    {
        var o = ClashVergeRevClassifier.Classify(Snap([P("clash-verge", 1), ClashCore], new NetworkAdapterFact("Meta", true, 20)), null, Mihomo(device: "Meta"))!;
        Assert.Equal(PathVerdict.TunUp, o.Verdict);
        Assert.True(o.Checked.HasFlag(EvidenceCheck.Controller | EvidenceCheck.Mode));
        Assert.DoesNotContain(o.Unknowns, u => u.Contains("assumed", StringComparison.Ordinal));
        Assert.Contains(o.Unknowns, u => u.Contains("rule mode", StringComparison.Ordinal));
    }

    [Fact]
    public void Clash_UsesReportedDevice()
    {
        var o = ClashVergeRevClassifier.Classify(Snap([ClashCore], new NetworkAdapterFact("Meta", true, 20), new NetworkAdapterFact("MyTun", true, 21)), null, Mihomo(device: "MyTun"))!;
        Assert.Equal(21u, o.TunAdapter!.IfIndex);
    }

    [Fact]
    public void Clash_TunOnButAdapterMissing_IsExpectedButDown()
    {
        var o = ClashVergeRevClassifier.Classify(Snap([ClashCore]), null, Mihomo())!;
        Assert.Equal(PathVerdict.TunExpectedButDown, o.Verdict);
    }

    [Fact]
    public void Clash_TunOff_IsSystemProxyOnly()
    {
        var o = ClashVergeRevClassifier.Classify(Snap([ClashCore], new NetworkAdapterFact("Meta", true, 20)), null, Mihomo(tun: false, ports: 7897))!;
        Assert.Equal(PathVerdict.SystemProxyOnly, o.Verdict);
        Assert.Equal([(ushort)7897], o.ProxyPorts);
    }

    [Theory]
    [InlineData("direct", SelectionOutcome.NotApplicable)]
    [InlineData("global", SelectionOutcome.Direct)]
    public void Clash_Direct_IsCoreDirect(string mode, SelectionOutcome sel)
    {
        var o = ClashVergeRevClassifier.Classify(Snap([ClashCore], new NetworkAdapterFact("Meta", true, 20)), null, Mihomo(mode, sel: sel))!;
        Assert.Equal(PathVerdict.CoreDirect, o.Verdict);
    }

    [Fact]
    public void Clash_ControllerFromAnotherProcess_IsIgnored()
    {
        var o = ClashVergeRevClassifier.Classify(Snap([ClashCore], new NetworkAdapterFact("Meta", true, 20)), null, Mihomo(pid: 99))!;
        Assert.Null(o.Controller);
        Assert.False(o.Checked.HasFlag(EvidenceCheck.Controller));
        Assert.Contains(o.Unknowns, u => u.Contains("not a listed core", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(10808, false, 10813)]
    [InlineData(10808, true, 10814)]
    [InlineData(2080, true, 2086)]
    [InlineData(0, false, 10813)]
    public void V2rayN_ControllerPort(int socks, bool tun, int expected)
    {
        var s = new V2rayNSettings(tun, true, false, true, false, socks == 0 ? [] : [("socks", socks)]);
        Assert.Equal(expected, V2rayNClassifier.ControllerPort(s));
    }

    [Fact]
    public void V2rayN_SingBoxDirect_IsCoreDirect()
    {
        var snap = Snap([P("v2rayN", 1, Dir + @"\v2rayN.exe"), P("sing-box", 20, Dir + @"\bin\sing_box\sing-box.exe")], new NetworkAdapterFact("singbox_tun", true, 30));
        var settings = new V2rayNSettings(true, true, false, true, false, [("socks", 10808)]);
        var o = V2rayNClassifier.Classify(snap, _ => (settings, null), SingBox("Direct"))!;
        Assert.Equal(PathVerdict.CoreDirect, o.Verdict);
        Assert.Equal([(ushort)10808], o.ProxyPorts);
    }

    [Fact]
    public async Task Observer_AsksOnlyTheExactV2rayNPort_AndThePipeWithCorePids()
    {
        var snap = Snap([P("v2rayN", 1, Dir + @"\v2rayN.exe"), P("sing-box", 20, Dir + @"\bin\sing_box\sing-box.exe"), ClashCore],
            new NetworkAdapterFact("singbox_tun", true, 30));
        var settings = new V2rayNSettings(true, true, false, true, false, [("socks", 10808)]);
        var probe = new RecordingProbe { Pipe = Mihomo(), Loopback = SingBox() };
        var reads = 0;
        var obs = await ProxyObserver.ObserveAsync(snap, probe, _ => { reads++; return (settings, null); }, TestContext.Current.CancellationToken);
        Assert.Equal(2, obs.Count);
        Assert.Equal([(20, (ushort)10814)], probe.LoopbackCalls);
        Assert.Equal([10], probe.PipeCorePids.Single());
        Assert.Equal(1, reads);
        Assert.All(obs, o => Assert.NotNull(o.Controller));
    }

    internal sealed class RecordingProbe : IControllerProbe
    {
        public ControllerFact? Pipe { get; init; }

        public ControllerFact? Loopback { get; init; }

        public List<(int, ushort)> LoopbackCalls { get; } = [];

        public List<IReadOnlySet<int>> PipeCorePids { get; } = [];

        public List<RuleCheckRequest?> RuleRequests { get; } = [];

        public Task<(ControllerFact?, string?)> QueryMihomoPipeAsync(IReadOnlySet<int> corePids, CancellationToken ct, RuleCheckRequest? rules = null)
        {
            PipeCorePids.Add(corePids);
            RuleRequests.Add(rules);
            return Task.FromResult<(ControllerFact?, string?)>((Pipe, Pipe is null ? "none" : null));
        }

        public ControllerFact? NamedPipe { get; init; }

        public List<(string, IReadOnlySet<int>)> NamedPipeCalls { get; } = [];

        public Task<(ControllerFact?, string?)> QueryPipeAsync(string pipeName, IReadOnlySet<int> corePids, CancellationToken ct, RuleCheckRequest? rules = null)
        {
            NamedPipeCalls.Add((pipeName, corePids));
            RuleRequests.Add(rules);
            return Task.FromResult<(ControllerFact?, string?)>((NamedPipe, NamedPipe is null ? "none" : null));
        }

        public Task<(ControllerFact?, string?)> QueryLoopbackApiAsync(int corePid, ushort port, CancellationToken ct, RuleCheckRequest? rules = null)
        {
            LoopbackCalls.Add((corePid, port));
            RuleRequests.Add(rules);
            return Task.FromResult<(ControllerFact?, string?)>((Loopback, Loopback is null ? "none" : null));
        }
    }
}

[Collection("UserSettingsFile")] // reads the global user settings and the user hold
public class AdapterPathVerifierTests
{
    private static readonly DateTime T = new(2026, 12, 23, 0, 0, 0, DateTimeKind.Utc);
    private static readonly TimeSpan Ttl = TimeSpan.FromSeconds(5);
    private const string Dir = @"C:\Tools\v2rayN";

    private static CoreProcess P(string name, int pid, string? path = @"C:\Program Files\Clash Verge\verge-mihomo.exe") => new(name, pid, T, path, "1.0");

    private static ulong Luid(uint index) => 0x1000 + index;

    private static ListenerInfo L(ushort port, int pid) => new(IPAddress.Loopback, port, pid, "x", T);

    private static ProxyObservation Clash(ControllerFact? controller, bool tunUp = true, CoreProcess? core = null)
    {
        core ??= P("verge-mihomo", 10);
        var adapters = tunUp ? new[] { new NetworkAdapterFact("Meta", true, 20) } : [];
        return ClashVergeRevClassifier.Classify(new SystemSnapshot([core], adapters, T), null, controller, controller is null ? "no pipe" : null)!;
    }

    private static ControllerFact Mihomo(string mode = "rule", bool tun = true, params ushort[] ports) =>
        new("mihomo-pipe", "verge-mihomo-x", 10, "v1.19", mode, tun, "Meta", ports, SelectionOutcome.NotApplicable);

    private static PathEvidence Decide(IReadOnlyList<ListenerInfo> listeners, params ProxyObservation[] obs) =>
        AdapterPathVerifier.Decide(obs, listeners, Luid, Ttl, T);

    [Fact]
    public void NoClient_NoPath_NoExpiry()
    {
        var e = Decide([]);
        Assert.False(e.HasPath);
        Assert.Null(e.ExpiresUtc);
    }

    private static PathEvidence WithPolicy(string require, string[] clients, IReadOnlyList<ListenerInfo> listeners, params ProxyObservation[] obs)
    {
        var policy = PathPolicy.From(new PathVerificationOptions { Require = require, Clients = [.. clients] });
        return policy.Apply(AdapterPathVerifier.Decide(obs, listeners, Luid, Ttl, T, null, policy));
    }

    [Fact]
    public void Policy_Default_ChangesNothing()
    {
        var plain = Decide([L(7897, 10)], Clash(Mihomo(ports: 7897)));
        var policy = WithPolicy("Any", [], [L(7897, 10)], Clash(Mihomo(ports: 7897)));
        Assert.Equal(plain.Paths, policy.Paths);
        Assert.Equal(plain.Fingerprint, policy.Fingerprint);
        Assert.True(PathPolicy.From(new PathVerificationOptions()).IsDefault);
    }

    [Fact]
    public void Policy_TunOnly_DropsThePort_AndTunOffMeansNoPermit()
    {
        var both = WithPolicy("Tun", [], [L(7897, 10)], Clash(Mihomo(ports: 7897)));
        Assert.Equal([new VerifiedPath.Interface(Luid(20))], both.Paths);
        Assert.Contains("policy:Tun", both.Fingerprint, StringComparison.Ordinal);
        Assert.Contains(both.Notes, n => n.Contains("1 verified path(s) not approved", StringComparison.Ordinal));

        // TUN switched off: the system-proxy port is still verified, but not approved: blocked.
        var tunOff = WithPolicy("tun", [], [L(7897, 10)], Clash(Mihomo(tun: false, ports: 7897), tunUp: false));
        Assert.False(tunOff.HasPath);
        Assert.Equal(string.Empty, tunOff.Fingerprint);
        Assert.Contains(tunOff.Notes, n => n.Contains("TUN only", StringComparison.Ordinal));
    }

    [Fact]
    public void Policy_LocalProxyOnly_DropsTheTun()
    {
        var e = WithPolicy("LocalProxy", [], [L(7897, 10)], Clash(Mihomo(ports: 7897)));
        Assert.Equal([new VerifiedPath.LoopbackProxy(7897)], e.Paths);
    }

    [Fact]
    public void Policy_Clients_OtherClientsAreReportedNeverUsed()
    {
        var e = WithPolicy("Any", ["V2rayN"], [L(7897, 10)], Clash(Mihomo(ports: 7897)));
        Assert.False(e.HasPath);
        Assert.Contains(e.Notes, n => n.Contains("not an approved client", StringComparison.Ordinal));
        Assert.Equal(["client"], e.Withheld);
        Assert.True(WithPolicy("Any", ["clashvergerev"], [L(7897, 10)], Clash(Mihomo(ports: 7897))).HasPath);
    }

    [Theory]
    [InlineData("TUN-please", new string[0])]
    [InlineData("Any", new[] { "Nekoray" })]
    public void Policy_InvalidValues_FailClosed(string require, string[] clients)
    {
        var e = WithPolicy(require, clients, [L(7897, 10)], Clash(Mihomo(ports: 7897)));
        Assert.False(e.HasPath);
        Assert.Contains(e.Notes, n => n.Contains("Protection:Path:", StringComparison.Ordinal));
    }

    [Fact]
    public void ClashTun_WithController_PermitsTheTunAndPort()
    {
        var e = Decide([L(7897, 10)], Clash(Mihomo(ports: 7897)));
        Assert.Equal([new VerifiedPath.Interface(Luid(20)), new VerifiedPath.LoopbackProxy(7897)], e.Paths);
        Assert.Equal(T + Ttl, e.ExpiresUtc);
        Assert.Contains((10, (DateTime?)T), e.Owners);
        Assert.Contains("rule", e.Fingerprint, StringComparison.Ordinal);
        Assert.Contains(e.Notes, n => n.Contains("not checked: rule mode", StringComparison.Ordinal));
    }

    [Fact]
    public void ClashTun_WithoutController_NoPermit()
    {
        var e = Decide([L(7897, 10)], Clash(null));
        Assert.False(e.HasPath);
        Assert.NotNull(e.ExpiresUtc);
        Assert.True(e.ExpiresUtc > T + Ttl);
    }

    [Theory]
    [InlineData("direct")]
    public void ClashDirect_NoPermitAtAll(string mode)
    {
        var e = Decide([L(7897, 10)], Clash(Mihomo(mode, ports: 7897)));
        Assert.False(e.HasPath);
        Assert.Equal(T + Ttl, e.ExpiresUtc); // the controller answers: switching back is noticed within one TTL
        Assert.Contains(e.Notes, n => n.Contains("DIRECT", StringComparison.Ordinal));
    }

    [Fact]
    public void ClashGlobalUnknownSelection_NoPermit()
    {
        var c = Mihomo("global", ports: 7897) with { GlobalSelection = SelectionOutcome.Unknown };
        Assert.False(Decide([L(7897, 10)], Clash(c)).HasPath);
    }

    [Fact]
    public void ClashPort_OwnedByStranger_NotPermitted()
    {
        var e = Decide([L(7897, 10), L(7897, 666)], Clash(Mihomo(tun: false, ports: 7897), tunUp: false));
        Assert.False(e.HasPath);
        Assert.Contains(e.Notes, n => n.Contains("another process", StringComparison.Ordinal));
    }

    [Fact]
    public void ClashCore_WithoutKnownPath_NoPermit()
    {
        var e = Decide([L(7897, 10)], Clash(Mihomo(ports: 7897), core: P("verge-mihomo", 10, path: null)));
        Assert.False(e.HasPath);
    }

    [Fact]
    public void ModeChange_ChangesTheFingerprint()
    {
        var rule = Decide([], Clash(Mihomo("rule")));
        var global = Decide([], Clash(Mihomo("global") with { GlobalSelection = SelectionOutcome.Proxied }));
        Assert.True(rule.HasPath && global.HasPath);
        Assert.NotEqual(rule.Fingerprint, global.Fingerprint);
    }

    private static ProxyObservation V2(V2rayNSettings settings, ControllerFact? controller, params CoreProcess[] cores)
    {
        var processes = new List<CoreProcess> { P("v2rayN", 1, Dir + @"\v2rayN.exe") };
        processes.AddRange(cores);
        return V2rayNClassifier.Classify(new SystemSnapshot(processes, [new NetworkAdapterFact("singbox_tun", true, 30), new NetworkAdapterFact("xray_tun", true, 31)], T),
            _ => (settings, null), controller, controller is null ? "no answer" : null)!;
    }

    private static readonly V2rayNSettings TunOn = new(true, true, false, true, false, [("socks", 10808)]);
    private static readonly V2rayNSettings TunOnNoLegacy = new(true, true, false, false, false, [("socks", 10808)]);
    private static readonly CoreProcess SingBoxCore = P("sing-box", 20, Dir + @"\bin\sing_box\sing-box.exe");
    private static readonly CoreProcess XrayCore = P("xray", 30, Dir + @"\bin\xray\xray.exe");

    private static ControllerFact SingBox(string mode = "Rule") => new("clash-api-loopback", "127.0.0.1:10814", 20, "sing-box 1.12.0", mode, null, null, [], SelectionOutcome.NotApplicable);

    [Fact]
    public void V2rayN_A_SingBoxTun_WithController()
    {
        var e = Decide([L(10808, 20)], V2(TunOn, SingBox(), SingBoxCore));
        Assert.Equal([new VerifiedPath.Interface(Luid(30)), new VerifiedPath.LoopbackProxy(10808)], e.Paths);
    }

    [Fact]
    public void V2rayN_A_ControllerSilent_NothingPermitted()
    {
        var e = Decide([L(10808, 20)], V2(TunOn, null, SingBoxCore));
        Assert.False(e.HasPath);
    }

    [Fact]
    public void V2rayN_B_XrayPortStillPermitted_WhenFrontCoreFailed()
    {
        // Combination B with the sing-box front core down: TUN expected but down, the
        // local proxy (Xray) still works and carries traffic through Xray.
        var e = Decide([L(10808, 30)], V2(TunOn, null, XrayCore));
        Assert.Equal([new VerifiedPath.LoopbackProxy(10808)], e.Paths);
        Assert.Contains(e.Notes, n => n.Contains("Xray has no read-only controller", StringComparison.Ordinal));
    }

    [Fact]
    public void V2rayN_C_XrayTun_NeverPermitsTheTun()
    {
        var e = Decide([L(10808, 30)], V2(TunOnNoLegacy, null, XrayCore));
        Assert.DoesNotContain(e.Paths, p => p is VerifiedPath.Interface);
    }

    [Fact]
    public void V2rayN_B_SingBoxDirect_NothingPermitted()
    {
        var e = Decide([L(10808, 30)], V2(TunOn, SingBox("Direct"), XrayCore, SingBoxCore));
        Assert.False(e.HasPath);
    }

    [Fact]
    public async Task Verifier_EndToEnd_WithFakeProbe()
    {
        var snapshot = new SystemSnapshot([P("verge-mihomo", 10)], [new NetworkAdapterFact("Meta", true, 20)], T);
        var probe = new ControllerClassificationTests.RecordingProbe { Pipe = Mihomo() };
        var verifier = new AdapterPathVerifier(() => new PathVerificationOptions { Source = "Adapters", EvidenceTtlSeconds = 7 },
            () => snapshot, probe, _ => (null, null), () => [], Luid, () => T);
        var e = await verifier.VerifyAsync(TestContext.Current.CancellationToken);
        Assert.Equal([new VerifiedPath.Interface(Luid(20))], e.Paths);
        Assert.Equal(T + TimeSpan.FromSeconds(7), e.ExpiresUtc);
    }

    [Fact]
    public async Task Selector_FollowsTheSourceOption()
    {
        var options = new PathVerificationOptions();
        var configured = new Fixed("configured");
        var adapters = new Fixed("adapters");
        var selector = new SelectingPathVerifier(() => options, configured, adapters);
        Assert.Equal("adapters", (await selector.VerifyAsync(TestContext.Current.CancellationToken)).Source); // the default
        options.Source = "Configured";
        Assert.Equal("configured", (await selector.VerifyAsync(TestContext.Current.CancellationToken)).Source);
        options.Source = "adapters";
        Assert.Equal("adapters", (await selector.VerifyAsync(TestContext.Current.CancellationToken)).Source);
        options.Source = "something else";
        Assert.Equal("configured", (await selector.VerifyAsync(TestContext.Current.CancellationToken)).Source);
    }

    [Fact]
    public async Task Selector_AppliesTheApprovedNetworkFormToBothSources()
    {
        var options = new PathVerificationOptions { Require = "Tun" };
        var both = new FixedPaths([new VerifiedPath.Interface(5), new VerifiedPath.LoopbackProxy(7890)]);
        var selector = new SelectingPathVerifier(() => options, both, both);
        Assert.Equal([new VerifiedPath.Interface(5)], (await selector.VerifyAsync(TestContext.Current.CancellationToken)).Paths);
        options.Source = "Configured";
        options.Require = "LocalProxy";
        options.Clients = ["V2rayN"];
        var e = await selector.VerifyAsync(TestContext.Current.CancellationToken);
        Assert.Equal([new VerifiedPath.LoopbackProxy(7890)], e.Paths);
        Assert.Contains(e.Notes, n => n.Contains("Adapters source only", StringComparison.Ordinal));
    }

    private sealed class Fixed(string source) : IPathVerifier
    {
        public Task<PathEvidence> VerifyAsync(CancellationToken cancellationToken) => Task.FromResult(new PathEvidence([], "", source, []));
    }

    private sealed class FixedPaths(IReadOnlyList<VerifiedPath> paths) : IPathVerifier
    {
        public Task<PathEvidence> VerifyAsync(CancellationToken cancellationToken) => Task.FromResult(new PathEvidence(paths, "fp", "fixed", []));
    }
}
