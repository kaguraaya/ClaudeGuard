using System.Net;
using System.Text;
using ClaudeGuard.Adapters;
using Xunit;

namespace ClaudeGuard.Tests;

public class RuleCheckParsingTests
{
    private const string Claude = @"C:\Users\u\AppData\Local\AnthropicClaude\app-1.0.0\claude.exe";

    // Shape of Mihomo's /connections (tunnel/statistic/tracker.go + constant/metadata.go).
    private static readonly string Mihomo = """
    {"downloadTotal":10,"uploadTotal":20,"connections":[
      {"id":"1","metadata":{"network":"tcp","type":"Tun","sourceIP":"198.18.0.1","destinationIP":"203.0.113.9","sourcePort":"50000","destinationPort":"443","host":"secret.example","dnsMode":"normal","process":"claude.exe","processPath":"C:\\Users\\u\\AppData\\Local\\AnthropicClaude\\app-1.0.0\\claude.exe","specialProxy":""},"upload":1,"download":2,"start":"2026-12-24T00:00:00Z","chains":["DIRECT"],"providerChains":[""],"rule":"DomainSuffix","rulePayload":"example"},
      {"id":"2","metadata":{"network":"tcp","sourceIP":"198.18.0.1","sourcePort":"50001","host":"x","processPath":""},"chains":["HK 01","Proxy"],"rule":"Match","rulePayload":""},
      {"id":"3","metadata":{"network":"udp","sourceIP":"198.18.0.1","sourcePort":"50002","host":"y","processPath":"C:\\Program Files\\Chrome\\chrome.exe"},"chains":["DIRECT"]}
    ],"memory":123}
    """;

    // Shape of sing-box's /connections (experimental/clashapi/connections.go): path with " (user)".
    private static readonly string SingBox = """
    {"downloadTotal":1,"uploadTotal":1,"connections":[
      {"id":"a","metadata":{"network":"tcp","type":"tun/tun-in","sourceIP":"172.19.0.1","destinationIP":"203.0.113.9","sourcePort":"60000","destinationPort":"443","host":"h","dnsMode":"normal","processPath":"C:\\Users\\u\\AppData\\Local\\AnthropicClaude\\app-1.0.0\\claude.exe (u)"},"upload":0,"download":0,"start":"2026-12-24T00:00:00Z","chains":["direct"],"rule":"process_name=claude.exe => route(direct)","rulePayload":""}
    ],"memory":1}
    """;

    private static (bool, bool) ByPathOnly(ConnectionsJson.Seen s) =>
        (string.Equals(ConnectionsJson.NormalizeProcessPath(s.ProcessPath), Claude, StringComparison.OrdinalIgnoreCase), true);

    [Fact]
    public void Mihomo_ProtectedConnectionsCountedPerCarrier_OthersIgnored()
    {
        var r = ConnectionsJson.Parse(Encoding.UTF8.GetBytes(Mihomo), ByPathOnly);
        Assert.NotNull(r);
        Assert.Equal(3, r.Value.Examined);
        Assert.Equal(1, r.Value.ByPath);
        Assert.Equal(new Dictionary<string, int> { ["DIRECT"] = 1 }, r.Value.Leaves);
    }

    [Fact]
    public void SingBox_UserSuffixIsStripped()
    {
        var r = ConnectionsJson.Parse(Encoding.UTF8.GetBytes(SingBox), ByPathOnly);
        Assert.Equal(new Dictionary<string, int> { ["direct"] = 1 }, r!.Value.Leaves);
        Assert.Equal(Claude, ConnectionsJson.NormalizeProcessPath(Claude + " (1000)"));
        Assert.Equal(Claude, ConnectionsJson.NormalizeProcessPath(Claude));
        Assert.Null(ConnectionsJson.NormalizeProcessPath("  "));
    }

    [Fact]
    public void Matcher_FallsBackToTheLocalSocketWhenTheCoreDidNotAttributeTheProcess()
    {
        var endpointReads = 0;
        var request = new RuleCheckRequest(
            new HashSet<string>([Claude], StringComparer.OrdinalIgnoreCase),
            () => { endpointReads++; return [new LocalEndpoint(IPAddress.Parse("198.18.0.1"), 50001, false, 77), new LocalEndpoint(IPAddress.Parse("198.18.0.1"), 50002, true, 88)]; },
            pid => pid == 77 ? Claude.ToUpperInvariant() : @"C:\other.exe");
        var m = new ProtectedConnectionMatcher(request);
        var r = ConnectionsJson.Parse(Encoding.UTF8.GetBytes(Mihomo), m.Match);
        Assert.Equal(1, r!.Value.ByPath);       // connection 1, attributed by the core
        Assert.Equal(1, r.Value.BySocket);      // connection 2, by its source socket
        Assert.Equal(new Dictionary<string, int> { ["DIRECT"] = 1, ["HK 01"] = 1 }, r.Value.Leaves);
        Assert.Equal(1, endpointReads);         // the socket table is read once per check, and only if needed
    }

    [Fact]
    public void Matcher_TranslatesNativePaths_AsOlderMihomoAndSingBoxReportThem()
    {
        var map = new Dictionary<string, string> { [@"\Device\HarddiskVolume3"] = "C:", [@"\Device\HarddiskVolume30"] = "D:" };
        var reads = 0;
        var m = new ProtectedConnectionMatcher(new RuleCheckRequest(new HashSet<string>([Claude], StringComparer.OrdinalIgnoreCase), () => { reads++; return []; }, _ => null)
        {
            NativeToWin32 = p => ClaudeGuard.Wfp.Loopback.ListenerTable.NativeToWin32(p, map),
        });
        Assert.Equal((true, true), m.Match(new(@"\Device\HarddiskVolume3\Users\u\AppData\Local\AnthropicClaude\app-1.0.0\claude.exe", null, 0, false)));
        Assert.Equal((false, true), m.Match(new(@"\Device\HarddiskVolume30\Users\u\AppData\Local\AnthropicClaude\app-1.0.0\claude.exe", null, 0, false))); // D:, not C:
        Assert.Equal((true, true), m.Match(new(@"\\?\" + Claude, null, 0, false)));
        Assert.Equal(0, reads);
    }

    [Theory]
    [InlineData(@"\Device\HarddiskVolume9\Users\u\AppData\Local\AnthropicClaude\app-1.0.0\claude.exe")] // unknown device
    [InlineData("claude.exe")]                                                                                      // name only
    [InlineData(@"\\server\share\claude.exe")]                                                                  // UNC
    public void Matcher_APathItCannotCompareFallsBackToTheSocket_NeverCountsAsUnprotected(string reported)
    {
        var m = new ProtectedConnectionMatcher(new RuleCheckRequest(
            new HashSet<string>([Claude], StringComparer.OrdinalIgnoreCase),
            () => [new LocalEndpoint(IPAddress.Loopback, 50000, false, 7)],
            pid => pid == 7 ? Claude : null));
        Assert.Equal((true, false), m.Match(new(reported, IPAddress.Loopback, 50000, false)));
    }

    [Fact]
    public void Matcher_DoesNotReadTheSocketTableWhenEveryConnectionIsAttributed()
    {
        var reads = 0;
        var m = new ProtectedConnectionMatcher(new RuleCheckRequest(new HashSet<string>([Claude]), () => { reads++; return []; }, _ => null));
        ConnectionsJson.Parse(Encoding.UTF8.GetBytes(SingBox), m.Match);
        Assert.Equal(0, reads);
    }

    [Theory]
    [InlineData("""{"connections":null,"memory":0}""", 0)]
    [InlineData("""{"connections":[],"memory":0}""", 0)]
    [InlineData("""{"connections":[{"metadata":{"sourcePort":5},"chains":null}]}""", 1)]
    public void EmptyAndOddShapesParse(string json, int examined)
    {
        Assert.Equal(examined, ConnectionsJson.Parse(Encoding.UTF8.GetBytes(json), _ => (false, false))!.Value.Examined);
    }

    [Theory]
    [InlineData("""{"memory":0}""")]
    [InlineData("""[]""")]
    [InlineData("""{"connections":{}}""")]
    [InlineData("""{"connections":[{"metadata":""")]
    public void UnknownShapesAreUnreadableNotEmpty(string json)
    {
        Assert.Null(ConnectionsJson.Parse(Encoding.UTF8.GetBytes(json), _ => (true, true)));
    }

    [Fact]
    public void RulesFingerprint_IgnoresCountersAndSizes_ChangesWithTheRules()
    {
        var a = ConnectionsJson.RulesFingerprint("""{"rules":[{"index":0,"type":"DomainSuffix","payload":"anthropic.com","proxy":"DIRECT","size":-1,"extra":{"hitCount":5,"hitAt":"t1"}},{"type":"Match","payload":"","proxy":"Proxy"}]}"""u8);
        var b = ConnectionsJson.RulesFingerprint("""{"rules":[{"index":0,"type":"DomainSuffix","payload":"anthropic.com","proxy":"DIRECT","size":7,"extra":{"hitCount":99,"hitAt":"t2"}},{"type":"Match","payload":"","proxy":"Proxy"}]}"""u8);
        var c = ConnectionsJson.RulesFingerprint("""{"rules":[{"type":"DomainSuffix","payload":"anthropic.com","proxy":"Proxy"},{"type":"Match","payload":"","proxy":"Proxy"}]}"""u8);
        Assert.NotNull(a);
        Assert.Equal(a, b);
        Assert.NotEqual(a, c);
        Assert.StartsWith("2:", a);
        Assert.DoesNotContain("anthropic", a);
    }

    [Fact]
    public void ModeParsing_DefaultsToOff()
    {
        Assert.Equal(RuleCheckMode.Off, RuleCheckModes.Parse(null));
        Assert.Equal(RuleCheckMode.Off, RuleCheckModes.Parse("nonsense"));
        Assert.Equal(RuleCheckMode.Off, RuleCheckModes.Parse("7"));
        Assert.Equal(RuleCheckMode.Block, RuleCheckModes.Parse("block"));
        Assert.Equal(RuleCheckMode.Warn, RuleCheckModes.Parse("WARN"));
        Assert.Equal("Off", new ClaudeGuard.Protection.PathVerificationOptions().RuleCheck);
    }
}

public class RuleCheckControllerTests
{
    private const string Claude = @"C:\Users\u\AppData\Local\AnthropicClaude\app-1.0.0\claude.exe";

    private sealed class StubHandler(Dictionary<string, string> routes) : HttpMessageHandler
    {
        public List<string> Paths { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var path = Uri.UnescapeDataString(request.RequestUri!.AbsolutePath);
            Paths.Add(path);
            return Task.FromResult(routes.TryGetValue(path, out var body)
                ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body) }
                : new HttpResponseMessage(HttpStatusCode.NotFound));
        }
    }

    private static string Connections(params (string Path, string Leaf)[] cs) =>
        "{\"connections\":[" + string.Join(",", cs.Select(c => $"{{\"metadata\":{{\"processPath\":{System.Text.Json.JsonSerializer.Serialize(c.Path)},\"host\":\"h\"}},\"chains\":[{System.Text.Json.JsonSerializer.Serialize(c.Leaf)},\"G\"]}}")) + "]}";

    private static RuleCheckRequest Request(bool fingerprint = false) =>
        new(new HashSet<string>([Claude], StringComparer.OrdinalIgnoreCase), () => [], _ => null) { WantRulesFingerprint = fingerprint };

    private static async Task<(RuleCheckFact Fact, List<string> Paths)> Run(Dictionary<string, string> routes, RuleCheckRequest request)
    {
        var handler = new StubHandler(routes);
        using var http = new HttpClient(handler) { BaseAddress = new Uri("http://127.0.0.1") };
        var fact = await ControllerProbe.CheckRulesAsync(http, request, TestContext.Current.CancellationToken);
        return (fact, handler.Paths);
    }

    [Fact]
    public async Task CustomNamedDirectOutbound_IsResolvedByType()
    {
        var (fact, paths) = await Run(new()
        {
            ["/connections"] = Connections((Claude, "my-direct"), (Claude, "HK 01"), (@"C:\chrome.exe", "DIRECT")),
            ["/proxies/my-direct"] = """{"name":"my-direct","type":"Direct"}""",
            ["/proxies/HK 01"] = """{"name":"HK 01","type":"Shadowsocks"}""",
            ["/rules"] = """{"rules":[{"type":"Match","payload":"","proxy":"G"}]}""",
        }, Request());
        Assert.Null(fact.Problem);
        Assert.Equal((3, 2, 1, 1, 0), (fact.Examined, fact.Protected, fact.Direct, fact.Proxied, fact.Unknown));
        Assert.NotNull(fact.RulesFingerprint);               // fetched because something went DIRECT
        Assert.DoesNotContain("/proxies/DIRECT", paths);      // other apps' carriers are never looked up
    }

    [Fact]
    public async Task NothingDirect_NoRulesFetchUnlessAsked()
    {
        var routes = new Dictionary<string, string>
        {
            ["/connections"] = Connections((Claude, "HK 01")),
            ["/proxies/HK 01"] = """{"type":"Vmess"}""",
            ["/rules"] = """{"rules":[]}""",
        };
        var (fact, paths) = await Run(routes, Request());
        Assert.Equal((0, 1), (fact.Direct, fact.Proxied));
        Assert.DoesNotContain("/rules", paths);
        var (asked, paths2) = await Run(routes, Request(fingerprint: true));
        Assert.Contains("/rules", paths2);
        Assert.Equal("0:" , asked.RulesFingerprint![..2]);
    }

    [Fact]
    public async Task RejectOrUnknownCarrier_IsUnknownNotDirect()
    {
        var (fact, _) = await Run(new()
        {
            ["/connections"] = Connections((Claude, "REJECT"), (Claude, "gone")),
            ["/proxies/REJECT"] = """{"type":"Reject"}""",
        }, Request());
        Assert.Equal((0, 0, 2), (fact.Direct, fact.Proxied, fact.Unknown));
    }

    [Fact]
    public async Task MissingConnectionsEndpoint_IsAFailureNotAPass()
    {
        var (fact, _) = await Run(new(), Request());
        Assert.NotNull(fact.Problem);
        Assert.Equal(0, fact.Direct);
    }
}

public class RuleCheckLatchTests
{
    private static readonly DateTime T = new(2026, 12, 24, 0, 0, 0, DateTimeKind.Utc);
    private DateTime _now = T;
    private DateTime? _retry;

    private AdapterPathVerifier Verifier() => new(
        () => new ClaudeGuard.Protection.PathVerificationOptions(),
        snapshot: () => throw new InvalidOperationException("not used"),
        probe: new ControllerClassificationTests.RecordingProbe(),
        now: () => _now,
        retryRequestedUtc: () => _retry);

    private static ProxyObservation Clash(RuleCheckFact? rules, int pid = 10, DateTime? start = null)
    {
        var core = new CoreProcess("verge-mihomo", pid, start ?? T, @"C:\Program Files\Clash Verge\verge-mihomo.exe", "1.0");
        var controller = new ControllerFact("mihomo-pipe", "verge-mihomo-x", pid, "v1.19", "rule", true, "Meta", [], SelectionOutcome.NotApplicable) { Rules = rules };
        return ClashVergeRevClassifier.Classify(new SystemSnapshot([core], [new NetworkAdapterFact("Meta", true, 20)], T), null, controller, null)!;
    }

    private static RuleCheckFact Facts(int direct, string? fingerprint = "1:AA") => new(5, 2, 2, 0, direct, 2 - direct, 0, fingerprint, null);

    [Fact]
    public void Warn_ReportsButNeverBlocks()
    {
        var (blocks, notes) = Verifier().EvaluateRules(RuleCheckMode.Warn, [Clash(Facts(1))]);
        Assert.Empty(blocks);
        Assert.Contains(notes, n => n.Contains("WARNING", StringComparison.Ordinal));
    }

    [Fact]
    public void Off_DoesNothing()
    {
        var (blocks, notes) = Verifier().EvaluateRules(RuleCheckMode.Off, [Clash(Facts(1))]);
        Assert.Empty(blocks);
        Assert.Empty(notes);
    }

    [Fact]
    public void Block_LatchesUntilTheRulesChange()
    {
        var v = Verifier();
        Assert.Single(v.EvaluateRules(RuleCheckMode.Block, [Clash(Facts(1))]).Blocks);
        // The direct connection closed; the rules are the same: still blocked (no flapping, no repeated leak).
        _now = T.AddMinutes(1);
        Assert.Single(v.EvaluateRules(RuleCheckMode.Block, [Clash(Facts(0, "1:AA"))]).Blocks);
        // The user fixed the rules.
        var (blocks, notes) = v.EvaluateRules(RuleCheckMode.Block, [Clash(Facts(0, "1:BB"))]);
        Assert.Empty(blocks);
        Assert.Contains(notes, n => n.Contains("rules changed", StringComparison.Ordinal));
    }

    [Fact]
    public void Block_ReleasedByCoreRestartOrRetry_ButNotIfStillDirect()
    {
        var v = Verifier();
        v.EvaluateRules(RuleCheckMode.Block, [Clash(Facts(1))]);
        Assert.Empty(v.EvaluateRules(RuleCheckMode.Block, [Clash(Facts(0), pid: 11)]).Blocks); // core restarted

        v.EvaluateRules(RuleCheckMode.Block, [Clash(Facts(1))]);
        _now = T.AddMinutes(2);
        _retry = T.AddMinutes(3);
        _now = T.AddMinutes(4);
        Assert.Single(v.EvaluateRules(RuleCheckMode.Block, [Clash(Facts(2))]).Blocks); // retry, but still DIRECT: latched again
        _retry = T.AddMinutes(5);
        Assert.Empty(v.EvaluateRules(RuleCheckMode.Block, [Clash(Facts(0))]).Blocks);
    }

    [Fact]
    public void Block_AFailedCheckNeitherBlocksNorReleases()
    {
        var v = Verifier();
        Assert.Empty(v.EvaluateRules(RuleCheckMode.Block, [Clash(RuleCheckFact.Failed("timeout"))]).Blocks);
        v.EvaluateRules(RuleCheckMode.Block, [Clash(Facts(1))]);
        var (blocks, notes) = v.EvaluateRules(RuleCheckMode.Block, [Clash(RuleCheckFact.Failed("timeout"))]);
        Assert.Single(blocks);
        Assert.Contains(notes, n => n.Contains("not treated as DIRECT", StringComparison.Ordinal));
    }

    private static ProxyObservation ClashWithoutController(int pid = 10)
    {
        var core = new CoreProcess("verge-mihomo", pid, T, @"C:\Program Files\Clash Verge\verge-mihomo.exe", "1.0");
        return ClashVergeRevClassifier.Classify(new SystemSnapshot([core], [new NetworkAdapterFact("Meta", true, 20)], T), null, null, null)!;
    }

    [Fact]
    public void Block_ASilentControllerIsNotACoreRestart()
    {
        var v = Verifier();
        v.EvaluateRules(RuleCheckMode.Block, [Clash(Facts(1))]);
        // Same core process still running, controller does not answer: unknown, so the block stays.
        Assert.Single(v.EvaluateRules(RuleCheckMode.Block, [ClashWithoutController()]).Blocks);
        // The core process is gone from the snapshot: that is positive evidence of an exit.
        Assert.Empty(v.EvaluateRules(RuleCheckMode.Block, [ClashWithoutController(pid: 12)]).Blocks);
    }

    [Fact]
    public void Block_ARetryNeedsACheckThatRan()
    {
        var v = Verifier();
        v.EvaluateRules(RuleCheckMode.Block, [Clash(Facts(1))]);
        _retry = T.AddMinutes(1);
        var (blocks, notes) = v.EvaluateRules(RuleCheckMode.Block, [Clash(RuleCheckFact.Failed("timeout"))]);
        Assert.Single(blocks);
        Assert.Contains(notes, n => n.Contains("could not run", StringComparison.Ordinal));
        Assert.Single(v.EvaluateRules(RuleCheckMode.Block, [ClashWithoutController()]).Blocks);
        Assert.Empty(v.EvaluateRules(RuleCheckMode.Block, [Clash(Facts(0))]).Blocks);
    }

    [Fact]
    public void Block_AMissingFingerprintIsNotARulesChange()
    {
        var v = Verifier();
        v.EvaluateRules(RuleCheckMode.Block, [Clash(Facts(1))]);
        Assert.Single(v.EvaluateRules(RuleCheckMode.Block, [Clash(Facts(0, fingerprint: null))]).Blocks);
    }

    [Fact]
    public void Block_AnotherCoreAnsweringWhileTheLatchedOneRuns_KeepsTheBlock()
    {
        var v = Verifier();
        v.EvaluateRules(RuleCheckMode.Block, [Clash(Facts(1))]);
        var other = Clash(Facts(0, "1:CC"), pid: 13);
        var both = other with { Cores = [.. other.Cores, new CoreProcess("verge-mihomo", 10, T, @"C:\Program Files\Clash Verge\verge-mihomo.exe", "1.0")] };
        // Rules fingerprint differs and the check ran, so this is released by "rules changed";
        // without a fingerprint change it must stay.
        Assert.Empty(v.EvaluateRules(RuleCheckMode.Block, [both]).Blocks);
        v.EvaluateRules(RuleCheckMode.Block, [Clash(Facts(1, "1:DD"))]);
        var same = Clash(Facts(0, "1:DD"), pid: 13);
        var both2 = same with { Cores = [.. same.Cores, new CoreProcess("verge-mihomo", 10, T, @"C:\Program Files\Clash Verge\verge-mihomo.exe", "1.0")] };
        Assert.Single(v.EvaluateRules(RuleCheckMode.Block, [both2]).Blocks);
    }

    [Fact]
    public void Decide_RuleBlockRemovesTheClientsPermits()
    {
        var obs = Clash(Facts(1));
        var e = AdapterPathVerifier.Decide([obs], [], i => 0x1000 + i, TimeSpan.FromSeconds(5), T,
            new Dictionary<ProxyClient, string> { [ProxyClient.ClashVergeRev] = "blocked by the rule check" });
        Assert.False(e.HasPath);
        Assert.Contains(e.Notes, n => n.Contains("blocked by the rule check", StringComparison.Ordinal));
        Assert.True(AdapterPathVerifier.Decide([obs], [], i => 0x1000 + i, TimeSpan.FromSeconds(5), T).HasPath);
    }
}
