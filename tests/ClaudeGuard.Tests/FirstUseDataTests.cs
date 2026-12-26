using System.Buffers.Binary;
using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using ClaudeGuard.Control;
using ClaudeGuard.Diagnostics;
using ClaudeGuard.Protection;
using ClaudeGuard.Wfp;
using ClaudeGuard.Wfp.Loopback;
using Xunit;

namespace ClaudeGuard.Tests;

[Collection("UserSettingsFile")]
public sealed class TimelineTests : IDisposable
{
    private readonly string _saved = ProtectionFiles.Directory;
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "cg-timeline-" + Guid.NewGuid().ToString("N"));
    private DateTime _now = new(2026, 12, 26, 8, 0, 0, DateTimeKind.Utc);

    public TimelineTests()
    {
        ProtectionFiles.Directory = _dir;
        Timeline.UtcNow = () => _now;
        Timeline.ResetForTests();
        ObserveMode.Reset();
    }

    public void Dispose()
    {
        Timeline.UtcNow = () => DateTime.UtcNow;
        Timeline.ResetForTests();
        ObserveMode.Stop();
        ObserveMode.Reset();
        ProtectionFiles.Directory = _saved;
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { }
    }

    [Fact]
    public void Events_AreWrittenAsLines_WithPathsAndAddressesRedacted()
    {
        Timeline.Write("decision", new JsonObject { ["reason"] = @"core C:\Users\alice\clash\mihomo.exe at 192.168.1.20", ["n"] = 3, ["list"] = new JsonArray("fe80::1:2:3:4") });
        var e = Assert.Single(Timeline.ReadAll());
        Assert.Equal("decision", e["k"]!.GetValue<string>());
        Assert.Equal("core mihomo.exe at [IPv4]", e["reason"]!.GetValue<string>());
        Assert.Equal(3, e["n"]!.GetValue<int>());
        Assert.Equal("[IPv6]", e["list"]![0]!.GetValue<string>());
        Assert.DoesNotContain("alice", File.ReadAllText(Timeline.FilePath), StringComparison.Ordinal);
    }

    [Fact]
    public void Bursts_AreFoldedToOnePerSecond()
    {
        Timeline.Trigger("network");
        Timeline.Trigger("network");
        Timeline.Trigger("network");
        _now = _now.AddSeconds(2);
        Timeline.Trigger("network");
        var lines = Timeline.ReadAll();
        Assert.Equal(2, lines.Count);
        Assert.Null(lines[0]["folded"]);
        Assert.Equal(2, lines[1]["folded"]!.GetValue<int>());
    }

    [Fact]
    public void TheFile_IsBounded_TwoGenerationsAtMost()
    {
        var big = new string('x', 10_000);
        var n = (int)(Timeline.MaxBytes * 2.2 / 10_000);
        for (var i = 0; i < n; i++)
        {
            Timeline.Write("conn", new JsonObject { ["pad"] = big, ["i"] = i });
        }

        Assert.True(new FileInfo(Timeline.FilePath).Length <= Timeline.MaxBytes);
        Assert.True(File.Exists(Timeline.PreviousPath));
        var all = Timeline.ReadAll();
        Assert.Equal(n - 1, all[^1]["i"]!.GetValue<int>()); // newest kept, oldest dropped
        Assert.True(all.Count < n);
        Assert.Equal(Enumerable.Range(n - all.Count, all.Count), all.Select(e => e["i"]!.GetValue<int>())); // in order
    }

    [Fact]
    public void Decisions_AreRecordedOnChange_IncludingWhatObserveModeWouldDo()
    {
        var log = new DecisionLog();
        var verified = new PathEvidence([new VerifiedPath.LoopbackProxy(7897)], "lo:7897", "test", ["ok"]);
        var nothing = new PathEvidence([], "", "test", ["no path"]) { Withheld = [WithheldReason.Direct] };
        ObserveMode.Start(_now, TimeSpan.FromHours(2));

        log.Record(Status(ProtectionState.Observing, ObserveMode.Apply(verified, _now), "watchdog"), 2);
        log.Record(Status(ProtectionState.Observing, ObserveMode.Apply(verified, _now), "path unchanged (watchdog)"), 2); // only the reason differs
        log.Record(Status(ProtectionState.Observing, ObserveMode.Apply(nothing, _now), "network change"), 2);

        var lines = Timeline.ReadAll();
        Assert.Equal(2, lines.Count);
        Assert.True(lines[0]["observe"]!["wouldPermit"]!.GetValue<bool>());
        Assert.False(lines[1]["observe"]!["wouldPermit"]!.GetValue<bool>());
        Assert.Equal(BlockCause.Direct, lines[1]["observe"]!["wouldBlockCause"]!.GetValue<string>());
        Assert.Equal("network change", lines[1]["reason"]!.GetValue<string>());
        Assert.Equal("Observing, would block (proxy-direct)".Replace("proxy-direct", BlockCause.Direct, StringComparison.Ordinal), TimelineSummary.Situation(lines[1]));
    }

    private static ProtectionStatus Status(ProtectionState state, PathEvidence evidence, string reason) =>
        new(DateTime.UtcNow, state, reason, 1, evidence, null, []);
}

public sealed class ConnectionClassificationTests
{
    private const string Claude = @"C:\Program Files\Claude\claude.exe";

    private static readonly IReadOnlyList<InterfaceInfo> Interfaces =
    [
        new(12, 12, "Unknown 'Meta Tunnel'", [IPAddress.Parse("198.18.0.1")]),
        new(7, 7, "Wireless80211 'Wi-Fi adapter' [default route]", [IPAddress.Parse("192.168.1.20"), IPAddress.Parse("fe80::5")]),
    ];

    private static string? PathOf(int pid) => pid switch { 100 or 101 => Claude, 200 => @"C:\Windows\explorer.exe", _ => null };

    private static readonly IReadOnlySet<string> Apps = new HashSet<string> { ClaudeConnections.Normalize(Claude) };

    [Fact]
    public void ClaudeConnections_AreClassifiedByTheirLocalEnd()
    {
        ConnectionRow[] rows =
        [
            new(IPAddress.Parse("198.18.0.1"), 50000, null, ConnState.Established, 100),
            new(IPAddress.Parse("198.18.0.1"), 50001, null, ConnState.Established, 101),
            new(IPAddress.Loopback, 50002, 7897, ConnState.Established, 100),
            new(IPAddress.Loopback, 50003, 9000, ConnState.Established, 100),
            new(IPAddress.Parse("192.168.1.20"), 50004, null, ConnState.Established, 100),
            new(IPAddress.Parse("192.168.1.20"), 50005, null, ConnState.SynSent, 100),
            new(IPAddress.Any, 50006, null, ConnState.Udp, 100),
            new(IPAddress.Parse("192.168.1.20"), 50007, null, ConnState.Established, 200), // not Claude
            new(IPAddress.Parse("192.168.1.20"), 50008, null, ConnState.Other, 100),       // TIME_WAIT etc.
        ];

        var s = ClaudeConnections.Classify(rows, PathOf, Apps, Interfaces, new HashSet<int> { 12 }, new HashSet<ushort> { 7897 });

        Assert.Equal(2, s.Processes);
        Assert.Equal(2, s.Established["verified path: Unknown 'Meta Tunnel'"]);
        Assert.Equal(1, s.Established["loopback: verified proxy port 7897"]);
        Assert.Equal(1, s.Established["loopback: port 9000"]);
        Assert.Equal(1, s.Established["other interface: Wireless80211 'Wi-Fi adapter' [default route]"]);
        Assert.Equal(1, s.Connecting["other interface: Wireless80211 'Wi-Fi adapter' [default route]"]);
        Assert.Equal(1, s.Udp["not bound to an interface yet"]);
        Assert.Equal(1, s.OffPath);
    }

    [Fact]
    public void WithNoVerifiedPath_TheTunCountsAsAnotherInterface()
    {
        ConnectionRow[] rows = [new(IPAddress.Parse("198.18.0.1"), 50000, null, ConnState.Established, 100)];
        var s = ClaudeConnections.Classify(rows, PathOf, Apps, Interfaces, new HashSet<int>(), new HashSet<ushort>());
        Assert.Equal(1, s.Established["other interface: Unknown 'Meta Tunnel'"]);
        Assert.Equal(1, s.OffPath); // a would-block while Claude works through the TUN: a false block to look at
    }

    [Fact]
    public void ConnectionTable_IsParsedWithStates_AndOnlyLoopbackRemotePortsKept()
    {
        var table = new byte[4 + (3 * 24)];
        BinaryPrimitives.WriteUInt32LittleEndian(table, 3);
        Row(table, 0, state: 2, local: [0, 0, 0, 0], localPort: 7897, remote: [0, 0, 0, 0], remotePort: 0, pid: 9);       // listener: skipped
        Row(table, 1, state: 5, local: [127, 0, 0, 1], localPort: 50000, remote: [127, 0, 0, 1], remotePort: 7897, pid: 100);
        Row(table, 2, state: 3, local: [192, 168, 1, 20], localPort: 50001, remote: [160, 79, 104, 10], remotePort: 443, pid: 100);
        var rows = new List<ConnectionRow>();
        ListenerTable.ParseConnections(table, 2, rows);

        Assert.Equal(2, rows.Count);
        Assert.Equal(new ConnectionRow(IPAddress.Loopback, 50000, 7897, ConnState.Established, 100), rows[0]);
        Assert.Equal(ConnState.SynSent, rows[1].State);
        Assert.Null(rows[1].LoopbackRemotePort); // nothing about a remote peer is kept
    }

    private static void Row(byte[] t, int i, uint state, byte[] local, ushort localPort, byte[] remote, ushort remotePort, uint pid)
    {
        var o = 4 + (i * 24);
        BinaryPrimitives.WriteUInt32LittleEndian(t.AsSpan(o), state);
        local.CopyTo(t, o + 4);
        BinaryPrimitives.WriteUInt16BigEndian(t.AsSpan(o + 8), localPort);
        remote.CopyTo(t, o + 12);
        BinaryPrimitives.WriteUInt16BigEndian(t.AsSpan(o + 16), remotePort);
        BinaryPrimitives.WriteUInt32LittleEndian(t.AsSpan(o + 20), pid);
    }
}

public sealed class TimelineSummaryTests
{
    private static readonly DateTime T0 = new(2026, 12, 26, 8, 0, 0, DateTimeKind.Utc);

    private static JsonObject E(double seconds, string kind, JsonObject? fields = null)
    {
        var e = fields ?? [];
        e["t"] = T0.AddSeconds(seconds).ToString("o");
        e["k"] = kind;
        return e;
    }

    private static JsonObject Would(bool permit, string what) => new()
    {
        ["state"] = "Observing",
        ["observe"] = permit
            ? new JsonObject { ["wouldPermit"] = true, ["wouldUse"] = new JsonArray(what) }
            : new JsonObject { ["wouldPermit"] = false, ["wouldBlockCause"] = what },
    };

    [Fact]
    public void Summary_GivesTimePerSituation_StepOutcomes_ReactionTimes_AndConnectionsPerSituation()
    {
        List<JsonObject> events =
        [
            E(0, "service-start", new JsonObject { ["previousStop"] = "not clean (crash, power loss or killed)" }),
            E(1, "decision", Would(true, "interface LUID 1A")),
            E(5, "conn", new JsonObject { ["established"] = new JsonObject { ["verified path: TUN"] = 4 }, ["offPath"] = 0 }),
            E(60, "mark", new JsonObject { ["label"] = "O6: quit the proxy client" }),
            E(61, "path-owner-exit"),
            E(61.5, "decision", Would(false, "no-path")),
            E(70, "conn", new JsonObject { ["established"] = new JsonObject { ["other interface: Wi-Fi"] = 2 }, ["offPath"] = 2 }),
            E(120, "network"),
            E(122, "decision", Would(true, "interface LUID 1A")),
            E(181, "heartbeat"),
        ];

        var s = TimelineSummary.Build(events);

        Assert.Equal(1, s["uncleanPreviousStops"]!.GetValue<int>());
        var minutes = s["minutesBySituation"]!.AsObject();
        Assert.Equal(Math.Round((60.5 + 59) / 60, 1), minutes["Observing, would permit interface LUID 1A"]!.GetValue<double>());
        Assert.Equal(1.0, minutes["Observing, would block (no-path)"]!.GetValue<double>());

        var mark = Assert.Single(s["marks"]!.AsArray())!;
        Assert.Equal("Observing, would permit interface LUID 1A", mark["situation"]!.GetValue<string>());
        var after = mark["next3Minutes"]!.AsArray();
        Assert.Equal("Observing, would block (no-path)", after[0]!["what"]!.GetValue<string>());
        Assert.Equal(1.5, after[0]!["afterSeconds"]!.GetValue<double>());
        Assert.Contains("other interface: Wi-Fi x2", after[1]!["what"]!.GetValue<string>(), StringComparison.Ordinal);

        Assert.Equal(500, s["reactionAfterTrigger"]!["path-owner-exit"]!["p50Ms"]!.GetValue<double>());
        Assert.Equal(2000, s["reactionAfterTrigger"]!["network"]!["maxMs"]!.GetValue<double>());
        Assert.Equal(1, s["connectionClassesBySituation"]!["Observing, would block (no-path)"]!["other interface: Wi-Fi"]!.GetValue<int>());
    }

    [Fact]
    public void AnEmptyTimeline_GivesAnEmptySummary() => Assert.Equal(0, TimelineSummary.Build([])["events"]!.GetValue<int>());
}

public sealed class MarkControlTests
{
    private readonly List<string> _marks = [];

    private ControlHandler Handler() => new(
        status: () => null, recheck: () => { }, setRuleCheck: _ => { }, requestRetry: () => { },
        utcNow: () => DateTime.UtcNow, audit: _ => { }, mark: _marks.Add);

    private static JsonObject Call(ControlHandler h, string json) => h.Handle(Encoding.UTF8.GetBytes(json), new ControlCaller(false, "PC\\user", 1));

    [Fact]
    public void AnyUser_CanMarkAStep_WithShortPlainText()
    {
        var h = Handler();
        Assert.True(Call(h, """{"op":"mark","label":"O4: TUN off - system proxy only"}""")["ok"]!.GetValue<bool>());
        Assert.Equal("bad-request", Call(h, """{"op":"mark","label":"<script>"}""")["error"]!.GetValue<string>());
        Assert.Equal("bad-request", Call(h, """{"op":"mark"}""")["error"]!.GetValue<string>());
        Assert.Equal(["O4: TUN off - system proxy only"], _marks);
    }

    [Fact]
    public void EveryGuideStep_IsAValidMark()
    {
        foreach (var step in FirstUseSteps.Observe.Concat(FirstUseSteps.Protect).Append(FirstUseSteps.LookedWrong))
        {
            Assert.True(ControlHandler.ValidMark(step), step);
        }
    }

    [Fact]
    public async Task Cli_SendsTheMark()
    {
        JsonObject? sent = null;
        var output = new StringWriter();
        var exit = await ObserveCli.RunAsync(["--observe", "mark", "O8:", "sleep", "then", "wake"], new StringReader(""), output, r =>
        {
            sent = r;
            return Task.FromResult(new JsonObject { ["ok"] = true, ["marked"] = r["label"]!.GetValue<string>() });
        });
        Assert.Equal(0, exit);
        Assert.Equal("mark", sent!["op"]!.GetValue<string>());
        Assert.Equal("O8: sleep then wake", sent["label"]!.GetValue<string>());
        Assert.Equal(2, await ObserveCli.RunAsync(["--observe", "mark"], new StringReader(""), new StringWriter()));
    }

    [Fact]
    public void ControlAudit_InTheTimeline_HasNoUserName() =>
        Assert.Equal("OBSERVE MODE STARTED for 2 h (protection off until 2026-12-26 10:00:00Z)",
            ProtectionWorker.ControlAuditForTimeline(@"OBSERVE MODE STARTED for 2 h (protection off until 2026-12-26 10:00:00Z) by PC\alice (pid 4242)"));

    [Fact]
    public void Report_CarriesTheTimelineAndItsSummary_Scrubbed()
    {
        List<JsonObject> timeline = [new() { ["t"] = "2026-12-26T08:00:00.0000000Z", ["k"] = "control", ["change"] = @"observe mode ended by PC\alice (pid 1)" }];
        var report = DiagnosticReport.Build(null, "test", null, DateTime.UtcNow, "0.3.2", "10.0", new JsonObject { ["ProductName"] = "Windows 11 Pro" }, timeline, new JsonObject { ["warnings"] = 0 });
        Assert.Equal("observe mode ended", report["timeline"]![0]!["change"]!.GetValue<string>());
        Assert.Equal(1, report["timelineSummary"]!["events"]!.GetValue<int>());
        Assert.Equal("Windows 11 Pro", report["environment"]!["ProductName"]!.GetValue<string>());
        Assert.NotNull(report["serviceLog"]);
    }
}
