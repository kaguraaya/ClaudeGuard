using System.Text.Json.Nodes;
using ClaudeGuard.Diagnostics;
using ClaudeGuard.Protection;
using ClaudeGuard.Wfp;
using Serilog.Events;
using Serilog.Parsing;
using Xunit;

namespace ClaudeGuard.Tests;

[Collection("UserSettingsFile")]
public sealed class IncidentTests : IDisposable
{
    private static readonly DateTime T0 = new(2026, 12, 26, 9, 0, 0, DateTimeKind.Utc);
    private readonly string _saved = ProtectionFiles.Directory;
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "cg-incident-" + Guid.NewGuid().ToString("N"));
    private readonly List<string> _log = [];

    public IncidentTests()
    {
        ProtectionFiles.Directory = _dir;
        Timeline.ResetForTests();
    }

    public void Dispose()
    {
        ProtectionFiles.Directory = _saved;
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { }
    }

    private static ProtectionStatus Permitted() =>
        new(T0, ProtectionState.PathPermitted, "verified", 1, new PathEvidence([new VerifiedPath.Interface(0x1A)], "if:1A", "test", []), null, []);

    private static ProtectionStatus Blocked(params string[] withheld) =>
        new(T0, ProtectionState.Blocked, "no path", 2, new PathEvidence([], "", "test", ["core gone"]) { Withheld = withheld }, null, []);

    private List<JsonObject> Events(string kind) => Timeline.ReadAll().Where(e => e["k"]!.GetValue<string>() == kind).ToList();

    [Fact]
    public void BeforeTheFirstWorkingState_ABlockIsTheStartup_NotAnIncident()
    {
        var t = new IncidentTracker(_log.Add);
        t.OnServiceStart(T0, "clean");
        t.OnDecision(Blocked(), T0.AddSeconds(1));
        t.OnDecision(Permitted(), T0.AddSeconds(3));
        Assert.Empty(Events("incident-start"));
        var ready = Assert.Single(Events("startup-ready"));
        Assert.Equal(3000, ready["msSinceServiceStart"]!.GetValue<long>());
    }

    [Fact]
    public void AnIncident_RecordsTrigger_Response_Duration_AndOutcome()
    {
        var t = new IncidentTracker(_log.Add);
        t.OnServiceStart(T0, "clean");
        t.OnDecision(Permitted(), T0.AddSeconds(1));
        t.OnTrigger(T0.AddSeconds(10), "path-owner-exit");
        t.OnDecision(Blocked(), T0.AddSeconds(10.2));
        t.OnEngine(T0.AddSeconds(10.3), "Permit revoked (path owner exited)");
        t.OnTrigger(T0.AddSeconds(12), "core-start", "mihomo");
        t.OnDecision(Blocked(WithheldReason.Direct), T0.AddSeconds(13));
        t.OnEngine(T0.AddSeconds(15), "Permit granted (generation 5)");
        t.OnDecision(Permitted(), T0.AddSeconds(15));

        var start = Assert.Single(Events("incident-start"));
        Assert.Equal(BlockCause.NoVerifiedPath, start["kind"]!.GetValue<string>());
        Assert.Equal("protection", start["category"]!.GetValue<string>());
        Assert.Equal("path-owner-exit", start["likelyTrigger"]!["kind"]!.GetValue<string>());
        Assert.Equal(200, start["likelyTrigger"]!["msBefore"]!.GetValue<long>());

        var end = Assert.Single(Events("incident-end"));
        Assert.Equal("recovered", end["outcome"]!.GetValue<string>());
        Assert.Equal(4800, end["durationMs"]!.GetValue<long>());
        Assert.Contains(end["actions"]!.AsArray(), a => a!["engine"]?.GetValue<string>() == "Permit revoked (path owner exited)");
        Assert.Contains(end["actions"]!.AsArray(), a => a!["trigger"]?.GetValue<string>() == "core-start: mihomo");
        Assert.Equal("blocked (direct-routing)", end["causes"]![0]!["situation"]!.GetValue<string>());
        Assert.Contains(_log, l => l.Contains("recovered after 4800 ms", StringComparison.Ordinal));

        var summary = TimelineSummary.Build(Timeline.ReadAll());
        var item = Assert.Single(summary["incidents"]!["items"]!.AsArray())!;
        Assert.Equal("recovered", item["outcome"]!.GetValue<string>());
        Assert.Equal(1, summary["incidents"]!["byKind"]![BlockCause.NoVerifiedPath]!["recovered"]!.GetValue<int>());
    }

    [Fact]
    public void OwnFilterChanges_AreNeverTheLikelyTrigger_AndRepeatsAreCounted()
    {
        var t = new IncidentTracker();
        t.OnServiceStart(T0, "clean");
        t.OnDecision(Permitted(), T0);
        t.OnTrigger(T0.AddSeconds(10), "control", "emergency block engaged");
        t.OnTrigger(T0.AddSeconds(10.01), IncidentTracker.FilterChange);
        t.OnDecision(Blocked(WithheldReason.Hold), T0.AddSeconds(10.02));
        t.OnTrigger(T0.AddSeconds(11), IncidentTracker.FilterChange);
        t.OnTrigger(T0.AddSeconds(11.1), IncidentTracker.FilterChange);
        t.OnTrigger(T0.AddSeconds(11.2), IncidentTracker.FilterChange);
        t.OnDecision(Permitted(), T0.AddSeconds(12));
        Assert.Equal("control", Assert.Single(Events("incident-start"))["likelyTrigger"]!["kind"]!.GetValue<string>());
        var action = Assert.Single(Assert.Single(Events("incident-end"))["actions"]!.AsArray())!;
        Assert.Equal(3, action["times"]!.GetValue<int>());
    }

    [Fact]
    public void AnIncidentSoonAfterTheLast_IsARelapse_AndUserBlocksAreTheirOwnCategory()
    {
        var t = new IncidentTracker();
        t.OnServiceStart(T0, "clean");
        t.OnDecision(Permitted(), T0);
        t.OnDecision(Blocked(), T0.AddSeconds(5));
        t.OnDecision(Permitted(), T0.AddSeconds(6));
        t.OnDecision(Blocked(WithheldReason.Hold), T0.AddSeconds(30));
        var starts = Events("incident-start");
        Assert.Equal(2, starts.Count);
        Assert.Equal("user", starts[1]["category"]!.GetValue<string>());
        Assert.Null(starts[1]["relapseOf"]); // the user's own block is not a relapse
        t.OnDecision(Permitted(), T0.AddSeconds(35));
        t.OnDecision(Blocked(), T0.AddSeconds(36));
        Assert.Equal(2, Events("incident-start")[2]["relapseOf"]!.GetValue<int>());
        t.OnDecision(Blocked(WithheldReason.Hold), T0.AddSeconds(37));
        t.OnServiceStop(T0.AddSeconds(40));
        var open = Assert.Single(Events("incident-open-at-stop"));
        Assert.Equal(4000, open["openForMs"]!.GetValue<long>());
        Assert.Equal("still open when the service stopped", TimelineSummary.Build(Timeline.ReadAll())["incidents"]!["items"]![2]!["outcome"]!.GetValue<string>());
    }

    [Fact]
    public void IncidentIds_RestartWithEachServiceRun_AndTheSummaryPairsThemPerRun()
    {
        for (var run = 0; run < 2; run++)
        {
            Timeline.Write("service-start");
            var t = new IncidentTracker();
            t.OnServiceStart(T0, "clean");
            t.OnDecision(Permitted(), T0);
            t.OnDecision(Blocked(), T0.AddSeconds(5));
            t.OnDecision(Permitted(), T0.AddSeconds(6 + run));
        }

        var items = TimelineSummary.Build(Timeline.ReadAll())["incidents"]!["items"]!.AsArray();
        Assert.Equal(["1.1", "2.1"], items.Select(i => i!["id"]!.GetValue<string>()));
        Assert.Equal([1000L, 2000L], items.Select(i => i!["durationMs"]!.GetValue<long>()));
    }

    [Fact]
    public void AfterACrash_TheBlockedStartIsAnIncident()
    {
        var t = new IncidentTracker();
        t.OnServiceStart(T0, "not clean (crash, power loss or killed)");
        t.OnDecision(Blocked(), T0.AddSeconds(1));
        t.OnDecision(Permitted(), T0.AddSeconds(4));
        var start = Assert.Single(Events("incident-start"));
        Assert.StartsWith("not clean", start["afterUncleanStop"]!.GetValue<string>(), StringComparison.Ordinal);
        Assert.Equal("not clean (crash, power loss or killed)", Assert.Single(Events("startup-ready"))["afterUncleanStop"]!.GetValue<string>());
    }

    [Fact]
    public void ConnectionsOffThePath_WhilePermitting_AreAnIncident_UntilTheyStop()
    {
        var t = new IncidentTracker();
        var off = new ClaudeConnections.Sample(1, new(StringComparer.Ordinal) { ["other interface: Wi-Fi"] = 2 }, new(StringComparer.Ordinal), new(StringComparer.Ordinal));
        var clean = new ClaudeConnections.Sample(1, new(StringComparer.Ordinal) { ["verified path: TUN"] = 2 }, new(StringComparer.Ordinal), new(StringComparer.Ordinal));
        t.OnConnections(T0, off, permitting: true, "permitted: interface LUID 1A");
        t.OnConnections(T0.AddSeconds(10), off, permitting: true, "permitted: interface LUID 1A"); // still the same incident
        t.OnConnections(T0.AddSeconds(30), clean, permitting: true, "permitted: interface LUID 1A");
        Assert.Equal("connections-off-path", Assert.Single(Events("incident-start"))["kind"]!.GetValue<string>());
        Assert.Equal(30000, Assert.Single(Events("incident-end"))["durationMs"]!.GetValue<long>());
    }

    [Fact]
    public void Facts_AreWrittenOnChange_NotForFootprintAlone_AndEveryHalfHour()
    {
        var r = new FactsRecorder();
        JsonObject F(int handles, string mode) => new() { ["mode"] = mode, ["footprint"] = new JsonObject { ["handles"] = handles } };
        Assert.True(r.Record(F(500, "rule"), T0));
        Assert.False(r.Record(F(510, "rule"), T0.AddMinutes(5)));
        Assert.True(r.Record(F(510, "direct"), T0.AddMinutes(6)));
        Assert.True(r.Record(F(520, "direct"), T0.AddMinutes(37)));
        var all = Events("facts");
        Assert.Equal(3, all.Count);
        Assert.False(all[2]["changed"]!.GetValue<bool>());
    }

    [Fact]
    public void Warnings_GoIntoTheTimeline_Folded_InformationDoesNot()
    {
        var sink = new TimelineSink();
        LogEvent E(LogEventLevel level, string text, int second) => new(new DateTimeOffset(T0.AddSeconds(second)), level, null, new MessageTemplateParser().Parse(text), []);
        sink.Emit(E(LogEventLevel.Information, "routine", 0));
        sink.Emit(E(LogEventLevel.Warning, @"Writing C:\ProgramData\x\status.json failed", 1));
        sink.Emit(E(LogEventLevel.Warning, @"Writing C:\ProgramData\x\status.json failed", 2));
        sink.Emit(E(LogEventLevel.Warning, @"Writing C:\ProgramData\x\status.json failed", 70));
        var logs = Events("log");
        Assert.Equal(2, logs.Count);
        Assert.Equal("Writing status.json failed", logs[0]["message"]!.GetValue<string>());
        Assert.Equal(1, logs[1]["foldedBefore"]!.GetValue<int>());
    }
}
