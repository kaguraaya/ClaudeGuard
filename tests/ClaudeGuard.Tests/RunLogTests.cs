using ClaudeGuard.Protection;
using Xunit;

namespace ClaudeGuard.Tests;

public class RunLogTests
{
    private static string Line(DateTimeOffset at, int up, double priv, int handles, double cpuMs, int checks) =>
        $"{at:yyyy-MM-dd HH:mm:ss.fff zzz} [INF] Heartbeat v=1 upMin={up} state=PathPermitted gen=9 checks={checks} changes=1 faults=0 cpuMs={cpuMs} privMB={priv} wsMB=15 handles={handles} threads=15 gcHeapMB=1.2 gcCommitMB=6.2 allocMB={up * 0.7} gc0=1 gc1=0 gc2=0 logKB=12";

    private static readonly DateTimeOffset T = new(2026, 12, 25, 0, 0, 0, TimeSpan.FromHours(8));

    [Fact]
    public void Heartbeat_HasOnlyNumbersAndTheStateName()
    {
        var fields = RunLog.Heartbeat(null, DateTime.UtcNow.AddMinutes(-3), Path.GetTempPath());
        var parsed = RunLog.Parse([$"{T:yyyy-MM-dd HH:mm:ss.fff zzz} [INF] {RunLog.Marker}{fields}"]);
        var f = Assert.Single(parsed).Fields;
        Assert.Equal("none", f["state"]);
        Assert.Equal("3", f["upMin"]);
        foreach (var key in new[] { "cpuMs", "privMB", "wsMB", "handles", "threads", "gcHeapMB", "gcCommitMB", "allocMB", "logKB" })
        {
            Assert.True(double.TryParse(f[key], System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out _), key);
        }

        Assert.DoesNotContain('\\', fields);
        Assert.DoesNotContain(':', fields);
    }

    [Fact]
    public void Summary_FlatRun_HasNoGrowth_AndReportsCpu()
    {
        // 24 h of heartbeats every 15 min, flat memory, 0.2 % of one core.
        var lines = Enumerable.Range(0, 97).Select(k => Line(T.AddMinutes(15 * k), 15 * k, 18 + (k % 2) * 0.1, 520, k * 1800.0, k * 180));
        var text = RunLog.Summarize(RunLog.Parse(lines), TimeSpan.FromMinutes(15));
        Assert.Contains("97", text, StringComparison.Ordinal);
        Assert.Contains("24.0 h", text, StringComparison.Ordinal);
        Assert.Contains("0.200% of one core", text, StringComparison.Ordinal);
        Assert.Contains("gaps or restarts: 0", text, StringComparison.Ordinal);
        Assert.Matches(@"handles\s+520\s+520\s+520\s+0\b", text);
    }

    [Fact]
    public void Summary_ShowsGrowthSleepAndRestarts()
    {
        var lines = new List<string>();
        for (var k = 0; k < 8; k++)
        {
            lines.Add(Line(T.AddMinutes(15 * k), 15 * k, 18 + k, 500 + 10 * k, k * 1000.0, k * 100));
        }

        lines.Add(Line(T.AddHours(5), 300, 26, 580, 9000, 900));     // 3 h without a heartbeat: asleep
        lines.Add(Line(T.AddHours(5.25), 2, 15, 480, 100, 3));        // upMin went down: restarted
        var text = RunLog.Summarize(RunLog.Parse(["noise line", .. lines]), TimeSpan.FromMinutes(15));
        Assert.Contains("Service runs: 2", text, StringComparison.Ordinal);
        Assert.Contains("asleep or not scheduled", text, StringComparison.Ordinal);
        Assert.Contains("service restarted", text, StringComparison.Ordinal);
        Assert.Matches(@"privMB\s+18\s+26\s+15\s+\d", text);
    }

    [Fact]
    public void Summary_NeedsTwoHeartbeats() =>
        Assert.Contains("need at least 2", RunLog.Summarize([], TimeSpan.FromMinutes(15)), StringComparison.Ordinal);

    [Fact]
    public void Summary_TellsSleepFromAStall_WhenWakesAreCounted()
    {
        string L(DateTimeOffset at, int up, int resumes) => Line(at, up, 18, 500, up * 100.0, up) + $" resumes={resumes}";
        var lines = new[]
        {
            L(T, 0, 0), L(T.AddMinutes(15), 15, 0),
            L(T.AddHours(3), 180, 1),                      // slept: one wake recorded
            L(T.AddHours(3.25), 195, 1),
            L(T.AddHours(5), 300, 1),                      // no wake recorded: stalled
        };
        var text = RunLog.Summarize(RunLog.Parse(lines), TimeSpan.FromMinutes(15));
        Assert.Contains("system slept (1 wake(s) recorded)", text, StringComparison.Ordinal);
        Assert.Contains("no sleep recorded: service stalled", text, StringComparison.Ordinal);
    }
}

public class BlockCauseTests
{
    private static ProtectionStatus S(ProtectionState state, PathEvidence e) => new(DateTime.UtcNow, state, "r", 1, e, null, []);

    private static PathEvidence Empty(params string[] withheld) => new([], "", "adapters", []) { Withheld = withheld };

    [Fact]
    public void EachBlockedStateNamesItsCause()
    {
        Assert.Equal("", BlockCause.Of(S(ProtectionState.PathPermitted, new([new ClaudeGuard.Wfp.VerifiedPath.LoopbackProxy(7890)], "f", "a", []))));
        Assert.Equal("fault", BlockCause.Of(S(ProtectionState.Fault, Empty())));
        Assert.Equal("settling", BlockCause.Of(S(ProtectionState.Blocked, new([new ClaudeGuard.Wfp.VerifiedPath.LoopbackProxy(7890)], "f", "a", []))));
        Assert.Equal("no-verified-path", BlockCause.Of(S(ProtectionState.Blocked, Empty())));
        Assert.Equal("not-approved", BlockCause.Of(S(ProtectionState.Blocked, Empty("policy"))));
        Assert.Equal("not-approved", BlockCause.Of(S(ProtectionState.Blocked, Empty("client"))));
        Assert.Equal("direct-routing", BlockCause.Of(S(ProtectionState.Blocked, Empty("client", "direct"))));
        Assert.Equal("rule-check", BlockCause.Of(S(ProtectionState.Blocked, Empty("direct", "rule-check"))));
    }

    [Fact]
    public void PolicyMarksWhatItWithheld()
    {
        var both = new PathEvidence([new ClaudeGuard.Wfp.VerifiedPath.Interface(5), new ClaudeGuard.Wfp.VerifiedPath.LoopbackProxy(7890)], "f", "a", []);
        Assert.Contains("policy", PathPolicy.From(new PathVerificationOptions { Require = "Tun" }).Apply(both).Withheld);
        Assert.Empty(PathPolicy.From(new PathVerificationOptions()).Apply(both).Withheld);
        Assert.Contains("policy", PathPolicy.From(new PathVerificationOptions { Require = "bogus" }).Apply(both).Withheld);
    }

    [Theory]
    [InlineData(0x4u, ClaudeGuard.Wfp.PowerChange.Suspending)]
    [InlineData(0x7u, ClaudeGuard.Wfp.PowerChange.Resumed)]
    [InlineData(0x12u, ClaudeGuard.Wfp.PowerChange.Resumed)]
    public void PowerBroadcasts_Map(uint type, ClaudeGuard.Wfp.PowerChange expected) =>
        Assert.Equal(expected, ClaudeGuard.Wfp.PowerNotifications.Map(type));

    [Fact]
    public void OtherPowerBroadcasts_AreIgnored() => Assert.Null(ClaudeGuard.Wfp.PowerNotifications.Map(0xA));
}
