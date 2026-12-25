using System.Text;
using System.Text.Json.Nodes;
using ClaudeGuard.Control;
using ClaudeGuard.Diagnostics;
using ClaudeGuard.Protection;
using ClaudeGuard.Wfp;
using Xunit;

namespace ClaudeGuard.Tests;

[Collection("UserSettingsFile")]
public sealed class ObserveModeTests : IDisposable
{
    private static readonly DateTime Now = new(2026, 12, 25, 8, 0, 0, DateTimeKind.Utc);
    private readonly string _saved = ProtectionFiles.Directory;
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "cg-observe-" + Guid.NewGuid().ToString("N"));

    public ObserveModeTests()
    {
        ProtectionFiles.Directory = _dir;
        ObserveMode.Reset();
        UserHold.Reset();
    }

    public void Dispose()
    {
        ObserveMode.Stop();
        UserHold.Release();
        ProtectionFiles.Directory = _saved;
        ObserveMode.Reset();
        UserHold.Reset();
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { }
    }

    private static PathEvidence Verified() => new([new VerifiedPath.LoopbackProxy(7897)], "lo:7897", "test", ["verified"]);

    private static PathEvidence Nothing() => new([], string.Empty, "test", ["no path"]) { Withheld = [WithheldReason.Direct] };

    [Fact]
    public void Off_ChangesNothing()
    {
        var e = Verified();
        Assert.Same(e, ObserveMode.Apply(e, Now));
        Assert.False(File.Exists(ObserveMode.FilePath));
    }

    [Fact]
    public void On_PermitsAnyDestination_AndRecordsWhatWouldHaveBeenBlocked()
    {
        ObserveMode.Start(Now, TimeSpan.FromHours(2));
        var observed = ObserveMode.Apply(Nothing(), Now.AddMinutes(1));
        var path = Assert.Single(observed.Paths);
        Assert.IsType<VerifiedPath.Unrestricted>(path);
        Assert.NotNull(observed.Observed);
        Assert.False(observed.Observed.WouldPermit);
        Assert.Equal(BlockCause.Direct, observed.Observed.BlockCause);
        Assert.Equal(Now.AddHours(2), observed.ExpiresUtc); // the permit ends with the period
        Assert.Contains(observed.Notes, n => n.StartsWith("OBSERVE MODE", StringComparison.Ordinal));
    }

    [Fact]
    public void On_RecordsWhatWouldHaveBeenPermitted_AndKeepsAnEarlierEvidenceExpiry()
    {
        ObserveMode.Start(Now, TimeSpan.FromHours(2));
        var observed = ObserveMode.Apply(Verified() with { ExpiresUtc = Now.AddSeconds(5) }, Now);
        Assert.True(observed.Observed!.WouldPermit);
        Assert.Equal([ProtectionFiles.Describe(new VerifiedPath.LoopbackProxy(7897))], observed.Observed.WouldUse);
        Assert.Equal(Now.AddSeconds(5), observed.ExpiresUtc); // re-verified as often as without observe mode
    }

    [Fact]
    public void ThePeriodEnds_ByItself_AndIsCappedAt24Hours()
    {
        var p = ObserveMode.Start(Now, TimeSpan.FromHours(99));
        Assert.Equal(Now.AddHours(24), p.UntilUtc);
        Assert.NotNull(ObserveMode.Current(Now.AddHours(23)));
        Assert.Null(ObserveMode.Current(Now.AddHours(24)));
        Assert.False(ObserveMode.Apply(Nothing(), Now.AddHours(24)).HasPath);
    }

    [Fact]
    public void TheEmergencyBlock_WinsOverObserveMode()
    {
        ObserveMode.Start(Now, TimeSpan.FromHours(2));
        UserHold.Engage(Now);
        var result = ObserveMode.Apply(UserHold.Apply(Verified()), Now);
        Assert.False(result.HasPath);
        Assert.Null(result.Observed);
        Assert.Contains(WithheldReason.Hold, result.Withheld);
    }

    [Fact]
    public void Stop_EndsIt_AndAPeriodSurvivesARestartOnlyAsWritten()
    {
        ObserveMode.Start(Now, TimeSpan.FromHours(2));
        ObserveMode.Reset(); // service restart
        Assert.Equal(Now.AddHours(2), ObserveMode.Current(Now)!.UntilUtc);
        ObserveMode.Stop();
        Assert.Null(ObserveMode.Current(Now));
        Assert.False(File.Exists(ObserveMode.FilePath));
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("""{"startedUtc":"2026-12-25T08:00:00.0000000Z"}""")]
    [InlineData("""{"startedUtc":"2026-12-25T08:00:00.0000000Z","untilUtc":"2026-12-27T08:00:00.0000000Z"}""")] // longer than 24 h
    [InlineData("""{"startedUtc":"2026-12-25T08:00:00","untilUtc":"2026-12-25T10:00:00"}""")] // not UTC
    public void AFileThatCannotBeTrusted_MeansProtected(string content)
    {
        Directory.CreateDirectory(_dir);
        File.WriteAllText(ObserveMode.FilePath, content);
        ObserveMode.Reset();
        Assert.Null(ObserveMode.Current(Now.AddMinutes(1)));
    }

    [Fact]
    public void ThePermit_IsReportedAsObserving_NeverAsProtected()
    {
        ObserveMode.Start(Now, TimeSpan.FromHours(2));
        var evidence = ObserveMode.Apply(Nothing(), Now);
        var status = new ProtectionStatus(Now, ProtectionState.Observing, "observe", 1, evidence, null, []);
        Assert.Equal(BlockCause.None, BlockCause.Of(status));
        var doc = JsonNode.Parse(System.Text.Json.JsonSerializer.Serialize(ProtectionFiles.StatusDocument(status, [])))!;
        Assert.False(doc["protectedNow"]!.GetValue<bool>());
        Assert.Equal("Observing", doc["state"]!.GetValue<string>());
        Assert.Equal("direct-routing", doc["observe"]!["wouldBlockCause"]!.GetValue<string>());
        Assert.Contains("any destination", doc["evidence"]!["paths"]![0]!.GetValue<string>(), StringComparison.Ordinal);
    }

    [Fact]
    public void TheWfpPermit_MatchesTheAppOnly()
    {
        var specs = AppEgressPolicy.PermitSpecs(WfpPolicyKeys.Test, @"C:\APP\CLAUDE.EXE", [1, 2, 3], new VerifiedPath.Unrestricted(), "proxy");
        Assert.Equal(2, specs.Count); // IPv4 and IPv6
        Assert.All(specs, s => Assert.Single(s.Conditions));
        Assert.All(specs, s => Assert.Equal(WfpAction.Permit, s.Action));
        Assert.All(specs, s => Assert.False(s.Options.HasFlag(WfpFilterOptions.Persistent))); // gone when the service stops
    }
}

public sealed class ObserveControlTests
{
    private readonly List<int?> _calls = [];
    private readonly List<string> _audit = [];
    private int _rechecks;
    private static readonly ControlCaller User = new(false, "PC\\user", 100);
    private static readonly ControlCaller Admin = new(true, "PC\\admin", 200);

    private ControlHandler Handler() => new(
        status: () => null, recheck: () => _rechecks++, setRuleCheck: _ => { }, requestRetry: () => { },
        utcNow: () => DateTime.UtcNow, audit: _audit.Add,
        setObserve: hours => { _calls.Add(hours); return hours is { } h ? new DateTime(2026, 12, 25, 8 + h, 0, 0, DateTimeKind.Utc) : null; });

    private static JsonObject Call(ControlHandler h, string json, ControlCaller caller) => h.Handle(Encoding.UTF8.GetBytes(json), caller);

    [Fact]
    public void Starting_NeedsAnElevatedAdministrator_AndTheRiskNotice()
    {
        var h = Handler();
        Assert.Equal("denied", Call(h, """{"op":"observe","mode":"2","riskAccepted":true}""", User)["error"]!.GetValue<string>());
        Assert.Equal("risk-not-accepted", Call(h, """{"op":"observe","mode":"2"}""", Admin)["error"]!.GetValue<string>());
        Assert.Equal("bad-request", Call(h, """{"op":"observe","mode":"25","riskAccepted":true}""", Admin)["error"]!.GetValue<string>());
        Assert.Equal("bad-request", Call(h, """{"op":"observe","mode":"0","riskAccepted":true}""", Admin)["error"]!.GetValue<string>());
        Assert.Empty(_calls);

        var ok = Call(h, """{"op":"observe","mode":"2","riskAccepted":true}""", Admin);
        Assert.True(ok["observing"]!.GetValue<bool>());
        Assert.Equal([2], _calls);
        Assert.Equal(1, _rechecks);
        Assert.Contains(_audit, a => a.StartsWith("OBSERVE MODE STARTED for 2 h", StringComparison.Ordinal) && a.Contains("PC\\admin", StringComparison.Ordinal));
    }

    [Fact]
    public void Ending_IsOpenToAnyLocalUser_Audited()
    {
        var h = Handler();
        var ok = Call(h, """{"op":"observe","mode":"stop"}""", User);
        Assert.False(ok["observing"]!.GetValue<bool>());
        Assert.Equal([null], _calls);
        Assert.Contains(_audit, a => a.Contains("observe mode ended by PC\\user", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Cli_StartsOnlyAfterYes_AndSendsTheRiskAcceptance()
    {
        var sent = new List<JsonObject>();
        Task<JsonObject> Send(JsonObject r)
        {
            sent.Add(r);
            return Task.FromResult(new JsonObject { ["ok"] = true, ["observing"] = true, ["untilUtc"] = "2026-12-25T10:00:00Z" });
        }

        var output = new StringWriter();
        Assert.Equal(1, await ObserveCli.RunAsync(["--observe", "start"], new StringReader("no\n"), output, Send));
        Assert.Empty(sent);
        Assert.Contains("protection OFF", output.ToString(), StringComparison.Ordinal);

        Assert.Equal(0, await ObserveCli.RunAsync(["--observe", "start", "3"], new StringReader("yes\n"), new StringWriter(), Send));
        Assert.Equal("3", sent[0]["mode"]!.GetValue<string>());
        Assert.True(sent[0]["riskAccepted"]!.GetValue<bool>());

        Assert.Equal(2, await ObserveCli.RunAsync(["--observe", "start", "48", "--yes"], TextReader.Null, new StringWriter(), Send));
        Assert.Equal(0, await ObserveCli.RunAsync(["--observe", "stop"], TextReader.Null, new StringWriter(), Send));
        Assert.Equal("stop", sent[1]["mode"]!.GetValue<string>());
    }
}

public sealed class DiagnosticReportTests
{
    [Theory]
    [InlineData(@"missing: C:\Users\Alice Smith\AppData\Local\AnthropicClaude\claude.exe.", "missing: claude.exe.")]
    [InlineData(@"core C:\Program Files\v2rayN\bin\sing_box\sing-box.exe (pid 4)", "core sing-box.exe (pid 4)")]
    [InlineData("controller 127.0.0.1:9090 answered", "controller [IPv4]:9090 answered")]
    [InlineData("approved 192.168.1.0/24 and fd00::/8 and fe80::1%12", "approved [IPv4] and [IPv6] and [IPv6]")]
    [InlineData("full 2001:0db8:0000:0000:0000:ff00:0042:8329 here", "full [IPv6] here")]
    [InlineData("checked at 12:30:05, port 7897, version 1.19.2", "checked at 12:30:05, port 7897, version 1.19.2")]
    [InlineData(@"share \\server\share\file.txt", "share file.txt")]
    public void Redact_RemovesAddressesAndFullPaths_KeepsTheRest(string input, string expected)
    {
        Assert.Equal(expected, DiagnosticReport.Redact(input));
    }

    [Fact]
    public void Build_CopiesOnlyWhitelistedFields()
    {
        var status = JsonNode.Parse("""
        {
          "utc": "2026-12-25T08:00:00Z", "state": "Observing", "protectedNow": false, "blockCause": "none",
          "reason": "verified path permitted (startup)",
          "hold": null,
          "observe": { "untilUtc": "2026-12-25T10:00:00Z", "wouldPermit": false, "wouldUse": [], "wouldBlockCause": "no-verified-path", "withheld": ["Direct"] },
          "evidence": { "source": "adapters", "paths": ["any destination"], "notes": ["Clash Verge Rev at C:\\Users\\Alice\\x\\verge.exe, controller 127.0.0.1:9097"] },
          "dns": { "verdict": "Exposed", "otherInterfacesWithDns": ["Wi-Fi 192.168.1.1"], "coreBlocksDnsOutsideTun": null },
          "enforcement": { "baseObjectsPresent": true, "allAppsBlocked": true, "permits": 2,
                           "apps": [{ "path": "C:\\Users\\Alice\\AppData\\Local\\AnthropicClaude\\claude.exe", "exists": true, "ipv4Blocked": true, "ipv6Blocked": true, "inboundBlocked": false }] },
          "settings": { "require": "Tun", "clients": [], "ruleCheck": "Off", "blockInbound": false,
                        "customCore": { "executable": "D:\\cores\\mihomo.exe", "controller": "127.0.0.1:9090" },
                        "heartbeatMinutes": 15, "evidenceTtlSeconds": 5, "localNetworks": ["192.168.1.0/24"], "tunNetworks": [] },
          "secretField": "should not appear"
        }
        """);
        var report = DiagnosticReport.Build(status, "control pipe", null, new DateTime(2026, 12, 25, 8, 0, 30, DateTimeKind.Utc), "0.3.0-beta", "10.0.26100.0");
        var text = report.ToJsonString();
        Assert.DoesNotContain("Alice", text, StringComparison.Ordinal);
        Assert.DoesNotContain("192.168", text, StringComparison.Ordinal);
        Assert.DoesNotContain("127.0.0.1", text, StringComparison.Ordinal);
        Assert.DoesNotContain("mihomo.exe", text, StringComparison.Ordinal);
        Assert.DoesNotContain("secretField", text, StringComparison.Ordinal);
        Assert.DoesNotContain("Wi-Fi", text, StringComparison.Ordinal);
        Assert.Equal("claude.exe", report["status"]!["enforcement"]!["apps"]![0]!["file"]!.GetValue<string>());
        Assert.Equal(30, report["status"]!["ageSeconds"]!.GetValue<int>());
        Assert.Equal(1, report["status"]!["settings"]!["localNetworks"]!.GetValue<int>());
        Assert.Equal(1, report["status"]!["dns"]!["otherInterfacesWithDns"]!.GetValue<int>());
        Assert.Equal("configured", report["status"]!["settings"]!["customCore"]!.GetValue<string>());
        Assert.Equal("no-verified-path", report["status"]!["observe"]!["wouldBlockCause"]!.GetValue<string>());
    }
}
