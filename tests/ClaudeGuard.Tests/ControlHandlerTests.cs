using System.Text;
using System.Text.Json.Nodes;
using ClaudeGuard.Adapters;
using ClaudeGuard.Control;
using Xunit;

namespace ClaudeGuard.Tests;

public sealed class ControlHandlerTests
{
    private readonly List<string> _changes = [];
    private readonly List<string> _audit = [];
    private int _rechecks;
    private DateTime _now = new(2026, 12, 24, 12, 0, 0, DateTimeKind.Utc);
    private Exception? _setterThrows;

    private static readonly ControlCaller User = new(false, "PC\\user", 100);
    private static readonly ControlCaller Admin = new(true, "PC\\admin", 200);

    private ControlHandler Handler(object? status = null) => new(
        status: () => status,
        recheck: () => _rechecks++,
        setRuleCheck: m => { if (_setterThrows is not null) throw _setterThrows; _changes.Add(m.ToString()); },
        requestRetry: () => _changes.Add("retry"),
        utcNow: () => _now,
        audit: _audit.Add,
        onRequest: () => _probes++);

    private int _probes;

    private static JsonObject Call(ControlHandler h, string json, ControlCaller caller) => h.Handle(Encoding.UTF8.GetBytes(json), caller);

    [Fact]
    public void Status_IsGivenToAnyCaller_NullBeforeTheFirstCheck()
    {
        var r = Call(Handler(new { state = "Blocked" }), """{"op":"status"}""", User);
        Assert.True(r["ok"]!.GetValue<bool>());
        Assert.Equal("Blocked", r["status"]!["state"]!.GetValue<string>());

        var none = Call(Handler(), """{"op":"status"}""", User);
        Assert.True(none["ok"]!.GetValue<bool>());
        Assert.Null(none["status"]);
    }

    [Fact]
    public void Recheck_IsRateLimited()
    {
        var h = Handler();
        Assert.True(Call(h, """{"op":"recheck"}""", User)["started"]!.GetValue<bool>());
        Assert.False(Call(h, """{"op":"recheck"}""", User)["started"]!.GetValue<bool>());
        _now += ControlHandler.RecheckInterval;
        Assert.True(Call(h, """{"op":"recheck"}""", User)["started"]!.GetValue<bool>());
        Assert.Equal(2, _rechecks);
    }

    [Fact]
    public void SettingsProbe_RunsOnEveryRequest_EvenARateLimitedRecheck()
    {
        // A CLI that writes user-settings.json right after another re-check must still get it applied.
        var h = Handler();
        Call(h, """{"op":"recheck"}""", User);
        Assert.False(Call(h, """{"op":"recheck"}""", Admin)["started"]!.GetValue<bool>());
        Call(h, """{"op":"status"}""", User);
        Assert.Equal(3, _probes);
    }

    [Theory]
    [InlineData("""{"op":"rule-check","mode":"off"}""")]
    [InlineData("""{"op":"rule-check","mode":"block","riskAccepted":true}""")]
    [InlineData("""{"op":"rule-check-retry"}""")]
    public void Changes_AreDeniedToNonAdministrators_WhateverTheRequestSays(string json)
    {
        var r = Call(Handler(), json.Replace("}", ""","isAdministrator":true}"""), User);
        Assert.Equal("denied", r["error"]!.GetValue<string>());
        Assert.Empty(_changes);
        Assert.Empty(_audit);
        Assert.Equal(0, _rechecks);
    }

    [Fact]
    public void TurningItOn_NeedsTheRiskAccepted_TurningItOffDoesNot()
    {
        var h = Handler();
        Assert.Equal("risk-not-accepted", Call(h, """{"op":"rule-check","mode":"warn"}""", Admin)["error"]!.GetValue<string>());
        Assert.Equal("risk-not-accepted", Call(h, """{"op":"rule-check","mode":"block","riskAccepted":"yes"}""", Admin)["error"]!.GetValue<string>());
        Assert.Empty(_changes);

        Assert.Equal("Block", Call(h, """{"op":"rule-check","mode":"BLOCK","riskAccepted":true}""", Admin)["ruleCheck"]!.GetValue<string>());
        Assert.Equal("Off", Call(h, """{"op":"rule-check","mode":"off"}""", Admin)["ruleCheck"]!.GetValue<string>());
        Assert.Equal(["Block", "Off"], _changes);
        Assert.Equal(2, _audit.Count);
        Assert.Contains("PC\\admin", _audit[0]);
        Assert.Equal(2, _rechecks); // admin changes are applied at once, not rate limited
    }

    [Fact]
    public void Retry_ForAdministrators_IsAudited()
    {
        var r = Call(Handler(), """{"op":"rule-check-retry"}""", Admin);
        Assert.True(r["ok"]!.GetValue<bool>());
        Assert.Equal(["retry"], _changes);
        Assert.Single(_audit);
    }

    [Theory]
    [InlineData("""{"op":"rule-check","mode":"maybe","riskAccepted":true}""", "bad-request")]
    [InlineData("""{"op":"rule-check","riskAccepted":true}""", "bad-request")]
    [InlineData("""not json""", "bad-request")]
    [InlineData("""[1,2]""", "bad-request")]
    [InlineData("""{"op":"shutdown"}""", "unknown-op")]
    [InlineData("""{"op":1}""", "unknown-op")]
    [InlineData("""{"a":{"b":{"c":{"d":{"e":1}}}}}""", "bad-request")]
    public void MalformedOrUnknownRequests_ChangeNothing(string json, string error)
    {
        var r = Call(Handler(), json, Admin);
        Assert.False(r["ok"]!.GetValue<bool>());
        Assert.Equal(error, r["error"]!.GetValue<string>());
        Assert.Empty(_changes);
        Assert.Equal(0, _rechecks);
    }

    [Fact]
    public void AFailedWrite_IsReported_NotAudited()
    {
        _setterThrows = new UnauthorizedAccessException();
        var r = Call(Handler(), """{"op":"rule-check","mode":"off"}""", Admin);
        Assert.Equal("failed", r["error"]!.GetValue<string>());
        Assert.Empty(_audit);
    }
}
