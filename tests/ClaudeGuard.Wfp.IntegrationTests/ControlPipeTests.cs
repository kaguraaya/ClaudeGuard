using System.IO.Pipes;
using System.Text.Json.Nodes;
using ClaudeGuard.Control;
using Xunit;

namespace ClaudeGuard.Wfp.IntegrationTests;

/// <summary>The control pipe on real Windows named pipes (this process is an elevated administrator on CI).</summary>
public sealed class ControlPipeTests
{
    private readonly List<string> _changes = [];
    private int _rechecks;

    private ControlHandler Handler() => new(
        status: () => new { state = "PathPermitted", generation = 7 },
        recheck: () => Interlocked.Increment(ref _rechecks),
        setRuleCheck: m => { lock (_changes) _changes.Add(m.ToString()); },
        requestRetry: () => { lock (_changes) _changes.Add("retry"); },
        utcNow: () => DateTime.UtcNow,
        audit: _ => { });

    private static string NewName() => "ClaudeGuard.Control.test-" + Guid.NewGuid().ToString("N");

    private static Task<JsonObject> Send(string name, JsonObject request, int? serverPid = null) =>
        ControlClient.SendAsync(request, pipeName: name, expectedServerPid: () => serverPid ?? Environment.ProcessId);

    [Fact]
    public async Task Status_Recheck_AndAdminChanges_RoundTrip()
    {
        var name = NewName();
        using var server = ControlServer.TryStart(Handler(), _ => { }, out var problem, name);
        Assert.True(server is not null, problem);

        var status = await Send(name, new JsonObject { ["op"] = "status" });
        Assert.True(status["ok"]!.GetValue<bool>());
        Assert.Equal("PathPermitted", status["status"]!["state"]!.GetValue<string>());

        var recheck = await Send(name, new JsonObject { ["op"] = "recheck" });
        Assert.True(recheck["started"]!.GetValue<bool>());
        var again = await Send(name, new JsonObject { ["op"] = "recheck" });
        Assert.False(again["started"]!.GetValue<bool>()); // rate limited

        var noRisk = await Send(name, new JsonObject { ["op"] = "rule-check", ["mode"] = "block" });
        Assert.Equal("risk-not-accepted", noRisk["error"]!.GetValue<string>());

        var block = await Send(name, new JsonObject { ["op"] = "rule-check", ["mode"] = "block", ["riskAccepted"] = true });
        Environment2.Observe(nameof(ControlPipeTests), "adminChange", block);
        Assert.True(block["ok"]!.GetValue<bool>(), block.ToJsonString());
        Assert.Equal(["Block"], _changes);
    }

    [Fact]
    public void Squatter_HoldingTheName_StopsTheServerFromStarting()
    {
        var name = NewName();
        using var squatter = new NamedPipeServerStream(name, PipeDirection.InOut, 4, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        using var server = ControlServer.TryStart(Handler(), _ => { }, out var problem, name);
        Assert.Null(server);
        Assert.Contains("already in use", problem);
    }

    [Fact]
    public async Task Client_RefusesAServerThatIsNotTheService_AndSendsNothing()
    {
        var name = NewName();
        using var server = ControlServer.TryStart(Handler(), _ => { }, out var problem, name);
        Assert.True(server is not null, problem);

        var ex = await Assert.ThrowsAsync<ControlException>(() => Send(name, new JsonObject { ["op"] = "recheck" }, serverPid: 4));
        Assert.Contains("not trusted", ex.Message);
        await Task.Delay(200, TestContext.Current.CancellationToken);
        Assert.Equal(0, _rechecks);
    }

    [Fact]
    public async Task OversizedRequest_IsRejected_AndTheServerKeepsServing()
    {
        var name = NewName();
        using var server = ControlServer.TryStart(Handler(), _ => { }, out var problem, name);
        Assert.True(server is not null, problem);

        var big = await Send(name, new JsonObject { ["op"] = "status", ["pad"] = new string('x', 8000) });
        Assert.Equal("bad-request", big["error"]!.GetValue<string>());

        // Many clients at once: every one is answered (at most three are handled at a time).
        var all = await Task.WhenAll(Enumerable.Range(0, 12).Select(_ => Send(name, new JsonObject { ["op"] = "status" })));
        Assert.All(all, r => Assert.True(r["ok"]!.GetValue<bool>()));
    }

    [Fact]
    public void ServiceProcessId_IsNullForAServiceThatIsNotRunning_OrAbsent()
    {
        // On the test runner the ClaudeGuard service is normally not installed during unit runs.
        var pid = ControlClient.ServiceProcessId();
        Environment2.Observe(nameof(ControlPipeTests), "servicePid", pid);
        Assert.True(pid is null || pid > 0);
    }
}
