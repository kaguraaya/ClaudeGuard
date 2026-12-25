using System.Text;
using System.Text.Json.Nodes;
using ClaudeGuard.Apps;
using ClaudeGuard.Control;
using ClaudeGuard.Protection;
using ClaudeGuard.Wfp;
using Xunit;

namespace ClaudeGuard.Tests;

[Collection("UserSettingsFile")]
public sealed class UserHoldTests : IDisposable
{
    private readonly string _saved = ProtectionFiles.Directory;
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "cg-hold-" + Guid.NewGuid().ToString("N"));

    public UserHoldTests()
    {
        ProtectionFiles.Directory = _dir;
        UserHold.Reset();
    }

    public void Dispose()
    {
        UserHold.Release();
        ProtectionFiles.Directory = _saved;
        UserHold.Reset();
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { }
    }

    private static PathEvidence Evidence() =>
        new([new VerifiedPath.LoopbackProxy(7897)], "lo:7897", "test", ["verified"]);

    [Fact]
    public void Held_RemovesEveryPath_AndNamesTheCause()
    {
        var free = UserHold.Apply(Evidence());
        Assert.True(free.HasPath);

        UserHold.Engage(new DateTime(2026, 12, 25, 8, 0, 0, DateTimeKind.Utc));
        var held = UserHold.Apply(Evidence());
        Assert.False(held.HasPath);
        Assert.Contains(WithheldReason.Hold, held.Withheld);
        Assert.Contains(held.Notes, n => n.StartsWith("Emergency block", StringComparison.Ordinal));
        var status = new ProtectionStatus(DateTime.UtcNow, ProtectionState.Blocked, "held", 1, held, null, []);
        Assert.Equal(BlockCause.Held, BlockCause.Of(status));
    }

    [Fact]
    public void Hold_SurvivesARestart_UntilReleased()
    {
        var since = new DateTime(2026, 12, 25, 8, 0, 0, DateTimeKind.Utc);
        UserHold.Engage(since);
        UserHold.Engage(since.AddMinutes(5)); // idempotent: first start kept
        UserHold.Reset(); // a new service process
        Assert.Equal(since, UserHold.SinceUtc);

        UserHold.Release();
        UserHold.Reset();
        Assert.False(UserHold.Active);
    }

    [Fact]
    public void AnUnreadableHoldFile_StillHolds()
    {
        Directory.CreateDirectory(_dir);
        File.WriteAllText(UserHold.FilePath, "not json");
        UserHold.Reset();
        Assert.True(UserHold.Active);
    }
}

public sealed class HoldControlTests
{
    private readonly List<bool> _holds = [];
    private readonly List<string> _audit = [];
    private int _rechecks;
    private static readonly ControlCaller User = new(false, "PC\\user", 100);

    private ControlHandler Handler(bool withHold = true) => new(
        status: () => null, recheck: () => _rechecks++, setRuleCheck: _ => { }, requestRetry: () => { },
        utcNow: () => DateTime.UtcNow, audit: _audit.Add, setHold: withHold ? _holds.Add : null);

    private static JsonObject Call(ControlHandler h, string json) => h.Handle(Encoding.UTF8.GetBytes(json), User);

    [Fact]
    public void AStandardUser_CanHoldAndRelease_Audited_AndAHoldRechecksAtOnce()
    {
        var h = Handler();
        Assert.True(Call(h, """{"op":"hold"}""")["ok"]!.GetValue<bool>());
        Assert.True(Call(h, """{"op":"hold"}""")["ok"]!.GetValue<bool>()); // not rate-limited: a hold always applies
        Assert.True(Call(h, """{"op":"release"}""")["ok"]!.GetValue<bool>());
        Assert.Equal([true, true, false], _holds);
        Assert.Equal(2, _rechecks); // two forced holds; the release falls in the 2 s limit (next check applies it)
        Assert.Contains(_audit, a => a.Contains("engaged by PC\\user", StringComparison.Ordinal));
    }

    [Fact]
    public void AServiceWithoutHold_SaysSo()
    {
        Assert.Equal("unknown-op", Call(Handler(withHold: false), """{"op":"hold"}""")["error"]!.GetValue<string>());
    }
}

public sealed class EmergencyExitTests
{
    private const string Desktop = @"C:\Program Files\WindowsApps\Claude_1.0.0.0_x64__pzs8sxrjxfjjc\app\claude.exe";
    private const string Cli = @"C:\Users\u\.local\bin\claude.exe";

    private sealed class FakeProcesses(params ClaudeProcess[] running) : IClaudeProcessActions
    {
        public readonly HashSet<int> Exited = [];
        public readonly List<string> Calls = [];
        public bool WindowsClose { get; init; } = true;

        public (IReadOnlyList<ClaudeProcess> Found, int Unreadable) Running(IReadOnlyCollection<string> protectedPaths)
        {
            Calls.Add("list");
            return (running.Where(p => protectedPaths.Contains(p.Path, StringComparer.OrdinalIgnoreCase)).ToList(), 1);
        }

        public bool AskToClose(int pid)
        {
            Calls.Add($"close {pid}");
            if (WindowsClose) Exited.Add(pid);
            return true;
        }

        public bool HasExited(int pid) => Exited.Contains(pid);

        public string? Kill(int pid)
        {
            Calls.Add($"kill {pid}");
            Exited.Add(pid);
            return null;
        }
    }

    private static JsonObject Status(bool held, int permits, bool allBlocked = true) => new()
    {
        ["ok"] = true,
        ["status"] = new JsonObject
        {
            ["hold"] = held ? new JsonObject { ["sinceUtc"] = "2026-12-25T08:00:00Z" } : null,
            ["enforcement"] = new JsonObject
            {
                ["allAppsBlocked"] = allBlocked,
                ["permits"] = permits,
                ["apps"] = new JsonArray(new JsonObject { ["path"] = Desktop.ToUpperInvariant() }, new JsonObject { ["path"] = Cli }),
            },
        },
    };

    private static EmergencyExit Exit(IClaudeProcessActions p, Func<JsonObject, JsonObject> service, List<string>? sent = null) =>
        new(r => { sent?.Add(r["op"]!.GetValue<string>()); return Task.FromResult(service(r)); }, p, _ => Task.CompletedTask);

    [Fact]
    public async Task Block_IsConfirmedOnlyByAHoldWithNoPermit()
    {
        var calls = 0;
        var exit = Exit(new FakeProcesses(), r => r["op"]!.GetValue<string>() == "hold" ? new JsonObject { ["ok"] = true }
            : ++calls < 3 ? Status(held: true, permits: 2) : Status(held: true, permits: 0));
        var block = await exit.BlockAsync(TimeSpan.FromSeconds(5));
        Assert.True(block.Confirmed);
        Assert.Equal(3, calls);
        Assert.Contains(Cli, block.ProtectedPaths);

        Assert.False(EmergencyExit.Confirmed(Status(held: false, permits: 0)["status"], out _));
        Assert.False(EmergencyExit.Confirmed(Status(held: true, permits: 0, allBlocked: false)["status"], out _));
    }

    [Fact]
    public async Task NoConfirmedBlock_NothingIsClosed()
    {
        var processes = new FakeProcesses(new ClaudeProcess(1, Desktop, true));
        var unreachable = new EmergencyExit(_ => throw new ControlException("no pipe"), processes, _ => Task.CompletedTask);
        var output = new StringWriter();
        Assert.Equal(4, await EmergencyExitCli.RunAsync(["--emergency-exit", "--yes", "--force"], new StringReader(""), output, unreachable));
        Assert.Empty(processes.Calls);

        var neverConfirmed = Exit(processes, r => r["op"]!.GetValue<string>() == "hold" ? new JsonObject { ["ok"] = true } : Status(held: true, permits: 2));
        Assert.Equal(4, await EmergencyExitCli.RunAsync(["--emergency-exit", "--yes", "--force"], new StringReader(""), new StringWriter(), neverConfirmed));
        Assert.Empty(processes.Calls);
    }

    [Fact]
    public async Task WithoutYes_NothingIsSent()
    {
        var sent = new List<string>();
        var exit = Exit(new FakeProcesses(), _ => Status(true, 0), sent);
        Assert.Equal(1, await EmergencyExitCli.RunAsync(["--emergency-exit"], new StringReader("no"), new StringWriter(), exit));
        Assert.Empty(sent);
    }

    [Fact]
    public async Task GracefulFirst_ForceOnlyWhenAsked_OnlyProtectedPaths()
    {
        var other = new ClaudeProcess(9, @"C:\Elsewhere\claude.exe", true); // same name, not a protected path
        var desktop = new ClaudeProcess(1, Desktop, true);
        var cli = new ClaudeProcess(2, Cli, false); // console: no window to close
        IReadOnlyList<string> paths = [Desktop.ToUpperInvariant(), Cli];

        var p1 = new FakeProcesses(other, desktop, cli);
        var r1 = await Exit(p1, _ => Status(true, 0)).CloseAsync(paths, force: false, TimeSpan.FromSeconds(1));
        Assert.Equal([desktop], r1.Closed);
        Assert.Equal([cli], r1.Remaining);
        Assert.DoesNotContain(p1.Calls, c => c.StartsWith("kill", StringComparison.Ordinal));
        Assert.DoesNotContain(p1.Calls, c => c.EndsWith(" 9", StringComparison.Ordinal));

        var p2 = new FakeProcesses(other, desktop, cli) { WindowsClose = false };
        var r2 = await Exit(p2, _ => Status(true, 0)).CloseAsync(paths, force: true, TimeSpan.FromSeconds(1));
        Assert.Equal(["list", "close 1", "kill 1", "kill 2"], p2.Calls);
        Assert.Equal(2, r2.Forced.Count);
        Assert.Empty(r2.Remaining);
        Assert.Equal(1, r2.Unreadable);
    }

    [Fact]
    public async Task Cli_BlocksBeforeClosing_AndReportsWhatIsLeft()
    {
        var processes = new FakeProcesses(new ClaudeProcess(2, Cli, false));
        var order = new List<string>();
        var exit = new EmergencyExit(r =>
        {
            order.Add(r["op"]!.GetValue<string>());
            return Task.FromResult(r["op"]!.GetValue<string>() == "hold" ? new JsonObject { ["ok"] = true } : Status(true, 0));
        }, processes, _ => Task.CompletedTask);
        var output = new StringWriter();
        Assert.Equal(7, await EmergencyExitCli.RunAsync(["--emergency-exit", "--yes"], new StringReader(""), output, exit));
        Assert.Equal(["hold", "status"], order);
        Assert.Contains("still running: claude.exe (pid 2) - no window to close", output.ToString());
    }
}
