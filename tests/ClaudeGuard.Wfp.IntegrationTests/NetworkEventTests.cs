using System.Collections.Concurrent;
using System.Diagnostics;
using ClaudeGuard.Interop;
using Xunit;

namespace ClaudeGuard.Wfp.IntegrationTests;

/// <summary>
/// v0.2 native events: Windows reports route changes (which .NET's NetworkChange does not)
/// and proxy-core starts to the service without polling.
/// </summary>
[Collection(WfpCollection.Name)]
public sealed class NetworkEventTests : IDisposable
{
    // TEST-NET-3, on the loopback interface: affects nothing.
    private const string Prefix = "203.0.113.77/32";
    private readonly string _root = Path.Combine(AppContext.BaseDirectory, "netevents-" + Guid.NewGuid().ToString("N")[..8]);
    private readonly List<Process> _processes = [];

    public NetworkEventTests()
    {
        Environment2.RequireWfp();
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task RouteChange_IsReported_AddAndDelete()
    {
        var seen = new ConcurrentQueue<(NetworkNotification Change, long Ms)>();
        var sw = new Stopwatch();
        using var n = NetworkNotifications.Start(c => seen.Enqueue((c, sw.ElapsedMilliseconds)));
        await Task.Delay(500, Ct);
        seen.Clear();

        sw.Start();
        RunPowerShell($"New-NetRoute -DestinationPrefix {Prefix} -InterfaceIndex 1 -NextHop 0.0.0.0 -PolicyStore ActiveStore | Out-Null");
        try
        {
            var added = await WaitFor(seen, c => c.Kind == NetworkChangeKind.Route && c.Type == NetworkChangeType.Added && c.InterfaceIndex == 1);
            Environment2.Observe(nameof(RouteChange_IsReported_AddAndDelete), "routeAddedToNotificationMs", added);
            Assert.True(added >= 0, "route add not reported; seen: " + string.Join(", ", seen.Select(s => s.Change)));
        }
        finally
        {
            sw.Restart();
            RunPowerShell($"Remove-NetRoute -DestinationPrefix {Prefix} -InterfaceIndex 1 -PolicyStore ActiveStore -Confirm:$false");
        }

        var deleted = await WaitFor(seen, c => c.Kind == NetworkChangeKind.Route && c.Type == NetworkChangeType.Deleted && c.InterfaceIndex == 1);
        Environment2.Observe(nameof(RouteChange_IsReported_AddAndDelete), "routeDeletedToNotificationMs", deleted);
        Assert.True(deleted >= 0, "route delete not reported");
        Assert.True(n.Count >= 2);
    }

    [Fact]
    public async Task ProxyCoreStart_IsReported_OtherProcessesAreNot()
    {
        var seen = new ConcurrentQueue<(int Pid, string Name)>();
        using var watch = ProcessStartWatch.TryStart(["sing-box.exe", "verge-mihomo.exe"], (pid, name) => seen.Enqueue((pid, name)), out var problem);
        Environment2.Observe(nameof(ProxyCoreStart_IsReported_OtherProcessesAreNot), "watch", new { active = watch is not null, problem });
        Assert.NotNull(watch);

        var other = Start(Install("other.exe"));
        var core = Start(Install("sing-box.exe"));
        var sw = Stopwatch.StartNew();
        while (sw.ElapsedMilliseconds < 5000 && !seen.Any(s => s.Pid == core.Id))
        {
            await Task.Delay(25, Ct);
        }

        Environment2.Observe(nameof(ProxyCoreStart_IsReported_OtherProcessesAreNot), "coreStartToNotificationMs", sw.ElapsedMilliseconds);
        Assert.Contains(seen, s => s.Pid == core.Id && s.Name.Equals("sing-box.exe", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(seen, s => s.Pid == other.Id);
    }

    public void Dispose()
    {
        foreach (var p in _processes)
        {
            try
            {
                if (!p.HasExited)
                {
                    p.Kill();
                    p.WaitForExit(10_000);
                }
            }
            catch (InvalidOperationException)
            {
            }

            p.Dispose();
        }

        try
        {
            Directory.Delete(_root, recursive: true);
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }

    private static async Task<long> WaitFor(ConcurrentQueue<(NetworkNotification Change, long Ms)> seen, Func<NetworkNotification, bool> match)
    {
        var sw = Stopwatch.StartNew();
        while (sw.ElapsedMilliseconds < 5000)
        {
            foreach (var s in seen)
            {
                if (match(s.Change))
                {
                    return s.Ms;
                }
            }

            await Task.Delay(20, Ct);
        }

        return -1;
    }

    private static void RunPowerShell(string command)
    {
        using var p = Process.Start(new ProcessStartInfo("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", command])
        {
            RedirectStandardError = true,
            UseShellExecute = false,
        })!;
        var err = p.StandardError.ReadToEnd();
        p.WaitForExit(30_000);
        Assert.True(p.ExitCode == 0, $"powershell failed ({p.ExitCode}): {err}");
    }

    private string Install(string exeName)
    {
        var dir = Path.Combine(_root, Path.GetFileNameWithoutExtension(exeName));
        var probeDir = Path.GetDirectoryName(Environment2.ProbePath)!;
        Directory.CreateDirectory(dir);
        foreach (var f in Directory.GetFiles(probeDir).Where(f => !f.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)))
        {
            File.Copy(f, Path.Combine(dir, Path.GetFileName(f)), overwrite: true);
        }

        var exe = Path.Combine(dir, exeName);
        File.Copy(Environment2.ProbePath, exe, overwrite: true);
        return exe;
    }

    private Process Start(string exe)
    {
        var p = Process.Start(new ProcessStartInfo(exe, ["listen", "127.0.0.1", "0"]) { RedirectStandardOutput = true, UseShellExecute = false })!;
        _processes.Add(p);
        return p;
    }
}
