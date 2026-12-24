using System.Diagnostics;
using System.Text.Json;
using ClaudeGuard.Adapters;
using ClaudeGuard.Protection;
using ClaudeGuard.Wfp.Loopback;

namespace ClaudeGuard.Diagnostics;

/// <summary>
/// <c>ClaudeGuard.exe --measure-alloc [iterations] [--app &lt;exe&gt;...]</c>: bytes allocated and CPU
/// time per call of each stage of one path verification, on this machine as it is (read-only,
/// same calls the service makes). For finding what to make cheaper (v0.3 footprint work).
/// </summary>
public static class AllocationProbe
{
    public static async Task<int> RunAsync(string[] args, TextWriter output)
    {
        var i = Array.FindIndex(args, a => a.Equals("--measure-alloc", StringComparison.OrdinalIgnoreCase));
        var n = i >= 0 && i + 1 < args.Length && int.TryParse(args[i + 1], out var parsed) ? Math.Clamp(parsed, 1, 10_000) : 50;
        var apps = new List<string>();
        for (var k = 0; k < args.Length - 1; k++)
        {
            if (args[k].Equals("--app", StringComparison.OrdinalIgnoreCase))
            {
                apps.Add(Path.GetFullPath(args[k + 1]));
            }
        }

        var results = new List<object>();
        void Sync(string name, Action action) => results.Add(Measure(name, n, () => { action(); return Task.CompletedTask; }).GetAwaiter().GetResult());
        async Task Async(string name, Func<Task> action) => results.Add(await Measure(name, n, action).ConfigureAwait(false));

        Sync("Process.GetProcesses", () => { foreach (var p in Process.GetProcesses()) p.Dispose(); });
        Sync("SystemSnapshot.Take", () => SystemSnapshot.Take());
        Sync("SystemInterfaces", () => ConfiguredPathVerifier.SystemInterfaces().ToList());
        Sync("ListenerTable.Read", () => ListenerTable.Read());
        Sync("ListenerTable.ReadLocalEndpoints", () => ListenerTable.ReadLocalEndpoints());

        var probe = new ControllerProbe();
        var cores = SystemSnapshot.Take().Processes.Select(p => p.Pid).ToHashSet();
        await Async("ControllerProbe.QueryMihomoPipe", () => probe.QueryMihomoPipeAsync(cores, CancellationToken.None)).ConfigureAwait(false);

        foreach (var mode in new[] { "Off", "Block" })
        {
            var verifier = new AdapterPathVerifier(
                () => new PathVerificationOptions(),
                protectedApps: () => apps,
                ruleCheckOverride: () => (mode, null),
                retryRequestedUtc: () => null);
            await Async($"AdapterPathVerifier.VerifyAsync (RuleCheck {mode})", () => verifier.VerifyAsync(CancellationToken.None)).ConfigureAwait(false);
        }

        output.WriteLine(JsonSerializer.Serialize(new
        {
            iterations = n,
            gen0SizeSetting = Environment.GetEnvironmentVariable("DOTNET_GCgen0size"),
            stages = results,
            note = "Read-only. Bytes and CPU per call, after 3 warm-up calls.",
        }, new JsonSerializerOptions { WriteIndented = true }));
        return 0;
    }

    private static async Task<object> Measure(string name, int n, Func<Task> action)
    {
        try
        {
            for (var w = 0; w < 3; w++)
            {
                await action().ConfigureAwait(false);
            }

            var self = Process.GetCurrentProcess();
            var cpu = self.TotalProcessorTime;
            var bytes = GC.GetTotalAllocatedBytes(precise: true);
            var sw = Stopwatch.StartNew();
            for (var k = 0; k < n; k++)
            {
                await action().ConfigureAwait(false);
            }

            sw.Stop();
            var allocated = GC.GetTotalAllocatedBytes(precise: true) - bytes;
            self.Refresh();
            var cpuMs = (self.TotalProcessorTime - cpu).TotalMilliseconds;
            return new { stage = name, bytesPerCall = allocated / n, cpuMsPerCall = Math.Round(cpuMs / n, 3), wallMsPerCall = Math.Round(sw.Elapsed.TotalMilliseconds / n, 3) };
        }
        catch (Exception ex)
        {
            return new { stage = name, error = ex.GetType().Name + ": " + ex.Message };
        }
    }
}
