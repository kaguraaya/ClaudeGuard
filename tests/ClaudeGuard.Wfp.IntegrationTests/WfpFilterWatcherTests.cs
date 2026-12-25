using System.Collections.Concurrent;
using System.Diagnostics;
using Xunit;

namespace ClaudeGuard.Wfp.IntegrationTests;

/// <summary>v0.1 M2 / F1: BFE tells us when anyone touches our filters.</summary>
[Collection(WfpCollection.Name)]
public sealed class WfpFilterWatcherTests : IDisposable
{
    private static readonly WfpPolicyKeys Keys = new(
        new Guid("d1f0a6c2-58e3-4b7a-a1c4-9e2b7f3d6a40"),
        new Guid("d1f0a6c2-58e3-4b7a-a1c4-9e2b7f3d6a41"),
        "ClaudeGuard watcher test");

    private readonly WfpEngine? _engine;

    public WfpFilterWatcherTests()
    {
        Environment2.RequireWfp();
        _engine = WfpEngine.Open("ClaudeGuard watcher test", dynamic: false);
        AppEgressPolicy.RemoveAll(_engine, Keys);
        AppEgressPolicy.EnsureBaseObjects(_engine, Keys);
    }

    public void Dispose()
    {
        if (_engine is null)
        {
            return;
        }

        AppEgressPolicy.RemoveAll(_engine, Keys);
        _engine.Dispose();
    }

    [Fact]
    public void ExternalDeleteOfOurBlock_IsReported_AndCanBeRepairedFromTheHandler()
    {
        var engine = _engine!;
        var probe = Environment2.ProbePath;
        AppEgressPolicy.EnsureAppBlocked(engine, Keys, probe);
        var v4 = AppEgressPolicy.BlockFilterKey(Keys, probe, WfpLayer.AleAuthConnectV4);

        var changes = new ConcurrentQueue<WfpFilterChange>();
        var repaired = new ManualResetEventSlim();
        using var watcher = WfpFilterWatcher.Start(engine, Keys.Provider, change =>
        {
            changes.Enqueue(change);
            if (change.Type == WfpChangeType.Deleted && change.FilterKey == v4)
            {
                // What the service will do: put the block straight back.
                AppEgressPolicy.EnsureAppBlocked(engine, Keys, probe);
                repaired.Set();
            }
        });

        var sw = Stopwatch.StartNew();
        using (var other = WfpEngine.Open("someone else", dynamic: false))
        {
            Assert.True(other.DeleteFilter(v4));
        }

        Assert.True(repaired.Wait(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken), "no delete notification within 10 s");
        Environment2.Observe(nameof(ExternalDeleteOfOurBlock_IsReported_AndCanBeRepairedFromTheHandler), "deleteToRepairMs", sw.ElapsedMilliseconds);
        Assert.NotNull(engine.GetFilter(v4));
        Assert.Contains(changes, c => c.Type == WfpChangeType.Deleted && c.FilterKey == v4 && c.Layer == WfpLayer.AleAuthConnectV4);
    }

    [Fact]
    public void FiltersOfOtherProviders_AreNotReported()
    {
        var engine = _engine!;
        var changes = new ConcurrentQueue<WfpFilterChange>();
        using var watcher = WfpFilterWatcher.Start(engine, Keys.Provider, changes.Enqueue);

        var other = WfpPolicyKeys.CreateRandom("ClaudeGuard watcher test (other)");
        try
        {
            AppEgressPolicy.EnsureBaseObjects(engine, other);
            AppEgressPolicy.EnsureAppBlocked(engine, other, Environment2.ProbePath);
            Thread.Sleep(1000);
            Assert.Empty(changes);
        }
        finally
        {
            AppEgressPolicy.RemoveAll(engine, other);
        }
    }

    [Fact]
    public void DisposedWatcher_StopsReporting()
    {
        var engine = _engine!;
        var changes = new ConcurrentQueue<WfpFilterChange>();
        var watcher = WfpFilterWatcher.Start(engine, Keys.Provider, changes.Enqueue);
        watcher.Dispose();

        AppEgressPolicy.EnsureAppBlocked(engine, Keys, Environment2.ProbePath);
        Thread.Sleep(1000);
        Assert.Empty(changes);
    }
}
