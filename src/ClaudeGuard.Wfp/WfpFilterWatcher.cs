using System.Runtime.InteropServices;
using ClaudeGuard.Wfp.Native;

namespace ClaudeGuard.Wfp;

public enum WfpChangeType
{
    Added,
    Deleted,
}

/// <summary>One filter added to or deleted from our provider.</summary>
public readonly record struct WfpFilterChange(WfpChangeType Type, Guid FilterKey, ulong FilterId, WfpLayer Layer);

/// <summary>
/// Event-driven integrity guard (F1): BFE calls us whenever a filter under our provider
/// is added or deleted, by anyone. No polling. The callback arrives on a BFE RPC thread,
/// so it only queues the change to the thread pool; handlers may call WFP again
/// (for example to repair a deleted block). Our own changes are reported too; handlers
/// must be idempotent.
/// </summary>
public sealed unsafe class WfpFilterWatcher : IDisposable
{
    private readonly WfpEngine _engine;
    private readonly Action<WfpFilterChange> _handler;
    private readonly List<(nint Handle, GCHandle Context)> _subscriptions = [];
    private readonly Lock _gate = new();
    private bool _disposed;

    private WfpFilterWatcher(WfpEngine engine, Action<WfpFilterChange> handler)
    {
        _engine = engine;
        _handler = handler;
    }

    /// <summary>Subscribes to add/delete notifications for every filter <paramref name="provider"/> owns.</summary>
    public static WfpFilterWatcher Start(WfpEngine engine, Guid provider, Action<WfpFilterChange> handler)
    {
        ArgumentNullException.ThrowIfNull(engine);
        ArgumentNullException.ThrowIfNull(handler);
        var watcher = new WfpFilterWatcher(engine, handler);
        try
        {
            foreach (var layer in AppEgressPolicy.AllLayers)
            {
                watcher.Subscribe(provider, layer);
            }
        }
        catch
        {
            watcher.Dispose();
            throw;
        }

        return watcher;
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            foreach (var (handle, context) in _subscriptions)
            {
                // Unsubscribe before freeing the context so no callback can see a freed handle.
                FwpNative.FwpmFilterUnsubscribeChanges0(_engine.SessionHandle, handle);
                context.Free();
            }

            _subscriptions.Clear();
        }
    }

    private void Subscribe(Guid provider, WfpLayer layer)
    {
        var template = new FWPM_FILTER_ENUM_TEMPLATE0
        {
            providerKey = &provider,
            layerKey = layer.ToGuid(),
            enumType = FwpConstants.FilterEnumOverlapping,
            flags = FwpConstants.FilterEnumFlagIncludeBootTime | FwpConstants.FilterEnumFlagIncludeDisabled,
            actionMask = 0xFFFFFFFF,
        };
        var subscription = new FWPM_FILTER_SUBSCRIPTION0
        {
            enumTemplate = &template,
            flags = FwpConstants.SubscriptionFlagNotifyOnAdd | FwpConstants.SubscriptionFlagNotifyOnDelete,
        };

        var context = GCHandle.Alloc(new CallbackContext(this, layer));
        var result = FwpNative.FwpmFilterSubscribeChanges0(_engine.SessionHandle, &subscription, &OnChange, (void*)GCHandle.ToIntPtr(context), out var handle);
        if (result != FwpErrors.Success)
        {
            context.Free();
            throw new WfpException("FwpmFilterSubscribeChanges0", result);
        }

        _subscriptions.Add((handle, context));
    }

    [UnmanagedCallersOnly]
    private static void OnChange(void* context, FWPM_FILTER_CHANGE0* change)
    {
        try
        {
            if (GCHandle.FromIntPtr((nint)context).Target is not CallbackContext ctx || ctx.Owner._disposed)
            {
                return;
            }

            var type = change->changeType == FwpConstants.ChangeDelete ? WfpChangeType.Deleted : WfpChangeType.Added;
            var item = new WfpFilterChange(type, change->filterKey, change->filterId, ctx.Layer);
            ThreadPool.UnsafeQueueUserWorkItem(static s => s.Owner.Dispatch(s.Item), (Owner: ctx.Owner, Item: item), preferLocal: false);
        }
        catch
        {
            // Never let an exception cross back into BFE's RPC thread.
        }
    }

    private void Dispatch(WfpFilterChange change)
    {
        if (_disposed)
        {
            return;
        }

        try
        {
            _handler(change);
        }
        catch
        {
            // A failing handler must not take down the thread pool; the service logs and
            // re-checks state on its own schedule.
        }
    }

    private sealed record CallbackContext(WfpFilterWatcher Owner, WfpLayer Layer);
}
