namespace ClaudeGuard.Wfp.Loopback;

/// <summary>
/// Keeps the <see cref="Group"/> permits (protected apps → local services) in line with
/// <see cref="LoopbackPolicy"/> (D-020).
/// <list type="bullet">
/// <item>Ports nobody has checked stay blocked: the app's Block filter covers loopback too,
/// and a port is permitted only after its listeners were read and classified.</item>
/// <item>Each permitted port is tied to the processes seen listening on it. When any of
/// them exits, the guard re-checks at once (event-driven, no polling), so a port cannot be
/// taken over after its owner exits while the old permit stands. Revoking a permit makes
/// WFP re-authorise existing connections, which cuts them (measured in M1).</item>
/// <item>The listener table itself has no change notification, so it is also re-read every
/// <see cref="LoopbackOptions.RefreshInterval"/>. That interval bounds how long a new local
/// port waits before it is usable, and how long a socket that a still-running process
/// closes and another opens on the same port goes unnoticed.</item>
/// </list>
/// If reading the table fails, the whole group is revoked (fail closed).
/// </summary>
public sealed class LoopbackGuard : IDisposable
{
    public const string Group = "loopback";

    private readonly WfpEnforcement _enforcement;
    private readonly Func<IReadOnlyCollection<string>> _protectedApps;
    private readonly Func<IReadOnlySet<ushort>> _excludedPorts;
    private readonly Func<IReadOnlyList<ListenerInfo>> _readListeners;
    private readonly Func<IReadOnlySet<ushort>> _readPortProxy;
    private readonly Action<string> _log;
    private readonly SemaphoreSlim _refreshGate = new(1, 1);
    private readonly Dictionary<(int Pid, DateTime? Start), (ProcessExitHandle Handle, RegisteredWaitHandle Wait)> _exitWatches = [];
    private readonly System.Collections.Concurrent.ConcurrentDictionary<(int Pid, DateTime? Start), byte> _exited = new();
    private readonly CancellationTokenSource _stop = new();
    private readonly SemaphoreSlim _optionsChanged = new(0, 1);
    private LoopbackOptions _options;
    private Task? _loop;
    private int _pendingImmediate;
    private volatile bool _disposed;

    public LoopbackGuard(
        WfpEnforcement enforcement,
        LoopbackOptions options,
        Func<IReadOnlyCollection<string>> protectedApps,
        Func<IReadOnlySet<ushort>> excludedPorts,
        Action<string>? log = null,
        Func<IReadOnlyList<ListenerInfo>>? readListeners = null,
        Func<IReadOnlySet<ushort>>? readPortProxy = null)
    {
        _enforcement = enforcement;
        _options = options;
        _protectedApps = protectedApps;
        _excludedPorts = excludedPorts;
        _log = log ?? (_ => { });
        _readListeners = readListeners ?? ListenerTable.Read;
        _readPortProxy = readPortProxy ?? ListenerTable.PortProxyPorts;
    }

    /// <summary>The decisions of the last refresh (for status and the tray).</summary>
    public IReadOnlyList<PortDecision> Decisions { get; private set; } = [];

    /// <summary>When the last refresh finished, and whether it succeeded.</summary>
    public (DateTime Utc, bool Ok, string? Error) LastRefresh { get; private set; }

    /// <summary>Raised after every refresh (thread-pool thread).</summary>
    public event Action<IReadOnlyList<PortDecision>>? Refreshed;

    public LoopbackOptions Options => _options;

    /// <summary>Runs one refresh now, then keeps refreshing on the interval.</summary>
    public void Start()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        Refresh();
        _loop ??= Task.Run(LoopAsync);
    }

    /// <summary>Applies new settings and re-checks immediately.</summary>
    public void UpdateOptions(LoopbackOptions options)
    {
        _options = options;
        Refresh();
        if (_optionsChanged.CurrentCount == 0)
        {
            try
            {
                _optionsChanged.Release();
            }
            catch (SemaphoreFullException)
            {
            }
        }
    }

    /// <summary>Reads listeners, decides, applies the difference. Thread-safe; serialised.</summary>
    public void Refresh()
    {
        if (_disposed)
        {
            return;
        }

        _refreshGate.Wait();
        try
        {
            if (_disposed)
            {
                return;
            }

            if (_options.NothingToCheck)
            {
                _enforcement.SetPermits(Group, [], []);
                ClearWatches();
                Decisions = [];
                LastRefresh = (DateTime.UtcNow, true, null);
                Refreshed?.Invoke(Decisions);
                return;
            }

            IReadOnlyList<PortDecision> decisions;
            try
            {
                // The table can still list a socket of a process that has just exited. Such a
                // listener is dead or about to be replaced: never permit on its account.
                var listeners = _readListeners();
                var live = listeners.Where(l => !_exited.ContainsKey((l.Pid, l.StartTimeUtc))).ToList();
                foreach (var key in _exited.Keys.Where(k => !listeners.Any(l => (l.Pid, l.StartTimeUtc) == k)))
                {
                    _exited.TryRemove(key, out _);
                }

                decisions = LoopbackPolicy.Decide(live, _options, _excludedPorts(), _readPortProxy());
            }
            catch (Exception ex)
            {
                _enforcement.SetPermits(Group, [], []);
                ClearWatches();
                Decisions = [];
                LastRefresh = (DateTime.UtcNow, false, ex.Message);
                _log($"Loopback: listener table unavailable, all local-service permits revoked: {ex.Message}");
                Refreshed?.Invoke(Decisions);
                return;
            }

            var permitted = decisions.Where(d => d.Verdict == PortVerdict.Permit).ToList();
            var before = _enforcement.PermittedPaths(Group).OfType<VerifiedPath.LoopbackService>().Select(p => p.Port).ToHashSet();
            _enforcement.SetPermits(Group, _protectedApps(), [.. permitted.Select(d => (VerifiedPath)new VerifiedPath.LoopbackService(d.Port))]);
            WatchOwners(permitted);

            var after = permitted.Select(d => d.Port).ToHashSet();
            foreach (var d in permitted.Where(d => !before.Contains(d.Port)))
            {
                _log($"Loopback: permit port {d.Port} ({d.Reason})");
            }

            foreach (var port in before.Where(p => !after.Contains(p)))
            {
                var why = decisions.FirstOrDefault(d => d.Port == port)?.Reason ?? "no longer listening";
                _log($"Loopback: revoke port {port} ({why})");
            }

            Decisions = decisions;
            LastRefresh = (DateTime.UtcNow, true, null);
            Refreshed?.Invoke(decisions);
        }
        finally
        {
            _refreshGate.Release();
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _stop.Cancel();
        try
        {
            _loop?.Wait(TimeSpan.FromSeconds(5));
        }
        catch (AggregateException)
        {
        }

        _refreshGate.Wait();
        try
        {
            ClearWatches();
        }
        finally
        {
            _refreshGate.Release();
        }

        _stop.Dispose();
        _optionsChanged.Dispose();
    }

    private async Task LoopAsync()
    {
        while (!_stop.IsCancellationRequested)
        {
            try
            {
                if (_options.NothingToCheck)
                {
                    // Nothing can be permitted: sleep until the settings change.
                    await _optionsChanged.WaitAsync(_stop.Token).ConfigureAwait(false);
                    continue;
                }

                await Task.Delay(_options.EffectiveRefreshInterval, _stop.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }

            try
            {
                Refresh();
            }
            catch (Exception ex)
            {
                _log($"Loopback: refresh failed: {ex.Message}");
            }
        }
    }

    private void WatchOwners(IEnumerable<PortDecision> permitted)
    {
        var wanted = permitted.SelectMany(d => d.Listeners).Where(l => l.Pid > 4)
            .Select(l => (l.Pid, Start: l.StartTimeUtc)).ToHashSet();
        foreach (var stale in _exitWatches.Keys.Where(k => !wanted.Contains(k) || _exited.ContainsKey(k)).ToList())
        {
            Unwatch(stale);
        }

        foreach (var owner in wanted.Where(w => !_exitWatches.ContainsKey(w)))
        {
            var handle = ListenerTable.OpenExitHandle(owner.Pid, owner.Start);
            if (handle is null)
            {
                // Gone already (or reused PID): re-check right away rather than trust it.
                ScheduleImmediate();
                continue;
            }

            var wait = ThreadPool.RegisterWaitForSingleObject(handle, static (state, _) => ((ExitState)state!).Fire(), new ExitState(this, owner), Timeout.Infinite, executeOnlyOnce: true);
            _exitWatches[owner] = (handle, wait);
        }
    }

    private void OnOwnerExited((int Pid, DateTime? Start) owner)
    {
        _exited[owner] = 0;
        ScheduleImmediate();
    }

    private void ScheduleImmediate()
    {
        // Coalesce bursts (an IDE exiting closes many ports) into one extra refresh.
        if (_disposed || Interlocked.Exchange(ref _pendingImmediate, 1) == 1)
        {
            return;
        }

        ThreadPool.UnsafeQueueUserWorkItem(static g =>
        {
            Interlocked.Exchange(ref g._pendingImmediate, 0);
            try
            {
                g.Refresh();
            }
            catch (Exception ex)
            {
                g._log($"Loopback: refresh after process exit failed: {ex.Message}");
            }
        }, this, preferLocal: false);
    }

    private void Unwatch((int, DateTime?) key)
    {
        var (handle, wait) = _exitWatches[key];
        wait.Unregister(null);
        handle.Dispose();
        _exitWatches.Remove(key);
    }

    private sealed record ExitState(LoopbackGuard Guard, (int Pid, DateTime? Start) Owner)
    {
        public void Fire() => Guard.OnOwnerExited(Owner);
    }

    private void ClearWatches()
    {
        foreach (var key in _exitWatches.Keys.ToList())
        {
            Unwatch(key);
        }
    }
}
