using ClaudeGuard.Wfp;

namespace ClaudeGuard.Protection;

/// <summary>The enforcement operations the controller needs (WfpEnforcement in production).</summary>
public interface IEnforcement
{
    EnforcementState EnsureLocked(IReadOnlyCollection<string> apps);

    long SetPermits(string group, IReadOnlyCollection<string> apps, IReadOnlyCollection<VerifiedPath> paths);

    EnforcementState QueryState(IReadOnlyCollection<string> apps);
}

public enum ProtectionState
{
    /// <summary>Not started yet.</summary>
    Starting,

    /// <summary>Blocks in force, no permit: protected apps cannot reach the network.</summary>
    Blocked,

    /// <summary>Blocks in force and a verified path is permitted.</summary>
    PathPermitted,

    /// <summary>The lock itself could not be established or verified. Never reported as protected.</summary>
    Fault,

    /// <summary>
    /// Observe mode (an administrator's time-boxed choice): blocks are in place but a dynamic
    /// permit for any destination overrides them. NOT protected; never reported as protected.
    /// </summary>
    Observing,
}

/// <summary>Everything the status file shows; WFP facts are queried, never remembered.</summary>
public sealed record ProtectionStatus(
    DateTime Utc,
    ProtectionState State,
    string Reason,
    long Generation,
    PathEvidence Evidence,
    EnforcementState? Enforcement,
    IReadOnlyList<string> Problems);

/// <summary>
/// The protection state machine (v0.1).
/// <list type="number">
/// <item>Lock first: blocks for every protected app are ensured before anything is verified.</item>
/// <item>Every re-evaluation starts a new generation. A verification result is applied only
/// if no newer generation started meanwhile, so a slow, stale result can never re-grant.</item>
/// <item>If the evidence is unchanged, the existing permit stays (no churn, no cut connections).
/// If it changed or is gone, the permit is revoked at once; a new one is granted only after
/// the evidence stayed identical for the stability window.</item>
/// <item>If revoking or granting fails, the state becomes <see cref="ProtectionState.Fault"/>
/// (the enforcement layer has already revoked every permit by then).</item>
/// </list>
/// All transitions are serialised.
/// </summary>
public sealed class ProtectionController
{
    private readonly IEnforcement _enforcement;
    private readonly IPathVerifier _verifier;
    private readonly Func<IReadOnlyCollection<string>> _apps;
    private readonly TimeSpan _stability;
    private readonly Func<TimeSpan, CancellationToken, Task> _delay;
    private readonly Action<string> _log;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private long _generation;
    private string _grantedFingerprint = string.Empty;
    private IReadOnlyList<VerifiedPath> _grantedPaths = [];

    public ProtectionController(
        IEnforcement enforcement,
        IPathVerifier verifier,
        Func<IReadOnlyCollection<string>> apps,
        TimeSpan stabilityWindow,
        Action<string>? log = null,
        Func<TimeSpan, CancellationToken, Task>? delay = null)
    {
        _enforcement = enforcement;
        _verifier = verifier;
        _apps = apps;
        _stability = stabilityWindow;
        _log = log ?? (_ => { });
        _delay = delay ?? Task.Delay;
        Status = new ProtectionStatus(DateTime.UtcNow, ProtectionState.Starting, "starting", 0, PathEvidence.None("not verified yet"), null, []);
    }

    public ProtectionStatus Status { get; private set; }

    /// <summary>Loopback ports currently permitted as the proxy path (excluded from the loopback guard).</summary>
    public IReadOnlySet<ushort> PermittedProxyPorts =>
        _grantedPaths.OfType<VerifiedPath.LoopbackProxy>().Select(p => p.Port).ToHashSet();

    public event Action<ProtectionStatus>? Changed;

    /// <summary>Lock first, then verify.</summary>
    public async Task StartAsync(CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var state = _enforcement.EnsureLocked(_apps());
            Publish(state.Problems.Count == 0 ? ProtectionState.Blocked : ProtectionState.Fault,
                state.Problems.Count == 0 ? "locked; verifying path" : "lock incomplete", PathEvidence.None("not verified yet"), state);
        }
        finally
        {
            _gate.Release();
        }

        await ReevaluateAsync("startup", cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Re-verifies after an event. Safe to call from any thread, as often as events arrive;
    /// a newer call supersedes an older one that is still waiting.
    /// </summary>
    public async Task ReevaluateAsync(string reason, CancellationToken cancellationToken)
    {
        var generation = Interlocked.Increment(ref _generation);
        var first = Fresh(await _verifier.VerifyAsync(cancellationToken).ConfigureAwait(false));

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (generation != Interlocked.Read(ref _generation))
            {
                return; // superseded
            }

            if (first.HasPath && first.Fingerprint == _grantedFingerprint && Status.State is ProtectionState.PathPermitted or ProtectionState.Observing)
            {
                Publish(ProtectionState.PathPermitted, $"path unchanged ({reason})", first, Query());
                return;
            }

            if (_grantedPaths.Count > 0 && !Revoke(reason, first))
            {
                return;
            }

            if (!first.HasPath)
            {
                Publish(ProtectionState.Blocked, $"no verified path ({reason})", first, Query());
                return;
            }

            Publish(ProtectionState.Blocked, $"path found, waiting {_stability.TotalMilliseconds:0} ms for it to stay stable ({reason})", first, Query());
        }
        finally
        {
            _gate.Release();
        }

        await _delay(_stability, cancellationToken).ConfigureAwait(false);
        var second = Fresh(await _verifier.VerifyAsync(cancellationToken).ConfigureAwait(false));

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (generation != Interlocked.Read(ref _generation))
            {
                return; // something happened while waiting; the newer evaluation decides
            }

            if (!second.HasPath || second.Fingerprint != first.Fingerprint)
            {
                Publish(ProtectionState.Blocked, $"path changed during stability window ({reason})", second, Query());
                return;
            }

            var lockState = _enforcement.QueryState(_apps());
            if (!lockState.AllAppsBlocked)
            {
                Publish(ProtectionState.Fault, "lock not intact; refusing to grant a permit", second, lockState);
                return;
            }

            try
            {
                _enforcement.SetPermits(WfpEnforcement.ProxyGroup, _apps(), second.Paths);
            }
            catch (Exception ex)
            {
                _grantedPaths = [];
                _grantedFingerprint = string.Empty;
                Publish(ProtectionState.Fault, $"granting the permit failed, all permits revoked: {ex.Message}", second, Query());
                return;
            }

            _grantedPaths = second.Paths;
            _grantedFingerprint = second.Fingerprint;
            _log($"Permit granted (generation {generation}): {second.Fingerprint}");
            Publish(ProtectionState.PathPermitted, $"verified path permitted ({reason})", second, Query());
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Re-ensures the lock after a filter change and refreshes the queried status.</summary>
    public async Task RepairLockAsync(string reason, CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var state = _enforcement.EnsureLocked(_apps());
            // Publish turns this into Fault if the lock is still not intact.
            var newState = _grantedPaths.Count > 0 ? ProtectionState.PathPermitted : ProtectionState.Blocked;
            Publish(newState, state.Problems.Count == 0 ? Status.Reason : $"lock checked after {reason}: {state.Problems.Count} problem(s)", Status.Evidence, state);
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>
    /// The protected set changed (Claude discovery): lock first - new apps get their Blocks -
    /// then extend the current permit to the new set. If the lock is not intact, every permit
    /// is revoked instead.
    /// </summary>
    public async Task AppsChangedAsync(string reason, CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var state = _enforcement.EnsureLocked(_apps());
            if (_grantedPaths.Count == 0)
            {
                Publish(ProtectionState.Blocked, $"protected apps changed ({reason})", Status.Evidence, state);
                return;
            }

            if (!state.AllAppsBlocked)
            {
                Revoke($"lock not intact after {reason}", Status.Evidence);
                Publish(ProtectionState.Fault, "lock not intact after the protected apps changed; permits revoked", Status.Evidence, Query());
                return;
            }

            try
            {
                _enforcement.SetPermits(WfpEnforcement.ProxyGroup, _apps(), _grantedPaths);
            }
            catch (Exception ex)
            {
                _grantedPaths = [];
                _grantedFingerprint = string.Empty;
                Publish(ProtectionState.Fault, $"extending the permit failed, all permits revoked: {ex.Message}", Status.Evidence, Query());
                return;
            }

            Publish(ProtectionState.PathPermitted, $"protected apps changed ({reason}); permit extended", Status.Evidence, Query());
        }
        finally
        {
            _gate.Release();
        }
    }

    private bool Revoke(string reason, PathEvidence evidence)
    {
        try
        {
            _enforcement.SetPermits(WfpEnforcement.ProxyGroup, _apps(), []);
            _log($"Permit revoked ({reason}): evidence changed from '{_grantedFingerprint}' to '{evidence.Fingerprint}'");
            _grantedPaths = [];
            _grantedFingerprint = string.Empty;
            return true;
        }
        catch (Exception ex)
        {
            _grantedPaths = [];
            _grantedFingerprint = string.Empty;
            Publish(ProtectionState.Fault, $"revoking the permit failed, all permits revoked: {ex.Message}", evidence, Query());
            return false;
        }
    }

    /// <summary>Evidence that expired before it could be applied (a slow verification) never grants.</summary>
    private static PathEvidence Fresh(PathEvidence evidence) =>
        evidence.ExpiresUtc is { } e && e <= DateTime.UtcNow && evidence.HasPath
            ? new PathEvidence([], string.Empty, evidence.Source, [.. evidence.Notes, "evidence expired before it could be applied"]) { ExpiresUtc = evidence.ExpiresUtc }
            : evidence;

    private EnforcementState? Query()
    {
        try
        {
            return _enforcement.QueryState(_apps());
        }
        catch (Exception ex)
        {
            _log($"Querying the enforcement state failed: {ex.Message}");
            return null;
        }
    }

    private void Publish(ProtectionState state, string reason, PathEvidence evidence, EnforcementState? enforcement)
    {
        var problems = enforcement?.Problems ?? ["enforcement state could not be queried"];
        if (enforcement is null || !enforcement.AllAppsBlocked)
        {
            state = ProtectionState.Fault;
        }
        else if (state == ProtectionState.PathPermitted && evidence.Paths.Any(p => p is VerifiedPath.Unrestricted))
        {
            state = ProtectionState.Observing; // truthful: a permit for any destination is not protection
        }

        Status = new ProtectionStatus(DateTime.UtcNow, state, reason, Interlocked.Read(ref _generation), evidence, enforcement, problems);
        Changed?.Invoke(Status);
    }
}
