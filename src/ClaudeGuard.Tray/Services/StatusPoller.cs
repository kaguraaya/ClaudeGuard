using System.ServiceProcess;
using ClaudeGuard.Interop;
using ClaudeGuard.Models;
using ClaudeGuard.Tray.Models;
using Serilog;

namespace ClaudeGuard.Tray.Services;

public sealed record PolledStatus(TrayState State, StatusSnapshot? Snapshot, ServiceControllerStatus? ServiceStatus);

/// <summary>
/// Computes the Tray's displayed state purely from what the service already reports
/// (status.json) plus Windows's own service status - the Tray never evaluates VPN
/// health itself.
/// </summary>
public static class StatusPoller
{
    private static readonly TimeSpan StaleThreshold = TimeSpan.FromMinutes(2);

    public static PolledStatus Poll()
    {
        ServiceControllerStatus? serviceStatus;
        try
        {
            serviceStatus = ServiceControlHelper.GetStatus();
        }
        catch (Exception ex)
        {
            Log.Error(ex, "Poll: ServiceControlHelper.GetStatus() threw unexpectedly");
            return new PolledStatus(TrayState.ServiceUnavailable, null, null);
        }

        if (serviceStatus is null || serviceStatus != ServiceControllerStatus.Running)
        {
            Log.Debug("Poll: service status is {Status} - reporting ServiceUnavailable", serviceStatus?.ToString() ?? "(not installed)");
            return new PolledStatus(TrayState.ServiceUnavailable, null, serviceStatus);
        }

        StatusSnapshot? snapshot;
        try
        {
            snapshot = StatusSnapshotStore.Load();
        }
        catch (Exception ex)
        {
            Log.Error(ex, "Poll: StatusSnapshotStore.Load() threw unexpectedly - treating as unavailable");
            return new PolledStatus(TrayState.ServiceUnavailable, null, serviceStatus);
        }

        if (snapshot is null)
        {
            // Service is running but has not completed its first evaluation yet
            // (e.g. just started) - transient, not a failure.
            Log.Debug("Poll: service is running but no status snapshot yet - reporting Connecting");
            return new PolledStatus(TrayState.Connecting, null, serviceStatus);
        }

        var age = DateTime.UtcNow - snapshot.LastCheckUtc;
        if (age > StaleThreshold)
        {
            // Service process is running per Windows, but has stopped reporting -
            // treat as unavailable/unknown rather than assuming either healthy or locked down.
            Log.Warning("Poll: status snapshot is stale ({AgeSeconds}s old, threshold {ThresholdSeconds}s) - service running but not updating status.json", age.TotalSeconds, StaleThreshold.TotalSeconds);
            return new PolledStatus(TrayState.ServiceUnavailable, snapshot, serviceStatus);
        }

        var state = snapshot.VpnHealthy ? TrayState.Protected : TrayState.LockdownActive;
        Log.Debug("Poll: snapshot age {AgeSeconds}s, VpnHealthy={VpnHealthy} -> {State}", age.TotalSeconds, snapshot.VpnHealthy, state);
        return new PolledStatus(state, snapshot, serviceStatus);
    }
}
