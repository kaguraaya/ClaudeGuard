using System.ServiceProcess;
using ClaudeGuard.Interop;
using ClaudeGuard.Models;
using ClaudeGuard.Tray.Models;
using Serilog;

namespace ClaudeGuard.Tray.Services;

/// <param name="Live">True when the state came from the service's control pipe (authenticated), false for the status file.</param>
public sealed record PolledStatus(TrayState State, StatusSnapshot? Snapshot, ServiceControllerStatus? ServiceStatus, string? RuleCheck = null, string? Reason = null, bool Live = false, ProtectionDetails? Details = null, ClaudeGuard.Protection.SettingsDraft? Settings = null);

/// <summary>
/// Computes the Tray's displayed state purely from what the service reports (control pipe,
/// or its status file when no pipe answers) plus Windows's own service status: the tray
/// never evaluates protection itself.
/// </summary>
public static class StatusPoller
{
    /// <summary>
    /// Asks the running service over its control pipe, which the client only uses after
    /// checking that the pipe is served by the service itself. Falls back to the status
    /// file only when no pipe answers (a service without one); a pipe served by anything
    /// else shows a fault and is never replaced by the file.
    /// </summary>
    public static async Task<PolledStatus> PollAsync()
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

        if (serviceStatus != ServiceControllerStatus.Running)
        {
            return new PolledStatus(TrayState.ServiceUnavailable, null, serviceStatus);
        }

        try
        {
            var response = await Control.ControlClient.SendAsync(
                new System.Text.Json.Nodes.JsonObject { ["op"] = Control.ControlProtocol.Status },
                timeout: TimeSpan.FromSeconds(2)).ConfigureAwait(false);
            var view = ControlStatusMapper.Map(response);
            return new PolledStatus(view.State, view.Snapshot, serviceStatus, view.RuleCheck, view.Reason, Live: true, view.Details, view.Settings);
        }
        catch (Control.ControlException ex) when (ex.Kind == Control.ControlFailure.Unreachable)
        {
            Log.Debug("Poll: control pipe not answering ({Message}); reading the status file", ex.Message);
            return Poll() with { Reason = "status file (no control pipe)" };
        }
        catch (Control.ControlException ex)
        {
            Log.Warning("Poll: control pipe not usable: {Message}", ex.Message);
            return new PolledStatus(TrayState.Fault, null, serviceStatus, null, ex.Message);
        }
    }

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

        // The service's own status document (the same one the control pipe serves).
        try
        {
            var path = ClaudeGuard.Protection.ProtectionFiles.StatusPath;
            if (!File.Exists(path))
            {
                return new PolledStatus(TrayState.Connecting, null, serviceStatus, Reason: "first check in progress");
            }

            var view = ControlStatusMapper.MapStatusFile(File.ReadAllText(path), DateTime.UtcNow);
            return new PolledStatus(view.State, view.Snapshot, serviceStatus, view.RuleCheck, view.Reason, Live: false, view.Details, view.Settings);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Log.Warning(ex, "Poll: status file not readable");
            return new PolledStatus(TrayState.Fault, null, serviceStatus, Reason: "status file not readable");
        }
    }
}
