using ClaudeGuard.Tray.Models;

namespace ClaudeGuard.Tray.Services;

/// <summary>The status window's text, from the service's report only (testable without WPF).</summary>
public sealed record StatusWindowText(string Service, string State, string Source, string Paths, string Apps, string RuleCheck, string LastCheck, string Reason, string Notes)
{
    public static string StateText(TrayState state) => state switch
    {
        TrayState.Protected => "Verified path: protected apps may connect through it",
        TrayState.LockdownActive => "Blocked: no verified path, protected apps cannot connect",
        TrayState.Connecting => "Checking (protected apps stay blocked until a path is verified)",
        TrayState.Fault => "Fault: protection not verified",
        TrayState.ServiceUnavailable => "Service not running or not reporting",
        _ => "Unknown",
    };

    public static StatusWindowText From(PolledStatus polled)
    {
        var d = polled.Details;
        var apps = d is null ? "Unknown"
            : d.AppsTotal == 0 ? "None registered yet"
            : $"{d.AppsBlocked} of {d.AppsTotal} blocked outside the verified path (WFP query)" + (d.AllAppsBlocked == false ? " - NOT all blocked" : "");
        var notes = d is null ? "-" : string.Join(Environment.NewLine, [.. d.Problems.Select(p => "Problem: " + p), .. d.Notes]);
        return new StatusWindowText(
            polled.ServiceStatus?.ToString() ?? "Not installed / not accessible",
            (polled.State == TrayState.LockdownActive && d?.BlockCause is { Length: > 0 } cause ? TrayIconFactory.BlockedText(cause) + ", protected apps cannot connect" : StateText(polled.State)) + (d?.Generation is { } g ? $" (generation {g})" : ""),
            polled.Live ? "Live, from the service (control pipe)" : polled.ServiceStatus is null ? "-" : "Status file (not live; control pipe not answering)",
            d is null ? "Unknown" : d.Paths.Count == 0 ? "None" : string.Join(Environment.NewLine, d.Paths),
            apps,
            polled.RuleCheck ?? (polled.Live ? "Off" : "Unknown"),
            d?.Utc is { } utc ? utc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss") : "Never",
            polled.Reason ?? "-",
            notes.Length == 0 ? "-" : notes);
    }
}
