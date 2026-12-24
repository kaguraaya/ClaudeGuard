using System.Diagnostics;
using System.ServiceProcess;
using System.Windows;
using System.Windows.Forms;
using System.Windows.Threading;
using ClaudeGuard.Interop;
using ClaudeGuard.Models;
using ClaudeGuard.Tray.Models;
using ClaudeGuard.Tray.Services;
using ClaudeGuard.Tray.Windows;
using Serilog;
using Serilog.Events;

namespace ClaudeGuard.Tray;

/// <summary>
/// Hosts the tray icon for the process lifetime. This class - and the Tray project as
/// a whole - contains NO protection logic: every action either (a) reads status the
/// service already published (status.json, Windows's own service status), (b)
/// launches ClaudeGuard.exe as a child process with a recovery/diagnostic CLI
/// flag, or (c) performs plain process/service management (restart Claude, restart
/// the service) that makes no security decision of its own.
///
/// Logging: writes its own rolling log to
/// %ProgramData%\ClaudeGuard\logs\tray-&lt;date&gt;.log (separate from the
/// service's guardian-*.log). Every menu action and background operation logs its
/// start/result, and three global exception hooks (DispatcherUnhandledException,
/// WinForms Application.ThreadException, AppDomain.UnhandledException,
/// TaskScheduler.UnobservedTaskException) are wired up specifically because most of
/// this app's actions are effectively "async void" event handlers - without these,
/// an exception inside one of them either silently vanishes (the button visibly does
/// nothing) or kills the whole tray process with no trace of why.
/// </summary>
public partial class App : System.Windows.Application
{
    private NotifyIcon? _notifyIcon;
    private DispatcherTimer? _statusTimer;
    private TrayState _lastState = TrayState.ServiceUnavailable;
    private ServiceControllerStatus? _lastServiceStatus;
    private bool _operationInProgress;
    private StatusWindow? _statusWindow;

    protected override void OnStartup(StartupEventArgs e)
    {
        InitializeLogging();

        Log.Information("=== ClaudeGuard.Tray starting (PID {Pid}) ===", Environment.ProcessId);

        AttachGlobalExceptionHandlers();

        base.OnStartup(e);

        try
        {
            if (SafeModeDetector.IsSafeMode())
            {
                Log.Warning("Windows Safe Mode detected at startup");
                System.Windows.MessageBox.Show(
                    "Windows has started in Safe Mode. ClaudeGuard's protection cannot reliably operate in Safe Mode " +
                    "(most network drivers and services are unavailable), so it will not attempt to engage protection here.\n\n" +
                    "Use 'Emergency Restore' from the tray icon's menu if you need to undo any previously-applied DNS/firewall/IPv6 changes.",
                    "ClaudeGuard - Safe Mode Detected",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);
            }

            _notifyIcon = new NotifyIcon
            {
                Visible = true,
                Icon = TrayIconFactory.CreateStatusIcon(TrayState.ServiceUnavailable),
                Text = TrayIconFactory.Tooltip(TrayState.ServiceUnavailable),
                ContextMenuStrip = BuildContextMenu()
            };
            _notifyIcon.DoubleClick += (_, _) => SafeInvoke("DoubleClick(OpenStatus)", OpenStatusWindow);
            _notifyIcon.BalloonTipClicked += (_, _) => SafeInvoke("BalloonTipClicked(OpenStatus)", OpenStatusWindow);

            // Every 5 s: one control-pipe request (the service builds the status only when asked).
            _statusTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(5) };
            _statusTimer.Tick += (_, _) => RefreshStatus();
            _statusTimer.Start();

            RefreshStatus();

            Log.Information("Tray icon initialized and status polling started");
        }
        catch (Exception ex)
        {
            Log.Fatal(ex, "Failed to initialize the Tray application");
            System.Windows.MessageBox.Show(
                $"ClaudeGuard Tray failed to start:\n\n{ex.Message}\n\nSee the tray log for details.",
                "ClaudeGuard - Startup Error", MessageBoxButton.OK, MessageBoxImage.Error);
            throw;
        }
    }

    private static void InitializeLogging()
    {
        var logDir = GuardianPaths.LogsDir;
        Directory.CreateDirectory(logDir);

        Log.Logger = new LoggerConfiguration()
            .MinimumLevel.Debug()
            .Enrich.FromLogContext()
            .WriteTo.File(
                System.IO.Path.Combine(logDir, "tray-.log"),
                rollingInterval: RollingInterval.Day,
                retainedFileCountLimit: 30,
                restrictedToMinimumLevel: LogEventLevel.Debug)
            .CreateLogger();
    }

    private void AttachGlobalExceptionHandlers()
    {
        // WPF UI-thread exceptions (covers the NotifyIcon/ContextMenuStrip handlers
        // too - they run on the same Dispatcher-pumped message loop in this
        // WPF-hosts-WinForms-tray-icon setup).
        DispatcherUnhandledException += (_, e) =>
        {
            Log.Error(e.Exception, "Unhandled exception on the UI dispatcher thread");
            System.Windows.MessageBox.Show(
                $"An unexpected error occurred:\n\n{e.Exception.Message}\n\nSee the tray log for details. The app will keep running.",
                "ClaudeGuard - Error", MessageBoxButton.OK, MessageBoxImage.Error);
            e.Handled = true; // keep the tray alive instead of the whole process dying
        };

        // Belt-and-suspenders: WinForms' own thread-exception path, in case any
        // NotifyIcon/ContextMenuStrip callback is ever dispatched through it instead.
        System.Windows.Forms.Application.ThreadException += (_, e) =>
        {
            Log.Error(e.Exception, "Unhandled exception on the WinForms message loop");
        };

        // Non-UI-thread fatal exceptions (e.g. inside Task.Run) - cannot be
        // suppressed, but at least gets logged before the process goes down.
        AppDomain.CurrentDomain.UnhandledException += (_, e) =>
        {
            Log.Fatal(e.ExceptionObject as Exception, "Unhandled exception on a background thread (IsTerminating={IsTerminating})", e.IsTerminating);
            Log.CloseAndFlush();
        };

        // A faulted Task that nobody awaited/observed (classic "fire-and-forget"
        // async call whose failure would otherwise vanish silently).
        TaskScheduler.UnobservedTaskException += (_, e) =>
        {
            Log.Error(e.Exception, "Unobserved task exception");
            e.SetObserved();
        };
    }

    /// <summary>
    /// Every menu/tray event handler is routed through this so a thrown exception is
    /// always logged with which action triggered it, even though DispatcherUnhandledException
    /// would also eventually catch it - this gives an immediate, clearly-labeled log
    /// line instead of having to infer which button was clicked from a bare stack trace.
    /// </summary>
    private static void SafeInvoke(string actionName, Action action)
    {
        try
        {
            Log.Information("Action: {Action}", actionName);
            action();
        }
        catch (Exception ex)
        {
            Log.Error(ex, "Action {Action} failed", actionName);
            System.Windows.MessageBox.Show(
                $"'{actionName}' failed:\n\n{ex.Message}\n\nSee the tray log for details.",
                "ClaudeGuard - Error", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private static async Task SafeInvokeAsync(string actionName, Func<Task> action)
    {
        try
        {
            Log.Information("Action: {Action}", actionName);
            await action();
            Log.Information("Action {Action} completed", actionName);
        }
        catch (Exception ex)
        {
            Log.Error(ex, "Action {Action} failed", actionName);
            System.Windows.MessageBox.Show(
                $"'{actionName}' failed:\n\n{ex.Message}\n\nSee the tray log for details.",
                "ClaudeGuard - Error", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private ContextMenuStrip BuildContextMenu()
    {
        var menu = new ContextMenuStrip();

        // v0.3: status and the optional rule check, through the service's control pipe.
        var stateLine = new ToolStripMenuItem("Status: ...") { Enabled = false };
        menu.Items.Add(stateLine);
        menu.Items.Add("Check now", null, async (_, _) => await SafeInvokeAsync("Check now", DoCheckNowAsync));
        var ruleCheck = new ToolStripMenuItem("Rule check (optional)");
        var ruleItems = new Dictionary<string, ToolStripMenuItem>(StringComparer.OrdinalIgnoreCase)
        {
            ["Off"] = new ToolStripMenuItem("Off (default)", null, async (_, _) => await SafeInvokeAsync("Rule check off", () => SetRuleCheckAsync("off"))),
            ["Warn"] = new ToolStripMenuItem("Warn: report DIRECT connections", null, async (_, _) => await SafeInvokeAsync("Rule check warn", () => SetRuleCheckAsync("warn"))),
            ["Block"] = new ToolStripMenuItem("Block: no permit while Claude goes DIRECT", null, async (_, _) => await SafeInvokeAsync("Rule check block", () => SetRuleCheckAsync("block"))),
        };
        ruleCheck.DropDownItems.AddRange([.. ruleItems.Values]);
        ruleCheck.DropDownItems.Add(new ToolStripSeparator());
        ruleCheck.DropDownItems.Add("Lift a rule-check block now", null, async (_, _) => await SafeInvokeAsync("Rule check retry", () => SetRuleCheckAsync("retry")));
        menu.Items.Add(ruleCheck);
        menu.Opening += (_, _) =>
        {
            var p = _lastPolled;
            stateLine.Text = p is null ? "Status: unknown" : $"Status: {TrayIconFactory.Tooltip(p.State).Split('\n').Last().Replace("Status: ", "")}{(p.Live ? "" : " (not live)")}";
            foreach (var (mode, item) in ruleItems)
            {
                item.Checked = string.Equals(p?.RuleCheck ?? "Off", mode, StringComparison.OrdinalIgnoreCase);
            }

            ruleCheck.Enabled = p?.Live == true;
        };
        menu.Items.Add(new ToolStripSeparator());

        menu.Items.Add("Open Status", null, (_, _) => SafeInvoke("Open Status", OpenStatusWindow));
        menu.Items.Add("Open Service Logs", null, (_, _) => SafeInvoke("Open Service Logs", OpenServiceLogs));
        menu.Items.Add("Open Tray Logs", null, (_, _) => SafeInvoke("Open Tray Logs", OpenTrayLogs));
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Restart Claude", null, (_, _) => SafeInvoke("Restart Claude", DoRestartClaude));
        menu.Items.Add("Restart Service", null, async (_, _) => await SafeInvokeAsync("Restart Service", DoRestartServiceAsync));
        menu.Items.Add("Reapply Protection", null, async (_, _) => await SafeInvokeAsync("Reapply Protection", DoReapplyProtectionAsync));
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Close Claude && Disable Protection", null, async (_, _) => await SafeInvokeAsync("Close Claude & Disable Protection", DoDisableProtectionAsync));
        menu.Items.Add("Enable Protection && Launch Claude", null, async (_, _) => await SafeInvokeAsync("Enable Protection & Launch Claude", DoEnableProtectionAsync));
        menu.Items.Add(new ToolStripSeparator());
        // Inherited windows (v0.1 legacy backend): kept, grouped; most settings there do not
        // affect the WFP backend. Removing them is a separate decision.
        var inherited = new ToolStripMenuItem("Inherited tools");
        inherited.DropDownItems.Add("Select VPN Adapter...", null, (_, _) => SafeInvoke("Select VPN Adapter", () => OpenWindow("AdapterSelectorWindow", () => new AdapterSelectorWindow())));
        inherited.DropDownItems.Add("Run Diagnostics", null, (_, _) => SafeInvoke("Run Diagnostics", () => OpenWindow("DiagnosticsWindow", () => new DiagnosticsWindow())));
        inherited.DropDownItems.Add("Open Configuration", null, (_, _) => SafeInvoke("Open Configuration", () => OpenWindow("ConfigWindow", () => new ConfigWindow())));
        inherited.DropDownItems.Add("Claude Security Policy...", null, (_, _) => SafeInvoke("Claude Security Policy", () => OpenWindow("PolicyWindow", () => new PolicyWindow())));
        inherited.DropDownItems.Add("Backups...", null, (_, _) => SafeInvoke("Backups", () => OpenWindow("BackupsWindow", () => new BackupsWindow())));
        menu.Items.Add(inherited);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Emergency Restore", null, async (_, _) => await SafeInvokeAsync("Emergency Restore", DoEmergencyRestoreAsync));
        menu.Items.Add("Panic Reset", null, async (_, _) => await SafeInvokeAsync("Panic Reset", DoPanicResetAsync));
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("About", null, (_, _) => SafeInvoke("About", () => OpenWindow("AboutWindow", () => new AboutWindow())));
        menu.Items.Add("Exit", null, (_, _) => SafeInvoke("Exit", ExitApplication));

        return menu;
    }

    private PolledStatus? _lastPolled;
    private bool _refreshing;

    /// <summary>Starts a refresh unless one is running (the pipe request is asynchronous; the UI never waits on it).</summary>
    private void RefreshStatus()
    {
        if (_refreshing)
        {
            return;
        }

        _refreshing = true;
        _ = RefreshStatusAsync();
    }

    private async Task RefreshStatusAsync()
    {
        try
        {
            var polled = await StatusPoller.PollAsync();
            _lastPolled = polled;
            Apply(polled);
        }
        catch (Exception ex)
        {
            Log.Error(ex, "Status refresh failed");
        }
        finally
        {
            _refreshing = false;
        }
    }

    private async Task DoCheckNowAsync()
    {
        try
        {
            var response = await Control.ControlClient.SendAsync(new System.Text.Json.Nodes.JsonObject { ["op"] = Control.ControlProtocol.Recheck });
            Log.Information("Check now: {Response}", response.ToJsonString());
        }
        catch (Control.ControlException ex)
        {
            ShowBalloon("Check now", $"Not available: {ex.Message}", ToolTipIcon.Warning);
            return;
        }

        await Task.Delay(1500);
        RefreshStatus();
    }

    /// <summary>
    /// Changes the optional rule check through the elevated CLI (UAC). Turning it on shows
    /// the same risk notice as the CLI first; nothing changes unless the user agrees and
    /// Windows grants elevation.
    /// </summary>
    private async Task SetRuleCheckAsync(string verb)
    {
        if (verb is "warn" or "block")
        {
            var answer = System.Windows.MessageBox.Show(
                ClaudeGuard.Protection.RuleCheckCli.RiskNotice + "\n\n开启 " + verb + " 模式？需要管理员确认。\nTurn on " + verb + "? Administrator approval follows.",
                "ClaudeGuard - Rule check",
                MessageBoxButton.YesNo,
                MessageBoxImage.Warning,
                MessageBoxResult.No);
            if (answer != MessageBoxResult.Yes)
            {
                Log.Information("Rule check {Verb}: the user declined after reading the risk notice", verb);
                return;
            }
        }

        var result = await GuardianCliInvoker.RunElevatedAsync($"--rule-check {verb} --yes", TimeSpan.FromSeconds(60));
        if (!result.Launched)
        {
            ShowBalloon("Rule check", "Not changed (administrator approval was not given).", ToolTipIcon.Info);
            return;
        }

        ShowBalloon("Rule check", result.ExitCode == 0
            ? (verb == "retry" ? "Block lifted for the next check." : $"Rule check set to {verb}.")
            : $"Not changed (exit code {result.ExitCode}).", result.ExitCode == 0 ? ToolTipIcon.Info : ToolTipIcon.Warning);
        await Task.Delay(1500);
        RefreshStatus();
    }

    private void ShowBalloon(string title, string text, ToolTipIcon icon)
    {
        _notifyIcon?.ShowBalloonTip(5000, $"ClaudeGuard - {title}", text, icon);
    }

    private void Apply(PolledStatus polled)
    {

        if (!_operationInProgress &&
            _lastServiceStatus == ServiceControllerStatus.Running &&
            polled.ServiceStatus is not null && polled.ServiceStatus != ServiceControllerStatus.Running)
        {
            Log.Warning("Service transitioned from Running to {Status} unexpectedly", polled.ServiceStatus);
            NotifyServiceStoppedUnexpectedly();
        }

        _lastServiceStatus = polled.ServiceStatus;

        if (polled.State != _lastState)
        {
            Log.Information("Tray state changed: {Previous} -> {Current} (service status: {ServiceStatus})", _lastState, polled.State, polled.ServiceStatus);

            // Only announce a genuine healthy -> unhealthy drop (not the initial
            // fail-closed startup sequence, which starts at Connecting), so the user
            // is told the moment the VPN goes away that everything is blocked until it
            // reconnects - the message the kill switch relies on when Claude is left
            // running in block-only mode (Claude:KillProcessOnBreach=false).
            if (polled.State == TrayState.LockdownActive && _lastState == TrayState.Protected)
            {
                NotifyVpnDisconnected();
            }

            _lastState = polled.State;
        }

        var extra = polled.Live
            ? polled.Reason
            : polled.Snapshot is not null
                ? $"VPN: {(polled.Snapshot.VpnHealthy ? "Healthy" : "Unhealthy")} | Claude: {(polled.Snapshot.ClaudeRunning ? "Running" : "Not running")}"
                : polled.Reason;

        if (_notifyIcon is not null)
        {
            var oldIcon = _notifyIcon.Icon;
            _notifyIcon.Icon = TrayIconFactory.CreateStatusIcon(polled.State);
            oldIcon?.Dispose();
            _notifyIcon.Text = TrayIconFactory.Tooltip(polled.State, extra);
        }

        _statusWindow?.UpdateFromPoll(polled);
    }

    private void NotifyServiceStoppedUnexpectedly()
    {
        _notifyIcon?.ShowBalloonTip(
            10000,
            "ClaudeGuard",
            "The service stopped unexpectedly. Click here, or use the tray menu, to Restart Service or run Emergency Restore.",
            ToolTipIcon.Warning);
    }

    private void NotifyVpnDisconnected()
    {
        _notifyIcon?.ShowBalloonTip(
            10000,
            "ClaudeGuard",
            "VPN disconnected - all network traffic is blocked until the VPN reconnects.",
            ToolTipIcon.Warning);
    }

    private void OpenStatusWindow()
    {
        if (_statusWindow is null || !_statusWindow.IsLoaded)
        {
            _statusWindow = new StatusWindow();
            _statusWindow.Closed += (_, _) => _statusWindow = null;
            _statusWindow.Show();
        }
        else
        {
            _statusWindow.Activate();
        }
    }

    private static void OpenWindow(string windowName, Func<Window> factory)
    {
        Log.Debug("Opening window {WindowName}", windowName);
        var window = factory();
        window.Show();
        window.Activate();
    }

    private static void OpenServiceLogs()
    {
        OpenLogFileOrFolder(GuardianPaths.TodaysLogFile, "service");
    }

    private static void OpenTrayLogs()
    {
        Log.CloseAndFlush(); // release the file lock so the viewer can open it cleanly
        try
        {
            OpenLogFileOrFolder(GuardianPaths.TodaysTrayLogFile, "tray");
        }
        finally
        {
            InitializeLogging(); // resume logging for the rest of this session
            Log.Information("Resumed logging after opening the tray log file for viewing");
        }
    }

    private static void OpenLogFileOrFolder(string filePath, string kind)
    {
        if (File.Exists(filePath))
        {
            Process.Start(new ProcessStartInfo(filePath) { UseShellExecute = true });
        }
        else if (Directory.Exists(GuardianPaths.LogsDir))
        {
            Process.Start(new ProcessStartInfo(GuardianPaths.LogsDir) { UseShellExecute = true });
        }
        else
        {
            System.Windows.MessageBox.Show($"No {kind} log files found yet.", "ClaudeGuard", MessageBoxButton.OK, MessageBoxImage.Information);
        }
    }

    private static void DoRestartClaude()
    {
        var ok = ClaudeProcessHelper.RestartClaude();
        Log.Information("Restart Claude result: {Ok}", ok);
        System.Windows.MessageBox.Show(
            ok ? "Claude has been restarted." : "Could not restart Claude - its executable path is not yet known (it must have run at least once) or it failed to launch.",
            "Restart Claude",
            MessageBoxButton.OK,
            ok ? MessageBoxImage.Information : MessageBoxImage.Warning);
    }

    private async Task DoRestartServiceAsync()
    {
        var confirm = System.Windows.MessageBox.Show(
            "Restart the ClaudeGuard service now? Protection remains fail-closed while it restarts.",
            "Restart Service", MessageBoxButton.YesNo, MessageBoxImage.Question);
        if (confirm != MessageBoxResult.Yes)
        {
            Log.Debug("Restart Service cancelled by user");
            return;
        }

        _operationInProgress = true;
        try
        {
            var ok = await ServiceControlHelper.RestartAsync();
            Log.Information("Restart Service result: {Ok}", ok);
            System.Windows.MessageBox.Show(
                ok ? "Service restarted." : "Could not restart the service - check that you approved the elevation prompt.",
                "Restart Service", MessageBoxButton.OK, ok ? MessageBoxImage.Information : MessageBoxImage.Warning);
        }
        finally
        {
            _operationInProgress = false;
            RefreshStatus();
        }
    }

    private async Task DoReapplyProtectionAsync()
    {
        // "Reapply Protection" = force the service to re-run its fail-closed startup
        // sequence (crash-safe cleanup, then a fresh lockdown evaluation) - restarting
        // the service is exactly that; there is no separate protection-logic path for
        // the Tray to invoke, by design.
        _operationInProgress = true;
        try
        {
            var ok = await ServiceControlHelper.RestartAsync();
            Log.Information("Reapply Protection result: {Ok}", ok);
            System.Windows.MessageBox.Show(
                ok ? "Protection has been reapplied (service restarted)." : "Could not reapply protection - check that you approved the elevation prompt.",
                "Reapply Protection", MessageBoxButton.OK, ok ? MessageBoxImage.Information : MessageBoxImage.Warning);
        }
        finally
        {
            _operationInProgress = false;
            RefreshStatus();
        }
    }

    /// <summary>
    /// Closes Claude and turns protection fully off: kills the Claude process tree
    /// (waiting for every process to actually exit), restores DNS/IPv6/firewall to
    /// normal via the same elevated "--disable-protection" CLI mode Panic Reset uses,
    /// then stops the Windows Service outright so monitoring truly stops - a plain
    /// service restart would just re-engage fail-closed lockdown immediately, which is
    /// the opposite of what this button is for.
    /// </summary>
    private async Task DoDisableProtectionAsync()
    {
        var confirm = System.Windows.MessageBox.Show(
            "This will immediately close Claude Desktop and disable ALL VPN protection (firewall lockdown, DNS/IPv6 kill switch, " +
            "and process monitoring) until you choose 'Enable Protection & Launch Claude' again. Continue?",
            "Close Claude & Disable Protection", MessageBoxButton.YesNo, MessageBoxImage.Warning);
        if (confirm != MessageBoxResult.Yes)
        {
            Log.Debug("Disable Protection cancelled by user");
            return;
        }

        _operationInProgress = true;
        try
        {
            var restoreResult = await GuardianCliInvoker.RunElevatedAsync("--disable-protection", TimeSpan.FromSeconds(45));
            Log.Information(
                "Disable Protection: restore result Launched={Launched}, ExitCode={ExitCode}, StdErr={StdErr}",
                restoreResult.Launched, restoreResult.ExitCode, restoreResult.StdErr);

            var stopped = await ServiceControlHelper.StopAsync();
            Log.Information("Disable Protection: service stop result={Stopped}", stopped);

            var success = restoreResult.Launched && restoreResult.ExitCode == 0 && stopped;
            System.Windows.MessageBox.Show(
                success
                    ? "Claude has been closed and protection is now disabled. Network settings have been restored to normal. " +
                      "Use 'Enable Protection & Launch Claude' when you're ready to resume."
                    : "Disable Protection did not complete fully - Claude may have been closed, but restoring network settings or " +
                      "stopping the service failed. See the tray/service log for details, or run Panic Reset.",
                "Close Claude & Disable Protection", MessageBoxButton.OK, success ? MessageBoxImage.Information : MessageBoxImage.Warning);
        }
        finally
        {
            _operationInProgress = false;
            RefreshStatus();
        }
    }

    /// <summary>
    /// Re-engages protection and only launches Claude if a FRESH health evaluation
    /// (produced after this call started the service, never a stale leftover
    /// snapshot) confirms the VPN adapter, default route, DNS, internet connectivity,
    /// and public-IP/country check all pass - the exact same checks
    /// VpnDetectionService.CheckHealthAsync already performs on every evaluation, so
    /// this button adds no separate/parallel health-checking logic of its own. If the
    /// service cannot be started, no fresh snapshot appears in time, or the VPN is
    /// unhealthy, Claude is never launched and the reason is shown - protection stays
    /// fail-closed regardless of the outcome, since starting the service alone already
    /// re-engages lockdown.
    /// </summary>
    private async Task DoEnableProtectionAsync()
    {
        _operationInProgress = true;
        try
        {
            var started = await ServiceControlHelper.StartAsync();
            Log.Information("Enable Protection: service start result={Started}", started);
            if (!started)
            {
                System.Windows.MessageBox.Show(
                    "Could not start the ClaudeGuard service - check that you approved the elevation prompt. Claude was NOT launched.",
                    "Enable Protection & Launch Claude", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            var requestedAtUtc = DateTime.UtcNow;
            var deadlineUtc = requestedAtUtc.AddSeconds(30);
            StatusSnapshot? snapshot = null;

            while (DateTime.UtcNow < deadlineUtc)
            {
                await Task.Delay(1000);
                var candidate = StatusSnapshotStore.Load();
                if (candidate is not null && candidate.LastCheckUtc >= requestedAtUtc)
                {
                    snapshot = candidate;
                    break;
                }
            }

            if (snapshot is null)
            {
                Log.Warning("Enable Protection: no fresh VPN health evaluation within 30s of starting the service");
                System.Windows.MessageBox.Show(
                    "Protection is enabled (fail-closed) but could not confirm VPN health within 30 seconds. Claude was NOT launched. " +
                    "Check 'Open Status' or 'Run Diagnostics'.",
                    "Enable Protection & Launch Claude", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            if (!snapshot.VpnHealthy)
            {
                var reasons = snapshot.FailureReasons.Count > 0 ? string.Join("\n - ", snapshot.FailureReasons) : "Unknown reason";
                Log.Warning("Enable Protection: VPN unhealthy, Claude NOT launched. Reasons: {Reasons}", reasons);
                System.Windows.MessageBox.Show(
                    $"Protection is enabled and fail-closed. Claude was NOT launched because the VPN is not healthy:\n\n - {reasons}\n\n" +
                    "Fix the issue above, then try 'Enable Protection & Launch Claude' again.",
                    "Enable Protection & Launch Claude", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            var launched = ClaudeProcessHelper.RestartClaude();
            Log.Information("Enable Protection: VPN healthy, Claude launch result={Launched}", launched);
            System.Windows.MessageBox.Show(
                launched
                    ? "VPN verified healthy. Protection and monitoring are active, and Claude has been launched."
                    : "VPN verified healthy and protection is active, but Claude could not be launched automatically - start it manually.",
                "Enable Protection & Launch Claude", MessageBoxButton.OK, launched ? MessageBoxImage.Information : MessageBoxImage.Warning);
        }
        finally
        {
            _operationInProgress = false;
            RefreshStatus();
        }
    }

    private static async Task DoEmergencyRestoreAsync()
    {
        var confirm = System.Windows.MessageBox.Show(
            "Emergency Restore will restore DNS, IPv6, and firewall settings to normal, remove all ClaudeGuard rules, and " +
            "flush the DNS cache. This requires an administrator prompt. Continue?",
            "Emergency Restore", MessageBoxButton.YesNo, MessageBoxImage.Question);
        if (confirm != MessageBoxResult.Yes)
        {
            Log.Debug("Emergency Restore cancelled by user");
            return;
        }

        var result = await GuardianCliInvoker.RunElevatedAsync("--panic-reset", TimeSpan.FromSeconds(60));
        Log.Information("Emergency Restore result: Launched={Launched}, ExitCode={ExitCode}, StdErr={StdErr}", result.Launched, result.ExitCode, result.StdErr);
        System.Windows.MessageBox.Show(
            result.Launched && result.ExitCode == 0
                ? "Emergency Restore completed successfully. No reboot is required."
                : $"Emergency Restore did not complete successfully ({result.StdErr}). See the log file for details.",
            "Emergency Restore",
            MessageBoxButton.OK,
            result.Launched && result.ExitCode == 0 ? MessageBoxImage.Information : MessageBoxImage.Warning);
    }

    private static async Task DoPanicResetAsync()
    {
        var confirm = System.Windows.MessageBox.Show(
            "Panic Reset restores EVERY system change ClaudeGuard could ever have made, even if the service is stopped. " +
            "It is safe to run more than once. This requires an administrator prompt. Continue?",
            "Panic Reset", MessageBoxButton.YesNo, MessageBoxImage.Question);
        if (confirm != MessageBoxResult.Yes)
        {
            Log.Debug("Panic Reset cancelled by user");
            return;
        }

        var result = await GuardianCliInvoker.RunElevatedAsync("--panic-reset", TimeSpan.FromSeconds(60));
        Log.Information("Panic Reset result: Launched={Launched}, ExitCode={ExitCode}, StdErr={StdErr}", result.Launched, result.ExitCode, result.StdErr);
        System.Windows.MessageBox.Show(
            result.Launched && result.ExitCode == 0
                ? "Panic Reset completed successfully. No reboot is required."
                : $"Panic Reset did not complete successfully ({result.StdErr}). See the log file for details.",
            "Panic Reset",
            MessageBoxButton.OK,
            result.Launched && result.ExitCode == 0 ? MessageBoxImage.Information : MessageBoxImage.Warning);
    }

    private void ExitApplication()
    {
        Log.Information("=== ClaudeGuard.Tray exiting (user-initiated) ===");
        Log.CloseAndFlush();

        _statusTimer?.Stop();
        if (_notifyIcon is not null)
        {
            _notifyIcon.Visible = false;
            _notifyIcon.Dispose();
        }

        Shutdown();
    }
}
