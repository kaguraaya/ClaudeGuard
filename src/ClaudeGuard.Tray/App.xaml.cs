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
        menu.Items.Add("Settings...", null, (_, _) => SafeInvoke("Settings", () => OpenSettingsWindow(firstChoice: false)));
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
            stateLine.Text = p is null ? "Status: unknown" : $"Status: {TrayIconFactory.Tooltip(p.State, null, p.Details?.BlockCause).Split('\n').Last().Replace("Status: ", "")}{(p.Live ? "" : " (not live)")}";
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
        menu.Items.Add("Restart Claude Desktop...", null, async (_, _) => await SafeInvokeAsync("Restart Claude Desktop", DoRestartClaudeAsync));
        menu.Items.Add("Restart Service", null, async (_, _) => await SafeInvokeAsync("Restart Service", DoRestartServiceAsync));
        menu.Items.Add("Reapply Protection", null, async (_, _) => await SafeInvokeAsync("Reapply Protection", DoReapplyProtectionAsync));
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Turn protection off (Claude keeps running)...", null, async (_, _) => await SafeInvokeAsync("Turn protection off", DoDisableProtectionAsync));
        menu.Items.Add("Turn protection on (then start Claude)", null, async (_, _) => await SafeInvokeAsync("Turn protection on", DoEnableProtectionAsync));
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
        menu.Items.Add("Emergency Restore...", null, async (_, _) => await SafeInvokeAsync("Emergency Restore", () => DoResetAsync("Emergency Restore")));
        menu.Items.Add("Panic Reset...", null, async (_, _) => await SafeInvokeAsync("Panic Reset", () => DoResetAsync("Panic Reset")));
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("About", null, (_, _) => SafeInvoke("About", () => OpenWindow("AboutWindow", () => new AboutWindow())));
        menu.Items.Add("Exit tray (protection keeps running)", null, (_, _) => SafeInvoke("Exit", ExitApplication));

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

        // Only what the service reported; the status file fallback is marked as not live.
        var extra = polled.Live || polled.Reason is null ? polled.Reason : $"(not live) {polled.Reason}";

        if (_notifyIcon is not null)
        {
            var oldIcon = _notifyIcon.Icon;
            _notifyIcon.Icon = TrayIconFactory.CreateStatusIcon(polled.State);
            oldIcon?.Dispose();
            _notifyIcon.Text = TrayIconFactory.Tooltip(polled.State, extra, polled.Details?.BlockCause);
        }

        _statusWindow?.UpdateFromPoll(polled);
        OfferFirstNetworkChoice(polled);
    }

    private SettingsWindow? _settingsWindow;

    private void OpenSettingsWindow(bool firstChoice)
    {
        if (_settingsWindow is { IsLoaded: true })
        {
            _settingsWindow.Activate();
            return;
        }

        _settingsWindow = new SettingsWindow(StatusPoller.PollAsync, firstChoice);
        _settingsWindow.Closed += (_, _) => _settingsWindow = null;
        _settingsWindow.Show();
        _settingsWindow.Activate();
    }

    /// <summary>
    /// Once per Windows user: when the live service reports that no network form has been
    /// chosen, offer the choice (v4 §3.1, D-045: the default stays Any until the user picks).
    /// Asked once, whatever the answer; recorded in the user's own tray state file.
    /// </summary>
    private void OfferFirstNetworkChoice(PolledStatus polled)
    {
        if (!polled.Live || polled.Settings is not { NetworkFormUnchosen: true } || TrayUserState.NetworkFormOffered)
        {
            return;
        }

        TrayUserState.NetworkFormOffered = true;
        Log.Information("Offering the first network-form choice");
        var answer = System.Windows.MessageBox.Show(
            "ClaudeGuard 现在允许任何已验证的路径（TUN 或本机代理端口）承载 Claude。\n" +
            "你可以改为只允许 TUN（TUN 失效即断网，不回退到系统代理），或只允许本机代理端口。现在选择吗？\n\n" +
            "ClaudeGuard now lets any verified path (TUN or local proxy port) carry Claude. You can require TUN only " +
            "(TUN failure = Claude offline, no fall-back to the system proxy) or the local proxy port only. Choose now?\n\n" +
            "（以后可在托盘菜单 Settings... 中更改 / You can change it later under Settings...）",
            "ClaudeGuard - Network form",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question,
            MessageBoxResult.Yes);
        if (answer == MessageBoxResult.Yes)
        {
            OpenSettingsWindow(firstChoice: true);
        }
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
            "Claude lost its verified proxy path and is blocked until a path is verified again. Other apps are not affected.",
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

    /// <summary>
    /// Restarts Claude Desktop only (never the Claude Code CLI, never a process tree): asks its
    /// window to close, and forces it only after a second, explicit confirmation.
    /// </summary>
    private async Task DoRestartClaudeAsync()
    {
        var confirm = System.Windows.MessageBox.Show(
            "Restart Claude Desktop?\n\nClaudeGuard asks Claude Desktop to close, as its close button would, and starts it again. " +
            "The Claude Code command line and commands Claude started are not touched. Protection is not changed.",
            "Restart Claude Desktop", MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No);
        if (confirm != MessageBoxResult.Yes)
        {
            return;
        }

        var closed = await ClaudeProcessHelper.CloseGracefullyAsync(TimeSpan.FromSeconds(10));
        if (!closed)
        {
            var force = System.Windows.MessageBox.Show(
                "Claude Desktop is still running (it may have moved to the notification area).\n\n" +
                "Force it to close? Unsaved input and Claude Code tasks running inside Desktop may be lost. " +
                "Only Claude Desktop's own processes are ended; programs it started keep running.",
                "Restart Claude Desktop", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No);
            if (force != MessageBoxResult.Yes)
            {
                ShowBalloon("Restart Claude Desktop", "Not restarted: Claude Desktop kept running.", ToolTipIcon.Info);
                return;
            }

            var ended = ClaudeProcessHelper.ForceCloseDesktop();
            Log.Information("Restart Claude Desktop: force-closed {Count} process(es)", ended);
            await Task.Delay(1000);
        }

        var problem = ClaudeProcessHelper.StartDesktop(_lastPolled?.Details?.AppPaths ?? []);
        ShowBalloon("Restart Claude Desktop", problem ?? "Claude Desktop was started again.", problem is null ? ToolTipIcon.Info : ToolTipIcon.Warning);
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
    /// Turns protection off: the elevated "--disable-protection" CLI stops the service and
    /// removes ClaudeGuard's own WFP objects (and restores the inherited backend's changes only
    /// if its backup files exist). It never closes Claude: Claude keeps running and is no longer
    /// limited to the verified path. One UAC prompt; a declined prompt changes nothing.
    /// </summary>
    private async Task DoDisableProtectionAsync()
    {
        var confirm = System.Windows.MessageBox.Show(
            "Turn protection off?\n\n" +
            "The ClaudeGuard service stops and its filters are removed. Claude is NOT closed: while protection is off, " +
            "Claude can connect directly, without a verified proxy path.\n\n" +
            "Protection stays off until you choose 'Turn protection on' (or start the ClaudeGuard service). " +
            "Windows asks for administrator approval.",
            "Turn protection off", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No);
        if (confirm != MessageBoxResult.Yes)
        {
            return;
        }

        _operationInProgress = true;
        try
        {
            var result = await GuardianCliInvoker.RunElevatedAsync("--disable-protection", TimeSpan.FromSeconds(60));
            Log.Information("Turn protection off: Launched={Launched}, ExitCode={ExitCode}, StdErr={StdErr}", result.Launched, result.ExitCode, result.StdErr);
            var message = !result.Launched
                ? "Nothing was changed: administrator approval was not given (or ClaudeGuard could not be started)."
                : result.ExitCode == 0
                    ? "Protection is off: the service is stopped and ClaudeGuard's filters are removed. Claude was not closed and can now connect directly."
                    : $"Turning protection off did not complete (exit code {result.ExitCode}). Check 'Open Status' and the service log: filters may still be in place.";
            System.Windows.MessageBox.Show(message, "Turn protection off", MessageBoxButton.OK,
                result.Launched && result.ExitCode == 0 ? MessageBoxImage.Information : MessageBoxImage.Warning);
        }
        finally
        {
            _operationInProgress = false;
            RefreshStatus();
        }
    }

    /// <summary>
    /// Starts the service (its blocks come first), waits for the service itself to report a
    /// verified path with every protected app blocked outside it, and only then starts Claude
    /// Desktop if it is not running. Never restarts or closes Claude, never logs in.
    /// </summary>
    private async Task DoEnableProtectionAsync()
    {
        _operationInProgress = true;
        try
        {
            var started = await ServiceControlHelper.StartAsync();
            Log.Information("Turn protection on: service start result={Started}", started);
            if (!started && ServiceControlHelper.GetStatus() != System.ServiceProcess.ServiceControllerStatus.Running)
            {
                System.Windows.MessageBox.Show(
                    "The ClaudeGuard service did not start (administrator approval not given, or it failed). Claude was not started.",
                    "Turn protection on", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            PolledStatus? polled = null;
            var deadline = DateTime.UtcNow.AddSeconds(30);
            while (DateTime.UtcNow < deadline)
            {
                await Task.Delay(1000);
                polled = await StatusPoller.PollAsync();
                if (polled.Live && polled.State == TrayState.Protected && polled.Details?.AllAppsBlocked == true)
                {
                    break;
                }
            }

            Apply(polled ?? await StatusPoller.PollAsync());
            if (polled is not { Live: true, State: TrayState.Protected } || polled.Details?.AllAppsBlocked != true)
            {
                System.Windows.MessageBox.Show(
                    "Protection is on, but the service has not verified a path within 30 seconds, so Claude was not started. " +
                    "Protected apps stay blocked until a path is verified.\n\nReason: " + (polled?.Reason ?? "unknown") +
                    "\n\nSee 'Open Status' for what was checked.",
                    "Turn protection on", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            var problem = ClaudeProcessHelper.StartDesktop(polled.Details.AppPaths);
            System.Windows.MessageBox.Show(
                "Protection is on and the service verified a path.\n\n" + (problem ?? "Claude Desktop was started."),
                "Turn protection on", MessageBoxButton.OK, MessageBoxImage.Information);
        }
        finally
        {
            _operationInProgress = false;
            RefreshStatus();
        }
    }

    /// <summary>
    /// Emergency Restore and Panic Reset run the same elevated "--panic-reset": it removes
    /// ClaudeGuard's WFP objects and restores DNS/IPv6/firewall settings only where the
    /// inherited backend left backup files (the WFP backend never changes them). It does not
    /// stop the service, which re-applies its blocks at its next check.
    /// </summary>
    private async Task DoResetAsync(string title)
    {
        var confirm = System.Windows.MessageBox.Show(
            $"{title}?\n\n" +
            "ClaudeGuard's own filters are removed. DNS, IPv6 and firewall settings are restored only if backup files of the " +
            "inherited backend exist; ClaudeGuard's current protection never changes them. Other software's settings are not touched.\n\n" +
            "If the ClaudeGuard service is running, it puts its blocks back at its next check. To keep protection off, use " +
            "'Turn protection off' instead. Windows asks for administrator approval.",
            title, MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No);
        if (confirm != MessageBoxResult.Yes)
        {
            return;
        }

        var result = await GuardianCliInvoker.RunElevatedAsync("--panic-reset", TimeSpan.FromSeconds(60));
        Log.Information("{Title} result: Launched={Launched}, ExitCode={ExitCode}, StdErr={StdErr}", title, result.Launched, result.ExitCode, result.StdErr);
        System.Windows.MessageBox.Show(
            !result.Launched
                ? "Nothing was changed: administrator approval was not given (or ClaudeGuard could not be started)."
                : result.ExitCode == 0
                    ? $"{title} completed. No reboot is required."
                    : $"{title} did not complete (exit code {result.ExitCode}). See the service log for details.",
            title,
            MessageBoxButton.OK,
            result.Launched && result.ExitCode == 0 ? MessageBoxImage.Information : MessageBoxImage.Warning);
        RefreshStatus();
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
