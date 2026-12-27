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

    private static Mutex? _singleInstance;
    private static EventWaitHandle? _showRequest;

    protected override void OnStartup(StartupEventArgs e)
    {
        // Nothing before this try may throw: a start-up failure is shown and written down,
        // never a silent exit (v0.3.3 field report).
        try
        {
            if (!ClaimSingleInstance())
            {
                Shutdown(0); // the running tray shows its status window
                return;
            }

            InitializeLogging();
            Log.Information("=== ClaudeGuard.Tray {Version} starting (PID {Pid}, args: {Args}); log folder {LogDir} ===",
                typeof(App).Assembly.GetName().Version, Environment.ProcessId, string.Join(" ", e.Args), GuardianPaths.TrayLogsDir);
            AttachGlobalExceptionHandlers();
        }
        catch (Exception ex)
        {
            FailStartup(ex);
            return;
        }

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

            Log.Information("Tray icon initialized and status polling started (icon {Size} px)", TrayIconFactory.SystemTraySize());

            // Once per Windows user: say that it runs and where the icon is (Windows 11 hides
            // new icons under ^). Not repeated at every logon.
            if (TrayStartup.ClaimIntro())
            {
                SafeInvoke("Intro(Balloon)", () => ShowBalloon("running",
                    "Its shield icon is in the notification area. On Windows 11 it may be under the ^ arrow: drag it onto the taskbar to keep it visible.",
                    ToolTipIcon.Info));
            }

            // Opened by hand (Start menu, desktop, installer, ClaudeGuard.exe): show something.
            // The logon shortcut passes --background and stays in the notification area.
            if (!e.Args.Contains(TrayStartup.BackgroundFlag, StringComparer.OrdinalIgnoreCase))
            {
                SafeInvoke("Startup(OpenStatus)", OpenStatusWindow);
            }
        }
        catch (Exception ex)
        {
            FailStartup(ex);
        }
    }

    /// <summary>One tray per user session; a second start asks the first to show its status window. True for the first.</summary>
    private bool ClaimSingleInstance()
    {
        _singleInstance = new Mutex(initiallyOwned: true, TrayStartup.MutexName, out var first);
        if (!first)
        {
            if (EventWaitHandle.TryOpenExisting(TrayStartup.ShowEventName, out var show))
            {
                using (show)
                {
                    show.Set();
                }
            }

            _singleInstance.Dispose();
            _singleInstance = null;
            return false;
        }

        _showRequest = new EventWaitHandle(false, EventResetMode.AutoReset, TrayStartup.ShowEventName);
        ThreadPool.RegisterWaitForSingleObject(_showRequest, (_, _) =>
            Dispatcher.BeginInvoke(new Action(() => SafeInvoke("SecondStart(OpenStatus)", OpenStatusWindow))), null, Timeout.Infinite, executeOnlyOnce: false);
        return true;
    }

    private void FailStartup(Exception ex)
    {
        Log.Fatal(ex, "Failed to initialize the Tray application");
        Log.CloseAndFlush();
        var file = TrayStartup.RecordFailure(ex);
        System.Windows.MessageBox.Show(
            $"ClaudeGuard's tray app could not start:\n\n{ex.Message}\n\n" +
            (file is null ? "" : $"Details were written to:\n{file}\n\n") +
            "Protection itself is not affected: it runs in the ClaudeGuard service.\n\n" +
            "ClaudeGuard 托盘程序无法启动。保护本身不受影响（由 ClaudeGuard 服务运行）。" + (file is null ? "" : "详细信息见上面的文件。"),
            "ClaudeGuard - Startup Error", MessageBoxButton.OK, MessageBoxImage.Error);
        Shutdown(1);
    }

    private static void InitializeLogging()
    {
        // The service's log folder is administrators-only: a normal user's tray logs to
        // %LOCALAPPDATA%\ClaudeGuard\logs instead. With neither, it runs without a file log.
        var logDir = TrayStartup.FirstWritable([GuardianPaths.LogsDir, TrayStartup.UserLogsDir]);
        GuardianPaths.TrayLogsDir = logDir ?? TrayStartup.UserLogsDir;

        var config = new LoggerConfiguration()
            .MinimumLevel.Debug()
            .Enrich.FromLogContext();
        if (logDir is not null)
        {
            config = config.WriteTo.File(
                System.IO.Path.Combine(logDir, "tray-.log"),
                rollingInterval: RollingInterval.Day,
                retainedFileCountLimit: 30,
                restrictedToMinimumLevel: LogEventLevel.Debug);
        }

        Log.Logger = config.CreateLogger();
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
        menu.Items.Add("Emergency: block Claude and close it...", null, async (_, _) => await SafeInvokeAsync("Emergency exit", DoEmergencyExitAsync));
        var release = new ToolStripMenuItem("Release the emergency block", null, async (_, _) => await SafeInvokeAsync("Release emergency block", DoReleaseHoldAsync));
        menu.Items.Add(release);
        menu.Opening += (_, _) => release.Visible = _lastPolled?.Details?.Held == true;
        // First real use: observe mode (protection off for a chosen time, status shows what
        // would happen) and a privacy-safe diagnostics report to read and share.
        var observe = new ToolStripMenuItem("First-use check: observe mode (protection off)...", null, async (_, _) => await SafeInvokeAsync("Observe mode", DoStartObserveAsync));
        var endObserve = new ToolStripMenuItem("End observe mode now (protect Claude again)", null, async (_, _) => await SafeInvokeAsync("End observe mode", DoEndObserveAsync));
        menu.Items.Add(observe);
        menu.Items.Add(endObserve);
        menu.Opening += (_, _) =>
        {
            var observing = _lastPolled?.Details?.ObserveUntilUtc is not null;
            endObserve.Visible = observing;
            observe.Visible = !observing;
            observe.Enabled = _lastPolled?.Live == true;
        };
        // First-use step marks (docs/first-use.md): written into the service's timeline, so the
        // report shows what happened right after each step. No effect on protection.
        var marks = new ToolStripMenuItem("First-use: mark the step I am doing now");
        foreach (var step in ClaudeGuard.Diagnostics.FirstUseSteps.Observe.Concat(ClaudeGuard.Diagnostics.FirstUseSteps.Protect))
        {
            if (step == ClaudeGuard.Diagnostics.FirstUseSteps.Protect[0])
            {
                marks.DropDownItems.Add(new ToolStripSeparator());
            }

            marks.DropDownItems.Add(step, null, async (_, _) => await SafeInvokeAsync("Mark step", () => DoMarkAsync(step)));
        }

        marks.DropDownItems.Add(new ToolStripSeparator());
        marks.DropDownItems.Add("Something looked wrong just now", null, async (_, _) => await SafeInvokeAsync("Mark step", () => DoMarkAsync(ClaudeGuard.Diagnostics.FirstUseSteps.LookedWrong)));
        menu.Items.Add(marks);
        menu.Opening += (_, _) => marks.Enabled = _lastPolled?.Live == true;
        menu.Items.Add("Create a diagnostics report (to read, then share)", null, async (_, _) => await SafeInvokeAsync("Diagnostics report", DoDiagnosticsAsync));
        menu.Items.Add("Restart Service", null, async (_, _) => await SafeInvokeAsync("Restart Service", DoRestartServiceAsync));
        menu.Items.Add("Reapply Protection", null, async (_, _) => await SafeInvokeAsync("Reapply Protection", DoReapplyProtectionAsync));
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Turn protection off (Claude keeps running)...", null, async (_, _) => await SafeInvokeAsync("Turn protection off", DoDisableProtectionAsync));
        menu.Items.Add("Turn protection on (then start Claude)", null, async (_, _) => await SafeInvokeAsync("Turn protection on", DoEnableProtectionAsync));
        menu.Items.Add(new ToolStripSeparator());
        // Backups of the inherited backend (DNS / IPv6 / firewall snapshots) exist only on
        // machines upgraded from the upstream kill switch: the entry shows only then (D-054).
        // The other inherited windows were removed (D-054): their settings drove the
        // inherited backend, which is off; one offered to end Claude on a breach and one
        // queried the public IP from outside.
        var backups = new ToolStripMenuItem("Restore an inherited backup...", null, (_, _) => SafeInvoke("Backups", () => OpenWindow("BackupsWindow", () => new BackupsWindow())));
        menu.Items.Add(backups);
        menu.Opening += (_, _) => backups.Visible = InheritedBackupsExist();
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

            if (polled.State == TrayState.Observing || _lastState == TrayState.Observing)
            {
                ShowBalloon("ClaudeGuard", polled.State == TrayState.Observing
                    ? "Observe mode: Claude is NOT protected. " + polled.Details?.ObserveSummary
                    : "Observe mode is over: protection applies again.", ToolTipIcon.Warning);
            }

            _lastState = polled.State;
        }

        // Only what the service reported; the status file fallback is marked as not live.
        var extra = polled.Live || polled.Reason is null ? polled.Reason : $"(not live) {polled.Reason}";
        if (polled.State == TrayState.Observing && polled.Details?.ObserveUntilUtc is { } until)
        {
            extra = $"Until {until.ToLocalTime():HH:mm}. {polled.Details.ObserveSummary}";
        }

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

    private static bool InheritedBackupsExist()
    {
        try
        {
            return Directory.Exists(GuardianPaths.BackupsDir) && Directory.EnumerateDirectories(GuardianPaths.BackupsDir).Any();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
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
        else if (Directory.Exists(System.IO.Path.GetDirectoryName(filePath)))
        {
            Process.Start(new ProcessStartInfo(System.IO.Path.GetDirectoryName(filePath)!) { UseShellExecute = true });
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
    /// <summary>
    /// Work package B: block first (the service holds Claude with no permit), then close only
    /// the protected Claude executables, gracefully; a forced end needs a second confirmation.
    /// Runs as this user; the service never ends a process. Nothing is started afterwards.
    /// </summary>
    private async Task DoEmergencyExitAsync()
    {
        var confirm = System.Windows.MessageBox.Show(
            "紧急阻断并关闭 Claude？\n" +
            "1. 先阻断：Claude 立即不能联网，确认阻断后才关闭任何程序；阻断一直保持，直到你在托盘菜单中解除。\n" +
            "2. 只关闭受保护的 Claude 程序，先请求窗口关闭；无法正常关闭的，会再问你是否强制结束（未保存的内容会丢失）。\n" +
            "3. Claude 启动的命令继续运行；之后不会自动启动 Claude。\n\n" +
            "Block Claude now and close it?\n" +
            "1. Block first: Claude cannot connect at once; nothing is closed before that is confirmed. The block stays until you release it in the tray menu.\n" +
            "2. Only the protected Claude programs are closed, by asking their windows first; for any that do not close you are asked again before a forced end (unsaved work is lost).\n" +
            "3. Commands Claude started keep running; Claude is not started again.",
            "ClaudeGuard - Emergency", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No);
        if (confirm != MessageBoxResult.Yes)
        {
            return;
        }

        var exit = ClaudeGuard.Apps.EmergencyExitCli.Default();
        var block = await exit.BlockAsync(TimeSpan.FromSeconds(10));
        if (!block.Confirmed)
        {
            Log.Warning("Emergency exit: block not confirmed: {Problem}", block.Problem);
            System.Windows.MessageBox.Show($"Not done: {block.Problem}", "ClaudeGuard - Emergency", MessageBoxButton.OK, MessageBoxImage.Error);
            return;
        }

        Log.Warning("Emergency exit: block confirmed (hold, no permit); closing protected Claude programs");
        var result = await exit.CloseAsync(block.ProtectedPaths, force: false, TimeSpan.FromSeconds(10));
        var forced = 0;
        if (result.Remaining.Count > 0)
        {
            var list = string.Join("\n", result.Remaining.Select(p => $"  {ClaudeGuard.Apps.EmergencyExit.FileName(p.Path)} (pid {p.Pid}){(p.HasWindow ? "" : " - no window (e.g. the Claude Code CLI)")}"));
            var force = System.Windows.MessageBox.Show(
                $"These Claude programs are still running (blocked, they cannot connect):\n{list}\n\n强制结束？未保存的内容会丢失。\nEnd them now? Unsaved work is lost.",
                "ClaudeGuard - Emergency", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No);
            if (force == MessageBoxResult.Yes)
            {
                var second = await exit.CloseAsync(block.ProtectedPaths, force: true, TimeSpan.FromSeconds(2));
                forced = second.Forced.Count;
                result = result with { Remaining = second.Remaining, Failures = second.Failures };
            }
        }

        Log.Warning("Emergency exit: {Closed} closed, {Forced} ended, {Remaining} still running, {Failures} failure(s)", result.Closed.Count, forced, result.Remaining.Count, result.Failures.Count);
        ShowBalloon("ClaudeGuard - Emergency block on",
            $"{result.Closed.Count} closed, {forced} ended, {result.Remaining.Count} still running (blocked). Release the block in the tray menu when ready.",
            result.Remaining.Count + result.Failures.Count == 0 ? ToolTipIcon.Info : ToolTipIcon.Warning);
        RefreshStatus();
    }

    /// <summary>
    /// Observe mode: after the risk notice, asks for administrator approval and starts it for
    /// the chosen time (2 or 8 hours). The service refuses anyone else; ending it is open to all.
    /// </summary>
    private async Task DoStartObserveAsync()
    {
        var answer = System.Windows.MessageBox.Show(
            "首次使用检查：观察模式会在你选择的时间内关闭保护（最长 24 小时）。\n" +
            "期间 Claude 可以直接联网，即使代理或 TUN 未运行或被绕过，你的真实地址可能暴露；ClaudeGuard 只报告它本来会放行还是阻断。\n" +
            "建议只在第一次使用时运行一次，确认 ClaudeGuard 能识别你的 Claude 和代理客户端，然后结束它。到时间、在托盘中结束或启用紧急阻断时，保护会自动恢复。\n\n" +
            ClaudeGuard.Control.ControlProtocol.ObserveRisk + "\n\n" +
            "是 / Yes: 2 hours    否 / No: 8 hours    取消 / Cancel: do not start",
            "ClaudeGuard - Observe mode (protection OFF)", MessageBoxButton.YesNoCancel, MessageBoxImage.Warning, MessageBoxResult.Cancel);
        if (answer is not (MessageBoxResult.Yes or MessageBoxResult.No))
        {
            Log.Information("Observe mode: the user declined after reading the risk notice");
            return;
        }

        var hours = answer == MessageBoxResult.Yes ? 2 : 8;
        var result = await GuardianCliInvoker.RunElevatedAsync($"--observe start {hours} --yes", TimeSpan.FromSeconds(60));
        if (!result.Launched)
        {
            ShowBalloon("Observe mode", "Not started (administrator approval was not given). Protection unchanged.", ToolTipIcon.Info);
            return;
        }

        Log.Warning("Observe mode start requested for {Hours} h: exit code {Exit}", hours, result.ExitCode);
        ShowBalloon("Observe mode", result.ExitCode == 0
            ? $"Protection is OFF for {hours} h. The tray shows what ClaudeGuard would do. End it early from the tray menu."
            : $"Not started (exit code {result.ExitCode}). Protection unchanged.", result.ExitCode == 0 ? ToolTipIcon.Warning : ToolTipIcon.Info);
        await Task.Delay(1500);
        RefreshStatus();
    }

    private async Task DoEndObserveAsync()
    {
        try
        {
            var response = await ClaudeGuard.Control.ControlClient.SendAsync(new System.Text.Json.Nodes.JsonObject { ["op"] = ClaudeGuard.Control.ControlProtocol.Observe, ["mode"] = "stop" });
            var ok = response["ok"]?.GetValue<bool>() == true;
            ShowBalloon("ClaudeGuard", ok
                ? "Observe mode ended: Claude is blocked again unless a verified, approved path is confirmed."
                : "The service did not end observe mode.", ok ? ToolTipIcon.Info : ToolTipIcon.Warning);
        }
        catch (ClaudeGuard.Control.ControlException ex)
        {
            ShowBalloon("ClaudeGuard", $"The service is not reachable: {ex.Message}", ToolTipIcon.Warning);
        }

        RefreshStatus();
    }

    private async Task DoMarkAsync(string label)
    {
        try
        {
            var response = await ClaudeGuard.Control.ControlClient.SendAsync(new System.Text.Json.Nodes.JsonObject { ["op"] = ClaudeGuard.Control.ControlProtocol.Mark, ["label"] = label });
            ShowBalloon("ClaudeGuard", response["ok"]?.GetValue<bool>() == true ? $"Marked: {label}" : $"Not marked: {response["message"]}", ToolTipIcon.Info);
        }
        catch (ClaudeGuard.Control.ControlException ex)
        {
            ShowBalloon("ClaudeGuard", $"The service is not reachable: {ex.Message}", ToolTipIcon.Warning);
        }
    }

    /// <summary>
    /// Writes the whitelisted diagnostics report to a file and opens it, so the user reads it
    /// before sharing. Made elevated when the user allows it (then the service log is included);
    /// otherwise from this account.
    /// </summary>
    private static async Task DoDiagnosticsAsync()
    {
        var folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ClaudeGuard");
        Directory.CreateDirectory(folder);
        var file = Path.Combine(folder, $"diagnostics-{DateTime.Now:yyyyMMdd-HHmmss}.json");
        var elevated = await GuardianCliInvoker.RunElevatedAsync($"--feedback-report --out \"{file}\"", TimeSpan.FromSeconds(120));
        if (elevated.Launched && elevated.ExitCode == 0 && File.Exists(file))
        {
            Log.Information("Diagnostics report written (elevated): {File}", file);
            Process.Start(new ProcessStartInfo(file) { UseShellExecute = true });
            return;
        }

        var text = await ClaudeGuard.Diagnostics.DiagnosticReport.CollectAsync();
        await File.WriteAllTextAsync(file, text);
        Log.Information("Diagnostics report written: {File}", file);
        Process.Start(new ProcessStartInfo(file) { UseShellExecute = true });
    }

    private async Task DoReleaseHoldAsync()
    {
        try
        {
            var response = await ClaudeGuard.Control.ControlClient.SendAsync(new System.Text.Json.Nodes.JsonObject { ["op"] = ClaudeGuard.Control.ControlProtocol.Release });
            var ok = response["ok"]?.GetValue<bool>() == true;
            ShowBalloon("ClaudeGuard", ok
                ? "Emergency block released: Claude is permitted again once a verified, approved path is confirmed."
                : "The service did not release the emergency block.", ok ? ToolTipIcon.Info : ToolTipIcon.Warning);
        }
        catch (ClaudeGuard.Control.ControlException ex)
        {
            ShowBalloon("ClaudeGuard", $"The service is not reachable: {ex.Message}", ToolTipIcon.Warning);
        }

        RefreshStatus();
    }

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
