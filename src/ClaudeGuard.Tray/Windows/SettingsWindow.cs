using System.Text.Json.Nodes;
using System.Windows;
using System.Windows.Controls;
using ClaudeGuard.Protection;
using ClaudeGuard.Tray.Services;
using Serilog;
using GroupBox = System.Windows.Controls.GroupBox;
using RadioButton = System.Windows.Controls.RadioButton;

namespace ClaudeGuard.Tray.Windows;

/// <summary>
/// Settings (v0.3 work package C). Shows the settings the service reports it is using, lets
/// the user change them, and applies only what changed in one elevated call
/// (<c>ClaudeGuard.exe --settings set ... --yes</c>, one UAC prompt) after showing the
/// notices of every change that can cut Claude off or make ClaudeGuard read something new.
/// Every value is checked here with the same code as the CLI before elevation, and "applied"
/// is shown only once the service reports the new values. The window decides nothing about
/// protection itself.
/// </summary>
public sealed class SettingsWindow : Window
{
    private readonly RadioButton _any = new() { Content = "Any verified path (TUN or local proxy port) - default", GroupName = "require" };
    private readonly RadioButton _tun = new() { Content = "TUN only - TUN off or failed = Claude offline (no fall-back to the system proxy)", GroupName = "require" };
    private readonly RadioButton _localProxy = new() { Content = "Local proxy port only - a TUN never permits Claude", GroupName = "require" };
    private readonly CheckBox _clash = new() { Content = "Clash Verge Rev" };
    private readonly CheckBox _v2rayN = new() { Content = "v2rayN" };
    private readonly CheckBox _custom = new() { Content = "User-specified core (below)" };
    private readonly RadioButton _ruleOff = new() { Content = "Off (default)", GroupName = "rule" };
    private readonly RadioButton _ruleWarn = new() { Content = "Warn: report Claude connections the proxy sends DIRECT", GroupName = "rule" };
    private readonly RadioButton _ruleBlock = new() { Content = "Block: no permit while Claude goes DIRECT", GroupName = "rule" };
    private readonly CheckBox _inbound = new() { Content = "Block inbound connections from other hosts (loopback stays allowed; optional, D-026)" };
    private readonly TextBox _localNetworks = new() { ToolTip = "e.g. 192.168.1.0/24 (your home or office network); empty = not checked" };
    private readonly TextBox _tunNetworks = new() { ToolTip = "e.g. 198.18.0.0/15 (your own TUN's address range); empty = not checked" };
    private readonly TextBox _coreName = new();
    private readonly TextBox _coreExe = new();
    private readonly TextBox _coreController = new() { ToolTip = "pipe:NAME or 127.0.0.1:PORT (no LAN address, no secret)" };
    private readonly TextBox _coreTun = new() { ToolTip = "Optional: the TUN adapter alias, if the core does not report it" };
    private readonly TextBox _corePorts = new() { ToolTip = "Optional: proxy ports, comma separated, if the core does not report them" };
    private readonly TextBlock _heartbeat = new() { TextWrapping = TextWrapping.Wrap };
    private readonly ComboBox _heartbeatChoice = new() { Width = 160, HorizontalAlignment = System.Windows.HorizontalAlignment.Left };
    private static readonly int[] HeartbeatChoices = [0, 5, 15, 30, 60, 240, 1440];
    private readonly TextBlock _privacy = new() { TextWrapping = TextWrapping.Wrap };
    private readonly TextBlock _source = new() { TextWrapping = TextWrapping.Wrap };
    private readonly TextBlock _result = new() { TextWrapping = TextWrapping.Wrap, FontWeight = FontWeights.SemiBold };
    private readonly Button _apply = new() { Content = "Apply (administrator approval)", Padding = new Thickness(12, 4, 12, 4), Margin = new Thickness(0, 0, 8, 0) };
    private SettingsDraft? _current;
    private readonly Func<Task<PolledStatus>> _poll;

    public SettingsWindow(Func<Task<PolledStatus>> poll, bool firstChoice = false)
    {
        _poll = poll;
        Title = "ClaudeGuard - Settings";
        Width = 640;
        SizeToContent = SizeToContent.Height;
        WindowStartupLocation = WindowStartupLocation.CenterScreen;
        ResizeMode = ResizeMode.NoResize;

        var panel = new StackPanel { Margin = new Thickness(16) };
        if (firstChoice)
        {
            panel.Children.Add(new TextBlock
            {
                Text = "请选择 Claude 允许使用的网络形式（之后可随时在此更改）。\nChoose how Claude may reach the network (you can change it here at any time).",
                TextWrapping = TextWrapping.Wrap,
                FontWeight = FontWeights.SemiBold,
                Margin = new Thickness(0, 0, 0, 8),
            });
        }

        panel.Children.Add(Section("Network form (which verified path may carry Claude)", _any, _tun, _localProxy));
        panel.Children.Add(Section("Approved proxy clients (none ticked is not allowed; all ticked = any client)", _clash, _v2rayN, _custom));
        panel.Children.Add(Section("Rule check (optional; reads the core's connection list, see the notice)", _ruleOff, _ruleWarn, _ruleBlock));
        panel.Children.Add(Section("Inbound connections", _inbound));
        panel.Children.Add(Section("Approved networks (optional; addresses on this computer only, cannot prove the public exit)",
            Field("Local networks", _localNetworks), Field("TUN networks", _tunNetworks)));

        var browse = new Button { Content = "Browse...", Padding = new Thickness(8, 0, 8, 0), Margin = new Thickness(6, 0, 0, 0) };
        browse.Click += (_, _) =>
        {
            var dialog = new Microsoft.Win32.OpenFileDialog { Filter = "Executable (*.exe)|*.exe", Title = "Proxy core executable" };
            if (dialog.ShowDialog(this) == true)
            {
                _coreExe.Text = dialog.FileName;
            }
        };
        var exeRow = new DockPanel();
        DockPanel.SetDock(browse, Dock.Right);
        exeRow.Children.Add(browse);
        exeRow.Children.Add(_coreExe);
        panel.Children.Add(Section("User-specified core (empty path = off)",
            Field("Name", _coreName), Field("Executable", exeRow), Field("Controller", _coreController), Field("TUN alias", _coreTun), Field("Proxy ports", _corePorts)));

        var privacyButton = new Button { Content = "Check Claude Code telemetry settings (read-only)", HorizontalAlignment = System.Windows.HorizontalAlignment.Left, Padding = new Thickness(8, 2, 8, 2) };
        privacyButton.Click += async (_, _) => await RunPrivacyCheckAsync();
        panel.Children.Add(Section("Privacy (read-only, runs as you; changes nothing)", privacyButton, _privacy));
        panel.Children.Add(Section("Long-run log", Field("Heartbeat", _heartbeatChoice), _heartbeat));

        panel.Children.Add(_source);
        panel.Children.Add(_result);
        var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = System.Windows.HorizontalAlignment.Right, Margin = new Thickness(0, 12, 0, 0) };
        var close = new Button { Content = "Close", Padding = new Thickness(12, 4, 12, 4) };
        close.Click += (_, _) => Close();
        _apply.Click += async (_, _) => await ApplyAsync();
        buttons.Children.Add(_apply);
        buttons.Children.Add(close);
        panel.Children.Add(buttons);

        Content = new ScrollViewer { Content = panel, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, MaxHeight = 900 };
        Loaded += async (_, _) => await ReloadAsync(firstChoice);
    }

    private static string HeartbeatLabel(int minutes) => minutes switch
    {
        0 => "Off",
        < 60 => $"Every {minutes} min",
        1440 => "Once a day",
        _ when minutes % 60 == 0 => $"Every {minutes / 60} h",
        _ => $"Every {minutes} min",
    };

    private static GroupBox Section(string header, params UIElement[] children)
    {
        var stack = new StackPanel { Margin = new Thickness(6) };
        foreach (var c in children)
        {
            if (c is FrameworkElement f && f.Margin == default)
            {
                f.Margin = new Thickness(0, 2, 0, 2);
            }

            stack.Children.Add(c);
        }

        return new GroupBox { Header = header, Content = stack, Margin = new Thickness(0, 0, 0, 8) };
    }

    private static UIElement Field(string label, UIElement input)
    {
        var grid = new Grid();
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(100) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        var text = new TextBlock { Text = label, VerticalAlignment = VerticalAlignment.Center };
        Grid.SetColumn(input, 1);
        grid.Children.Add(text);
        grid.Children.Add(input);
        return grid;
    }

    private async Task ReloadAsync(bool firstChoice = false) => ShowPolled(await _poll(), firstChoice);

    /// <summary>Fills the window from one poll (also used by the offscreen rendering test).</summary>
    internal void ShowPolled(PolledStatus polled, bool firstChoice)
    {
        _current = polled.Settings;
        if (_current is null)
        {
            _source.Text = polled.State == Models.TrayState.ServiceUnavailable
                ? "The service is not running: settings cannot be shown or changed now."
                : "The service did not report its settings (older version or first check in progress).";
            _apply.IsEnabled = false;
            return;
        }

        Show(_current, firstChoice);
        _source.Text = (polled.Live ? "Shown: the settings the running service reports." : "Shown: the service's status file (not live).")
            + (_current.Problem is { } p ? $"\nProblem: {p}" : "");
        _apply.IsEnabled = true;
    }

    private void Show(SettingsDraft s, bool firstChoice)
    {
        // A first choice starts with nothing selected, so the default is picked on purpose too.
        _any.IsChecked = !firstChoice && !s.Require.Equals("Tun", StringComparison.OrdinalIgnoreCase) && !s.Require.Equals("LocalProxy", StringComparison.OrdinalIgnoreCase);
        _tun.IsChecked = !firstChoice && s.Require.Equals("Tun", StringComparison.OrdinalIgnoreCase);
        _localProxy.IsChecked = !firstChoice && s.Require.Equals("LocalProxy", StringComparison.OrdinalIgnoreCase);
        bool Approved(string name) => s.AllClients || s.Clients.Contains(name, StringComparer.OrdinalIgnoreCase);
        _clash.IsChecked = Approved("ClashVergeRev");
        _v2rayN.IsChecked = Approved("V2rayN");
        _custom.IsChecked = Approved("Custom");
        _ruleOff.IsChecked = s.RuleCheck.Equals("Off", StringComparison.OrdinalIgnoreCase) || !(s.RuleCheck.Equals("Warn", StringComparison.OrdinalIgnoreCase) || s.RuleCheck.Equals("Block", StringComparison.OrdinalIgnoreCase));
        _ruleWarn.IsChecked = s.RuleCheck.Equals("Warn", StringComparison.OrdinalIgnoreCase);
        _ruleBlock.IsChecked = s.RuleCheck.Equals("Block", StringComparison.OrdinalIgnoreCase);
        _inbound.IsChecked = s.BlockInbound;
        _localNetworks.Text = s.LocalNetworks;
        _tunNetworks.Text = s.TunNetworks;
        _coreName.Text = s.CoreName;
        _coreExe.Text = s.CoreExecutable;
        _coreController.Text = s.CoreController;
        _coreTun.Text = s.CoreTun;
        _corePorts.Text = s.CorePorts;
        _heartbeatChoice.Items.Clear();
        foreach (var m in HeartbeatChoices.Union(s.HeartbeatMinutes > 0 ? [s.HeartbeatMinutes] : []).Order())
        {
            _heartbeatChoice.Items.Add(new ComboBoxItem { Content = HeartbeatLabel(m), Tag = m });
        }

        _heartbeatChoice.SelectedItem = _heartbeatChoice.Items.OfType<ComboBoxItem>().First(i => (int)i.Tag == Math.Max(0, s.HeartbeatMinutes));
        _heartbeat.Text = "One line with uptime, memory and handle figures in the service's own log (about 30 KB a day at 15 min). "
            + "Read back with ClaudeGuard.exe --log-summary. It records no network activity or Claude content.";
    }

    private SettingsDraft? Desired(SettingsDraft current)
    {
        var require = _tun.IsChecked == true ? "Tun" : _localProxy.IsChecked == true ? "LocalProxy" : _any.IsChecked == true ? "Any" : null;
        if (require is null)
        {
            _result.Text = "Choose a network form first.";
            return null;
        }

        var clients = new List<string>();
        if (_clash.IsChecked == true) clients.Add("ClashVergeRev");
        if (_v2rayN.IsChecked == true) clients.Add("V2rayN");
        if (_custom.IsChecked == true) clients.Add("Custom");
        if (clients.Count == 0)
        {
            _result.Text = "Tick at least one proxy client (with none, Claude could never be permitted).";
            return null;
        }

        return current with
        {
            Require = require,
            Clients = clients,
            RuleCheck = _ruleBlock.IsChecked == true ? "Block" : _ruleWarn.IsChecked == true ? "Warn" : "Off",
            BlockInbound = _inbound.IsChecked == true,
            HeartbeatMinutes = _heartbeatChoice.SelectedItem is ComboBoxItem { Tag: int heartbeat } ? heartbeat : current.HeartbeatMinutes,
            LocalNetworks = _localNetworks.Text,
            TunNetworks = _tunNetworks.Text,
            CoreName = _coreName.Text,
            CoreExecutable = _coreExe.Text,
            CoreController = _coreController.Text,
            CoreTun = _coreTun.Text,
            CorePorts = _corePorts.Text,
            Chosen = [.. current.Chosen.Union([UserSettings.RequireKey])],
        };
    }

    private async Task ApplyAsync()
    {
        if (_current is not { } current || Desired(current) is not { } desired)
        {
            return;
        }

        var assignments = SettingsDraft.Assignments(current, desired);
        if (assignments.Count == 0)
        {
            _result.Text = "Nothing changed.";
            return;
        }

        // Same checks as the CLI, before asking for elevation.
        var coreNow = new CustomCoreOptions { Name = current.CoreName, Executable = current.CoreExecutable, Controller = current.CoreController, TunAdapter = current.CoreTun.Length == 0 ? null : current.CoreTun };
        var (changes, error) = SettingsCli.Parse(assignments, coreNow);
        if (error is not null)
        {
            _result.Text = $"Not applied: {error}";
            return;
        }

        var notices = changes.Select(c => c.Notice).OfType<string>().Distinct().ToList();
        if (notices.Count > 0)
        {
            var answer = System.Windows.MessageBox.Show(
                this,
                string.Join("\n\n", notices) + "\n\n应用以上更改？需要管理员确认。\nApply these changes? Administrator approval follows.",
                "ClaudeGuard - Settings",
                MessageBoxButton.YesNo,
                MessageBoxImage.Warning,
                MessageBoxResult.No);
            if (answer != MessageBoxResult.Yes)
            {
                _result.Text = "Not applied (declined after reading the notice).";
                return;
            }
        }

        _apply.IsEnabled = false;
        try
        {
            _result.Text = "Waiting for administrator approval...";
            var args = SettingsCli.JoinArguments(["--settings", "set", .. assignments, "--yes"]);
            var run = await GuardianCliInvoker.RunElevatedAsync(args, TimeSpan.FromSeconds(60));
            if (!run.Launched)
            {
                _result.Text = "Not applied (administrator approval was not given).";
                return;
            }

            if (run.ExitCode != 0)
            {
                _result.Text = run.ExitCode switch
                {
                    2 => "Not applied: a value was refused (see the tray log).",
                    5 => "Not applied: access denied.",
                    6 => "Not applied: user-settings.json could not be written.",
                    _ => $"Not applied (exit code {run.ExitCode}).",
                };
                return;
            }

            // "Applied" only when the service reports it.
            for (var i = 0; i < 10; i++)
            {
                await Task.Delay(500);
                var polled = await _poll();
                if (polled.Live && polled.Settings is { } reported && SettingsDraft.Matches(reported, desired))
                {
                    _current = reported;
                    Show(reported, firstChoice: false);
                    _result.Text = "Applied: the service reports the new settings.";
                    Log.Information("Settings applied: {Changes}", string.Join(" ", assignments));
                    return;
                }
            }

            _result.Text = "Saved, but the service has not reported the new settings yet (it applies them when it runs).";
        }
        finally
        {
            _apply.IsEnabled = true;
        }
    }

    private async Task RunPrivacyCheckAsync()
    {
        _privacy.Text = "Checking...";
        var run = await GuardianCliInvoker.RunAsync("--privacy-check --json", TimeSpan.FromSeconds(20));
        try
        {
            if (run.ExitCode == 0 && JsonNode.Parse(run.StdOut) is JsonObject o)
            {
                var telemetry = o["TelemetryOff"]?.GetValue<bool>() == true ? "off" : "on";
                var errors = o["ErrorReportsOff"]?.GetValue<bool>() == true ? "off" : "on";
                var notes = string.Join("\n", new[] { o["Notes"], o["LocalNotes"] }.OfType<JsonArray>().SelectMany(n => n).Select(x => "- " + x?.GetValue<string>()));
                _privacy.Text = $"Claude Code usage metrics: {telemetry}; error reports: {errors}.\n{notes}";
                return;
            }
        }
        catch (Exception ex) when (ex is System.Text.Json.JsonException or InvalidOperationException)
        {
            Log.Warning(ex, "Privacy check output not understood");
        }

        _privacy.Text = $"The check did not run ({(run.Launched ? $"exit code {run.ExitCode}" : run.StdErr)}).";
    }
}
