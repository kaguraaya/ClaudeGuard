using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Windows;
using System.Windows.Controls;
using ClaudeGuard.Tray.Services;
using Serilog;

namespace ClaudeGuard.Tray.Windows;

/// <summary>
/// Editor for the configuration fields the Tray is responsible for (VPN client
/// executable names, DNS kill-switch addresses, public IP providers, watchdog
/// interval, logging level). VPN adapter selection is deliberately NOT here - use
/// "Select VPN Adapter..." instead, which persists a structured, multi-identifier
/// selection rather than a typed-in pattern. Reads/writes appsettings.json directly
/// (as a JsonNode tree, to preserve any fields this editor doesn't know about) - a
/// plain config-file edit, not protection logic.
/// </summary>
public sealed class ConfigWindow : Window
{
    private readonly TextBox _vpnClientExecutablesBox = new();
    private readonly TextBox _dnsKillSwitchBox = new();
    private readonly TextBox _publicIpProvidersBox = new();
    private readonly TextBox _watchdogIntervalBox = new();
    private readonly ComboBox _logLevelCombo = new();
    private readonly CheckBox _killClaudeOnBreachCheck = new() { Content = "Kill Claude when the VPN becomes unhealthy (uncheck to only block its traffic and notify)" };
    private readonly TextBlock _statusText = new() { Margin = new Thickness(0, 8, 0, 0) };

    private readonly string? _appSettingsPath;

    public ConfigWindow()
    {
        Title = "ClaudeGuard - Configuration";
        Width = 520;
        SizeToContent = SizeToContent.Height;
        WindowStartupLocation = WindowStartupLocation.CenterScreen;

        _appSettingsPath = GuardianPaths.AppSettingsFile();

        var stack = new StackPanel { Margin = new Thickness(16) };

        stack.Children.Add(Labeled("VPN client executable names (comma-separated, e.g. FortiClient.exe, FortiTray.exe):", _vpnClientExecutablesBox));
        stack.Children.Add(Labeled("DNS kill-switch addresses (comma-separated):", _dnsKillSwitchBox));
        stack.Children.Add(Labeled("Public IP providers (comma-separated URLs):", _publicIpProvidersBox));
        stack.Children.Add(Labeled("Watchdog interval (seconds):", _watchdogIntervalBox));

        _logLevelCombo.ItemsSource = new[] { "Verbose", "Debug", "Information", "Warning", "Error", "Fatal" };
        stack.Children.Add(Labeled("Logging level:", _logLevelCombo));

        stack.Children.Add(_killClaudeOnBreachCheck);


        var buttonPanel = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = System.Windows.HorizontalAlignment.Right, Margin = new Thickness(0, 12, 0, 0) };
        var saveButton = new Button { Content = "Save", Width = 100 };
        saveButton.Click += (_, _) => Save();
        var cancelButton = new Button { Content = "Cancel", Width = 100 };
        cancelButton.Click += (_, _) => Close();
        buttonPanel.Children.Add(saveButton);
        buttonPanel.Children.Add(cancelButton);
        stack.Children.Add(buttonPanel);

        stack.Children.Add(_statusText);

        if (_appSettingsPath is null)
        {
            Log.Warning("ConfigWindow: appsettings.json could not be located");
            _statusText.Text = "appsettings.json could not be located - install ClaudeGuard first.";
            foreach (var child in stack.Children.OfType<UIElement>())
            {
                child.IsEnabled = false;
            }
            cancelButton.IsEnabled = true;
        }
        else
        {
            Load();
        }

        Content = stack;
    }

    private static StackPanel Labeled(string label, System.Windows.Controls.Control control)
    {
        var panel = new StackPanel { Margin = new Thickness(0, 6, 0, 0) };
        panel.Children.Add(new TextBlock { Text = label, TextWrapping = TextWrapping.Wrap });
        control.Margin = new Thickness(0, 4, 0, 0);
        panel.Children.Add(control);
        return panel;
    }

    private void Load()
    {
        try
        {
            var json = JsonNode.Parse(File.ReadAllText(_appSettingsPath!));

            _vpnClientExecutablesBox.Text = JoinArray(json?["Vpn"]?["VpnClientExecutables"]);
            _dnsKillSwitchBox.Text = JoinArray(json?["Dns"]?["KillSwitchDns"]);
            _publicIpProvidersBox.Text = JoinArray(json?["Vpn"]?["PublicIpProviders"]);
            _watchdogIntervalBox.Text = json?["Vpn"]?["WatchdogIntervalSeconds"]?.GetValue<int>().ToString() ?? "10";
            _logLevelCombo.SelectedItem = json?["Serilog"]?["MinimumLevel"]?.GetValue<string>() ?? "Information";

            _killClaudeOnBreachCheck.IsChecked = json?["Claude"]?["KillProcessOnBreach"]?.GetValue<bool>() ?? true;


            Log.Information("ConfigWindow: loaded configuration from {Path}", _appSettingsPath);
        }
        catch (Exception ex)
        {
            Log.Error(ex, "ConfigWindow: failed to load configuration from {Path}", _appSettingsPath);
            _statusText.Text = $"Failed to load configuration: {ex.Message}";
        }
    }

    private static string JoinArray(JsonNode? node)
    {
        if (node is not JsonArray array)
        {
            return string.Empty;
        }

        return string.Join(", ", array.Select(n => n?.GetValue<string>() ?? string.Empty));
    }

    private static JsonArray SplitToArray(string text) =>
        new JsonArray(text.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(s => (JsonNode)JsonValue.Create(s))
            .ToArray());

    private void Save()
    {
        if (_appSettingsPath is null)
        {
            return;
        }

        if (!int.TryParse(_watchdogIntervalBox.Text, out var watchdogSeconds) || watchdogSeconds < 2)
        {
            Log.Debug("ConfigWindow: rejected invalid watchdog interval input '{Input}'", _watchdogIntervalBox.Text);
            _statusText.Text = "Watchdog interval must be a whole number of seconds (minimum 2).";
            return;
        }

        try
        {
            var json = JsonNode.Parse(File.ReadAllText(_appSettingsPath)) ?? new JsonObject();

            json["Vpn"] ??= new JsonObject();
            json["Vpn"]!["VpnClientExecutables"] = SplitToArray(_vpnClientExecutablesBox.Text);
            json["Vpn"]!["PublicIpProviders"] = SplitToArray(_publicIpProvidersBox.Text);
            json["Vpn"]!["WatchdogIntervalSeconds"] = watchdogSeconds;

            json["Dns"] ??= new JsonObject();
            json["Dns"]!["KillSwitchDns"] = SplitToArray(_dnsKillSwitchBox.Text);

            json["Claude"] ??= new JsonObject();
            json["Claude"]!["KillProcessOnBreach"] = _killClaudeOnBreachCheck.IsChecked == true;


            json["Serilog"] ??= new JsonObject();
            json["Serilog"]!["MinimumLevel"] = _logLevelCombo.SelectedItem as string ?? "Information";

            var content = json.ToJsonString(new JsonSerializerOptions { WriteIndented = true });

            try
            {
                File.WriteAllText(_appSettingsPath, content);
                Log.Information("ConfigWindow: saved configuration to {Path}", _appSettingsPath);
                _statusText.Text = "Saved. Restart the service (see tray menu) for changes to take effect.";
            }
            catch (UnauthorizedAccessException)
            {
                // appsettings.json lives under Program Files, not writable by a
                // standard user - write to a temp file and copy it into place via one
                // elevated command instead of running the whole Tray elevated.
                Log.Information("ConfigWindow: direct write to {Path} denied (UnauthorizedAccessException) - falling back to elevated write", _appSettingsPath);
                if (!TryElevatedWrite(content))
                {
                    Log.Warning("ConfigWindow: elevated write to {Path} failed or was cancelled", _appSettingsPath);
                    _statusText.Text = "Save requires administrator approval - the elevation prompt was cancelled or failed.";
                    return;
                }

                Log.Information("ConfigWindow: saved configuration via elevated write to {Path}", _appSettingsPath);
                _statusText.Text = "Saved (elevated). Restart the service (see tray menu) for changes to take effect.";
            }
        }
        catch (Exception ex)
        {
            Log.Error(ex, "ConfigWindow: failed to save configuration to {Path}", _appSettingsPath);
            _statusText.Text = $"Failed to save: {ex.Message}";
        }
    }

    private bool TryElevatedWrite(string content)
    {
        var tempPath = Path.Combine(Path.GetTempPath(), $"appsettings-{Guid.NewGuid():N}.json");
        try
        {
            File.WriteAllText(tempPath, content);

            var psi = new ProcessStartInfo(
                "powershell.exe",
                $"-NoProfile -NonInteractive -Command \"Copy-Item -Path '{tempPath}' -Destination '{_appSettingsPath}' -Force\"")
            {
                UseShellExecute = true,
                Verb = "runas",
                WindowStyle = ProcessWindowStyle.Hidden
            };

            using var process = Process.Start(psi);
            process?.WaitForExit(15000);
            var succeeded = process is { ExitCode: 0 };
            if (!succeeded)
            {
                Log.Warning("ConfigWindow: elevated Copy-Item exited with code {ExitCode}", process?.ExitCode.ToString() ?? "(process null)");
            }
            return succeeded;
        }
        catch (System.ComponentModel.Win32Exception ex)
        {
            Log.Warning(ex, "ConfigWindow: elevated write UAC prompt was cancelled or launch failed");
            return false;
        }
        finally
        {
            try { File.Delete(tempPath); } catch (Exception ex) { Log.Debug(ex, "ConfigWindow: failed to delete temp file {TempPath}", tempPath); }
        }
    }
}
