using System.Windows;
using System.Windows.Controls;
using ClaudeGuard.Models;
using ClaudeGuard.Tray.Services;
using Serilog;

namespace ClaudeGuard.Tray.Windows;

/// <summary>
/// Live status dashboard. Everything shown here is read directly from the service's
/// own status.json (via StatusPoller) plus Windows's own service status - this window
/// computes nothing about VPN health itself.
/// </summary>
public sealed class StatusWindow : Window
{
    private readonly TextBlock _serviceStatusText = new();
    private readonly TextBlock _vpnHealthText = new();
    private readonly TextBlock _adapterText = new();
    private readonly TextBlock _dnsText = new();
    private readonly TextBlock _ipv6Text = new();
    private readonly TextBlock _firewallText = new();
    private readonly TextBlock _claudeText = new();
    private readonly TextBlock _publicIpText = new();
    private readonly TextBlock _countryText = new();
    private readonly TextBlock _lastCheckText = new();
    private readonly TextBlock _failureReasonsText = new() { TextWrapping = TextWrapping.Wrap };

    public StatusWindow()
    {
        Title = "ClaudeGuard - Status";
        Width = 480;
        SizeToContent = SizeToContent.Height;
        WindowStartupLocation = WindowStartupLocation.CenterScreen;
        ResizeMode = ResizeMode.NoResize;

        var grid = new Grid { Margin = new Thickness(16) };
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(160) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

        void AddRow(string label, TextBlock valueBlock)
        {
            int row = grid.RowDefinitions.Count;
            grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            var labelBlock = new TextBlock { Text = label, FontWeight = FontWeights.SemiBold, Margin = new Thickness(0, 4, 12, 4) };
            Grid.SetRow(labelBlock, row);
            Grid.SetColumn(labelBlock, 0);
            grid.Children.Add(labelBlock);

            valueBlock.Margin = new Thickness(0, 4, 0, 4);
            Grid.SetRow(valueBlock, row);
            Grid.SetColumn(valueBlock, 1);
            grid.Children.Add(valueBlock);
        }

        AddRow("Service status:", _serviceStatusText);
        AddRow("VPN healthy:", _vpnHealthText);
        AddRow("VPN adapter:", _adapterText);
        AddRow("DNS locked down:", _dnsText);
        AddRow("IPv6 locked:", _ipv6Text);
        AddRow("Firewall locked down:", _firewallText);
        AddRow("Claude running:", _claudeText);
        AddRow("Public IP:", _publicIpText);
        AddRow("Country:", _countryText);
        AddRow("Last health check:", _lastCheckText);
        AddRow("Reason(s):", _failureReasonsText);

        Content = grid;

        UpdateFromPoll(StatusPoller.Poll());
    }

    public void UpdateFromPoll(PolledStatus polled)
    {
        try
        {
            Dispatcher.Invoke(() => ApplyPoll(polled));
        }
        catch (Exception ex)
        {
            Log.Error(ex, "StatusWindow: UpdateFromPoll failed to apply polled status to the UI");
        }
    }

    private void ApplyPoll(PolledStatus polled)
    {
        _serviceStatusText.Text = polled.ServiceStatus?.ToString() ?? "Not installed / inaccessible";

        var snapshot = polled.Snapshot;
        if (snapshot is null)
        {
            Log.Debug("StatusWindow: no status snapshot available - showing 'Unknown' fields");
            _vpnHealthText.Text = "Unknown";
            _adapterText.Text = "Unknown";
            _dnsText.Text = "Unknown";
            _ipv6Text.Text = "Unknown";
            _firewallText.Text = "Unknown";
            _claudeText.Text = "Unknown";
            _publicIpText.Text = "Unknown";
            _countryText.Text = "Unknown";
            _lastCheckText.Text = "Never";
            _failureReasonsText.Text = "-";
            return;
        }

        _vpnHealthText.Text = snapshot.VpnHealthy ? "Yes" : "No";
        _adapterText.Text = string.IsNullOrEmpty(snapshot.VpnAdapterName) ? "None identified" : $"{snapshot.VpnAdapterName} ({snapshot.VpnAdapterDescription})";
        _dnsText.Text = snapshot.DnsLockedDown ? "Yes" : "No";
        _ipv6Text.Text = snapshot.IPv6Locked ? "Yes" : "No";
        _firewallText.Text = snapshot.FirewallLockedDown ? "Yes" : "No";
        _claudeText.Text = snapshot.ClaudeRunning ? "Yes" : "No";
        _publicIpText.Text = snapshot.PublicIp ?? "Unknown";
        _countryText.Text = snapshot.CountryCode ?? "Unknown";
        _lastCheckText.Text = snapshot.LastCheckUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss");
        _failureReasonsText.Text = snapshot.FailureReasons.Count > 0 ? string.Join("; ", snapshot.FailureReasons) : "-";
    }
}
