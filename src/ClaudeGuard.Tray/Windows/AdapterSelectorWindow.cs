using System.Net.NetworkInformation;
using System.Windows;
using System.Windows.Controls;
using ClaudeGuard.Interop;
using ClaudeGuard.Models;
using ClaudeGuard.Tray.Models;
using ClaudeGuard.Tray.Services;
using Serilog;

namespace ClaudeGuard.Tray.Windows;

/// <summary>
/// Graphical VPN adapter selector - replaces manually typing adapter names into
/// appsettings.json. Enumerates every adapter (AdapterEnumerationService, pure
/// read-only inspection), lets the user filter/inspect/select one, and persists a
/// structured, multi-identifier selection (GUID, MAC, description, index, alias) via
/// VpnAdapterSelectionStore - the same store VpnDetectionService reads. This window
/// makes no health/security decision; it only writes what the user picked.
/// </summary>
public sealed class AdapterSelectorWindow : Window
{
    private readonly DataGrid _grid = new();
    private readonly CheckBox _vpnOnlyFilter = new() { Content = "Show only VPN adapters", Margin = new Thickness(0, 0, 16, 0) };
    private readonly TextBlock _statusText = new() { Margin = new Thickness(0, 8, 0, 0), TextWrapping = TextWrapping.Wrap };
    private List<AdapterInfo> _allAdapters = new();

    public AdapterSelectorWindow()
    {
        Title = "ClaudeGuard - Select VPN Adapter";
        Width = 1000;
        Height = 560;
        WindowStartupLocation = WindowStartupLocation.CenterScreen;

        var root = new DockPanel { Margin = new Thickness(16) };

        var filterBar = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 8) };
        _vpnOnlyFilter.Checked += (_, _) => ApplyFilter();
        _vpnOnlyFilter.Unchecked += (_, _) => ApplyFilter();
        filterBar.Children.Add(_vpnOnlyFilter);
        var refreshButton = new Button { Content = "Refresh" };
        refreshButton.Click += async (_, _) => await LoadAdaptersAsync();
        filterBar.Children.Add(refreshButton);
        DockPanel.SetDock(filterBar, Dock.Top);
        root.Children.Add(filterBar);

        var buttonBar = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = System.Windows.HorizontalAlignment.Right, Margin = new Thickness(0, 8, 0, 0) };
        var selectButton = new Button { Content = "Select This Adapter", Width = 160 };
        selectButton.Click += (_, _) => SelectCurrentAdapter();
        var validateButton = new Button { Content = "Validate Selected Adapter", Width = 180 };
        validateButton.Click += (_, _) => ValidateCurrentAdapter();
        buttonBar.Children.Add(selectButton);
        buttonBar.Children.Add(validateButton);
        DockPanel.SetDock(buttonBar, Dock.Bottom);
        root.Children.Add(buttonBar);

        DockPanel.SetDock(_statusText, Dock.Bottom);
        root.Children.Add(_statusText);

        BuildColumns();
        root.Children.Add(_grid);

        Content = root;

        _ = LoadAdaptersAsync();
    }

    private void BuildColumns()
    {
        void Col(string header, string path, double width = 130) =>
            _grid.Columns.Add(new DataGridTextColumn { Header = header, Binding = new System.Windows.Data.Binding(path), Width = width });

        Col("", nameof(AdapterInfo.IconGlyph), 30);
        Col("Friendly Name", nameof(AdapterInfo.FriendlyName), 140);
        Col("Description", nameof(AdapterInfo.InterfaceDescription), 220);
        Col("Type", nameof(AdapterInfo.InterfaceType), 90);
        Col("Status", nameof(AdapterInfo.InterfaceStatus), 80);
        Col("Manufacturer", nameof(AdapterInfo.Manufacturer), 110);
        Col("MAC", nameof(AdapterInfo.MacAddress), 110);
        Col("Index", nameof(AdapterInfo.InterfaceIndex), 50);
        Col("GUID", nameof(AdapterInfo.InterfaceGuid), 210);
        Col("IPv4", nameof(AdapterInfo.IPv4Address), 100);
        Col("IPv6", nameof(AdapterInfo.IPv6Address), 140);
        Col("Gateway", nameof(AdapterInfo.Gateway), 100);
        Col("DNS Servers", nameof(AdapterInfo.DnsServers), 160);
        Col("Driver", nameof(AdapterInfo.DriverDescription), 140);
        Col("VPN Hint", nameof(AdapterInfo.MatchedVendorHint), 100);
    }

    private async Task LoadAdaptersAsync()
    {
        _statusText.Text = "Loading adapters...";
        _grid.ItemsSource = null;

        Log.Information("AdapterSelectorWindow: LoadAdaptersAsync starting");
        List<AdapterInfo> adapters;
        try
        {
            // Off the UI thread and time-bounded: a slow/hung WMI call (see
            // AdapterEnumerationService) must never freeze this window or leave it
            // looking like "no adapters" when enumeration is simply still running.
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            adapters = await Task.Run(() => AdapterEnumerationService.EnumerateAll(), cts.Token);
        }
        catch (OperationCanceledException)
        {
            Log.Error("AdapterSelectorWindow: LoadAdaptersAsync timed out after 15s enumerating adapters");
            _statusText.Text = "Timed out enumerating network adapters (WMI may be slow or unresponsive). Click Refresh to try again.";
            return;
        }
        catch (Exception ex)
        {
            Log.Error(ex, "AdapterSelectorWindow: LoadAdaptersAsync failed to enumerate adapters");
            _statusText.Text = $"Failed to enumerate network adapters: {ex.Message}";
            return;
        }

        Log.Information("AdapterSelectorWindow: enumerated {Count} adapter(s)", adapters.Count);
        _allAdapters = adapters;
        ApplyFilter();

        if (_allAdapters.Count == 0)
        {
            Log.Warning("AdapterSelectorWindow: zero adapters returned - UI will show empty grid");
            _statusText.Text = "No network adapters were found on this system.";
            return;
        }

        var existing = VpnAdapterSelectionStore.Load();
        AdapterInfo? preSelect = null;

        if (!existing.IsEmpty)
        {
            preSelect = _allAdapters.FirstOrDefault(a =>
                (existing.Guid is not null && string.Equals(a.InterfaceGuid, existing.Guid, StringComparison.OrdinalIgnoreCase)) ||
                (existing.MacAddress is not null && string.Equals(a.MacAddress, existing.MacAddress, StringComparison.OrdinalIgnoreCase)));
        }

        preSelect ??= _allAdapters.FirstOrDefault(a => a.IsLikelyVpn);

        if (preSelect is not null)
        {
            _grid.SelectedItem = preSelect;
            _statusText.Text = existing.IsEmpty
                ? $"Auto-detected likely VPN adapter: '{preSelect.FriendlyName}' (matched vendor hint: {preSelect.MatchedVendorHint}). Review and click 'Select This Adapter' to confirm."
                : $"Currently selected adapter: '{preSelect.FriendlyName}'.";
        }
        else
        {
            _statusText.Text = $"{_allAdapters.Count} adapter(s) found. No VPN adapter could be auto-detected - select one manually below.";
        }
    }

    private void ApplyFilter()
    {
        _grid.ItemsSource = _vpnOnlyFilter.IsChecked == true
            ? _allAdapters.Where(a => a.IsLikelyVpn).ToList()
            : _allAdapters;
    }

    private void SelectCurrentAdapter()
    {
        if (_grid.SelectedItem is not AdapterInfo adapter)
        {
            Log.Debug("AdapterSelectorWindow: SelectCurrentAdapter called with no grid selection");
            _statusText.Text = "Select an adapter in the list first.";
            return;
        }

        var selection = new VpnAdapterSelection
        {
            Guid = adapter.InterfaceGuid,
            InterfaceIndex = adapter.InterfaceIndex,
            Description = adapter.InterfaceDescription,
            FriendlyName = adapter.FriendlyName,
            MacAddress = adapter.MacAddress,
            LastKnownAlias = adapter.FriendlyName
        };

        try
        {
            VpnAdapterSelectionStore.Save(selection);
            Log.Information("AdapterSelectorWindow: saved adapter selection '{FriendlyName}' (GUID={Guid}, MAC={Mac})", adapter.FriendlyName, adapter.InterfaceGuid, adapter.MacAddress);
            _statusText.Text = $"'{adapter.FriendlyName}' saved as the VPN adapter. Restart the service (see tray menu) for it to take effect immediately, " +
                                "or it will be picked up on the next health check.";
        }
        catch (Exception ex)
        {
            Log.Error(ex, "AdapterSelectorWindow: failed to save adapter selection for '{FriendlyName}'", adapter.FriendlyName);
            _statusText.Text = $"Failed to save the selected adapter: {ex.Message}";
        }
    }

    private void ValidateCurrentAdapter()
    {
        if (_grid.SelectedItem is not AdapterInfo adapter)
        {
            Log.Debug("AdapterSelectorWindow: ValidateCurrentAdapter called with no grid selection");
            _statusText.Text = "Select an adapter in the list first.";
            return;
        }

        Log.Information("AdapterSelectorWindow: validating adapter '{FriendlyName}'", adapter.FriendlyName);

        // Persist the selection first so the diagnostics run (which re-resolves the
        // adapter the same way the service does) actually tests THIS adapter.
        SelectCurrentAdapter();

        var diagnostics = new DiagnosticsWindow();
        diagnostics.Show();
        diagnostics.Activate();
    }
}
