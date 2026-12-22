using System.Windows;
using System.Windows.Controls;
using ClaudeGuard.Interop;
using ClaudeGuard.Models;
using Serilog;

namespace ClaudeGuard.Tray.Windows;

/// <summary>
/// "Claude Security Policy" - lets the user enable/disable individual blocking rules
/// and switch between named profiles (e.g. a split-tunnel "Company VPN" profile that
/// ignores the public-IP country, vs a full-tunnel "Personal VPN" profile that
/// enforces it). Reads/writes security-policy.json via SecurityPolicyStore - the same
/// file VpnDetectionService.EvaluatePolicy re-reads on every health evaluation, so a
/// save here takes effect on the next check without a service restart. This window
/// makes no health/security decision itself; it only edits which of the service's own
/// health-check results are allowed to block Claude.
/// </summary>
public sealed class PolicyWindow : Window
{
    private readonly ComboBox _profileCombo = new();
    private readonly CheckBox _requireVpnAdapter = new() { Content = "Block Claude if VPN adapter is disconnected" };
    private readonly CheckBox _requireVpnTunnel = new() { Content = "Block Claude if VPN tunnel is unavailable" };
    private readonly CheckBox _requireVpnRoute = new() { Content = "Block Claude if VPN route is missing" };
    private readonly CheckBox _requireClaudeTraffic = new() { Content = "Block Claude if Claude traffic is not going through VPN" };
    private readonly CheckBox _blockOnIran = new() { Content = "Block Claude if public IP country is Iran" };
    private readonly CheckBox _blockOnIpChange = new() { Content = "Block Claude if public IP changes" };
    private readonly CheckBox _requireDns = new() { Content = "Block Claude if DNS leak is detected" };
    private readonly CheckBox _requireIPv6 = new() { Content = "Block Claude if IPv6 leak is detected" };
    private readonly CheckBox _blockOnGeoIpFailure = new() { Content = "Block Claude if GeoIP validation fails" };
    private readonly TextBlock _statusText = new() { Margin = new Thickness(0, 8, 0, 0), TextWrapping = TextWrapping.Wrap };

    private SecurityPolicyConfig _config = new();
    private bool _loading;

    public PolicyWindow()
    {
        Title = "ClaudeGuard - Claude Security Policy";
        Width = 540;
        SizeToContent = SizeToContent.Height;
        WindowStartupLocation = WindowStartupLocation.CenterScreen;

        var stack = new StackPanel { Margin = new Thickness(16) };

        stack.Children.Add(new TextBlock { Text = "Active profile:", FontWeight = FontWeights.SemiBold });
        _profileCombo.Margin = new Thickness(0, 4, 0, 8);
        _profileCombo.SelectionChanged += (_, _) => { if (!_loading) LoadSelectedProfileIntoCheckboxes(); };
        stack.Children.Add(_profileCombo);

        var profileButtons = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 12) };
        var newProfileButton = new Button { Content = "Duplicate As New Profile...", Width = 190 };
        newProfileButton.Click += (_, _) => DuplicateAsNewProfile();
        var deleteProfileButton = new Button { Content = "Delete Profile", Width = 120, Margin = new Thickness(8, 0, 0, 0) };
        deleteProfileButton.Click += (_, _) => DeleteSelectedProfile();
        profileButtons.Children.Add(newProfileButton);
        profileButtons.Children.Add(deleteProfileButton);
        stack.Children.Add(profileButtons);

        stack.Children.Add(new TextBlock { Text = "Claude Security Policy - rules for this profile:", FontWeight = FontWeights.SemiBold, Margin = new Thickness(0, 4, 0, 4) });
        stack.Children.Add(new TextBlock
        {
            Text = "Unchecked rules are reported (see Open Status / service log) but never block Claude - only checked rules do.",
            TextWrapping = TextWrapping.Wrap, Opacity = 0.75, Margin = new Thickness(0, 0, 0, 8)
        });

        foreach (var cb in new[] { _requireVpnAdapter, _requireVpnTunnel, _requireVpnRoute, _requireClaudeTraffic, _blockOnIran, _blockOnIpChange, _requireDns, _requireIPv6, _blockOnGeoIpFailure })
        {
            cb.Margin = new Thickness(0, 4, 0, 0);
            stack.Children.Add(cb);
        }

        var buttonPanel = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = System.Windows.HorizontalAlignment.Right, Margin = new Thickness(0, 16, 0, 0) };
        var saveButton = new Button { Content = "Save", Width = 100 };
        saveButton.Click += (_, _) => Save();
        var closeButton = new Button { Content = "Close", Width = 100, Margin = new Thickness(8, 0, 0, 0) };
        closeButton.Click += (_, _) => Close();
        buttonPanel.Children.Add(saveButton);
        buttonPanel.Children.Add(closeButton);
        stack.Children.Add(buttonPanel);

        stack.Children.Add(_statusText);

        Content = stack;

        Load();
    }

    private void Load()
    {
        try
        {
            _config = SecurityPolicyStore.Load();
            _loading = true;
            _profileCombo.ItemsSource = _config.Profiles.Select(p => p.Name).ToList();
            _profileCombo.SelectedItem = _config.ActiveProfile;
            if (_profileCombo.SelectedItem is null && _profileCombo.Items.Count > 0)
            {
                _profileCombo.SelectedIndex = 0;
            }

            _loading = false;
            LoadSelectedProfileIntoCheckboxes();
            Log.Information("PolicyWindow: loaded {Count} profile(s), active = '{Active}'", _config.Profiles.Count, _config.ActiveProfile);
        }
        catch (Exception ex)
        {
            Log.Error(ex, "PolicyWindow: failed to load security policy");
            _statusText.Text = $"Failed to load security policy: {ex.Message}";
        }
    }

    private SecurityProfile? SelectedProfile()
    {
        var name = _profileCombo.SelectedItem as string;
        return name is null ? null : _config.Profiles.FirstOrDefault(p => p.Name == name);
    }

    private void LoadSelectedProfileIntoCheckboxes()
    {
        var profile = SelectedProfile();
        if (profile is null)
        {
            return;
        }

        _requireVpnAdapter.IsChecked = profile.RequireVpnAdapter;
        _requireVpnTunnel.IsChecked = profile.RequireVpnTunnel;
        _requireVpnRoute.IsChecked = profile.RequireVpnRoute;
        _requireClaudeTraffic.IsChecked = profile.RequireClaudeTrafficThroughVpn;
        _blockOnIran.IsChecked = profile.BlockOnIranGeoIp;
        _blockOnIpChange.IsChecked = profile.BlockOnPublicIpChange;
        _requireDns.IsChecked = profile.RequireDnsProtection;
        _requireIPv6.IsChecked = profile.RequireIPv6Protection;
        _blockOnGeoIpFailure.IsChecked = profile.BlockOnGeoIpFailure;
    }

    private void ApplyCheckboxesToProfile(SecurityProfile profile)
    {
        profile.RequireVpnAdapter = _requireVpnAdapter.IsChecked == true;
        profile.RequireVpnTunnel = _requireVpnTunnel.IsChecked == true;
        profile.RequireVpnRoute = _requireVpnRoute.IsChecked == true;
        profile.RequireClaudeTrafficThroughVpn = _requireClaudeTraffic.IsChecked == true;
        profile.BlockOnIranGeoIp = _blockOnIran.IsChecked == true;
        profile.BlockOnPublicIpChange = _blockOnIpChange.IsChecked == true;
        profile.RequireDnsProtection = _requireDns.IsChecked == true;
        profile.RequireIPv6Protection = _requireIPv6.IsChecked == true;
        profile.BlockOnGeoIpFailure = _blockOnGeoIpFailure.IsChecked == true;
    }

    private void DuplicateAsNewProfile()
    {
        var current = SelectedProfile();
        if (current is null)
        {
            return;
        }

        const string baseName = "Custom";
        var name = baseName;
        var suffix = 1;
        while (_config.Profiles.Any(p => string.Equals(p.Name, name, StringComparison.OrdinalIgnoreCase)))
        {
            name = $"{baseName} {++suffix}";
        }

        var copy = new SecurityProfile
        {
            Name = name,
            RequireVpnAdapter = current.RequireVpnAdapter,
            RequireVpnTunnel = current.RequireVpnTunnel,
            RequireVpnRoute = current.RequireVpnRoute,
            RequireClaudeTrafficThroughVpn = current.RequireClaudeTrafficThroughVpn,
            BlockOnIranGeoIp = current.BlockOnIranGeoIp,
            BlockOnPublicIpChange = current.BlockOnPublicIpChange,
            RequireDnsProtection = current.RequireDnsProtection,
            RequireIPv6Protection = current.RequireIPv6Protection,
            BlockOnGeoIpFailure = current.BlockOnGeoIpFailure
        };

        _config.Profiles.Add(copy);
        _loading = true;
        _profileCombo.ItemsSource = _config.Profiles.Select(p => p.Name).ToList();
        _profileCombo.SelectedItem = copy.Name;
        _loading = false;
        LoadSelectedProfileIntoCheckboxes();
        Log.Information("PolicyWindow: duplicated profile '{Source}' as new profile '{New}'", current.Name, copy.Name);
        _statusText.Text = $"Created new profile '{copy.Name}' (a copy of '{current.Name}'). Click Save to persist it.";
    }

    private void DeleteSelectedProfile()
    {
        var profile = SelectedProfile();
        if (profile is null)
        {
            return;
        }

        if (_config.Profiles.Count <= 1)
        {
            System.Windows.MessageBox.Show("At least one profile must remain.", "Delete Profile", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        var confirm = System.Windows.MessageBox.Show($"Delete profile '{profile.Name}'?", "Delete Profile", MessageBoxButton.YesNo, MessageBoxImage.Warning);
        if (confirm != MessageBoxResult.Yes)
        {
            Log.Debug("PolicyWindow: delete of profile '{Name}' cancelled by user", profile.Name);
            return;
        }

        _config.Profiles.Remove(profile);
        if (string.Equals(_config.ActiveProfile, profile.Name, StringComparison.OrdinalIgnoreCase))
        {
            _config.ActiveProfile = _config.Profiles[0].Name;
        }

        _loading = true;
        _profileCombo.ItemsSource = _config.Profiles.Select(p => p.Name).ToList();
        _profileCombo.SelectedItem = _config.ActiveProfile;
        _loading = false;
        LoadSelectedProfileIntoCheckboxes();

        try
        {
            SecurityPolicyStore.Save(_config);
            Log.Information("PolicyWindow: deleted profile '{Name}'", profile.Name);
            _statusText.Text = $"Profile '{profile.Name}' deleted.";
        }
        catch (Exception ex)
        {
            Log.Error(ex, "PolicyWindow: failed to save after deleting profile '{Name}'", profile.Name);
            _statusText.Text = $"Failed to save: {ex.Message}";
        }
    }

    private void Save()
    {
        var profile = SelectedProfile();
        if (profile is null)
        {
            _statusText.Text = "Select a profile first.";
            return;
        }

        ApplyCheckboxesToProfile(profile);
        _config.ActiveProfile = profile.Name;

        try
        {
            SecurityPolicyStore.Save(_config);
            Log.Information(
                "PolicyWindow: saved policy - active profile '{Active}' (VpnAdapter={A}, VpnTunnel={B}, VpnRoute={C}, ClaudeTraffic={D}, Iran={E}, IpChange={F}, Dns={G}, IPv6={H}, GeoIpFail={I}), {Count} profile(s) total",
                _config.ActiveProfile, profile.RequireVpnAdapter, profile.RequireVpnTunnel, profile.RequireVpnRoute, profile.RequireClaudeTrafficThroughVpn,
                profile.BlockOnIranGeoIp, profile.BlockOnPublicIpChange, profile.RequireDnsProtection, profile.RequireIPv6Protection, profile.BlockOnGeoIpFailure,
                _config.Profiles.Count);
            _statusText.Text = $"Saved. '{profile.Name}' is now the active profile - the next health evaluation (within a few seconds) will use it.";
        }
        catch (Exception ex)
        {
            Log.Error(ex, "PolicyWindow: failed to save security policy");
            _statusText.Text = $"Failed to save: {ex.Message}";
        }
    }
}
