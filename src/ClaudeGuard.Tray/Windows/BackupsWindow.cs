using System.Windows;
using System.Windows.Controls;
using ClaudeGuard.Tray.Services;
using Serilog;

namespace ClaudeGuard.Tray.Windows;

/// <summary>
/// Browses the timestamped backup snapshots the service creates under
/// %ProgramData%\ClaudeGuard\Backups\ before each new lockdown episode, and lets
/// the user restore any one of them - by launching
/// `ClaudeGuard.exe --restore-backup &lt;path&gt;` elevated. The actual restore
/// logic lives entirely in BackupBundleService inside the guardian executable.
/// </summary>
public sealed class BackupsWindow : Window
{
    private readonly ListBox _list = new();
    private readonly TextBlock _statusText = new() { Margin = new Thickness(0, 8, 0, 0), TextWrapping = TextWrapping.Wrap };

    public BackupsWindow()
    {
        Title = "ClaudeGuard - Backups";
        Width = 560;
        Height = 420;
        WindowStartupLocation = WindowStartupLocation.CenterScreen;

        var root = new DockPanel { Margin = new Thickness(16) };

        var buttonBar = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = System.Windows.HorizontalAlignment.Right, Margin = new Thickness(0, 8, 0, 0) };
        var restoreButton = new Button { Content = "Restore Selected Backup", Width = 180 };
        restoreButton.Click += async (_, _) => await RestoreSelectedAsync();
        var openFolderButton = new Button { Content = "Open Folder", Width = 120 };
        openFolderButton.Click += (_, _) => OpenFolder();
        buttonBar.Children.Add(restoreButton);
        buttonBar.Children.Add(openFolderButton);
        DockPanel.SetDock(buttonBar, Dock.Bottom);
        root.Children.Add(buttonBar);

        DockPanel.SetDock(_statusText, Dock.Bottom);
        root.Children.Add(_statusText);

        root.Children.Add(_list);
        Content = root;

        LoadBackups();
    }

    private void LoadBackups()
    {
        _list.Items.Clear();

        if (!Directory.Exists(GuardianPaths.BackupsDir))
        {
            Log.Debug("BackupsWindow: backups directory {Dir} does not exist yet", GuardianPaths.BackupsDir);
            _statusText.Text = "No backups have been created yet.";
            return;
        }

        List<string> snapshots;
        try
        {
            snapshots = Directory.GetDirectories(GuardianPaths.BackupsDir)
                .OrderByDescending(d => d)
                .ToList();
        }
        catch (Exception ex)
        {
            Log.Error(ex, "BackupsWindow: failed to enumerate {Dir}", GuardianPaths.BackupsDir);
            _statusText.Text = $"Failed to list backups: {ex.Message}";
            return;
        }

        if (snapshots.Count == 0)
        {
            _statusText.Text = "No backups have been created yet.";
            return;
        }

        foreach (var snapshot in snapshots)
        {
            _list.Items.Add(new ListBoxItem { Content = Path.GetFileName(snapshot), Tag = snapshot });
        }

        _list.SelectedIndex = 0;
        Log.Information("BackupsWindow: loaded {Count} backup snapshot(s) from {Dir}", snapshots.Count, GuardianPaths.BackupsDir);
        _statusText.Text = $"{snapshots.Count} backup snapshot(s) found. A new one is captured automatically each time protection engages.";
    }

    private async Task RestoreSelectedAsync()
    {
        if (_list.SelectedItem is not ListBoxItem { Tag: string snapshotPath })
        {
            Log.Debug("BackupsWindow: RestoreSelectedAsync called with no list selection");
            _statusText.Text = "Select a backup in the list first.";
            return;
        }

        var confirm = System.Windows.MessageBox.Show(
            $"Restore from backup '{Path.GetFileName(snapshotPath)}'? This clears ClaudeGuard's firewall rules, resets DNS to " +
            "DHCP on all adapters, and re-enables IPv6 on all adapters. Route table entries are not replayed. Requires an administrator prompt.",
            "Restore Backup", MessageBoxButton.YesNo, MessageBoxImage.Question);
        if (confirm != MessageBoxResult.Yes)
        {
            Log.Debug("BackupsWindow: user declined restore confirmation for {SnapshotPath}", snapshotPath);
            return;
        }

        Log.Information("BackupsWindow: restoring backup {SnapshotPath}", snapshotPath);
        var result = await GuardianCliInvoker.RunElevatedAsync($"--restore-backup \"{snapshotPath}\"", TimeSpan.FromSeconds(30));
        Log.Information("BackupsWindow: restore result Launched={Launched}, ExitCode={ExitCode}, StdErr={StdErr}", result.Launched, result.ExitCode, result.StdErr);
        _statusText.Text = result.Launched && result.ExitCode == 0
            ? "Backup restored successfully."
            : "Restore did not complete successfully - see the log file for details.";
    }

    private static void OpenFolder()
    {
        try
        {
            Directory.CreateDirectory(GuardianPaths.BackupsDir);
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(GuardianPaths.BackupsDir) { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            Log.Warning(ex, "BackupsWindow: failed to open backups folder {Dir}", GuardianPaths.BackupsDir);
        }
    }
}
