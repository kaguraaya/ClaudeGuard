using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using ClaudeGuard.Models;
using ClaudeGuard.Tray.Services;
using Serilog;

namespace ClaudeGuard.Tray.Windows;

/// <summary>
/// "Run Diagnostics" / "Validate Selected Adapter". Runs ClaudeGuard.exe
/// --diagnostics as a child process (elevated when possible, for an accurate
/// Permissions/Firewall picture) and renders the structured report it produces -
/// all of the actual checking happens in the guardian executable, never here.
/// </summary>
public sealed class DiagnosticsWindow : Window
{
    private readonly DataGrid _grid = new();
    private readonly TextBlock _summaryText = new() { Margin = new Thickness(0, 0, 0, 8), FontWeight = FontWeights.SemiBold };
    private readonly Button _runButton;

    public DiagnosticsWindow()
    {
        Title = "ClaudeGuard - Diagnostics";
        Width = 640;
        Height = 480;
        WindowStartupLocation = WindowStartupLocation.CenterScreen;

        var root = new DockPanel { Margin = new Thickness(16) };

        _runButton = new Button { Content = "Run Diagnostics", Width = 160, HorizontalAlignment = System.Windows.HorizontalAlignment.Left };
        _runButton.Click += async (_, _) => await RunAsync();
        DockPanel.SetDock(_runButton, Dock.Top);
        root.Children.Add(_runButton);

        DockPanel.SetDock(_summaryText, Dock.Top);
        root.Children.Add(_summaryText);

        _grid.Columns.Add(new DataGridTextColumn { Header = "Check", Binding = new System.Windows.Data.Binding("Name"), Width = 140 });
        _grid.Columns.Add(new DataGridTextColumn { Header = "Result", Binding = new System.Windows.Data.Binding("PassedText"), Width = 70 });
        _grid.Columns.Add(new DataGridTextColumn { Header = "Detail", Binding = new System.Windows.Data.Binding("Detail"), Width = new DataGridLength(1, DataGridLengthUnitType.Star) });
        _grid.LoadingRow += (_, e) =>
        {
            if (e.Row.Item is CheckRow row)
            {
                e.Row.Background = row.Passed ? new SolidColorBrush(System.Windows.Media.Color.FromArgb(40, 46, 160, 67)) : new SolidColorBrush(System.Windows.Media.Color.FromArgb(40, 218, 54, 51));
            }
        };
        root.Children.Add(_grid);

        Content = root;

        _ = RunAsync();
    }

    private sealed record CheckRow(string Name, bool Passed, string Detail)
    {
        public string PassedText => Passed ? "PASS" : "FAIL";
    }

    private async Task RunAsync()
    {
        Log.Information("DiagnosticsWindow: RunAsync starting");
        _runButton.IsEnabled = false;
        _summaryText.Text = "Running diagnostics...";
        _grid.ItemsSource = null;

        try
        {
            DiagnosticsReport? report = null;

            var elevatedResult = await GuardianCliInvoker.RunElevatedAsync("--diagnostics", TimeSpan.FromSeconds(30));
            if (elevatedResult.Launched)
            {
                // Elevated ShellExecute cannot redirect stdout - read the file the CLI
                // mode also writes for exactly this reason.
                if (File.Exists(GuardianPaths.LastDiagnosticsFile))
                {
                    report = JsonSerializer.Deserialize<DiagnosticsReport>(await File.ReadAllTextAsync(GuardianPaths.LastDiagnosticsFile));
                }
                else
                {
                    Log.Warning("DiagnosticsWindow: elevated run launched but {File} does not exist", GuardianPaths.LastDiagnosticsFile);
                }
            }
            else
            {
                // User declined the UAC prompt, or elevation failed - fall back to a
                // non-elevated run so the user still gets a (Permissions-check-flagged) report.
                Log.Information("DiagnosticsWindow: elevated run not launched ({StdErr}) - falling back to non-elevated run", elevatedResult.StdErr);
                var nonElevated = await GuardianCliInvoker.RunAsync("--diagnostics", TimeSpan.FromSeconds(30));
                if (!string.IsNullOrWhiteSpace(nonElevated.StdOut))
                {
                    report = JsonSerializer.Deserialize<DiagnosticsReport>(nonElevated.StdOut);
                }
                else
                {
                    Log.Warning("DiagnosticsWindow: non-elevated run produced no stdout (StdErr: {StdErr})", nonElevated.StdErr);
                }
            }

            if (report is null)
            {
                Log.Error("DiagnosticsWindow: no diagnostics report produced by either elevated or non-elevated run");
                _summaryText.Text = "Could not run diagnostics (ClaudeGuard.exe not found, or produced no report).";
                return;
            }

            Log.Information("DiagnosticsWindow: report received - OverallPassed={OverallPassed}, {FailedCount}/{TotalCount} checks failed",
                report.OverallPassed, report.Checks.Count(c => !c.Passed), report.Checks.Count);

            _summaryText.Text = report.OverallPassed
                ? $"All {report.Checks.Count} checks passed."
                : $"{report.Checks.Count(c => !c.Passed)} of {report.Checks.Count} checks failed.";

            _grid.ItemsSource = report.Checks.Select(c => new CheckRow(c.Name, c.Passed, c.Detail)).ToList();
        }
        catch (Exception ex)
        {
            Log.Error(ex, "DiagnosticsWindow: RunAsync failed");
            _summaryText.Text = $"Diagnostics failed: {ex.Message}";
        }
        finally
        {
            _runButton.IsEnabled = true;
        }
    }
}
