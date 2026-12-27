using System.Windows;
using System.Windows.Controls;
using ClaudeGuard.Tray.Services;
using Serilog;

namespace ClaudeGuard.Tray.Windows;

/// <summary>
/// Status window (v0.3). Shows only what the service reports: its protection state, the
/// verified path(s), what the WFP query says about the protected apps, the rule check, and
/// the notes that say what was and was not checked. It computes nothing itself. The
/// inherited backend's fields (VPN healthy, DNS/IPv6 lock, public IP, country) are not shown:
/// the WFP backend does not produce them, and showing them would stand in for real evidence.
/// </summary>
public sealed class StatusWindow : Window
{
    private readonly TextBlock _serviceText = new();
    private readonly TextBlock _stateText = new() { TextWrapping = TextWrapping.Wrap };
    private readonly TextBlock _sourceText = new() { TextWrapping = TextWrapping.Wrap };
    private readonly TextBlock _pathsText = new() { TextWrapping = TextWrapping.Wrap };
    private readonly TextBlock _appsText = new() { TextWrapping = TextWrapping.Wrap };
    private readonly TextBlock _ruleCheckText = new();
    private readonly TextBlock _lastCheckText = new();
    private readonly TextBlock _reasonText = new() { TextWrapping = TextWrapping.Wrap };
    private readonly System.Windows.Controls.Image _iconImage = new();
    private Models.TrayState? _iconState;
    private readonly TextBox _notesBox = new()
    {
        IsReadOnly = true,
        TextWrapping = TextWrapping.Wrap,
        VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
        Height = 160,
        BorderThickness = new Thickness(1),
    };

    public StatusWindow()
    {
        Title = "ClaudeGuard - Status";
        Width = 560;
        SizeToContent = SizeToContent.Height;
        WindowStartupLocation = WindowStartupLocation.CenterScreen;
        ResizeMode = ResizeMode.NoResize;

        var grid = new Grid { Margin = new Thickness(16) };
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(150) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

        void AddRow(string label, FrameworkElement value)
        {
            var row = grid.RowDefinitions.Count;
            grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            var labelBlock = new TextBlock { Text = label, FontWeight = FontWeights.SemiBold, Margin = new Thickness(0, 4, 12, 4) };
            Grid.SetRow(labelBlock, row);
            Grid.SetColumn(labelBlock, 0);
            grid.Children.Add(labelBlock);
            value.Margin = new Thickness(0, 4, 0, 4);
            Grid.SetRow(value, row);
            Grid.SetColumn(value, 1);
            grid.Children.Add(value);
        }

        AddRow("Service:", _serviceText);
        AddRow("Protection:", _stateText);
        AddRow("Status source:", _sourceText);
        AddRow("Verified path(s):", _pathsText);
        AddRow("Protected apps:", _appsText);
        AddRow("Rule check:", _ruleCheckText);
        AddRow("Last check:", _lastCheckText);
        AddRow("Reason:", _reasonText);
        AddRow("Checked / not checked:", _notesBox);

        // Where the tray icon is (v0.3.3: it was easy to miss), with the icon itself.
        var hintRow = grid.RowDefinitions.Count;
        grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        var hint = new DockPanel { Margin = new Thickness(0, 10, 0, 0) };
        _iconImage.Width = 24;
        _iconImage.Height = 24;
        _iconImage.Margin = new Thickness(0, 0, 10, 0);
        _iconImage.VerticalAlignment = VerticalAlignment.Top;
        DockPanel.SetDock(_iconImage, Dock.Left);
        hint.Children.Add(_iconImage);
        hint.Children.Add(new TextBlock
        {
            Text = TrayStartup.WhereIsTheIcon,
            TextWrapping = TextWrapping.Wrap,
            Foreground = System.Windows.Media.Brushes.DimGray,
        });
        Grid.SetRow(hint, hintRow);
        Grid.SetColumnSpan(hint, 2);
        grid.Children.Add(hint);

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
        var view = StatusWindowText.From(polled);
        _serviceText.Text = view.Service;
        _stateText.Text = view.State;
        _sourceText.Text = view.Source;
        _pathsText.Text = view.Paths;
        _appsText.Text = view.Apps;
        _ruleCheckText.Text = view.RuleCheck;
        _lastCheckText.Text = view.LastCheck;
        _reasonText.Text = view.Reason;
        _notesBox.Text = view.Notes;
        ShowIcon(polled.State);
    }

    private void ShowIcon(Models.TrayState state)
    {
        if (_iconState == state)
        {
            return;
        }

        try
        {
            using var bitmap = TrayIconFactory.RenderStatusBitmap(state, 48);
            using var stream = new MemoryStream();
            bitmap.Save(stream, System.Drawing.Imaging.ImageFormat.Png);
            stream.Position = 0;
            var image = new System.Windows.Media.Imaging.BitmapImage();
            image.BeginInit();
            image.CacheOption = System.Windows.Media.Imaging.BitmapCacheOption.OnLoad;
            image.StreamSource = stream;
            image.EndInit();
            image.Freeze();
            _iconImage.Source = image;
            _iconState = state;
        }
        catch (Exception ex)
        {
            Log.Warning(ex, "StatusWindow: could not draw the state icon");
        }
    }
}
