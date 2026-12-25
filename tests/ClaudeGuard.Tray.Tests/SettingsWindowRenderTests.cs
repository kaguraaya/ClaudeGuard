using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using ClaudeGuard.Protection;
using ClaudeGuard.Tray.Models;
using ClaudeGuard.Tray.Services;
using ClaudeGuard.Tray.Windows;
using Xunit;
using Brushes = System.Windows.Media.Brushes;
using Size = System.Windows.Size;

namespace ClaudeGuard.Tray.Tests;

/// <summary>
/// Builds the settings window offscreen (no desktop needed), fills it from a canned poll,
/// checks what it shows and saves a PNG next to the test results, so its layout can be
/// looked at before a desktop session exists (VM stage).
/// </summary>
public class SettingsWindowRenderTests
{
    private static readonly SettingsDraft Reported = new("Tun", ["ClashVergeRev", "Custom"], "Warn", true,
        "Mine", @"C:\Cores\mihomo.exe", "pipe:mihomo-ctl", "", "7890", 15, ["require", "clients"], null);

    [Fact]
    public void RendersWhatTheServiceReports()
    {
        Exception? failure = null;
        var thread = new Thread(() =>
        {
            try
            {
                Render(firstChoice: false, "settings-window.png", window =>
                {
                    var texts = Texts(window.Content as DependencyObject);
                    Assert.Contains(texts, t => t.StartsWith("Shown: the settings the running service reports", StringComparison.Ordinal));
                });
                Render(firstChoice: true, "settings-window-first-choice.png", window =>
                {
                    Assert.Contains(Texts(window.Content as DependencyObject), t => t.Contains("Choose how Claude may reach the network", StringComparison.Ordinal));
                });
            }
            catch (Exception ex)
            {
                failure = ex;
            }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join();
        if (failure is not null)
        {
            throw new Xunit.Sdk.XunitException(failure.ToString());
        }
    }

    private static void Render(bool firstChoice, string file, Action<SettingsWindow> check)
    {
        var polled = new PolledStatus(TrayState.LockdownActive, null, System.ServiceProcess.ServiceControllerStatus.Running, Live: true, Settings: Reported);
        var window = new SettingsWindow(() => Task.FromResult(polled), firstChoice);
        window.ShowPolled(polled, firstChoice);
        check(window);

        var content = (UIElement)window.Content;
        window.Content = null;
        var root = new Border { Background = Brushes.White, Child = content, Width = 640 };
        root.Measure(new Size(640, double.PositiveInfinity));
        root.Arrange(new Rect(root.DesiredSize));
        root.UpdateLayout();
        Assert.True(root.ActualHeight > 300, $"rendered height {root.ActualHeight}");

        var dir = Environment.GetEnvironmentVariable("CLAUDEGUARD_OBSERVATIONS") is { Length: > 0 } obs ? Path.GetDirectoryName(obs) : null;
        if (dir is null)
        {
            return;
        }

        var bitmap = new RenderTargetBitmap((int)Math.Ceiling(root.ActualWidth), (int)Math.Ceiling(root.ActualHeight), 96, 96, PixelFormats.Pbgra32);
        bitmap.Render(root);
        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(bitmap));
        Directory.CreateDirectory(dir);
        using var stream = File.Create(Path.Combine(dir, file));
        encoder.Save(stream);
    }

    private static List<string> Texts(DependencyObject? root)
    {
        var found = new List<string>();
        if (root is null)
        {
            return found;
        }

        if (root is TextBlock t && !string.IsNullOrEmpty(t.Text))
        {
            found.Add(t.Text);
        }

        foreach (var child in LogicalTreeHelper.GetChildren(root).OfType<DependencyObject>())
        {
            found.AddRange(Texts(child));
        }

        return found;
    }
}
