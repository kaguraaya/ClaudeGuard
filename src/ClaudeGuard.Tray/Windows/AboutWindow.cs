using System.Reflection;
using System.Windows;
using System.Windows.Controls;

namespace ClaudeGuard.Tray.Windows;

public sealed class AboutWindow : Window
{
    public AboutWindow()
    {
        Title = "About ClaudeGuard";
        Width = 420;
        SizeToContent = SizeToContent.Height;
        WindowStartupLocation = WindowStartupLocation.CenterScreen;
        ResizeMode = ResizeMode.NoResize;

        var version = Assembly.GetExecutingAssembly().GetName().Version?.ToString() ?? "unknown";

        var stack = new StackPanel { Margin = new Thickness(20) };
        stack.Children.Add(new TextBlock { Text = "ClaudeGuard", FontSize = 18, FontWeight = FontWeights.Bold });
        stack.Children.Add(new TextBlock { Text = "Tray management console", Margin = new Thickness(0, 4, 0, 12) });
        stack.Children.Add(new TextBlock { Text = $"Tray version: {version}" });
        stack.Children.Add(new TextBlock
        {
            Text = "This application is a management console only - it contains no VPN detection, DNS/firewall/IPv6 " +
                   "lockdown, or process-termination logic of its own. Every protective action is performed by the " +
                   "ClaudeGuard Windows Service (or by launching ClaudeGuard.exe with a recovery flag). " +
                   "See SECURITY.md and ARCHITECTURE.md in the installation folder for the full threat model.",
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 12, 0, 12)
        });

        var closeButton = new Button { Content = "Close", Width = 100, HorizontalAlignment = System.Windows.HorizontalAlignment.Right };
        closeButton.Click += (_, _) => Close();
        stack.Children.Add(closeButton);

        Content = stack;
    }
}
