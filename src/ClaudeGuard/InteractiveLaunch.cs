using System.Diagnostics;
using System.Security.Principal;

namespace ClaudeGuard;

/// <summary>
/// ClaudeGuard.exe is the background service. Started any other way without a command
/// (for example double-clicked), it must not run a second backend next to the service: a
/// second backend removes the service's permits and fights it over the status file (seen in a
/// real first install, v0.3.2). Instead it says what it is and opens the tray app, which is
/// what the user was looking for. <c>--console</c> still runs the backend in a console, for
/// development only (the single-instance guard then still applies).
/// </summary>
public static class InteractiveLaunch
{
    public const string ConsoleFlag = "--console";
    public const int ExitCode = 2;

    public const string Message =
        "ClaudeGuard.exe is ClaudeGuard's background service: Windows runs it as the service \"ClaudeGuard\", " +
        "it has no window and should not be started by hand.\n" +
        "To see the status and the menu, open \"ClaudeGuard\" from the Start menu (the tray app). " +
        "Its icon is in the notification area; on Windows 11 it may be hidden under the ^ arrow.\n\n" +
        "ClaudeGuard.exe 是 ClaudeGuard 的后台服务，由 Windows 以服务 \"ClaudeGuard\" 运行，没有窗口，不需要手动打开。\n" +
        "要查看状态和菜单，请从开始菜单打开 \"ClaudeGuard\"（托盘程序）。图标在任务栏右下角的通知区域，" +
        "Windows 11 上可能收在 ^ 箭头里。";

    /// <summary>True when the backend may start: under the service manager, or with --console.</summary>
    public static bool BackendAllowed(string[] args, bool isWindowsService) =>
        isWindowsService || args.Contains(ConsoleFlag, StringComparer.OrdinalIgnoreCase);

    /// <summary>Prints the message, opens the tray app when that is safe, and waits for a key if a person is reading.</summary>
    public static int Run(TextWriter output)
    {
        output.WriteLine(Message);
        output.WriteLine();
        output.WriteLine(TryOpenTray());

        if (!Console.IsInputRedirected && !Console.IsOutputRedirected && Environment.UserInteractive)
        {
            // Double-clicked: keep the window open long enough to read it.
            output.WriteLine();
            output.WriteLine("Press any key to close (closes by itself after 60 s). / 按任意键关闭（60 秒后自动关闭）。");
            var until = DateTime.UtcNow.AddSeconds(60);
            while (DateTime.UtcNow < until && !Console.KeyAvailable)
            {
                Thread.Sleep(100);
            }
        }

        return ExitCode;
    }

    private static string TryOpenTray()
    {
        var tray = Path.Combine(AppContext.BaseDirectory, "ClaudeGuard.Tray.exe");
        if (!File.Exists(tray))
        {
            return "(ClaudeGuard.Tray.exe was not found next to this file.)";
        }

        if (IsElevated())
        {
            // A tray started from here would run elevated; let the user start it normally.
            return "Not opening the tray from an administrator window: open \"ClaudeGuard\" from the Start menu. / 当前是管理员窗口，请从开始菜单打开 \"ClaudeGuard\"。";
        }

        try
        {
            // The tray allows one copy per user: if it is already running, it just shows its status window.
            using var p = Process.Start(new ProcessStartInfo(tray) { UseShellExecute = true, WorkingDirectory = AppContext.BaseDirectory });
            return "Opened the tray app. / 已打开托盘程序。";
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException or IOException)
        {
            return $"Could not open the tray app ({ex.Message}). / 无法打开托盘程序。";
        }
    }

    private static bool IsElevated()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }
}
