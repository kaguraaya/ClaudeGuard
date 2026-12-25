using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Runtime.InteropServices;
using ClaudeGuard.Tray.Models;

namespace ClaudeGuard.Tray.Services;

/// <summary>
/// Draws the four tray icon states programmatically (a filled circle in the
/// corresponding color) rather than shipping .ico resource files - keeps the whole
/// Tray app a genuinely single, self-contained EXE with no extra asset files to lose.
/// </summary>
public static class TrayIconFactory
{
    public static Icon CreateStatusIcon(TrayState state)
    {
        var color = state switch
        {
            TrayState.Protected => Color.FromArgb(255, 46, 160, 67),        // green
            TrayState.Connecting => Color.FromArgb(255, 227, 179, 27),      // yellow
            TrayState.LockdownActive => Color.FromArgb(255, 218, 54, 51),   // red
            TrayState.Fault => Color.FromArgb(255, 163, 21, 139),           // magenta: not verified
            TrayState.Observing => Color.FromArgb(255, 240, 120, 0),        // orange: not protected (observe mode)
            TrayState.ServiceUnavailable => Color.FromArgb(255, 110, 118, 129), // gray
            _ => Color.Gray
        };

        const int size = 32;
        using var bitmap = new Bitmap(size, size);
        using (var g = Graphics.FromImage(bitmap))
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.Clear(Color.Transparent);

            using var brush = new SolidBrush(color);
            g.FillEllipse(brush, 3, 3, size - 6, size - 6);

            using var pen = new Pen(Color.FromArgb(120, Color.Black), 1.5f);
            g.DrawEllipse(pen, 3, 3, size - 6, size - 6);
        }

        var hIcon = bitmap.GetHicon();
        try
        {
            using var tempIcon = Icon.FromHandle(hIcon);
            using var stream = new MemoryStream();
            tempIcon.Save(stream);
            stream.Position = 0;
            return new Icon(stream);
        }
        finally
        {
            if (hIcon != IntPtr.Zero)
            {
                DestroyIcon(hIcon);
            }
        }
    }

    [DllImport("user32.dll")]
    private static extern bool DestroyIcon(IntPtr handle);

    /// <summary>The short "Blocked: ..." text for the service's block cause (status field blockCause).</summary>
    public static string BlockedText(string? cause) => cause switch
    {
        "not-approved" => "Blocked: path not allowed by your network policy",
        "direct-routing" => "Blocked: the proxy routes DIRECT",
        "rule-check" => "Blocked: rule check found DIRECT rules",
        "settling" => "Blocked: path found, confirming it is stable",
        "held" => "Blocked: emergency block (release it in the tray menu)",
        _ => "Blocked: no verified path",
    };

    public static string Tooltip(TrayState state, string? extraLine = null, string? blockCause = null)
    {
        var statusText = state switch
        {
            TrayState.Protected => "Verified path, protected",
            TrayState.Connecting => "Checking",
            TrayState.LockdownActive => BlockedText(blockCause),
            TrayState.Fault => "Fault: protection not verified",
            TrayState.Observing => "NOT protected: observe mode",
            TrayState.ServiceUnavailable => "Service not running",
            _ => "Unknown"
        };

        var text = $"ClaudeGuard\nStatus: {statusText}";
        if (!string.IsNullOrEmpty(extraLine))
        {
            text += $"\n{extraLine}";
        }

        // NotifyIcon.Text has a 127-character limit.
        return text.Length > 127 ? text[..127] : text;
    }
}
