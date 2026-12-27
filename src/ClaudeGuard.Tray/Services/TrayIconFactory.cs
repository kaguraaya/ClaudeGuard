using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;
using System.Runtime.InteropServices;
using ClaudeGuard.Tray.Models;

namespace ClaudeGuard.Tray.Services;

/// <summary>
/// Draws the tray icon programmatically (no .ico files to lose next to the single EXE).
/// The shape is ClaudeGuard's shield, filled with the state's color, and each state has
/// its own white glyph, so the states differ in shape too, not only in color:
/// protected = check, checking = three dots, blocked = bar, fault = "!",
/// observe mode (not protected) = pause, service not running = cross.
/// It is drawn at the system's small-icon size (16 px at 100 %, 20 at 125 %, 24 at 150 %,
/// 32 at 200 %), with a dark outline so it stands out on light and dark taskbars.
/// (v0.3.3: the earlier plain 16 px dot was easy to miss.)
/// </summary>
public static class TrayIconFactory
{
    /// <summary>The fill color of each state.</summary>
    public static Color StateColor(TrayState state) => state switch
    {
        TrayState.Protected => Color.FromArgb(255, 34, 150, 60),           // green
        TrayState.Connecting => Color.FromArgb(255, 232, 178, 18),         // yellow
        TrayState.LockdownActive => Color.FromArgb(255, 210, 45, 45),      // red
        TrayState.Fault => Color.FromArgb(255, 163, 21, 139),              // magenta: not verified
        TrayState.Observing => Color.FromArgb(255, 235, 110, 0),           // orange: not protected (observe mode)
        TrayState.ServiceUnavailable => Color.FromArgb(255, 105, 113, 124), // gray
        _ => Color.Gray
    };

    /// <summary>The size the notification area shows (SM_CXSMICON), 16 when unknown.</summary>
    public static int SystemTraySize()
    {
        try
        {
            var size = System.Windows.Forms.SystemInformation.SmallIconSize.Width;
            return size is >= 16 and <= 64 ? size : 16;
        }
        catch
        {
            return 16;
        }
    }

    public static Icon CreateStatusIcon(TrayState state) => CreateStatusIcon(state, SystemTraySize());

    public static Icon CreateStatusIcon(TrayState state, int size)
    {
        using var bitmap = RenderStatusBitmap(state, size);
        var hIcon = bitmap.GetHicon();
        try
        {
            // Clone copies the handle (CopyImage), so the returned icon owns its own.
            using var tempIcon = Icon.FromHandle(hIcon);
            return (Icon)tempIcon.Clone();
        }
        finally
        {
            if (hIcon != IntPtr.Zero)
            {
                DestroyIcon(hIcon);
            }
        }
    }

    /// <summary>The icon as a 32-bit bitmap with transparency (also used by the status window and tests).</summary>
    public static Bitmap RenderStatusBitmap(TrayState state, int size)
    {
        var bitmap = new Bitmap(size, size, PixelFormat.Format32bppArgb);
        using var g = Graphics.FromImage(bitmap);
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.PixelOffsetMode = PixelOffsetMode.HighQuality;
        g.Clear(Color.Transparent);

        // Designed on a 16-unit grid and scaled.
        var k = size / 16f;
        g.ScaleTransform(k, k);

        using (var shield = ShieldPath())
        {
            using var fill = new SolidBrush(StateColor(state));
            g.FillPath(fill, shield);
            using var outline = new Pen(Color.FromArgb(235, 25, 25, 25), 1.1f) { LineJoin = LineJoin.Round };
            g.DrawPath(outline, shield);
        }

        // Yellow is light: a dark glyph reads better on it.
        var glyphColor = state == TrayState.Connecting ? Color.FromArgb(255, 40, 30, 0) : Color.White;
        using var pen = new Pen(glyphColor, 2.0f) { StartCap = LineCap.Round, EndCap = LineCap.Round, LineJoin = LineJoin.Round };
        using var brush = new SolidBrush(glyphColor);
        switch (state)
        {
            case TrayState.Protected:
                g.DrawLines(pen, [new PointF(4.9f, 8.0f), new PointF(7.1f, 10.2f), new PointF(11.1f, 5.6f)]);
                break;
            case TrayState.Connecting:
                foreach (var x in new[] { 5.0f, 8.0f, 11.0f })
                {
                    g.FillEllipse(brush, x - 1.25f, 8.0f - 1.25f, 2.5f, 2.5f);
                }
                break;
            case TrayState.LockdownActive:
                pen.Width = 2.4f;
                g.DrawLine(pen, 4.7f, 8.0f, 11.3f, 8.0f);
                break;
            case TrayState.Fault:
                pen.Width = 2.4f;
                g.DrawLine(pen, 8.0f, 4.2f, 8.0f, 8.4f);
                g.FillEllipse(brush, 8.0f - 1.4f, 11.0f - 1.4f, 2.8f, 2.8f);
                break;
            case TrayState.Observing:
                g.DrawLine(pen, 6.3f, 5.2f, 6.3f, 10.6f);
                g.DrawLine(pen, 9.7f, 5.2f, 9.7f, 10.6f);
                break;
            default: // service not running
                pen.Width = 1.8f;
                g.DrawLine(pen, 5.6f, 5.4f, 10.4f, 10.2f);
                g.DrawLine(pen, 10.4f, 5.4f, 5.6f, 10.2f);
                break;
        }

        return bitmap;
    }

    // A simplified version of the app icon's shield: pointed top, straight sides, curved to a point.
    private static GraphicsPath ShieldPath()
    {
        var path = new GraphicsPath();
        path.AddLine(8.0f, 0.9f, 14.6f, 3.0f);
        path.AddLine(14.6f, 3.0f, 14.6f, 7.6f);
        path.AddBezier(14.6f, 7.6f, 14.6f, 11.4f, 11.6f, 13.9f, 8.0f, 15.2f);
        path.AddBezier(8.0f, 15.2f, 4.4f, 13.9f, 1.4f, 11.4f, 1.4f, 7.6f);
        path.AddLine(1.4f, 7.6f, 1.4f, 3.0f);
        path.CloseFigure();
        return path;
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
