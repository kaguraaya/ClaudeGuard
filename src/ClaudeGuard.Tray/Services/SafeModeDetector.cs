namespace ClaudeGuard.Tray.Services;

public static class SafeModeDetector
{
    /// <summary>
    /// True if Windows booted into Safe Mode (with or without networking). The
    /// Windows Service itself does not skip engaging protection in Safe Mode (it has
    /// no awareness of boot mode), so this is purely so the Tray can warn the user and
    /// steer them toward Emergency Restore instead of normal operation - many of the
    /// drivers/services a VPN client needs are unavailable in Safe Mode, so "healthy"
    /// VPN detection is not realistically achievable there anyway.
    /// </summary>
    public static bool IsSafeMode() =>
        System.Windows.Forms.SystemInformation.BootMode != System.Windows.Forms.BootMode.Normal;
}
