using System.Management;

namespace ClaudeGuard.Interop;

/// <summary>
/// Event-driven notice of process starts for a fixed list of executable names (WMI
/// Win32_ProcessStartTrace, fed by the kernel process trace; filtered by WMI, so other
/// processes never reach us). Only the pid and name are read. No polling.
/// </summary>
public sealed class ProcessStartWatch : IDisposable
{
    private readonly ManagementEventWatcher _watcher;

    private ProcessStartWatch(ManagementEventWatcher watcher)
    {
        _watcher = watcher;
    }

    /// <summary>Starts the watch; null with <paramref name="problem"/> set when WMI refuses it.</summary>
    public static ProcessStartWatch? TryStart(IEnumerable<string> executableNames, Action<int, string> onStart, out string? problem)
    {
        problem = null;
        if (!OperatingSystem.IsWindows())
        {
            problem = "not Windows";
            return null;
        }

        var names = executableNames.Select(n => n.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? n : n + ".exe").Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (names.Count == 0 || names.Any(n => n.Contains('\'', StringComparison.Ordinal) || n.Contains('\\', StringComparison.Ordinal)))
        {
            throw new ArgumentException("Plain executable names are required.", nameof(executableNames));
        }

        try
        {
            // The parser of WqlEventQuery(string) accepts only "SELECT *"; build it from parts.
            var condition = string.Join(" OR ", names.Select(n => $"ProcessName = '{n}'"));
            var query = new WqlEventQuery("Win32_ProcessStartTrace", condition);
            var scope = new ManagementScope(@"\\.\root\cimv2", new ConnectionOptions { EnablePrivileges = true });
            var watcher = new ManagementEventWatcher(scope, query);
            watcher.EventArrived += (_, e) =>
            {
                try
                {
                    var pid = Convert.ToInt32(e.NewEvent["ProcessID"], System.Globalization.CultureInfo.InvariantCulture);
                    var name = Convert.ToString(e.NewEvent["ProcessName"], System.Globalization.CultureInfo.InvariantCulture) ?? string.Empty;
                    onStart(pid, name);
                }
                catch (Exception ex) when (ex is FormatException or InvalidCastException or ManagementException)
                {
                }
            };
            watcher.Start();
            return new ProcessStartWatch(watcher);
        }
        catch (Exception ex) when (ex is ManagementException or UnauthorizedAccessException or System.Runtime.InteropServices.COMException or PlatformNotSupportedException)
        {
            problem = $"{ex.GetType().Name} 0x{ex.HResult:X8}: {ex.Message}";
            return null;
        }
    }

    public void Dispose()
    {
        // At a Windows shutdown WMI may already be gone: Stop then fails with RPC_S_SERVER_UNAVAILABLE
        // (COMException 0x800706BA). That must not turn a clean stop into a failed service (v0.3.2 field report).
        try
        {
            _watcher.Stop();
        }
        catch (Exception ex) when (ex is ManagementException or System.Runtime.InteropServices.COMException or InvalidOperationException or UnauthorizedAccessException)
        {
        }

        try
        {
            _watcher.Dispose();
        }
        catch (Exception ex) when (ex is ManagementException or System.Runtime.InteropServices.COMException or InvalidOperationException)
        {
        }
    }
}
