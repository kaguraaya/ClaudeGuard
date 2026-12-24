using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace ClaudeGuard.Control;

/// <summary>Why the control channel could not be used.</summary>
public enum ControlFailure
{
    /// <summary>Nothing answered: service stopped, or a version / configuration without the pipe.</summary>
    Unreachable,

    /// <summary>Something answered that is not the ClaudeGuard service: never trust it, never fall back.</summary>
    Untrusted,

    /// <summary>The exchange itself failed (broken pipe, bad response, timeout after connecting).</summary>
    Failed,
}

/// <summary>The control channel could not be used (service not running, not reachable, or not genuine).</summary>
public sealed class ControlException(string message, ControlFailure kind = ControlFailure.Failed) : Exception(message)
{
    public ControlFailure Kind { get; } = kind;
}

/// <summary>
/// The tray / CLI end of the control pipe. Before sending anything it checks that the
/// process serving the pipe is the running ClaudeGuard service (its PID as the Service
/// Control Manager reports it), so a program that squats the pipe name gets no request.
/// It connects at identification level: the service can tell who the caller is, but
/// cannot act as the caller.
/// </summary>
public static class ControlClient
{
    public const string ServiceName = "ClaudeGuard";

    public static async Task<JsonObject> SendAsync(
        JsonObject request,
        CancellationToken ct = default,
        string pipeName = ControlProtocol.PipeName,
        Func<int?>? expectedServerPid = null,
        TimeSpan? timeout = null)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout ?? TimeSpan.FromSeconds(3));
        using var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
        try
        {
            await pipe.ConnectAsync(cts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new ControlException("the ClaudeGuard service did not answer (not running, or too old to have the control pipe)", ControlFailure.Unreachable);
        }

        if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle.DangerousGetHandle(), out var serverPid))
        {
            throw new ControlException("cannot tell which process serves the control pipe", ControlFailure.Untrusted);
        }

        var expected = (expectedServerPid ?? ServiceProcessId)();
        if (expected is null || expected.Value != (int)serverPid)
        {
            throw new ControlException(expected is null
                ? $"the ClaudeGuard service is not running, yet process {serverPid} serves its control pipe: not trusted"
                : $"the control pipe is served by process {serverPid}, not by the ClaudeGuard service (pid {expected}): not trusted", ControlFailure.Untrusted);
        }

        try
        {
            var line = JsonSerializer.SerializeToUtf8Bytes(request);
            await pipe.WriteAsync(line, cts.Token).ConfigureAwait(false);
            await pipe.WriteAsync("\n"u8.ToArray(), cts.Token).ConfigureAwait(false);
            await pipe.FlushAsync(cts.Token).ConfigureAwait(false);

            using var response = new MemoryStream();
            var buffer = new byte[16 * 1024];
            int n;
            while ((n = await pipe.ReadAsync(buffer, cts.Token).ConfigureAwait(false)) > 0)
            {
                var newline = Array.IndexOf(buffer, (byte)'\n', 0, n);
                response.Write(buffer, 0, newline >= 0 ? newline : n);
                if (response.Length > ControlProtocol.MaxResponseBytes)
                {
                    throw new ControlException("the control response is too large");
                }

                if (newline >= 0)
                {
                    break;
                }
            }

            return JsonNode.Parse(response.ToArray()) as JsonObject ?? throw new ControlException("the control response is not a JSON object");
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new ControlException("the ClaudeGuard service did not answer in time");
        }
        catch (Exception ex) when (ex is IOException or JsonException)
        {
            throw new ControlException($"the control exchange failed ({ex.GetType().Name})");
        }
    }

    /// <summary>The PID of the running ClaudeGuard service, from the Service Control Manager; null if not running.</summary>
    public static int? ServiceProcessId()
    {
        if (!OperatingSystem.IsWindows())
        {
            return null;
        }

        var scm = OpenSCManagerW(null, null, ScManagerConnect);
        if (scm == IntPtr.Zero)
        {
            return null;
        }

        try
        {
            var service = OpenServiceW(scm, ServiceName, ServiceQueryStatus);
            if (service == IntPtr.Zero)
            {
                return null;
            }

            try
            {
                var size = Marshal.SizeOf<ServiceStatusProcess>();
                if (!QueryServiceStatusEx(service, ScStatusProcessInfo, out var status, size, out _))
                {
                    return null;
                }

                return status.CurrentState == ServiceRunning && status.ProcessId != 0 ? (int)status.ProcessId : null;
            }
            finally
            {
                CloseServiceHandle(service);
            }
        }
        finally
        {
            CloseServiceHandle(scm);
        }
    }

    private const uint ScManagerConnect = 0x0001;
    private const uint ServiceQueryStatus = 0x0004;
    private const int ScStatusProcessInfo = 0;
    private const uint ServiceRunning = 4;

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatusProcess
    {
        public uint ServiceType;
        public uint CurrentState;
        public uint ControlsAccepted;
        public uint Win32ExitCode;
        public uint ServiceSpecificExitCode;
        public uint CheckPoint;
        public uint WaitHint;
        public uint ProcessId;
        public uint ServiceFlags;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeServerProcessId(IntPtr pipe, out uint serverProcessId);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern IntPtr OpenSCManagerW(string? machine, string? database, uint access);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern IntPtr OpenServiceW(IntPtr scm, string name, uint access);

    [DllImport("advapi32.dll", SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceStatusEx(IntPtr service, int infoLevel, out ServiceStatusProcess status, int size, out int needed);

    [DllImport("advapi32.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(IntPtr handle);
}
