using System.Buffers;
using Microsoft.Win32.SafeHandles;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;

namespace ClaudeGuard.Control;

/// <summary>
/// The service end of the control pipe. Security:
/// <list type="bullet">
/// <item>Access list: SYSTEM and Administrators full; authenticated users read/write only
/// (no right to create pipe instances); the NETWORK group is denied, so remote clients
/// cannot connect. Anonymous clients are not authenticated users.</item>
/// <item>The first instance is created with FILE_FLAG_FIRST_PIPE_INSTANCE: if another
/// process already holds the name, the server does not start and says so. An instance is
/// kept listening for as long as the server runs, so the name never becomes free.</item>
/// <item>Per connection: one request of at most 4 KB, 2 s in total, at most three handled
/// at a time. Administrator rights are taken from the caller's token (impersonated at
/// identification level), never from the request.</item>
/// </list>
/// Idle cost: one pending overlapped wait; no thread, no timer.
/// </summary>
public sealed class ControlServer : IDisposable
{
    private const int MaxInstances = 4;
    private const int MaxConcurrent = 3;

    private readonly ControlHandler _handler;
    private readonly Action<string> _log;
    private readonly string _pipeName;
    private readonly CancellationTokenSource _cts = new();
    private readonly SemaphoreSlim _slots = new(MaxConcurrent, MaxConcurrent);
    private readonly Task _loop;

    private ControlServer(ControlHandler handler, Action<string> log, string pipeName, NamedPipeServerStream first)
    {
        _handler = handler;
        _log = log;
        _pipeName = pipeName;
        _loop = Task.Run(() => AcceptLoopAsync(first));
    }

    /// <summary>Starts the server; null (and the reason) if the pipe cannot be created.</summary>
    public static ControlServer? TryStart(ControlHandler handler, Action<string> log, out string? problem, string pipeName = ControlProtocol.PipeName)
    {
        problem = null;
        if (!OperatingSystem.IsWindows())
        {
            problem = "control pipe needs Windows";
            return null;
        }

        try
        {
            return new ControlServer(handler, log, pipeName, Create(pipeName, first: true));
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            problem = $"control pipe unavailable: the name is already in use or cannot be created ({ex.GetType().Name})";
            return null;
        }
    }

    public void Dispose()
    {
        _cts.Cancel();
        try
        {
            _loop.Wait(TimeSpan.FromSeconds(3));
        }
        catch (AggregateException)
        {
        }

        _cts.Dispose();
    }

    internal static PipeSecurity Security()
    {
        var security = new PipeSecurity();
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null), PipeAccessRights.FullControl, AccessControlType.Deny));
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null), PipeAccessRights.ReadWrite, AccessControlType.Allow));
        return security;
    }

    private static NamedPipeServerStream Create(string name, bool first) =>
        NamedPipeServerStreamAcl.Create(
            name,
            PipeDirection.InOut,
            MaxInstances,
            PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous | (first ? PipeOptions.FirstPipeInstance : PipeOptions.None),
            ControlProtocol.MaxRequestBytes,
            64 * 1024,
            Security());

    private async Task AcceptLoopAsync(NamedPipeServerStream listening)
    {
        var ct = _cts.Token;
        try
        {
            while (true)
            {
                await listening.WaitForConnectionAsync(ct).ConfigureAwait(false);
                var connected = listening;
                await _slots.WaitAsync(ct).ConfigureAwait(false);

                // The next instance exists before the connected one can go away.
                try
                {
                    listening = Create(_pipeName, first: false);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    _log($"Control pipe: could not create the next instance ({ex.GetType().Name}); stopping the control server");
                    _slots.Release();
                    connected.Dispose();
                    return;
                }

                _ = ServeAsync(connected, ct);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
        }
        finally
        {
            listening.Dispose();
        }
    }

    private async Task ServeAsync(NamedPipeServerStream pipe, CancellationToken stopping)
    {
        var buffer = ArrayPool<byte>.Shared.Rent(ControlProtocol.MaxRequestBytes + 1);
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stopping);
            timeout.CancelAfter(ControlProtocol.RequestTimeout);
            var length = await ReadLineAsync(pipe, buffer, timeout.Token).ConfigureAwait(false);
            var response = length < 0
                ? new System.Text.Json.Nodes.JsonObject { ["ok"] = false, ["error"] = "bad-request", ["message"] = "request too large or not terminated" }
                : _handler.Handle(buffer.AsSpan(0, length), Caller(pipe));

            var bytes = JsonSerializer.SerializeToUtf8Bytes(response);
            await pipe.WriteAsync(bytes, timeout.Token).ConfigureAwait(false);
            await pipe.WriteAsync("\n"u8.ToArray(), timeout.Token).ConfigureAwait(false);
            await pipe.FlushAsync(timeout.Token).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is OperationCanceledException or IOException or ObjectDisposedException)
        {
            // Client gone, too slow or service stopping: nothing to answer.
        }
        catch (Exception ex)
        {
            _log($"Control pipe: request failed ({ex.GetType().Name}: {ex.Message})");
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer, clearArray: true);

            // Close, not DisconnectNamedPipe: a disconnect discards what the client has not read yet.
            pipe.Dispose();
            _slots.Release();
        }
    }

    /// <summary>Reads up to the first newline (or the end of input); -1 if over the limit.</summary>
    private static async Task<int> ReadLineAsync(Stream pipe, byte[] buffer, CancellationToken ct)
    {
        var length = 0;
        while (length <= ControlProtocol.MaxRequestBytes)
        {
            var n = await pipe.ReadAsync(buffer.AsMemory(length, ControlProtocol.MaxRequestBytes + 1 - length), ct).ConfigureAwait(false);
            if (n == 0)
            {
                return length;
            }

            var newline = Array.IndexOf(buffer, (byte)'\n', length, n);
            length += n;
            if (newline >= 0)
            {
                return newline;
            }
        }

        return -1;
    }

    /// <summary>
    /// The caller as Windows sees it: its process, and whether its token is an elevated
    /// administrator's. Only the caller's token is opened while impersonating (identification
    /// level): every native call is bound before, and the token is examined after reverting,
    /// because nothing else may load or open files in that window. Under the service the
    /// first use of WindowsIdentity inside RunAsClient failed with FileNotFoundException.
    /// </summary>
    private static ControlCaller Caller(NamedPipeServerStream pipe)
    {
        var pid = GetNamedPipeClientProcessId(pipe.SafePipeHandle.DangerousGetHandle(), out var p) ? (int)p : 0;
        var (token, problem) = OpenCallerToken(pipe.SafePipeHandle);
        if (token is null)
        {
            return new ControlCaller(false, null, pid) { Problem = problem }; // not identified: not an administrator
        }

        using (token)
        {
            try
            {
                using var identity = new WindowsIdentity(token.DangerousGetHandle());
                return new ControlCaller(new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator), identity.Name, pid);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException or ArgumentException or System.ComponentModel.Win32Exception)
            {
                return new ControlCaller(false, null, pid) { Problem = $"{ex.GetType().Name}: {ex.Message}" };
            }
        }
    }

    private const uint TokenQuery = 0x0008;
    private const int ErrorNoToken = 1008;

    private static (SafeAccessTokenHandle? Token, string? Problem) OpenCallerToken(SafePipeHandle pipe)
    {
        // Bind the native calls before impersonating (no library load or stub binding inside).
        _ = RevertToSelf();
        var thread = GetCurrentThread();
        if (OpenThreadToken(thread, TokenQuery, true, out var none))
        {
            none.Dispose(); // this thread was impersonating already: refuse rather than guess
            return (null, "the server thread already had a token");
        }

        none.Dispose();
        if (Marshal.GetLastPInvokeError() != ErrorNoToken)
        {
            return (null, $"token check failed before impersonating (Win32 {Marshal.GetLastPInvokeError()})");
        }

        if (!ImpersonateNamedPipeClient(pipe))
        {
            return (null, $"ImpersonateNamedPipeClient failed (Win32 {Marshal.GetLastPInvokeError()})");
        }

        SafeAccessTokenHandle? token = null;
        var openError = 0;
        try
        {
            if (!OpenThreadToken(thread, TokenQuery, true, out var opened))
            {
                openError = Marshal.GetLastPInvokeError();
                opened.Dispose();
            }
            else
            {
                token = opened;
            }
        }
        finally
        {
            if (!RevertToSelf())
            {
                // Never continue on a thread that still runs as the caller.
                Environment.FailFast("ClaudeGuard control pipe: RevertToSelf failed");
            }
        }

        return token is null ? (null, $"OpenThreadToken failed while impersonating (Win32 {openError})") : (token, null);
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ImpersonateNamedPipeClient(SafePipeHandle namedPipe);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool RevertToSelf();

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenThreadToken(IntPtr thread, uint desiredAccess, [MarshalAs(UnmanagedType.Bool)] bool openAsSelf, out SafeAccessTokenHandle token);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentThread();

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeClientProcessId(IntPtr pipe, out uint clientProcessId);
}
