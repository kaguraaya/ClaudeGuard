using System.Buffers;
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

    /// <summary>The caller as Windows sees it: its process and whether its token is an elevated administrator.</summary>
    private static ControlCaller Caller(NamedPipeServerStream pipe)
    {
        var pid = GetNamedPipeClientProcessId(pipe.SafePipeHandle.DangerousGetHandle(), out var p) ? (int)p : 0;
        var admin = false;
        string? user = null;
        string? problem = null;
        try
        {
            pipe.RunAsClient(() =>
            {
                using var identity = WindowsIdentity.GetCurrent(TokenAccessLevels.Query);
                admin = new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
                user = identity.Name;
            });
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException or System.ComponentModel.Win32Exception)
        {
            // Cannot identify the caller (anonymous level): treated as not an administrator.
            problem = $"{ex.GetType().Name}: {ex.Message}";
        }

        return new ControlCaller(admin, user, pid) { Problem = problem };
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeClientProcessId(IntPtr pipe, out uint clientProcessId);
}
