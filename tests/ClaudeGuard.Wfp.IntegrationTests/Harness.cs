using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.Json;
using Xunit;


namespace ClaudeGuard.Wfp.IntegrationTests;

internal static partial class NativeTestMethods
{
    [LibraryImport("kernel32.dll", EntryPoint = "CreateHardLinkW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool CreateHardLink(string fileName, string existingFileName, nint securityAttributes);
}

/// <summary>
/// Every WFP test class joins this collection so they run one at a time: they share the
/// machine-wide filter table and the same probe executable.
/// </summary>
[CollectionDefinition(Name)]
public sealed class WfpCollection
{
    public const string Name = "WFP (serial)";
}

/// <summary>Result line printed by ClaudeGuard.TestProbe.</summary>
public sealed record ProbeResult(string Op, bool Ok, string? SocketError, long Ms)
{
    private static readonly JsonSerializerOptions Options = new() { PropertyNameCaseInsensitive = true };

    public static ProbeResult Parse(string line) =>
        JsonSerializer.Deserialize<ProbeResult>(line, Options) ?? throw new InvalidOperationException($"Bad probe output: {line}");
}

internal static class Environment2
{
    public static readonly string ProbePath = Path.Combine(AppContext.BaseDirectory, "probe", "ClaudeGuard.TestProbe.exe");

    /// <summary>Skips (or, in CI, fails) when real WFP tests cannot run here.</summary>
    public static void RequireWfp()
    {
        string? reason = null;
        if (!OperatingSystem.IsWindows())
        {
            reason = "WFP tests need Windows";
        }
        else if (!new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator))
        {
            reason = "WFP tests need an elevated (Administrator) process";
        }
        else if (!File.Exists(ProbePath))
        {
            reason = $"Test probe not found at {ProbePath}";
        }

        if (reason is null)
        {
            return;
        }

        if (Environment.GetEnvironmentVariable("CLAUDEGUARD_REQUIRE_WFP") == "1")
        {
            Assert.Fail($"CLAUDEGUARD_REQUIRE_WFP=1 but: {reason}");
        }

        Assert.Skip(reason);
    }

    /// <summary>Appends an observation to the file named by CLAUDEGUARD_OBSERVATIONS (CI evidence).</summary>
    public static void Observe(string test, string what, object? value)
    {
        var line = JsonSerializer.Serialize(new { test, what, value, utc = DateTime.UtcNow });
        TestContext.Current.TestOutputHelper?.WriteLine(line);
        var path = Environment.GetEnvironmentVariable("CLAUDEGUARD_OBSERVATIONS");
        if (!string.IsNullOrEmpty(path))
        {
            Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
            File.AppendAllText(path, line + Environment.NewLine);
        }
    }

    public static ProbeResult RunProbe(params string[] args)
    {
        using var p = Process.Start(new ProcessStartInfo(ProbePath)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        }.WithArgs(args))!;
        var output = p.StandardOutput.ReadToEnd();
        if (!p.WaitForExit(20_000))
        {
            p.Kill(entireProcessTree: true);
            throw new TimeoutException("Probe did not exit");
        }

        var line = output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).LastOrDefault()
            ?? throw new InvalidOperationException($"Probe printed nothing. stderr: {p.StandardError.ReadToEnd()}");
        return ProbeResult.Parse(line);
    }

    /// <summary>The port of a probe "listen" result line.</summary>
    public static int ParsePort(string line)
    {
        using var doc = JsonDocument.Parse(line);
        return doc.RootElement.GetProperty("port").GetInt32();
    }

    public static ProbeResult Tcp(IPEndPoint ep, int timeoutMs = 3000) =>
        RunProbe("tcp", ep.Address.ToString(), ep.Port.ToString(), timeoutMs.ToString());

    private static ProcessStartInfo WithArgs(this ProcessStartInfo psi, string[] args)
    {
        foreach (var a in args)
        {
            psi.ArgumentList.Add(a);
        }

        return psi;
    }
}

/// <summary>A probe in "hold" mode: one connection kept open, pinged on demand.</summary>
internal sealed class HeldConnection : IDisposable
{
    private readonly Process _process;

    public HeldConnection(IPEndPoint ep)
    {
        var psi = new ProcessStartInfo(Environment2.ProbePath)
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            UseShellExecute = false,
        };
        psi.ArgumentList.Add("hold");
        psi.ArgumentList.Add(ep.Address.ToString());
        psi.ArgumentList.Add(ep.Port.ToString());
        _process = Process.Start(psi)!;
        Connect = ReadResult();
    }

    public ProbeResult Connect { get; }

    public ProbeResult Ping()
    {
        _process.StandardInput.WriteLine("ping");
        _process.StandardInput.Flush();
        return ReadResult();
    }

    public void Dispose()
    {
        try
        {
            if (!_process.HasExited)
            {
                _process.StandardInput.WriteLine("quit");
                if (!_process.WaitForExit(3000))
                {
                    _process.Kill();
                }
            }
        }
        catch (InvalidOperationException)
        {
        }

        _process.Dispose();
    }

    private ProbeResult ReadResult()
    {
        var task = _process.StandardOutput.ReadLineAsync();
        if (!task.Wait(15_000) || task.Result is null)
        {
            throw new TimeoutException("Held probe gave no result");
        }

        return ProbeResult.Parse(task.Result);
    }
}

/// <summary>A process that owns a dynamic-session permit, so a test can kill it.</summary>
internal sealed class PermitHolder : IDisposable
{
    private readonly Process _process;

    public PermitHolder(WfpPolicyKeys keys, string appPath, int port)
    {
        var psi = new ProcessStartInfo(Environment2.ProbePath) { RedirectStandardOutput = true, UseShellExecute = false };
        foreach (var a in new[] { "hold-permit", keys.Provider.ToString(), keys.Sublayer.ToString(), appPath, port.ToString() })
        {
            psi.ArgumentList.Add(a);
        }

        _process = Process.Start(psi)!;
        var line = _process.StandardOutput.ReadLineAsync();
        if (!line.Wait(15_000) || line.Result is null || !line.Result.Contains("\"ok\":true"))
        {
            Kill();
            throw new InvalidOperationException($"Permit holder failed: {line.Result}");
        }
    }

    public void Kill()
    {
        if (!_process.HasExited)
        {
            _process.Kill();
            _process.WaitForExit(10_000);
        }
    }

    public void Dispose()
    {
        Kill();
        _process.Dispose();
    }
}

/// <summary>Loopback UDP echo server, run by the (unfiltered) test process.</summary>
internal sealed class UdpEchoServer : IDisposable
{
    private readonly UdpClient _udp;
    private readonly CancellationTokenSource _cts = new();

    public UdpEchoServer(IPAddress address)
    {
        _udp = new UdpClient(new IPEndPoint(address, 0));
        Port = ((IPEndPoint)_udp.Client.LocalEndPoint!).Port;
        _ = Loop();
    }

    public int Port { get; }

    public void Dispose()
    {
        _cts.Cancel();
        _udp.Dispose();
    }

    private async Task Loop()
    {
        try
        {
            while (!_cts.IsCancellationRequested)
            {
                var r = await _udp.ReceiveAsync(_cts.Token);
                await _udp.SendAsync(r.Buffer, r.RemoteEndPoint, _cts.Token);
            }
        }
        catch (Exception)
        {
            // Socket closed.
        }
    }
}

/// <summary>Loopback echo server, run by the (unfiltered) test process.</summary>
internal sealed class EchoServer : IDisposable
{
    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _cts = new();

    public EchoServer(IPAddress address, int port = 0)
    {
        _listener = new TcpListener(address, port);
        _listener.Start();
        EndPoint = (IPEndPoint)_listener.LocalEndpoint;
        _ = AcceptLoop();
    }

    public IPEndPoint EndPoint { get; }

    public void Dispose()
    {
        _cts.Cancel();
        _listener.Stop();
    }

    private async Task AcceptLoop()
    {
        try
        {
            while (!_cts.IsCancellationRequested)
            {
                var client = await _listener.AcceptTcpClientAsync(_cts.Token);
                _ = Echo(client);
            }
        }
        catch (Exception)
        {
            // Listener stopped.
        }
    }

    private async Task Echo(TcpClient client)
    {
        using (client)
        {
            try
            {
                var stream = client.GetStream();
                var buffer = new byte[256];
                int n;
                while ((n = await stream.ReadAsync(buffer, _cts.Token)) > 0)
                {
                    await stream.WriteAsync(buffer.AsMemory(0, n), _cts.Token);
                }
            }
            catch (Exception)
            {
                // Connection dropped - expected in the reauthorisation test.
            }
        }
    }
}
