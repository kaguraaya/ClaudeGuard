// ClaudeGuard.TestProbe - makes test connections and reports the outcome as JSON.
//
//   tcp  <ip> <port> [timeoutMs]   connect once; exit 0 if connected, 1 if not
//   udp  <ip> <port> [timeoutMs]   send one datagram and wait for it to be echoed back;
//                                  exit 0 on echo (WFP drops blocked UDP silently, so a
//                                  successful send alone proves nothing)
//   hold <ip> <port>               connect, then for each stdin line "ping" send 4 bytes
//                                  and wait (2 s) for them to be echoed; "quit" exits
//   listen <ip> <port>             TCP echo server (port 0 = any); prints the port, then
//                                  serves until killed. Lets tests own a listener in a
//                                  separate process they can kill.
//   hold-permit <provider> <sublayer> <appPath> <port>
//                                  open a dynamic WFP session, permit <appPath> to reach
//                                  loopback <port>, print one line, then wait forever.
//                                  Tests kill it to simulate the service crashing.
//   pipe <name> <json>               one request line to a local named pipe (identification
//                                  level); prints the response line.
//   tamper <provider> <sublayer> <blockKey> <appPath>
//                                  try, as whatever user runs the probe, to open BFE,
//                                  delete the block filter, add a permit under our
//                                  provider and delete the provider. One JSON line per
//                                  step with the raw error code (0 = it worked).
//   resolve <hostname> [timeoutMs]  resolve through the system resolver (getaddrinfo, i.e.
//                                  the DNS Client service), like most native apps; prints
//                                  ok, the number of addresses and the time, not the
//                                  addresses themselves
//   fake-clash <pipeName> <modeFile>
//                                  stand-in for a Mihomo core (tests copy the probe as
//                                  verge-mihomo.exe): a TCP echo server on 127.0.0.1 (the
//                                  "mixed port", printed) and a Clash-style controller on
//                                  the named pipe that answers GET /version and /configs,
//                                  reading the mode from <modeFile> on every request
//   burst <tcp|udp> <ip> <port> <periodMs> <durationMs> <timeoutMs>
//                                  start one attempt every periodMs for durationMs without
//                                  waiting for earlier ones (TCP connect / one UDP datagram),
//                                  then print a summary: attempts, ok, error names. Used by
//                                  the comparison experiment; a TCP "ok" through a TUN only
//                                  means the TUN stack accepted it, so the experiment's
//                                  evidence is the WFP audit, not this summary
//   relay <listenPort> <ip> <port> TCP relay: listen on 127.0.0.1 (0 = any), print the port,
//                                  connect each client to <ip>:<port> and copy both ways
//                                  (a stand-in for a local forwarder such as ssh -L)
//   connect-hold <proxyPort> <holdMs> <ip:port>...
//                                  open one HTTP CONNECT tunnel per target through the proxy
//                                  on 127.0.0.1:<proxyPort>, check each with a 4-byte echo,
//                                  print one line per tunnel, then keep them open for holdMs
//                                  (so the proxy core lists them; used by the rule-check
//                                  compatibility test)
//
// Output is one JSON object per line: {"op":..,"ok":..,"socketError":..,"ms":..}.
// socketError is the WinSock error name (e.g. AccessDenied when WFP blocks a connect).

using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using ClaudeGuard.Wfp;

if (args.Length is 2 or 3 && args[0] == "resolve")
{
    var sw = Stopwatch.StartNew();
    var timeout = args.Length == 3 && int.TryParse(args[2], out var rt) ? rt : 5000;
    try
    {
        using var cts = new CancellationTokenSource(timeout);
        var addresses = await Dns.GetHostAddressesAsync(args[1], cts.Token);
        Console.WriteLine($"{{\"op\":\"resolve\",\"ok\":true,\"addresses\":{addresses.Length},\"ms\":{sw.ElapsedMilliseconds}}}");
        return 0;
    }
    catch (Exception ex) when (ex is SocketException or OperationCanceledException)
    {
        var error = ex is SocketException se ? se.SocketErrorCode.ToString() : "Timeout";
        Console.WriteLine($"{{\"op\":\"resolve\",\"ok\":false,\"socketError\":\"{error}\",\"ms\":{sw.ElapsedMilliseconds}}}");
        return 1;
    }
}

if (args.Length == 3 && args[0] == "fake-clash")
{
    var proxy = new TcpListener(IPAddress.Loopback, 0);
    proxy.Start();
    var mixedPort = ((IPEndPoint)proxy.LocalEndpoint).Port;
    _ = Task.Run(async () =>
    {
        while (true)
        {
            var c = await proxy.AcceptTcpClientAsync();
            _ = Task.Run(async () =>
            {
                using (c)
                {
                    var buffer = new byte[256];
                    var stream = c.GetStream();
                    int n;
                    try { while ((n = await stream.ReadAsync(buffer)) > 0) await stream.WriteAsync(buffer.AsMemory(0, n)); }
                    catch (IOException) { }
                }
            });
        }
    });

    _ = Task.Run(async () =>
    {
        while (true)
        {
            var pipe = new System.IO.Pipes.NamedPipeServerStream(args[1], System.IO.Pipes.PipeDirection.InOut,
                System.IO.Pipes.NamedPipeServerStream.MaxAllowedServerInstances, System.IO.Pipes.PipeTransmissionMode.Byte, System.IO.Pipes.PipeOptions.Asynchronous);
            await pipe.WaitForConnectionAsync();
            _ = Task.Run(async () =>
            {
                await using (pipe)
                {
                    var reader = new StreamReader(pipe, System.Text.Encoding.ASCII, false, 1024, leaveOpen: true);
                    try
                    {
                        while (await reader.ReadLineAsync() is { Length: > 0 } line)
                        {
                            while (await reader.ReadLineAsync() is { Length: > 0 }) { }
                            var mode = File.ReadAllText(args[2]).Trim();
                            var body = line.Split(' ')[1] switch
                            {
                                "/version" => "{\"meta\":true,\"version\":\"fake-mihomo\"}",
                                "/configs" => $"{{\"mode\":\"{mode}\",\"mixed-port\":{mixedPort},\"tun\":{{\"enable\":false}}}}",
                                _ => "{}",
                            };
                            var bytes = System.Text.Encoding.UTF8.GetBytes(body);
                            await pipe.WriteAsync(System.Text.Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {bytes.Length}\r\n\r\n"));
                            await pipe.WriteAsync(bytes);
                            await pipe.FlushAsync();
                        }
                    }
                    catch (IOException) { }
                }
            });
        }
    });

    Console.WriteLine($"{{\"op\":\"fake-clash\",\"ok\":true,\"port\":{mixedPort}}}");
    Console.Out.Flush();
    Thread.Sleep(Timeout.Infinite);
    return 0;
}

if (args.Length == 5 && args[0] == "hold-permit")
{
    var keys = new WfpPolicyKeys(Guid.Parse(args[1]), Guid.Parse(args[2]), "ClaudeGuard test");
    var engine = WfpEngine.Open("ClaudeGuard test permit holder", dynamic: true);
    var permits = AppEgressPolicy.PermitLoopbackProxy(engine, keys, args[3], ushort.Parse(args[4]));
    Console.WriteLine($"{{\"op\":\"permit\",\"ok\":true,\"count\":{permits.Count}}}");
    Console.Out.Flush();
    Thread.Sleep(Timeout.Infinite);
    GC.KeepAlive(engine);
    return 0;
}

if (args.Length == 3 && args[0] == "pipe")
{
    // pipe <name> <json>: one request line to a local named pipe at identification level,
    // the response line printed as is (or "ERROR <type>"). Used to talk to the control
    // pipe as a standard user.
    try
    {
        using var pipe = new System.IO.Pipes.NamedPipeClientStream(".", args[1], System.IO.Pipes.PipeDirection.InOut, System.IO.Pipes.PipeOptions.None, System.Security.Principal.TokenImpersonationLevel.Identification);
        pipe.Connect(5000);
        var request = System.Text.Encoding.UTF8.GetBytes(args[2] + "\n");
        pipe.Write(request);
        pipe.Flush();
        using var reader = new StreamReader(pipe, System.Text.Encoding.UTF8);
        Console.WriteLine(reader.ReadLine() ?? "ERROR empty");
    }
    catch (Exception ex)
    {
        Console.WriteLine($"ERROR {ex.GetType().Name}");
    }

    return 0;
}

if (args.Length == 5 && args[0] == "tamper")
{
    var keys = new WfpPolicyKeys(Guid.Parse(args[1]), Guid.Parse(args[2]), "ClaudeGuard tamper test");
    WfpEngine? engine = null;
    Step("open", () => engine = WfpEngine.Open("ClaudeGuard tamper test", dynamic: false));
    if (engine is not null)
    {
        Step("deleteBlock", () =>
        {
            if (!engine.DeleteFilter(Guid.Parse(args[3])))
            {
                throw new WfpException("FwpmFilterDeleteByKey0", 0x80320003);
            }
        });
        Step("addPermit", () => AppEgressPolicy.PermitLoopbackProxy(WfpEngine.Open("ClaudeGuard tamper test (dyn)", dynamic: true), keys, args[4], 9));
        Step("deleteProvider", () => engine.DeleteProvider(keys.Provider));
        engine.Dispose();
    }

    return 0;
}

if (args.Length == 7 && args[0] == "burst")
{
    var udpMode = args[1] == "udp";
    var target = new IPEndPoint(IPAddress.Parse(args[2]), ushort.Parse(args[3]));
    var period = int.Parse(args[4]);
    var duration = int.Parse(args[5]);
    var attemptTimeout = int.Parse(args[6]);
    var tasks = new List<Task<string?>>();
    var started = DateTime.UtcNow;
    var clock = Stopwatch.StartNew();
    while (clock.ElapsedMilliseconds < duration)
    {
        tasks.Add(udpMode ? SendUdpAsync(target) : ConnectOnceAsync(target, attemptTimeout));
        var next = tasks.Count * period;
        var wait = next - (int)clock.ElapsedMilliseconds;
        if (wait > 0)
        {
            await Task.Delay(wait);
        }
    }

    var results = await Task.WhenAll(tasks);
    var errors = results.Where(r => r is not null).GroupBy(r => r!).Select(g => $"\"{g.Key}\":{g.Count()}");
    Console.WriteLine($"{{\"op\":\"burst\",\"proto\":\"{args[1]}\",\"attempts\":{results.Length},\"ok\":{results.Count(r => r is null)},\"errors\":{{{string.Join(",", errors)}}},\"startUtc\":\"{started:O}\",\"endUtc\":\"{DateTime.UtcNow:O}\"}}");
    return 0;

    static async Task<string?> ConnectOnceAsync(IPEndPoint target, int timeout)
    {
        var (ok, error, _) = await ConnectAsync(target, timeout);
        return ok ? null : error;
    }

    static async Task<string?> SendUdpAsync(IPEndPoint target)
    {
        try
        {
            using var udp = new Socket(target.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
            udp.Connect(target);
            await udp.SendAsync(new byte[] { 0x43, 0x47 }, SocketFlags.None);
            return null;
        }
        catch (Exception ex)
        {
            return ErrorName(ex);
        }
    }
}

if (args.Length == 4 && args[0] == "relay")
{
    var listener = new TcpListener(IPAddress.Loopback, int.Parse(args[1]));
    listener.Start();
    var upstream = new IPEndPoint(IPAddress.Parse(args[2]), ushort.Parse(args[3]));
    Console.WriteLine($"{{\"op\":\"relay\",\"ok\":true,\"port\":{((IPEndPoint)listener.LocalEndpoint).Port}}}");
    Console.Out.Flush();
    while (true)
    {
        var client = await listener.AcceptTcpClientAsync();
        _ = Task.Run(async () =>
        {
            using (client)
            using (var server = new TcpClient())
            {
                try
                {
                    using var cts = new CancellationTokenSource(2000);
                    await server.ConnectAsync(upstream, cts.Token);
                    var a = client.GetStream().CopyToAsync(server.GetStream());
                    var b = server.GetStream().CopyToAsync(client.GetStream());
                    await Task.WhenAny(a, b);
                }
                catch (Exception)
                {
                    // the client sees the connection close
                }
            }
        });
    }
}

if (args.Length >= 4 && args[0] == "connect-hold" && ushort.TryParse(args[1], out var proxyPort) && int.TryParse(args[2], out var holdMs))
{
    var tunnels = new List<TcpClient>();
    var failed = 0;
    foreach (var target in args.Skip(3))
    {
        var sw = Stopwatch.StartNew();
        var client = new TcpClient();
        try
        {
            using var cts = new CancellationTokenSource(5000);
            await client.ConnectAsync(IPAddress.Loopback, proxyPort, cts.Token);
            var stream = client.GetStream();
            var request = System.Text.Encoding.ASCII.GetBytes($"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
            await stream.WriteAsync(request, cts.Token);
            // Read the response head byte by byte up to the blank line (nothing after it is ours).
            var head = new System.Text.StringBuilder();
            var one = new byte[1];
            while (!head.ToString().EndsWith("\r\n\r\n", StringComparison.Ordinal) && head.Length < 4096)
            {
                if (await stream.ReadAsync(one, cts.Token) == 0)
                {
                    throw new IOException("proxy closed the connection");
                }

                head.Append((char)one[0]);
            }

            if (!head.ToString().StartsWith("HTTP/1.1 200", StringComparison.Ordinal) && !head.ToString().StartsWith("HTTP/1.0 200", StringComparison.Ordinal))
            {
                throw new IOException("proxy answered " + head.ToString().Split('\r')[0]);
            }

            await stream.WriteAsync(new byte[] { 0xC0, 0xDE, 0x00, 0x02 }, cts.Token);
            var echo = new byte[4];
            var read = 0;
            while (read < 4)
            {
                var n = await stream.ReadAsync(echo.AsMemory(read), cts.Token);
                if (n == 0)
                {
                    throw new IOException("tunnel closed before the echo");
                }

                read += n;
            }

            tunnels.Add(client);
            Console.WriteLine($"{{\"op\":\"connect-hold\",\"target\":\"{target}\",\"ok\":true,\"local\":\"{client.Client.LocalEndPoint}\",\"ms\":{sw.ElapsedMilliseconds}}}");
        }
        catch (Exception ex)
        {
            failed++;
            client.Dispose();
            Console.WriteLine($"{{\"op\":\"connect-hold\",\"target\":\"{target}\",\"ok\":false,\"socketError\":\"{ErrorName(ex)}\",\"detail\":{System.Text.Json.JsonSerializer.Serialize(ex.Message)},\"ms\":{sw.ElapsedMilliseconds}}}");
        }

        Console.Out.Flush();
    }

    Console.WriteLine($"{{\"op\":\"holding\",\"ok\":{(failed == 0 ? "true" : "false")},\"tunnels\":{tunnels.Count}}}");
    Console.Out.Flush();
    await Task.Delay(holdMs);
    tunnels.ForEach(c => c.Dispose());
    return failed == 0 ? 0 : 1;
}

if (args.Length < 3 || !IPAddress.TryParse(args[1], out var ip) || !ushort.TryParse(args[2], out var port))
{
    Console.Error.WriteLine("usage: ClaudeGuard.TestProbe tcp|udp|hold <ip> <port> [timeoutMs]");
    return 64;
}

var endpoint = new IPEndPoint(ip, port);
var timeoutMs = args.Length > 3 && int.TryParse(args[3], out var t) ? t : 3000;

switch (args[0])
{
    case "listen":
    {
        var listener = new TcpListener(endpoint);
        listener.Start();
        Console.WriteLine($"{{\"op\":\"listen\",\"ok\":true,\"port\":{((IPEndPoint)listener.LocalEndpoint).Port}}}");
        Console.Out.Flush();
        while (true)
        {
            var client = await listener.AcceptTcpClientAsync();
            _ = Task.Run(async () =>
            {
                using (client)
                {
                    try
                    {
                        await client.GetStream().CopyToAsync(client.GetStream());
                    }
                    catch (IOException)
                    {
                    }
                }
            });
        }
    }

    case "tcp":
    {
        var (ok, error, ms) = await ConnectAsync(endpoint, timeoutMs);
        Report("tcp", ok, error, ms);
        return ok ? 0 : 1;
    }

    case "udp":
    {
        var sw = Stopwatch.StartNew();
        try
        {
            using var udp = new Socket(ip.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
            udp.Connect(endpoint);
            udp.Send([1, 2, 3, 4]);
            using var cts = new CancellationTokenSource(timeoutMs);
            var buffer = new byte[16];
            var n = await udp.ReceiveAsync(buffer, SocketFlags.None, cts.Token);
            var ok = n == 4;
            Report("udp", ok, ok ? null : "ShortReply", sw.ElapsedMilliseconds);
            return ok ? 0 : 1;
        }
        catch (Exception ex)
        {
            Report("udp", false, ErrorName(ex), sw.ElapsedMilliseconds);
            return 1;
        }
    }

    case "hold":
    {
        using var socket = new Socket(ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        var sw = Stopwatch.StartNew();
        try
        {
            using var cts = new CancellationTokenSource(timeoutMs);
            await socket.ConnectAsync(endpoint, cts.Token);
            Report("connect", true, null, sw.ElapsedMilliseconds);
        }
        catch (Exception ex)
        {
            Report("connect", false, ErrorName(ex), sw.ElapsedMilliseconds);
            return 1;
        }

        while (Console.ReadLine() is { } line)
        {
            if (line == "quit")
            {
                return 0;
            }

            if (line != "ping")
            {
                continue;
            }

            sw.Restart();
            try
            {
                using var cts = new CancellationTokenSource(2000);
                await socket.SendAsync(new byte[] { 0xC0, 0xDE, 0x00, 0x01 }, SocketFlags.None, cts.Token);
                var buffer = new byte[4];
                var read = 0;
                while (read < 4)
                {
                    var n = await socket.ReceiveAsync(buffer.AsMemory(read), SocketFlags.None, cts.Token);
                    if (n == 0)
                    {
                        throw new SocketException((int)SocketError.ConnectionReset);
                    }

                    read += n;
                }

                Report("ping", true, null, sw.ElapsedMilliseconds);
            }
            catch (Exception ex)
            {
                Report("ping", false, ErrorName(ex), sw.ElapsedMilliseconds);
            }
        }

        return 0;
    }

    default:
        Console.Error.WriteLine($"unknown op '{args[0]}'");
        return 64;
}

static async Task<(bool Ok, string? Error, long Ms)> ConnectAsync(IPEndPoint endpoint, int timeoutMs)
{
    var sw = Stopwatch.StartNew();
    using var socket = new Socket(endpoint.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
    try
    {
        using var cts = new CancellationTokenSource(timeoutMs);
        await socket.ConnectAsync(endpoint, cts.Token);
        return (true, null, sw.ElapsedMilliseconds);
    }
    catch (Exception ex)
    {
        return (false, ErrorName(ex), sw.ElapsedMilliseconds);
    }
}

static string ErrorName(Exception ex) => ex switch
{
    SocketException se => se.SocketErrorCode.ToString(),
    OperationCanceledException => "Timeout",
    _ => ex.GetType().Name,
};

static void Step(string op, Action action)
{
    uint code = 0;
    try
    {
        action();
    }
    catch (WfpException ex)
    {
        code = ex.ErrorCode;
    }
    catch (Exception ex)
    {
        code = unchecked((uint)ex.HResult);
    }

    Console.WriteLine($"{{\"op\":\"{op}\",\"ok\":{(code == 0 ? "true" : "false")},\"code\":{code}}}");
    Console.Out.Flush();
}

static void Report(string op, bool ok, string? error, long ms)
{
    var err = error is null ? "null" : $"\"{error}\"";
    Console.WriteLine($"{{\"op\":\"{op}\",\"ok\":{(ok ? "true" : "false")},\"socketError\":{err},\"ms\":{ms}}}");
    Console.Out.Flush();
}
