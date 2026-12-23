using System.IO.Pipes;
using System.Text;
using ClaudeGuard.Adapters;
using Xunit;

namespace ClaudeGuard.Wfp.IntegrationTests;

/// <summary>
/// Real Windows named pipes: the Mihomo controller is accepted only if the pipe's server
/// process (GetNamedPipeServerProcessId) is one of the running cores. A pipe served by
/// anyone else is dropped before a single request is sent. Needs no administrator rights.
/// </summary>
public sealed class ControllerPipeTests : IDisposable
{
    private readonly string _name = $"{ControllerProbe.PipePrefix}-cgtest-{Guid.NewGuid():N}";
    private readonly CancellationTokenSource _cts = new();
    private readonly List<string> _requests = [];
    private readonly Task _server;

    public ControllerPipeTests()
    {
        _server = Task.Run(Serve);
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private async Task Serve()
    {
        while (!_cts.IsCancellationRequested)
        {
            var pipe = new NamedPipeServerStream(_name, PipeDirection.InOut, NamedPipeServerStream.MaxAllowedServerInstances, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
            try
            {
                await pipe.WaitForConnectionAsync(_cts.Token);
            }
            catch
            {
                await pipe.DisposeAsync();
                return;
            }

            _ = Task.Run(async () =>
            {
                await using (pipe)
                {
                    var reader = new StreamReader(pipe, Encoding.ASCII, false, 1024, leaveOpen: true);
                    try
                    {
                        while (await reader.ReadLineAsync() is { Length: > 0 } line)
                        {
                            lock (_requests) _requests.Add(line);
                            while (await reader.ReadLineAsync() is { Length: > 0 }) { }
                            var path = line.Split(' ')[1];
                            var body = path switch
                            {
                                "/version" => """{"meta":true,"version":"v1.19.test"}""",
                                "/configs" => """{"mode":"rule","mixed-port":7897,"authentication":["u:p"],"tun":{"enable":true,"device":"Meta"}}""",
                                _ => "{}",
                            };
                            var bytes = Encoding.UTF8.GetBytes(body);
                            await pipe.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {bytes.Length}\r\n\r\n"));
                            await pipe.WriteAsync(bytes);
                            await pipe.FlushAsync();
                        }
                    }
                    catch (IOException)
                    {
                        // client went away
                    }
                }
            });
        }
    }

    private ControllerProbe Probe() => new(pipeNames: () => [_name]);

    [Fact]
    public async Task PipeServedByACore_IsRead()
    {
        var (fact, problem) = await Probe().QueryMihomoPipeAsync(new HashSet<int> { Environment.ProcessId }, Ct);
        Assert.Null(problem);
        Assert.NotNull(fact);
        Assert.Equal(Environment.ProcessId, fact.ServerPid);
        Assert.Equal("rule", fact.Mode);
        Assert.True(fact.TunEnabled);
        Assert.Equal([(ushort)7897], fact.ProxyPorts);
        Assert.DoesNotContain("u:p", fact.ToString(), StringComparison.Ordinal);
        lock (_requests) Assert.All(_requests, r => Assert.StartsWith("GET ", r, StringComparison.Ordinal));
    }

    [Fact]
    public async Task PipeServedBySomeoneElse_IsDroppedBeforeAnyRequest()
    {
        var (fact, problem) = await Probe().QueryMihomoPipeAsync(new HashSet<int> { Environment.ProcessId + 1 }, Ct);
        Assert.Null(fact);
        Assert.Contains("not a running Mihomo core", problem, StringComparison.Ordinal);
        await Task.Delay(200, Ct);
        lock (_requests) Assert.Empty(_requests);
    }

    [Fact]
    public async Task OnlyPipesWithThePrefixAreConsidered()
    {
        var probe = new ControllerProbe(pipeNames: () => ["some-other-pipe", "mihomo"]);
        var (fact, problem) = await probe.QueryMihomoPipeAsync(new HashSet<int> { Environment.ProcessId }, Ct);
        Assert.Null(fact);
        Assert.Contains("no verge-mihomo", problem, StringComparison.Ordinal);
    }

    [Fact]
    public async Task RealPipeListing_FindsTheTestPipe()
    {
        // The production listing (\\.\pipe\ directory) sees pipes by name only.
        for (var i = 0; i < 20; i++)
        {
            if (Directory.GetFiles(@"\\.\pipe\").Any(p => p.EndsWith("\\" + _name, StringComparison.OrdinalIgnoreCase)))
            {
                return;
            }

            await Task.Delay(100, Ct);
        }

        Assert.Fail("test pipe not listed");
    }

    public void Dispose()
    {
        _cts.Cancel();
        try { _server.Wait(2000); } catch (AggregateException) { }
        _cts.Dispose();
    }
}
