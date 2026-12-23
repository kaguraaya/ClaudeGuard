using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.Json.Serialization;
using ClaudeGuard.Wfp.Loopback;

namespace ClaudeGuard.Adapters;

/// <summary>Where the global selection of a Clash-compatible core finally sends traffic.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<SelectionOutcome>))]
public enum SelectionOutcome
{
    /// <summary>Not checked (mode is not "global").</summary>
    NotApplicable,
    /// <summary>Ends at a proxy node or relay.</summary>
    Proxied,
    /// <summary>Ends at DIRECT (or an equivalent): traffic leaves without a proxy.</summary>
    Direct,
    /// <summary>Could not be followed (load balancing, reject, too deep, API error).</summary>
    Unknown,
}

/// <summary>
/// What a proxy core's Clash-compatible controller says, whitelisted: version, mode, TUN
/// switch and device, inbound proxy ports, and where the global selection ends. Nothing
/// else is kept: Mihomo's /configs also carries inbound "authentication" entries, and
/// /proxies carries node names; both are skipped or used transiently and never stored.
/// </summary>
public sealed record ControllerFact(
    string Kind,
    string Endpoint,
    int ServerPid,
    string Version,
    string? Mode,
    bool? TunEnabled,
    string? TunDevice,
    IReadOnlyList<ushort> ProxyPorts,
    SelectionOutcome GlobalSelection)
{
    /// <summary>True when the core forwards through its rules or proxies; false for mode "direct" or a global selection of DIRECT; null if unknown.</summary>
    public bool? RoutesThroughProxy => Mode is null ? null
        : Mode.Equals("direct", StringComparison.OrdinalIgnoreCase) ? false
        : Mode.Equals("global", StringComparison.OrdinalIgnoreCase) ? GlobalSelection switch
        {
            SelectionOutcome.Proxied => true,
            SelectionOutcome.Direct => false,
            _ => null,
        }
        : true;
}

/// <summary>Whitelisted parsing of /version, /configs and /proxies/{name} (Mihomo and sing-box share the shapes).</summary>
public static class ClashApiJson
{
    private static readonly JsonReaderOptions Options = new() { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true, MaxDepth = 16 };

    public static string? ParseVersion(ReadOnlySpan<byte> json)
    {
        string? version = null;
        return Walk(json, (ref Utf8JsonReader r) =>
        {
            if (!r.ValueTextEquals("version"u8)) return false;
            r.Read();
            if (r.TokenType == JsonTokenType.String) version = r.GetString(); else r.Skip();
            return true;
        }) && version is { Length: > 0 and <= 128 } ? version : null;
    }

    public static (string? Mode, bool? TunEnabled, string? TunDevice, IReadOnlyList<ushort> Ports)? ParseConfigs(ReadOnlySpan<byte> json)
    {
        string? mode = null, device = null;
        bool? tun = null;
        var ports = new List<ushort>();
        var ok = Walk(json, (ref Utf8JsonReader r) =>
        {
            if (r.ValueTextEquals("mode"u8))
            {
                r.Read();
                if (r.TokenType == JsonTokenType.String) mode = r.GetString(); else r.Skip();
                return true;
            }

            if (r.ValueTextEquals("mixed-port"u8) || r.ValueTextEquals("socks-port"u8) || r.ValueTextEquals("port"u8))
            {
                r.Read();
                if (r.TokenType == JsonTokenType.Number && r.TryGetInt32(out var p) && p is > 0 and < 65536) ports.Add((ushort)p); else r.Skip();
                return true;
            }

            if (!r.ValueTextEquals("tun"u8)) return false;
            r.Read();
            if (r.TokenType != JsonTokenType.StartObject) { r.Skip(); return true; }
            while (r.Read() && r.TokenType == JsonTokenType.PropertyName)
            {
                var which = r.ValueTextEquals("enable"u8) ? 1 : r.ValueTextEquals("device"u8) ? 2 : 0;
                r.Read();
                if (which == 1 && r.TokenType is JsonTokenType.True or JsonTokenType.False) tun = r.GetBoolean();
                else if (which == 2 && r.TokenType == JsonTokenType.String) device = r.GetString();
                else r.Skip();
            }

            return true;
        });

        if (!ok) return null;
        if (mode is { Length: > 32 }) mode = null;
        return (mode, tun, string.IsNullOrWhiteSpace(device) || device.Length > 128 ? null : device, ports.Distinct().ToList());
    }

    /// <summary>Only "type" and "now" of one proxy or group; member lists and history are skipped.</summary>
    public static (string? Type, string? Now)? ParseProxy(ReadOnlySpan<byte> json)
    {
        string? type = null, now = null;
        var ok = Walk(json, (ref Utf8JsonReader r) =>
        {
            var which = r.ValueTextEquals("type"u8) ? 1 : r.ValueTextEquals("now"u8) ? 2 : 0;
            if (which == 0) return false;
            r.Read();
            if (r.TokenType != JsonTokenType.String) { r.Skip(); return true; }
            if (which == 1) type = r.GetString(); else now = r.GetString();
            return true;
        });
        return ok ? (type, string.IsNullOrEmpty(now) ? null : now) : null;
    }

    private delegate bool PropertyHandler(ref Utf8JsonReader reader);

    /// <summary>Walks the top-level object; the handler consumes the properties it wants, everything else is skipped unread.</summary>
    private static bool Walk(ReadOnlySpan<byte> json, PropertyHandler handle)
    {
        try
        {
            var r = new Utf8JsonReader(json, Options);
            if (!r.Read() || r.TokenType != JsonTokenType.StartObject) return false;
            while (r.Read() && r.TokenType == JsonTokenType.PropertyName)
            {
                if (!handle(ref r))
                {
                    r.Read();
                    r.Skip();
                }
            }

            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }
}

public interface IControllerProbe
{
    /// <summary>Mihomo over its named pipe (no secret involved), accepted only if the pipe's server process is one of <paramref name="corePids"/>.</summary>
    Task<(ControllerFact? Fact, string? Problem)> QueryMihomoPipeAsync(IReadOnlySet<int> corePids, CancellationToken ct);

    /// <summary>A Clash API on one loopback port, accepted only while the port is owned by <paramref name="corePid"/>.</summary>
    Task<(ControllerFact? Fact, string? Problem)> QueryLoopbackApiAsync(int corePid, ushort port, CancellationToken ct);
}

/// <summary>
/// Local IPC only, GET requests only: named pipes whose names start with "verge-mihomo"
/// (Clash Verge Rev: "verge-mihomo-sidecar-…" and, in service mode, "verge-mihomo-…") and
/// one exactly computed loopback port. Never a LAN address, never the HTTP controller that
/// needs a secret, never a port scan, never a process that does not own the endpoint.
/// </summary>
public sealed class ControllerProbe : IControllerProbe
{
    public const string PipePrefix = "verge-mihomo";
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(2);
    private const int MaxResponseBytes = 256 * 1024;
    private const int MaxSelectionDepth = 6;

    private readonly Func<IEnumerable<string>> _pipeNames;
    private readonly Func<IReadOnlyList<ListenerInfo>> _listeners;
    private readonly Func<IntPtr, int?> _pipeServerPid;

    public ControllerProbe(
        Func<IEnumerable<string>>? pipeNames = null,
        Func<IReadOnlyList<ListenerInfo>>? listeners = null,
        Func<IntPtr, int?>? pipeServerPid = null)
    {
        _pipeNames = pipeNames ?? (() => Directory.GetFiles(@"\\.\pipe\").Select(p => p[@"\\.\pipe\".Length..]));
        _listeners = listeners ?? ListenerTable.Read;
        _pipeServerPid = pipeServerPid ?? (h => GetNamedPipeServerProcessId(h, out var pid) ? (int)pid : null);
    }

    public async Task<(ControllerFact? Fact, string? Problem)> QueryMihomoPipeAsync(IReadOnlySet<int> corePids, CancellationToken ct)
    {
        List<string> names;
        try
        {
            names = _pipeNames().Where(n => n.StartsWith(PipePrefix, StringComparison.OrdinalIgnoreCase)).Take(8).ToList();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return (null, $"pipe list not readable ({ex.GetType().Name})");
        }

        if (names.Count == 0)
        {
            return (null, "no verge-mihomo controller pipe found");
        }

        var problems = new List<string>();
        foreach (var name in names)
        {
            var serverPid = 0;
            using var http = Client(async (_, token) =>
            {
                var pipe = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous);
                try
                {
                    await pipe.ConnectAsync((int)Timeout.TotalMilliseconds, token).ConfigureAwait(false);
                    var pid = _pipeServerPid(pipe.SafePipeHandle.DangerousGetHandle());
                    if (pid is null || !corePids.Contains(pid.Value))
                    {
                        throw new UnauthorizedAccessException($"pipe server (pid {pid?.ToString() ?? "unknown"}) is not a running Mihomo core");
                    }

                    serverPid = pid.Value;
                    return pipe;
                }
                catch
                {
                    await pipe.DisposeAsync().ConfigureAwait(false);
                    throw;
                }
            });

            var (fact, problem) = await QueryAsync(http, "mihomo-pipe", name, () => serverPid, ct).ConfigureAwait(false);
            if (fact is not null)
            {
                return (fact, null);
            }

            problems.Add($"{name}: {problem}");
        }

        return (null, string.Join("; ", problems));
    }

    public async Task<(ControllerFact? Fact, string? Problem)> QueryLoopbackApiAsync(int corePid, ushort port, CancellationToken ct)
    {
        if (!OwnedOnlyBy(port, corePid, out var why))
        {
            return (null, why);
        }

        using var http = Client(async (_, token) =>
        {
            // Ownership is checked again right before connecting.
            if (!OwnedOnlyBy(port, corePid, out var reason))
            {
                throw new UnauthorizedAccessException(reason);
            }

            var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try
            {
                await socket.ConnectAsync(new IPEndPoint(IPAddress.Loopback, port), token).ConfigureAwait(false);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        });

        return await QueryAsync(http, "clash-api-loopback", $"127.0.0.1:{port}", () => corePid, ct).ConfigureAwait(false);
    }

    private bool OwnedOnlyBy(ushort port, int pid, out string? why)
    {
        var owners = _listeners().Where(l => l.Port == port && l.AcceptsLoopback).Select(l => l.Pid).Distinct().ToList();
        why = owners.Count == 0 ? $"nothing listens on loopback port {port}"
            : owners.Any(o => o != pid) ? $"loopback port {port} is not owned (only) by the core"
            : null;
        return why is null;
    }

    private static async Task<(ControllerFact?, string?)> QueryAsync(HttpClient http, string kind, string endpoint, Func<int> serverPid, CancellationToken ct)
    {
        try
        {
            var version = ClashApiJson.ParseVersion(await GetAsync(http, "/version", ct).ConfigureAwait(false));
            if (version is null)
            {
                return (null, "not a Clash-compatible controller (/version)");
            }

            var configs = ClashApiJson.ParseConfigs(await GetAsync(http, "/configs", ct).ConfigureAwait(false));
            if (configs is null)
            {
                return (null, "/configs unreadable");
            }

            var c = configs.Value;
            var selection = c.Mode is not null && c.Mode.Equals("global", StringComparison.OrdinalIgnoreCase)
                ? await FollowGlobalAsync(http, ct).ConfigureAwait(false)
                : SelectionOutcome.NotApplicable;
            return (new ControllerFact(kind, endpoint, serverPid(), version, c.Mode, c.TunEnabled, c.TunDevice, c.Ports, selection), null);
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or TaskCanceledException or UnauthorizedAccessException or TimeoutException)
        {
            var denied = ex as UnauthorizedAccessException ?? ex.InnerException as UnauthorizedAccessException ?? ex.InnerException?.InnerException as UnauthorizedAccessException;
            return (null, denied?.Message ?? ex.GetType().Name);
        }
    }

    /// <summary>Follows GLOBAL's selection through groups. Names are used only to build the next request.</summary>
    private static async Task<SelectionOutcome> FollowGlobalAsync(HttpClient http, CancellationToken ct)
    {
        var name = "GLOBAL";
        for (var depth = 0; depth < MaxSelectionDepth; depth++)
        {
            byte[] body;
            try
            {
                body = await GetAsync(http, "/proxies/" + Uri.EscapeDataString(name), ct).ConfigureAwait(false);
            }
            catch (HttpRequestException)
            {
                return SelectionOutcome.Unknown;
            }

            var p = ClashApiJson.ParseProxy(body);
            Array.Clear(body);
            switch (Classify(p?.Type))
            {
                case Hop.Group when p?.Now is { } next:
                    name = next;
                    continue;
                case Hop.Direct:
                    return SelectionOutcome.Direct;
                case Hop.Node:
                    return SelectionOutcome.Proxied;
                default:
                    return SelectionOutcome.Unknown;
            }
        }

        return SelectionOutcome.Unknown;
    }

    private enum Hop { Unknown, Group, Direct, Node }

    private static Hop Classify(string? type) => type?.ToLowerInvariant() switch
    {
        null or "" => Hop.Unknown,
        "selector" or "urltest" or "fallback" => Hop.Group,
        "direct" or "compatible" or "pass" => Hop.Direct,
        // Rejected traffic does not leak, but nothing is proxied either; load balancing hides the member.
        "reject" or "rejectdrop" or "loadbalance" or "dns" => Hop.Unknown,
        _ => Hop.Node,
    };

    private static async Task<byte[]> GetAsync(HttpClient http, string path, CancellationToken ct)
    {
        using var response = await http.GetAsync(path, ct).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            // Only the endpoint kind is reported, never a proxy name from the path.
            throw new HttpRequestException($"/{path.Split('/')[1]}: HTTP {(int)response.StatusCode}");
        }

        return await response.Content.ReadAsByteArrayAsync(ct).ConfigureAwait(false);
    }

    private static HttpClient Client(Func<SocketsHttpConnectionContext, CancellationToken, ValueTask<Stream>> connect) =>
        new(new SocketsHttpHandler
        {
            UseProxy = false,
            AllowAutoRedirect = false,
            UseCookies = false,
            ConnectCallback = connect,
            ConnectTimeout = Timeout,
        })
        {
            BaseAddress = new Uri("http://127.0.0.1"),
            Timeout = Timeout,
            MaxResponseContentBufferSize = MaxResponseBytes,
        };

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeServerProcessId(IntPtr pipe, out uint serverProcessId);
}
