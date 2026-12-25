using System.Buffers;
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
    /// <summary>The optional rule-level check (null when it is off or the core does not proxy at all).</summary>
    public RuleCheckFact? Rules { get; init; }

    /// <summary>TUN strict route (Mihomo reports tun.strict-route; omitted = off). Null when the controller reports no TUN object (sing-box).</summary>
    public bool? TunStrictRoute { get; init; }

    /// <summary>Whether TUN DNS hijack is configured (tun.dns-hijack not empty). Null when not reported.</summary>
    public bool? TunDnsHijack { get; init; }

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

    public static (string? Mode, bool? TunEnabled, string? TunDevice, IReadOnlyList<ushort> Ports, bool? StrictRoute, bool? DnsHijack)? ParseConfigs(ReadOnlySpan<byte> json)
    {
        string? mode = null, device = null;
        bool? tun = null, strict = null, hijack = null;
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
            // Mihomo omits false / empty fields (omitempty): inside a TUN object, absent = off.
            strict = false;
            hijack = false;
            while (r.Read() && r.TokenType == JsonTokenType.PropertyName)
            {
                var which = r.ValueTextEquals("enable"u8) ? 1 : r.ValueTextEquals("device"u8) ? 2 : r.ValueTextEquals("strict-route"u8) ? 3 : r.ValueTextEquals("dns-hijack"u8) ? 4 : 0;
                r.Read();
                if (which == 1 && r.TokenType is JsonTokenType.True or JsonTokenType.False) tun = r.GetBoolean();
                else if (which == 2 && r.TokenType == JsonTokenType.String) device = r.GetString();
                else if (which == 3 && r.TokenType is JsonTokenType.True or JsonTokenType.False) strict = r.GetBoolean();
                else if (which == 4 && r.TokenType == JsonTokenType.StartArray)
                {
                    // Only whether the list is empty; the entries are not kept.
                    var depth = r.CurrentDepth;
                    r.Read();
                    hijack = r.TokenType != JsonTokenType.EndArray;
                    while (!(r.TokenType == JsonTokenType.EndArray && r.CurrentDepth == depth) && r.Read()) { }
                }
                else r.Skip();
            }

            return true;
        });

        if (!ok) return null;
        if (mode is { Length: > 32 }) mode = null;
        return (mode, tun, string.IsNullOrWhiteSpace(device) || device.Length > 128 ? null : device, ports.Distinct().ToList(), strict, hijack);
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
    Task<(ControllerFact? Fact, string? Problem)> QueryMihomoPipeAsync(IReadOnlySet<int> corePids, CancellationToken ct, RuleCheckRequest? rules = null);

    /// <summary>A Clash API on one named pipe (the user-specified core), accepted only if the pipe's server process is one of <paramref name="corePids"/>.</summary>
    Task<(ControllerFact? Fact, string? Problem)> QueryPipeAsync(string pipeName, IReadOnlySet<int> corePids, CancellationToken ct, RuleCheckRequest? rules = null);

    /// <summary>A Clash API on one loopback port, accepted only while the port is owned by <paramref name="corePid"/>.</summary>
    Task<(ControllerFact? Fact, string? Problem)> QueryLoopbackApiAsync(int corePid, ushort port, CancellationToken ct, RuleCheckRequest? rules = null);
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

    public async Task<(ControllerFact? Fact, string? Problem)> QueryMihomoPipeAsync(IReadOnlySet<int> corePids, CancellationToken ct, RuleCheckRequest? rules = null)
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
            var (fact, problem) = await QueryOnePipeAsync(name, "mihomo-pipe", corePids, rules, ct).ConfigureAwait(false);
            if (fact is not null)
            {
                return (fact, null);
            }

            problems.Add($"{name}: {problem}");
        }

        return (null, string.Join("; ", problems));
    }

    public async Task<(ControllerFact? Fact, string? Problem)> QueryPipeAsync(string pipeName, IReadOnlySet<int> corePids, CancellationToken ct, RuleCheckRequest? rules = null)
    {
        try
        {
            if (!_pipeNames().Any(n => n.Equals(pipeName, StringComparison.OrdinalIgnoreCase)))
            {
                return (null, $"pipe '{pipeName}' not found");
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return (null, $"pipe list not readable ({ex.GetType().Name})");
        }

        return await QueryOnePipeAsync(pipeName, "custom-pipe", corePids, rules, ct).ConfigureAwait(false);
    }

    private async Task<(ControllerFact? Fact, string? Problem)> QueryOnePipeAsync(string name, string kind, IReadOnlySet<int> corePids, RuleCheckRequest? rules, CancellationToken ct)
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
                    throw new UnauthorizedAccessException($"pipe server (pid {pid?.ToString() ?? "unknown"}) is not a running {(kind == "mihomo-pipe" ? "Mihomo core" : "configured core")}");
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

        return await QueryAsync(http, kind, name, () => serverPid, rules, ct).ConfigureAwait(false);
    }

    public async Task<(ControllerFact? Fact, string? Problem)> QueryLoopbackApiAsync(int corePid, ushort port, CancellationToken ct, RuleCheckRequest? rules = null)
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

        return await QueryAsync(http, "clash-api-loopback", $"127.0.0.1:{port}", () => corePid, rules, ct).ConfigureAwait(false);
    }

    private bool OwnedOnlyBy(ushort port, int pid, out string? why)
    {
        var owners = _listeners().Where(l => l.Port == port && l.AcceptsLoopback).Select(l => l.Pid).Distinct().ToList();
        why = owners.Count == 0 ? $"nothing listens on loopback port {port}"
            : owners.Any(o => o != pid) ? $"loopback port {port} is not owned (only) by the core"
            : null;
        return why is null;
    }

    private static async Task<(ControllerFact?, string?)> QueryAsync(HttpClient http, string kind, string endpoint, Func<int> serverPid, RuleCheckRequest? rules, CancellationToken ct)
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
            var fact = new ControllerFact(kind, endpoint, serverPid(), version, c.Mode, c.TunEnabled, c.TunDevice, c.Ports, selection)
            {
                TunStrictRoute = c.StrictRoute,
                TunDnsHijack = c.DnsHijack,
            };
            if (rules is not null && fact.RoutesThroughProxy == true)
            {
                fact = fact with { Rules = await CheckRulesAsync(http, rules, ct).ConfigureAwait(false) };
            }

            return (fact, null);
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or TaskCanceledException or UnauthorizedAccessException or TimeoutException)
        {
            var denied = ex as UnauthorizedAccessException ?? ex.InnerException as UnauthorizedAccessException ?? ex.InnerException?.InnerException as UnauthorizedAccessException;
            if (denied is null && ex is HttpRequestException && ex.Message.Contains("HTTP 401", StringComparison.Ordinal))
            {
                return (null, "the controller requires a secret: not supported (ClaudeGuard never reads secrets)");
            }

            return (null, denied?.Message ?? ex.GetType().Name);
        }
    }

    /// <summary>Largest /connections or /rules response read (a busy core lists thousands of connections).</summary>
    private const int MaxListBytes = 16 * 1024 * 1024;

    /// <summary>
    /// The optional rule check: which outbound carries each connection of a protected app.
    /// The response is parsed in a pooled buffer that is cleared afterwards; only counts leave.
    /// </summary>
    internal static async Task<RuleCheckFact> CheckRulesAsync(HttpClient http, RuleCheckRequest request, CancellationToken ct)
    {
        (int Examined, Dictionary<string, int> Leaves, int ByPath, int BySocket)? parsed;
        var matcher = new ProtectedConnectionMatcher(request);
        try
        {
            var (buffer, length) = await GetPooledAsync(http, "/connections", ct).ConfigureAwait(false);
            try
            {
                parsed = ConnectionsJson.Parse(buffer.AsSpan(0, length), matcher.Match);
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
            }
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or TaskCanceledException or InvalidDataException or System.ComponentModel.Win32Exception)
        {
            return RuleCheckFact.Failed($"/connections: {ex.Message}");
        }

        if (parsed is null)
        {
            return RuleCheckFact.Failed("/connections unreadable");
        }

        var (examined, leaves, byPath, bySocket) = parsed.Value;
        int direct = 0, proxied = 0, unknown = 0;
        foreach (var (leaf, count) in leaves)
        {
            var hop = Hop.Unknown;
            if (leaf.Length > 0)
            {
                try
                {
                    var body = await GetAsync(http, "/proxies/" + Uri.EscapeDataString(leaf), ct).ConfigureAwait(false);
                    hop = Classify(ClashApiJson.ParseProxy(body)?.Type);
                    Array.Clear(body);
                }
                catch (Exception ex) when (ex is HttpRequestException or IOException or TaskCanceledException)
                {
                    hop = Hop.Unknown;
                }
            }

            switch (hop)
            {
                case Hop.Direct: direct += count; break;
                case Hop.Node: proxied += count; break;
                default: unknown += count; break; // a group as carrier, reject, or an unknown type
            }
        }

        string? fingerprint = null;
        if (direct > 0 || request.WantRulesFingerprint)
        {
            fingerprint = await RulesFingerprintAsync(http, ct).ConfigureAwait(false);
        }

        return new RuleCheckFact(examined, byPath + bySocket, byPath, bySocket, direct, proxied, unknown, fingerprint, null);
    }

    internal static async Task<string?> RulesFingerprintAsync(HttpClient http, CancellationToken ct)
    {
        try
        {
            var (buffer, length) = await GetPooledAsync(http, "/rules", ct).ConfigureAwait(false);
            try
            {
                return ConnectionsJson.RulesFingerprint(buffer.AsSpan(0, length));
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
            }
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or TaskCanceledException or InvalidDataException)
        {
            return null;
        }
    }

    /// <summary>Reads a response into a rented buffer (the caller returns it, cleared).</summary>
    private static async Task<(byte[] Buffer, int Length)> GetPooledAsync(HttpClient http, string path, CancellationToken ct)
    {
        using var response = await http.GetAsync(path, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            throw new HttpRequestException($"{path}: HTTP {(int)response.StatusCode}");
        }

        await using var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        var buffer = ArrayPool<byte>.Shared.Rent(64 * 1024);
        var length = 0;
        try
        {
            while (true)
            {
                if (length == buffer.Length)
                {
                    if (buffer.Length >= MaxListBytes)
                    {
                        throw new InvalidDataException($"{path}: response larger than {MaxListBytes / (1024 * 1024)} MB");
                    }

                    var bigger = ArrayPool<byte>.Shared.Rent(Math.Min(buffer.Length * 2, MaxListBytes));
                    buffer.AsSpan(0, length).CopyTo(bigger);
                    ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
                    buffer = bigger;
                }

                var n = await stream.ReadAsync(buffer.AsMemory(length), ct).ConfigureAwait(false);
                if (n == 0)
                {
                    return (buffer, length);
                }

                length += n;
            }
        }
        catch
        {
            ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
            throw;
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
