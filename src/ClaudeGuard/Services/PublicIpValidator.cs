using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text.Json;
using ClaudeGuard.Options;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace ClaudeGuard.Services;

/// <summary>
/// Resolves the current public egress IP and country using multiple independent
/// providers so a single vendor outage never blocks the health check on its own.
/// Results are cached for <see cref="VpnOptions.GeoIpCacheSeconds"/> to keep the
/// watchdog from re-querying every 10 seconds, and a change in the observed exit IP
/// between checks is logged (useful signal that the VPN failed over or dropped).
/// </summary>
public sealed class PublicIpValidator : IPublicIpValidator
{
    private readonly VpnOptions _options;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly ILogger<PublicIpValidator> _logger;

    private readonly object _cacheLock = new();
    private PublicIpCheckResult? _cached;
    private DateTime _cachedAtUtc;
    private IPAddress? _cachedSourceAddress;
    private string? _lastKnownPublicIp;

    public PublicIpValidator(IOptionsMonitor<VpnOptions> options, IHttpClientFactory httpClientFactory, ILogger<PublicIpValidator> logger)
    {
        _options = options.CurrentValue;
        _httpClientFactory = httpClientFactory;
        _logger = logger;
    }

    public async Task<PublicIpCheckResult> CheckAsync(IPAddress? sourceAddress, CancellationToken cancellationToken)
    {
        lock (_cacheLock)
        {
            if (_cached is not null &&
                Equals(_cachedSourceAddress, sourceAddress) &&
                DateTime.UtcNow - _cachedAtUtc < TimeSpan.FromSeconds(Math.Max(0, _options.GeoIpCacheSeconds)))
            {
                return _cached;
            }
        }

        var result = await CheckUncachedAsync(sourceAddress, cancellationToken);

        lock (_cacheLock)
        {
            _cached = result;
            _cachedAtUtc = DateTime.UtcNow;
            _cachedSourceAddress = sourceAddress;
        }

        return result;
    }

    private async Task<PublicIpCheckResult> CheckUncachedAsync(IPAddress? sourceAddress, CancellationToken cancellationToken)
    {
        using var client = CreateClient(sourceAddress);

        foreach (var provider in _options.GeoIpProviders)
        {
            var attempt = await TryGeoProviderAsync(client, provider, cancellationToken);
            if (attempt is not null)
            {
                var changed = NoteExitIpChange(attempt.Value.PublicIp);
                return EvaluateCountry(attempt.Value.PublicIp, attempt.Value.CountryCode, changed);
            }
        }

        // Every country-aware provider failed. Still try to learn the raw exit IP purely
        // for observability/exit-IP-change detection - we cannot evaluate the country
        // requirement without it, so this path always fails closed UNLESS the user has
        // disabled the "block on GeoIP failure" policy rule (see
        // VpnDetectionService.EvaluatePolicy) - that decision belongs to the policy
        // engine, not here; this method just reports what happened.
        string? rawIp = null;
        foreach (var provider in _options.PublicIpProviders)
        {
            rawIp = await TryRawIpProviderAsync(client, provider, cancellationToken);
            if (rawIp is not null)
            {
                break;
            }
        }

        var rawIpChanged = NoteExitIpChange(rawIp);
        _logger.LogWarning("All GeoIP providers failed to return a country code (raw exit IP: {Ip}) - failing closed", rawIp ?? "unknown");
        return new PublicIpCheckResult(
            false, rawIp, null, "All public-IP/GeoIP providers were unreachable; failing closed",
            CountryBlocked: false, ProvidersUnreachable: true, IpChanged: rawIpChanged);
    }

    /// <summary>
    /// When <paramref name="sourceAddress"/> is provided, every connection this
    /// HttpClient makes is socket-bound to that local address first, forcing it to
    /// egress via the VPN adapter that owns it - see the reasoning on
    /// <see cref="IPublicIpValidator.CheckAsync"/>. A bound client is created fresh
    /// per check (calls are infrequent thanks to the cache above) rather than reused
    /// from the factory, since the bind target can change across evaluations if the
    /// VPN adapter's address changes.
    /// </summary>
    private HttpClient CreateClient(IPAddress? sourceAddress)
    {
        if (sourceAddress is null)
        {
            return _httpClientFactory.CreateClient(nameof(PublicIpValidator));
        }

        var handler = new SocketsHttpHandler
        {
            ConnectCallback = async (context, ct) =>
            {
                var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
                try
                {
                    socket.Bind(new IPEndPoint(sourceAddress, 0));
                    await socket.ConnectAsync(context.DnsEndPoint, ct);
                    return new NetworkStream(socket, ownsSocket: true);
                }
                catch
                {
                    socket.Dispose();
                    throw;
                }
            }
        };

        return new HttpClient(handler, disposeHandler: true);
    }

    private PublicIpCheckResult EvaluateCountry(string? ip, string countryCode, bool ipChanged)
    {
        if (_options.BlockedCountryCodes.Any(c => string.Equals(c, countryCode, StringComparison.OrdinalIgnoreCase)))
        {
            return new PublicIpCheckResult(
                false, ip, countryCode, $"Public egress IP resolves to blocked country '{countryCode}'",
                CountryBlocked: true, ProvidersUnreachable: false, IpChanged: ipChanged);
        }

        return new PublicIpCheckResult(true, ip, countryCode, null, IpChanged: ipChanged);
    }

    private bool NoteExitIpChange(string? ip)
    {
        if (string.IsNullOrEmpty(ip))
        {
            return false;
        }

        var previous = Interlocked.Exchange(ref _lastKnownPublicIp, ip);
        var changed = previous is not null && !string.Equals(previous, ip, StringComparison.Ordinal);
        if (changed)
        {
            _logger.LogWarning("Public egress IP changed from {Previous} to {Current}", previous, ip);
        }

        return changed;
    }

    private async Task<(string? PublicIp, string CountryCode)?> TryGeoProviderAsync(HttpClient client, string providerUrl, CancellationToken cancellationToken)
    {
        // One retry with a short backoff per provider before moving on to the next provider.
        for (int attempt = 0; attempt < 2; attempt++)
        {
            try
            {
                using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                cts.CancelAfter(_options.GeoIpTimeoutMs);

                using var response = await client.GetAsync(providerUrl, cts.Token);
                if (!response.IsSuccessStatusCode)
                {
                    // Rate-limited (429) or blocked (403) responses will not be fixed
                    // by an immediate retry against the SAME provider - move on to the
                    // next configured provider right away instead of burning the
                    // retry (and the health check's time budget) on a provider that
                    // just told us to back off. This was observed in practice: a free
                    // GeoIP provider rate-limiting a deployment caused every health
                    // check to fail closed even though the VPN tunnel itself was fine.
                    if (response.StatusCode is System.Net.HttpStatusCode.TooManyRequests or System.Net.HttpStatusCode.Forbidden)
                    {
                        _logger.LogDebug("GeoIP provider {Provider} returned {Status} - trying the next provider instead of retrying", providerUrl, (int)response.StatusCode);
                        return null;
                    }

                    throw new HttpRequestException($"{providerUrl} returned {(int)response.StatusCode}");
                }

                var json = await response.Content.ReadAsStringAsync(cts.Token);
                using var doc = JsonDocument.Parse(json);

                var countryCode = TryGetCountryCode(doc.RootElement);
                if (string.IsNullOrWhiteSpace(countryCode))
                {
                    throw new InvalidOperationException($"{providerUrl} response had no recognizable country field");
                }

                return (TryGetIp(doc.RootElement), countryCode);
            }
            catch (Exception ex) when (attempt == 0)
            {
                _logger.LogDebug(ex, "GeoIP provider {Provider} failed on first attempt, retrying once", providerUrl);
                try
                {
                    await Task.Delay(250, cancellationToken);
                }
                catch (OperationCanceledException)
                {
                    return null;
                }
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "GeoIP provider {Provider} failed", providerUrl);
                return null;
            }
        }

        return null;
    }

    private async Task<string?> TryRawIpProviderAsync(HttpClient client, string providerUrl, CancellationToken cancellationToken)
    {
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            cts.CancelAfter(_options.GeoIpTimeoutMs);

            using var response = await client.GetAsync(providerUrl, cts.Token);
            if (!response.IsSuccessStatusCode)
            {
                return null;
            }

            var body = (await response.Content.ReadAsStringAsync(cts.Token)).Trim();
            if (body.Length == 0)
            {
                return null;
            }

            if (body.StartsWith('{'))
            {
                using var doc = JsonDocument.Parse(body);
                return TryGetIp(doc.RootElement);
            }

            // Cloudflare trace format: newline-separated key=value pairs, e.g. "ip=1.2.3.4".
            var ipLine = body.Split('\n', StringSplitOptions.RemoveEmptyEntries)
                .Select(l => l.Trim())
                .FirstOrDefault(l => l.StartsWith("ip=", StringComparison.OrdinalIgnoreCase));
            if (ipLine is not null)
            {
                return ipLine["ip=".Length..].Trim();
            }

            // Plain-text providers (ifconfig.me/ip) just return the bare address.
            return IPAddress.TryParse(body, out _) ? body : null;
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Raw IP provider {Provider} failed", providerUrl);
            return null;
        }
    }

    private static string? TryGetCountryCode(JsonElement root)
    {
        foreach (var propertyName in new[] { "country_code", "countryCode", "country" })
        {
            if (root.TryGetProperty(propertyName, out var value) && value.ValueKind == JsonValueKind.String)
            {
                return value.GetString();
            }
        }

        return null;
    }

    private static string? TryGetIp(JsonElement root)
    {
        foreach (var propertyName in new[] { "ip", "query" })
        {
            if (root.TryGetProperty(propertyName, out var value) && value.ValueKind == JsonValueKind.String)
            {
                return value.GetString();
            }
        }

        return null;
    }
}
