using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using ClaudeGuard.Interop;
using ClaudeGuard.Models;
using ClaudeGuard.Options;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace ClaudeGuard.Services;

public sealed class VpnDetectionService : IVpnDetectionService
{
    private readonly VpnOptions _options;
    private readonly ILogger<VpnDetectionService> _logger;
    private readonly IPublicIpValidator _publicIpValidator;

    public VpnDetectionService(IOptionsMonitor<VpnOptions> options, ILogger<VpnDetectionService> logger, IPublicIpValidator publicIpValidator)
    {
        _options = options.CurrentValue;
        _logger = logger;
        _publicIpValidator = publicIpValidator;
    }

    public NetworkInterface? FindVpnAdapter()
    {
        var allAdapters = NetworkInterface.GetAllNetworkInterfaces();

        // Prefer the structured, multi-identifier selection made via the Tray app's
        // adapter selector UI (GUID -> MAC -> description -> index -> last-known
        // alias fallback chain - see VpnAdapterResolver) over the legacy regex/plain
        // AdapterPatterns matching. This survives Windows renaming the adapter far
        // more reliably than name matching alone, and never depends on FriendlyName
        // by itself.
        var selection = VpnAdapterSelectionStore.Load();
        if (!selection.IsEmpty)
        {
            var resolved = VpnAdapterResolver.Resolve(selection, allAdapters);
            if (resolved is not null)
            {
                if (!string.Equals(selection.LastKnownAlias, resolved.Name, StringComparison.Ordinal))
                {
                    selection.LastKnownAlias = resolved.Name;
                    try
                    {
                        VpnAdapterSelectionStore.Save(selection);
                    }
                    catch (Exception ex)
                    {
                        _logger.LogDebug(ex, "Failed to persist updated LastKnownAlias for the selected VPN adapter");
                    }
                }

                return resolved;
            }

            _logger.LogWarning(
                "The VPN adapter selected via the Tray app's adapter selector (GUID {Guid}, last known alias '{Alias}') " +
                "could not be found by any identifier - it may have been removed. Falling back to Vpn:AdapterPatterns, if configured.",
                selection.Guid, selection.LastKnownAlias);
        }

        var patterns = _options.AdapterPatterns;
        if (patterns.Count == 0)
        {
            return null;
        }

        return allAdapters.FirstOrDefault(nic =>
            AdapterPatternMatcher.IsMatch(nic.Description, patterns) ||
            AdapterPatternMatcher.IsMatch(nic.Name, patterns));
    }

    public IReadOnlyList<NetworkInterface> GetNonVpnAdapters(NetworkInterface? vpnAdapter)
    {
        return NetworkInterface.GetAllNetworkInterfaces()
            .Where(nic => nic.NetworkInterfaceType != NetworkInterfaceType.Loopback)
            .Where(nic => vpnAdapter is null || nic.Id != vpnAdapter.Id)
            .ToList();
    }

    /// <summary>
    /// Measures every health-check step it can and returns them ALL (see
    /// <see cref="HealthCheckStep"/>) regardless of whether any individual step
    /// failed - this is purely HEALTH INFORMATION. The BLOCKING decision
    /// (VpnHealthResult.Healthy) is made separately by <see cref="EvaluatePolicy"/>
    /// against the user's active <see cref="SecurityProfile"/>, so e.g. "public IP is
    /// in Iran" can be reported without necessarily blocking Claude on a split-tunnel
    /// VPN where that is expected and safe.
    /// </summary>
    public async Task<VpnHealthResult> CheckHealthAsync(CancellationToken cancellationToken)
    {
        var steps = new List<HealthCheckStep>();

        // 1. Adapter exists (matched via regex-or-literal, case-insensitive, against both
        //    InterfaceDescription and InterfaceAlias - survives Windows renaming the adapter).
        var adapter = FindVpnAdapter();
        if (adapter is null)
        {
            steps.Add(new HealthCheckStep("Adapter Found", false, "No adapter matched the configured selection/patterns"));
            return EvaluatePolicy(null, steps, new List<string>());
        }

        steps.Add(new HealthCheckStep("Adapter Found", true, $"'{adapter.Name}' ({adapter.Description})"));

        // 2. Adapter status is Up
        if (adapter.OperationalStatus != OperationalStatus.Up)
        {
            steps.Add(new HealthCheckStep("Adapter Up", false, $"Status: {adapter.OperationalStatus}"));
            return EvaluatePolicy(adapter, steps, new List<string>());
        }

        steps.Add(new HealthCheckStep("Adapter Up", true, "Status: Up"));

        var ipProps = adapter.GetIPProperties();

        // 3. Adapter has an IPv4 address
        var ipv4Address = ipProps.UnicastAddresses
            .FirstOrDefault(a => a.Address.AddressFamily == AddressFamily.InterNetwork);
        steps.Add(ipv4Address is not null
            ? new HealthCheckStep("IPv4 Address", true, ipv4Address.Address.ToString())
            : new HealthCheckStep("IPv4 Address", false, "No IPv4 unicast address on adapter"));

        // 4. Adapter has a default gateway
        var gateway = ipProps.GatewayAddresses
            .FirstOrDefault(g => g.Address.AddressFamily == AddressFamily.InterNetwork);
        steps.Add(gateway is not null
            ? new HealthCheckStep("Gateway", true, gateway.Address.ToString())
            : new HealthCheckStep("Gateway", false, "No default gateway configured on adapter"));

        // 5. Default route goes through the VPN adapter - only measurable with an IPv4 address.
        if (ipv4Address is not null)
        {
            IPv4InterfaceProperties? ipv4Props;
            try
            {
                ipv4Props = ipProps.GetIPv4Properties();
            }
            catch (NetworkInformationException)
            {
                ipv4Props = null;
            }

            var bestIfIndex = IpHelper.GetDefaultRouteInterfaceIndex();
            if (bestIfIndex is null || ipv4Props is null || bestIfIndex.Value != ipv4Props.Index)
            {
                steps.Add(new HealthCheckStep(
                    "Default Route", false,
                    $"Expected interface index {ipv4Props?.Index.ToString() ?? "unknown"} ('{adapter.Name}'), actual default-route interface index {bestIfIndex?.ToString() ?? "unknown"}"));
            }
            else
            {
                steps.Add(new HealthCheckStep("Default Route", true, $"ifIndex {bestIfIndex} ('{adapter.Name}')"));
            }

            // 6. Internet connectivity works - bound to the VPN adapter's own local IP
            //    (see HasInternetConnectivityAsync) so this measures the VPN's actual
            //    egress path, not whatever interface the OS's per-destination routing
            //    happens to pick.
            if (await HasInternetConnectivityAsync(ipv4Address.Address, cancellationToken))
            {
                steps.Add(new HealthCheckStep("Internet", true, $"Connected via {ipv4Address.Address}"));
            }
            else
            {
                steps.Add(new HealthCheckStep("Internet", false, $"No connection via {ipv4Address.Address} to any of: {string.Join(", ", _options.ConnectivityTestHosts)}"));
            }

            // 7. Public IP / country / IP-change / GeoIP-provider-availability - bound to
            //    the VPN adapter's own address for the same reason as the connectivity
            //    check above. Reported as separate steps because whether any of these
            //    actually BLOCK Claude is a user policy decision (split-tunnel VPNs
            //    legitimately show the local ISP's country here) - see EvaluatePolicy.
            var ipCheck = await _publicIpValidator.CheckAsync(ipv4Address.Address, cancellationToken);
            steps.Add(new HealthCheckStep("Public IP", ipCheck.PublicIp is not null, ipCheck.PublicIp ?? "unknown"));
            steps.Add(new HealthCheckStep(
                "Country", !ipCheck.CountryBlocked,
                ipCheck.CountryCode ?? (ipCheck.ProvidersUnreachable ? "unknown (GeoIP providers unreachable)" : "unknown")));
            steps.Add(new HealthCheckStep(
                "GeoIP Availability", !ipCheck.ProvidersUnreachable,
                ipCheck.ProvidersUnreachable ? "All configured GeoIP providers were unreachable" : "OK"));
            steps.Add(new HealthCheckStep(
                "Public IP Changed", !ipCheck.IpChanged,
                ipCheck.IpChanged ? $"Changed to {ipCheck.PublicIp}" : "Unchanged since last check"));
        }

        // 8. DNS resolution works through the VPN's own DNS server(s)
        var vpnDnsServers = ipProps.DnsAddresses
            .Where(a => a.AddressFamily == AddressFamily.InterNetwork)
            .ToList();

        if (vpnDnsServers.Count == 0)
        {
            steps.Add(new HealthCheckStep("DNS", false, "No DNS servers configured on adapter"));
        }
        else
        {
            bool dnsOk = false;
            IPAddress? workingDns = null;
            foreach (var dns in vpnDnsServers)
            {
                if (await DnsProbe.CanResolveAsync(dns, _options.DnsTestQueryName, _options.DnsTestTimeoutMs, cancellationToken))
                {
                    dnsOk = true;
                    workingDns = dns;
                    break;
                }
            }

            steps.Add(dnsOk
                ? new HealthCheckStep("DNS", true, $"Resolved '{_options.DnsTestQueryName}' via {workingDns}")
                : new HealthCheckStep("DNS", false, $"Could not resolve '{_options.DnsTestQueryName}' via any of: {string.Join(", ", vpnDnsServers)}"));
        }

        // 9. IPv6 leak - a routable (non-link-local) IPv6 address on any OTHER up
        //    adapter can let IPv6-preferring apps bypass the VPN tunnel entirely, even
        //    while every IPv4 check above passes.
        steps.Add(DetectIPv6Leak(adapter));

        return EvaluatePolicy(adapter, steps, vpnDnsServers.Select(a => a.ToString()).ToList());
    }

    /// <summary>
    /// One named policy rule: which health-check step it reads, the profile flag that
    /// enables/disables it, and the human-readable name used in logging and the Tray UI.
    /// </summary>
    private sealed record PolicyRule(string StepName, Func<SecurityProfile, bool> IsEnabled, string DisplayName);

    private static readonly PolicyRule[] Rules =
    {
        new("Adapter Found", p => p.RequireVpnAdapter, "VPN Adapter Required"),
        new("Adapter Up", p => p.RequireVpnAdapter, "VPN Adapter Required"),
        new("IPv4 Address", p => p.RequireVpnAdapter, "VPN Adapter Required"),
        new("Gateway", p => p.RequireVpnAdapter, "VPN Adapter Required"),
        new("Internet", p => p.RequireVpnTunnel, "VPN Tunnel Required"),
        new("Default Route", p => p.RequireVpnRoute, "VPN Route Required"),
        new("Default Route", p => p.RequireClaudeTrafficThroughVpn, "Claude Traffic Must Go Through VPN"),
        new("DNS", p => p.RequireDnsProtection, "DNS Protection Required"),
        new("IPv6 Leak", p => p.RequireIPv6Protection, "IPv6 Leak Protection Required"),
        new("Country", p => p.BlockOnIranGeoIp, "Block On Blocked-Country Public IP"),
        new("Public IP Changed", p => p.BlockOnPublicIpChange, "Block On Public IP Change"),
        new("GeoIP Availability", p => p.BlockOnGeoIpFailure, "Block On GeoIP Provider Failure"),
    };

    /// <summary>
    /// The single place that turns HEALTH INFORMATION (<paramref name="steps"/>) into
    /// a BLOCKING decision, by checking only the rules the active
    /// <see cref="SecurityProfile"/> has enabled. A step that failed but whose rule is
    /// disabled is logged and ignored - it never blocks Claude and never contributes
    /// to <see cref="VpnHealthResult.FailureReasons"/>. A step that was never measured
    /// (e.g. DNS couldn't be checked because there was no adapter at all) counts as a
    /// failure for any rule that reads it, so disabling one rule can never accidentally
    /// bypass a different, still-enabled rule that depended on the same missing data.
    /// </summary>
    private VpnHealthResult EvaluatePolicy(NetworkInterface? adapter, List<HealthCheckStep> steps, List<string> vpnDnsServers)
    {
        var profile = SecurityPolicyStore.Load().GetActiveProfile();
        var reasons = new List<string>();

        foreach (var rule in Rules)
        {
            var step = steps.FirstOrDefault(s => s.Name == rule.StepName);
            var failed = step is null || !step.Passed;
            if (!failed)
            {
                continue;
            }

            var enabled = rule.IsEnabled(profile);
            var detail = step?.Detail ?? "not evaluated (prerequisite check failed)";

            if (enabled)
            {
                reasons.Add($"{rule.DisplayName}: {detail}");
                _logger.LogWarning(
                    "Claude blocked because:\nRule:\n{Rule}\n\nStatus:\nFAILED\n\nEnabled by user:\nYES",
                    rule.DisplayName);
            }
            else
            {
                _logger.LogInformation(
                    "Claude blocked:\n{Rule} = {Detail}\n\nRule enabled:\nNO\n\nAction:\nIgnored",
                    rule.DisplayName, detail);
            }
        }

        var healthy = reasons.Count == 0;
        var result = healthy
            ? VpnHealthResult.Success(adapter!, vpnDnsServers, steps)
            : VpnHealthResult.Unhealthy(string.Join("; ", reasons), adapter, steps);

        LogHealthTable(result, profile);
        return result;
    }

    /// <summary>
    /// Logs every step's PASS/FAIL outcome and the concrete values checked, plus the
    /// active profile and the final decision, at Information level on EVERY
    /// evaluation - not just on healthy/unhealthy transition edges. Before this, only
    /// the transition-edge "VPN lost / unhealthy: {reason}" WARN line was visible at
    /// the file log's Information minimum level; every other evaluation logged its
    /// detail at Debug, which is not written to guardian-*.log by default. That made
    /// it impossible to see WHY a given watchdog tick considered the VPN unhealthy (or
    /// "still healthy") without changing the log level.
    /// </summary>
    private void LogHealthTable(VpnHealthResult result, SecurityProfile profile)
    {
        var lines = result.Steps.Select(s => $"{s.Name} = {(s.Passed ? "PASS" : "FAIL")} ({s.Detail})");
        _logger.LogInformation(
            "Health check [profile: {Profile}]: {Steps} | Overall Health = {Overall}",
            profile.Name,
            string.Join(" | ", lines),
            result.Healthy ? "HEALTHY" : "UNHEALTHY");
    }

    /// <summary>
    /// A routable (non-link-local, non-multicast) IPv6 address on any OTHER up,
    /// non-loopback adapter is a real VPN leak vector: Windows generally prefers IPv6
    /// over IPv4 when both are available, so an app could route traffic out that
    /// adapter directly, bypassing the VPN tunnel entirely, even though every IPv4
    /// check above is healthy.
    /// </summary>
    private static HealthCheckStep DetectIPv6Leak(NetworkInterface vpnAdapter)
    {
        List<string> leaking;
        try
        {
            leaking = NetworkInterface.GetAllNetworkInterfaces()
                .Where(n => n.Id != vpnAdapter.Id && n.NetworkInterfaceType != NetworkInterfaceType.Loopback && n.OperationalStatus == OperationalStatus.Up)
                .Where(n => n.GetIPProperties().UnicastAddresses.Any(a =>
                    a.Address.AddressFamily == AddressFamily.InterNetworkV6 &&
                    !a.Address.IsIPv6LinkLocal &&
                    !a.Address.IsIPv6SiteLocal &&
                    !a.Address.IsIPv6Multicast))
                .Select(n => n.Name)
                .ToList();
        }
        catch (NetworkInformationException)
        {
            return new HealthCheckStep("IPv6 Leak", true, "Could not enumerate other adapters - assuming no leak");
        }

        return leaking.Count == 0
            ? new HealthCheckStep("IPv6 Leak", true, "No routable IPv6 address on any non-VPN adapter")
            : new HealthCheckStep("IPv6 Leak", false, $"Routable IPv6 address present on: {string.Join(", ", leaking)}");
    }

    private async Task<bool> HasInternetConnectivityAsync(IPAddress sourceAddress, CancellationToken cancellationToken)
    {
        foreach (var host in _options.ConnectivityTestHosts)
        {
            try
            {
                // Bind the probe socket to the VPN adapter's own address so this check
                // measures connectivity THROUGH the VPN specifically - an unbound
                // TcpClient lets the OS pick whichever interface it considers best for
                // this particular destination, which is not necessarily the same
                // interface the "default route" check above confirmed (a machine with
                // several virtual adapters can have a more specific route to one of
                // these test hosts via a different, non-VPN adapter).
                using var client = new TcpClient(new IPEndPoint(sourceAddress, 0));
                using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                cts.CancelAfter(_options.ConnectivityTestTimeoutMs);

                await client.ConnectAsync(host, _options.ConnectivityTestPort, cts.Token);
                if (client.Connected)
                {
                    return true;
                }
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "Connectivity probe to {Host}:{Port} via {SourceAddress} failed", host, _options.ConnectivityTestPort, sourceAddress);
            }
        }

        return false;
    }
}
