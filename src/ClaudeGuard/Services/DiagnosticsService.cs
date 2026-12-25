using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.ServiceProcess;
using ClaudeGuard.Models;
using ClaudeGuard.Options;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace ClaudeGuard.Services;

/// <summary>
/// Read-only diagnostic sweep covering everything a non-technical user or the Tray
/// app's "Run Diagnostics" / "Validate Selected Adapter" buttons need to see: Firewall,
/// DNS, VPN, Adapter, Service, Permissions, Event Log, Configuration. Never mutates
/// system state.
/// </summary>
public sealed class DiagnosticsService : IDiagnosticsService
{
    private const string ServiceName = "ClaudeGuard";

    private readonly IVpnDetectionService _vpnDetectionService;
    private readonly IPublicIpValidator _publicIpValidator;
    private readonly VpnOptions _vpnOptions;
    private readonly ClaudeOptions _claudeOptions;
    private readonly DnsGuardOptions _dnsOptions;
    private readonly ILogger<DiagnosticsService> _logger;

    public DiagnosticsService(
        IVpnDetectionService vpnDetectionService,
        IPublicIpValidator publicIpValidator,
        IOptionsMonitor<VpnOptions> vpnOptions,
        IOptionsMonitor<ClaudeOptions> claudeOptions,
        IOptionsMonitor<DnsGuardOptions> dnsOptions,
        ILogger<DiagnosticsService> logger)
    {
        _vpnDetectionService = vpnDetectionService;
        _publicIpValidator = publicIpValidator;
        _vpnOptions = vpnOptions.CurrentValue;
        _claudeOptions = claudeOptions.CurrentValue;
        _dnsOptions = dnsOptions.CurrentValue;
        _logger = logger;
    }

    public async Task<DiagnosticsReport> RunAsync(CancellationToken cancellationToken)
    {
        var checks = new List<DiagnosticCheck>();

        checks.Add(CheckPermissions());
        checks.Add(CheckService());
        checks.Add(CheckFirewallAccess());
        checks.Add(CheckEventLogAccess());
        checks.Add(CheckConfiguration());

        var adapter = _vpnDetectionService.FindVpnAdapter();
        checks.Add(CheckAdapterFound(adapter));

        if (adapter is not null)
        {
            checks.Add(CheckAdapterUp(adapter));
            checks.Add(CheckGateway(adapter));
        }

        var vpnLocalIp = adapter?.GetIPProperties().UnicastAddresses
            .FirstOrDefault(a => a.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)?.Address;

        checks.Add(await CheckDnsAsync(adapter, cancellationToken));
        checks.Add(await CheckInternetAsync(vpnLocalIp, cancellationToken));
        checks.Add(await CheckPublicIpAsync(vpnLocalIp, cancellationToken));
        checks.Add(await CheckVpnHealthAsync(cancellationToken));

        var report = new DiagnosticsReport
        {
            Checks = checks,
            OverallPassed = checks.All(c => c.Passed)
        };

        _logger.LogInformation(
            "Diagnostics: {PassCount}/{TotalCount} checks passed - {Summary}",
            checks.Count(c => c.Passed), checks.Count,
            string.Join(" | ", checks.Select(c => $"{c.Name}={(c.Passed ? "OK" : "FAIL")}")));

        return report;
    }

    private static DiagnosticCheck CheckPermissions()
    {
        try
        {
            var isElevated = new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
            return new DiagnosticCheck("Permissions", isElevated, isElevated
                ? "Running elevated (Administrator/LocalSystem)"
                : "NOT elevated - DNS/firewall/IPv6 changes will fail; run as Administrator or via the Windows Service");
        }
        catch (Exception ex)
        {
            return new DiagnosticCheck("Permissions", false, $"Could not determine elevation: {ex.Message}");
        }
    }

    private static DiagnosticCheck CheckService()
    {
        try
        {
            using var controller = new ServiceController(ServiceName);
            var status = controller.Status;
            var startType = controller.StartType;
            bool ok = status == ServiceControllerStatus.Running;
            return new DiagnosticCheck("Service", ok, $"'{ServiceName}' status: {status}, start type: {startType}");
        }
        catch (Exception ex)
        {
            return new DiagnosticCheck("Service", false, $"Service not found or inaccessible: {ex.Message}");
        }
    }

    private static DiagnosticCheck CheckFirewallAccess()
    {
        object? policyObj = null;
        try
        {
            var type = Type.GetTypeFromProgID("HNetCfg.FwPolicy2");
            if (type is null)
            {
                return new DiagnosticCheck("Firewall", false, "HNetCfg.FwPolicy2 COM class not registered on this system");
            }

            policyObj = Activator.CreateInstance(type)!;
            dynamic policy = policyObj;
            int ruleCount = 0;
            foreach (var _ in policy.Rules)
            {
                ruleCount++;
            }

            return new DiagnosticCheck("Firewall", true, $"Firewall COM API accessible ({ruleCount} existing rule(s) visible)");
        }
        catch (Exception ex)
        {
            return new DiagnosticCheck("Firewall", false, $"Firewall API inaccessible: {ex.Message}");
        }
        finally
        {
            if (policyObj is not null && Marshal.IsComObject(policyObj))
            {
                try { Marshal.FinalReleaseComObject(policyObj); } catch { /* best effort */ }
            }
        }
    }

    private static DiagnosticCheck CheckEventLogAccess()
    {
        try
        {
            EventLog.SourceExists("ClaudeGuard");
            return new DiagnosticCheck("EventLog", true, "Event Log source accessible");
        }
        catch (Exception ex)
        {
            return new DiagnosticCheck("EventLog", false, $"Event Log inaccessible (file logging still works): {ex.Message}");
        }
    }

    private DiagnosticCheck CheckConfiguration()
    {
        var problems = new List<string>();

        if (_vpnOptions.AdapterPatterns.Count == 0 && Interop.VpnAdapterSelectionStore.Load().IsEmpty)
        {
            problems.Add("no VPN adapter identified (neither Vpn:AdapterPatterns nor a Tray-selected adapter)");
        }

        if (_dnsOptions.KillSwitchDns.Count == 0)
        {
            problems.Add("Dns:KillSwitchDns is empty");
        }

        if (_claudeOptions.ProcessNames.Count == 0)
        {
            problems.Add("Claude:ProcessNames is empty");
        }

        if (_vpnOptions.VpnClientExecutables.Count == 0)
        {
            problems.Add("Vpn:VpnClientExecutables is empty (VPN client may not be able to redial once locked down)");
        }

        return problems.Count == 0
            ? new DiagnosticCheck("Configuration", true, "Configuration looks sane")
            : new DiagnosticCheck("Configuration", false, string.Join("; ", problems));
    }

    private static DiagnosticCheck CheckAdapterFound(System.Net.NetworkInformation.NetworkInterface? adapter) =>
        adapter is null
            ? new DiagnosticCheck("Adapter Found", false, "No VPN adapter identified")
            : new DiagnosticCheck("Adapter Found", true, $"'{adapter.Name}' ({adapter.Description})");

    private static DiagnosticCheck CheckAdapterUp(System.Net.NetworkInformation.NetworkInterface adapter) =>
        new("Adapter Up", adapter.OperationalStatus == System.Net.NetworkInformation.OperationalStatus.Up, $"Status: {adapter.OperationalStatus}");

    private static DiagnosticCheck CheckGateway(System.Net.NetworkInformation.NetworkInterface adapter)
    {
        var hasGateway = adapter.GetIPProperties().GatewayAddresses
            .Any(g => g.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork);
        return new DiagnosticCheck("Gateway", hasGateway, hasGateway ? "Default gateway present" : "No IPv4 default gateway");
    }

    private async Task<DiagnosticCheck> CheckDnsAsync(System.Net.NetworkInformation.NetworkInterface? adapter, CancellationToken cancellationToken)
    {
        if (adapter is null)
        {
            return new DiagnosticCheck("DNS", false, "No adapter to test DNS against");
        }

        var dnsServers = adapter.GetIPProperties().DnsAddresses
            .Where(a => a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
            .ToList();

        if (dnsServers.Count == 0)
        {
            return new DiagnosticCheck("DNS", false, "Adapter has no DNS servers configured");
        }

        foreach (var dns in dnsServers)
        {
            if (await Interop.DnsProbe.CanResolveAsync(dns, _vpnOptions.DnsTestQueryName, _vpnOptions.DnsTestTimeoutMs, cancellationToken))
            {
                return new DiagnosticCheck("DNS", true, $"Resolved '{_vpnOptions.DnsTestQueryName}' via {dns}");
            }
        }

        return new DiagnosticCheck("DNS", false, $"Could not resolve '{_vpnOptions.DnsTestQueryName}' via any configured DNS server ({string.Join(", ", dnsServers)})");
    }

    private async Task<DiagnosticCheck> CheckInternetAsync(System.Net.IPAddress? sourceAddress, CancellationToken cancellationToken)
    {
        foreach (var host in _vpnOptions.ConnectivityTestHosts)
        {
            try
            {
                // Bound to the VPN adapter's own address (when known) so this reports
                // the same thing the real health check measures - see
                // VpnDetectionService.HasInternetConnectivityAsync for why an unbound
                // probe can silently take a different, non-VPN route on a multi-adapter
                // machine.
                using var client = sourceAddress is not null
                    ? new System.Net.Sockets.TcpClient(new System.Net.IPEndPoint(sourceAddress, 0))
                    : new System.Net.Sockets.TcpClient();
                using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                cts.CancelAfter(_vpnOptions.ConnectivityTestTimeoutMs);

                await client.ConnectAsync(host, _vpnOptions.ConnectivityTestPort, cts.Token);
                if (client.Connected)
                {
                    return new DiagnosticCheck("Internet", true, $"Connected to {host}:{_vpnOptions.ConnectivityTestPort}");
                }
            }
            catch
            {
                // try the next host
            }
        }

        return new DiagnosticCheck("Internet", false, $"Could not connect to any of: {string.Join(", ", _vpnOptions.ConnectivityTestHosts)}");
    }

    private async Task<DiagnosticCheck> CheckPublicIpAsync(System.Net.IPAddress? sourceAddress, CancellationToken cancellationToken)
    {
        var result = await _publicIpValidator.CheckAsync(sourceAddress, cancellationToken);
        var detail = $"IP: {result.PublicIp ?? "unknown"}, Country: {result.CountryCode ?? "unknown"}" +
                     (result.Reason is not null ? $" - {result.Reason}" : string.Empty);
        return new DiagnosticCheck("Public IP", result.Ok, detail);
    }

    private async Task<DiagnosticCheck> CheckVpnHealthAsync(CancellationToken cancellationToken)
    {
        var result = await _vpnDetectionService.CheckHealthAsync(cancellationToken);
        return new DiagnosticCheck(
            "VPN Healthy",
            result.Healthy,
            result.Healthy ? "All 8 health checks passed" : string.Join("; ", result.FailureReasons));
    }
}
