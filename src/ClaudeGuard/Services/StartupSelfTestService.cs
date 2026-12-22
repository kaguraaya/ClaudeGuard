using System.Diagnostics;
using System.Runtime.InteropServices;
using ClaudeGuard.Options;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace ClaudeGuard.Services;

public sealed class StartupSelfTestService : IStartupSelfTestService
{
    private readonly VpnOptions _vpnOptions;
    private readonly ClaudeOptions _claudeOptions;
    private readonly DnsGuardOptions _dnsOptions;
    private readonly ILogger<StartupSelfTestService> _logger;

    public StartupSelfTestService(
        IOptionsMonitor<VpnOptions> vpnOptions,
        IOptionsMonitor<ClaudeOptions> claudeOptions,
        IOptionsMonitor<DnsGuardOptions> dnsOptions,
        ILogger<StartupSelfTestService> logger)
    {
        _vpnOptions = vpnOptions.CurrentValue;
        _claudeOptions = claudeOptions.CurrentValue;
        _dnsOptions = dnsOptions.CurrentValue;
        _logger = logger;
    }

    public Task<SelfTestResult> RunAsync(CancellationToken cancellationToken)
    {
        var findings = new List<string>();
        bool passed = true;

        passed &= CheckFirewallAccess(findings);
        passed &= CheckStateDirectoryWritable(findings);
        CheckEventLogAccess(findings); // informational only - Program.cs already degrades gracefully
        passed &= CheckConfigValidity(findings);

        if (passed)
        {
            _logger.LogInformation("Startup self-test passed: {Findings}", string.Join(" | ", findings));
        }
        else
        {
            _logger.LogError(
                "Startup self-test found one or more critical problems - the service remains in its fail-closed " +
                "default state, but these should be fixed: {Findings}",
                string.Join(" | ", findings));
        }

        return Task.FromResult(new SelfTestResult(passed, findings));
    }

    private bool CheckFirewallAccess(List<string> findings)
    {
        object? policyObj = null;
        try
        {
            var type = Type.GetTypeFromProgID("HNetCfg.FwPolicy2");
            if (type is null)
            {
                findings.Add("FirewallAccess: FAIL - HNetCfg.FwPolicy2 COM class not registered on this system");
                return false;
            }

            policyObj = Activator.CreateInstance(type)!;
            dynamic policy = policyObj;
            int ruleCount = 0;
            foreach (var _ in policy.Rules)
            {
                ruleCount++;
            }

            findings.Add($"FirewallAccess: OK ({ruleCount} existing firewall rule(s) visible)");
            return true;
        }
        catch (Exception ex)
        {
            findings.Add($"FirewallAccess: FAIL - {ex.Message}");
            return false;
        }
        finally
        {
            if (policyObj is not null && Marshal.IsComObject(policyObj))
            {
                try { Marshal.FinalReleaseComObject(policyObj); } catch { /* best effort */ }
            }
        }
    }

    private bool CheckStateDirectoryWritable(List<string> findings)
    {
        try
        {
            var directory = Path.GetDirectoryName(Environment.ExpandEnvironmentVariables(_dnsOptions.BackupFilePath));
            if (string.IsNullOrEmpty(directory))
            {
                findings.Add("StateDirectory: FAIL - Dns:BackupFilePath has no directory component");
                return false;
            }

            Directory.CreateDirectory(directory);
            var probeFile = Path.Combine(directory, $".selftest-{Guid.NewGuid():N}.tmp");
            File.WriteAllText(probeFile, "probe");
            File.Delete(probeFile);

            findings.Add($"StateDirectory: OK ({directory} is writable)");
            return true;
        }
        catch (Exception ex)
        {
            findings.Add($"StateDirectory: FAIL - {ex.Message}");
            return false;
        }
    }

    private void CheckEventLogAccess(List<string> findings)
    {
        try
        {
            EventLog.SourceExists("ClaudeGuard");
            findings.Add("EventLogAccess: OK");
        }
        catch (Exception ex)
        {
            findings.Add($"EventLogAccess: DEGRADED (file logging only) - {ex.Message}");
        }
    }

    private bool CheckConfigValidity(List<string> findings)
    {
        bool ok = true;

        if (_vpnOptions.AdapterPatterns.Count == 0)
        {
            findings.Add("Config: FAIL - Vpn:AdapterPatterns is empty; the VPN adapter can never be identified, meaning permanent lockdown");
            ok = false;
        }
        else
        {
            findings.Add($"Config: AdapterPatterns OK ({_vpnOptions.AdapterPatterns.Count} pattern(s))");
        }

        if (_dnsOptions.KillSwitchDns.Count == 0)
        {
            findings.Add("Config: FAIL - Dns:KillSwitchDns is empty; DNS lockdown would have no server to redirect to");
            ok = false;
        }

        if (_claudeOptions.ProcessNames.Count == 0)
        {
            findings.Add("Config: FAIL - Claude:ProcessNames is empty; process guard has nothing to watch for");
            ok = false;
        }

        if (_vpnOptions.VpnClientExecutables.Count == 0)
        {
            findings.Add("Config: WARN - Vpn:VpnClientExecutables is empty; the VPN client will not be explicitly allowed through the lockdown and may be unable to redial once its own adapter is blocked");
        }

        return ok;
    }
}
