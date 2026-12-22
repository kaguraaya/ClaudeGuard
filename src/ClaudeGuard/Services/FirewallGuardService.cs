using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Text.Json;
using ClaudeGuard.Interop;
using ClaudeGuard.Models;
using ClaudeGuard.Options;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace ClaudeGuard.Services;

/// <summary>
/// Two independent mechanisms:
///
/// 1. Network-wide lockdown (the real kill switch) - sets every firewall profile's
///    DefaultOutboundAction to Block via the NetSecurity PowerShell module
///    (Set-NetFirewallProfile), so any outbound traffic not covered by an explicit
///    Allow rule is blocked on every adapter, then adds explicit Allow rules for the
///    VPN adapter itself and for the configured VPN client executables.
///
///    This is NOT an interface-scoped Block rule (an earlier version of this service
///    used one). Windows Firewall's explicit Block rules always win over explicit
///    Allow rules for the same traffic regardless of creation order or rule
///    specificity, so a Block rule scoped to the physical adapters would ALSO block
///    the VPN client's own reconnection traffic on those same adapters, with no way
///    for a competing Allow rule to override it - a permanent deadlock (the VPN could
///    never redial once its own adapter got blocked). The profile default action is
///    the lowest-precedence fallback - only applied when no explicit rule matches at
///    all - so explicit Allow rules reliably win against it. This is the same
///    "default deny + allowlist" pattern Microsoft's own firewall deployment guidance
///    recommends.
///
/// 2. Application block (defense in depth) - per-executable outbound-block rules via
///    the HNetCfg.FwPolicy2 COM API (the same API Windows Firewall's own UI uses),
///    late-bound/dynamic so no COM/TLB reference is needed at build time. Scoped to
///    Claude's own executable and to Node executables that are children of a tracked
///    Claude process.
///
/// Both layers reconcile idempotently - a call where nothing changed since last time
/// touches nothing - so the 10s safety watchdog does not "constantly modify" the
/// firewall.
/// </summary>
public sealed class FirewallGuardService : IFirewallGuardService
{
    private const int NET_FW_RULE_DIR_OUT = 2;
    private const int NET_FW_ACTION_BLOCK = 0;
    private const int NET_FW_IP_PROTOCOL_ANY = 256;
    private const int NET_FW_PROFILE2_ALL = 0x7FFFFFFF;

    private static readonly string[] ProfileNames = { "Domain", "Private", "Public" };

    private readonly FirewallOptions _options;
    private readonly ILogger<FirewallGuardService> _logger;
    private readonly string _backupFilePath;
    private readonly object _lock = new();

    private HashSet<string>? _lastAppliedVpnClientPaths;
    private string? _lastAppliedVpnAdapterName;

    private sealed record ManagedRule(object Rule, string Name, string ApplicationName);

    public FirewallGuardService(IOptionsMonitor<FirewallOptions> options, ILogger<FirewallGuardService> logger)
    {
        _options = options.CurrentValue;
        _logger = logger;

        var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        var stateDir = Path.Combine(programData, "ClaudeGuard");
        Directory.CreateDirectory(stateDir);
        _backupFilePath = Path.Combine(stateDir, "firewall-backup.json");
    }

    // NOTE: no '|' (or any other non-alphanumeric separator) in these prefixes/names -
    // Windows Firewall rejects '|' in a rule Name/DisplayName outright ("The name
    // contains invalid characters, or is an invalid length" from PowerShell, "Value
    // does not fall within the expected range" from the COM API for the exact same
    // reason) - discovered when every VPN-client-allow and Claude/Node app-block rule
    // silently failed to create because their names embedded a full file path using
    // '|' as the separator. Paths are now sanitized via SanitizeForRuleName before
    // being embedded - see its remarks.
    private string VpnClientAllowRulePrefix => $"{_options.RuleNamePrefix}_AllowVpnClient_";

    private string VpnAdapterAllowRuleName => $"{_options.RuleNamePrefix}_AllowVpnAdapter";

    private string ApplicationRulePrefix => $"{_options.RuleNamePrefix}_App_";

    /// <summary>
    /// Rule names/display names only need to be unique and prefix-matchable for
    /// reconciliation - nothing ever parses a path back out of one (application
    /// paths are read back from the rule's own ApplicationName/Program property
    /// instead), so any character outside a safe, Firewall-accepted set can simply be
    /// replaced rather than preserved.
    /// </summary>
    internal static string SanitizeForRuleName(string value)
    {
        var chars = value.Select(c => char.IsLetterOrDigit(c) || c is '.' or '-' or '_' ? c : '_').ToArray();
        return new string(chars);
    }

    public async Task ApplyLockdownAsync(NetworkInterface? vpnAdapter, IReadOnlyCollection<string> vpnClientExecutablePaths, CancellationToken cancellationToken)
    {
        try
        {
            var state = LoadBackupState();

            if (!state.LockedDown)
            {
                var original = await QueryDefaultOutboundActionsAsync(cancellationToken);
                if (original.Count > 0)
                {
                    state.OriginalDefaultOutboundActionByProfile = original;
                }

                state.LockedDown = true;
                SaveBackupState(state);

                var setResult = await SetDefaultOutboundActionAsync("Block", cancellationToken);
                if (setResult.ExitCode != 0)
                {
                    _logger.LogError("Failed to set firewall DefaultOutboundAction=Block: {Error}", setResult.StdErr);
                }
                else
                {
                    _logger.LogWarning(
                        "Firewall default outbound action set to Block on all profiles - only explicitly allowed " +
                        "traffic (VPN client, VPN adapter) can leave this machine while the VPN is unhealthy");
                }
            }

            await ReconcileVpnClientAllowRulesAsync(vpnClientExecutablePaths, cancellationToken);
            await ReconcileVpnAdapterAllowRuleAsync(vpnAdapter, cancellationToken);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to apply firewall lockdown");
        }
    }

    public async Task RemoveAllRulesAsync(CancellationToken cancellationToken)
    {
        RemoveApplicationRules();

        try
        {
            var state = LoadBackupState();
            if (state.LockedDown)
            {
                var restoreResult = await RestoreDefaultOutboundActionsAsync(state.OriginalDefaultOutboundActionByProfile, cancellationToken);
                if (restoreResult.ExitCode != 0)
                {
                    _logger.LogError("Failed to restore firewall DefaultOutboundAction: {Error}", restoreResult.StdErr);
                }
                else
                {
                    _logger.LogInformation("Firewall default outbound action restored to its pre-lockdown value on all profiles");
                }

                state.LockedDown = false;
                state.OriginalDefaultOutboundActionByProfile.Clear();
                SaveBackupState(state);
            }

            var removePattern = $"{_options.RuleNamePrefix}_Allow*";
            var script = $"Get-NetFirewallRule -DisplayName '{ProcessRunner.PowerShellSingleQuoteEscape(removePattern)}' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue";
            await ProcessRunner.RunAsync("powershell.exe", ProcessRunner.BuildPowerShellArgs(script), cancellationToken);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to remove VPN allow rules / restore firewall profile defaults");
        }

        lock (_lock)
        {
            _lastAppliedVpnClientPaths = new HashSet<string>();
            _lastAppliedVpnAdapterName = null;
        }
    }

    private async Task ReconcileVpnClientAllowRulesAsync(IReadOnlyCollection<string> paths, CancellationToken cancellationToken)
    {
        var desired = new HashSet<string>(paths.Where(p => !string.IsNullOrWhiteSpace(p)), StringComparer.OrdinalIgnoreCase);

        lock (_lock)
        {
            if (_lastAppliedVpnClientPaths is not null && _lastAppliedVpnClientPaths.SetEquals(desired))
            {
                return; // unchanged since last time - do not touch the firewall
            }
        }

        var removePattern = $"{VpnClientAllowRulePrefix}*";
        var scriptParts = new List<string>
        {
            $"Get-NetFirewallRule -DisplayName '{ProcessRunner.PowerShellSingleQuoteEscape(removePattern)}' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue"
        };

        foreach (var path in desired)
        {
            var ruleName = $"{VpnClientAllowRulePrefix}{SanitizeForRuleName(path)}";
            scriptParts.Add(
                $"New-NetFirewallRule -DisplayName '{ProcessRunner.PowerShellSingleQuoteEscape(ruleName)}' " +
                $"-Direction Outbound -Action Allow -Program '{ProcessRunner.PowerShellSingleQuoteEscape(path)}' -Profile Any -Enabled True | Out-Null");
        }

        var result = await ProcessRunner.RunAsync("powershell.exe", ProcessRunner.BuildPowerShellArgs(string.Join("; ", scriptParts)), cancellationToken);
        if (result.ExitCode != 0)
        {
            _logger.LogError("Failed to reconcile VPN client allow rules for [{Paths}]: {Error}", string.Join(", ", desired), result.StdErr);
            return; // do not update the in-memory snapshot if the change was not actually applied
        }

        if (desired.Count > 0)
        {
            _logger.LogInformation("VPN client allow rule(s) ensured for: {Paths}", string.Join(", ", desired));
        }

        lock (_lock)
        {
            _lastAppliedVpnClientPaths = desired;
        }
    }

    private async Task ReconcileVpnAdapterAllowRuleAsync(NetworkInterface? vpnAdapter, CancellationToken cancellationToken)
    {
        var desiredName = vpnAdapter?.Name;

        lock (_lock)
        {
            if (string.Equals(_lastAppliedVpnAdapterName, desiredName, StringComparison.OrdinalIgnoreCase))
            {
                return; // unchanged since last time - do not touch the firewall
            }
        }

        var script = $"Remove-NetFirewallRule -DisplayName '{ProcessRunner.PowerShellSingleQuoteEscape(VpnAdapterAllowRuleName)}' -ErrorAction SilentlyContinue";
        if (desiredName is not null)
        {
            script += $"; New-NetFirewallRule -DisplayName '{ProcessRunner.PowerShellSingleQuoteEscape(VpnAdapterAllowRuleName)}' " +
                      $"-Direction Outbound -Action Allow -InterfaceAlias '{ProcessRunner.PowerShellSingleQuoteEscape(desiredName)}' -Profile Any -Enabled True | Out-Null";
        }

        var result = await ProcessRunner.RunAsync("powershell.exe", ProcessRunner.BuildPowerShellArgs(script), cancellationToken);
        if (result.ExitCode != 0)
        {
            _logger.LogError("Failed to reconcile VPN adapter allow rule for '{Adapter}': {Error}", desiredName, result.StdErr);
            return;
        }

        if (desiredName is not null)
        {
            _logger.LogInformation("VPN adapter allow rule ensured for interface '{Adapter}' (so its own traffic, including our health-check probes, is never blocked by the default-deny)", desiredName);
        }

        lock (_lock)
        {
            _lastAppliedVpnAdapterName = desiredName;
        }
    }

    private static async Task<Dictionary<string, string>> QueryDefaultOutboundActionsAsync(CancellationToken cancellationToken)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        var script = "Get-NetFirewallProfile -Profile Domain,Private,Public | Select-Object Name,DefaultOutboundAction | ConvertTo-Json -Compress";
        var result = await ProcessRunner.RunAsync("powershell.exe", ProcessRunner.BuildPowerShellArgs(script), cancellationToken);

        if (result.ExitCode != 0 || string.IsNullOrWhiteSpace(result.StdOut))
        {
            return map;
        }

        try
        {
            using var doc = JsonDocument.Parse(result.StdOut.Trim());
            var elements = doc.RootElement.ValueKind == JsonValueKind.Array
                ? doc.RootElement.EnumerateArray()
                : new[] { doc.RootElement }.AsEnumerable();

            foreach (var element in elements)
            {
                var name = element.GetProperty("Name").GetString();
                var action = element.GetProperty("DefaultOutboundAction").ToString();
                if (name is not null)
                {
                    map[name] = action;
                }
            }
        }
        catch
        {
            // Leave the map as-is (possibly empty) - the caller treats an empty backup
            // as "unknown original state" and will restore to NotConfigured (the
            // Windows default) rather than nothing.
        }

        return map;
    }

    private static Task<ProcessRunner.Result> SetDefaultOutboundActionAsync(string action, CancellationToken cancellationToken)
    {
        var script = $"Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultOutboundAction {action}";
        return ProcessRunner.RunAsync("powershell.exe", ProcessRunner.BuildPowerShellArgs(script), cancellationToken);
    }

    private static Task<ProcessRunner.Result> RestoreDefaultOutboundActionsAsync(Dictionary<string, string> originalByProfile, CancellationToken cancellationToken)
    {
        var scriptParts = new List<string>();
        foreach (var profile in ProfileNames)
        {
            var action = originalByProfile.TryGetValue(profile, out var value) ? value : "NotConfigured";
            scriptParts.Add($"Set-NetFirewallProfile -Profile {profile} -DefaultOutboundAction {action}");
        }

        return ProcessRunner.RunAsync("powershell.exe", ProcessRunner.BuildPowerShellArgs(string.Join("; ", scriptParts)), cancellationToken);
    }

    private FirewallBackupState LoadBackupState()
    {
        try
        {
            if (File.Exists(_backupFilePath))
            {
                var json = File.ReadAllText(_backupFilePath);
                return JsonSerializer.Deserialize<FirewallBackupState>(json) ?? new FirewallBackupState();
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to load firewall backup state from {Path}", _backupFilePath);
        }

        return new FirewallBackupState();
    }

    private void SaveBackupState(FirewallBackupState state)
    {
        try
        {
            var json = JsonSerializer.Serialize(state, new JsonSerializerOptions { WriteIndented = true });
            File.WriteAllText(_backupFilePath, json);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to save firewall backup state to {Path}", _backupFilePath);
        }
    }

    public void ApplyApplicationBlock(IReadOnlyCollection<string> applicationPaths)
    {
        lock (_lock)
        {
            object? policy = null;
            var enumerated = new List<ManagedRule>();
            try
            {
                policy = CreateFirewallPolicy();
                var desired = new HashSet<string>(applicationPaths, StringComparer.OrdinalIgnoreCase);
                var alreadyPresent = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                enumerated = EnumerateManagedRules(policy);

                foreach (var managed in enumerated)
                {
                    if (desired.Contains(managed.ApplicationName))
                    {
                        alreadyPresent.Add(managed.ApplicationName);
                    }
                    else
                    {
                        RemoveRuleByName(policy, managed.Name);
                        _logger.LogInformation("Removed stale firewall block rule for {Path}", managed.ApplicationName);
                    }
                }

                foreach (var path in desired)
                {
                    if (alreadyPresent.Contains(path))
                    {
                        continue;
                    }

                    AddApplicationBlockRule(policy, path);
                    _logger.LogWarning("Added firewall block rule for {Path}", path);
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to apply application-scoped firewall block rules");
            }
            finally
            {
                ReleaseComObjects(policy, enumerated);
            }
        }
    }

    private void RemoveApplicationRules()
    {
        lock (_lock)
        {
            object? policy = null;
            var managedRules = new List<ManagedRule>();
            try
            {
                policy = CreateFirewallPolicy();
                managedRules = EnumerateManagedRules(policy);

                foreach (var managed in managedRules)
                {
                    RemoveRuleByName(policy, managed.Name);
                }

                if (managedRules.Count > 0)
                {
                    _logger.LogInformation("Removed {Count} application-scoped firewall block rule(s)", managedRules.Count);
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to remove application-scoped firewall block rules");
            }
            finally
            {
                ReleaseComObjects(policy, managedRules);
            }
        }
    }

    private static object CreateFirewallPolicy()
    {
        var type = Type.GetTypeFromProgID("HNetCfg.FwPolicy2")
                   ?? throw new InvalidOperationException("HNetCfg.FwPolicy2 COM class is not registered on this system.");
        return Activator.CreateInstance(type)!;
    }

    private static object CreateFirewallRule()
    {
        var type = Type.GetTypeFromProgID("HNetCfg.FWRule")
                   ?? throw new InvalidOperationException("HNetCfg.FWRule COM class is not registered on this system.");
        return Activator.CreateInstance(type)!;
    }

    private List<ManagedRule> EnumerateManagedRules(object policyObj)
    {
        dynamic policy = policyObj;
        var results = new List<ManagedRule>();
        var appPrefix = ApplicationRulePrefix;

        foreach (dynamic ruleObj in policy.Rules)
        {
            object rule = ruleObj;
            try
            {
                dynamic dr = rule;
                string name = (string)(dr.Name ?? string.Empty);
                if (!name.StartsWith(appPrefix, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                string appName;
                try
                {
                    appName = (string)(dr.ApplicationName ?? string.Empty);
                }
                catch
                {
                    appName = string.Empty;
                }

                results.Add(new ManagedRule(rule, name, appName));
            }
            catch
            {
                // Ignore rules we cannot read; release nothing extra, GC will reclaim the RCW.
            }
        }

        return results;
    }

    private void AddApplicationBlockRule(object policyObj, string applicationPath)
    {
        dynamic policy = policyObj;
        object ruleObj = CreateFirewallRule();
        try
        {
            dynamic rule = ruleObj;
            rule.Name = $"{ApplicationRulePrefix}{SanitizeForRuleName(applicationPath)}";
            rule.Description = "Created by ClaudeGuard - blocks non-VPN egress while the VPN kill switch is engaged.";
            rule.ApplicationName = applicationPath;
            rule.Protocol = NET_FW_IP_PROTOCOL_ANY;
            rule.Direction = NET_FW_RULE_DIR_OUT;
            rule.Enabled = true;
            rule.Action = NET_FW_ACTION_BLOCK;
            rule.Profiles = NET_FW_PROFILE2_ALL;
            rule.EdgeTraversal = false;

            policy.Rules.Add(rule);
        }
        finally
        {
            ReleaseComObject(ruleObj);
        }
    }

    private static void RemoveRuleByName(object policyObj, string name)
    {
        dynamic policy = policyObj;
        try
        {
            policy.Rules.Remove(name);
        }
        catch
        {
            // Rule may already be gone; ignore.
        }
    }

    private static void ReleaseComObjects(object? policy, List<ManagedRule> rules)
    {
        foreach (var managed in rules)
        {
            ReleaseComObject(managed.Rule);
        }

        if (policy is not null)
        {
            ReleaseComObject(policy);
        }
    }

    private static void ReleaseComObject(object comObject)
    {
        try
        {
            if (Marshal.IsComObject(comObject))
            {
                Marshal.FinalReleaseComObject(comObject);
            }
        }
        catch
        {
            // Best effort - the RCW will be reclaimed by the GC either way.
        }
    }
}
