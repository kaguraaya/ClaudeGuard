using System.Diagnostics;
using System.Net.NetworkInformation;
using ClaudeGuard.Interop;
using ClaudeGuard.Models;
using ClaudeGuard.Options;
using ClaudeGuard.Services;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace ClaudeGuard;

/// <summary>
/// Event-driven state machine that ties together VPN detection and every kill-switch
/// mechanism (DNS, IPv6, firewall, process control). Reacts to
/// NetworkChange.NetworkAddressChanged / NetworkAvailabilityChanged and to process-start
/// events surfaced by <see cref="IClaudeProcessGuardService"/>, plus a lightweight
/// <see cref="PeriodicTimer"/> safety watchdog (see <see cref="RunWatchdogAsync"/>) that
/// exists solely to catch a VPN tunnel dying silently without any adapter/address event -
/// it calls the exact same <see cref="EvaluateAsync"/> path as the event handlers and
/// never mutates anything by itself.
/// </summary>
public sealed class VpnGuardianWorker : BackgroundService
{
    private readonly IVpnDetectionService _vpnDetectionService;
    private readonly IDnsGuardService _dnsGuardService;
    private readonly IIPv6GuardService _ipv6GuardService;
    private readonly IFirewallGuardService _firewallGuardService;
    private readonly IClaudeProcessGuardService _claudeProcessGuardService;
    private readonly IVpnClientDiscoveryService _vpnClientDiscoveryService;
    private readonly IStartupSelfTestService _startupSelfTestService;
    private readonly IBackupBundleService _backupBundleService;
    private readonly IPublicIpValidator _publicIpValidator;
    private readonly VpnOptions _options;
    private readonly ClaudeOptions _claudeOptions;
    private readonly ILogger<VpnGuardianWorker> _logger;

    private readonly object _debounceLock = new();
    private CancellationTokenSource? _debounceCts;
    private readonly SemaphoreSlim _evaluationLock = new(1, 1);

    private bool _lastHealthy;
    private bool _snapshotTakenThisEpisode;
    private CancellationToken _stoppingToken;

    public VpnGuardianWorker(
        IVpnDetectionService vpnDetectionService,
        IDnsGuardService dnsGuardService,
        IIPv6GuardService ipv6GuardService,
        IFirewallGuardService firewallGuardService,
        IClaudeProcessGuardService claudeProcessGuardService,
        IVpnClientDiscoveryService vpnClientDiscoveryService,
        IStartupSelfTestService startupSelfTestService,
        IBackupBundleService backupBundleService,
        IPublicIpValidator publicIpValidator,
        IOptionsMonitor<VpnOptions> options,
        IOptionsMonitor<ClaudeOptions> claudeOptions,
        ILogger<VpnGuardianWorker> logger)
    {
        _vpnDetectionService = vpnDetectionService;
        _dnsGuardService = dnsGuardService;
        _ipv6GuardService = ipv6GuardService;
        _firewallGuardService = firewallGuardService;
        _claudeProcessGuardService = claudeProcessGuardService;
        _vpnClientDiscoveryService = vpnClientDiscoveryService;
        _startupSelfTestService = startupSelfTestService;
        _backupBundleService = backupBundleService;
        _publicIpValidator = publicIpValidator;
        _options = options.CurrentValue;
        _claudeOptions = claudeOptions.CurrentValue;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _stoppingToken = stoppingToken;

        await _startupSelfTestService.RunAsync(stoppingToken);

        // Crash-safe cleanup: if the previous run exited unexpectedly while locked
        // down, its DNS/IPv6/firewall backup bookkeeping could be stale (e.g.
        // referencing an adapter that no longer exists). Unconditionally reconcile
        // back to a clean baseline first - this is the SAME restore path used for a
        // genuine healthy-VPN transition, and is a safe no-op if nothing was locked
        // down. The very next lines immediately re-apply a fresh, correct fail-closed
        // lockdown based on current reality, so this does not create a meaningful
        // leak window: the OS-level lockdown (DNS/firewall/IPv6 settings) persists
        // independently of this process being alive anyway, so a crash never actually
        // "opens up" the machine on its own - only this startup sequence can, and it
        // immediately re-closes it in the same breath.
        _logger.LogInformation("Reconciling any stale state left over from a previous run before (re-)engaging lockdown");
        await CleanupStaleStateAsync(stoppingToken);

        _logger.LogWarning("ClaudeGuard starting - engaging fail-closed lockdown until VPN health is confirmed");

        var suspectedVpnAdapter = _vpnDetectionService.FindVpnAdapter();

        // Fail closed immediately: assume unhealthy until CheckHealthAsync proves otherwise.
        _claudeProcessGuardService.SetHealthState(false);
        await ReconcileLockdownAsync(suspectedVpnAdapter, stoppingToken);
        _lastHealthy = false;

        _claudeProcessGuardService.StartWatching();

        NetworkChange.NetworkAddressChanged += OnNetworkChanged;
        NetworkChange.NetworkAvailabilityChanged += OnNetworkAvailabilityChanged;

        try
        {
            await EvaluateAsync(stoppingToken);

            // The watchdog and the "wait for shutdown" delay run concurrently; all real
            // work happens in EvaluateAsync, triggered either by network/process events
            // or by the watchdog tick below - this method itself does no polling.
            await Task.WhenAll(
                RunWatchdogAsync(stoppingToken),
                Task.Delay(Timeout.Infinite, stoppingToken));
        }
        catch (OperationCanceledException)
        {
            // expected on shutdown
        }
    }

    private async Task CleanupStaleStateAsync(CancellationToken cancellationToken)
    {
        try
        {
            await _dnsGuardService.RestoreAsync(null, cancellationToken);
            await _ipv6GuardService.RestoreAsync(cancellationToken);
            await _firewallGuardService.RemoveAllRulesAsync(cancellationToken);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to clean up stale state from a previous run - continuing with a fresh fail-closed lockdown regardless");
        }
    }

    private async Task RunWatchdogAsync(CancellationToken stoppingToken)
    {
        var interval = TimeSpan.FromSeconds(Math.Max(2, _options.WatchdogIntervalSeconds));
        using var timer = new PeriodicTimer(interval);

        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken))
            {
                _logger.LogDebug("Safety watchdog tick");
                await EvaluateAsync(stoppingToken);
            }
        }
        catch (OperationCanceledException)
        {
            // expected on shutdown
        }
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        NetworkChange.NetworkAddressChanged -= OnNetworkChanged;
        NetworkChange.NetworkAvailabilityChanged -= OnNetworkAvailabilityChanged;

        lock (_debounceLock)
        {
            _debounceCts?.Cancel();
        }

        // Deliberately NOT restoring DNS/IPv6/firewall/Claude here: stopping the service
        // must never be a backdoor around the kill switch (e.g. malware calling
        // "net stop ClaudeGuard" to instantly restore leaky settings). Restoration
        // only ever happens via a genuine healthy-VPN transition, the crash-safe cleanup
        // pass at the start of the NEXT run, or an explicit uninstall.ps1 run by an
        // administrator.
        await base.StopAsync(cancellationToken);
    }

    public override void Dispose()
    {
        _evaluationLock.Dispose();
        lock (_debounceLock)
        {
            _debounceCts?.Dispose();
        }

        base.Dispose();
        GC.SuppressFinalize(this);
    }

    private void OnNetworkChanged(object? sender, EventArgs e)
    {
        _logger.LogDebug("NetworkAddressChanged event received");
        ScheduleEvaluation();
    }

    private void OnNetworkAvailabilityChanged(object? sender, NetworkAvailabilityEventArgs e)
    {
        _logger.LogDebug("NetworkAvailabilityChanged event received: Available={Available}", e.IsAvailable);
        ScheduleEvaluation();
    }

    private void ScheduleEvaluation()
    {
        if (_stoppingToken.IsCancellationRequested)
        {
            return;
        }

        lock (_debounceLock)
        {
            _debounceCts?.Cancel();
            _debounceCts = CancellationTokenSource.CreateLinkedTokenSource(_stoppingToken);
            var token = _debounceCts.Token;
            _ = DebounceAndEvaluateAsync(token);
        }
    }

    private async Task DebounceAndEvaluateAsync(CancellationToken token)
    {
        try
        {
            await Task.Delay(_options.ReevaluationDebounceMs, token);
        }
        catch (OperationCanceledException)
        {
            return;
        }

        if (token.IsCancellationRequested)
        {
            return;
        }

        await EvaluateAsync(token);
    }

    private async Task EvaluateAsync(CancellationToken cancellationToken)
    {
        await _evaluationLock.WaitAsync(cancellationToken);
        try
        {
            var result = await _vpnDetectionService.CheckHealthAsync(cancellationToken);

            if (result.Healthy)
            {
                if (!_lastHealthy)
                {
                    await TransitionToHealthyAsync(result.Adapter, cancellationToken);
                }
            }
            else
            {
                if (_lastHealthy)
                {
                    _logger.LogWarning("VPN lost / unhealthy: {Reasons}", string.Join("; ", result.FailureReasons));
                }
                else
                {
                    _logger.LogDebug("VPN still unhealthy: {Reasons}", string.Join("; ", result.FailureReasons));
                }

                // One complete-state snapshot per lockdown episode (not on every
                // watchdog tick) - captured before/at the moment lockdown (re)engages,
                // for the Tray app's Backups browser to offer as a restore point.
                if (!_snapshotTakenThisEpisode)
                {
                    _snapshotTakenThisEpisode = true;
                    _ = _backupBundleService.CreateSnapshotAsync(cancellationToken); // fire-and-forget: never block protection on backup capture
                }

                // Always reconcile while unhealthy (idempotent - a no-op if nothing
                // changed) so a newly-appeared adapter (e.g. plugging in USB Ethernet
                // while the VPN is down) is caught even without a healthy<->unhealthy
                // transition edge.
                await ReconcileLockdownAsync(result.Adapter, cancellationToken);
                _claudeProcessGuardService.SetHealthState(false);
                await _claudeProcessGuardService.TerminateAsync(cancellationToken);
            }

            _lastHealthy = result.Healthy;
            await WriteStatusSnapshotAsync(result, cancellationToken);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Unexpected error during VPN health evaluation; remaining in fail-closed state");
        }
        finally
        {
            _evaluationLock.Release();
        }
    }

    private async Task WriteStatusSnapshotAsync(VpnHealthResult result, CancellationToken cancellationToken)
    {
        try
        {
            // Reuses whatever the just-completed CheckHealthAsync call in this same
            // evaluation cycle already resolved (same adapter IP -> same cache key), so
            // this is normally a cache hit and does not re-query providers.
            var vpnLocalIp = result.Adapter?.GetIPProperties().UnicastAddresses
                .FirstOrDefault(a => a.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)?.Address;
            var publicIpCached = await _publicIpValidator.CheckAsync(vpnLocalIp, cancellationToken);

            bool claudeRunning;
            try
            {
                var rootName = _claudeOptions.ProcessNames.Count > 0 ? _claudeOptions.ProcessNames[0] : "Claude";
                claudeRunning = Process.GetProcessesByName(rootName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? rootName[..^4] : rootName).Length > 0;
            }
            catch
            {
                claudeRunning = false;
            }

            StatusSnapshotStore.Save(new StatusSnapshot
            {
                LastCheckUtc = DateTime.UtcNow,
                VpnHealthy = result.Healthy,
                VpnAdapterName = result.Adapter?.Name,
                VpnAdapterDescription = result.Adapter?.Description,
                FailureReasons = result.FailureReasons,
                DnsLockedDown = !result.Healthy,
                IPv6Locked = !result.Healthy,
                FirewallLockedDown = !result.Healthy,
                ClaudeRunning = claudeRunning,
                PublicIp = publicIpCached.PublicIp,
                CountryCode = publicIpCached.CountryCode
            });
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Failed to write status snapshot for the Tray app");
        }
    }

    private async Task TransitionToHealthyAsync(NetworkInterface? adapter, CancellationToken cancellationToken)
    {
        _logger.LogInformation("VPN detected healthy on adapter '{Adapter}' - restoring normal operation", adapter?.Name);

        _claudeProcessGuardService.SetHealthState(true);
        await _dnsGuardService.RestoreAsync(adapter, cancellationToken);
        await _ipv6GuardService.RestoreAsync(cancellationToken);
        await _firewallGuardService.RemoveAllRulesAsync(cancellationToken);
        await _claudeProcessGuardService.RestartIfNeededAsync(cancellationToken);

        _snapshotTakenThisEpisode = false;
    }

    private async Task ReconcileLockdownAsync(NetworkInterface? vpnAdapter, CancellationToken cancellationToken)
    {
        await _dnsGuardService.LockdownAsync(vpnAdapter, cancellationToken);
        await _ipv6GuardService.DisableOnNonVpnAdaptersAsync(vpnAdapter, cancellationToken);

        // Rediscover VPN client executable paths via process inspection every cycle
        // (cheap, in-process, no shell-out) - never a hardcoded path, so an update
        // that moves the client to a new install location is picked up automatically
        // the next time it runs.
        _vpnClientDiscoveryService.RefreshFromRunningProcesses();

        // Network-wide default-deny lockdown first (the real kill switch - see
        // FirewallGuardService for why this is NOT an interface-scoped Block rule),
        // app-scoped Claude/Node rules as defense in depth on top of it.
        await _firewallGuardService.ApplyLockdownAsync(vpnAdapter, _vpnClientDiscoveryService.GetKnownExecutablePaths(), cancellationToken);
        _firewallGuardService.ApplyApplicationBlock(_claudeProcessGuardService.GetKnownApplicationPaths());
    }
}
