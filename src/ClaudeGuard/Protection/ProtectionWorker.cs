using System.Net.NetworkInformation;
using System.Text.Json.Nodes;
using ClaudeGuard.Apps;
using ClaudeGuard.Diagnostics;
using ClaudeGuard.Interop;
using ClaudeGuard.Models;
using ClaudeGuard.Wfp;
using ClaudeGuard.Wfp.Loopback;
using Microsoft.Extensions.Options;

namespace ClaudeGuard.Protection;

/// <summary>
/// The v0.1 service backend: per-application WFP enforcement.
/// Start: lock first (persistent blocks), then verify a path and grant a permit in a
/// dynamic session. Re-verify on network changes (debounced), on filter changes (lock
/// repair) and on a low-frequency watchdog. Stop or crash: the dynamic session closes,
/// so permits vanish and the persistent blocks stay. Never touches global DNS, IPv6,
/// firewall defaults, other software's rules, and never kills processes.
/// </summary>
public sealed class ProtectionWorker : BackgroundService
{
    private readonly ILogger<ProtectionWorker> _logger;
    private readonly IOptionsMonitor<ProtectionOptions> _options;
    private readonly WfpPolicyKeys _keys;

    public ProtectionWorker(ILogger<ProtectionWorker> logger, IOptionsMonitor<ProtectionOptions> options)
        : this(logger, options, WfpPolicyKeys.Production)
    {
    }

    internal ProtectionWorker(ILogger<ProtectionWorker> logger, IOptionsMonitor<ProtectionOptions> options, WfpPolicyKeys keys)
    {
        _logger = logger;
        _options = options;
        _keys = keys;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var options = _options.CurrentValue;
        var registry = new AppRegistry(options.ProtectedApps);
        var previousRun = ProtectionFiles.ReadJournal();
        var incidents = _incidents = new IncidentTracker(m => _logger.LogInformation("{Message}", m));
        void Engine(string source, string message)
        {
            _logger.LogInformation("{Message}", message);
            Timeline.Write("engine", new JsonObject { ["source"] = source, ["message"] = message });
            incidents.OnEngine(DateTime.UtcNow, message);
        }

        void Trigger(string kind, string? detail = null)
        {
            Timeline.Trigger(kind, detail is null ? null : new JsonObject { ["detail"] = detail });
            incidents.OnTrigger(DateTime.UtcNow, kind, detail);
        }
        var notes = new List<string>();
        var residue = ProtectionFiles.LegacyResidue();
        if (residue.Count > 0)
        {
            notes.Add("Machine-wide changes of the inherited upstream backend may still be in force (backup files present). Run 'ClaudeGuard.exe --panic-reset' to restore them from their backups.");
            _logger.LogWarning("Legacy backend residue found: {Files}", string.Join(", ", residue));
        }

        // Claude discovery (on by default): the first scan runs before the lock, so discovered apps
        // are blocked by the same EnsureLocked as the configured ones.
        ClaudeAppMonitor? monitor = null;
        ProtectionController? controllerRef = null;
        WfpEnforcement? enforcementRef = null;
        if (options.Discovery.Enabled)
        {
            registry.Remember(ProtectionFiles.ReadJournal().ProtectedApps);
            monitor = new ClaudeAppMonitor(
                ClaudeAppDiscovery.ForSystem(options.Discovery),
                registry,
                change => ApplyAppChangeAsync(change, registry, controllerRef, enforcementRef, stoppingToken),
                m => Engine("apps", m));
            monitor.Start();
            notes.Add("Claude discovery is on (Protection:Discovery:Enabled): installed Claude Desktop / Claude Code executables are protected automatically.");
        }

        using var monitorScope = monitor;
        Func<IReadOnlyCollection<string>> apps = () => registry.Current;
        if (registry.Current.Count == 0)
        {
            notes.Add(options.Discovery.Enabled
                ? "No Claude executables found and none configured. Nothing is enforced until one is installed."
                : "No protected applications configured (Protection:ProtectedApps). Nothing is enforced.");
        }

        var startedUtc = DateTime.UtcNow;
        _logger.LogInformation(
            "WFP backend starting; {Count} protected app(s); version {Version}; Windows {Os}; {Cpus} logical CPU(s); TTL {Ttl} s; rule check {RuleCheck}; loopback {Loopback}; inbound blocking {Inbound}; heartbeat every {Heartbeat} min",
            registry.Current.Count,
            typeof(ProtectionWorker).Assembly.GetName().Version,
            Environment.OSVersion.Version,
            Environment.ProcessorCount,
            options.Path.EvidenceTtlSeconds,
            UserSettings.RuleCheck(out _) ?? options.Path.RuleCheck,
            options.Loopback.Mode,
            options.BlockInbound,
            options.HeartbeatMinutes);

        var previousStop = previousRun.LastStartUtc is null ? "first start"
            : previousRun.LastCleanStopUtc >= previousRun.LastStartUtc ? "clean" : "not clean (crash, power loss or killed)";
        incidents.OnServiceStart(startedUtc, previousStop);
        Timeline.Write("service-start", new JsonObject
        {
            ["version"] = DiagnosticReport.Version(),
            ["windows"] = EnvironmentInfo.Windows(),
            ["previousStop"] = previousStop,
            ["previousStartUtc"] = previousRun.LastStartUtc?.ToString("o"),
            ["previousCleanStopUtc"] = previousRun.LastCleanStopUtc?.ToString("o"),
            ["require"] = options.Path.Require.ToString(),
            ["clients"] = options.Path.Clients.Count == 0 ? "all" : string.Join(",", options.Path.Clients),
            ["ruleCheck"] = (UserSettings.RuleCheck(out _) ?? options.Path.RuleCheck).ToString(),
            ["loopback"] = options.Loopback.Mode.ToString(),
            ["evidenceTtlSeconds"] = options.Path.EvidenceTtlSeconds,
            ["apps"] = EnvironmentInfo.Apps(registry.Current),
        });

        using var enforcement = WfpEnforcement.Open(_keys);
        enforcement.BlockInbound = options.BlockInbound;

        enforcementRef = enforcement;
        ForgetRemovedApps(enforcement, [.. registry.Current, .. registry.Lingering]);

        var adapterVerifier = new ClaudeGuard.Adapters.AdapterPathVerifier(() => _options.CurrentValue.Path, protectedApps: () => registry.Current);
        var controller = new ProtectionController(
            new WfpEnforcementAdapter(enforcement),
            new ClaudeGuard.Adapters.SelectingPathVerifier(
                () => _options.CurrentValue.Path,
                new ConfiguredPathVerifier(() => _options.CurrentValue.Path),
                adapterVerifier),
            apps,
            TimeSpan.FromMilliseconds(Math.Clamp(options.StabilityWindowMs, 0, 30_000)),
            m => Engine("controller", m));
        using var reverify = new Debouncer(TimeSpan.FromMilliseconds(500), () => controller.ReevaluateAsync("network change", stoppingToken));
        using var ownerExit = new Debouncer(TimeSpan.Zero, () => controller.ReevaluateAsync("path owner exited", stoppingToken));
        using var owners = new OwnerWatch(() =>
        {
            Trigger("path-owner-exit");
            ownerExit.Signal();
        });
        var facts = new FactsRecorder();
        void RecordFacts()
        {
            try
            {
                facts.Record(FactsRecorder.Build(adapterVerifier.LastObservations, _latest?.Status, registry.Current, _options.CurrentValue), DateTime.UtcNow);
            }
            catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or System.Net.NetworkInformation.NetworkInformationException or IOException)
            {
                _logger.LogDebug(ex, "Facts snapshot skipped");
            }
        }

        var decisions = new DecisionLog();
        var sampler = new ClaudeConnectionSampler(() => registry.Current, () => _latest?.Status, m => _logger.LogWarning("{Message}", m))
        {
            OnSample = (sample, status) => incidents.OnConnections(DateTime.UtcNow, sample,
                status.State == ProtectionState.PathPermitted || status.Evidence.Observed?.WouldPermit == true, IncidentTracker.Situation(status)),
        };
        using var expiry = new ExpiryTimer(() => controller.ReevaluateAsync("evidence expired", stoppingToken));
        var wasObserving = false;
        controllerRef = controller;
        controller.Changed += s =>
        {
            IReadOnlyList<string> published = [.. notes, .. SettingsNotes(enforcement.BlockInbound), .. DiscoveryNotes(monitor, registry)];
            _latest = new LatestStatus(s, published);
            Publish(s, published);
            if (decisions.Record(s, registry.Current.Count))
            {
                incidents.OnDecision(s, DateTime.UtcNow);
                RecordFacts();
            }
            owners.Watch(s.Evidence.Owners);
            expiry.Schedule(s.Evidence.ExpiresUtc);
            var observing = s.Evidence.Observed is not null;
            if (observing != wasObserving)
            {
                wasObserving = observing;
                if (observing)
                {
                    _logger.LogWarning("Observe mode: protected apps are NOT blocked until {Until:u}", s.Evidence.Observed!.UntilUtc);
                }
                else
                {
                    _logger.LogWarning("Observe mode over or paused: protection applies again ({State})", s.State);
                    if (ObserveMode.Current(DateTime.UtcNow) is null)
                    {
                        ObserveMode.Stop(); // the period ran out: remove its file
                    }
                }
            }
        };

        await controller.StartAsync(stoppingToken).ConfigureAwait(false);

        // Settings changed (user-settings.json through the CLI / tray, or appsettings.json):
        // path settings are read live at the next verification; inbound blocking is applied
        // to WFP here (filters added or removed by the lock repair).
        using var settingsChanged = new Debouncer(TimeSpan.FromMilliseconds(200), async () =>
        {
            var current = _options.CurrentValue;
            if (enforcement.BlockInbound != current.BlockInbound)
            {
                enforcement.BlockInbound = current.BlockInbound;
                _logger.LogWarning("Inbound blocking turned {State} by a settings change", current.BlockInbound ? "on" : "off");
                await controller.RepairLockAsync("settings changed", stoppingToken).ConfigureAwait(false);
            }

            incidents.OnTrigger(DateTime.UtcNow, "settings");
            Timeline.Write("settings", new JsonObject
            {
                ["require"] = current.Path.Require.ToString(),
                ["clients"] = current.Path.Clients.Count == 0 ? "all" : string.Join(",", current.Path.Clients),
                ["ruleCheck"] = current.Path.RuleCheck.ToString(),
                ["blockInbound"] = current.BlockInbound,
                ["customCore"] = string.IsNullOrWhiteSpace(current.Path.CustomCore.Executable) ? "off" : "on",
            });
            _logger.LogInformation("Settings changed: require {Require}; clients {Clients}; rule check {RuleCheck}; inbound blocking {Inbound}; custom core {Custom}",
                current.Path.Require,
                current.Path.Clients.Count == 0 ? "all" : string.Join(",", current.Path.Clients),
                current.Path.RuleCheck,
                current.BlockInbound,
                string.IsNullOrWhiteSpace(current.Path.CustomCore.Executable) ? "off" : current.Path.CustomCore.Name);
            await controller.ReevaluateAsync("settings changed", stoppingToken).ConfigureAwait(false);
        });
        using var settingsSubscription = _options.OnChange(_ => settingsChanged.Signal());

        // Control pipe for the tray / CLI: the status document is built only when asked.
        using var controlRecheck = new Debouncer(TimeSpan.Zero, () => controller.ReevaluateAsync("control request", stoppingToken));
        using var control = options.ControlPipe ? StartControl(controlRecheck, notes) : null;
        ProtectionFiles.WriteJournal(new Journal { ProtectedApps = [.. registry.Current, .. registry.Lingering], Sources = new(registry.Sources()), LastStartUtc = DateTime.UtcNow });

        using var watcherEngine = WfpEngine.Open($"{_keys.DisplayName} watcher", dynamic: false);
        using var lockRepair = new Debouncer(TimeSpan.FromMilliseconds(200), () => controller.RepairLockAsync("filter change", stoppingToken));
        using var watcher = WfpFilterWatcher.Start(watcherEngine, _keys.Provider, _ =>
        {
            Trigger(IncidentTracker.FilterChange);
            lockRepair.Signal();
        });

        using var loopback = new LoopbackGuard(
            enforcement,
            options.Loopback.ToOptions(),
            apps,
            () => controller.PermittedProxyPorts,
            m => Engine("loopback", m));
        loopback.Start();
        if (loopback.Options.Mode == LoopbackMode.Balanced)
        {
            notes.Add("Local connections: Balanced (compatibility) mode is on. Limitations: classification by executable name; a port re-bound by a still-running process goes unnoticed until the next check. See docs/loopback-policy.md.");
        }

        // Network events: Windows' native route / interface / address notifications (a TUN
        // adapter coming up, a route change). Fallback: .NET's address-change event.
        NetworkNotifications? native = null;
        void OnNetwork()
        {
            Trigger("network");
            sampler.InterfacesChanged();
            reverify.Signal();
        }

        NetworkAddressChangedEventHandler onAddress = (_, _) => OnNetwork();
        NetworkAvailabilityChangedEventHandler onAvailability = (_, _) => OnNetwork();
        try
        {
            native = NetworkNotifications.Start(_ => OnNetwork());
        }
        catch (System.ComponentModel.Win32Exception ex)
        {
            notes.Add($"Native network notifications unavailable ({ex.Message}); address changes only, route changes are noticed by the watchdog.");
            _logger.LogWarning(ex, "Native network notifications unavailable; falling back to address-change events");
            NetworkChange.NetworkAddressChanged += onAddress;
            NetworkChange.NetworkAvailabilityChanged += onAvailability;
        }

        using var nativeScope = native;

        // Sleep / resume: on wake, re-verify at once (and rescan apps, check the lock) instead of
        // waiting for the first network event or the evidence timer; both are logged, so the
        // log tells a sleep from a stalled service.
        using var resumed = new Debouncer(TimeSpan.Zero, async () =>
        {
            if (monitor is not null)
            {
                await monitor.ScanAsync("resume").ConfigureAwait(false);
            }

            await controller.RepairLockAsync("resume", stoppingToken).ConfigureAwait(false);
            await controller.ReevaluateAsync("resumed from sleep", stoppingToken).ConfigureAwait(false);
        });
        PowerNotifications? power = null;
        try
        {
            power = PowerNotifications.Start(change =>
            {
                if (change == PowerChange.Resumed)
                {
                    RunLog.CountResume();
                    Trigger("resume");
                    _logger.LogInformation("System resumed from sleep: re-verifying now");
                    resumed.Signal();
                }
                else
                {
                    Trigger("suspend");
                    _logger.LogInformation("System suspending: blocks stay in force while asleep");
                }
            });
            _logger.LogInformation("Sleep/resume notifications on");
        }
        catch (System.ComponentModel.Win32Exception ex)
        {
            notes.Add($"Sleep/resume notifications unavailable ({ex.Message}); after a wake the first network event or the evidence timer re-verifies.");
            _logger.LogWarning(ex, "Sleep/resume notifications unavailable");
        }

        using var powerScope = power;

        // A proxy core (re)start: in system-proxy mode no network event follows, so re-verify
        // once the core has had time to bind its ports, and once more for a slow start.
        using var coreStartedSoon = new Debouncer(TimeSpan.FromSeconds(1), () => controller.ReevaluateAsync("proxy core started", stoppingToken));
        using var coreStartedLate = new Debouncer(TimeSpan.FromSeconds(4), () => controller.ReevaluateAsync("proxy core started", stoppingToken));
        using var coreStarts = ProcessStartWatch.TryStart(
            ClaudeGuard.Adapters.SystemSnapshot.InterestingNames,
            (_, name) =>
            {
                Trigger("core-start", name);
                coreStartedSoon.Signal();
                coreStartedLate.Signal();
            },
            out var coreWatchProblem);
        if (coreStarts is null)
        {
            notes.Add($"Proxy core start watch unavailable ({coreWatchProblem}); a core restart without a network change is noticed at the next check.");
        }

        // First-use connection counts (D-061): their own 10 s loop, away from the watchdog.
        var sampleTicks = 0;
        var sampling = Task.Run(async () =>
        {
            using var sampleTimer = new PeriodicTimer(TimeSpan.FromSeconds(10));
            try
            {
                while (await sampleTimer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
                {
                    try
                    {
                        sampler.Tick();
                        if (++sampleTicks % 30 == 0)
                        {
                            RecordFacts(); // every 5 min it checks; it writes on a change or every 30 min
                        }
                    }
                    catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException or NetworkInformationException or IOException)
                    {
                        _logger.LogDebug(ex, "Connection sample skipped");
                    }
                }
            }
            catch (OperationCanceledException)
            {
            }
        }, CancellationToken.None);

        try
        {
            using var timer = new PeriodicTimer(TimeSpan.FromSeconds(Math.Clamp(options.WatchdogSeconds, 10, 3600)));
            var nextHeartbeat = DateTime.UtcNow;
            while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
            {
                UserSettings.CheckForChange(); // one stat call; a hand-edited file is picked up here
                var heartbeatMinutes = Math.Clamp(_options.CurrentValue.HeartbeatMinutes, 0, 1440);
                if (heartbeatMinutes > 0 && DateTime.UtcNow >= nextHeartbeat)
                {
                    LogHeartbeat(startedUtc);
                    nextHeartbeat = DateTime.UtcNow.AddMinutes(heartbeatMinutes);
                }

                if (monitor is not null)
                {
                    await monitor.ScanAsync("watchdog").ConfigureAwait(false);
                }

                await controller.RepairLockAsync("watchdog", stoppingToken).ConfigureAwait(false);
                await controller.ReevaluateAsync("watchdog", stoppingToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
        }
        finally
        {
            if (native is null)
            {
                NetworkChange.NetworkAddressChanged -= onAddress;
                NetworkChange.NetworkAvailabilityChanged -= onAvailability;
            }

            var journal = ProtectionFiles.ReadJournal();
            journal.LastCleanStopUtc = DateTime.UtcNow;
            ProtectionFiles.WriteJournal(journal);
            LogHeartbeat(startedUtc);
            await sampling.ConfigureAwait(false);
            incidents.OnServiceStop(DateTime.UtcNow);
            Timeline.Write("service-stop", new JsonObject { ["state"] = _latest?.Status.State.ToString(), ["upMinutes"] = Math.Round((DateTime.UtcNow - startedUtc).TotalMinutes, 1) });
            _logger.LogInformation("WFP backend stopping: permits are released with the dynamic session, blocks stay in force");
        }
    }

    /// <summary>
    /// Applies a change of the protected set: new apps are blocked (and the current permit
    /// extended to them) first; Blocks of executables gone for the whole grace period are
    /// deleted last; the journal records the set so a later start can forget it.
    /// </summary>
    private async Task ApplyAppChangeAsync(RegistryChange change, AppRegistry registry, ProtectionController? controller, WfpEnforcement? enforcement, CancellationToken ct)
    {
        if (controller is null || enforcement is null)
        {
            return; // before startup: StartAsync locks the full set anyway
        }

        foreach (var added in change.Added)
        {
            _logger.LogInformation("Claude executable registered: {App}", added);
        }

        _incidents?.OnTrigger(DateTime.UtcNow, "apps", string.Join(", ", change.Added.Select(Path.GetFileName)));
        Timeline.Write("apps", new JsonObject
        {
            ["added"] = EnvironmentInfo.Apps(change.Added),
            ["unblocked"] = new JsonArray([.. change.Unblock.Select(g => (JsonNode?)Path.GetFileName(g))]),
            ["protected"] = registry.Current.Count,
        });

        await controller.AppsChangedAsync("Claude apps changed", ct).ConfigureAwait(false);
        foreach (var gone in change.Unblock)
        {
            var n = enforcement.RemoveAppBlock(gone);
            _logger.LogInformation("Claude executable gone for {Minutes} min, {Count} block filter(s) deleted: {App}", AppRegistry.GoneGrace.TotalMinutes, n, gone);
        }

        var journal = ProtectionFiles.ReadJournal();
        journal.ProtectedApps = [.. registry.Current, .. registry.Lingering];
        journal.Sources = new(registry.Sources());
        ProtectionFiles.WriteJournal(journal);
    }

    private static IEnumerable<string> SettingsNotes(bool blockInbound)
    {
        if (blockInbound)
        {
            yield return "Inbound blocking is on (Protection:BlockInbound): protected apps accept connections from this machine only.";
        }

        if (UserSettings.Current().Problem is { } problem)
        {
            yield return problem;
        }
    }

    private static IEnumerable<string> DiscoveryNotes(ClaudeAppMonitor? monitor, AppRegistry registry)
    {
        if (monitor is null)
        {
            yield break;
        }

        var found = registry.Discovered;
        yield return found.Count == 0
            ? "Claude discovery: no Claude executable found."
            : $"Claude discovery: {found.Count} executable(s) protected ({string.Join(", ", found.GroupBy(a => a.Kind).Select(g => $"{g.Key} {g.Count()}"))}); {monitor.WatchedFolders} folder(s) watched; process-start fallback {(monitor.ProcessStartWatchActive ? "on" : "off")}.";
        foreach (var note in registry.Notes)
        {
            yield return note;
        }
    }

    /// <summary>Apps blocked at the last start but no longer configured: the user removed them, so unblock them.</summary>
    private void ForgetRemovedApps(WfpEnforcement enforcement, IReadOnlyCollection<string> apps)
    {
        var previous = ProtectionFiles.ReadJournal().ProtectedApps;
        foreach (var removed in previous.Where(p => !apps.Contains(p, StringComparer.Ordinal)))
        {
            var n = enforcement.RemoveAppBlock(removed);
            _logger.LogInformation("Protected app removed from configuration, {Count} block filter(s) deleted: {App}", n, removed);
        }
    }

    private sealed record LatestStatus(ProtectionStatus Status, IReadOnlyList<string> Notes);

    private volatile LatestStatus? _latest;

    private ClaudeGuard.Control.ControlServer? StartControl(Debouncer recheck, List<string> notes)
    {
        var handler = new ClaudeGuard.Control.ControlHandler(
            status: () => _latest is { } l ? ProtectionFiles.StatusDocument(l.Status, l.Notes, SettingsReport.From(_options.CurrentValue, UserSettings.Current())) : null,
            recheck: recheck.Signal,
            setRuleCheck: mode => UserSettings.Set(UserSettings.RuleCheckKey, mode.ToString(), DateTime.UtcNow),
            requestRetry: ClaudeGuard.Adapters.RuleCheckRetry.Request,
            utcNow: () => DateTime.UtcNow,
            audit: m =>
            {
                _logger.LogWarning("Control: {Change}", m);
                Timeline.Write("control", new JsonObject { ["change"] = ControlAuditForTimeline(m) });
                _incidents?.OnTrigger(DateTime.UtcNow, "control", ControlAuditForTimeline(m));
            },
            mark: label =>
            {
                _incidents?.OnTrigger(DateTime.UtcNow, "mark", label);
                _logger.LogInformation("First-use step mark: {Label}", label);
                Timeline.Write("mark", new JsonObject { ["label"] = label, ["state"] = _latest?.Status.State.ToString(), ["wouldPermit"] = _latest?.Status.Evidence.Observed?.WouldPermit });
            },
            ruleCheckMode: () => ClaudeGuard.Adapters.RuleCheckModes.Parse(UserSettings.RuleCheck(out _) ?? _options.CurrentValue.Path.RuleCheck),
            onRequest: UserSettings.CheckForChange, // a CLI that just wrote the file nudges; a change re-evaluates by itself
            setHold: hold =>
            {
                if (hold) UserHold.Engage(DateTime.UtcNow);
                else UserHold.Release();
            },
            setObserve: hours =>
            {
                if (hours is { } h)
                {
                    return ObserveMode.Start(DateTime.UtcNow, TimeSpan.FromHours(h)).UntilUtc;
                }

                ObserveMode.Stop();
                return null;
            });
        var server = ClaudeGuard.Control.ControlServer.TryStart(handler, m => _logger.LogWarning("{Message}", m), out var problem);
        if (server is null)
        {
            notes.Add($"Control pipe off: {problem}. The tray cannot read live status; the status file still works.");
            _logger.LogWarning("Control pipe not started: {Problem}", problem);
        }

        return server;
    }

    private IncidentTracker? _incidents;
    private string _lastPublished = string.Empty;
    private DateTime _lastPublishedUtc;

    private void Publish(ProtectionStatus status, IReadOnlyList<string> notes)
    {
        // Adapter evidence is re-verified every few seconds; an unchanged outcome is written
        // and logged at most once a minute (status file freshness), changes at once.
        RunLog.CountCheck();
        var o = _options.CurrentValue;
        var user = UserSettings.Current(); // what the service read, even when nothing effective changed (a rejected file)
        var key = $"{status.State}|{status.Evidence.Fingerprint}|{string.Join(";", status.Evidence.Notes)}|{string.Join(";", status.Problems)}|{string.Join(";", notes)}|{o.Path.Require}|{string.Join(",", o.Path.Clients)}|{o.Path.RuleCheck}|{o.BlockInbound}|{o.Path.CustomCore.Executable}|{string.Join(",", user.Chosen)}|{user.Problem}";
        if (key == _lastPublished && status.Utc - _lastPublishedUtc < TimeSpan.FromSeconds(55))
        {
            return;
        }

        // The file is refreshed once a minute; the log records changes of state, path set or
        // problems only (not of notes such as connection counts): long-run log volume.
        // In observe mode the fingerprint stays the same: what would happen is part of the key.
        var observed = status.Evidence.Observed is { } od ? $"{od.WouldPermit}|{string.Join(",", od.WouldUse)}|{od.BlockCause}|{string.Join(",", od.Withheld)}" : "";
        var logKey = $"{status.State}|{status.Evidence.Fingerprint}|{status.Reason}|{string.Join(";", status.Problems)}|{observed}";
        var changed = logKey != _lastLogged;
        _lastLogged = logKey;
        if (changed && status.State != _lastState)
        {
            RunLog.CountStateChange(status.State == ProtectionState.Fault);
            _lastState = status.State;
        }

        _lastPublished = key;
        _lastPublishedUtc = status.Utc;
        try
        {
            ProtectionFiles.WriteStatus(status, notes, SettingsReport.From(_options.CurrentValue, UserSettings.Current()));

            // Keep the inherited tray readable until it is rewritten (v0.3).
            StatusSnapshotStore.Save(new StatusSnapshot
            {
                LastCheckUtc = status.Utc,
                VpnHealthy = status.State == ProtectionState.PathPermitted,
                VpnAdapterName = status.Evidence.Paths.Count > 0 ? string.Join(", ", status.Evidence.Paths.Select(ProtectionFiles.Describe)) : null,
                FailureReasons = [status.Reason, .. status.Problems],
                FirewallLockedDown = status.Enforcement?.AllAppsBlocked ?? false,
            });
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Writing the status file failed");
        }

        if (!changed)
        {
            return;
        }

        if (status.State == ProtectionState.Fault)
        {
            _logger.LogWarning("Protection fault: {Reason}; problems: {Problems}", status.Reason, string.Join("; ", status.Problems));
        }
        else
        {
            _logger.LogInformation("Protection state {State} (generation {Generation}): {Reason}; paths: {Paths}", status.State, status.Generation, status.Reason, status.Evidence.Paths.Count);
            if (status.Evidence.Observed is { } would)
            {
                _logger.LogInformation("Observe mode: without it ClaudeGuard would {Would}", would.WouldPermit ? $"permit {string.Join(", ", would.WouldUse)}" : $"block ({would.BlockCause})");
            }
        }
    }

    /// <summary>The audit line without who sent it (the timeline holds no user names).</summary>
    internal static string ControlAuditForTimeline(string audit) =>
        System.Text.RegularExpressions.Regex.Replace(audit, @" by \S.*? \(pid \d+\)", "");

    private ProtectionState? _lastState;
    private string _lastLogged = string.Empty;

    private void LogHeartbeat(DateTime startedUtc)
    {
        try
        {
            var fields = RunLog.Heartbeat(_latest?.Status, startedUtc, ProtectionFiles.LogDirectory);
            _logger.LogInformation("Heartbeat v=1 {Fields:l}", fields);
            Timeline.Write("heartbeat", new JsonObject { ["fields"] = fields });
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            _logger.LogDebug(ex, "Heartbeat skipped");
        }
    }
}

/// <summary>Runs an action once at a given time; scheduling again replaces the previous time.</summary>
public sealed class ExpiryTimer(Func<Task> action) : IDisposable
{
    private readonly Lock _gate = new();
    private Timer? _timer;
    private bool _disposed;

    public void Schedule(DateTime? utc)
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            _timer ??= new Timer(_ => _ = Run(), null, Timeout.Infinite, Timeout.Infinite);
            if (utc is null)
            {
                _timer.Change(Timeout.Infinite, Timeout.Infinite);
                return;
            }

            var due = utc.Value - DateTime.UtcNow;
            _timer.Change(due < TimeSpan.Zero ? TimeSpan.Zero : due, Timeout.InfiniteTimeSpan);
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            _disposed = true;
            _timer?.Dispose();
        }
    }

    private async Task Run()
    {
        try
        {
            await action().ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
        }
    }
}

/// <summary>Adapts <see cref="WfpEnforcement"/> to the controller's interface.</summary>
public sealed class WfpEnforcementAdapter(WfpEnforcement inner) : IEnforcement
{
    public EnforcementState EnsureLocked(IReadOnlyCollection<string> apps) => inner.EnsureLocked(apps);

    public long SetPermits(string group, IReadOnlyCollection<string> apps, IReadOnlyCollection<VerifiedPath> paths) => inner.SetPermits(group, apps, paths);

    public EnforcementState QueryState(IReadOnlyCollection<string> apps) => inner.QueryState(apps);
}

/// <summary>
/// Watches the processes a verified path depends on (e.g. the proxy core owning the
/// loopback port) and signals as soon as one exits, so a permit never outlives its
/// evidence by more than one re-verification. Event-driven, no polling.
/// </summary>
public sealed class OwnerWatch(Action onExit) : IDisposable
{
    private readonly Lock _gate = new();
    private readonly Dictionary<(int Pid, DateTime? StartUtc), (ProcessExitHandle Handle, RegisteredWaitHandle Wait)> _watches = [];
    private readonly HashSet<(int Pid, DateTime? StartUtc)> _unwatchable = [];
    private bool _disposed;

    public void Watch(IReadOnlyList<(int Pid, DateTime? StartUtc)> owners)
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            foreach (var stale in _watches.Keys.Where(k => !owners.Contains(k)).ToList())
            {
                Remove(stale);
            }

            _unwatchable.IntersectWith(owners);

            foreach (var owner in owners.Where(o => !_watches.ContainsKey(o)))
            {
                var handle = ListenerTable.OpenExitHandle(owner.Pid, owner.StartUtc);
                if (handle is null)
                {
                    // Already gone or replaced: re-verify now - once per owner, so an owner
                    // that cannot be opened (access denied) does not cause a re-verify loop;
                    // the watchdog still covers it.
                    if (_unwatchable.Add(owner))
                    {
                        onExit();
                    }

                    continue;
                }

                var wait = ThreadPool.RegisterWaitForSingleObject(handle, (_, _) => onExit(), null, Timeout.Infinite, executeOnlyOnce: true);
                _watches[owner] = (handle, wait);
            }
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            _disposed = true;
            foreach (var key in _watches.Keys.ToList())
            {
                Remove(key);
            }
        }
    }

    private void Remove((int, DateTime?) key)
    {
        var (handle, wait) = _watches[key];
        wait.Unregister(null);
        handle.Dispose();
        _watches.Remove(key);
    }
}

/// <summary>Runs an async action once after signals stop arriving for a quiet period.</summary>
public sealed class Debouncer(TimeSpan quiet, Func<Task> action) : IDisposable
{
    private readonly Lock _gate = new();
    private Timer? _timer;
    private bool _disposed;

    public void Signal()
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            _timer ??= new Timer(_ => Fire(), null, Timeout.Infinite, Timeout.Infinite);
            _timer.Change(quiet, Timeout.InfiniteTimeSpan);
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            _disposed = true;
            _timer?.Dispose();
        }
    }

    private void Fire()
    {
        _ = Task.Run(async () =>
        {
            try
            {
                await action().ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
            catch (Exception)
            {
                // The next event or the watchdog runs it again; errors are logged by the action.
            }
        });
    }
}
