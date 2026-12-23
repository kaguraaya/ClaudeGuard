# Architecture

> [!WARNING]
> This document describes the **inherited upstream ClaudeVpnGuardian design**, which
> ClaudeGuard v0.1 is replacing (machine-wide firewall/DNS/IPv6 lockdown -> per-app WFP
> enforcement that stays in force while healthy). It is kept as a reference until the new
> architecture document lands. Known defects of this design are listed in
> [CHANGELOG.md](CHANGELOG.md) (Unreleased, "Known issues").

> New design documents (replacing this one step by step):
> - [docs/service-design.md](docs/service-design.md) — v0.1 WFP backend: objects, state machine, events, files
> - [docs/loopback-policy.md](docs/loopback-policy.md) — local connections (loopback) policy, modes and known limitations

ClaudeGuard is a .NET 10 Worker Service (`Microsoft.NET.Sdk.Worker`) running as a
Windows Service under `LocalSystem`. It is built from a small number of single-purpose
services wired together by dependency injection, orchestrated by one
`BackgroundService`. Nothing here polls in a tight loop; the design is event-driven
with one deliberate, lightweight periodic safety check (see Watchdog below).

```
Program.cs
  -> single-instance Mutex guard
  -> Serilog (file + Event Log, degrades gracefully)
  -> Host / DI container
  -> VpnGuardianWorker (BackgroundService, the only IHostedService)
       depends on:
         IVpnDetectionService      (VpnDetectionService)
         IPublicIpValidator        (PublicIpValidator)          - used BY VpnDetectionService
         IDnsGuardService          (DnsGuardService)
         IIPv6GuardService         (IPv6GuardService)
         IFirewallGuardService     (FirewallGuardService)
         IClaudeProcessGuardService(ClaudeProcessGuardService)
         IVpnClientDiscoveryService(VpnClientDiscoveryService)
         IStartupSelfTestService   (StartupSelfTestService)
```

All the `I*GuardService` implementations are stateless with respect to each other -
they don't call one another - and are coordinated exclusively by `VpnGuardianWorker`.
This keeps each subsystem independently reasoned-about and testable in isolation.

## VpnGuardianWorker - the orchestrator

The single `BackgroundService`. Its job is entirely sequencing: decide when to
evaluate VPN health, and call the guard services in the right order when the result
changes (or, while unhealthy, on every evaluation - see "Continuous reconciliation"
below).

**Startup sequence** (`ExecuteAsync`):

1. Run the startup self-test (see below) - diagnostic only, never blocks startup.
2. Crash-safe cleanup: unconditionally call `DnsGuardService.RestoreAsync`,
   `IPv6GuardService.RestoreAsync`, `FirewallGuardService.RemoveAllRulesAsync`. These
   are all no-ops if nothing was previously locked down; if the previous run crashed
   mid-lockdown, this brings backup bookkeeping back to a clean baseline before
   anything else happens.
3. Identify the VPN adapter (pattern match only, no health check yet).
4. Fail closed: mark Claude-guard unhealthy, run the full lockdown reconciliation
   (`ReconcileLockdownAsync`) once, unconditionally.
5. Start the WMI process-start watcher, subscribe to `NetworkChange` events.
6. Run one real health evaluation, then let the watchdog + event handlers drive
   everything else until shutdown.

Steps 2 and 4 both end up calling essentially the same functions
(`RestoreAsync`/`RemoveAllRulesAsync` then immediately the lockdown path) - this is
intentional: the OS-level state these functions manipulate (DNS server config,
firewall profile defaults, IPv6 bindings) persists independently of this process being
alive, so briefly restoring-then-relocking during startup does not meaningfully expose
the machine; it only cleans up inconsistent bookkeeping left by an unclean shutdown.

**Event-driven evaluation**: `NetworkChange.NetworkAddressChanged` and
`NetworkAvailabilityChanged` both call `ScheduleEvaluation()`, which debounces bursts
of events (`Vpn:ReevaluationDebounceMs`, default 1500ms - a one-shot delay per burst,
not a recurring timer) before calling `EvaluateAsync()`.

**Watchdog**: `RunWatchdogAsync` uses a `PeriodicTimer` (`Vpn:WatchdogIntervalSeconds`,
default 10s) that calls the exact same `EvaluateAsync()` the event handlers call. It
exists because a VPN tunnel can die silently (packets stop flowing) without any
adapter/address change ever firing - Windows has no event for "the tunnel is dead but
the adapter object still looks fine." The watchdog does not know about or call any
guard service directly; it only re-triggers the same evaluation path, which is itself
idempotent, so the watchdog cannot "constantly modify" anything.

**`EvaluateAsync`** (serialized via a `SemaphoreSlim` so overlapping triggers queue
rather than race):

- Calls `IVpnDetectionService.CheckHealthAsync`.
- Healthy, and wasn't before -> `TransitionToHealthyAsync` (restore DNS, restore IPv6,
  remove all firewall rules and profile-default changes, restart Claude if it was
  running).
- Unhealthy (whether or not it was already unhealthy) -> `ReconcileLockdownAsync`
  (lockdown DNS/IPv6/firewall, refresh VPN client path discovery) + terminate Claude.

**Continuous reconciliation while unhealthy**: `ReconcileLockdownAsync` runs on *every*
unhealthy evaluation, not just the healthy->unhealthy transition edge. This is what
catches a new adapter appearing (e.g. plugging in USB Ethernet) while already locked
down. Every guard service's lockdown method is internally idempotent (tracks what it
already applied, in-memory and/or via a persisted backup file) so this does not
translate into repeated netsh/PowerShell/COM calls when nothing has actually changed.

## VpnDetectionService - the 8-point health check

Pure read/probe logic, no mutation. `FindVpnAdapter()` matches every network
interface's `Description` and `Name` against `Vpn:AdapterPatterns` via
`AdapterPatternMatcher` (regex first, literal substring fallback, case-insensitive) -
see `Interop/AdapterPatternMatcher.cs`. `CheckHealthAsync` runs, in order: adapter
exists -> Up -> has IPv4 -> has gateway -> OS's actual default route
(`Interop/IpHelper.cs`, P/Invoke `GetBestInterface`) resolves to that adapter ->
TCP connectivity to `Vpn:ConnectivityTestHosts` -> `PublicIpValidator` check -> raw DNS
probe (`Interop/DnsProbe.cs`, a hand-built UDP DNS query sent directly to the VPN
adapter's own DNS server, bypassing the OS resolver entirely) against the adapter's
own configured DNS servers. Any failure short-circuits with a specific reason string;
all 8 passing returns `Healthy = true`.

## PublicIpValidator - resilient public-IP/country check

Injected into `VpnDetectionService`. Tries each URL in `Vpn:GeoIpProviders` in order
(one retry per provider before moving to the next), extracting a country code from
whichever JSON shape that provider returns. If every provider fails, falls back to
`Vpn:PublicIpProviders` (ipify/ifconfig.me/cloudflare trace) purely to learn the raw
exit IP for logging - and returns a *failed* check either way (fail closed). Results
are cached for `Vpn:GeoIpCacheSeconds` so the 10s watchdog does not hammer external
services. Logs a warning if the observed exit IP changes between checks (a VPN
failover/instability signal, purely observational - it does not itself flip health).

## DnsGuardService - DNS kill switch

`LockdownAsync`: for every non-VPN adapter not already recorded in the backup file,
captures its current DNS config (servers + whether DHCP-assigned, via `netsh
interface ipv4 show dnsservers`) and sets it to `Dns:KillSwitchDns` (default
`127.0.0.1`). Already-backed-up adapters are skipped entirely on repeat calls (no
re-issued netsh commands) - this is the idempotency that keeps the watchdog cheap.
Newly-discovered adapters are processed concurrently (`Task.WhenAll`), not serially -
sequential netsh calls across a dozen+ real adapters were observed taking 10+ seconds
during development, a real window where later adapters stayed briefly unprotected.
`RestoreAsync` re-resolves each backed-up adapter against the *current* adapter list
via a three-tier fallback (GUID -> friendly alias -> IPv4/IPv6 interface index) so a
Windows rename between lockdown and restore doesn't strand the backup, then restores
DHCP or the original static servers per adapter, concurrently. Adapter names are
rejected (logged, skipped) if they contain a `"` character before being embedded in a
netsh argument string, as a defensive measure against command-argument injection
(Windows adapter names cannot legitimately contain one).

## IPv6GuardService - IPv6 leak protection

Same shape as DNS: backs up the `ms_tcpip6` NetAdapterBinding state (enabled/disabled)
for each non-VPN adapter not already recorded, then disables it, via the built-in
`NetAdapter` PowerShell module. Both the query and the disable are single **batched**
PowerShell invocations covering every newly-discovered adapter at once
(`Get-NetAdapterBinding -Name @(...)`, `Disable-NetAdapterBinding -Name @(...)`)
rather than one process per adapter, for the same latency reason as DNS. Restore uses
the same three-tier GUID/alias/index adapter resolution as DNS.

## FirewallGuardService - the network-based kill switch

Two independent, separately-reasoned mechanisms:

1. **Network-wide lockdown (`ApplyLockdownAsync`)** - the real kill switch. Sets every
   firewall profile's (`Domain`/`Private`/`Public`) `DefaultOutboundAction` to `Block`
   via `Set-NetFirewallProfile` (backing up the original value per profile first),
   then adds explicit Allow rules for: the VPN adapter's interface alias (once known),
   and every discovered VPN client executable path
   (`Vpn:VpnClientExecutables`, resolved by `VpnClientDiscoveryService`). See
   `SECURITY.md` for why this is a default-deny-plus-allowlist design rather than an
   interface-scoped Block rule (short version: Windows Firewall's explicit Block rules
   always beat explicit Allow rules regardless of specificity, so a Block rule on the
   physical adapters would also have blocked the VPN client's own reconnection
   traffic, with no way to carve out an exception). Reconciliation is idempotent via
   in-memory "last applied" snapshots (the VPN adapter name, the VPN client path set)
   - a call where nothing changed touches nothing.
2. **Application block (`ApplyApplicationBlock`)** - defense in depth. Per-executable
   outbound-block rules for Claude's and its child Node processes' resolved paths, via
   the `HNetCfg.FwPolicy2` COM API (the same API the Windows Firewall UI itself uses),
   late-bound/`dynamic` so no COM type-library reference is needed at build time.
   COM objects are explicitly released (`Marshal.FinalReleaseComObject`) after use.

`RemoveAllRulesAsync` undoes both: removes the application-block rules, restores each
profile's `DefaultOutboundAction` to its backed-up original value, and removes the
VPN client/adapter Allow rules.

A note on the `dynamic` COM interop: the C# compiler binds *any* call with a `dynamic`
argument at runtime, including LINQ extension methods and `ILogger`'s `LogXxx`
extensions - which cannot be resolved dynamically. The code is structured so a COM
value is converted to a plain `string`/`bool`/`object` the moment it's read, and only
plain CLR values ever flow into LINQ or logging calls.

## ClaudeProcessGuardService - process containment

Two complementary mechanisms:

1. **Reactive (`StartWatching` / `OnProcessStarted`)** - an unfiltered WMI
   `Win32_ProcessStartTrace` watcher (deliberately not filtered by process name in the
   WQL query itself, since WQL string-comparison case-sensitivity isn't something
   worth depending on for a security control; matching happens in code with
   `OrdinalIgnoreCase`, so `Claude.exe`/`claude.exe` are both caught). A new process
   matching the configured root name (`Claude:ProcessNames[0]`) is tracked and, if the
   VPN is currently unhealthy, killed immediately. A new process matching a configured
   child name (e.g. `node`) is checked via an ancestry walk (WMI `ParentProcessId`,
   up to 8 hops) against the set of currently-tracked root PIDs before being killed -
   this is what guarantees an unrelated developer's own `node.exe` is never touched.
   Tracking and path-recording happen unconditionally (the firewall application-block
   rules need every known Claude executable path regardless of kill mode); only the
   kill itself is gated on `Claude:KillProcessOnBreach`.
2. **Bulk (`TerminateAsync`)** - called whenever the health evaluation is unhealthy.
   Builds an explicit process tree from a single WMI snapshot (every process's
   `ProcessId`/`ParentProcessId`/`Name`), computes the exact descendant set of every
   currently-running root process via BFS over that snapshot, then kills each PID
   individually after re-verifying (against the snapshot) that the PID's process name
   hasn't changed since the snapshot was taken - a defense against PID-reuse races.
   This replaced an earlier version that relied on `Process.Kill(entireProcessTree:
   true)`, whose internal tree-walking algorithm can miss a descendant that was
   reparented after its immediate parent already exited.

`Claude:KillProcessOnBreach` (default `true`) is the switch between the two modes
above. With it `false`, every kill path is skipped - `OnProcessStarted` still tracks
new Claude launches and `TerminateAsync` still records every currently-running Claude
executable path (so the per-executable firewall block rules stay complete), but nothing
is ever terminated and `_wasRunningBeforeKill` is never set, so `RestartIfNeededAsync`
has nothing to restart. Claude's traffic remains blocked by the network-wide
default-deny lockdown (`FirewallGuardService.ApplyLockdownAsync`) plus the application
block rules, and the Tray shows a "VPN disconnected" balloon on the healthy ->
unhealthy transition - the process simply keeps running until the VPN reconnects.

Executable paths are learned purely by inspecting live processes
(`Process.MainModule.FileName`) - never hardcoded - and persisted to
`known-process-paths.json`, pruned of any path that no longer exists on disk each time
it's read, so an application update that moves the install location is picked up
automatically and a stale path doesn't linger in firewall rules forever.
`RestartIfNeededAsync` relaunches the last-known root executable path if Claude was
running at termination time and `Claude:AutoRestart` is enabled.

## VpnClientDiscoveryService - VPN client path discovery

The same "process inspection, never a hardcoded path, persisted + pruned" pattern as
Claude's own path tracking, applied to `Vpn:VpnClientExecutables`. Refreshed every
lockdown reconciliation cycle (cheap - in-process `Process` enumeration, no
shell-out). Feeds `FirewallGuardService.ApplyLockdownAsync`'s Allow-rule set.

## StartupSelfTestService

Runs once at startup, before the crash-safe cleanup pass. Checks: the
`HNetCfg.FwPolicy2` COM object can be created and its `Rules` collection enumerated;
the DNS backup directory exists and is writable (a real probe file is written and
deleted); the Event Log source can be queried; and basic configuration sanity
(`Vpn:AdapterPatterns`, `Dns:KillSwitchDns`, `Claude:ProcessNames` are non-empty, and a
warning if `Vpn:VpnClientExecutables` is empty). Failures are logged loudly
(`LogError`) but never stop the service from starting - it is already fail-closed by
default, and a crashed kill switch protects nothing at all, so the correct response to
a broken subsystem is to log it clearly and keep running locked down, not to exit.

## Program.cs - bootstrap

Order of operations: Serilog setup (file sink always; Event Log sink wrapped in its
own try/catch, degrading to file-only logging with a warning if source creation fails
- e.g. under a restrictive Group Policy or when running non-elevated) -> single-instance
Mutex (`Global\ClaudeGuard_SingleInstance`, falling back to a session-local name
if `SeCreateGlobalPrivilege` is unavailable) - a second instance logs a fatal message
and exits immediately without touching any protection state -> DI container wiring
(all guard services as singletons, bound to their `appsettings.json` section via the
Options pattern) -> `AddWindowsService` + `AddHostedService<VpnGuardianWorker>` ->
`host.RunAsync()`.

## Data persisted to `%ProgramData%\ClaudeGuard\`

| File | Written by | Purpose |
|---|---|---|
| `dns-backup.json` | DnsGuardService | Original DNS config per locked-down adapter (GUID/alias/index + DHCP flag or static server list). |
| `ipv6-backup.json` | IPv6GuardService | Original `ms_tcpip6` binding state per locked-down adapter. |
| `firewall-backup.json` | FirewallGuardService | Original `DefaultOutboundAction` per firewall profile. |
| `known-process-paths.json` | ClaudeProcessGuardService | Every Claude/Node executable path ever observed, pruned of paths that no longer exist. |
| `known-vpn-client-paths.json` | VpnClientDiscoveryService | Same, for the configured VPN client executable names. |
| `vpn-adapter.json` | VpnAdapterSelectionStore (written by the Tray's adapter selector, read by VpnDetectionService) | Structured, multi-identifier VPN adapter selection (GUID, MAC, description, index, alias). |
| `status.json` | StatusSnapshotStore (written by VpnGuardianWorker after every evaluation) | The entire Tray<->Service IPC contract - see below. |
| `last-diagnostics.json` | Program.cs's `--diagnostics` handler | Structured `DiagnosticsReport`, written because an elevated (`Verb=runas`) launch cannot have its stdout redirected. |
| `Backups\<timestamp>\*.json` | BackupBundleService | DNS/IPv6/firewall/adapter/route snapshots, one per lockdown episode. |
| `logs\guardian-<date>.log` | Program.cs (Serilog) | Rolling daily file log, 30 day retention. |

`install.ps1` locks this directory's ACLs down to Administrators + SYSTEM only.

## CLI recovery/diagnostic modes

`ClaudeGuard.exe` accepts three flags that run a single one-shot action instead
of starting the long-running Windows Service worker (see `Program.cs`). Each builds
the same DI container the service uses (same guard service classes, same
`appsettings.json`), just without `AddHostedService<VpnGuardianWorker>()` - so no
watchdog, no event subscriptions, just the requested action, then exit:

- **`--panic-reset`** - `PanicResetService`: restores DNS, IPv6, and firewall
  (rules + profile defaults), deletes stale known-path caches, flushes the DNS cache,
  and restarts the Windows DNS Client service. Idempotent (every underlying restore is
  already a no-op when nothing was locked down) and does not require the registered
  Windows Service to be running or even installed.
- **`--diagnostics`** - `DiagnosticsService`: a read-only sweep (Permissions, Service,
  Firewall, Event Log, Configuration, Adapter Found/Up, Gateway, DNS, Internet, Public
  IP, VPN Healthy). Prints a JSON `DiagnosticsReport` to stdout AND writes it to
  `last-diagnostics.json`, because an elevated (UAC) launch cannot have its stdout
  redirected by the caller.
- **`--restore-backup <path>`** - `BackupBundleService.RestoreSnapshotAsync`: clears
  ClaudeGuard's firewall rules/profile defaults, resets DNS to DHCP, and
  re-enables IPv6 on every adapter. Route table entries captured in the snapshot are
  intentionally NOT replayed (see `IBackupBundleService` remarks - blindly rewriting
  routes risks cutting off connectivity, the opposite of what a recovery tool should do).

## Tray app (`ClaudeGuard.Tray`)

A separate WPF project/executable, referencing the service project only for its public
models and read-only store helpers (`VpnAdapterSelectionStore`, `StatusSnapshotStore`,
`AdapterPatternMatcher` via `InternalsVisibleTo`) - never for the guard services
themselves. The Tray process contains no VPN detection, DNS/firewall/IPv6 mutation, or
process-termination logic; every action is one of:

1. **Read published status** - `StatusPoller` combines `StatusSnapshotStore.Load()`
   (the service's own status.json) with `ServiceController` status to compute one of
   four `TrayState` values (`Protected`/`Connecting`/`LockdownActive`/
   `ServiceUnavailable`), which drives the tray icon (drawn programmatically -
   `TrayIconFactory` - rather than shipping `.ico` resource files) and the Status window.
2. **Launch the guardian executable as a child process** - `GuardianCliInvoker` runs
   `ClaudeGuard.exe --panic-reset` / `--diagnostics` / `--restore-backup`, either
   non-elevated (stdout captured directly) or elevated via `Verb=runas` (stdout cannot
   be redirected by Windows in that mode, so `--diagnostics`'s result is read back from
   `last-diagnostics.json` instead).
3. **Plain process/service management** with no security decision - `ClaudeProcessHelper`
   (kill + relaunch Claude from its own last-known path) and `ServiceControlHelper`
   (`sc.exe start/stop`, elevated).

The Tray itself is **not** elevated by default (no `requireAdministrator` manifest) -
a tray icon that UAC-prompts at every logon is poor UX. Only the specific actions that
need elevation trigger a UAC prompt for that one action.

**Adapter selector** (`AdapterSelectorWindow` + `AdapterEnumerationService` +
`AdapterAutoDetector`): enumerates every adapter via `NetworkInterface` (matching what
`VpnDetectionService` itself sees) plus WMI `Win32_NetworkAdapter` (correlated by MAC
address) for manufacturer/driver fields .NET doesn't expose. Auto-detection is a fixed
vendor-keyword list matched via the same `AdapterPatternMatcher` the service's legacy
pattern-matching uses - a UI hint only, never fed into the service's own health checks.
Selecting an adapter writes a `VpnAdapterSelection` (GUID, MAC, description, index,
alias) via `VpnAdapterSelectionStore`, which `VpnDetectionService.FindVpnAdapter()`
resolves via `VpnAdapterResolver` in preference to `Vpn:AdapterPatterns`, falling back
through GUID -> MAC -> description -> index -> last-known-alias.

## Configuration -> code map

| `appsettings.json` section | Options class | Consumed by |
|---|---|---|
| `Vpn` | `VpnOptions` | `VpnDetectionService`, `PublicIpValidator`, `VpnClientDiscoveryService`, `VpnGuardianWorker` (watchdog interval, debounce) |
| `Claude` | `ClaudeOptions` | `ClaudeProcessGuardService` |
| `Dns` | `DnsGuardOptions` | `DnsGuardService` |
| `Firewall` | `FirewallOptions` | `FirewallGuardService` |
| `IPv6` | `IPv6Options` | `IPv6GuardService` |

All options are bound via `IOptionsMonitor<T>` but read once into a plain field at
service construction (`.CurrentValue`) - config changes require a service restart to
take effect (`Restart-Service ClaudeGuard`), not hot-reload.
