# Changelog

All notable changes to this project are documented in this file.

The format loosely follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project uses [Semantic Versioning](https://semver.org/).

## [0.3.3-beta] - 2026-12-27

Fixes only, no new features. Found in the first real install of 0.3.2-beta (Windows
10.0.26300, v2rayN with sing-box TUN).

### Fixed

- **The tray icon was easy to miss.** It was a plain colored dot drawn at 16 px.
  - It is now ClaudeGuard's shield, filled with the state's color.
  - Each state also has its own glyph, so states differ in shape, not only color: check
    (protected), three dots (checking), bar (blocked), "!" (fault), pause (observe mode, not
    protected), cross (service not running).
  - It is drawn at the system's tray size (16 to 32 px depending on display scaling), with a
    dark outline that shows on light and dark taskbars.
  - The first time it runs for a Windows user, a notification says ClaudeGuard is running
    and that on Windows 11 the icon may be under the ^ arrow. It is not repeated at logon.
  - The status window shows the icon and where to find it.
- **Tray app.** It never appeared for a normal (non-elevated) user and left no log.
  - Cause: its first step created the log folder under `%ProgramData%\ClaudeGuard`, which is
    administrators-only, before any error handling, so it exited silently.
  - It now logs to `%LOCALAPPDATA%\ClaudeGuard\logs` when it cannot write there.
  - Any start-up failure is shown in a dialog and written to
    `%LOCALAPPDATA%\ClaudeGuard\tray-startup-error.txt`.
- **Tray app opened by hand.** Opened from the Start menu, the desktop or the installer, it
  now shows its status window; on Windows 11 the icon itself may be hidden under the ^ arrow.
  - Only one tray runs per user: starting it again shows the running tray's window.
  - The logon autostart starts it quietly (`--background`).
- **ClaudeGuard.exe started by hand.** Double-clicked, it ran a second backend next to the
  service. That backend removed the service's permits and fought it over the status file.
  - Outside the service manager it now explains that it is the background service, opens the
    tray (when not elevated) and exits (code 2) without changing anything.
  - `--console` runs the backend for development and is still subject to the single-instance
    guard.
- **Single-instance guard.**
  - The mutex is now held for the life of the process. Before, it was a local that the GC
    could collect, which freed the name hours after the service started.
  - "Access denied" on the mutex (it belongs to the service, which runs as SYSTEM) now
    counts as another instance, instead of falling back to a per-session mutex.
- **Windows shutdown.** At shutdown, stopping the WMI process-start watch could fail with
  RPC_S_SERVER_UNAVAILABLE (0x800706BA). The service then ended as "failed" instead of
  stopping cleanly; that error is now ignored.
- **Installer.**
  - "Launch ClaudeGuard now" is ticked by default and runs as the signed-in user.
  - Setup warns before installing when the .NET 10 Desktop Runtime (needed by the tray, not by
    the service) is missing.
- **State folder permissions.**
  - Installing again, or upgrading, now resets the permissions of `%ProgramData%\ClaudeGuard`
    to SYSTEM + Administrators only.
  - Before, an entry added later stayed. Explorer's "Continue" button adds one: it gives the
    signed-in user access, as seen in the field logs.
- **Log commands in the README** now use the real file names (`guardian-yyyyMMdd.log`).

## [0.3.2-beta] - 2026-12-26

### Added (v0.3.2: first-use data in one session, D-061 and D-062)

- First-use timeline `timeline.jsonl`: bounded, every string redacted. It holds
  decisions (including what observe mode would do), their triggers, service start and stop
  with Windows build and Claude versions, heartbeats, control changes (without user names)
  and step marks.
- Claude connection counts: the protected apps' own connections, classified by their local
  end (verified path, proxy port, other interface), read from the system connection table.
  This is the ground truth that decisions are checked against. Remote addresses are never
  stored. A connection outside the verified path while permitting is recorded as a suspect.
- `--observe mark <text>`, a `mark` control op (any user, no effect on protection) and a
  tray submenu with the first-use guide's steps.
- The feedback report gains the timeline and its summary, version facts and the service
  log's warnings and heartbeat summary. The tray makes the report elevated when allowed.
- First-use guide rewritten to collect everything in one round: 8 h observe with marked
  steps O1-O12, then a day of protection with P1-P5, then one report.

- Incidents (D-062): each change from working to not working is recorded with the
  situation, the likely trigger and the category (protection, fault, user, policy). It
  records ClaudeGuard's actions, the time to recovery and the situation after, and marks a
  relapse within two minutes. Connections off the verified path while permitting are an
  incident of their own. The report summary lists every incident, with Claude's
  connections during and after it, and gives totals per kind.
- Objective facts snapshot in the timeline (on change, at least every 30 min): proxy
  clients and cores, interfaces, WFP enforcement, DNS exposure, Claude processes,
  settings, footprint. Also startup readiness, engine messages, filter-change triggers,
  and warnings and errors (through a Serilog sink). The timeline bound is now 2 x 4 MB.

### Fixed (v0.3.2)

- In observe mode the service log did not record changes of what ClaudeGuard would do (the
  log's change key ignored them). It now logs each change.

## [0.3.1-beta] - 2026-12-25

### Added (v0.3.1: first real use)

- Observe mode: `ClaudeGuard.exe --observe start [hours] | stop | status`, and the tray menu.
  - **What it does.** For 1 to 24 hours (default 2) the protected apps are not blocked.
  - **What it reports.** The service reports what it would have permitted or blocked. The new
    state `Observing` is never reported as protected, and the tray icon is orange.
  - **Who can start or end it.** Only an elevated administrator can start it, after a risk notice
    and an explicit "yes", and the start is audited. Anyone can end it.
  - **How it stops.** It ends by itself, an emergency block wins over it, and a stopped service
    removes its dynamic permit.
  - **The file.** The state file is admin-only, and an untrusted file means protected.
- Diagnostics report: `ClaudeGuard.exe --feedback-report [--out FILE]`, and the tray menu. Fields are
  whitelisted. Full paths, IP addresses, user names, controller endpoints and network values are
  removed. The tray writes it to a file and opens it, so it can be read before sharing.
- First-use guide: `docs/first-use.md` and `docs/first-use.zh-CN.md`. It covers observing,
  then protecting, then reporting, with expected results for each step.
- Lifecycle CI: observe mode on the real service.
  - It needs an explicit yes.
  - The state is `Observing` with a "would permit" decision.
  - The blocks stay installed, and a port that Strict would block is reachable.
  - The file is owned by Administrators.
  - The emergency block wins, and observing resumes after the release.
  - The diagnostics report is redacted.
  - Stop restores protection.

- Release workflow: a new version reaching `main` is published automatically. The release
  creates the tag `v<version>`, after the same checks: unit tests and CI success on that
  commit. Pushing a version tag by hand still works.

### Fixed (v0.3.1)

- Control pipe: an elevated administrator was never recognised under the real service.
  Under LocalSystem, `RunAsClient` failed with FileNotFoundException, and the admin ops
  (rule-check, rule-check-retry, observe) were refused. They had only been verified with an
  in-process server. The tray was not affected, because it changes settings through the
  elevated CLI. The caller's token is now the only thing opened while impersonating, and a
  refusal says how the caller was identified.
- Settings file: the ACL is set before the file is moved into place. Before, the service
  could read it in between, reject it, and ignore the change until the next write.

- Lifecycle CI found the runner's subnet with `Get-NetIPConfiguration`, which threw on one
  runner. It now uses the default route.

## 0.3.0-beta (2026-12-25, not released on its own: released as part of 0.3.1-beta)

ClaudeGuard is forked from ClaudeVpnGuardian 1.0.1 (`41d10b0`). The version line restarts
at 0.1.0; entries below this one are the upstream project's history.

### Fixed (v0.3)

- Tray: the "path lost" notice said all network traffic was blocked. Only protected apps
  are. The status-file fallback showed an inherited "VPN / Claude: Not running" line with
  no basis; it now shows the service's reason, marked as not live.

- Rule check, Block mode: a controller that did not answer was read as a core restart and
  released the block, and a retry released it while the check was failing. The block is now
  released only on positive evidence (the latched core process is gone, or a check that ran
  shows changed rules or follows the retry); unknown keeps it.
- Tray actions now say what they do and do only that (v4 UI audit):
  - "Close Claude & Disable Protection" never closed Claude and showed two UAC prompts. It
    is now "Turn protection off (Claude keeps running)", with one prompt; a declined prompt
    is reported as "nothing changed".
  - "Restart Claude" ended every process named claude (including Claude Code CLI sessions)
    with their process trees, then could not relaunch (its path file is no longer
    written). It now touches Claude Desktop only, by install folder, never trees; it asks
    before forcing; and it starts Desktop only from a known legacy launcher.
  - "Enable Protection & Launch Claude" restarted (killed) a running Claude. It now waits
    for the service's live report of a verified path with every protected app blocked, and
    starts Claude Desktop only if it is not running.
  - Emergency Restore / Panic Reset describe what `--panic-reset` really does.
  - The status window shows the service's WFP facts and notes instead of inherited
    VPN/DNS/IPv6/IP fields; the status-file fallback reads the WFP status document.

### Removed (v0.3, D-054)

- Tray: the inherited VPN adapter, configuration, security policy and diagnostics windows.
  - They drove the inherited backend, which is off.
  - The configuration window offered to end Claude on a breach; the diagnostics window
    queried the public IP from outside.
  - The inherited backups window stays, shown only when backups exist.

### Added (v0.3)

- Release workflow. A version tag on `main` publishes `ClaudeGuardSetup-<version>.exe` and `SHA256SUMS.txt` as a GitHub Release; versions with a suffix are published as pre-releases.
  - It publishes only when the tag matches the version, the commit is on `main`, the unit tests pass and CI succeeded for that commit.
  - The installer now takes its version from `Directory.Build.props`.

- The heartbeat interval can be changed in the settings window and with `--settings set heartbeat=off|MINUTES|default`. With this, every v0.3 setting can be changed in the UI.
- The version is now 0.3.0-beta. The README lists what is verified (CI) and what is not yet (VM stage).

- `--privacy-check` (and the settings window) also reports two facts about this computer, read-only:
  - known third-party usage tools (`ccusage`, Claude Code Usage Monitor): found only, never run or read;
  - Windows location consent: ClaudeGuard neither changes nor fakes it.

- Approved networks, local step (WP-F): `local-networks` and `tun-networks` (CIDR), in the settings window and in `--settings`.
  - They only remove permits.
  - Addresses are compared on this computer, never logged, with no external request.
  - They cannot prove the public exit.

- Emergency block and exit (tray, `--control hold|release`, `--emergency-exit [--force]`).
  - Block first: nothing is closed before the service confirms the hold with no permit.
  - Only the protected Claude executables are closed, by full path, with a graceful close first.
  - A forced end needs a separate confirmation, and process trees are never ended.
  - The hold survives a service restart until released.

- Settings window in the tray and `--settings show|set`. They cover the network form,
  approved clients, rule check, inbound blocking and the user-specified core.
  - One UAC prompt applies only what changed.
  - Every value is checked before anything is written.
  - Changes that can cut Claude off, or that make ClaudeGuard read something new, show a
    notice first.
  - The service applies changes live, including inbound filters, and reports the settings
    in force in its status (`settings`).
  - The tray offers the first network-form choice once.

- `--privacy-check`: a read-only report of Claude Code's documented telemetry switches.
  It shows where each one is set: environment or user `settings.json`. It reads names
  only, never values and no other key. It changes nothing.

- Read-only DNS check (D-025). It reports whether the names Claude looks up can reach DNS
  servers outside the verified path through the Windows DNS Client: no other DNS servers,
  the TUN core blocks DNS outside the TUN (Mihomo `strict-route` with `dns-hijack`, read
  from `/configs`), or names may leak. It adds no requests, changes nothing, and is shown in
  the status (`dns`) and its notes. The compat CI checks the `/configs` fields on every
  Mihomo version.

- User-specified core (`Protection:Path:CustomCore`): one Mihomo or sing-box core outside
  Clash Verge Rev and v2rayN, such as another Mihomo GUI or an older FlClash. It is
  identified by its exact executable path and its controller (a named pipe, or a loopback
  port that the core owns), and it gets the same positive-evidence checks. A controller
  that needs a secret, a LAN address or a URL is refused. `--observe-proxy` now prints the
  decision under the current settings and can try a custom core from the command line.
  The compat CI checks it against every Mihomo and sing-box version in the matrix, both
  permitted and refused.
- The controller's "needs a secret" answer (HTTP 401) is reported as such instead of as a
  generic error.

- Wake from sleep: the service re-checks at once instead of waiting for the first network
  event or the evidence timer. Suspend and wake are logged, and wakes are counted in the
  heartbeat, so `--log-summary` tells a sleep from a stalled service. The CI lifecycle test
  checks that the registration works.
- `blockCause` in the status (and the tray's wording): no verified path, path not allowed
  by the network policy, DIRECT routing, rule check, settling, or fault.

- Approved network form (`Protection:Path:Require` = Any | Tun | LocalProxy, and
  `Protection:Path:Clients`). It separates what the user approves from what was observed:
  with `Tun`, a TUN that is off means no network, never a fall-back to the system-proxy
  port; with `Clients`, other running proxy clients are reported but never used. Invalid
  values permit nothing. The default (`Any`, all clients) is unchanged.

- Long-run log: the service log records changes only (an unchanged state used to be
  logged, and sent to the Event Log, about once a minute). It adds a resource heartbeat
  every `Protection:HeartbeatMinutes` (15). Files roll daily or at 2 MB, with at most 31
  kept, and the Event Log gets warnings only. `--log-summary` turns the heartbeats into CPU
  share, growth slopes and restart/sleep gaps. The soak test checks the heartbeats and
  records the log size and Event Log entries.

- Optional inbound blocking (`Protection:BlockInbound`, off by default): persistent Block
  at ALE_AUTH_RECV_ACCEPT (IPv4/IPv6) per protected app plus a persistent loopback-only
  Permit; reported per app in `--status` (`inboundBlocked`), repaired like the outbound
  Block, removed when the option is turned off.
- Lower memory: the installer and `install.ps1` give the service a 4 MB gen0 GC budget
  (`DOTNET_GCgen0size=400000` in the service's registry environment). The default budget
  follows the CPU cache size: in CI the service grew from ~18 MB to 31 MB on one runner type
  and to ~96 MB on another, while the live managed heap stayed under 2 MB; with the budget
  it stays ~19 MB. `--status`/status file report the runtime footprint (`runtime` block).
- Optional rule-level DIRECT check (`Protection:Path:RuleCheck`: `Off` by default, `Warn`,
  `Block`), turned on with `ClaudeGuard.exe --rule-check warn|block`. The command shows
  what it reads and its limits and needs `YES`; the choice is kept in an admin-only
  `user-settings.json` that survives upgrades. It reads the core's `/connections` through
  the already verified controller and looks only at protected apps' connections
  (whitelisted fields, counts only). Block mode withholds the permit until the rules
  change, the core restarts or `--rule-check retry`. `--check-rules` runs it once for
  diagnostics. Compatibility CI (`compat.yml`) covers Mihomo v1.16.0 to the latest release
  and sing-box v1.8.0 to the latest release, with process lookup on and off.
- Cheaper verification: the process list comes from a Toolhelp snapshot instead of
  `Process.GetProcesses`, file versions are cached per running core, and adapters come
  from one `GetAdaptersAddresses` call. `--measure-alloc` reports bytes and CPU per stage.
  Per verification (latest Mihomo, CI runner): about 295 KB and 20 ms of CPU before,
  about 55 KB and 5.5 ms after.
- Authenticated control pipe (`Protection:ControlPipe`, on by default): live status and an
  early re-check for local users (`--control status|recheck`), and rule-check changes for
  elevated administrators only, decided from the caller's token. The NETWORK group is
  denied, the name is protected against squatting (first-instance flag, one instance
  always listening), the client checks that the server is the service by its SCM process
  ID, and requests are bounded and audited. CI covers a standard user, a squatter, an
  untrusted server, oversized requests and the real service.
- Tray: status from the authenticated control pipe (every 5 s; `status.json` only when no
  pipe answers, never when the pipe is not served by the service), a Fault state (unknown
  states are never shown as protected), Check now, and a Rule check switch that shows the
  same risk notice and changes the setting through the UAC-elevated CLI; inherited
  windows grouped under "Inherited tools".
- Soak workflow (`soak.yml`): shipped configuration with a real Mihomo TUN, 30 min idle
  and 60 min with a fault every minute, for evidence TTL 5 s and 2 s.

### Changed

- Defaults after the v0.2 comparison experiment: Claude discovery is on
  (`Protection:Discovery:Enabled = true`) and path evidence comes from the proxy-client
  adapters (`Protection:Path:Source = "Adapters"`); `EvidenceTtlSeconds` stays 5. Set
  `"Source": "Configured"` to use the TUN alias / proxy port lists instead. Results are
  summarised in the README.
- CI service lifecycle: the scripted checks set `Source = "Configured"` explicitly, and a
  new last step reinstalls with the shipped `appsettings.json` and measures idle overhead
  with these defaults.

### Added

- `ClaudeGuard.Wfp`: per-application WFP enforcement (persistent block, permits in a
  dynamic session, queried state, self-repair), event-driven filter integrity watcher,
  and the local connections (loopback) policy with Balanced and Strict modes
  ([docs/loopback-policy.md](docs/loopback-policy.md), including its known limitations).
  Strict is the default; Balanced is an explicit compatibility mode.
- Service: the WFP backend is the default (`Protection:Backend = Wfp`): lock first,
  permit only a verified path after a stability window, revoke on evidence change,
  generations against stale results, `Fault` whenever the queried lock is incomplete
  ([docs/service-design.md](docs/service-design.md)). CLI `--status` and `--uninstall-wfp`.
- CI: real service lifecycle on Windows (start, proxy-core exit, crash and SCM restart,
  stop, uninstall), idle overhead, interface permit on the runner's NIC, leftover checks.
- CI: installer (Inno Setup) install, upgrade and uninstall, and `install.ps1` /
  `uninstall.ps1 -Purge`, with checks that nothing is left behind.
- `tools/vm-kit` (test VM only, requires `-ConfirmTestVm`): measurement kit for the DNS leak scope and Claude's listening sockets
  (run by hand in a test VM; whitelisted names only, addresses reduced to their class).
- Host-Safe diagnostics, `--diagnose [--out file]`: a read-only report (adapters, default
  route, DNS server and address classes, IPv4 forwarding, NRPT rule count, proxy clients,
  Claude installs and listeners, ClaudeGuard's own WFP state when elevated) meant to be
  safe on an everyday computer. CI proves on every run, as Administrator and as a
  standard user, that it changes no setting, flushes no cache, writes no log, opens no
  connection and starts no process. `--diagnose` and `--observe-proxy` now run before the
  service logger is set up (previously every CLI mode created the log directory).
- v0.2 preview, read-only: `--observe-proxy` reports what Clash Verge Rev / Mihomo and
  v2rayN actually run (cores and versions, TUN combination, TUN adapter state, whitelisted
  v2rayN settings) and what remains unknown.
- v0.2 adapters, step 2: local controllers, read-only (Mihomo named pipe checked against
  the core's process id; sing-box Clash API on the exact v2rayN port, owned by the core):
  mode, TUN switch and device, proxy ports, and where a global selection ends. Opt-in
  `Protection:Path:Source = "Adapters"` turns this into permits on positive evidence only
  (mode `direct` or a DIRECT global selection never permits; Xray's own TUN never
  permits); evidence expires after `EvidenceTtlSeconds` and is re-verified, so a mode
  switch revokes without a system event. Evidence carries what was checked
  (`EvidenceCheck`) instead of a numeric confidence. CI: named-pipe ownership tests and an
  end-to-end test with a stand-in `verge-mihomo.exe` against the real WFP enforcement.
- v0.2 Claude identity (opt-in `Protection:Discovery:Enabled`): native Claude Desktop
  (MSIX by package folder, older installer by location) and Claude Code (native
  installer, its update backups and kept versions, WinGet, Desktop's own copy by
  Anthropic signature; IDE extensions only with `IncludeIdeExtensions`) for every user
  profile. Install folders are watched so new executables are blocked before their first
  start; path Blocks survive in-place updates and are deleted only 10 minutes after the
  file is gone; an Anthropic-signed `claude.exe` started elsewhere is registered at
  process start (window stated). npm installs (node.exe) are reported, never protected.
  `--discover-claude` (read-only). CI: end-to-end tests with a stand-in `claude.exe`
  against the real BFE, folder notifications and process-start events.

- v0.2 native events: re-verification follows Windows' own interface, route and address
  notifications (route-only changes were invisible to .NET's `NetworkChange`), the start of
  a proxy client or core process (a core restart in system-proxy mode has no network
  event), and, with adapter evidence, a controller that answers but refuses is asked again
  every TTL, so Claude gets its path back within one TTL after switching from mode direct
  back to rule.
- `--status` lists why each app is protected (`sources`: configured, the discovery rule
  and its identity evidence, or the grace period of an executable whose file is gone), as
  the service recorded it in its journal.
- `scripts/experiment`: the comparison experiment (private plan 11) on disposable Windows
  runners: real Mihomo / sing-box cores, TUN alone, Windows Firewall, and ClaudeGuard
  variants, twelve failure scenarios, WFP audit events cross-checked with pktmon. The test
  probe gains `burst` and `relay` modes.

### Changed (v0.1 service)

- The inherited kill switch (DNS / IPv6 / firewall defaults / killing Claude) runs only
  with `Protection:Backend = Legacy`.
- `--panic-reset` / `--disable-protection` / uninstall remove only ClaudeGuard's WFP
  objects and restore legacy changes only from backup files; they no longer reset DNS
  to DHCP or re-enable IPv6 on every adapter, and never close Claude. The installer
  stops the service before removing its objects.

### Changed

- Renamed the project to **ClaudeGuard**: solution, projects, assemblies (`ClaudeGuard.exe`,
  `ClaudeGuard.Tray.exe`), namespaces, Windows service name, `%ProgramData%\ClaudeGuard`
  state directory, event log source, mutex and firewall rule prefixes. `install.ps1`
  refuses to install while the upstream `ClaudeVpnGuardian` service is still present.
- Migrated from .NET 8 (out of support since 2026-11-10) to **.NET 10 LTS**; Microsoft
  packages moved to 10.0.16, Serilog packages to their current releases.
- Added `global.json` (SDK pin), `Directory.Build.props` (shared settings, NuGet audit,
  Windows targeting so the code also compiles on Linux) and `Directory.Packages.props`
  (central package versions). Dropped the redundant `Microsoft.CSharp` reference.
- Tests moved to xUnit v3 on Microsoft.Testing.Platform. Service tests no longer reference
  the WPF tray, so they run on any OS; tray tests moved to `tests/ClaudeGuard.Tray.Tests`.
- Added CI (`.github/workflows/ci.yml`): Linux unit tests; Windows build with warnings as
  errors, all tests and a vulnerable-package scan.

### Removed

- **Time-zone forcing** (`TimeZoneGuardService`, `CountryTimeZoneMapper`, its options,
  status fields and tray UI). It changed the system time zone to match the VPN exit
  country, i.e. it altered a location signal, which is outside ClaudeGuard's scope.
  Machines that used it upstream should restore their time zone with upstream's
  uninstall before installing ClaudeGuard.

### Known issues (inherited design, being replaced in v0.1)

The protection logic is still upstream's. A code audit found, among others:

- Startup restores DNS/IPv6/firewall to normal *before* re-locking; a healthy result removes
  every restriction; evaluation errors are only logged.
- Lockdown state is saved as "locked" before the firewall change is applied, and a failed
  change is not retried; the status shown in the tray is derived from the health result,
  not from the actual system state.
- The lockdown is machine-wide (firewall default outbound action, DNS on every adapter,
  IPv6 bindings) instead of being limited to Claude, and existing firewall allow rules can
  bypass it.
- The process guard matches `claude.exe` (the CLI) as the Desktop root process and kills
  its whole process tree (including builds or git commands it is running); after
  recovery the service relaunches Claude from Session 0 as SYSTEM.
- The IPv6 leak check reports "no leak" when it cannot enumerate adapters; the DNS probe
  accepts SERVFAIL/REFUSED answers as working DNS; one default GeoIP provider is plain HTTP.
- Every 10 seconds the service makes outbound probe connections and writes a log line and
  a status file; every firewall/DNS/IPv6 change starts a PowerShell process.

## [1.0.1] - 2026-07-27

Bug-fix follow-up, found from real-world logs shortly after the 1.0.0 install.

### Fixed

- **Firewall rules silently failing to create.** Every VPN-client allow rule and
  Claude/Node application-block rule embedded its full executable path directly into
  the Windows Firewall rule Name/DisplayName, separated by `|`. Windows Firewall
  rejects `|` in rule names ("The name contains invalid characters, or is an invalid
  length" from PowerShell; the equivalent COM `ArgumentException` from the
  application-block path) - so those rules never actually got created, on every single
  reconcile cycle, while flooding the log with the same error every ~10-40 seconds.
  Paths are now sanitized (`FirewallGuardService.SanitizeForRuleName`) before being
  embedded in a rule name; nothing ever parses a path back out of a name, so this is a
  pure bug fix with no behavior change beyond "the rule now actually gets created."
- **VPN reported unhealthy indefinitely even with a fully working tunnel**, keeping
  Claude permanently blocked. The public-IP/country check's only configured providers
  (`ipapi.co`, `ip-api.com`) were failing on every attempt in a real deployment -
  `ipapi.co` returning 403/429 (rate-limited) and `ip-api.com` (HTTP-only on its free
  tier) timing out with no response - and "every GeoIP provider unreachable" correctly
  fails closed by design, but that meant a transient/environmental third-party API
  problem was indistinguishable from an actual blocked-country VPN exit. Added
  `ipwho.is` (HTTPS, no published rate limit for reasonable use) as the first-tried
  provider, increased the result cache from 30s to 60s to reduce call pressure, and
  stopped retrying a provider that returns 429/403 (that retry was wasted time - move
  to the next provider immediately instead).
- Added `cowork-svc` to the default tracked child-process list alongside `node`, so
  Claude Code's coworking/session helper process gets the same kill/auto-restart
  protection as any other Claude-spawned child process.
- The Tray app's adapter selector could appear to show no adapters (or hang
  indefinitely) if the WMI query used to enrich manufacturer/driver info was slow or
  unresponsive, with no timeout and no error surfaced to the user. Enumeration now runs
  off the UI thread with a bounded timeout (WMI query: 5s; overall: 15s) and reports a
  clear error/timeout message instead of leaving a blank list.

## [1.0.0] - 2026-07-27

Initial public release.

### Added

- **ClaudeVpnGuardian** Windows Service (.NET 8): fail-closed VPN kill switch for
  Claude Desktop / Claude Code.
  - 8-point VPN health check (adapter presence, up/IPv4/gateway, real default route,
    internet connectivity, multi-provider public IP/country check, DNS resolution
    through the VPN's own resolver).
  - Network-wide default-deny firewall lockdown (`DefaultOutboundAction=Block` on all
    profiles) with narrow, explicit allow-listing for the VPN client executable(s) and
    the VPN adapter itself, plus a defense-in-depth per-application block layer for
    Claude/Node.
  - DNS kill switch (redirect to loopback) and IPv6 binding disable on all non-VPN
    adapters, with backup/restore and multi-identifier (GUID/MAC/description/index/
    alias) adapter re-resolution across renames.
  - Explicit process-tree tracking and termination for Claude and its child Node
    processes (never affects unrelated processes), with auto-restart once the VPN is
    healthy again.
  - Event-driven architecture (`NetworkChange` events, WMI process-start trace) plus a
    lightweight periodic safety watchdog as a backstop for silent VPN tunnel failures.
  - Crash-safe startup (stale-state cleanup before re-engaging lockdown), startup
    self-test, single-instance guard.
  - Recovery CLI modes independent of the running service: `--panic-reset`,
    `--diagnostics`, `--restore-backup <path>`.
- **ClaudeVpnGuardian.Tray**: WPF management console (no protection logic of its own -
  reads the service's published status, launches the guardian executable for
  recovery/diagnostic actions, and performs plain process/service management).
  - Tray icon reflecting Protected / Connecting / Lockdown active / Service
    unavailable, with live status, logs, configuration, VPN adapter selector (with
    vendor auto-detection and rich per-adapter inspection), backup browser, Emergency
    Restore / Panic Reset, and diagnostics report windows.
- `install.ps1` / `uninstall.ps1` for a scripted install, and a one-click Inno Setup
  installer/uninstaller (see `installer/`) that publishes the Release build, registers
  the service (Automatic start, configured failure recovery), installs the Tray app,
  creates Start Menu/Desktop shortcuts, and launches the Tray app - no manual
  PowerShell required.
- `ARCHITECTURE.md` and `SECURITY.md` documenting every subsystem, the threat model,
  known limitations, and recovery procedures.
- Unit test suite (`tests/ClaudeVpnGuardian.Tests`) covering the pure-logic pieces
  (adapter pattern matching, PowerShell-escaping helpers, health-result DTOs,
  safe-by-default configuration values).
