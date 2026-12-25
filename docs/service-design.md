# Service design (v0.1, WFP backend)

Status: v0.3.0-beta (development; CI-verified, not yet on a real desktop). Code: `src/ClaudeGuard/Protection/`, `src/ClaudeGuard.Wfp/`.

## Objects in WFP

All under ClaudeGuard's own provider `5bc8688b-6840-4e71-99a6-8af204c23dcd` and sublayer
`15b0bf96-e4fa-43fb-8983-787c4a88bcb0`, layers `ALE_AUTH_CONNECT_V4/V6`:

| Object | Session | Weight | Lifetime |
|---|---|---|---|
| Block, one per protected app and IP version | static, persistent, hard (CLEAR_ACTION_RIGHT) | 0 | until uninstall; survives stop, crash, reboot |
| Proxy-path permit (interface: local + next-hop interface = TUN LUID; or loopback proxy port) | dynamic | 10 | until revoked or the service process ends |
| Local-service permits (loopback policy, see [loopback-policy.md](loopback-policy.md)) | dynamic | 10 | same |

Nothing else is created. No DNS, IPv6, firewall-profile, route or other product's setting
is changed; no process is killed.

## State machine

```
Starting --EnsureLocked ok--> Blocked --evidence stable for StabilityWindowMs and lock intact--> PathPermitted
   |                            ^   |                                                               |
   |                            |   +-- no evidence / evidence changed -----------------------------+ (revoke at once)
   +--lock incomplete--> Fault <+-- grant/revoke failed (all permits revoked) / lock not intact ----+
```

- **Lock first.** `EnsureLocked` runs before any verification, synchronously in
  `ExecuteAsync`, so the blocks exist before the SCM sees the service as running.
- **Generations.** Every re-evaluation takes a new generation. A result is applied only if
  no newer evaluation started meanwhile, so a slow, stale verification can never grant.
- **No churn.** Unchanged evidence (same fingerprint: interface LUIDs; port owners with
  process start times) keeps the existing permit, so connections are not cut needlessly.
- **Fault is never "protected".** The published state is forced to `Fault` whenever the
  queried WFP state does not show every protected app blocked.

## Events (no polling for the main path)

| Trigger | Action |
|---|---|
| Native IP Helper notifications: interface, route and unicast address changes, IPv4 and IPv6 (`NotifyIpInterfaceChange`, `NotifyRouteChange2`, `NotifyUnicastIpAddressChange`; debounced 500 ms). Fallback if unavailable: .NET `NetworkChange` (address changes only) | re-verify |
| Exit of a process the evidence depends on (proxy core owning the port) | re-verify (exit wait handle) |
| Start of a proxy client or core process (`Win32_ProcessStartTrace`, filtered by WMI to the fixed names the adapters read; pid and name only) | re-verify after 1 s and after 4 s |
| Adapter evidence expiry (`EvidenceTtlSeconds`): while a permit depends on it, and while a controller answers but refuses (mode direct, TUN off) | re-verify |
| WFP filter added/deleted under our provider (`FwpmFilterSubscribeChanges0`, debounced 200 ms) | re-ensure lock, re-query |
| Wake from sleep or hibernation (`PowerRegisterSuspendResumeNotification`, callback; one event per wake) | rescan apps, re-ensure lock, re-verify at once; suspend and wake are logged and counted (`resumes` in the heartbeat) |
| Watchdog, `WatchdogSeconds` (default 60 s) | re-ensure lock, re-verify |
| Loopback policy | see [loopback-policy.md](loopback-policy.md); default Strict with nothing allowed does no periodic work |

A restarted core is noticed by its process start (and, in TUN mode, by its adapter's
interface notification), not only by the watchdog. Switching a client back from mode
direct is a controller change without a network event; it is noticed within one evidence
TTL.

### Why protected apps are blocked (`blockCause`)

The status reports one stable code next to the state, so the tray can say what to fix
instead of a generic "blocked". Verifiers record why they did not use a path
(`PathEvidence.Withheld`); the code is derived from the state and that record:

| Code | Meaning |
|---|---|
| `""` | a verified path is permitted |
| `settling` | a path is verified; the permit waits for the stability window |
| `rule-check` | the optional rule check blocked the client |
| `direct-routing` | the core routes DIRECT (mode direct or a global DIRECT selection) |
| `not-approved` | a path was verified, but `Protection:Path:Require` or `Clients` does not allow it |
| `no-verified-path` | nothing could be verified (no client, controller silent, TUN down, port not owned by the core) |
| `fault` / `starting` | the lock could not be verified / first check not done |

The order matters when several apply: a rule-check block is reported before DIRECT
routing, which is reported before a policy refusal.

## Files (`%ProgramData%\ClaudeGuard`)

- `protection-status.json`: state, reason, generation, evidence description, queried
  enforcement (per app: v4/v6 blocked), problems. Field whitelist only: no connection data,
  proxy configuration or credentials (the optional rule check adds counts only).
- `user-settings.json`: choices made through ClaudeGuard itself (`--rule-check`), kept
  across upgrades; read only if just SYSTEM/Administrators can change it.
- `rule-check-retry`: marker whose time releases a rule-check block (`--rule-check retry`).
- `journal.json`: apps blocked at the last start, so an app removed from the configuration
  is unblocked at the next start; last start / clean stop times.
- `status.json`: compatibility snapshot for the inherited tray windows. The v0.3 tray reads
  the control pipe, or `protection-status.json` when no pipe answers.
- `logs\guardian-YYYYMMDD.log`: the service log (below).

## Service log (long runs)

- **What is written.** The start line gives the version, Windows build, logical CPUs and
  the effective settings (TTL, rule check, loopback mode, inbound blocking). After that the
  log records changes of state, path set, reason or problems, but not changing notes such as
  connection counts; app registrations; control-pipe changes; warnings; and the stop.
- **Heartbeat.** Every `Protection:HeartbeatMinutes` (default 15; 0 = off), and once at
  stop, one `Heartbeat v=1` line records the service's uptime, state, generation, the
  counters (checks, state changes, faults), CPU time, private bytes, working set, handles,
  threads, GC heap and committed memory, allocated bytes, GC counts and the log folder size.
  It holds numbers and the state name only.
- **Bounds.** A new file each day or at 2 MB, at most 31 files (62 MB worst case; a normal
  day is a few KB). The file is not buffered, so the lines before a crash are kept. The
  Windows Event Log receives warnings and errors only.
- **Reading it back.** `ClaudeGuard.exe --log-summary [folder]` is read-only. It reports
  the span, service restarts and gaps (sleep, or service not running), CPU as a share of
  one core, the allocation rate, check and fault counts, and first/max/last/slope per hour
  for memory, handles, threads, GC and log size. A slope near 0 over many hours means no
  growth.
- **Privacy.** The log holds no proxy configuration, credentials, hosts or connection
  contents. Paths of the protected Claude executables appear at registration; they include
  the Windows user folder name.

## Control pipe (`Protection:ControlPipe`, default on)

`\\.\pipe\ClaudeGuard.Control.v1`, served by the service (`Control/ControlServer.cs`).

- **Access list.** Deny NETWORK. SYSTEM and Administrators have full control. Authenticated
  users get read/write but not the right to create instances.
- **Instances.** The first instance is created with `FILE_FLAG_FIRST_PIPE_INSTANCE`; if the
  name is held, the server does not start and a status note says so. Up to 4 instances,
  and one always listens, so the name never becomes free while the service runs. At most
  3 requests are handled at a time.
- **Exchange.** One UTF-8 JSON line each way, request at most 4 KB, 2 s in total. The
  server closes the handle rather than calling `DisconnectNamedPipe`, which would discard
  unread data.
- **Caller.** Its PID comes from `GetNamedPipeClientProcessId`. `RunAsClient` gives the
  token: the client connects at identification level, so the server can query the token
  but not use it. Administrator means the token is in BUILTIN\Administrators;
  `CheckTokenMembership` is false for a UAC-filtered token. A caller that cannot be
  identified counts as not an administrator.
- **Operations.**
  - `status`: the same whitelisted document as `protection-status.json`, built only when
    asked.
  - `recheck`: re-verify now, honoured at most once every 2 s, through its own trigger so
    it cannot delay network-event re-checks.
  - `rule-check` (`mode`; `riskAccepted` needed for warn/block) and `rule-check-retry`:
    administrators only, logged as warnings with the account.
- **Client** (`ControlClient`). It looks up the service PID with `QueryServiceStatusEx`
  and compares it with `GetNamedPipeServerProcessId` before sending, so a squatting server
  receives nothing.

## Path verification

`Protection:Path:Source` picks the verifier on every verification (no restart needed).

`Configured` (v0.1 "lab" evidence; the default until D-038): the configured TUN alias exists, is unique
and up; or the configured loopback port is owned only by the configured proxy-core
executable. It does **not** prove that traffic goes through a working, non-direct
upstream. Empty configuration = no path = protected apps stay blocked.

`Adapters` (the default since v0.2, after the comparison experiment): `AdapterPathVerifier`.

1. Snapshot of the fixed set of client/core process names, network adapters, and
   v2rayN's whitelisted settings.
2. Controllers, local IPC only, GET only: Mihomo on named pipes starting with
   `verge-mihomo` whose server process (`GetNamedPipeServerProcessId`) is a running core;
   sing-box on exactly the port v2rayN uses (`socks + 5`, `+1` while TUN is on), only while
   owned solely by that core (re-checked right before connecting). `/version`, `/configs`
   (mode, TUN switch and device, proxy ports) and, in global mode, `/proxies/GLOBAL`
   followed through groups (type and selection only) to see whether it ends at DIRECT.
3. Decision, positive evidence only:

| Observation | TUN permit | Local proxy port permit |
|---|---|---|
| Controller answers, mode `rule`, TUN on, adapter up | yes | if owned by that core |
| Mode `direct`, or global selection ends at DIRECT | no | no |
| Global selection cannot be followed | no | no |
| Mihomo / v2rayN sing-box-only: controller silent | no | no |
| v2rayN Xray main + sing-box TUN (combination B), front core down | no (TUN down) | yes, Xray owns it (Xray routing not checked) |
| v2rayN Xray TUN (combination C) | never | yes, if owned by Xray |
| Port also owned by any other process | — | no |

4. The fingerprint holds the TUN LUID, the core's pid and start time, port owners and the
   mode: any change revokes at once; a new permit waits for the stability window.
5. `ExpiresUtc` = now + `EvidenceTtlSeconds` (default 5 s) while a permit depends on the
   evidence, up to 30 s otherwise; the service re-verifies at expiry. Evidence that
   expired before it could be applied never grants. An unchanged outcome is written to
   the status file and the log at most once a minute.

Not checked (stated in the status notes, never assumed): rule-level DIRECT for Claude's
domains (unless the optional rule check is on), Xray's routing, upstream health.

### Rule check (optional, `Protection:Path:RuleCheck`, default `Off`)

The user's choice is read from `user-settings.json` (written by `--rule-check`, ignored
unless only SYSTEM/Administrators can change it), else from appsettings.json.

- Runs only when the controller answered and the core routes through a proxy, on the same
  pipe or loopback connection that is already verified.
- `/connections` is read into a pooled buffer (cap 16 MB) and parsed with `Utf8JsonReader`.
  Per connection only `metadata.processPath`, `sourceIP`, `sourcePort`, `network` and
  `chains[0]` are read. `chains[0]` is the outbound that carries the connection in both
  Mihomo (groups are appended after it) and sing-box (chain reversed). The buffer is
  cleared afterwards.
- Attribution: a Win32 process path from the core is authoritative. A
  `\Device\HarddiskVolumeN\…` path (older Mihomo and sing-box,
  `QueryFullProcessImageNameW` flag 1) is translated with `QueryDosDevice`. Anything
  else, or no path, falls back to the local socket: `(sourceIP, sourcePort, tcp/udp)` is
  looked up in the TCP/UDP owner-PID tables (read once per check, only if needed) and that
  PID's image path is compared with the protected paths.
- Each distinct carrier of a protected connection is resolved once with `/proxies/{name}`:
  `Direct`/`Compatible`/`Pass` counts as DIRECT; `Selector`/`URLTest`/`Fallback` (a group
  as leaf), `Reject` or anything unknown counts as unknown, never as proxied.
- Results are counts only: examined, protected, by path, by socket, DIRECT, proxied,
  unknown, a rules fingerprint and the problem. They go to the status notes.
- `Warn`: a note. `Block`: `Decide` gives the client no permit, and the client is latched
  with the core's pid and start time and the rules fingerprint (`/rules`: SHA-256 over
  type, payload and target only). The latch is released only on positive evidence: the
  latched core process (pid and start time) is no longer in the process snapshot, or a
  check that actually ran shows a changed fingerprint, or ran after the retry marker
  (`--rule-check retry`) became newer than the latch. The release check itself must see no
  DIRECT connection. A silent controller, a failed check or a missing fingerprint is
  unknown: it neither blocks nor releases (a pending retry waits for a check that runs).
- Xray has no controller: it is reported as not checkable.

## Approved networks, step 1 (work package F)

`Protection:Path:LocalNetworks` and `TunNetworks` (CIDR lists; user settings `localNetworks` / `tunNetworks`) feed `NetworkScope`. It runs after the network form and client policy and before the user hold, and like both it only removes paths:

**Reading the adapters.** One `GetAdaptersAddresses` call (`SystemTables.ReadAdapterFacts`) gives each adapter's LUID, state, type, unicast addresses and gateways. The call is made only when a list is set.

**Local networks.** At least one adapter must be up, have a gateway, not be one of the evidence's TUN adapters nor of loopback, virtual or tunnel type, and hold an address in a listed network. Otherwise no path is kept.

**TUN networks.** Each TUN path is kept only if its adapter's address or a gateway is listed. Loopback proxy paths are kept.

**Failing closed.** An entry that is not a network, or adapters that cannot be read, withhold every path (`Withheld: policy`).

**Privacy.** Addresses stay in memory. Notes and the status name the configured networks and the verdict, never an adapter's address.

**What it proves.** A local fact only: it does not prove the public exit. Step 2, an external exit check, is a new resident external request and needs the user's consent before it is built.

## Emergency block and exit (work package B)

**The hold.**
- The control ops `hold` and `release` engage or lift the user's emergency block.
- The hold is kept in `%ProgramData%\ClaudeGuard\hold.json`, which only the service writes. It survives a service restart; a file that cannot be read counts as held.
- Any local user may send these ops, and both are logged: holding only adds a block, and releasing returns to the normal policy, under which a verified, approved path is still needed.

**Effect on the path.**
- While held, `UserHold.Apply` runs last in the verification chain and removes every path (`Withheld` gets `hold`).
- The controller then revokes the permits by its normal rules, with no new path into WFP.
- The status reports `blockCause: held` and `hold.sinceUtc`.
- Both a hold and a release re-check at once. The 2 s re-check limit does not apply to them: otherwise a release could wait for the watchdog, found by the lifecycle CI.

**The exit** (`EmergencyExit`, used by the tray and `--emergency-exit`) runs as the user:
1. It sends `hold` and waits until the live status shows the hold, `allAppsBlocked` and zero permits. If that is not confirmed, nothing is closed.
2. Only running processes whose image path is one of the status's protected apps are targets. Same-named processes elsewhere, and processes it cannot read (another user's, elevated), are not touched.
3. It asks the targets' main windows to close and waits up to 10 s.
4. Only with a separate confirmation (`--force`, the tray's second dialog) does it end the processes that are left, one by one: never their trees.
5. Nothing is started afterwards.

The service itself never ends a process.

## User settings (`user-settings.json`, settings window)

The user's choices are kept in `%ProgramData%\ClaudeGuard\user-settings.json`:
`ruleCheck`, `require`, `clients`, `blockInbound` and `customCore`.

Reading:
- The file is read only if SYSTEM or Administrators own it and nobody else can write it.
- Only whitelisted keys are read; a value of the wrong type is ignored and reported.

Applying:
- `UserSettingsOverlay` (an `IPostConfigureOptions<ProtectionOptions>`) puts the choices
  over `appsettings.json`. A list replaces the configured one whole.
- `UserSettingsChangeTokenSource` makes `IOptionsMonitor` recompute when the file's stamp
  changes. That stamp is checked with one stat call on every control request and every
  watchdog tick; there is no file watcher.
- On a change the worker applies inbound blocking to WFP at once (lock repair adds or
  removes the inbound filters) and re-verifies. Path settings are read live by the next
  verification.
- Values are not re-checked here: the consumers already fail closed (PathPolicy: invalid =
  no path; CustomCoreSpec: invalid = core not used).

Writing:
- `--settings set` checks every value first (the same code the tray uses) and writes
  atomically. It then re-applies the admin-only ACL and nudges the service through the
  control pipe.
- The tray never writes the file itself: it runs that command elevated.

The status reports the settings in force (`settings`) and which keys the user chose
(`settings.chosen`). The tray uses `chosen` to offer the first network-form choice once.

## DNS check (read-only, D-025)

`DnsExposureCheck.Assess` runs after each Adapters verification. Its inputs:
- `SystemTables.ReadDnsServerCounts`: per interface, up / loopback and the number of DNS
  servers, not counting Windows' fec0:0:0:ffff::1-3 placeholders. No addresses are read.
  It is cached until the adapter set changes, for at most 5 minutes.
- The controller facts `TunStrictRoute` and `TunDnsHijack` from Mihomo's `/configs`
  `tun` object. Inside it, omitted means off (Mihomo uses omitempty). sing-box reports no
  TUN object, so both are null.

The basis is sing-tun's Windows code: with strict route and DNS hijack, it adds WFP
filters in its own dynamic session that block remote port 53 on interfaces other than the
TUN. The check produces one verdict and a note in the status, never a block or a system
change. It is not part of the fingerprint, so it cannot change a permit. A strict DNS
mode (NRPT, or blocking the DNS Client service by its SID) stays out of scope (D-031). It
would need the user's decision after VM measurements.

## User-specified core (`Protection:Path:CustomCore`)

`CustomCoreSpec.From` validates the setting. It accepts:
- `Executable`: a full Windows path to an `.exe`, with no relative segments;
- `Controller`: `pipe:NAME` or `127.0.0.1:PORT` / `localhost:PORT`. Anything else, LAN
  addresses and URLs included, disables the custom core and is reported in the status.

The snapshot opens processes with one more exact name, the executable's. Observation:

1. **Pipe.** `QueryPipeAsync` connects only to the named pipe. It accepts the controller
   only if the pipe's server PID is a process running from the configured path.
2. **Port.** `QueryLoopbackApiAsync` is tried for each process from that path, at most 4.
   The port must be owned only by that PID, which is checked before connecting, so only
   the actual owner can answer.
3. `CustomCoreClassifier` builds the observation (`ProxyClient.Custom`).
4. `Decide` treats it like Clash Verge Rev:
   - TUN only with an answering controller that does not report TUN off. The adapter is
     the controller's `tun.device`; the configured `TunAdapter` may fill it in but not
     contradict it.
   - Ports only if owned solely by the core that answered.
   - Nothing without a controller.

The rule check and `Clients` (`"Custom"`) apply as for the built-in clients. A restart of
the custom core is not seen by the process-start watch, which uses fixed names. It is
noticed by the owner-exit wait, network events, or the evidence expiry (≤ 15 s).

## Approved network form (`Protection:Path:Require`, `Clients`)

- **What it does.** `PathPolicy` is applied after verification by `SelectingPathVerifier`,
  so it covers both sources. It only removes paths:
  - `Tun` keeps `VerifiedPath.Interface`;
  - `LocalProxy` keeps `VerifiedPath.LoopbackProxy`;
  - `Any` (the default) keeps both;
  - an invalid value keeps nothing.
- **Clients.** `Clients` filters observations by client inside `AdapterPathVerifier.Decide`
  (Adapters source only). A non-approved client gets a note and no permit.
- **Fingerprint.** When paths are removed, the fingerprint gains `|policy:<Require>`. When
  none are left, the evidence has no path and an empty fingerprint, so the permit is revoked
  through the normal path.
- **Not a fall-back.** An unmet requirement never moves the permit to another path or client.

## Inbound blocking (optional, D-026)

With `Protection:BlockInbound`, `WfpEnforcement` adds per protected app, from the static
session, at `ALE_AUTH_RECV_ACCEPT_V4/V6`: a persistent hard Block (weight 0, AppId) and a
persistent Permit (weight 10, AppId + `FWP_CONDITION_FLAG_IS_LOOPBACK`). Keys are
deterministic, like the outbound Block's. `EnsureLocked` adds what is missing or, with
the option off, removes them; `QueryState` counts an app as fully blocked only if both
inbound Blocks and both loopback Permits are present (`AppBlockState.InboundBlocked`);
the loopback Permits are expected policy, not "foreign permits". The filter watcher and
`QueryFilters` cover all four layers, so a deleted inbound filter is repaired and
`--uninstall-wfp` removes them.

## Protected applications and Claude discovery

The protected set is `Protection:ProtectedApps` plus, with `Protection:Discovery:Enabled`
(on by default since v0.2), the Claude executables `ClaudeAppDiscovery` finds (`AppRegistry`,
`ClaudeAppMonitor`). The controller reads the set on every call, so it can change while
the service runs.

- **Identity.** Fixed rules per install type (see the README table): MSIX package folder of
  publisher id `pzs8sxrjxfjjc` under `WindowsApps`; installer locations (older Desktop
  installer, native Claude Code installer and its `claude.exe.old.*` backups, WinGet);
  an Authenticode signature by "Anthropic, PBC" (WinVerifyTrust, no revocation fetch, no
  network) where the location is not documented (Desktop's own Claude Code copy, kept
  versions) and for the process-start fallback. Signature results are cached per path,
  size and write time. User profiles come from `ProfileList` (S-1-5-21-…).
- **Pre-registration.** `FileSystemWatcher` (ReadDirectoryChangesW; names only, not writes)
  on the install folders, or on the nearest existing parent of a folder that does not
  exist yet, never above a profile folder or Program Files. A change triggers a rescan
  (300 ms debounce); a folder that became watchable triggers one more scan.
- **Change order.** New paths: `EnsureLocked` (Blocks) first, then the current permit is
  extended to them (`AppsChangedAsync`); if the lock is not intact every permit is
  revoked instead. Gone paths leave the set at once (no "missing executable" fault) but
  keep their Block; after 10 minutes gone the Block is deleted. A registered file that
  still exists is never dropped by a failing check. The journal records the set, so a
  restart neither unblocks a discovered app nor forgets a lingering Block.
- **Process-start fallback.** WMI `Win32_ProcessStartTrace` filtered to `claude.exe`
  (event-driven). An Anthropic-signed image outside the known locations is registered.
  WFP decides at connect time, so connections opened before registration are not cut;
  measured in CI as "startToBlockMs".
- **Backstop.** The watchdog rescans (and lists running `claude.exe`) every
  `WatchdogSeconds`.
- **Not used.** `FWPM_CONDITION_ALE_PACKAGE_ID`: Claude Desktop is a full-trust package, not
  an AppContainer; that WFP sees its package SID is unverified. Shared runtimes
  (`node.exe` of an npm install) are never added.

## Uninstall

Stop the service first (it would repair its blocks), then `ClaudeGuard.exe --panic-reset`
or `--uninstall-wfp`: removes every object under the ClaudeGuard provider. Legacy
backend changes are restored only if its backup files exist.
