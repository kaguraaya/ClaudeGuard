# Service design (v0.1, WFP backend)

Status: v0.1.0-dev. Code: `src/ClaudeGuard/Protection/`, `src/ClaudeGuard.Wfp/`.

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
| `NetworkChange` address/availability (debounced 500 ms) | re-verify |
| Exit of a process the evidence depends on (proxy core owning the port) | re-verify (exit wait handle) |
| WFP filter added/deleted under our provider (`FwpmFilterSubscribeChanges0`, debounced 200 ms) | re-ensure lock, re-query |
| Watchdog, `WatchdogSeconds` (default 60 s) | re-ensure lock, re-verify |
| Loopback policy | see [loopback-policy.md](loopback-policy.md); default Strict with nothing allowed does no periodic work |

A new listener on the proxy port (core restarted) is noticed by the watchdog.

## Files (`%ProgramData%\ClaudeGuard`)

- `protection-status.json`: state, reason, generation, evidence description, queried
  enforcement (per app: v4/v6 blocked), problems. Field whitelist only: no connection data,
  proxy configuration or credentials.
- `journal.json`: apps blocked at the last start, so an app removed from the configuration
  is unblocked at the next start; last start / clean stop times.
- `status.json`: compatibility snapshot for the inherited tray (until it is rewritten).

## Path verification

`Protection:Path:Source` picks the verifier on every verification (no restart needed).

`Configured` (default, v0.1 "lab" evidence): the configured TUN alias exists, is unique
and up; or the configured loopback port is owned only by the configured proxy-core
executable. It does **not** prove that traffic goes through a working, non-direct
upstream. Empty configuration = no path = protected apps stay blocked.

`Adapters` (v0.2, opt-in): `AdapterPathVerifier`.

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
domains (rules are not read), Xray's routing, upstream health.

## Uninstall

Stop the service first (it would repair its blocks), then `ClaudeGuard.exe --panic-reset`
or `--uninstall-wfp`: removes every object under the ClaudeGuard provider. Legacy
backend changes are restored only if its backup files exist.
