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

## Path verification in v0.1

`ConfiguredPathVerifier` ("lab" evidence): the configured TUN alias exists, is unique and
up; or the configured loopback port is owned only by the configured proxy-core executable.
It does **not** prove that traffic goes through a working, non-direct upstream; proxy
adapters (v0.2) will. Empty configuration = no path = protected apps stay blocked.

## Uninstall

Stop the service first (it would repair its blocks), then `ClaudeGuard.exe --panic-reset`
or `--uninstall-wfp`: removes every object under the ClaudeGuard provider. Legacy
backend changes are restored only if its backup files exist.
