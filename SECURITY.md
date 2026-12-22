# Security model

> [!WARNING]
> This document describes the **inherited upstream ClaudeVpnGuardian design**, which
> ClaudeGuard v0.1 is replacing (machine-wide firewall/DNS/IPv6 lockdown -> per-app WFP
> enforcement that stays in force while healthy). It is kept as a reference until the new
> architecture document lands. Known defects of this design are listed in
> [CHANGELOG.md](CHANGELOG.md) (Unreleased, "Known issues").

> New design documents (replacing this one step by step):
> - [docs/loopback-policy.md](docs/loopback-policy.md) — local connections (loopback) policy, modes and known limitations

ClaudeGuard is a fail-closed VPN kill switch: while the configured VPN adapter
is not fully healthy, it prevents Claude Desktop/Code from communicating, prevents DNS
resolution outside loopback, and default-denies outbound network traffic on every
adapter except explicit, narrow exceptions for the VPN client and the VPN adapter
itself. This document covers what it actually protects against, what it does not, how
it can fail, and how to recover.

## Threat model

**In scope - what this defends against:**

- Claude (or a Node process it spawned) sending network traffic while the VPN is down,
  degraded, or has failed over to an unexpected exit country.
- DNS queries leaking to a non-VPN resolver (ISP, captive portal, local router) while
  the VPN is down.
- IPv4 or IPv6 traffic escaping over WiFi/Ethernet/Tailscale/any other adapter while
  the VPN is down, regardless of which process originates it - not just Claude.
- The machine silently continuing to operate as if protected after: a reboot, the
  service crashing and being auto-restarted, the VPN tunnel dying without a clean
  disconnect, or a second copy of the executable being launched by mistake.
- An administrator's own accidental oversight (e.g. forgetting to reconnect the VPN
  before opening Claude) - the service does not depend on the user remembering
  anything once installed and running.

**Out of scope - what this does NOT defend against:**

- **A user or malware with local Administrator rights.** Anyone who can run
  `sc stop ClaudeGuard`, `sc delete ClaudeGuard`, edit
  `appsettings.json`, delete the files under `%ProgramData%\ClaudeGuard`, or
  disable Windows Firewall entirely can defeat this tool. This is a leak-prevention
  and misconfiguration-prevention tool, not a tamper-proof sandbox or an
  anti-malware/EDR product. It assumes the OS and the administrator account are
  trusted.
- **Kernel-level or driver-level exfiltration.** Everything here operates through
  user-mode Windows APIs (Windows Firewall, netsh, NetAdapter PowerShell cmdlets, WMI).
  A kernel-mode rootkit or a malicious NDIS/WFP driver installed with admin rights
  could bypass all of it.
- **Data exfiltration through the VPN tunnel itself, or through the explicitly
  allow-listed VPN client executables.** The VPN client and the VPN adapter are
  intentionally always allowed to send traffic (see "Why the VPN client is always
  allowed" below) - if the VPN client itself is compromised, or if an attacker can
  make their traffic look like it came from the VPN client's own executable, this
  tool provides no additional defense.
- **Compromise of the VPN provider/gateway itself**, split-tunnel VPN configurations
  that intentionally route some traffic outside the tunnel, or a VPN server that
  itself logs/leaks traffic.
- **Non-network side channels**: Bluetooth, USB tethering used as a routed network
  adapter (this IS covered if Windows exposes it as a normal network adapter picked
  up by `NetworkInterface.GetAllNetworkInterfaces()` - it is not covered if it doesn't
  present as one), or physically pulling a drive.
- **Attacks that don't require the network at all** (e.g. reading files directly from
  disk) are entirely outside this tool's scope.

## Why the VPN client is always allowed (and why that's not a hole)

The lockdown mechanism sets every Windows Firewall profile's default outbound action
to Block, then adds narrow, explicit Allow rules for:

1. The VPN client's own executable(s) (`Vpn:VpnClientExecutables`, resolved via
   process inspection - never a hardcoded path), so it can always redial the VPN
   server. Without this, once its own adapter got blocked, the VPN client could never
   reconnect - a permanent deadlock.
2. The VPN adapter's own interface, once it exists, so the tunnel's own traffic
   (including this service's own health-check probes) is never blocked - otherwise
   the service could never re-verify "healthy" again once locked down.

This is a deliberate, minimal exception, not a loophole: it allows exactly two
categories of traffic (the VPN client reaching its own server, and traffic already
inside the tunnel), nothing else. Claude and Node are never in this allow-list; they
are separately, explicitly killed and firewall-blocked (see `ARCHITECTURE.md`).

**Important nuance on rule precedence**: Windows Firewall's explicit Block rules always
take precedence over explicit Allow rules for the same traffic, regardless of creation
order or how specific each rule is. An earlier version of this design used an
interface-scoped Block rule for "everything except the VPN adapter" - that would have
also blocked the VPN client's own reconnection traffic on the physical adapter, with
no way for a competing Allow rule to override it. That is why the mechanism here is
"default-deny + allow-list" (`DefaultOutboundAction = Block` plus explicit Allow
rules) rather than an explicit Block rule: the profile default action is the
lowest-precedence fallback, so explicit Allow rules reliably win against it.

## Possible VPN leak scenarios and how they're handled

| Scenario | Handled? | How |
|---|---|---|
| VPN disconnects cleanly | Yes | `NetworkChange` event fires, lockdown engages within `Vpn:ReevaluationDebounceMs`. |
| VPN tunnel dies silently (adapter still shows Up, but traffic is black-holed) | Yes, within `Vpn:WatchdogIntervalSeconds` | The safety watchdog re-runs the full 8-point health check on a timer, independent of any OS event. |
| VPN's exit country changes (e.g. failover to a blocked country) | Yes, within the watchdog/cache interval | `PublicIpValidator` re-checks (cached `Vpn:GeoIpCacheSeconds`) and fails the health check if the country is in `Vpn:BlockedCountryCodes`. |
| A new adapter appears while already locked down (e.g. USB Ethernet plugged in) | Yes | Every unhealthy evaluation (event or watchdog) re-reconciles DNS/IPv6/firewall against the *current* adapter list, not just at the moment of the transition. |
| Machine reboots with VPN already disconnected | Yes | Service starts `Automatic` (not delayed), engages fail-closed lockdown before evaluating health at all. |
| Service crashes mid-lockdown | Yes | Next startup unconditionally reconciles (restores DNS/IPv6, removes stale firewall state) then immediately re-applies a fresh, correct lockdown - see `ARCHITECTURE.md`. |
| Someone launches the .exe directly while the real service is running | Yes | Single-instance Mutex - the second process logs a fatal error and exits immediately without touching anything. |
| All GeoIP/public-IP providers are unreachable | Yes (fails closed) | `PublicIpValidator` treats total provider failure as a failed check, not a pass. |
| DNS/IPv6/firewall backup state file is corrupted or unreadable | Degraded, not silently unsafe | Load failures are logged as errors and treated as "no prior backup" - lockdown still engages (fresh capture), but a truly corrupted *original* baseline could mean restore-on-healthy falls back to safe defaults (DHCP for DNS, re-enable IPv6, remove all rules) rather than the exact prior custom config. |
| VPN adapter is renamed by Windows or the VPN vendor's software | Yes | Adapter matching is regex/substring against description+alias every cycle (never cached); DNS/IPv6 backups additionally key off GUID and interface index as fallbacks if the alias changes. |
| Firewall COM/PowerShell calls fail (e.g. Group Policy restricts firewall management) | Partially degraded | Logged as errors; DNS lockdown and process termination still apply independently, so DNS/process protection remains even if firewall-layer protection does not. |

## Recovery procedure

**For a non-technical user**: the Tray app's **Emergency Restore** (one click, from the
tray icon's right-click menu) is the intended primary recovery path - it restores DNS,
IPv6, and firewall state to normal, removes all ClaudeGuard rules, flushes DNS,
and reports success/failure, requiring only a single UAC approval. **Panic Reset** in
the same menu does the identical restore and is provided as a second, explicitly-named
entry point matching `ClaudeGuard.exe --panic-reset`, which is also directly
runnable from an elevated command prompt without the Tray app at all (e.g. if the Tray
itself won't start, or on a machine where only console access is available).

**If the machine seems stuck in lockdown** (Claude won't start, no internet, and the
VPN genuinely is healthy):

1. Check the log: `Get-Content "$env:ProgramData\ClaudeGuard\logs\guardian-<date>.log" -Tail 100`
   - Look for repeated "VPN still unhealthy: ..." lines - the reasons list tells you
     exactly which of the 8 health checks is failing. The Tray app's "Run Diagnostics"
     (or `ClaudeGuard.exe --diagnostics`) gives the same information as a
     structured, color-coded report.
2. Verify the VPN adapter is correctly identified: use the Tray app's "Select VPN
   Adapter..." window (preferred - avoids typos and survives renames), or verify
   `Vpn:AdapterPatterns` matches your adapter's current description/alias
   (`Get-NetAdapter | Format-Table Name, InterfaceDescription`) if still using the
   legacy pattern-based configuration.
3. If everything looks correct but the service is confused, use "Restart Service" or
   "Reapply Protection" from the Tray menu (or `Restart-Service ClaudeGuard`) -
   this triggers the crash-safe cleanup pass, then a fresh evaluation.
4. Use the Tray's **Emergency Restore** / **Panic Reset**, or run
   `ClaudeGuard.exe --panic-reset` directly, to force a full restore regardless of
   service state.
5. As a last resort, `.\uninstall.ps1` restores DNS/IPv6/firewall to normal and removes
   the service entirely; re-run `.\install.ps1` for a completely clean start.

**If you need to disable protection temporarily** (e.g. for troubleshooting an
unrelated network issue): `Stop-Service ClaudeGuard` does **not** restore
anything (by design - see below), so this alone will not give you a working network.
Use `.\uninstall.ps1` (or manually run
`Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultOutboundAction NotConfigured`
and restore DNS via `Set-DnsClientServerAddress -ResetServerAddresses`) to actually
restore connectivity, understanding that you are removing the leak protection while
you do.

## Why stopping the service does not restore anything

`VpnGuardianWorker.StopAsync` deliberately does not undo DNS/IPv6/firewall/process
lockdown. A kill switch that resets itself the moment something calls
`net stop ClaudeGuard` would be trivially bypassable by anything that can run
one command. Restoration only happens via: a genuine healthy-VPN transition, the
crash-safe cleanup pass at the start of the next run, or an administrator explicitly
running `uninstall.ps1`.

## Windows Update considerations

- **Windows Update itself will be blocked while the VPN is unhealthy.** This is
  intentional and follows directly from "no traffic can escape" - Windows Update
  traffic is not on the allow-list. If you need Windows Update to run unattended
  overnight, either ensure the VPN is healthy during that window or temporarily
  uninstall/pause the guardian.
- **A Windows Update that changes firewall/network stack behavior** (rare, but has
  historically happened) could change how `DefaultOutboundAction`,
  `New-NetFirewallRule -InterfaceAlias`, or `Disable-NetAdapterBinding` behave.
  This service has no update-detection logic of its own; if a future Windows update
  changes these APIs' behavior, that would need to be caught by the manual test
  checklist in `README.md`, not by anything automatic in the code.
- **A Windows Update that reinstalls or resets network adapter drivers** can change an
  adapter's GUID. The DNS/IPv6 backup matching falls back through alias and interface
  index if the GUID lookup fails, but if an update changes ALL THREE identifiers at
  once (uncommon, but possible after certain driver reinstalls), the original backup
  for that specific adapter cannot be matched, and restore-on-healthy for that adapter
  falls back to a safe default (DHCP for DNS, re-enable IPv6) rather than the exact
  prior configuration.
- The service is registered with `sc failure` recovery (restart on every failure, 30s
  delay), so a Windows Update that causes a temporary crash results in an automatic
  restart, not a permanently-down guardian - but a **reboot** as part of Windows Update
  is exactly what the "Startup order" design (plain `Automatic`, not delayed) is meant
  to handle safely.

## Known limitations

- Requires the VPN adapter to be identifiable by `NetworkInterface.Description` or
  `.Name` pattern matching. A VPN technology that does not expose a distinct virtual
  network adapter to the OS cannot be detected this way.
- The public-IP/country check depends on third-party GeoIP services being reachable
  and accurate; a provider's IP-to-country database being briefly stale could cause
  either a false-negative (fails closed unnecessarily) or, less likely, a false
  positive (misses a genuinely blocked country) between provider updates.
- The safety watchdog interval (default 10s) means a VPN tunnel that dies silently
  without any adapter/address change can take up to that long to be detected and
  locked down, if no other event fires sooner.
- Firewall, DNS, and IPv6 management calls shell out to `netsh.exe` and
  `powershell.exe` and use late-bound COM for the application-scoped rules; all of
  these require the calling process to be elevated (which the Windows Service is, by
  running as `LocalSystem`) and require the corresponding Windows features/modules
  (NetSecurity, NetAdapter, Windows Firewall service) to be present and not disabled
  by Group Policy. The startup self-test surfaces (but does not remediate) firewall
  API and state-directory access problems.
- This tool does not attempt to detect or defend against a compromised VPN client
  itself, DNS-over-HTTPS/DNS-over-TLS resolvers configured directly inside an
  application (bypassing the OS resolver entirely), or any traffic that never goes
  through the standard Windows networking stack.
- **The Tray app does not expand the threat model.** It runs unelevated by default and
  holds no protection logic of its own - it only reads `status.json`/`vpn-adapter.json`
  under the already-ACL'd `%ProgramData%\ClaudeGuard\` directory, and launches
  `ClaudeGuard.exe` (itself, or elevated via a standard UAC prompt) for anything
  that mutates state. Anyone able to run the Tray app as the logged-in user could
  already invoke `ClaudeGuard.exe --panic-reset` directly and trigger the same
  UAC prompt themselves - the Tray is a convenience layer, not a new privilege boundary.
