# ClaudeGuard

ClaudeGuard is a Windows network protection service for **Claude Desktop** (including the
Claude Code features inside it) and the **native Windows Claude Code CLI**. Its goal is to
let those apps reach the network **only through a verified, user-authorised path** (for
example a working Clash Verge Rev / Mihomo or v2rayN TUN), to block them by default
whenever that cannot be proven, and to leave every other application on the machine alone.

It is a fork of [ClaudeVpnGuardian](https://github.com/adibtavakolizade71/ClaudeVpnGuardian)
(MIT, forked at upstream 1.0.1 / `41d10b0`). The upstream history, license and authorship
are kept.

> [!WARNING]
> **Status: v0.3.3-beta (pre-release), not yet verified on a real desktop.** Everything below has been tested only on GitHub Actions Windows runners. Those tests cover the real service, real WFP filters, and the official Mihomo, sing-box and Xray cores, but not real Claude installs, real proxy client GUIs or a Windows 11 desktop session.
> - If an adapter cannot read your proxy client, Claude stays blocked and `--status` says why. You can fall back to `"Source": "Configured"` with your TUN alias or proxy port.
> - See [What is verified and what is not](#what-is-verified-and-what-is-not) before relying on it.
> - **First use:** follow [docs/first-use.md](docs/first-use.md) ([中文](docs/first-use.zh-CN.md)). Start in observe mode (protection off for a chosen time; the tray shows what ClaudeGuard would do), then turn protection on and check it.
> - The inherited upstream kill switch (it rewrites DNS, disables IPv6, flips firewall defaults and kills Claude) runs only if you set `Protection:Backend` to `Legacy`. It will be removed.

## What is verified and what is not

**Verified in CI, on every push.** This uses Windows Server 2025 runners with the real service, real WFP and stand-in Claude programs:
- Lock first and fail closed. Blocks persist across a stop, a crash or a reboot of the service.
- A permit only for a verified path, and its revocation when the path changes.
- Truthful status.
- Every setting applied live: network form, clients, rule check, inbound blocking, custom core, approved networks, heartbeat.
- Emergency block and exit: block first, protected paths only, a forced end only when asked.
- Install, uninstall and recovery scripts.
- Rule check compatibility with 9 Mihomo / sing-box versions.

**Fault injection.** Each soak run injects these faults: core crash, `mode direct`, a more specific route through the physical NIC, a new Claude version folder, TUN off, and upstream down. Every fault recovered, with 0 direct connections. The longest continuous run is 5.5 h, at about 0.2 % of one core while idle and 12–25 MB of private memory.

**Not verified yet** (v0.4.0-rc, on a Windows 11 VM or a real machine):
- **Real Claude installs:** Claude Desktop (MSIX and older Squirrel installs) and Claude Code CLI installs. This covers discovery, auto-update without gaps, and the copy of Claude Code bundled in Desktop's Code tab. It also covers how Desktop reacts to a close request in the emergency exit: it may minimise to the tray and then needs the forced end.
- **Real proxy client GUIs:** Clash Verge Rev (including the Mihomo Service mode named-pipe permissions) and v2rayN. CI only used their cores.
- **The tray in a desktop session:** the settings window, the first-run choice, emergency exit and release. They are rendered off-screen in CI but have never been clicked.
- **Leak behaviour on a real install:** DNS through the shared DNS Client (D-025) and Claude's own listeners (D-026).
- **Approved networks** were tested on a single-NIC runner only. Wi-Fi changes, several NICs, VPN stacking and IPv6-only networks are untested.
- **Real sleep, hibernate and resume.**
- **Runs of 24 h and 72 h.**
- **Installer signing.**

Approved networks check addresses on this computer only and cannot prove the public exit. An external exit check is not implemented: it would be a resident external request and needs a separate decision.

## Current behaviour

- **Lock first.** At start the service adds persistent WFP block filters for every
  Claude executable discovery finds and every one in `Protection:ProtectedApps` (IPv4 and IPv6), under ClaudeGuard's own
  provider and sublayer. They stay in force when the service stops, crashes or the
  machine reboots.
- **Permit only a verified path.** A permit (TUN interface, or the proxy's loopback
  port) is granted in a dynamic WFP session after the evidence stayed the same for
  `StabilityWindowMs`, and only if the blocks are intact. It is revoked at once when the
  evidence changes (network change, proxy core exits) and vanishes with the service
  process. A stale verification can never re-grant (each re-check has a generation).
- **Truthful status.** `ClaudeGuard.exe --status` and `%ProgramData%\ClaudeGuard\protection-status.json`
  report what is queried from WFP, never what was intended. Removed or foreign filters
  under our provider are detected and repaired within milliseconds.
- **Leaves the machine alone.** No DNS, IPv6, firewall default or other software's rule
  is changed; no process is killed. `--uninstall-wfp` (and uninstall) removes only
  objects under ClaudeGuard's own provider; the inherited backend's changes are restored
  only from its own backup files, if they exist.

Measured on the GitHub `windows-2025` runner with the real service (CI script
`scripts/ci/service-lifecycle.ps1`): blocks in place within ~10 ms of start (before the
service reports Running); permit revoked ~70 ms after the proxy core exits; permits gone
~80 ms after the service is killed, blocks still in force; nothing of ClaudeGuard left in
WFP after uninstall; DNS, IPv6 bindings and firewall profiles identical before, during
and after. Idle overhead is recorded in each CI run (`service-lifecycle.json`).

Configuration (`appsettings.json` next to `ClaudeGuard.exe`, read at service start):

```jsonc
"Protection": {
  "Backend": "Wfp",                        // "Legacy" = inherited kill switch (not recommended)
  "ProtectedApps": [],                     // extra full paths to protect (Claude itself is found by discovery)
  "Discovery": { "Enabled": true, "IncludeIdeExtensions": false },  // find Claude automatically (below)
  "Path": {
    "Source": "Adapters",                  // evidence from Clash Verge Rev / v2rayN (below); "Configured" = the lists below
    "EvidenceTtlSeconds": 5,               // Adapters: evidence is re-taken this often
    "RuleCheck": "Off",                    // optional rule-level DIRECT check (below); use --rule-check to change it
    "Require": "Any",                      // approved network form: Any | Tun | LocalProxy (below)
    "Clients": [],                         // only these clients give permits, e.g. ["ClashVergeRev"]; empty = any supported
    "CustomCore": {                        // optional: one other Mihomo / sing-box core (below); off while Executable is empty
      "Name": "MyClient", "Executable": "", "Controller": "pipe:NAME or 127.0.0.1:PORT", "TunAdapter": null, "ProxyPorts": []
    },
    // Used only with "Source": "Configured":
    "TunInterfaceAliases": [ "Mihomo" ],   // a TUN adapter that counts as the verified path while up
    "LoopbackProxyPorts": [ 7897 ],        // or a local proxy port...
    "ProxyCoreExecutables": [ "C:\\...\\verge-mihomo.exe" ]  // ...owned only by this core
  },
  "BlockInbound": false,                   // also refuse inbound connections except loopback (below)
  "ControlPipe": true,                     // local control pipe for the tray and CLI (below)
  "HeartbeatMinutes": 15,                  // long-run log: resource heartbeat line (0 = off)
  "StabilityWindowMs": 1500,
  "WatchdogSeconds": 60,
  "Loopback": { "Mode": "Strict", "AllowedPorts": [], "AllowedPrograms": [] }
}
```

Command line (elevated): `--status` (queried WFP state, exit 0 only if every protected
app is blocked), `--uninstall-wfp`, `--disable-protection` (stops the service and removes
the blocks; never closes Claude), `--panic-reset`.

Read-only, no elevation needed: `--diagnose [--out report.json]` (Host-Safe report: changes
nothing, sends nothing, starts nothing; IP addresses appear only as their class; CI
verifies this on every run), `--observe-proxy` (what the proxy clients run, what their
local controllers report, and what the service would permit now under your settings; try
a custom core with `--custom-core <exe> --custom-controller <pipe:NAME|127.0.0.1:PORT>`
before configuring it) and `--discover-claude` (which Claude executables
discovery would protect and which folders it would watch).

**Claude discovery (v0.2, on by default; `"Discovery": { "Enabled": false }` turns it off).** The service
finds and protects native Claude Desktop and Claude Code itself, for every user profile,
by fixed rules rather than a disk scan:

| What | Where | Identified by |
|---|---|---|
| Claude Desktop (MSIX, current installer) | `C:\Program Files\WindowsApps\Claude_<ver>_<arch>__pzs8sxrjxfjjc\app\claude.exe` | package folder of Anthropic's publisher id (writable only by Windows) |
| Claude Desktop (older installer) | `%LOCALAPPDATA%\AnthropicClaude\app-<ver>\claude.exe`, its launcher and `Update.exe` | installer location |
| Desktop's own copy of Claude Code (Code tab) | under Desktop's data folder (`%APPDATA%\Claude`, or the MSIX-redirected one) | valid Authenticode signature "Anthropic, PBC" |
| Claude Code (native installer) | `%USERPROFILE%\.local\bin\claude.exe`, its `claude.exe.old.*` backups, `…\.local\share\claude\versions` (signed) | installer location / signature |
| Claude Code (WinGet `Anthropic.ClaudeCode`) | WinGet `Packages` folders (per user and machine) | package folder name |
| Claude Code in an IDE extension | `.vscode` / `.cursor` / `.windsurf` extensions | reported only; protected with `IncludeIdeExtensions` |
| Claude Code installed with npm | runs under `node.exe` | **not protected**: blocking `node.exe` would block every Node program; use the native installer |

- **Blocked before the first start.** The install folders are watched (no polling); a new
  or renamed Claude executable is blocked within a fraction of a second of being written,
  normally before anyone starts it. A folder that does not exist yet is watched for from
  its nearest existing parent (never above the profile folder).
- **Updates never open a gap.** WFP blocks by path, and a path's Block stays while the
  file is momentarily absent (Claude Code renames the running `claude.exe` aside and moves
  the new one in). A file that disappears leaves the protected set at once, but its Block
  is deleted only after it has been gone for 10 minutes. A registered file is never
  unblocked because a later check failed (e.g. a signature read during a rewrite).
- **Fallback at process start.** An Anthropic-signed `claude.exe` started from anywhere
  else is registered when Windows reports the start (WMI process-start trace, filtered to
  `claude.exe`). Connections it opened before that moment are not affected: the window is
  real, small, and stated here rather than hidden.
- **Permits follow.** A newly registered executable is blocked first, then given the
  current permit (if any). Not used: the MSIX package SID (`ALE_PACKAGE_ID`), because
  Claude Desktop is a full-trust desktop package and not in an AppContainer; whether WFP
  sees its package SID has not been verified, so the per-version folder path is used.

**Adapter evidence (v0.2, the default: `"Source": "Adapters"`).** Instead of lab lists,
ClaudeGuard observes Clash Verge Rev / Mihomo and v2rayN and asks their cores' local
controllers, read-only (GET only, whitelisted fields; never a secret, node or
subscription; rules and connections only with the optional rule check below): Mihomo over its `verge-mihomo…` named pipe, accepted only if the
pipe's server process is the running core; sing-box (v2rayN) on the one loopback port
v2rayN itself uses, accepted only while that core owns it. A permit needs positive
evidence: a TUN only while its adapter is up **and** the core running it reports that it
routes through a proxy (mode not `direct`; in `global` mode the selection must end at a
proxy, not DIRECT); a local proxy port only while it is owned by the client's verified
core. Xray's own TUN (v2rayN with "legacy protect" off) has no controller and is never
permitted. Not checked, and listed as such in the status: whether a *rule* sends Claude's
domains DIRECT (unless the optional rule check is on), Xray's routing, and upstream health. Mode switches raise no system event,
so evidence expires after `EvidenceTtlSeconds` and is re-taken; a switch to `direct`
revokes the permit at the next check (CI proves this with a stand-in core).

**Inbound blocking (opt-in: `"BlockInbound": true`).** The outbound Block does not
cover connections a protected app *accepts*: the replies would leave through the physical
adapter, not the proxy. With this option each protected app also gets a persistent Block
at WFP's inbound-accept layer (IPv4 and IPv6) plus a persistent Permit for loopback, so
local callbacks (for example an OAuth redirect to `localhost`) keep working and
connections from other machines are refused, also while the service is stopped. It is
off by default until the listeners of Claude Desktop and Claude Code have been checked on
a real installation. CI proves the Block refuses connections and the loopback Permit lets
them through; refusal of a real remote peer needs a second machine and is not yet tested.

**Another proxy client (`CustomCore`, optional, off by default).** Another Mihomo GUI,
an older FlClash, or a core you start yourself can be used without a dedicated adapter,
if its core has a Clash-compatible controller without a secret. You give the core's full
path and its controller: a named pipe (`pipe:NAME`) or a loopback port
(`127.0.0.1:PORT`). The service then applies the same checks as for the built-in clients:

- The core must be running from exactly that path.
- The controller must be served by that process: the pipe's server process, or the only
  owner of the port. An endpoint served by any other process is refused.
- The controller must say traffic goes through a proxy; mode direct or a global DIRECT
  selection means no permit.
- Proxy ports must be owned only by that core.
- TUN: the adapter the controller reports. For a core whose controller does not report
  TUN (sing-box), the `TunAdapter` you set is used and the status says it is not
  confirmed by the core.

Without an answering controller nothing is permitted. LAN addresses, URLs and controllers
that need a secret are not accepted. The CI runs this against real Mihomo (v1.16.0 to the
latest) and sing-box (v1.8.0 to the latest) releases. `--observe-proxy` shows the decision
before you configure anything. New FlClash versions with their own core (no Clash API),
NekoBox and Throne are not covered.

**Approved network form (`Require`, `Clients`; default: any verified path).** The
verifier reports what it observed; this policy decides which observed paths may become
permits, and it can only remove them.

- `"Require": "Tun"`: only a verified TUN gives a permit. If the TUN is switched off or
  cannot be verified, protected apps are blocked, even if the client's system-proxy port
  is still verified. There is no fall-back to the port.
- `"Require": "LocalProxy"`: only a verified local proxy port gives a permit, for setups
  that never use TUN.
- `"Clients": ["ClashVergeRev"]` (or `"V2rayN"`, `"Custom"`): when several proxy clients run, only the
  listed ones give permits. The others are reported, never used.
- An unknown value permits nothing, and the status says why.

The default stays `"Any"`, so an existing system-proxy setup keeps working after an
upgrade. Whether the default should become TUN-only is a separate decision. The status
notes show the policy in force and any verified path it did not approve.

**Rule check (optional, off by default).** A core in `rule` mode can still send some of
Claude's connections DIRECT, for example through a `DOMAIN-SUFFIX,…,DIRECT` rule or a
GeoIP rule. Turn the check on with `ClaudeGuard.exe --rule-check warn` (status note only)
or `--rule-check block` (no permit for that client). The command prints the trade-offs and
asks you to type `YES`. `--rule-check off` turns it off, and `--rule-check retry` lifts a
block early. The choice is stored in `%ProgramData%\ClaudeGuard\user-settings.json`, which
only Administrators can change. It survives upgrades, and the service applies it at its
next check without a restart.

What it does at each check:

- Reads the core's live connection list (`/connections`) through the controller ClaudeGuard
  already uses.
- Looks only at the protected apps' connections. It finds them by the process path the core
  reports, or else by matching the connection's local port against Windows' socket table.
- Resolves the outbound that carries each connection by its type, so a custom-named
  `direct` outbound counts as DIRECT.
- Parses in memory with a field whitelist and clears the buffer afterwards. Hosts,
  destinations, other apps' connections, node names and rule text are never kept or
  logged. Only counts reach the status.
- In block mode, after a DIRECT connection, also hashes the rule list (type, payload and
  target only) to notice when you change it.

Limits, also shown before you turn it on:

- **It detects after the fact.** The first DIRECT connection has already left when it is
  seen, up to one check (5 s) later. It supplements correct proxy rules; it does not
  replace them.
- **It can cut Claude off on purpose.** In block mode, intentional DIRECT routing for
  Claude blocks it until the rules change, the core restarts, or you run
  `--rule-check retry`. A failed check is reported, never treated as DIRECT, and it never
  lifts a block either: a retry takes effect at the next check that actually runs.
- **Not every setup can be checked.** It needs a controller, so it cannot check v2rayN's
  Xray core or a controller protected by a secret. ClaudeGuard does not read the secret.

Compatibility is tested in CI against the official binaries of Mihomo v1.16.0, v1.18.0,
v1.19.0 and the latest release, and of sing-box v1.8.0, v1.10.0, v1.11.0, v1.12.0 and the
latest release. Each version runs with the core's own process lookup on and off, and
Mihomo also over its named pipe (`compat.yml`, also run weekly against new releases).
Older cores report `\Device\HarddiskVolumeN\…` process paths; these are translated, and
any path form ClaudeGuard cannot compare falls back to the socket match, never to "not
protected".

Cost, measured with `--measure-alloc` against the latest Mihomo on a CI runner (five
connections in the list): a verification takes about 55 KB of short-lived allocations and
5.5 ms of CPU with the check off, and about 102 KB and 9–10 ms with it on. That is about
+47 KB and +4 ms per check, or about 3 s of CPU per hour at the default 5 s interval. The
cost grows with the number of open connections the core reports. In a one-hour soak
with a real Mihomo TUN, measured before the allocation work above, turning on Block cost
0.08–0.13 percentage points of one core and about 2 MB of memory. It had no effect on
recovery times, and it never blocked the correctly proxied test app (0 DIRECT, 0 unknown).

**Long-run log (v0.3).** The service log (`%ProgramData%\ClaudeGuard\logs`) records state
changes, not repeats. Every 15 minutes it adds one heartbeat line with the service's own
CPU time, memory, handles, threads and GC figures. Files roll daily or at 2 MB, with at most
31 kept, and the Windows Event Log gets warnings only. To check a long run for growth,
`ClaudeGuard.exe --log-summary` prints, from the heartbeats, the CPU share,
first/max/last/slope for memory, handles and threads, and any restarts or gaps. Wakes
from sleep are counted, so a gap is reported as "system slept" or as "no sleep recorded:
service stalled". It is read-only and needs no test tools.

**Sleep and wake (v0.3).** Blocks stay in force while the machine sleeps. On wake the
service re-checks at once, without waiting for a network event, and logs both events.

**DNS check (v0.3, read-only, D-025).** System name lookups are sent by the Windows DNS
Client service, not by Claude. It may ask the DNS servers of every interface, so the names
Claude looks up (not its traffic) can reach DNS servers outside the verified path, and
per-app blocks cannot stop that. The service reports what it sees and changes nothing:

- **No other DNS servers:** no interface outside the verified path has DNS servers.
- **Blocked by the core:** the TUN core blocks plain DNS outside the TUN. Mihomo reports
  this as `strict-route` with `dns-hijack`. DNS over HTTPS/TLS sent by Windows itself is not
  covered.
- **Names may leak:** other interfaces have DNS servers and the core does not report
  blocking. In Clash Verge Rev, turning on TUN strict route with DNS hijack prevents this.

It needs no extra requests: it uses the controller answer the service already reads, plus
one count of DNS servers per interface (re-read when adapters change, or every 5 minutes).
The status has it under `dns`. Leak behaviour on a real machine is not measured yet (VM
stage).

**Privacy check (v0.3, read-only).** Running `ClaudeGuard.exe --privacy-check [--json]` as
yourself shows whether Claude Code's documented telemetry switches are set, and where. The
switches are `DISABLE_TELEMETRY`, `DISABLE_ERROR_REPORTING` and
`CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC`. It looks in your process, user and machine
environment, and in the `env` object of `~/.claude/settings.json` (or
`%CLAUDE_CONFIG_DIR%`). It reads only those three names, never their values, and no other
key; that file can hold gateway tokens. It changes nothing and only explains how to turn
them off. The service never runs it. Project and managed settings are not read. Claude
Desktop has no documented switch.

The same check also reports two facts about this computer (G part 2), read-only:

- **Third-party usage tools.** It reports whether `ccusage` (npm) or Claude Code Usage Monitor (`claude-monitor`, `cmonitor` and similar) is installed. It only checks whether the command exists on PATH or in npm's global folder: nothing is run, and none of their data is read. Such tools are not protected Claude programs, so ClaudeGuard does not control their network access.
- **Windows location.** It reads the consent values Windows stores for location services, apps, desktop apps and any Claude entry, and reports a desktop app by its file name only. ClaudeGuard neither changes nor fakes location. A website still sees the IP address of your network exit, whatever these settings are.

**Why blocked (v0.3).** The status gives a reason code (`blockCause`), and the tray shows
it in words. The codes are: no verified path, path not allowed by your network policy,
proxy routes DIRECT, rule check, confirming a new path, or fault.

**Control pipe (v0.3, `"ControlPipe": true`).** The tray and the command line talk to
the running service over a local named pipe, `\\.\pipe\ClaudeGuard.Control.v1`. Any
signed-in local user can read the live status (`ClaudeGuard.exe --control status`) and ask
for an early re-check (`--control recheck`, at most once every 2 s). Turning the rule check
on or off, or lifting its block, works only for an elevated administrator. The service
decides this from the caller's Windows token, not from anything in the request, and turning
the check on also requires the client to confirm that the risk notice was shown.

- **Local only.** Connections from the network are refused by the pipe's access list.
- **The name cannot be taken over.** A program that already holds the pipe name stops the
  pipe from starting, and the status says so.
- **The client checks the server.** It sends nothing until it has confirmed that the
  process serving the pipe is the ClaudeGuard service, by the process ID Windows' Service
  Control Manager reports.
- **Bounded requests.** One request per connection, at most 4 KB, answered within 2 s.
- **No idle cost.** While nobody is connected it uses no thread or timer.
- **Audited.** Every change made through the pipe is logged with the account that made it.

`--rule-check` still writes its setting directly, so it works while the service is
stopped, and then asks the running service to apply it at once.

## Comparison experiment (v0.2)

Before making these defaults, ClaudeGuard was compared with the alternatives on disposable
GitHub Actions runners (`.github/workflows/comparison.yml`, `scripts/experiment`): the
official Mihomo and sing-box cores in TUN mode on their own, Mihomo plus a Windows Firewall
rule that blocks the protected program on the physical adapter, and ClaudeGuard with lab
lists / adapters / adapters + discovery. 12 scenarios, 30 rounds each; the endpoint is a
TEST-NET address, so no third-party traffic is produced; evidence is the WFP audit log,
cross-checked with a packet capture on the physical adapter. Rounds with at least one
direct connection (out of 30):

| Scenario | Core alone | Firewall rule | ClaudeGuard (lab lists) | ClaudeGuard (default: adapters + discovery) |
|---|---|---|---|---|
| Core crash; TUN off; more specific route; UDP during a crash; guard process killed | 30 | 0 | 0 | 0 |
| Local relay during a crash | 30 | 30 | 0 | 0 |
| New Claude version folder during a crash | 30 | 30 | 30 | 0 |
| Mode `direct` / global DIRECT | 30 | 30 | 30 | 30, stopped about 6 s after the switch |
| A rule group switched to DIRECT | 30 | 30 | 30 | 30 (rules are not read) |

No group blocked the unprotected control program or broke other programs' DNS, and Claude
stayed usable through the proxy in every steady-state round. In `direct` mode the core
itself sends the traffic, so no per-program block can stop it; with adapters ClaudeGuard
notices the mode within `EvidenceTtlSeconds` and blocks Claude until the mode is back.
Not covered yet: the real client GUIs, Xray TUN, IPv6, sleep and network changes.

## Roadmap

| Version | Scope |
|---|---|
| v0.1.0-dev | .NET 10, rename, CI; Windows Filtering Platform (WFP) enforcement that stays in force while healthy and fails closed; real (queried, not assumed) protection state; crash-safe journal; test probe and Windows integration tests |
| v0.2.0-dev | Clash Verge Rev / Mihomo and v2rayN adapters (sing-box TUN, Xray + sing-box TUN, Xray TUN, plain proxy); native network events; Claude Desktop / CLI identity (discovery, pre-registration, update without gaps, process-start fallback) |
| v0.3.1-beta | First real use: observe mode (time-boxed, truthfully reported), privacy-safe diagnostics report, first-use guide. CI-verified; real-desktop trial pending |
| v0.3.3-beta | Fixes from the first real install: tray starts for a normal user (it exited silently), ClaudeGuard.exe started by hand no longer runs a second backend, single-instance guard, clean stop at Windows shutdown, installer opens the tray and checks the Desktop Runtime |
| v0.3.2-beta | First-use data in one session: timeline of decisions and triggers, incidents (what went wrong, the response, recovery), objective facts snapshots, Claude connection counts by local end (ground truth), step marks, report with summary and service log |
| v0.3.0-beta | Network policy and failure handling (network form, clients, sleep/resume, block causes); emergency block and exit; settings window; custom core; DNS exposure check; approved networks (local); privacy check; long-run log. Done, CI-verified (see above) |
| v0.4.0-rc | Feature freeze. Windows 11 VM: real Claude installs and proxy GUIs, D-025/D-026, install/upgrade/uninstall without residue, 24 h / 72 h runs, installer signing and integrity, final security review |
| v1.0.0 | Stable release with a verified compatibility matrix |

Principles: fail closed; only Claude's own processes are restricted by default;
global DNS / IPv6 / firewall defaults / IP forwarding are never modified by default;
no TLS interception, no content logging, no telemetry; network or proxy failures pause
Claude's traffic instead of killing Claude.

## Local connections (loopback)

Claude's connections to other local services (IDE integration, HTTP MCP servers, dev
servers) are handled by a separate policy, because a connection to `127.0.0.1` never
passes through Clash or v2rayN. **Strict** mode (default) permits only the verified proxy
port and the ports and programs you add; IDE integration and HTTP MCP servers need their
program (for example `Code.exe`) added. **Balanced** is a compatibility mode you must choose
explicitly: it permits a local port after checking that every program listening on it is
an ordinary program, not a proxy, tunnel or port forwarder. Neither mode removes relay
risk completely: an allowed program is trusted for every port it opens, and an allowed
port is not bound to a program.

> [!IMPORTANT]
> **Known limitation of Balanced mode (opt-in).** Windows does not announce new listening
> sockets, so ClaudeGuard re-reads the listener table on an interval (default 5 s,
> configurable 1–60 s). New ports stay blocked until checked, and a listener's exit is
> detected immediately. But if a still-running program closes a permitted port and a
> forwarder takes that same port before the next check, a Claude connection in that
> window could bypass the proxy; the permit is revoked and the connection cut at the
> next check. Classification is by executable name, so a renamed forwarder is not
> recognised. Strict mode has neither gap. Details:
> [docs/loopback-policy.md](docs/loopback-policy.md).

## Inherited upstream documentation

The rest of this README describes the inherited upstream behaviour that is being
replaced. It is kept until the new architecture lands. (The upstream time-zone
forcing feature has already been removed: it changed a location signal, which is
out of scope for ClaudeGuard.)

### Upstream summary

Fail-closed VPN kill switch for Claude Desktop / Claude Code, packaged as a .NET 10
Windows Service.

Guarantee: if the configured VPN adapter is not fully healthy, Claude (and any Node
process it spawned) cannot run, DNS cannot resolve outside `127.0.0.1`, and no IPv4 or
IPv6 traffic can leave the machine through WiFi/Ethernet/Tailscale/any other adapter -
enforced by default-denying all outbound traffic at the firewall-profile level, not
just by blocking Claude's own executable path. The VPN client itself and the VPN
adapter's own traffic are always explicitly allowed, so the VPN can still redial and
recover on its own. When the VPN becomes healthy again, everything is restored
automatically.

See **[ARCHITECTURE.md](ARCHITECTURE.md)** for how every subsystem works, and
**[SECURITY.md](SECURITY.md)** for the threat model, known limitations, and recovery
procedures - read that before relying on this in production.

## Layout

```
src/ClaudeGuard/
  Program.cs                     bootstrap: single-instance guard, Serilog, DI, host
  VpnGuardianWorker.cs            event-driven orchestrator + safety watchdog (BackgroundService)
  Options/                        strongly-typed appsettings.json sections
  Models/                         health-check + backup DTOs
  Services/
    VpnDetectionService.cs        adapter matching + 8-point health check
    PublicIpValidator.cs          multi-provider public-IP/country check, cached
    DnsGuardService.cs            DNS backup / lockdown / restore
    IPv6GuardService.cs           per-adapter IPv6 binding disable / restore
    FirewallGuardService.cs       default-deny lockdown + VPN allow-list + app-block rules
    ClaudeProcessGuardService.cs  process-tree tracking, kill / auto-restart
    VpnClientDiscoveryService.cs  VPN client executable path discovery
    StartupSelfTestService.cs     startup diagnostics (firewall/state-dir/event-log/config)
    DiagnosticsService.cs         richer read-only diagnostic sweep (--diagnostics)
    PanicResetService.cs          service-independent full restore (--panic-reset)
    BackupBundleService.cs        timestamped snapshots (--restore-backup)
  Interop/                        P/Invoke, adapter-pattern matcher, process/DNS-probe helpers,
                                   VpnAdapterSelectionStore / StatusSnapshotStore (Tray IPC)
src/ClaudeGuard.Tray/       WPF tray management console - see "Tray app" below
tests/ClaudeGuard.Tests/    unit tests for the pure-logic pieces
install.ps1 / uninstall.ps1
ARCHITECTURE.md / SECURITY.md
```

## Tray app

**v0.3 status and rule-check switch.**

- **Live status.** The tray reads the status from the service's control pipe every 5 s,
  after checking that the pipe is served by the service.
- **A fifth icon state, Fault (magenta).** It is shown when the service cannot establish
  or verify its block, when its answer cannot be understood, or when the pipe is served by
  something other than the service. A state the tray does not recognise is never shown as
  Protected.
- **Fallback.** The tray falls back to `status.json` only when no control pipe answers
  (an older service). In that case the menu shows "(not live)" and the rule-check menu is
  disabled.
- **New menu items:** the current state, **Check now**, and **Rule check (optional)**
  with Off / Warn / Block and "Lift a rule-check block now". Warn and Block first show the
  same risk notice as the CLI and need your Yes. Every change then goes through the
  elevated CLI, so Windows asks for administrator approval.
- **Inherited windows removed (D-054).** The windows inherited from the upstream kill
  switch (VPN adapter, configuration, security policy, diagnostics) drove the inherited
  backend, which is off. Two of them also conflicted with ClaudeGuard's rules: one offered
  to end Claude on a breach, and one queried the public IP from outside. Their settings
  are covered by the settings window. Inherited DNS/IPv6/firewall backups can still be
  restored: **Restore an inherited backup...** appears only when such backups exist.

**Settings window (v0.3).** Open it from the tray menu with **Settings...**. You can
change, in one place:

- the network form: any verified path, TUN only, or local proxy port only;
- the approved proxy clients;
- the rule check;
- inbound blocking;
- the user-specified core.

The window also shows the heartbeat interval and runs the read-only privacy check as you.

How changes are applied:

- **Only what you changed is applied**, in one elevated call: one UAC prompt runs
  `ClaudeGuard.exe --settings set ... --yes`.
- **Values are checked first.** Each value goes through the same checks as the CLI before
  the UAC prompt.
- **Risky changes show a notice and need your Yes.** These are changes that can cut Claude
  off (TUN only, local proxy only, fewer clients, rule-check Block) and changes that make
  ClaudeGuard read something new (rule check, user-specified core).
- **"Applied" means the service confirmed it.** The window says so only when the service
  reports the new values.
- **No restart.** The service applies the change at once, including adding or removing
  the inbound filters.
- **Storage.** Choices are stored in `%ProgramData%\ClaudeGuard\user-settings.json`. Only
  SYSTEM and Administrators can change that file; a copy anyone else could have written
  is ignored. The file survives upgrades. A choice set back to `default` lets
  `appsettings.json` apply again.

**First choice of the network form.** The default stays "any verified path" (D-045). The
first time the live service reports that you have not chosen a network form, the tray asks
once whether you want to choose now. That question is asked once per Windows user, and the
"already asked" flag is kept in your own `%LOCALAPPDATA%\ClaudeGuard\tray-state.json`.

**From the command line:**

```
ClaudeGuard.exe --settings                      # settings in force and which ones you chose (JSON)
ClaudeGuard.exe --settings set require=tun clients=ClashVergeRev,Custom block-inbound=on
ClaudeGuard.exe --settings set custom-core.executable="C:\Cores\mihomo.exe" custom-core.controller=pipe:mihomo-ctl
ClaudeGuard.exe --settings set require=default  # back to appsettings.json
```

One bad value changes nothing. Changing settings needs an elevated prompt. The status
(`--control status`, status file) reports the settings in force under `settings`.

**Approved networks (optional, v0.3, local step).** In Settings, or with `--settings set local-networks=192.168.1.0/24` / `tun-networks=198.18.0.0/15`:

- **Local networks.** Claude is permitted only while an active, non-tunnel adapter that has a gateway holds an address in one of the listed networks: home or office only.
- **TUN networks.** A TUN path counts only if that adapter's address or gateway is in a listed network; local proxy ports are not affected.

This compares addresses on this computer only, so it **cannot prove the public exit**. No external request is made for it, and addresses are never logged or written to the status; only your configured networks and the verdict are. An invalid entry, or adapters that cannot be read, permit nothing.

**Emergency block and exit from the command line (v0.3):**

```
ClaudeGuard.exe --control hold            # no permit for Claude until released (any local user; audited)
ClaudeGuard.exe --control release
ClaudeGuard.exe --emergency-exit          # hold, then close the protected Claude programs' windows
ClaudeGuard.exe --emergency-exit --force  # ... and end those still running (unsaved work is lost)
```

`--emergency-exit` closes nothing unless the service confirms the hold with no permit left (exit 4 otherwise). It reports processes left running, for example the Claude Code CLI, which has no window to close (exit 7).

**What each menu item really does (v0.3 audit).** The tray decides nothing about
protection: the service's WFP filters do. Its actions are:

| Menu item | What happens |
|---|---|
| Open Status | Shows the service's own report: state, verified path(s), the WFP query of the protected apps (how many are blocked outside the path), rule check, last check, and the notes on what was and was not checked. It no longer shows the inherited "VPN healthy / DNS / IPv6 / public IP / country" fields, which the WFP backend does not produce. |
| Check now | Asks the service to verify again (control pipe). |
| Settings... | Opens the settings window (above). It shows what the service reports and changes only what you change, after notices and one UAC prompt. |
| Restart Claude Desktop... | Asks Claude Desktop's window to close and starts it again. Only processes in Claude Desktop's own install folder are touched: never the Claude Code CLI (it shares the name `claude.exe`) and never a process tree. If Desktop does not close, a second dialog asks before forcing it. The Store version cannot be started by path, so you start it from the Start menu. |
| Emergency: block Claude and close it... | After your Yes, the actions run in this order:<br>1. The service holds Claude with no permit (`blockCause: held`).<br>2. Only once the service confirms the hold does the tray ask the protected Claude programs, matched by full path, to close their windows.<br>3. Any that stay open are listed, and you are asked again before a forced end; unsaved work is lost.<br><br>Commands Claude started are never ended, and Claude is not started again. The block stays, even across a service restart, until you release it. This runs as you: the service itself never ends a process. |
| Release the emergency block | Shown while a block is held. It removes the hold, and Claude is permitted again once a verified, approved path is confirmed. |
| Restart Service / Reapply Protection | Restarts the service (one UAC prompt). The persistent blocks stay in place while it restarts. |
| Turn protection off (Claude keeps running)... | Runs `--disable-protection` (one UAC prompt): the service stops and ClaudeGuard's own filters are removed. **Claude is not closed** and can connect directly until protection is turned on again. A declined prompt changes nothing and is reported as such. |
| Turn protection on (then start Claude) | Starts the service, waits up to 30 s for the service to report a verified path with every protected app blocked outside it, and only then starts Claude Desktop if it is not running. It never restarts or closes Claude and never logs in. |
| Emergency Restore... / Panic Reset... | Both run `--panic-reset` (one UAC prompt): ClaudeGuard's filters are removed, and DNS/IPv6/firewall settings are restored only if backup files of the inherited backend exist. A running service puts its blocks back at its next check; use "Turn protection off" to keep them off. |
| Exit tray (protection keeps running) | Closes the tray only; the service and its filters are unaffected. |

Built with WPF, not WinUI 3: WinUI 3's packaging model (MSIX or the Windows App SDK
runtime) is incompatible with "single EXE, no installer dependency" - WPF was the
explicitly-offered fallback for exactly this reason. `install.ps1` publishes the Tray
app alongside the service and registers it to start at logon via a Startup-folder
shortcut (not a registry Run key, so a user can remove it themselves by deleting the
shortcut).

## First use: observe mode and diagnostics (v0.3.1, data in one session since v0.3.2)

The first run on a real desktop is the step CI cannot cover. Follow
[docs/first-use.md](docs/first-use.md) ([中文](docs/first-use.zh-CN.md)) for a checklist.

- **Observe mode** (`--observe start [1-24 hours, default 2]` | `stop` | `status`, or the tray
  menu). For the time you choose, the protected apps are **not** blocked. The service keeps
  verifying and reports what it would have done: *would permit: TUN ...* or *would block: no
  verified path*. The state is `Observing`, `protectedNow` is `false`, and the tray icon is orange.
  - **Who can change it.** Only an elevated administrator can start it, after the risk notice
    and an explicit "yes". Anyone can end it early.
  - **How it ends.** It ends by itself when the time is up, at most 24 hours.
  - **How it is enforced.** It is a dynamic WFP permit for the app on top of the persistent
    blocks, so a stopped service means blocked, not open.
  - **Emergency block.** An emergency block always wins.
  - **The file.** The period is kept in `observe.json`, which only Administrators and SYSTEM may
    write. A file that is missing, unreadable, too long or writable by others means protected.
- **Diagnostics report** (`--feedback-report [--out FILE]`, or the tray menu) for feedback.
  - **What it contains.** Whitelisted fields: state, reasons, protected apps by file name, proxy
    client, core names and versions, TUN and mode facts, and settings, with networks reduced to
    counts.
  - **What it removes.** Full paths, IP addresses, user names, controller endpoints and node names.
  - **Read it first.** Read it before you share it.
- **First-use timeline** (v0.3.2), so one session gives all the data and no second round is
  needed. `timeline.jsonl` in the state folder (administrators only), every string redacted.
  - **Decisions.** Each change of what ClaudeGuard decides, or in observe mode would decide,
    with the re-verification reason and the triggers (network change, sleep and wake, proxy
    core start, path owner exit, settings, apps, control requests).
  - **Claude's connections.** Counts of the protected apps' own connections by their local end:
    the verified path, the proxy port, or another interface (type and adapter name). It is
    read from the system connection table every 10 s in observe mode, 30 s otherwise. No
    remote address is stored and no port is probed. A connection outside the verified path
    while ClaudeGuard permits is recorded and logged as a suspect.
  - **Step marks.** `--observe mark <text>`, or the tray menu's list of the guide's steps.
  - **Incidents.** Each change from working to not working opens an incident. It records the
    situation, the likely trigger and the category (protection, fault, user or policy). It
    collects ClaudeGuard's actions: permit revoked or granted, lock repairs, causes in turn.
    It closes on recovery with the duration and the situation after. A relapse within two
    minutes is marked. Incidents still open at a service stop are written as such.
  - **Facts and warnings.** The objective facts snapshot is written on a change and at least
    every 30 minutes: proxy client and core versions, TUN and mode, interfaces, WFP
    enforcement, DNS, Claude processes, settings, footprint. The service's warnings and errors
    are copied in. The timeline bound is 2 x 4 MB.
  - **In the report.** The report adds the timeline, a summary (time per state, what followed
    each mark, reaction time after each trigger, connections per state), Windows build and
    Claude versions, and the service log's warnings with the heartbeat summary.

## Download (GitHub Releases)

Each version is published on the [Releases page](https://github.com/kaguraaya/ClaudeGuard/releases) as `ClaudeGuardSetup-<version>.exe` with `SHA256SUMS.txt`. Versions with a suffix (`-beta`, `-rc`) are pre-releases. The installer is not code-signed yet (planned for v0.4), so check the hash before running it:

```powershell
(Get-FileHash .\ClaudeGuardSetup-0.3.1-beta.exe -Algorithm SHA256).Hash   # compare with SHA256SUMS.txt
```

Requirements: Windows 10/11 x64 and the .NET 10 Desktop Runtime. Read [What is verified and what is not](#what-is-verified-and-what-is-not) first: no build has been tried in real use yet.

**Making a release** (maintainers):
1. Set `VersionPrefix` / `VersionSuffix` in `Directory.Build.props` and update `CHANGELOG.md`.
2. Merge into `main`. A push to `main` that carries a version with no tag yet is
   published, and the release creates the tag `v<version>` on that commit. Pushing the
   tag by hand (`git tag v0.3.1-beta && git push origin v0.3.1-beta`) works too.

The Release workflow then publishes, but only when all of its checks pass:
- the tag equals the version in `Directory.Build.props`;
- the commit is on `main`;
- the unit tests pass;
- CI succeeded for that commit.

Running the workflow by hand only builds the installer, to check it, and publishes nothing.

## Quick start

**Recommended - one-click installer**: download `ClaudeGuardSetup.exe` from the
[Releases](../../releases) page (or build it yourself - see `installer/README.md`) and
run it. No PowerShell required: it publishes the Release build, installs and starts
the Windows Service (Automatic start, configured failure recovery), installs and
launches the Tray app (registered to start at every logon), and creates Start Menu
(and, optionally, Desktop) shortcuts for both the Tray app and the uninstaller.

Then open the tray icon's **Settings...** to choose how Claude may reach the network
(any verified path, TUN only, or local proxy port only), the approved proxy clients and
the optional checks. The tray offers this choice once by itself.

**Alternative - PowerShell scripts** (for development, or environments where running
an installer .exe isn't an option):

```powershell
# From an elevated PowerShell prompt, repo root:
.\install.ps1

# The Tray app starts automatically (now, and at every future logon).
Restart-Service ClaudeGuard   # after configuring via the Tray app

# to remove (removes ClaudeGuard's WFP objects; restores the inherited backend's
# DNS/IPv6/firewall changes only from its backup files, if any):
.\uninstall.ps1
```

## Configuration (`appsettings.json`)

```json
{
  "Vpn": {
    "AdapterPatterns": ["Fortinet", "SSL VPN", "NetMod", "WireGuard"],
    "VpnClientExecutables": ["FortiClient.exe", "FortiSSLVPNdaemon.exe", "FortiTray.exe", "NetMod.exe"]
  },
  "Claude": { "ProcessNames": ["Claude", "node"], "KillProcessOnBreach": true, "AutoRestart": true },
  "Dns": { "KillSwitchDns": ["127.0.0.1"] }
}
```

- `AdapterPatterns` entries are matched as regex first (case-insensitive), falling
  back to a literal substring match if a pattern isn't valid regex - so both
  `"Fortinet"` and `"^Fortinet SSL VPN.*Adapter( #\\d+)?$"` are valid, and a renamed
  adapter (`Ethernet 2` -> `Ethernet 3`) still matches on its description.
- `VpnClientExecutables` are resolved by inspecting running processes (never a
  hardcoded path) and are **always** allowed through the lockdown, so the VPN client
  can redial even while everything else is blocked - see `SECURITY.md` for why this
  exception exists and why it's safe.
- `Claude.KillProcessOnBreach` decides what happens to Claude the moment the VPN
  becomes unhealthy. `true` (the default) kills the entire Claude process tree, as
  it always has. Set it to `false` for **block-only mode**: Claude is never killed -
  its traffic stays blocked by the same network-wide default-deny lockdown and the
  per-executable firewall block rules, the Tray pops a "VPN disconnected" balloon, and
  Claude keeps running until the VPN reconnects. Either way, no packet leaves through
  any other channel while the VPN is down. (Auto-restart only applies in kill mode,
  since block-only mode never terminates anything.)

See `src/ClaudeGuard/appsettings.json` for every other tunable (connectivity
test hosts/timeouts, GeoIP/public-IP provider lists and cache TTL, blocked country
codes, firewall rule prefix, backup file paths, restart delay, watchdog interval,
etc). Config changes require `Restart-Service ClaudeGuard` to take effect.

## Install / uninstall

Two equivalent install paths - both end up at the same result (service + Tray app
installed to `C:\Program Files\ClaudeGuard`, service set to Automatic start with
configured failure recovery):

- **`installer/ClaudeGuardSetup.exe`** (built via Inno Setup - see
  `installer/README.md` to rebuild it from source) - a normal Windows installer/
  uninstaller pair. Uninstall via **Settings > Apps**, or the Start Menu shortcut it
  creates, which runs the same restore-to-normal logic as `uninstall.ps1` before
  removing files.
- **`install.ps1`** / **`uninstall.ps1`** - for development or scripted deployment.

```powershell
.\install.ps1               # publish + install everything
.\uninstall.ps1              # removes the service, restores DNS/IPv6/firewall to normal
.\uninstall.ps1 -Purge      # also deletes installed files/logs/state
```

`install.ps1` publishes the project (framework-dependent, win-x64), registers the
`ClaudeGuard` service as plain **Automatic** start (not delayed - the kill
switch must engage before user applications get a chance to run at logon), locks down
the ProgramData state directory's ACLs to Administrators + SYSTEM, and configures
failure recovery (restart on every failure, 30s delay each time, `failureflag=1` so
recovery also applies to a non-zero-exit "clean" stop). This is exactly what the Inno
Setup installer automates end-to-end, plus Start Menu/Desktop shortcuts.

Stopping the service (`Stop-Service`) deliberately does **not** restore anything -
see `SECURITY.md` for why. Use the uninstaller (either path) to actually restore
connectivity, or the Tray app's Emergency Restore for a one-click fix without
uninstalling anything.

## Logs

- File: `%ProgramData%\ClaudeGuard\logs\guardian-yyyyMMdd.log`, for example
  `guardian-20261227.log` (a new file each day or at 2 MB: `guardian-20261227_001.log`;
  31 files kept). Administrators only.
- Tray app: `tray-yyyyMMdd.log` in the same folder when the tray can write there, else in
  `%LOCALAPPDATA%\ClaudeGuard\logs` (the normal case for a non-elevated user). If the tray
  cannot start at all, it says so and writes `%LOCALAPPDATA%\ClaudeGuard\tray-startup-error.txt`.
- Windows Event Viewer: **Windows Logs > Application**, source `ClaudeGuard`
  (falls back to file-only logging with a startup warning if the Event Log source
  can't be created/queried, e.g. under a restrictive Group Policy - this does not
  crash the service).
- A self-test summary is logged once at every startup (`StartupSelfTestService`),
  reporting firewall/state-directory/Event Log access and configuration sanity.

## Automated tests

- `tests/ClaudeGuard.Tests` (xUnit v3) - pure-logic unit tests for the service. Runs on
  any OS with the .NET 10 runtime: `dotnet test --project tests/ClaudeGuard.Tests -c Release`.
- `tests/ClaudeGuard.Tray.Tests` - tray app tests, Windows only.
- CI: `.github/workflows/ci.yml` (Linux unit tests; Windows build with warnings as
  errors, all tests, vulnerable-package scan).

None of these tests exercise real firewall / network enforcement yet. Windows
integration tests against real WFP filters arrive with v0.1 milestone M2.

## Manual test checklist

Run these from an elevated PowerShell prompt unless noted. `Get-Service
ClaudeGuard` should show `Running` throughout except where noted.
**Close or save any work in Claude Desktop before starting** - several of these
scenarios terminate it by design.

1. **Windows reboot** - reboot with the VPN disconnected. Confirm on logon that DNS
   resolution outside loopback fails and Claude does not launch on its own; check the
   log for the fail-closed lockdown message near service start.
2. **VPN disconnected before login** - disconnect the VPN, then log off/on (or restart
   the service). Confirm lockdown is already active by the time you can interact with
   the desktop.
3. **VPN disconnected while Claude is running** - with Claude open and the VPN
   healthy, disconnect the VPN. Expect within ~2s (or within `WatchdogIntervalSeconds`
   if the disconnect doesn't fire a network-change event): "VPN lost / unhealthy" in
    the log, `DefaultOutboundAction=Block` on all firewall profiles
    (`Get-NetFirewallProfile | Select Name,DefaultOutboundAction`), DNS on other
    adapters flipped to `127.0.0.1`, and Claude/Node terminated
    (`Get-Process Claude,node` empty). With `Claude.KillProcessOnBreach: false`,
    expect Claude to instead stay running (`Get-Process Claude` non-empty) while
    every other check above still holds, plus a "VPN disconnected" tray balloon.
4. **VPN client can still redial while locked down** - with the VPN down and
   lockdown engaged, confirm the VPN client process itself can still reach the
   internet (check its own logs for a reconnect attempt, or that its executable has
   an active outbound connection: `Get-NetTCPConnection | Where OwningProcess -eq
   (Get-Process FortiClient).Id`). This is the specific failure mode this hardening
   pass fixed - verify it explicitly, don't assume it.
5. **VPN reconnect** - reconnect the VPN. Expect "VPN detected healthy", DNS and IPv6
   restored to their original values, `DefaultOutboundAction` restored to its
   pre-lockdown value on every profile, all `ClaudeGuard_*` firewall rules
   removed, and Claude auto-relaunched if it was running when it got killed.
6. **WiFi / Ethernet active without VPN** - connect only WiFi or only Ethernet, no
   VPN. Confirm `nslookup` fails (DNS locked to loopback) and a plain outbound
   connection from an unrelated app (e.g. `Test-NetConnection example.com -Port 443`)
   fails (blocked by the firewall profile default).
7. **DNS leak test** - with VPN down, run `nslookup anydomain.com` (should fail) and
   `Resolve-DnsName anydomain.com` (should fail); a browser DNS-leak-test site should
   show no working resolution outside loopback.
8. **IPv6 leak test** - with VPN down, confirm
   `Get-NetAdapterBinding -ComponentID ms_tcpip6` shows `Enabled: False` for every
   non-VPN adapter, and an IPv6 leak-test site shows no IPv6 address. Reconnect the VPN
   and confirm IPv6 is restored only on adapters where it was previously enabled.
9. **Firewall rule creation/removal** - watch
   `Get-NetFirewallRule -DisplayName 'ClaudeGuard_*'` and
   `Get-NetFirewallProfile | Select Name,DefaultOutboundAction` across a disconnect
   (profile defaults flip to Block, VPN client/adapter Allow rules and Claude/Node
   App-block rules appear) and a reconnect (profile defaults restored, all rules
   removed).
10. **Service crash recovery** - `Stop-Process` the `ClaudeGuard.exe` process
    directly (not `Stop-Service`, which is a clean stop). Confirm Windows Service
    Control Manager restarts it per the configured failure actions
    (`sc qfailure ClaudeGuard`) within ~30 seconds, and that the log shows the
    crash-safe cleanup pass running before lockdown re-engages.
11. **No second instance** - with the service running, start `ClaudeGuard.exe` by hand
    (double-click, or from a prompt without a command). It must explain that it is the
    background service, open the tray (when not elevated) and exit with code 2 without
    altering any state. `ClaudeGuard.exe --console` (developer backend) must print
    "Another instance of ClaudeGuard is already running" and exit with code 1.

Useful commands while testing:

```powershell
Get-Service ClaudeGuard
Get-ChildItem "$env:ProgramData\ClaudeGuard\logs\guardian-$(Get-Date -Format yyyyMMdd)*.log" | Sort-Object LastWriteTime | Select-Object -Last 1 | Get-Content -Wait -Tail 50
Get-NetFirewallRule | Where-Object DisplayName -like "ClaudeGuard_*"
Get-NetFirewallProfile | Select-Object Name, DefaultOutboundAction
Get-DnsClientServerAddress
Get-NetAdapterBinding -ComponentID ms_tcpip6
sc.exe qfailure ClaudeGuard
```

## A note on how this was tested

All testing so far is automated, on GitHub Actions Windows runners. Unit tests run on Linux. Integration tests cover the real service, real WFP filters, stand-in Claude programs and the official proxy cores. Nothing has been tried on a real desktop with real Claude installs or proxy GUIs yet: see [What is verified and what is not](#what-is-verified-and-what-is-not).

The inherited upstream backend (`Protection:Backend = Legacy`) is different. It kills same-user Claude processes without elevation, so running a Legacy build directly would close a running Claude Desktop. The default WFP backend never ends a process; only the user-confirmed emergency exit can, and it runs as you.

