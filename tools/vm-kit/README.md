# ClaudeGuard VM test kit (D-025 / D-026)

Measurements that need a real Windows 11 machine with the proxy clients: who sends DNS
for Claude's domain names and through which adapter (D-025), and which sockets Claude's
processes listen on (D-026). Nothing here changes ClaudeGuard's protection; the kit only
reads and measures.

**Test VM only.** The kit changes system state for the duration of a run (DNS Client
operational log, the "Filtering Platform Connection" audit policy, pktmon filters) and
flushes the DNS cache; an interrupted run (power loss, killed shell) can leave those
changes behind. It refuses to run without `-ConfirmTestVm`. On an everyday computer use
`ClaudeGuard.exe --diagnose`, the read-only Host-Safe report, instead.

Get the kit: the `claudeguard-vm-kit` artifact of a CI run (it contains this folder plus
`bin\ClaudeGuard.TestProbe.exe`, self-contained, no .NET needed). Unzip to
`C:\ClaudeGuardTest\vm-kit\`. Run from an **elevated Windows PowerShell**:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
cd C:\ClaudeGuardTest\vm-kit
```

## D-025: DNS leak scope

Run once per proxy state; set the state up first, then name it with `-Label`:

| Label | Proxy state |
|---|---|
| `none` | no proxy client running |
| `clash-tun` | Clash Verge Rev, TUN mode on (default dns-hijack) |
| `v2rayn-singbox-tun` | v2rayN, sing-box core, TUN on |
| `v2rayn-xray-singbox` | v2rayN, Xray core + sing-box TUN |
| `v2rayn-xray-tun` | v2rayN, Xray core with its own TUN |
| `v2rayn-xray-tun-blockleak` | as above with `autoSystemWfpBlockLeak` = dns |

```powershell
.\Invoke-VmKit.ps1 -Scenario dns -Label clash-tun -ConfirmTestVm
```

Optional (allowed in the test VM, never signed in): `-ClaudeLaunch desktop` starts Claude
Desktop to its sign-in screen for 30 s. Claude may still contact Anthropic at start-up
(update checks, telemetry); nothing here assumes that traffic is anonymous. The kit
refuses to launch while any Claude process is already running, and closes only the Claude
processes it started. There is no CLI option: `claude update` installs updates, so it is
not a harmless probe.

## D-026: listener inventory

In the test VM, with Claude never signed in:

```powershell
.\Invoke-VmKit.ps1 -Scenario listeners -ListenMinutes 5 -ClaudeLaunch desktop -Label clash-tun -ConfirmTestVm
```

The kit starts Claude Desktop, leaves it at its sign-in screen while it samples, then
closes the processes it started. To include the CLI, run `claude` in another window
meanwhile and leave it at its sign-in prompt. Listeners that only appear after sign-in
(OAuth callback, MCP, IDE integration) are not covered by this run.

The inventory is read-only; without `-ClaudeLaunch` it samples whatever Claude processes
are already running.

## What is collected (and what is not)

- Collected: OS version; adapter names, status and whether they look like a TUN; DNS
  server **classes** (loopback / private / fake-ip / public, never addresses); names of
  running proxy client processes (fixed list); NRPT and DoH rule **counts**; resolve
  results (ok, number of addresses, time) for `api.anthropic.com`, `claude.ai`,
  `statsig.anthropic.com`, `www.msftconnecttest.com`; DNS Client log events **for those
  names only**, with addresses replaced by classes; pktmon per-adapter packet counters for
  ports 53/853 (counters only, no packets); applications that sent port 53/853 traffic
  (file name, allowed/blocked, destination class); Claude processes' listening sockets
  (protocol, port, address class, process name).
- Not collected: packet contents, other domain names, proxy configuration, nodes,
  subscriptions, passwords, Claude account data, chats, browsing history.
- Restored after a completed run: DNS Client operational log enabled state, the
  "Filtering Platform Connection" audit setting. pktmon is used only when it has no
  filters and no running session; the kit then removes only what it added.
- Not restored: the DNS cache (flushed before each measured lookup).

Results: `results\claudeguard-vmkit-<label>-<time>.zip`. Open `result.json` and review
it before sending it back.
