# Local connections (loopback) policy

Status: implemented in `ClaudeGuard.Wfp` (since v0.1; current: v0.3.0-beta).
Decision records: D-020/D-024 (the "middle route", now the Balanced compatibility mode) and
D-027 (2026-12-22): **Strict is the default**; Balanced must be chosen explicitly and its
limitations are shown when it is.

## What this covers

The protected apps (Claude Desktop, the Claude Code CLI) are blocked by a persistent WFP
filter that matches the app and nothing else, so it covers connections to `127.0.0.1` and
`::1` too. Connections to the **verified proxy port** are permitted by the proxy logic
(v0.2 adds checks that the proxy is not in direct mode). This document is about every
**other** local port: IDE integrations, HTTP MCP servers, dev servers, databases.

A connection from Claude to `127.0.0.1` never passes through Clash or v2rayN, so the proxy
client's rules cannot judge it. If Claude could reach any local port, a port forwarder,
SSH tunnel or second proxy listening locally would let Claude's traffic leave the machine
without the verified proxy. Traffic of other programs is not ClaudeGuard's business and
keeps following the proxy client's rules.

## Modes

| | Strict (default) | Balanced (compatibility, opt-in) |
|---|---|---|
| Verified proxy port | permitted | permitted |
| Ports you add | permitted | permitted |
| Ports opened by programs you add (any port they pick) | permitted | permitted |
| Port whose listeners are all ordinary programs (IDE, MCP server, database, ...) | blocked | permitted after the check |
| Port where any listener is a proxy, tunnel, reverse proxy or port forwarder | blocked | blocked |
| Port whose listener cannot be identified | blocked | blocked |
| Port nobody has checked yet | blocked | blocked |

Strict mode decides nothing automatically. In practice: Claude Code's IDE integration and
HTTP MCP servers do not work until their program (for example `Code.exe`) or port is added.
Adding the program is usually enough, because IDE ports change on every start.
MCP servers that Claude starts over stdio do not use local ports and are not affected
in either mode.

Neither mode removes relay risk completely. Strict mode only permits what you added: a
program you allow is trusted for every port it opens (including if it forwards traffic),
and a port you allow is permitted whoever listens on it. An allowed port is **not** bound
to a program's identity.

### How a listener is classified (Balanced)

- **Forwarder:** a known proxy core, tunnel or forwarder by executable name (mihomo, the
  Clash cores, sing-box, xray, v2ray, hysteria, ssh, frp, gost, chisel, cloudflared, ngrok,
  socat, nginx, caddy, haproxy, WSL/Docker port relays, mitmproxy, ...), any port configured
  in `netsh interface portproxy`, plus names you add.
- **General-purpose runtime:** node, python, java, deno, bun, dotnet, ... Permitted by
  default (most HTTP MCP and dev servers are runtimes) but always flagged in status;
  an option requires these to be added explicitly.
- **Unknown:** the process could not be queried. Blocked.
- **Ordinary:** everything else.
- If several processes listen on the same port (for example one on `0.0.0.0`, one on
  `127.0.0.1`), which one receives the connection cannot be known; the port is permitted
  only if every one of them would be.

## How changes are detected

| Event | Detection | Delay |
|---|---|---|
| A permitted listener's process exits | process wait handle (event, no polling) | measured 15 ms from kill to revocation (CI, Windows Server 2025) |
| A permit is revoked while a connection is open | WFP re-authorises the flow | the open connection is cut (`ConnectionAborted`), measured |
| A new port starts listening | listener table re-read | up to the refresh interval |
| A still-running process closes a port and another program opens it | listener table re-read | up to the refresh interval |
| Listener table cannot be read | — | all local-service permits are revoked at once |

The refresh interval is configurable (default 5 s, clamped to 1–60 s). Reading the table
costs a few milliseconds of CPU.

## Known limitations (Balanced mode)

These are stated here, in the README and when Balanced mode is selected, on purpose.
Strict mode (the default) has none of the name-based or window-based gaps below, at the
cost of manual allow lists; limitations 3 and 4 apply to both modes.

1. **Windows does not announce new listening sockets.** ClaudeGuard learns about them by
   re-reading the listener table. Between two reads:
   - a **new** port is blocked (safe, but a newly started IDE or MCP server port waits up
     to one interval before Claude can use it);
   - if a process that is **still running** closes a permitted port and a forwarder opens
     the same port right away, the old permit stays until the next read, and a connection
     Claude makes in that moment can go through the forwarder and bypass the proxy.
     When the read happens, the permit is revoked and such connections are cut.
     If the old owner **exits** instead, this window does not exist (exit is an event).
   Exploiting the window needs a forwarder that takes over a specific port within seconds,
   timed with a Claude connection to that port: unlikely in normal use, more relevant to
   deliberate bypass.
2. **Classification uses executable names.** A forwarder that is renamed (or a proxy
   written as a script for a general-purpose runtime) is classified as an ordinary
   program or a runtime and permitted. Set "runtimes need approval" or use Strict mode
   if this matters to you.
3. **Programs you allow are trusted for every port they open,** including if they
   themselves forward traffic (VS Code's own port forwarding, for example).
4. **Ports you allow are permitted whoever listens on them.**
5. Only TCP to `127.0.0.1` and `::1` is considered. Connections to other loopback
   addresses (`127.0.0.2`, ...) or to the machine's own LAN address stay blocked.

## Possible future improvements (not implemented)

- Event-driven discovery of new ports through WFP network events (a blocked Claude
  connection to an unchecked local port triggers an immediate check). Being evaluated;
  it must not require enabling machine-wide event auditing.
- Matching forwarders by code signature in addition to the name.
- Asking the user the first time Claude reaches a new local program.
