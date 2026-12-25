# First use: check before you rely on it

[中文版](first-use.zh-CN.md)

ClaudeGuard has been tested only by automated CI. It has not yet been tried on a real
desktop with real Claude apps and a real proxy client. This guide is a careful first run
in two steps.

1. **Observe**: protection off for a short time. ClaudeGuard only reports what it would do.
2. **Protect**: protection on. You check that it blocks and permits when it should.

It takes about 30 minutes of active checking. You can stop at any point, and every step
can be undone.

## Before you start: how to undo anything

| Situation | What to do |
|---|---|
| End observe mode early | Tray menu: **End observe mode now**, or `ClaudeGuard.exe --observe stop` |
| Claude blocked by an emergency block | Tray menu: **Release the emergency block**, or `ClaudeGuard.exe --control release` |
| Claude blocked and you want it back now | Tray menu: **Turn protection off (Claude keeps running)...** |
| Remove ClaudeGuard completely | Windows Settings > Apps > ClaudeGuard > Uninstall. The uninstaller removes its WFP filters; Claude's network access returns to normal. |

ClaudeGuard never ends Claude, changes your proxy settings or touches DNS. While observe mode is
on, your proxy client is the only thing between Claude and the network. That is how things are
without ClaudeGuard.

## 0. Install

1. Download `ClaudeGuardSetup-<version>.exe` and `SHA256SUMS.txt` from the release page.
2. Check the hash in PowerShell. The output must match the line in `SHA256SUMS.txt`:
   `(Get-FileHash .\ClaudeGuardSetup-<version>.exe -Algorithm SHA256).Hash.ToLower()`
3. Install the [.NET 10 Desktop Runtime](https://dotnet.microsoft.com/download/dotnet/10.0)
   if you do not have it, then run the installer as administrator. It is not code-signed yet,
   so SmartScreen will warn.
4. The tray icon appears. The first time, it asks which network form to require (TUN, local
   proxy or either). If unsure, choose the one you normally use.

## 1. Observe (about 2 hours, protection OFF)

Tray menu: **First-use check: observe mode (protection off)...** Read the notice, then choose
2 hours (Yes) or 8 hours (No). Windows asks for administrator approval. On the command line:
`ClaudeGuard.exe --observe start 2`.

While it runs the tray icon is **orange**. Its tooltip says *NOT protected: observe mode*,
followed by *Would permit: ...* or *Would block: ...*.

Use Claude as you normally do, with your proxy client as usual. Then work through these, and
note what the tooltip says for each one:

| # | Do this | Expected "would" |
|---|---|---|
| 1 | Proxy client on, TUN on, Claude Desktop open | Would permit: the TUN interface |
| 2 | Same, with Claude Code in a terminal (`claude`) | Same; Claude Code is listed among the protected apps in **Open Status** |
| 3 | Switch node in the proxy client | Still would permit (may show "confirming" for a second) |
| 4 | Turn TUN off in the client (system proxy only) | Would permit the local proxy port if your network form allows it; otherwise would block |
| 5 | Set the client to direct / global DIRECT mode | Would block: the proxy routes DIRECT |
| 6 | Quit the proxy client | Would block: no verified path |
| 7 | Start it again | Would permit within a few seconds |
| 8 | Sleep the PC and wake it | Would permit again after waking |
| 9 | Change network (another Wi-Fi, or unplug and replug) | Would permit again after the change |

**Open Status** in the tray shows the full facts: which Claude programs are protected, what
proxy client and cores were recognised, and the notes on what was and was not checked.

If a row looks wrong, that is exactly what this step is for. Create a diagnostics report
(section 3) before you change anything.

## 2. Protect (protection ON)

Tray menu: **End observe mode now (protect Claude again)**. It also ends by itself when the
time is up. The icon turns **green** (verified path) or **red** (blocked, with the reason).

Check the important cases with protection on:

| # | Do this | Expected |
|---|---|---|
| 1 | Proxy and TUN on, use Claude | Works normally; icon green |
| 2 | Quit the proxy client | Claude cannot connect within seconds; icon red, "no verified path"; Claude keeps running |
| 3 | Start the proxy client again | Claude works again within a few seconds, without restarting it |
| 4 | Client in DIRECT mode | Claude blocked; icon red, "the proxy routes DIRECT" |
| 5 | Other apps (browser, games) | Never affected; only Claude is protected |

## 3. Create a diagnostics report and send it

Tray menu: **Create a diagnostics report (to read, then share)**. It opens a file. Read it,
then paste it into your feedback. On the command line: `ClaudeGuard.exe --feedback-report --out report.json`.

The report contains whitelisted fields only:
- ClaudeGuard's state and reasons;
- the file names of the protected Claude programs, but not their folders;
- the proxy client, core names and versions;
- the TUN and mode facts;
- the settings, with networks reduced to counts.

Full paths, IP addresses, user names, controller endpoints and node names are removed.
ClaudeGuard never reads chats, tokens, subscriptions or node settings, so they cannot appear.

Useful feedback includes:
- which row of section 1 or 2 did not match, and what you saw instead;
- your Windows version, proxy client and version, and whether TUN was on;
- the diagnostics report from just after it happened.
