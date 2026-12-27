# First use: check before you rely on it

[中文版](first-use.zh-CN.md)

ClaudeGuard has been tested only by automated CI. It has not yet been tried on a real
desktop with real Claude apps and a real proxy client. This guide is a careful first run
in two steps.

1. **Observe**: protection off for a short time. ClaudeGuard only reports what it would do.
2. **Protect**: protection on. You check that it blocks and permits when it should.

The aim is to collect **everything the next development steps need in one round**, so
no second round is needed. It takes about an hour of active steps spread over a day; the
rest of the time you use the computer as usual. You can stop at any point, and every step
can be undone.

Throughout, ClaudeGuard writes a timeline: each decision, what triggered it (a network
change, sleep and wake, a proxy core start), and which way Claude's own connections
actually went (the TUN, the local proxy port, or another network interface). The final
report carries this timeline and a summary, so you do not need to write anything down.

## The whole round at a glance

Download from <https://github.com/kaguraaya/ClaudeGuard/releases>: take the latest pre-release (now v0.3.2-beta), `ClaudeGuardSetup-<version>.exe` and `SHA256SUMS.txt`.

| Step | Your time | Total time | What to do | Best done meanwhile |
|---|---|---|---|---|
| 0. Install | about 10 min | 10 min | Check the hash, install the .NET 10 Desktop Runtime if needed, run the installer, choose the network form when asked | Set your proxy client up as usual and make sure Claude works normally first |
| 1a. Observe: the steps | about 40 min | about 40 min | Start observe mode for 8 hours, do O1–O12, marking each step in the tray first, about 30 s apart | Really use Claude at each step (ask a question, have Claude Code do a small task), so there is connection data |
| 1b. Observe: normal use | 0 | rest of the 8 hours | Nothing | Work as usual, ideally including a sleep or a night; anything odd: **Something looked wrong just now** |
| 2. Protect | about 10 min | at least 1 day (24 h) | Protection comes back when observe mode ends; do P1–P5, marking each first | Use Claude and other programs as usual; if blocked wrongly, mark it first, then undo as below |
| 3. Report | about 5 min | 5 min | Create the diagnostics report from the tray (accept the admin prompt), read it, send it | Rename the adapter names (for example to "Wi-Fi") first if you prefer |

In total: about 1 hour of your time over about 1.5 days. You can stop or undo at any point, as below.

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

1. Download `ClaudeGuardSetup-<version>.exe` and `SHA256SUMS.txt` of the latest pre-release from the [release page](https://github.com/kaguraaya/ClaudeGuard/releases).
2. Check the hash in PowerShell. The output must match the line in `SHA256SUMS.txt`:
   `(Get-FileHash .\ClaudeGuardSetup-<version>.exe -Algorithm SHA256).Hash.ToLower()`
3. Install the [.NET 10 Desktop Runtime](https://dotnet.microsoft.com/download/dotnet/10.0)
   if you do not have it, then run the installer as administrator. It is not code-signed yet,
   so SmartScreen will warn.
4. **Launch ClaudeGuard now** on the installer's last page is ticked: Finish opens ClaudeGuard's
   status window. The first time, it asks which network form to require (TUN, local proxy or
   either). If unsure, choose the one you normally use.
5. Later, open **"ClaudeGuard" from the Start menu**. The tray icon, a shield, is in the notification area (its color and glyph show the state: green check protected, yellow dots checking, red bar blocked, purple "!" fault, orange pause observe mode, gray cross service not running);
   on Windows 11 it may be hidden under the **^** arrow (drag it onto the taskbar to keep it
   visible). **Do not double-click `ClaudeGuard.exe`** in the install folder: it is the background
   service; started by hand it only explains this and opens the tray.
6. If the tray cannot start, it says so and writes the reason to
   `%LOCALAPPDATA%\ClaudeGuard\tray-startup-error.txt`: send that file.

## 1. Observe (choose 8 hours, protection off)

Tray menu: **First-use check: observe mode (protection off)...**. Read the notice and choose
**8 hours (No)**; Windows asks for administrator approval. From the command line:
`ClaudeGuard.exe --observe start 8`.

Choose 8 hours so that ordinary use after the steps, and a sleep or a night, are recorded
too. You can end it early at any time.

While it runs, the tray icon is **orange** and its tooltip says *NOT protected: observe mode*,
followed by *Would permit: ...* or *Would block: ...*.

### 1a. The steps (about 40 minutes)

**Before each step**, click the matching item in the tray menu **First-use: mark the step I
am doing now**, then do the step. From the command line, for example:
`ClaudeGuard.exe --observe mark "O4: TUN off - system proxy only"`. The mark goes into the
timeline, and the report lists what happened in the 3 minutes after each step, so you do not
need to copy the tooltip.

Wait about 30 seconds after each step before the next one. Skip anything you never use
(for example, TUN if you never turn it on).

| Mark | Do this | Expected "would" |
|---|---|---|
| O1 | Turn on TUN in your proxy client, open Claude Desktop and ask a question | Would permit: the TUN interface |
| O2 | Use Claude Code (`claude`) in a terminal for a small task | Same |
| O3 | Switch the proxy node in the client | Still would permit (may briefly show "confirming") |
| O4 | Turn TUN off, system proxy only, and use Claude again | Would permit the local proxy port if your network form allows it, else would block |
| O5 | Switch the client to direct mode, or DIRECT in global mode | Would block: proxy is DIRECT |
| O6 | Quit the proxy client | Would block: no verified path |
| O7 | Start the proxy client again, in your usual mode | Back to would permit within seconds |
| O8 | Put the computer to sleep, wake it after a minute | Back to would permit after waking |
| O9 | Change network (other Wi-Fi, or unplug and replug the cable) | Back to would permit after the change |
| O10 | Quit Claude Desktop completely and open it again; update it if offered | Still would permit; a new version is protected automatically |
| O11 | Restart the computer (observe mode continues after the restart) | Would permit again once the proxy is up |
| O12 | Back to your usual setup | Would permit |

**Whenever something looks wrong** (a result differs from the expected one, Claude cannot
connect, an odd message), click **Something looked wrong just now** in the tray menu and
carry on.

### 1b. The rest of the time: use it as usual

After O12, leave it alone and use the computer and Claude as usual, including sleep or a
night. Observe mode ends by itself when its time is up, and the protect stage in section 2
begins.

## 2. Protect (after observe mode, for at least a day)

Observe mode ends by itself when its time is up. To start this stage earlier, choose
**End observe mode now (protect Claude again)** in the tray menu. The icon then turns
**green** (verified path) or **red** (blocked, with the reason).

Again, **mark each step before you do it**:

| Mark | Do this | Expected |
|---|---|---|
| P1 | Use Claude with your usual setup | Works; icon green |
| P2 | Quit the proxy client | Within seconds Claude cannot connect; icon red, "no verified path"; Claude keeps running |
| P3 | Start the proxy client again | Back within seconds, without restarting Claude |
| P4 | Switch the client to DIRECT | Claude blocked; icon red, "proxy is DIRECT"; then switch back to your usual mode |
| P5 | Use other programs (browser, games) | Not affected; only Claude is protected |

Then use it as usual for at least a day. When Claude is blocked or something is misjudged,
click **Something looked wrong just now**. If you need Claude back at once, use the undo
table at the top.

## 3. Make the report and send it (once)

After a day of the protect stage, choose **Create a diagnostics report (to read, then
share)** in the tray menu. Windows asks for administrator approval: with it, the report
includes the service log; without it, the report is still made, without the log. It opens
when ready: read it, then send it.

From the command line (administrator PowerShell):
`ClaudeGuard.exe --feedback-report --out report.json`.

**The report contains:**
- The timeline of sections 1 and 2, and a summary:
  - how long each state lasted;
  - what happened in the 3 minutes after each mark;
  - how long each kind of event took to reach a decision;
  - which way Claude's connections went in each state;
  - suspects: Claude connections outside the verified path while ClaudeGuard permitted.
- **Incidents**: each change from working to not working is recorded on its own. Each one
  holds:
  - the situation, and the likely trigger in the 15 seconds before;
  - what ClaudeGuard did: permit revoked or granted, filters checked or repaired,
    re-verifications, and the causes in turn;
  - how long until it worked again, and the situation after;
  - whether it came back within 2 minutes;
  - which way Claude's connections went during it and after.

  Incidents are of four kinds: protection (a proxy went away), fault, your own action
  (emergency block) and policy (a network not approved), so an expected block is not taken
  for a fault.
- **Objective facts**, written on each change and at least every 30 minutes: proxy client and
  core versions, TUN and mode, what the controller answered, what was and was not checked;
  each up interface's type and name, IPv4 / IPv6, gateway, DNS server count and default route;
  the WFP filters; the DNS exposure check; running Claude processes; settings; ClaudeGuard's own
  footprint.
- How long after each service start ClaudeGuard was working, including the start after a
  crash or power loss.
- Windows build, .NET version, Claude executables by file name and version, proxy client and
  core names and versions, TUN and mode, settings (networks as counts only).
- Warnings and errors from the service log (redacted), and the long-run memory, handle and
  CPU summary.

**The report does not contain:**
- Full paths, IP addresses or user names: they are removed, and a path keeps its file name only.
- The far end of Claude's connections: they are classified only by their local end (which
  network interface or local port). Remote addresses are never stored.
- Chat content, tokens, subscriptions, node names or node settings: ClaudeGuard never reads
  them, so they cannot be in the report.

Network interfaces appear as type and name, for example "Wireless80211 'Intel(R) Wi-Fi 6
AX201'", to tell a TUN adapter from a physical one. If you prefer, change the name to "Wi-Fi"
before sending.

The timeline keeps about 8 MB at most; older entries are overwritten. The timeline and the
log are readable by administrators only. They stay in `C:\ProgramData\ClaudeGuard` after an
uninstall; delete that folder if you do not want them.
