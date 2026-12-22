# Installer

`ClaudeGuardSetup.exe` is a one-click Windows installer built with
[Inno Setup](https://jrsoftware.org/isinfo.php).

## Why Inno Setup

- **No installer-specific runtime for end users.** MSIX requires a signing identity
  and app packaging infrastructure; WiX/MSI is heavier to author and still expects
  familiarity with Windows Installer concepts. Inno Setup compiles to a single,
  ordinary `.exe` that anyone can double-click - no separate framework to install
  first, which directly matches "no manual PowerShell commands required" and "one-click
  installation."
- **Sufficient scripting for this project's actual needs.** The custom logic required
  here - stop/replace an existing service before reinstalling, register the service
  with `sc.exe`, create Start Menu/Desktop shortcuts, launch the Tray app afterward,
  and run a clean restore on uninstall - is a handful of `[Run]`/`[UninstallRun]`
  entries and a small `[Code]` block. It does not need MSIX's or WiX's much larger
  feature surface.
- **Widely available and simple to install on the build machine**:
  `winget install JRSoftware.InnoSetup`.

## Rebuilding the installer

On a Windows machine with the **.NET 10 SDK** and **Inno Setup 6** installed:

```powershell
winget install JRSoftware.InnoSetup   # if not already installed
cd installer
.\build-installer.ps1
```

This publishes both the service and Tray app (Release, win-x64, framework-dependent)
into `installer\staging\`, then compiles `ClaudeGuard.iss` into
`installer\Output\ClaudeGuardSetup.exe`.

Neither `staging\` nor `Output\` are committed to source control (see `.gitignore`) -
they are build output, regenerated from `ClaudeGuard.iss` and the current source
every time.

## What the installer does

Equivalent to running `install.ps1`, but end users need only the .NET 10 **runtime**
(not the SDK), and get a familiar installer/uninstaller experience:

1. Stops and removes any existing `ClaudeGuard` service/Tray process (safe
   reinstall/upgrade).
2. Copies the published service + Tray app to `C:\Program Files\ClaudeGuard`.
3. Creates and ACL-locks the `%ProgramData%\ClaudeGuard` state directory
   (Administrators + SYSTEM only).
4. Registers the Windows Service (`sc.exe create`, Automatic start, LocalSystem),
   configures failure recovery (restart on every failure, 30s delay), and starts it.
5. Creates Start Menu shortcuts (Tray app, Uninstall) and a Startup-folder shortcut so
   the Tray app launches at every logon; a Desktop shortcut is offered as an optional,
   unchecked task during setup.
6. Launches the Tray app immediately (optional, checked by default on the final wizard
   page).

## What the uninstaller does

Runs `ClaudeGuard.exe --panic-reset` (the same service-independent, idempotent
restore routine backing the Tray app's Emergency Restore button) **before** removing
any files, so DNS, IPv6, and firewall state are always restored to normal - then stops
and deletes the service and removes the installed files and shortcuts. Reachable via
**Settings > Apps** or the Start Menu "Uninstall ClaudeGuard" shortcut.
