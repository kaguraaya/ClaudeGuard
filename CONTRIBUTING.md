# Contributing to ClaudeGuard

Thanks for considering a contribution. This is a security-sensitive tool (a fail-closed
network kill switch), so please read [SECURITY.md](SECURITY.md) and
[ARCHITECTURE.md](ARCHITECTURE.md) before making changes - they explain the threat
model and design decisions (several of which look like they could be "simplified" but
exist specifically to close a leak path found during development).

## Before you start

- **Open an issue first** for anything beyond a small fix - especially changes to
  `FirewallGuardService`, `DnsGuardService`, `IPv6GuardService`, or
  `VpnGuardianWorker`. These implement the actual kill-switch guarantee; a change that
  looks like a cleanup can silently reopen a leak window.
- Check `ARCHITECTURE.md`'s "Design notes / trade-offs" sections before "fixing"
  something that looks odd - e.g. the interface-lockdown vs. default-deny firewall
  design, the fail-closed startup sequence, or why stopping the service doesn't
  restore anything. Each of those is deliberate.

## Development setup

- .NET 10 SDK (pinned by `global.json`). Package versions are managed centrally in
  `Directory.Packages.props`; shared build settings live in `Directory.Build.props`.
- Running the service and Tray app requires Windows. Building does not: the projects set
  `EnableWindowsTargeting`, so they compile on Linux/macOS too.
- Open `ClaudeGuard.sln` or build from the command line:

  ```powershell
  dotnet build ClaudeGuard.sln -c Release
  # Service unit tests: any OS with the .NET 10 runtime
  dotnet test --project tests/ClaudeGuard.Tests -c Release
  # Everything, including the WPF tray tests: Windows only
  dotnet test --solution ClaudeGuard.sln -c Release
  ```

- Tests use xUnit v3 on Microsoft.Testing.Platform (selected in `global.json`).
- CI (`.github/workflows/ci.yml`) runs the unit tests on Linux and the full build
  (warnings as errors), all tests and a vulnerable-package scan on Windows.

- The service and Tray app both require elevation (Administrator) to actually
  exercise their DNS/firewall/IPv6/process logic. Running either non-elevated for a
  quick smoke test is fine for checking DI wiring and startup, but every privileged
  operation will fail (harmlessly - logged, not crashing) without elevation.

  **Be careful running the built executables directly on your own machine**: the
  default configuration matches process name "Claude", and process termination does
  not require elevation for same-user processes - a non-elevated test run **will**
  close any currently-running Claude Desktop instance on the machine you run it on.

## Pull requests

- Keep changes focused - one concern per PR.
- Add or update unit tests in `tests/ClaudeGuard.Tests` for any pure logic
  change (adapter matching, options defaults, DTOs, PowerShell-escaping helpers,
  etc). Logic that depends on live DNS/firewall/IPv6/process state generally can't be
  meaningfully unit tested - update the manual test checklist in `README.md` instead.
- Run `dotnet build -c Release` and `dotnet test` before submitting - both must be
  clean (no warnings, no failing tests).
- Describe what you tested manually and how, especially for anything touching the
  guard services or the worker's state machine.

## Reporting a security issue

Please do not open a public issue for a suspected leak/bypass vulnerability. See
[SECURITY.md](SECURITY.md) for the threat model this project does and does not cover,
and open a private security advisory (GitHub Security tab) or contact the maintainer
directly instead.

## Code style

- Match the existing style: minimal comments (only where the *why* isn't obvious from
  the code), no speculative abstractions, explicit over clever.
- Prefer extending an existing guard service's interface over adding a new
  cross-cutting mechanism, unless the new concern is genuinely independent (as, e.g.,
  `VpnClientDiscoveryService` and `BackupBundleService` were).
