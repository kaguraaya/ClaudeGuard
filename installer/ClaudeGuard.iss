; Inno Setup script for ClaudeGuard.
;
; Chosen over MSIX/WiX/Squirrel because: it needs no separate runtime (WiX toolset
; install, MSIX packaging identity/signing infra) beyond the Inno Setup compiler
; itself, produces a single familiar .exe installer/uninstaller pair non-technical
; users already know how to run, and its [Code] Pascal scripting is sufficient for
; the modest custom logic needed here (stop/replace an existing service, launch the
; Tray app post-install) without pulling in a heavier toolchain.
;
; This script does NOT run `dotnet publish` itself - see build-installer.ps1, which
; publishes both projects into .\staging first (so end users never need the .NET SDK,
; only the already-required .NET 10 runtime), then invokes ISCC against this script.

#define AppName "ClaudeGuard"
; The build script passes the version from Directory.Build.props (/DAppVersion, /DAppNumericVersion).
#ifndef AppVersion
  #define AppVersion "0.0.0-local"
#endif
#ifndef AppNumericVersion
  #define AppNumericVersion "0.0.0.0"
#endif
#define AppPublisher "ClaudeGuard Contributors"
#define AppExeName "ClaudeGuard.exe"
#define TrayExeName "ClaudeGuard.Tray.exe"
#define ServiceName "ClaudeGuard"
; The service's own environment (v0.3 footprint): a 4 MB gen0 GC budget (hex value).
; The default budget follows the CPU cache size and let the service grow to ~31-96 MB on
; CI runners; with this it stays ~19 MB. Env-only GC knob (no runtimeconfig name).
; Keep in step with install.ps1 (a unit test checks).
#define ServiceEnvironment "DOTNET_GCgen0size=400000"
; Stops the service and waits (up to 60 s) until it is stopped and its process has exited
; (sc stop only asks). Passed by build-installer.ps1 as PowerShell -EncodedCommand
; arguments, so no quoting has to survive ISPP, [Run] and Pascal strings.
#ifndef StopAndWait
  #error Build with build-installer.ps1 (defines StopAndWait)
#endif

[Setup]
AppId={{B7B6E6C1-6E6E-4B7C-9B7C-2C1F6E7A9A11}
AppName={#AppName}
AppVersion={#AppVersion}
VersionInfoVersion={#AppNumericVersion}
VersionInfoProductTextVersion={#AppVersion}
VersionInfoTextVersion={#AppVersion}
AppPublisher={#AppPublisher}
AppPublisherURL=https://github.com/kaguraaya/ClaudeGuard
DefaultDirName={autopf}\ClaudeGuard
DefaultGroupName=ClaudeGuard
DisableProgramGroupPage=yes
OutputDir=Output
OutputBaseFilename=ClaudeGuardSetup
Compression=lzma2
SolidCompression=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
UninstallDisplayIcon={app}\{#TrayExeName}
SetupIconFile=..\assets\app-icon.ico
WizardStyle=modern
DisableWelcomePage=no
SetupLogging=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a &desktop shortcut for the Tray app (optional)"; GroupDescription: "Additional shortcuts:"; Flags: unchecked

[Files]
; Populated by build-installer.ps1 via `dotnet publish` into .\staging before this
; script is compiled - both the service and the Tray app publish (framework-dependent,
; win-x64) into the same folder, since they are designed to be co-located (see
; ARCHITECTURE.md / GuardianLocator.FindExecutablePath).
Source: "staging\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\ClaudeGuard"; Filename: "{app}\{#TrayExeName}"; WorkingDir: "{app}"
Name: "{group}\Uninstall ClaudeGuard"; Filename: "{uninstallexe}"
Name: "{autodesktop}\ClaudeGuard"; Filename: "{app}\{#TrayExeName}"; WorkingDir: "{app}"; Tasks: desktopicon
; Auto-start the Tray app at every logon (All Users Startup folder) - matches
; install.ps1's behavior. A user can remove this themselves by deleting the shortcut,
; without needing to touch the registry.
; --background: start quietly in the notification area (opened by hand, the tray shows its window).
Name: "{commonstartup}\ClaudeGuard Tray"; Filename: "{app}\{#TrayExeName}"; Parameters: "--background"; WorkingDir: "{app}"

[Run]
Filename: "{sys}\sc.exe"; Parameters: "create {#ServiceName} binPath= ""{app}\{#AppExeName}"" start= auto obj= LocalSystem DisplayName= ""{#AppName}"""; Flags: runhidden waituntilterminated; StatusMsg: "Registering Windows Service..."
Filename: "{sys}\sc.exe"; Parameters: "description {#ServiceName} ""[v0.1.0-dev] Per-application network constraint for Claude Desktop / Claude Code: blocks Claude (found automatically) with WFP unless a verified proxy path is permitted. Does not change DNS, IPv6 or firewall defaults and never kills processes."""; Flags: runhidden waituntilterminated
Filename: "{sys}\reg.exe"; Parameters: "add ""HKLM\SYSTEM\CurrentControlSet\Services\{#ServiceName}"" /v Environment /t REG_MULTI_SZ /d ""{#ServiceEnvironment}"" /f"; Flags: runhidden waituntilterminated
Filename: "{sys}\sc.exe"; Parameters: "failure {#ServiceName} reset= 86400 actions= restart/30000/restart/30000/restart/30000"; Flags: runhidden waituntilterminated; StatusMsg: "Configuring service recovery..."
Filename: "{sys}\sc.exe"; Parameters: "failureflag {#ServiceName} 1"; Flags: runhidden waituntilterminated
Filename: "{sys}\sc.exe"; Parameters: "start {#ServiceName}"; Flags: runhidden waituntilterminated; StatusMsg: "Starting service..."
; Ticked by default and run as the signed-in user (not elevated): without it nothing visible
; appears until the next logon (v0.3.3 field report).
Filename: "{app}\{#TrayExeName}"; WorkingDir: "{app}"; Description: "Launch ClaudeGuard now (opens its status window)"; Flags: postinstall nowait skipifsilent runasoriginaluser

[UninstallRun]
; Runs BEFORE files are removed (the exe is still present on disk at this point).
; The service is stopped FIRST: while it runs it repairs its WFP blocks within
; milliseconds. --panic-reset then removes every WFP object under ClaudeGuard's own
; provider and restores the inherited backend's DNS/IPv6/firewall changes only if its
; backup files exist, so uninstalling never leaves an app blocked or a setting changed.
Filename: "{sys}\taskkill.exe"; Parameters: "/IM {#TrayExeName} /F"; Flags: runhidden waituntilterminated; RunOnceId: "KillTray"
; Stop-Service waits until the service has really stopped (sc stop only asks).
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "{#StopAndWait}"; Flags: runhidden waituntilterminated; RunOnceId: "StopService"
Filename: "{app}\{#AppExeName}"; Parameters: "--panic-reset"; Flags: runhidden waituntilterminated; RunOnceId: "PanicReset"
Filename: "{sys}\sc.exe"; Parameters: "delete {#ServiceName}"; Flags: runhidden waituntilterminated; RunOnceId: "DeleteService"

[Code]
// The tray is a WPF app: it needs the .NET 10 *Desktop* Runtime. The service runs on the
// plain .NET Runtime, so without the Desktop Runtime protection works but the tray never
// opens. Checked here so that is said before installing, not discovered afterwards.
function DesktopRuntimeInstalled(): Boolean;
var
  FindRec: TFindRec;
  Names: TArrayOfString;
  I: Integer;
begin
  Result := False;
  if FindFirst(ExpandConstant('{commonpf64}\dotnet\shared\Microsoft.WindowsDesktop.App\10.*'), FindRec) then
  begin
    Result := True;
    FindClose(FindRec);
    Exit;
  end;
  if RegGetValueNames(HKLM64, 'SOFTWARE\dotnet\Setup\InstalledVersions\x64\sharedfx\Microsoft.WindowsDesktop.App', Names) then
    for I := 0 to GetArrayLength(Names) - 1 do
      if Copy(Names[I], 1, 3) = '10.' then
        Result := True;
end;

function InitializeSetup(): Boolean;
begin
  Result := True;
  if not DesktopRuntimeInstalled() then
    // In a silent install (/SUPPRESSMSGBOXES) the default answer, Yes, continues.
    Result := SuppressibleMsgBox(
      'The .NET 10 Desktop Runtime (x64) was not found.' + #13#10 + #13#10 +
      'ClaudeGuard''s protection service will still work, but its tray app (status, menu, settings) will not open until it is installed: ' +
      'https://dotnet.microsoft.com/download/dotnet/10.0 (".NET Desktop Runtime", x64).' + #13#10 + #13#10 +
      'Continue installing anyway?',
      mbConfirmation, MB_YESNO, IDYES) = IDYES;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  ResultCode: Integer;
  StateDir: String;
begin
  if CurStep = ssInstall then
  begin
    // Stop/remove any existing installation first, so re-running this installer (an
    // upgrade/repair) is safe - mirrors install.ps1's "safe to re-run" behavior.
    // Errors are expected and harmless if no prior installation exists.
    Exec(ExpandConstant('{sys}\taskkill.exe'), '/IM {#TrayExeName} /F', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    // Wait until the old service process has really exited: sc stop only asks, and a
    // new instance started while the old one is still shutting down exits at once
    // (single-instance mutex). Fallback for a missing PowerShell: sc stop + fixed wait.
    if not Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'), ExpandConstant('{#StopAndWait}'), '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
    begin
      Exec(ExpandConstant('{sys}\sc.exe'), 'stop {#ServiceName}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
      Sleep(5000);
    end;
    Exec(ExpandConstant('{sys}\sc.exe'), 'delete {#ServiceName}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    Sleep(1000);

    // Create + lock down the ProgramData state directory exactly as install.ps1 does
    // (DNS/IPv6/firewall backups and known-path caches should not be world-writable).
    // Done here, while no service runs: the [Run] entries that start the new service come
    // before ssPostInstall, and a service reading its files while the ACL changes can be
    // denied and stop (seen in CI, v0.3.3).
    StateDir := ExpandConstant('{commonappdata}\ClaudeGuard');
    ForceDirectories(StateDir + '\logs');
    // /reset first: an extra entry added later (Explorer's "Continue" button grants the
    // signed-in user access) would otherwise survive a reinstall (v0.3.3 field report).
    // Grant before removing inheritance, so SYSTEM and Administrators never lose access.
    Exec(ExpandConstant('{sys}\icacls.exe'), '"' + StateDir + '" /reset /t /c /q', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    Exec(ExpandConstant('{sys}\icacls.exe'), '"' + StateDir + '" /grant *S-1-5-18:(OI)(CI)F', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    Exec(ExpandConstant('{sys}\icacls.exe'), '"' + StateDir + '" /grant *S-1-5-32-544:(OI)(CI)F', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    Exec(ExpandConstant('{sys}\icacls.exe'), '"' + StateDir + '" /inheritance:r', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  end;

end;
