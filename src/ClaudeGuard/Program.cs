using System.Diagnostics;
using System.Text.Json;
using System.Threading;
using ClaudeGuard;
using ClaudeGuard.Options;
using ClaudeGuard.Protection;
using ClaudeGuard.Wfp;
using ClaudeGuard.Services;
using Microsoft.Extensions.Options;
using Serilog;
using Serilog.Events;

// --- Read-only modes: run before anything below creates log files or an event source ---
if (args.Contains("--diagnose", StringComparer.OrdinalIgnoreCase))
{
    // Host-Safe diagnostics: changes nothing, sends nothing, starts nothing (see HostSafeDiagnostics).
    return ClaudeGuard.HostSafe.HostSafeDiagnostics.Run(args);
}

if (args.Contains("--observe-proxy", StringComparer.OrdinalIgnoreCase))
{
    // Read-only: what the proxy clients actually run, including their local controllers
    // (GET requests on Clash Verge Rev's named pipe and on v2rayN's sing-box API port).
    // Does not change protection.
    // With the shipped settings (appsettings.json Protection:Path, including CustomCore and the
    // network policy) it also shows what would be permitted now. A custom core can be tried
    // before it is configured: --custom-core <exe> --custom-controller pipe:NAME|127.0.0.1:PORT
    // [--custom-tun <alias>] [--custom-port <port>]. The rule check is not run here.
    var pathOptions = new Microsoft.Extensions.Configuration.ConfigurationBuilder()
        .SetBasePath(AppContext.BaseDirectory)
        .AddJsonFile("appsettings.json", optional: true)
        .Build()
        .GetSection("Protection:Path").Get<PathVerificationOptions>() ?? new PathVerificationOptions();
    var observed = new ProtectionOptions { Path = pathOptions };
    UserSettingsOverlay.Apply(observed, UserSettings.Current()); // what the service would use
    pathOptions = observed.Path;
    string? Arg(string name) => args.SkipWhile(a => !string.Equals(a, name, StringComparison.OrdinalIgnoreCase)).Skip(1).FirstOrDefault();
    if (Arg("--custom-core") is { } customExe)
    {
        pathOptions.CustomCore = new CustomCoreOptions
        {
            Name = "command line",
            Executable = customExe,
            Controller = Arg("--custom-controller") ?? "",
            TunAdapter = Arg("--custom-tun"),
            ProxyPorts = ushort.TryParse(Arg("--custom-port"), out var customPort) ? [customPort] : [],
        };
    }

    var (customSpec, customProblem) = ClaudeGuard.Adapters.CustomCoreSpec.From(pathOptions.CustomCore);
    var observations = await ClaudeGuard.Adapters.ProxyObserver.ObserveAsync(
        ClaudeGuard.Adapters.SystemSnapshot.Take(customSpec?.ProcessName), new ClaudeGuard.Adapters.ControllerProbe(),
        ClaudeGuard.Adapters.V2rayNClassifier.ReadSettingsFor, CancellationToken.None, null, customSpec);
    var decisionVerifier = new ClaudeGuard.Adapters.SelectingPathVerifier(
        () => pathOptions,
        new ConfiguredPathVerifier(() => pathOptions),
        new ClaudeGuard.Adapters.AdapterPathVerifier(() => pathOptions, ruleCheckOverride: () => ("Off", null)));
    var decision = await decisionVerifier.VerifyAsync(CancellationToken.None);
    var decisionStatus = new ProtectionStatus(DateTime.UtcNow, decision.HasPath ? ProtectionState.PathPermitted : ProtectionState.Blocked, "observe", 0, decision, null, []);
    Console.WriteLine(JsonSerializer.Serialize(new
    {
        observations,
        customCoreProblem = customProblem,
        decision = new
        {
            policy = PathPolicy.From(pathOptions).Describe(),
            paths = decision.Paths.Select(ProtectionFiles.Describe).ToList(),
            blockCause = BlockCause.Of(decisionStatus),
            withheld = decision.Withheld,
            notes = decision.Notes,
        },
        note = "Read-only; changes nothing. The decision is what the service would permit now (rule check not run).",
    }, new JsonSerializerOptions { WriteIndented = true, IncludeFields = true }));
    return 0;
}

if (args.Contains("--emergency-exit", StringComparer.OrdinalIgnoreCase))
{
    // Block Claude through the service, then close its protected executables (as this user).
    return await ClaudeGuard.Apps.EmergencyExitCli.RunAsync(args, Console.In, Console.Out, ClaudeGuard.Apps.EmergencyExitCli.Default());
}

if (args.Contains("--settings", StringComparer.OrdinalIgnoreCase))
{
    // Show or change the user's settings (user-settings.json; changing needs Administrator).
    return await SettingsCli.RunAsync(args, Console.In, Console.Out,
        () => BuildOneShotHost(Array.Empty<string>()).Services.GetRequiredService<IOptions<ProtectionOptions>>().Value,
        () => DateTime.UtcNow);
}

if (args.Contains("--privacy-check", StringComparer.OrdinalIgnoreCase))
{
    // Read-only, run as the user: Claude Code's documented telemetry switches (names only,
    // never values; other settings keys are not read). Changes nothing.
    var privacy = ClaudeGuard.Privacy.ClaudeCodePrivacyCheck.Run();
    if (args.Contains("--json", StringComparer.OrdinalIgnoreCase))
    {
        Console.WriteLine(JsonSerializer.Serialize(privacy, new JsonSerializerOptions { WriteIndented = true, Converters = { new System.Text.Json.Serialization.JsonStringEnumConverter() } }));
        return 0;
    }

    Console.WriteLine("Claude Code telemetry (read-only check; nothing is changed):");
    Console.WriteLine($"  Usage metrics: {(privacy.TelemetryOff ? "off" : "on")}");
    Console.WriteLine($"  Error reports: {(privacy.ErrorReportsOff ? "off" : "on")}");
    foreach (var sw in privacy.Switches)
    {
        Console.WriteLine($"  {sw.Variable}: {(sw.IsSet ? "set in " + string.Join(", ", sw.SetIn) : "not set")} (stops {sw.Stops})");
    }

    if (privacy.SettingsProblem is { } settingsProblem)
    {
        Console.WriteLine($"  Note: {settingsProblem}");
    }

    foreach (var note in privacy.Notes)
    {
        Console.WriteLine($"  - {note}");
    }

    Console.WriteLine();
    Console.WriteLine("This computer (read-only; nothing is run, read from these tools, or changed):");
    foreach (var note in privacy.LocalNotes)
    {
        Console.WriteLine($"  - {note}");
    }

    return 0;
}

if (args.Contains("--rule-check", StringComparer.OrdinalIgnoreCase))
{
    // Optional rule-level DIRECT check: shows the trade-offs and asks before turning it on.
    var ruleCheckExit = ClaudeGuard.Protection.RuleCheckCli.Run(args, Console.In, Console.Out, () => DateTime.UtcNow);
    var ruleCheckVerb = args.SkipWhile(a => !string.Equals(a, "--rule-check", StringComparison.OrdinalIgnoreCase)).Skip(1).FirstOrDefault()?.ToLowerInvariant();
    if (ruleCheckExit == 0 && ruleCheckVerb is "off" or "warn" or "block" or "retry" && await ClaudeGuard.Control.ControlCli.NudgeAsync())
    {
        Console.WriteLine("The running service was asked to apply it now.");
    }

    return ruleCheckExit;
}

if (args.Contains("--observe", StringComparer.OrdinalIgnoreCase))
{
    // First real use: protection off for 1-24 h while status shows what would be permitted or
    // blocked. Starting needs an elevated administrator and an explicit "yes"; stop restores it.
    return await ClaudeGuard.Control.ObserveCli.RunAsync(args, Console.In, Console.Out);
}

if (args.Contains("--feedback-report", StringComparer.OrdinalIgnoreCase))
{
    // Privacy-safe report for feedback: whitelisted fields only, no addresses or full paths.
    return await ClaudeGuard.Diagnostics.DiagnosticReport.RunAsync(args, Console.Out);
}

if (args.Contains("--control", StringComparer.OrdinalIgnoreCase))
{
    // Live status / early re-check through the service's control pipe (no change to protection).
    return await ClaudeGuard.Control.ControlCli.RunAsync(args, Console.Out);
}

if (args.Contains("--check-rules", StringComparer.OrdinalIgnoreCase))
{
    // Read-only, one shot: run the rule check now against one controller the caller names
    // (--core-pid <pid> for its verge-mihomo pipe, or --loopback <pid>:<port>), for the
    // executables given with --app. Same code path as the service; changes nothing.
    return await ClaudeGuard.Adapters.RuleCheckProbeCli.RunAsync(args, Console.Out);
}

if (args.Contains("--measure-alloc", StringComparer.OrdinalIgnoreCase))
{
    // Read-only: allocation and CPU per call of each verification stage (footprint work).
    return await ClaudeGuard.Diagnostics.AllocationProbe.RunAsync(args, Console.Out);
}

if (args.Contains("--discover-claude", StringComparer.OrdinalIgnoreCase))
{
    // Read-only: which Claude Desktop / Claude Code executables the service would protect
    // with Protection:Discovery:Enabled, and which folders it would watch. Changes nothing.
    var discovery = ClaudeGuard.Apps.ClaudeAppDiscovery.ForSystem(new ClaudeGuard.Apps.DiscoveryOptions
    {
        Enabled = true,
        IncludeIdeExtensions = args.Contains("--include-ide", StringComparer.OrdinalIgnoreCase),
    });
    var scan = discovery.Scan();
    Console.WriteLine(JsonSerializer.Serialize(new
    {
        apps = scan.Apps,
        notes = scan.Notes,
        verificationPending = scan.VerificationPending,
        watchedFolders = discovery.WatchSpecs(),
        note = "Read-only. Used when Protection:Discovery:Enabled is true (the default).",
    }, new JsonSerializerOptions { WriteIndented = true }));
    return 0;
}

var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
var logDirectory = Path.Combine(programData, "ClaudeGuard", "logs");
var logDirectoryUsable = true;
try
{
    Directory.CreateDirectory(logDirectory);
}
catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
{
    // Not an administrator (the folder is admin-only): the commands below still run and say
    // what they need; only their file log is skipped.
    logDirectoryUsable = false;
}

var loggerConfig = new LoggerConfiguration()
    .MinimumLevel.Information()
    .Enrich.FromLogContext();
if (logDirectoryUsable)
{
    loggerConfig = loggerConfig
        // Long-run bounds (v0.3): a new file each day or at 2 MB, at most 31 files (62 MB worst
        // case; a normal day is a few KB: state changes and a heartbeat every 15 min). Unbuffered,
        // so the last lines before a crash are on disk.
        .WriteTo.File(
            Path.Combine(logDirectory, "guardian-.log"),
            rollingInterval: RollingInterval.Day,
            fileSizeLimitBytes: 2 * 1024 * 1024,
            rollOnFileSizeLimit: true,
            retainedFileCountLimit: 31,
            restrictedToMinimumLevel: LogEventLevel.Information)
        // First-use timeline (D-062): warnings and errors next to the decisions and incidents.
        .WriteTo.Sink(new ClaudeGuard.Diagnostics.TimelineSink(), LogEventLevel.Warning);
}

try
{
    // Requires permission to create/query the event source (LocalSystem has this;
    // an interactive, non-elevated session does not). Degrade to file+console
    // logging rather than let a Group-Policy-restricted Event Log take the whole
    // service down.
    loggerConfig = loggerConfig.WriteTo.EventLog(
        "ClaudeGuard",
        manageEventSource: true,
        // Warnings and errors only: routine state changes and heartbeats stay in the file.
        restrictedToMinimumLevel: LogEventLevel.Warning);
}
catch (Exception ex)
{
    Console.Error.WriteLine($"Event Log sink unavailable, continuing with file logging only: {ex.Message}");
}

Log.Logger = loggerConfig.CreateLogger();

// --- One-shot recovery/diagnostic CLI modes -----------------------------------------
// These deliberately run BEFORE the single-instance guard and do not start the long-
// running Windows Service worker at all: `--panic-reset` in particular must work even
// if the registered service is stopped (or, for that matter, while it happens to be
// running - restore operations are idempotent, so there is no harmful interaction
// either way). All of the actual restore/diagnostic logic lives in the same guard
// services the running service uses (DnsGuardService, IPv6GuardService,
// FirewallGuardService, DiagnosticsService, BackupBundleService) - the CLI switch just
// decides which one-shot action to invoke and then exits, exactly like the Tray app's
// "Emergency Restore" / "Panic Reset" / "Run Diagnostics" buttons do (by launching this
// same executable with these same flags as a child process).
if (args.Contains("--status", StringComparer.OrdinalIgnoreCase))
{
    return RunStatus();
}

var logSummaryIndex = Array.FindIndex(args, a => string.Equals(a, "--log-summary", StringComparison.OrdinalIgnoreCase));
if (logSummaryIndex >= 0)
{
    return RunLogSummary(logSummaryIndex + 1 < args.Length && !args[logSummaryIndex + 1].StartsWith("--", StringComparison.Ordinal) ? args[logSummaryIndex + 1] : ProtectionFiles.LogDirectory);
}

if (args.Contains("--uninstall-wfp", StringComparer.OrdinalIgnoreCase))
{
    return RunUninstallWfp();
}

if (args.Contains("--panic-reset", StringComparer.OrdinalIgnoreCase))
{
    return await RunPanicResetAsync();
}

if (args.Contains("--diagnostics", StringComparer.OrdinalIgnoreCase))
{
    return await RunDiagnosticsAsync();
}

if (args.Contains("--disable-protection", StringComparer.OrdinalIgnoreCase))
{
    return await RunDisableProtectionAsync();
}

var restoreBackupIndex = Array.FindIndex(args, a => string.Equals(a, "--restore-backup", StringComparison.OrdinalIgnoreCase));
if (restoreBackupIndex >= 0)
{
    if (restoreBackupIndex + 1 >= args.Length)
    {
        Console.Error.WriteLine("--restore-backup requires a snapshot directory path argument");
        return 1;
    }

    return await RunRestoreBackupAsync(args[restoreBackupIndex + 1]);
}

// --- Normal Windows Service startup --------------------------------------------------

// Started without a command outside the service manager (e.g. double-clicked): do not run a
// second backend next to the service; say what this file is and open the tray instead.
if (!InteractiveLaunch.BackendAllowed(args, Microsoft.Extensions.Hosting.WindowsServices.WindowsServiceHelpers.IsWindowsService()))
{
    Log.CloseAndFlush();
    return InteractiveLaunch.Run(Console.Out);
}

// Single-instance guard: the Windows Service Control Manager already refuses to
// start a second instance of a registered service by name, but this also protects
// against the executable being launched directly (e.g. for testing) while the real
// service is running - two independent processes both trying to mutate DNS/firewall/
// IPv6 state concurrently is exactly the kind of race this tool cannot tolerate.
// The mutex is held in a static field for the life of the process: a local that is never
// read again may be collected, which closes the handle and frees the name (v0.3.2 field
// report: a second backend started hours after the service). Access denied means the name
// exists and belongs to another account (the service runs as SYSTEM): another instance.
bool isFirstInstance;
try
{
    SingleInstance.Mutex = new Mutex(initiallyOwned: true, SingleInstance.Name, out isFirstInstance);
}
catch (UnauthorizedAccessException)
{
    isFirstInstance = false;
}

if (!isFirstInstance)
{
    Log.Fatal("Another instance of ClaudeGuard is already running - exiting immediately without touching any protection state");
    Console.Error.WriteLine("Another instance of ClaudeGuard is already running (normally the ClaudeGuard service); this one exits without changing anything.");
    Log.CloseAndFlush();
    return 1;
}

try
{
    Log.Information("ClaudeGuard bootstrapping");

    var builder = Host.CreateApplicationBuilder(args);

    ConfigureServices(builder.Services, builder.Configuration);

    var protection = builder.Configuration.GetSection(ProtectionOptions.SectionName).Get<ProtectionOptions>() ?? new ProtectionOptions();
    if (protection.UsesLegacyBackend)
    {
        // Explicit opt-in only: the inherited design rewrites machine-wide DNS / IPv6 /
        // firewall defaults and can kill Claude. Kept for comparison; will be removed.
        Log.Warning("Protection:Backend = Legacy: running the inherited upstream kill switch (modifies machine-wide settings)");
        builder.Services.AddHostedService<VpnGuardianWorker>();
    }
    else
    {
        builder.Services.AddHostedService<ProtectionWorker>();
    }

    builder.Services.AddWindowsService(options =>
    {
        options.ServiceName = "ClaudeGuard";
    });

    var host = builder.Build();
    await host.RunAsync();
    return 0;
}
catch (Exception ex)
{
    Log.Fatal(ex, "ClaudeGuard terminated unexpectedly");
    return 1;
}
finally
{
    Log.CloseAndFlush();
}

// --- Local functions -----------------------------------------------------------------

static void ConfigureServices(IServiceCollection services, IConfiguration configuration)
{
    services.AddSerilog();

    services.Configure<VpnOptions>(configuration.GetSection(VpnOptions.SectionName));
    services.Configure<ClaudeOptions>(configuration.GetSection(ClaudeOptions.SectionName));
    services.Configure<DnsGuardOptions>(configuration.GetSection(DnsGuardOptions.SectionName));
    services.Configure<FirewallOptions>(configuration.GetSection(FirewallOptions.SectionName));
    services.Configure<IPv6Options>(configuration.GetSection(IPv6Options.SectionName));
    services.Configure<ProtectionOptions>(configuration.GetSection(ProtectionOptions.SectionName));
    // The user's choices (admin-only %ProgramData%\ClaudeGuard\user-settings.json) over appsettings.json.
    services.AddSingleton<IPostConfigureOptions<ProtectionOptions>, UserSettingsOverlay>();
    services.AddSingleton<IOptionsChangeTokenSource<ProtectionOptions>, UserSettingsChangeTokenSource>();

    services.AddHttpClient(nameof(PublicIpValidator));

    services.AddSingleton<IPublicIpValidator, PublicIpValidator>();
    services.AddSingleton<IVpnDetectionService, VpnDetectionService>();
    services.AddSingleton<IDnsGuardService, DnsGuardService>();
    services.AddSingleton<IIPv6GuardService, IPv6GuardService>();
    services.AddSingleton<IFirewallGuardService, FirewallGuardService>();
    services.AddSingleton<IClaudeProcessGuardService, ClaudeProcessGuardService>();
    services.AddSingleton<IVpnClientDiscoveryService, VpnClientDiscoveryService>();
    services.AddSingleton<IStartupSelfTestService, StartupSelfTestService>();
    services.AddSingleton<IDiagnosticsService, DiagnosticsService>();
    services.AddSingleton<IPanicResetService, PanicResetService>();
    services.AddSingleton<IBackupBundleService, BackupBundleService>();
}

static IHost BuildOneShotHost(string[] cliArgs)
{
    // Content root = the install folder, so `--status` reads the service's own
    // appsettings.json whatever the current directory is.
    var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings { Args = cliArgs, ContentRootPath = AppContext.BaseDirectory });
    ConfigureServices(builder.Services, builder.Configuration);
    return builder.Build();
}

static int RunStatus()
{
    // Queries BFE directly; works whether or not the service runs. Read-only.
    var options = BuildOneShotHost(Array.Empty<string>()).Services.GetRequiredService<IOptions<ProtectionOptions>>().Value;
    // Configured apps, plus discovered ones the service recorded (only those still on disk).
    var journal = ProtectionFiles.ReadJournal();
    var apps = options.ProtectedApps.Select(AppEgressPolicy.NormalizePath)
        .Concat(options.Discovery.Enabled ? journal.ProtectedApps.Where(File.Exists) : [])
        .Distinct(StringComparer.Ordinal).ToList();
    try
    {
        using var enforcement = WfpEnforcement.Open(WfpPolicyKeys.Production);
        enforcement.BlockInbound = options.BlockInbound;
        var state = enforcement.QueryState(apps);
        var json = JsonSerializer.Serialize(new
        {
            baseObjectsPresent = state.BaseObjectsPresent,
            allAppsBlocked = state.AllAppsBlocked,
            apps = state.Apps,
            // Why each app is protected, as the service recorded it at its last change.
            sources = apps.ToDictionary(a => a, a => journal.Sources.GetValueOrDefault(a) ?? (options.ProtectedApps.Select(AppEgressPolicy.NormalizePath).Contains(a, StringComparer.Ordinal) ? "configured" : "unknown"), StringComparer.Ordinal),
            discovery = options.Discovery.Enabled ? "on" : "off (Protection:Discovery:Enabled)",
            filtersUnderOurProvider = state.OwnPermits.Count + state.UnexpectedFilters.Count + state.Apps.Sum(a => (a.V4Blocked ? 1 : 0) + (a.V6Blocked ? 1 : 0) + (a.InboundBlocked == true ? 4 : 0)),
            problems = state.Problems.Where(p => !p.StartsWith("Expected ", StringComparison.Ordinal)).ToList(),
            serviceStatusFile = File.Exists(ProtectionFiles.StatusPath) ? File.ReadAllText(ProtectionFiles.StatusPath) : null,
        }, new JsonSerializerOptions { WriteIndented = true });
        Console.WriteLine(json);
        return state.AllAppsBlocked ? 0 : 2;
    }
    catch (WfpException ex) when (ex.IsAccessDenied)
    {
        Console.Error.WriteLine("Access denied: run as Administrator to query the WFP state.");
        return 5;
    }
}

static int RunLogSummary(string folder)
{
    // Read-only: parses the heartbeat lines of the service log (the service keeps its
    // current file open, so it is read with sharing).
    if (!Directory.Exists(folder))
    {
        Console.Error.WriteLine($"No log folder: {folder}");
        return 1;
    }

    var lines = new List<string>();
    foreach (var file in new DirectoryInfo(folder).EnumerateFiles("guardian-*.log").OrderBy(f => f.Name, StringComparer.Ordinal))
    {
        try
        {
            using var stream = new FileStream(file.FullName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var reader = new StreamReader(stream);
            while (reader.ReadLine() is { } line)
            {
                if (line.Contains(RunLog.Marker, StringComparison.Ordinal))
                {
                    lines.Add(line);
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine($"Skipped {file.Name}: {ex.Message}");
        }
    }

    var samples = RunLog.Parse(lines);
    var gaps = samples.OrderBy(s => s.At).Zip(samples.OrderBy(s => s.At).Skip(1), (a, b) => (b.At - a.At).TotalMinutes).Where(m => m > 0).Order().ToList();
    var interval = TimeSpan.FromMinutes(gaps.Count > 0 ? gaps[gaps.Count / 2] : 15);
    Console.WriteLine($"Log folder: {folder}");
    Console.WriteLine(RunLog.Summarize(samples, interval));
    return samples.Count >= 2 ? 0 : 2;
}

static int RunUninstallWfp()
{
    // Removes only objects under ClaudeGuard's own provider: our blocks, our permits,
    // our sublayer and provider. Never other software's filters. Stop the service first,
    // or it re-creates the blocks.
    Log.Warning("--uninstall-wfp invoked: removing every WFP object under the ClaudeGuard provider");
    try
    {
        using var enforcement = WfpEnforcement.Open(WfpPolicyKeys.Production);
        var removed = enforcement.Uninstall();
        Console.WriteLine($"Removed {removed} ClaudeGuard WFP object(s). Protected apps are no longer blocked.");
        return 0;
    }
    catch (WfpException ex)
    {
        Console.Error.WriteLine($"Removing ClaudeGuard WFP objects failed: {ex.Message}");
        return ex.IsAccessDenied ? 5 : 1;
    }
}

static async Task<int> RunPanicResetAsync()
{
    Log.Warning("--panic-reset invoked: restoring every system change ClaudeGuard could have made");
    var wfpExit = RunUninstallWfp();

    // The inherited backend's machine-wide changes (DNS, IPv6, firewall profile defaults,
    // its firewall rules) are restored from its own backup files - only if they exist.
    // The WFP backend never makes those changes, and without backups we must not touch
    // the machine (the legacy restore also restarts the DNS Client service).
    if (ProtectionFiles.LegacyResidue().Count == 0)
    {
        Console.WriteLine("No backup files of the inherited backend found: DNS, IPv6 and firewall settings left untouched.");
        Log.CloseAndFlush();
        return wfpExit == 0 ? 0 : 1;
    }

    using var host = BuildOneShotHost(Array.Empty<string>());
    var panicReset = host.Services.GetRequiredService<IPanicResetService>();
    var result = await panicReset.RunAsync(CancellationToken.None);

    foreach (var step in result.Steps)
    {
        Console.WriteLine(step);
    }

    if (wfpExit != 0)
    {
        Console.WriteLine("WFP removal failed - see above.");
        Log.CloseAndFlush();
        return 1;
    }

    Console.WriteLine(result.Success
        ? "Panic reset completed successfully. No reboot is required."
        : "Panic reset completed with one or more failures - see the steps above and the log file for details.");

    Log.CloseAndFlush();
    return result.Success ? 0 : 1;
}

static async Task<int> RunDiagnosticsAsync()
{
    using var host = BuildOneShotHost(Array.Empty<string>());
    var diagnostics = host.Services.GetRequiredService<IDiagnosticsService>();

    var report = await diagnostics.RunAsync(CancellationToken.None);

    var json = JsonSerializer.Serialize(report, new JsonSerializerOptions { WriteIndented = true });
    Console.WriteLine(json);

    // Also written to a file: when the Tray app launches this in elevated mode
    // (Verb=runas) to get a meaningful "Permissions" check result, ShellExecute does
    // not allow redirecting stdout, so the Tray reads this file instead.
    try
    {
        var reportProgramData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        var reportPath = Path.Combine(reportProgramData, "ClaudeGuard", "last-diagnostics.json");
        await File.WriteAllTextAsync(reportPath, json);
    }
    catch (Exception ex)
    {
        Log.Warning(ex, "Failed to write diagnostics report file");
    }

    Log.CloseAndFlush();
    return report.OverallPassed ? 0 : 1;
}

static async Task<int> RunDisableProtectionAsync()
{
    // Never kills Claude (principle: network failures pause traffic, they do not kill
    // apps). Stops the service so it does not re-create the blocks, then removes them.
    Log.Warning("--disable-protection invoked: stopping the service and removing ClaudeGuard's WFP objects (protection stays off until the service is started again)");
    using var host = BuildOneShotHost(Array.Empty<string>());
    try
    {
        using var service = new System.ServiceProcess.ServiceController("ClaudeGuard");
        if (service.Status != System.ServiceProcess.ServiceControllerStatus.Stopped)
        {
            service.Stop();
            service.WaitForStatus(System.ServiceProcess.ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(30));
        }
    }
    catch (InvalidOperationException)
    {
        // Service not installed: nothing to stop.
    }

    if (RunUninstallWfp() != 0)
    {
        Log.CloseAndFlush();
        return 1;
    }

    if (ProtectionFiles.LegacyResidue().Count == 0)
    {
        Console.WriteLine("Service stopped and ClaudeGuard WFP objects removed. Protection is now disabled.");
        Log.CloseAndFlush();
        return 0;
    }

    var panicReset = host.Services.GetRequiredService<IPanicResetService>();
    var result = await panicReset.RunAsync(CancellationToken.None);

    foreach (var step in result.Steps)
    {
        Console.WriteLine(step);
    }

    Console.WriteLine(result.Success
        ? "Service stopped, ClaudeGuard WFP objects removed, legacy changes restored. Protection is now disabled."
        : "WFP objects removed, but one or more legacy restore steps failed - see the steps above and the log file for details.");

    Log.CloseAndFlush();
    return result.Success ? 0 : 1;
}

static async Task<int> RunRestoreBackupAsync(string snapshotPath)
{
    Log.Warning("--restore-backup invoked for snapshot: {SnapshotPath}", snapshotPath);
    using var host = BuildOneShotHost(Array.Empty<string>());
    var backups = host.Services.GetRequiredService<IBackupBundleService>();

    try
    {
        await backups.RestoreSnapshotAsync(snapshotPath, CancellationToken.None);
        Console.WriteLine($"Restored from backup snapshot: {snapshotPath}");
        Log.CloseAndFlush();
        return 0;
    }
    catch (Exception ex)
    {
        Console.Error.WriteLine($"Failed to restore backup snapshot: {ex.Message}");
        Log.Fatal(ex, "Failed to restore backup snapshot {SnapshotPath}", snapshotPath);
        Log.CloseAndFlush();
        return 1;
    }
}

/// <summary>The single-instance mutex, rooted for the life of the process (see the guard above).</summary>
internal static class SingleInstance
{
    public const string Name = @"Global\ClaudeGuard_SingleInstance";

    public static Mutex? Mutex { get; set; }
}
