using EndpointDlp.Agent;
using EndpointDlp.Agent.Logging;
using EndpointDlp.Agent.Options;
using EndpointDlp.Agent.Security;
using EndpointDlp.Agent.Services.Enforcement;
using EndpointDlp.Agent.Services.Policy;
using EndpointDlp.Agent.Services;
using EndpointDlp.Agent.Services.EmailDlp;
using Microsoft.Extensions.Hosting.WindowsServices;

// Internal-only re-invocation of this same executable, launched by
// InteractiveSessionLauncher onto the active interactive session's own
// desktop, purely to call LockWorkStation() from a process that actually
// has one (the real six-worker agent, running as LocalSystem, never does
// -- see that class's header for why). Checked before anything else in
// this file -- console-encoding setup, the HTTPS check, host/service
// construction -- runs, so a process launched this way never becomes the
// full agent and never opens a manager connection of its own.
if (InteractiveSessionLauncher.IsHelperInvocation(args))
{
    return InteractiveSessionLauncher.RunHelperAndReturnExitCode();
}

// Internal-only per-session helper for clipboard / screen-text policies,
// launched by SessionHelperSupervisor into each active user session. Like
// the lock helper above it never becomes the agent: it only talks to the
// service over the pipe named on its command line.
if (InteractiveSessionLauncher.IsSessionHelperInvocation(args))
{
    return SessionHelperHost.Run(args[1]);
}

// The process that holds the webcam, started by the session helper above
// (monitor_webcam). Metadata to its parent over stdout; never the agent.
if (WebcamWorkerHost.IsInvocation(args))
{
    return WebcamWorkerHost.Run();
}

// Browser upload security, Phase 2: Chrome / Edge launch this executable as
// the native-messaging host of the Aegis-DLP extension, passing the
// extension's origin first. It relays between the extension (stdin/stdout)
// and the service's broker pipe and never becomes the agent.
if (BrowserNativeHost.IsNativeHostInvocation(args))
{
    return await BrowserNativeHost.RunAsync(args);
}

var builderSettings = new HostApplicationBuilderSettings
{
    Args = args,
    // When running as a Windows Service the default content root is
    // System32, which breaks relative paths like appsettings.json. Force it
    // to the published exe's directory in that case.
    ContentRootPath = WindowsServiceHelpers.IsWindowsService() ? AppContext.BaseDirectory : null,
};


var builder = Host.CreateApplicationBuilder(builderSettings);

// Self-protection / secure comms (spec P): refuse to start against a
// plaintext HTTP manager URL, except localhost (loopback traffic never
// leaves the machine, so there's nothing to intercept -- the same reason
// browsers treat localhost as a secure context over HTTP). Anything else
// -- a LAN IP, a real hostname -- must be HTTPS, or the operator must
// explicitly acknowledge the risk via --Agent:AllowInsecureHttp=true.
// This is a hard fail at startup, not a warning: an agent bearer token
// sent in cleartext over a real network is fully interceptable by
// anyone on that network segment, and this codebase's whole design
// philosophy (see every other [POLICY]/[COMMAND]/[TAMPER] check in this
// agent) is "never silently accept a state we know is unsafe."
var managerBaseUrl = builder.Configuration["Agent:ManagerBaseUrl"] ?? "http://localhost:4000";
var allowInsecureHttp = builder.Configuration.GetValue<bool>("Agent:AllowInsecureHttp");

if (Uri.TryCreate(managerBaseUrl, UriKind.Absolute, out var managerUri))
{
    var isLoopback = managerUri.IsLoopback; // covers localhost, 127.0.0.1, ::1
    var isHttps = managerUri.Scheme == Uri.UriSchemeHttps;

    if (!isHttps && !isLoopback && !allowInsecureHttp)
    {
        Console.Error.WriteLine(
            $"FATAL: Agent:ManagerBaseUrl ('{managerBaseUrl}') is plain HTTP and not localhost. " +
            "Sending the agent's bearer token in cleartext over a real network is not safe. " +
            "Use an https:// URL, or explicitly acknowledge the risk with " +
            "--Agent:AllowInsecureHttp=true (lab/testing only -- never in production).");
        Environment.Exit(1);
    }
}
// Only set console encoding when NOT running as a Windows Service --
// under the Service Control Manager there's no console handle at all,
// and calling this unconditionally throws IOException("The handle is
// invalid") before the host can even start, crashing the service
// immediately on launch (SCM then reports error 1053, since the
// process never got far enough to signal it had started).
if (!WindowsServiceHelpers.IsWindowsService())
{
    Console.OutputEncoding = System.Text.Encoding.UTF8;
}

builder.Services.AddWindowsService(options =>
{
    options.ServiceName = "EndpointDLP Agent";
});
// Same lifetime, plus session-change (logoff) notifications for
// SessionHelperSupervisor -- see SessionLogoffNotifications.
builder.Services.AddSingleton<SessionLogoffNotifications>();
builder.Services.AddSingleton<SessionChangeNotifications>();
if (WindowsServiceHelpers.IsWindowsService())
{
    builder.Services.AddSingleton<IHostLifetime, SessionAwareWindowsServiceLifetime>();
}

builder.Services.Configure<AgentOptions>(builder.Configuration.GetSection("Agent"));
builder.Services.AddHttpClient<ManagerApiClient>();
// Event Encryption (spec Q): the one place these get constructed for
// real -- everything else (ConfigStore, PolicyStore, the four
// *EventQueue classes) takes them via DI instead of newing up its own
// DpapiEncryptionService/DpapiSecureFileStore, so there's a single
// shared instance and a single place to swap the implementation later
// (e.g. for a unit test double) without touching every consumer.
builder.Services.AddSingleton<IEncryptionService, DpapiEncryptionService>();
builder.Services.AddSingleton<ISecureFileStore, DpapiSecureFileStore>();
builder.Services.AddSingleton<ConfigStore>();
builder.Services.AddSingleton<PolicyStore>();
builder.Services.AddSingleton<FileEventQueue>();
builder.Services.AddSingleton<PiiScanEventQueue>();
builder.Services.AddSingleton<FileClassificationQueue>();
builder.Services.AddSingleton<IProcessAttributor>(sp => new ProcessAttributor(
    sp.GetRequiredService<IProcessInfoResolver>(), sp.GetRequiredService<UserActivityPolicyState>()));
builder.Services.AddSingleton(sp => new BrowserUploadEventQueue(
    secureFileStore: sp.GetRequiredService<ISecureFileStore>(), logger: sp.GetRequiredService<ILogger<BrowserUploadEventQueue>>())
{
    Attributor = sp.GetRequiredService<IProcessAttributor>(),
});
builder.Services.AddSingleton<IUsbEnforcer, WindowsUsbStorageEnforcer>();
builder.Services.AddSingleton<IFileCopyEnforcer, WindowsFileCopyEnforcer>();
builder.Services.AddSingleton<AgentHealthCollector>();
builder.Services.AddHostedService<RemoteCommandWorker>();
// Central Enforcement Engine (docs/CENTRAL_ENFORCEMENT_ENGINE.md): one
// dispatcher for every enforcement action, its adapters, and the structured
// result log (queued locally, uploaded to /api/agents/enforcement-results).
// Module adapters (USB, Bluetooth, print) are registered by their modules.
builder.Services.AddSingleton(sp => new EnforcementResultQueue(logger: sp.GetRequiredService<ILogger<EnforcementResultQueue>>()));
builder.Services.AddSingleton(sp =>
{
    var q = new FileQuarantineService(logger: sp.GetRequiredService<ILogger<FileQuarantineService>>());
    try
    {
        q.RecoverInterrupted();
    }
    catch (Exception ex)
    {
        sp.GetRequiredService<ILogger<FileQuarantineService>>().LogError(ex, "[QUARANTINE] Recovery of interrupted operations failed.");
    }
    return q;
});
builder.Services.AddSingleton(sp => new ProcessEnforcementService(logger: sp.GetRequiredService<ILogger<ProcessEnforcementService>>()));
builder.Services.AddSingleton(sp => new UserNotificationService(
    new HelperNotificationTargets(() => sp.GetRequiredService<SessionHelperSupervisor>(), sp.GetRequiredService<IWindowsUserSessions>()),
    logger: sp.GetRequiredService<ILogger<UserNotificationService>>()));
builder.Services.AddSingleton<IEnforcementEngine>(sp =>
{
    var engine = new EnforcementEngine(sp.GetRequiredService<ILogger<EnforcementEngine>>());
    engine.AddSink(sp.GetRequiredService<EnforcementResultQueue>());
    engine.Register(new AllowAdapter());
    engine.Register(new FileQuarantineAdapter(sp.GetRequiredService<FileQuarantineService>()));
    engine.Register(new ProcessEnforcementAdapter(sp.GetRequiredService<ProcessEnforcementService>()));
    engine.Register(new UserNotificationAdapter(sp.GetRequiredService<UserNotificationService>()));
    return engine;
});
builder.Services.AddHostedService<EnforcementResultUploader>();
// Print security (monitor_printing / block_sensitive_printing / legacy
// block_printing): spooler access, per-job decisions, the job monitor and
// the always-on event uploader.
builder.Services.AddSingleton<PrintEventQueue>();
builder.Services.AddSingleton<PrintPolicyState>();
builder.Services.AddSingleton<IPrintSpooler, WindowsPrintSpooler>();
builder.Services.AddSingleton(sp => new PrintJobProcessor(
    sp.GetRequiredService<IPrintSpooler>(), sp.GetRequiredService<PrintEventQueue>(), sp.GetRequiredService<ILogger<PrintJobProcessor>>(),
    evaluator: sp.GetRequiredService<IPolicyEvaluationService>(), enforcement: sp.GetRequiredService<IEnforcementEngine>()));
builder.Services.AddSingleton<IPrintMonitor>(sp => new PrintJobMonitor(
    sp.GetRequiredService<IPrintSpooler>(), sp.GetRequiredService<PrintJobProcessor>(), sp.GetRequiredService<PrintPolicyState>(),
    sp.GetRequiredService<ILogger<PrintJobMonitor>>()));
builder.Services.AddHostedService<PrintEventUploader>();
// USB device security (monitor_usb_devices / block_usb_devices; legacy
// block_usb_storage stays on IUsbEnforcer): device inventory, per-device
// policy and enforcement, and the always-on event uploader.
// Central policy evaluator (docs/CENTRAL_POLICY_EVALUATOR.md): stateless;
// modules register their rule sets with it per call.
builder.Services.AddSingleton<IPolicyEvaluationService>(PolicyEvaluationService.Shared);
builder.Services.AddSingleton<UsbEventQueue>();
builder.Services.AddSingleton<IUsbDeviceSource, WindowsUsbDeviceSource>();
builder.Services.AddSingleton<IUsbDeviceMonitor>(sp => new UsbDeviceMonitor(
    sp.GetRequiredService<IUsbDeviceSource>(),
    // Console-user attribution is added only while monitor_user_activity is on.
    new AttributingUsbEventSink(sp.GetRequiredService<UsbEventQueue>(), sp.GetRequiredService<UserActivityPolicyState>(), sp.GetRequiredService<IWindowsUserSessions>()),
    new UsbDisabledDeviceStore(),
    () => sp.GetRequiredService<IUsbEnforcer>().IsCurrentlyBlocked(), sp.GetRequiredService<ILogger<UsbDeviceMonitor>>(),
    evaluator: sp.GetRequiredService<IPolicyEvaluationService>(), enforcement: sp.GetRequiredService<IEnforcementEngine>()));
builder.Services.AddHostedService<UsbEventUploader>();
// Bluetooth device security (monitor_bluetooth_devices /
// block_bluetooth_devices): paired-device inventory, policy, risk and
// post-pairing remediation, and the always-on event uploader.
builder.Services.AddSingleton<BluetoothEventQueue>();
builder.Services.AddSingleton<IBluetoothDeviceSource, WindowsBluetoothDeviceSource>();
builder.Services.AddSingleton<IBluetoothDeviceMonitor>(sp => new BluetoothDeviceMonitor(
    sp.GetRequiredService<IBluetoothDeviceSource>(), sp.GetRequiredService<BluetoothEventQueue>(), new BluetoothStateStore(),
    sp.GetRequiredService<ILogger<BluetoothDeviceMonitor>>(), evaluator: sp.GetRequiredService<IPolicyEvaluationService>(),
    enforcement: sp.GetRequiredService<IEnforcementEngine>()));
builder.Services.AddHostedService<BluetoothEventUploader>();
builder.Services.AddSingleton<PhishingDetectionState>();
builder.Services.AddSingleton(sp => new BrowserSensingPolicyState(sp.GetRequiredService<PhishingDetectionState>(), AgentDesktop.Available));
builder.Services.AddSingleton<ClipboardPolicyState>();
builder.Services.AddSingleton<ClipboardLockdownState>();
builder.Services.AddSingleton<ScreenTextPolicyState>();
builder.Services.AddSingleton<PhishingBlocklistFeed>();
builder.Services.AddSingleton<PhishTankFeed>();
builder.Services.AddSingleton<PhishingThreatFeeds>();
// One phishing-analysis pipeline for the browser detector and clipboard /
// on-screen URLs. The model file is loaded once, on first use, and a
// missing/corrupt/tampered file only makes the ML score unavailable.
builder.Services.AddSingleton(sp => new PhishingAnalyzer(sp.GetRequiredService<PhishingThreatFeeds>(), PhishingMlModel.Shared));
// Email phishing: the same URL pipeline plus the CEAS-trained email model.
builder.Services.AddSingleton(sp => new EmailPhishingAnalyzer(sp.GetRequiredService<PhishingAnalyzer>(), EmailMlModel.Shared));
builder.Services.AddHostedService<EmailPhishingWorker>();
// Outbound email DLP (email_dlp): pickup-folder filter, quarantine, sender notice.
builder.Services.AddSingleton<EmailDlpPolicyState>();
builder.Services.AddSingleton(_ => new RecipientTrustStore(RecipientTrustStore.DefaultPath));
builder.Services.AddSingleton<EmailDlpEventQueue>();
builder.Services.AddSingleton(sp => new EmailDlpWebmailChecker(
    sp.GetRequiredService<ILogger<EmailDlpWebmailChecker>>(), sp.GetRequiredService<EmailDlpPolicyState>(),
    sp.GetRequiredService<RecipientTrustStore>(), sp.GetRequiredService<EmailDlpEventQueue>())
{
    Attributor = sp.GetRequiredService<IProcessAttributor>(),
});
builder.Services.AddHostedService<EmailDlpWorker>();
builder.Services.AddHostedService<EmailDlpEventUploader>();
builder.Services.AddSingleton(sp => new PhishingUrlEventQueue(
    secureFileStore: sp.GetRequiredService<ISecureFileStore>(), logger: sp.GetRequiredService<ILogger<PhishingUrlEventQueue>>())
{
    Attributor = sp.GetRequiredService<IProcessAttributor>(),
});
builder.Services.AddHostedService<Worker>();
builder.Services.AddSingleton<PolicyWorker>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<PolicyWorker>());
// Also a singleton: RemoteCommandWorker reaches its on-demand scanner (force_scan).
builder.Services.AddSingleton<FileActivityWatcher>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<FileActivityWatcher>());
// Singletons as well: the session helpers report browser addresses and file
// dialogs to these two (SessionHelperMessageRouter).
builder.Services.AddSingleton<BrowserUploadDetector>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<BrowserUploadDetector>());
builder.Services.AddHostedService<BrowserExtensionBroker>();
// Network monitoring, Phase 1 (monitor_network): connection tables + ETW,
// metadata only, alerting only. Off unless the policy is enabled.
builder.Services.AddSingleton<NetworkEventQueue>(_ => new NetworkEventQueue());
builder.Services.AddSingleton<INetworkConnectionSource, WindowsConnectionTable>();
builder.Services.AddSingleton<INetworkEtwSource, WindowsNetworkEtwSource>();
builder.Services.AddSingleton<IProcessInfoResolver, WindowsProcessInfoResolver>();
builder.Services.AddSingleton<INetworkThreatLookup>(sp => new PhishingFeedNetworkLookup(sp.GetRequiredService<PhishingThreatFeeds>()));
// Per-connection TCP byte / segment counters (TCP extended statistics; need
// LocalSystem). No packet capture.
builder.Services.AddSingleton<ITcpFlowCounterSource, WindowsTcpEStats>();
builder.Services.AddHostedService<NetworkMonitor>();
builder.Services.AddSingleton<PhishingUrlDetector>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<PhishingUrlDetector>());
builder.Services.AddHostedService<UpdateWorker>();
builder.Services.AddSingleton<IInteractiveSessionSource, WindowsInteractiveSessionSource>();
builder.Services.AddSingleton<ISessionHelperProcessLauncher, WindowsSessionHelperProcessLauncher>();
builder.Services.AddSingleton<ClipboardEventQueue>();
builder.Services.AddSingleton<ClipboardScanHandler>();
builder.Services.AddHostedService<ClipboardEventUploader>();
// Screenshot security (monitor_screenshots / block_screenshots): detection in
// the service, sensors in the per-session helper (same helper, same keyboard
// hook as clipboard security), application monitoring, encrypted event queue.
builder.Services.AddSingleton<ScreenshotPolicyState>();
builder.Services.AddSingleton<ScreenshotEventQueue>();
builder.Services.AddSingleton<IScreenshotEventSink>(sp => sp.GetRequiredService<ScreenshotEventQueue>());
builder.Services.AddSingleton<IExecutableIdentityResolver, WindowsExecutableIdentityResolver>();
builder.Services.AddSingleton<ISensitiveScreenAnalyzer, OcrSensitiveScreenAnalyzer>();
builder.Services.AddSingleton<ScreenshotDetectionService>();
builder.Services.AddSingleton<IProcessStartSource, WmiProcessStartSource>();
builder.Services.AddHostedService<ScreenshotApplicationMonitor>();
builder.Services.AddHostedService<ScreenshotEventUploader>();
// User activity monitoring (monitor_user_activity): Windows session lifecycle
// from the SCM and WTS, idle / foreground-application samples from the
// per-session helper, encrypted queue and uploader. Metadata only.
builder.Services.AddSingleton<UserActivityPolicyState>();
builder.Services.AddSingleton<IWindowsUserSessions, WindowsUserSessions>();
builder.Services.AddSingleton<UserActivityEventQueue>();
builder.Services.AddSingleton<IUserSessionStateStore>(sp => new SecureUserSessionStateStore(
    sp.GetRequiredService<ISecureFileStore>(), logger: sp.GetRequiredService<ILogger<UserActivityMonitor>>()));
builder.Services.AddSingleton<IForegroundApplicationResolver>(sp => new ForegroundApplicationResolver(
    sp.GetRequiredService<IProcessInfoResolver>(), sp.GetRequiredService<IExecutableIdentityResolver>()));
builder.Services.AddSingleton<UserActivityMonitor>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<UserActivityMonitor>());
builder.Services.AddHostedService<UserActivityEventUploader>();
// Webcam security (monitor_webcam): log only. Capture and detection run in a
// worker process in the user's session; here only its reports are judged.
builder.Services.AddSingleton<WebcamPolicyState>();
builder.Services.AddSingleton<WebcamSessionGate>();
builder.Services.AddSingleton<WebcamEventQueue>();
builder.Services.AddSingleton<IWebcamEventSink>(sp => sp.GetRequiredService<WebcamEventQueue>());
builder.Services.AddSingleton<WebcamDetectionService>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<WebcamDetectionService>());
builder.Services.AddHostedService<WebcamEventUploader>();
builder.Services.AddSingleton<ISessionHelperMessageHandler>(sp => new SessionHelperMessageRouter(
    sp.GetRequiredService<ClipboardScanHandler>(), sp.GetRequiredService<ScreenshotDetectionService>(),
    sp.GetRequiredService<UserActivityMonitor>(), sp.GetRequiredService<PhishingUrlDetector>(), sp.GetRequiredService<BrowserUploadDetector>(),
    sp.GetRequiredService<WebcamDetectionService>()));
builder.Services.AddSingleton<IHelperInstanceFactory, PipeHelperInstanceFactory>();
builder.Services.AddSingleton(sp => new SessionHelperSupervisor(
    sp.GetRequiredService<ClipboardPolicyState>(), sp.GetRequiredService<ScreenTextPolicyState>(),
    sp.GetRequiredService<IInteractiveSessionSource>(), sp.GetRequiredService<IHelperInstanceFactory>(),
    sp.GetRequiredService<Microsoft.Extensions.Options.IOptionsMonitor<AgentOptions>>(), sp.GetRequiredService<ILogger<SessionHelperSupervisor>>(),
    sp.GetRequiredService<SessionLogoffNotifications>(), sp.GetRequiredService<ScreenshotPolicyState>(),
    sp.GetRequiredService<ScreenshotDetectionService>().OnHelperFailed,
    sp.GetRequiredService<UserActivityPolicyState>(), sp.GetRequiredService<BrowserSensingPolicyState>(),
    sp.GetRequiredService<WebcamSessionGate>(), sp.GetRequiredService<ClipboardLockdownState>()));
builder.Services.AddHostedService(sp => sp.GetRequiredService<SessionHelperSupervisor>());

var logFilePath = Path.Combine(
    Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
    "EndpointDLP",
    "logs",
    "agent.log");
builder.Logging.AddProvider(new FileLoggerProvider(logFilePath));

// Event Encryption (spec section 11): clean up any "*.tmp" files left
// behind by a crash that landed between DpapiSecureFileStore writing a
// temp file and the atomic rename that replaces the real file with it.
// Always safe -- see DpapiSecureFileStore.CleanupStaleTempFiles.
DpapiSecureFileStore.CleanupStaleTempFiles(Path.Combine(
    Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
    "EndpointDLP"));

var host = builder.Build();
host.Run();
return 0;