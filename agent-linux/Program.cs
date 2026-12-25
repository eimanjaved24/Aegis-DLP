using EndpointDlp.Agent;
using EndpointDlp.Agent.Options;
using EndpointDlp.Agent.Platform;
using EndpointDlp.Agent.Security;
using EndpointDlp.Agent.Services;
using EndpointDlp.Agent.Services.Enforcement;
using EndpointDlp.Agent.Services.Policy;
using Microsoft.Extensions.Options;

var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings { Args = args, ContentRootPath = AppContext.BaseDirectory });
var configFile = Environment.GetEnvironmentVariable("AEGIS_DLP_CONFIG") ?? "/etc/aegis-dlp/agent.json";
builder.Configuration.AddJsonFile(configFile, optional: true, reloadOnChange: false);
builder.Services.AddSystemd(); // Type=notify and journald log levels

var linux = builder.Configuration.GetSection("Agent:Linux").Get<LinuxAgentOptions>() ?? new LinuxAgentOptions();
var managerUrl = builder.Configuration["Agent:ManagerBaseUrl"] ?? "http://localhost:4000";
if (!Uri.TryCreate(managerUrl, UriKind.Absolute, out var manager) || manager.Scheme is not ("http" or "https"))
{
    Console.Error.WriteLine($"FATAL: Agent:ManagerBaseUrl ('{managerUrl}') is not an http(s) URL.");
    return 78; // EX_CONFIG: the unit does not restart on it
}
if (manager.Scheme != Uri.UriSchemeHttps && !manager.IsLoopback && !builder.Configuration.GetValue<bool>("Agent:AllowInsecureHttp"))
{
    Console.Error.WriteLine($"FATAL: Agent:ManagerBaseUrl ('{managerUrl}') is plain HTTP and not localhost; the agent's token would travel in cleartext. " +
        "Use https://, or set Agent:AllowInsecureHttp to true (lab only).");
    return 78;
}

LinuxAesGcmEncryptionService encryption;
try
{
    encryption = LinuxAesGcmEncryptionService.Load(linux);
    Directory.CreateDirectory(linux.DataDirectory);
    if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(linux.DataDirectory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
    Directory.CreateDirectory(Path.Combine(linux.DataDirectory, "email-inbox")); // where a mail gateway or root drops .eml files
}
catch (Exception ex) when (ex is SecureStorageException or IOException or UnauthorizedAccessException)
{
    Console.Error.WriteLine("FATAL: " + ex.Message);
    return 78;
}
var dir = linux.DataDirectory;
DpapiSecureFileStore.CleanupStaleTempFiles(dir);

var s = builder.Services;
s.Configure<LinuxAgentOptions>(builder.Configuration.GetSection("Agent:Linux"));
s.Configure<AgentOptions>(builder.Configuration.GetSection("Agent"));
s.PostConfigure<AgentOptions>(o =>
{
    // The code comes from a root-owned file, never from the command line.
    if (o.EnrollmentCode.Length == 0) o.EnrollmentCode = EnrollmentCode.Read(linux);
    if (o.EmailDropFolder.Length == 0) o.EmailDropFolder = Path.Combine(dir, "email-inbox");
});
s.AddHttpClient<ManagerApiClient>();

// Encrypted storage: the shared envelope / queue code over AES-GCM.
s.AddSingleton<IEncryptionService>(encryption);
s.AddSingleton<ISecureFileStore>(sp => new DpapiSecureFileStore(encryption, sp.GetRequiredService<ILogger<DpapiSecureFileStore>>()));
ISecureFileStore Store(IServiceProvider sp) => sp.GetRequiredService<ISecureFileStore>();
s.AddSingleton(sp => new ConfigStore(dir, encryption, sp.GetRequiredService<ILogger<ConfigStore>>()));
s.AddSingleton(sp => new PolicyStore(dir, Store(sp), sp.GetRequiredService<ILogger<PolicyStore>>()));

// Platform report and capability filter.
s.AddSingleton<LinuxUserSessions>();
s.AddSingleton<IWindowsUserSessions>(sp => sp.GetRequiredService<LinuxUserSessions>());
s.AddSingleton<BlueZDeviceSource>();
s.AddSingleton<LinuxPlatform>();
s.AddSingleton<IEndpointPlatform>(sp => sp.GetRequiredService<LinuxPlatform>());
s.AddSingleton<IPolicyCapabilities>(sp => sp.GetRequiredService<LinuxPlatform>());
s.AddSingleton<AgentHealthCollector>();
s.AddHostedService<Worker>();

// Policy.
s.AddSingleton<IPolicyEvaluationService>(PolicyEvaluationService.Shared);
s.AddSingleton<IUsbEnforcer, UnsupportedUsbStorageEnforcer>();
s.AddSingleton<IFileCopyEnforcer, UnsupportedFileCopyEnforcer>();
s.AddSingleton<IPrintMonitor, UnsupportedPrintMonitor>();
s.AddSingleton<PhishingDetectionState>();
s.AddSingleton<ClipboardPolicyState>();
s.AddSingleton<ScreenTextPolicyState>();
s.AddSingleton<UserActivityPolicyState>();
s.AddSingleton<PolicyWorker>();
s.AddHostedService(sp => sp.GetRequiredService<PolicyWorker>());

// Enforcement: only what an administrator switched on for this machine.
s.AddSingleton(sp => new EnforcementResultQueue(dir, Store(sp), sp.GetRequiredService<ILogger<EnforcementResultQueue>>()));
s.AddSingleton<IEnforcementEngine>(sp =>
{
    var engine = new EnforcementEngine(sp.GetRequiredService<ILogger<EnforcementEngine>>());
    engine.AddSink(sp.GetRequiredService<EnforcementResultQueue>());
    engine.Register(new AllowAdapter());
    if (linux.AllowProcessTermination) engine.Register(new LinuxProcessTerminationAdapter());
    return engine;
});
s.AddHostedService<EnforcementResultUploader>();
s.AddHostedService<LinuxRemoteCommandWorker>();

// File activity and PII discovery.
s.AddSingleton(sp => new FileEventQueue(dir, Store(sp), sp.GetRequiredService<ILogger<FileEventQueue>>()));
s.AddSingleton(sp => new PiiScanEventQueue(dir, Store(sp), sp.GetRequiredService<ILogger<PiiScanEventQueue>>()));
s.AddSingleton(sp => new FileClassificationQueue(dir, Store(sp)));
s.AddSingleton<IFileActivityPlatform, LinuxFileActivityPlatform>();
s.AddSingleton<FileActivityWatcher>();
s.AddHostedService(sp => sp.GetRequiredService<FileActivityWatcher>());

// Processes and network.
s.AddSingleton<IProcessInfoResolver, LinuxProcessInfoResolver>();
s.AddHostedService<LinuxProcessMonitor>();
s.AddSingleton(sp => new NetworkEventQueue(dir, Store(sp)));
s.AddSingleton<INetworkConnectionSource>(new LinuxConnectionTable());
s.AddSingleton<INetworkEtwSource, UnsupportedNetworkEventSource>();
s.AddHostedService<NetworkMonitor>();

// USB and Bluetooth.
s.AddSingleton(sp => new UsbEventQueue(dir, Store(sp), sp.GetRequiredService<ILogger<UsbEventQueue>>()));
s.AddSingleton<IUsbDeviceSource>(sp => new LinuxUsbDeviceSource(sp.GetRequiredService<IOptions<LinuxAgentOptions>>()));
s.AddSingleton<IUsbDeviceMonitor>(sp => new UsbDeviceMonitor(
    sp.GetRequiredService<IUsbDeviceSource>(),
    new LinuxUsbEventSink(new AttributingUsbEventSink(sp.GetRequiredService<UsbEventQueue>(), sp.GetRequiredService<UserActivityPolicyState>(), sp.GetRequiredService<IWindowsUserSessions>())),
    new UsbDisabledDeviceStore(dir, Store(sp)), () => false, sp.GetRequiredService<ILogger<UsbDeviceMonitor>>(),
    evaluator: sp.GetRequiredService<IPolicyEvaluationService>(), enforcement: sp.GetRequiredService<IEnforcementEngine>()));
s.AddHostedService<UsbEventUploader>();
s.AddSingleton(sp => new BluetoothEventQueue(dir, Store(sp), sp.GetRequiredService<ILogger<BluetoothEventQueue>>()));
s.AddSingleton<IBluetoothDeviceSource>(sp => sp.GetRequiredService<BlueZDeviceSource>());
s.AddSingleton<IBluetoothDeviceMonitor>(sp => new BluetoothDeviceMonitor(
    sp.GetRequiredService<IBluetoothDeviceSource>(), sp.GetRequiredService<BluetoothEventQueue>(), new BluetoothStateStore(dir, Store(sp)),
    sp.GetRequiredService<ILogger<BluetoothDeviceMonitor>>(), evaluator: sp.GetRequiredService<IPolicyEvaluationService>(),
    enforcement: sp.GetRequiredService<IEnforcementEngine>()));
s.AddHostedService<BluetoothEventUploader>();

// Sessions.
s.AddSingleton<SessionChangeNotifications>();
s.AddSingleton<UserActivityEventQueue>(sp => new LinuxUserActivityEventQueue(dir, Store(sp), sp.GetRequiredService<ILogger<UserActivityEventQueue>>()));
s.AddSingleton<IUserSessionStateStore>(sp => new SecureUserSessionStateStore(Store(sp), dir, sp.GetRequiredService<ILogger<UserActivityMonitor>>()));
s.AddSingleton<IForegroundApplicationResolver>(sp => new ForegroundApplicationResolver(sp.GetRequiredService<IProcessInfoResolver>()));
s.AddSingleton<UserActivityMonitor>();
s.AddHostedService(sp => sp.GetRequiredService<UserActivityMonitor>());
s.AddHostedService<UserActivityEventUploader>();
s.AddHostedService<LinuxSessionWatcher>();

// Phishing: e-mail files only (no browser is read on Linux).
s.AddSingleton(sp => new PhishingThreatFeeds(
    new PhishingBlocklistFeed(sp.GetRequiredService<ILogger<PhishingBlocklistFeed>>(), FeedClient(30), Path.Combine(dir, "threat-feeds")),
    new PhishTankFeed(sp.GetRequiredService<ILogger<PhishTankFeed>>(), FeedClient(120), Path.Combine(dir, "threat-feeds"))));
s.AddSingleton(sp => new PhishingAnalyzer(sp.GetRequiredService<PhishingThreatFeeds>(), PhishingMlModel.Shared));
s.AddSingleton(sp => new EmailPhishingAnalyzer(sp.GetRequiredService<PhishingAnalyzer>(), EmailMlModel.Shared));
s.AddSingleton(sp => new PhishingUrlEventQueue(dir, Store(sp), sp.GetRequiredService<ILogger<PhishingUrlEventQueue>>()));
s.AddHostedService<EmailPhishingWorker>();
s.AddHostedService<LinuxPhishingWorker>();

var host = builder.Build();
LoggedInUserResolver.Source = host.Services.GetRequiredService<LinuxUserSessions>();
host.Run();
return 0;

static HttpClient FeedClient(int timeoutSeconds)
{
    var client = new HttpClient { Timeout = TimeSpan.FromSeconds(timeoutSeconds) };
    client.DefaultRequestHeaders.UserAgent.ParseAdd("EndpointDLP-Agent/1.0 (phishing-detection)"); // as on Windows
    return client;
}

internal static class EnrollmentCode
{
    public static string Read(LinuxAgentOptions options)
    {
        var credentials = Environment.GetEnvironmentVariable("CREDENTIALS_DIRECTORY");
        foreach (var path in new[] { string.IsNullOrEmpty(credentials) ? null : Path.Combine(credentials, "enrollment-code"), options.EnrollmentCodeFile })
        {
            try
            {
                if (path is not null && File.Exists(path)) return File.ReadLines(path).FirstOrDefault()?.Trim() ?? "";
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
        return "";
    }
}
