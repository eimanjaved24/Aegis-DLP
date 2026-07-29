using EndpointDlp.Agent;
using EndpointDlp.Agent.Logging;
using EndpointDlp.Agent.Options;
using EndpointDlp.Agent.Services;
using Microsoft.Extensions.Hosting.WindowsServices;

var builderSettings = new HostApplicationBuilderSettings
{
    Args = args,
    // When running as a Windows Service the default content root is
    // System32, which breaks relative paths like appsettings.json. Force it
    // to the published exe's directory in that case.
    ContentRootPath = WindowsServiceHelpers.IsWindowsService() ? AppContext.BaseDirectory : null,
};

var builder = Host.CreateApplicationBuilder(builderSettings);

builder.Services.AddWindowsService(options =>
{
    options.ServiceName = "EndpointDLP Agent";
});

builder.Services.Configure<AgentOptions>(builder.Configuration.GetSection("Agent"));
builder.Services.AddHttpClient<ManagerApiClient>();
builder.Services.AddSingleton<ConfigStore>();
builder.Services.AddSingleton<PolicyStore>();
builder.Services.AddSingleton<IUsbEnforcer, WindowsUsbStorageEnforcer>();
builder.Services.AddSingleton<ScreenCaptureService>();
builder.Services.AddSingleton<IScreenTextExtractor, TesseractScreenTextExtractor>();
builder.Services.AddSingleton<ClipboardSensitivityTracker>();
builder.Services.AddSingleton<ClipboardEnforcementState>();
builder.Services.AddSingleton<PasteWatcher>();
builder.Services.AddSingleton<PhishingWarningState>();
builder.Services.AddSingleton<PhishingNotifier>();
builder.Services.AddHostedService<Worker>();
builder.Services.AddHostedService<PolicyWorker>();
builder.Services.AddHostedService<ScreenIntelligenceWorker>();
builder.Services.AddHostedService<ClipboardMonitorWorker>();

var logFilePath = Path.Combine(
    Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
    "EndpointDLP",
    "logs",
    "agent.log");
builder.Logging.AddProvider(new FileLoggerProvider(logFilePath));

var host = builder.Build();
host.Run();