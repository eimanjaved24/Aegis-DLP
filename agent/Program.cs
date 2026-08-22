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
Console.OutputEncoding = System.Text.Encoding.UTF8;

builder.Services.AddWindowsService(options =>
{
    options.ServiceName = "EndpointDLP Agent";
});

builder.Services.Configure<AgentOptions>(builder.Configuration.GetSection("Agent"));
builder.Services.AddHttpClient<ManagerApiClient>();
builder.Services.AddSingleton<ConfigStore>();
builder.Services.AddSingleton<PolicyStore>();
builder.Services.AddSingleton<FileEventQueue>();
builder.Services.AddSingleton<BrowserUploadEventQueue>();
builder.Services.AddSingleton<IUsbEnforcer, WindowsUsbStorageEnforcer>();
builder.Services.AddSingleton<IFileCopyEnforcer, WindowsFileCopyEnforcer>();
builder.Services.AddSingleton<AgentHealthCollector>();
builder.Services.AddHostedService<RemoteCommandWorker>();
builder.Services.AddSingleton<IPrintEnforcer, WindowsPrintEnforcer>();
builder.Services.AddSingleton<PrintEventQueue>();
builder.Services.AddHostedService<Worker>();
builder.Services.AddSingleton<PolicyWorker>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<PolicyWorker>());
builder.Services.AddHostedService<FileActivityWatcher>();
builder.Services.AddHostedService<BrowserUploadDetector>();
builder.Services.AddHostedService<UpdateWorker>();

var logFilePath = Path.Combine(
    Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
    "EndpointDLP",
    "logs",
    "agent.log");
builder.Logging.AddProvider(new FileLoggerProvider(logFilePath));

var host = builder.Build();
host.Run();