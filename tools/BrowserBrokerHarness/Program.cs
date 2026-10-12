// Test-only: runs the agent's real BrowserExtensionBroker as the current user.
//
//   BrowserBrokerHarness <config.json>
//
// config.json:
//   { "dataDir": "...", "pipeName": "AegisDlp.BrowserBroker.Test", "hostExe": "...EndpointDlp.Agent.exe",
//     "managerBaseUrl": "http://127.0.0.1:4100" | null, "apiToken": "..." | null,
//     "policy": { PolicyResponse JSON } }
//
// Commands on stdin, one per line (results on stdout as JSON lines):
//   policy <PolicyResponse JSON>   replace the cached policy
//   delay <ms>                     make each decision wait this long (decision timeouts)
//   flush                          send queued events to the manager now
//   events                         print the events queued or sent so far
//   quit
using System.Text.Json;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Options;
using EndpointDlp.Agent.Security;
using EndpointDlp.Agent.Services;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

if (args.Length != 1)
{
    Console.Error.WriteLine("usage: BrowserBrokerHarness <config.json>");
    return 2;
}

var cfg = JsonDocument.Parse(File.ReadAllText(args[0])).RootElement;
var dataDir = cfg.GetProperty("dataDir").GetString()!;
Directory.CreateDirectory(dataDir);
string? Str(string name) => cfg.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

var options = new AgentOptions
{
    ManagerBaseUrl = Str("managerBaseUrl") ?? "http://127.0.0.1:1",
    BrowserBrokerPipeName = Str("pipeName")!,
    BrowserHostAllowedPaths = new[] { Str("hostExe")! },
    BrowserUploadScanTimeoutSeconds = 10,
};
var monitor = new StaticOptions(options);
using var loggerFactory = LoggerFactory.Create(b => b.AddSimpleConsole(o => o.SingleLine = true).SetMinimumLevel(LogLevel.Information));

var store = new DpapiSecureFileStore(new DpapiEncryptionService());
var policyStore = new PolicyStore(dataDir, store);
policyStore.Save(cfg.GetProperty("policy").Deserialize<PolicyResponse>()!);
var configStore = new ConfigStore(dataDir, new DpapiEncryptionService());
if (Str("apiToken") is { } token)
{
    configStore.Save(new AgentIdentity(Guid.NewGuid().ToString(), token, null));
}
var queue = new BrowserUploadEventQueue(dataDir, store);
var api = new ManagerApiClient(new HttpClient(), monitor);
var broker = new BrowserExtensionBroker(loggerFactory.CreateLogger<BrowserExtensionBroker>(), policyStore, configStore, api, queue, monitor);
var delayMs = 0;
broker.BeforeDecideForTests = async (_, ct) => { if (delayMs > 0) await Task.Delay(delayMs, ct); };

var sent = new List<BrowserUploadEventItem>();
async Task FlushAsync()
{
    var batch = queue.PeekBatch(200);
    if (batch.Count == 0) return;
    if (Str("apiToken") is { } t && Str("managerBaseUrl") is not null)
    {
        await api.UploadBrowserUploadEventsAsync(t, new BrowserUploadEventBatchRequest(batch), CancellationToken.None);
    }
    queue.RemoveFlushed(batch.Count);
    lock (sent) sent.AddRange(batch);
}

using var cts = new CancellationTokenSource();
await broker.StartAsync(cts.Token);
Console.WriteLine(JsonSerializer.Serialize(new { ready = true, pipe = options.BrowserBrokerPipeName }));

string? line;
while ((line = Console.ReadLine()) is not null)
{
    try
    {
        if (line.StartsWith("policy ", StringComparison.Ordinal))
        {
            policyStore.Save(JsonSerializer.Deserialize<PolicyResponse>(line[7..])!);
            Console.WriteLine(JsonSerializer.Serialize(new { ok = "policy" }));
        }
        else if (line.StartsWith("delay ", StringComparison.Ordinal))
        {
            delayMs = int.Parse(line[6..]);
            Console.WriteLine(JsonSerializer.Serialize(new { ok = "delay", ms = delayMs }));
        }
        else if (line == "flush")
        {
            await FlushAsync();
            Console.WriteLine(JsonSerializer.Serialize(new { ok = "flush" }));
        }
        else if (line == "events")
        {
            await FlushAsync();
            lock (sent) Console.WriteLine(JsonSerializer.Serialize(new { events = sent }));
        }
        else if (line == "quit")
        {
            break;
        }
    }
    catch (Exception ex)
    {
        Console.WriteLine(JsonSerializer.Serialize(new { error = ex.GetType().Name, message = ex.Message }));
    }
}
cts.Cancel();
await broker.StopAsync(CancellationToken.None);
return 0;

sealed class StaticOptions(AgentOptions value) : IOptionsMonitor<AgentOptions>
{
    public AgentOptions CurrentValue => value;
    public AgentOptions Get(string? name) => value;
    public IDisposable? OnChange(Action<AgentOptions, string?> listener) => null;
}
