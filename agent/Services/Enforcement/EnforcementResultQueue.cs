using System.Text.Json;
using System.Text.Json.Serialization;
using EndpointDlp.Agent.Security;

namespace EndpointDlp.Agent.Services.Enforcement;

// Wire shape of one enforcement result (POST /api/agents/enforcement-results;
// manager/server/src/lib/enforcement.js validates the same fields).
public sealed record EnforcementResultItem(
    [property: JsonPropertyName("result_id")] string ResultId,
    [property: JsonPropertyName("request_id")] string RequestId,
    [property: JsonPropertyName("origin")] string Origin,
    [property: JsonPropertyName("source_module")] string SourceModule,
    [property: JsonPropertyName("action")] string Action,
    [property: JsonPropertyName("target_type")] string TargetType,
    [property: JsonPropertyName("target_id")] string TargetId,
    [property: JsonPropertyName("status")] string Status,
    [property: JsonPropertyName("attempted")] bool Attempted,
    [property: JsonPropertyName("verified")] bool Verified,
    [property: JsonPropertyName("result_code")] string ResultCode,
    [property: JsonPropertyName("explanation")] string Explanation,
    [property: JsonPropertyName("failure_reason")] string? FailureReason,
    [property: JsonPropertyName("decision_id")] string? DecisionId,
    [property: JsonPropertyName("policy_id")] string? PolicyId,
    [property: JsonPropertyName("policy_version")] int? PolicyVersion,
    [property: JsonPropertyName("policy_content_hash")] string? PolicyContentHash,
    [property: JsonPropertyName("reason_code")] string? ReasonCode,
    [property: JsonPropertyName("remote_command_id")] string? RemoteCommandId,
    [property: JsonPropertyName("user_sid")] string? UserSid,
    [property: JsonPropertyName("adapter_name")] string? AdapterName,
    [property: JsonPropertyName("adapter_version")] string? AdapterVersion,
    [property: JsonPropertyName("requested_at")] string RequestedAt,
    [property: JsonPropertyName("started_at")] string? StartedAt,
    [property: JsonPropertyName("completed_at")] string CompletedAt,
    [property: JsonPropertyName("duration_ms")] long DurationMs,
    [property: JsonPropertyName("metadata")] Dictionary<string, string> Metadata)
{
    public static EnforcementResultItem From(EnforcementResult r) => new(
        r.ResultId, r.RequestId, r.Origin, r.SourceModule, r.Action, r.TargetType, r.TargetId, r.Status, r.Attempted, r.Verified,
        r.ResultCode, r.Explanation, r.FailureReason, r.Policy.DecisionId, r.Policy.PolicyId,
        r.Policy.PolicyVersion, r.Policy.PolicyVersion is null ? null : r.Policy.PolicyContentHash, r.Policy.ReasonCode,
        r.RemoteCommandId, r.UserSid, r.AdapterName, r.AdapterVersion,
        r.RequestedAt.ToUniversalTime().ToString("o"), r.StartedAt?.ToUniversalTime().ToString("o"), r.CompletedAt.ToUniversalTime().ToString("o"),
        r.DurationMs, r.Data.Take(16).ToDictionary(k => k.Key, v => v.Value.Length > 256 ? v.Value[..256] : v.Value));
}

public sealed record EnforcementResultBatchRequest([property: JsonPropertyName("results")] List<EnforcementResultItem> Results);

public sealed record EnforcementResultBatchResponse([property: JsonPropertyName("inserted")] int Inserted);

// File-backed, encrypted FIFO at %ProgramData%\EndpointDLP\
// enforcement-results-queue.jsonl (same design as UsbEventQueue). Results
// carry target identifiers (paths, device ids), so they are encrypted at
// rest like every other event queue.
public sealed class EnforcementResultQueue : IEnforcementResultSink
{
    public const int MaxQueued = 20_000;

    private readonly object _lock = new();
    private readonly string _configDir;
    private readonly ISecureFileStore _store;
    private readonly ILogger<EnforcementResultQueue>? _logger;

    public EnforcementResultQueue(string? configDir = null, ISecureFileStore? store = null, ILogger<EnforcementResultQueue>? logger = null)
    {
        _configDir = configDir ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "EndpointDLP");
        _store = store ?? new DpapiSecureFileStore(new DpapiEncryptionService());
        _logger = logger;
    }

    private string QueuePath => Path.Combine(_configDir, "enforcement-results-queue.jsonl");

    public void Record(EnforcementResult result) => Enqueue(EnforcementResultItem.From(result));

    public void Enqueue(EnforcementResultItem item)
    {
        lock (_lock)
        {
            Directory.CreateDirectory(_configDir);
            if (_store.CountLines(QueuePath) >= MaxQueued)
            {
                _logger?.LogError("Enforcement result queue is full ({Max}); dropping the {Action} result {Id}.", MaxQueued, item.Action, item.ResultId);
                return;
            }
            _store.AppendEncryptedLine(QueuePath, JsonSerializer.SerializeToUtf8Bytes(item));
        }
    }

    public List<EnforcementResultItem> PeekBatch(int maxCount)
    {
        lock (_lock)
        {
            var result = new List<EnforcementResultItem>(maxCount);
            foreach (var bytes in _store.ReadDecryptedLines(QueuePath, maxCount))
            {
                if (result.Count >= maxCount) break;
                try
                {
                    if (JsonSerializer.Deserialize<EnforcementResultItem>(bytes) is { } item) result.Add(item);
                }
                catch (JsonException)
                {
                }
            }
            return result;
        }
    }

    public void RemoveFlushed(int count)
    {
        lock (_lock) _store.RemoveLines(QueuePath, count);
    }

    public int Count()
    {
        lock (_lock) return _store.CountLines(QueuePath);
    }
}

// Flushes queued results to POST /api/agents/enforcement-results. Re-sent
// results are ignored by the manager (result_id is unique).
public sealed class EnforcementResultUploader : BackgroundService
{
    private static readonly TimeSpan Interval = TimeSpan.FromSeconds(30);
    private const int BatchSize = 100;

    private readonly ILogger<EnforcementResultUploader> _logger;
    private readonly EnforcementResultQueue _queue;
    private readonly ManagerApiClient _api;
    private readonly ConfigStore _configStore;

    public EnforcementResultUploader(ILogger<EnforcementResultUploader> logger, EnforcementResultQueue queue, ManagerApiClient api, ConfigStore configStore)
    {
        _logger = logger;
        _queue = queue;
        _api = api;
        _configStore = configStore;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(Interval, stoppingToken);
                if (_queue.Count() == 0) continue;
                var identity = _configStore.Load();
                if (identity is null) continue;
                while (!stoppingToken.IsCancellationRequested)
                {
                    var batch = _queue.PeekBatch(BatchSize);
                    if (batch.Count == 0) break;
                    var response = await _api.UploadEnforcementResultsAsync(identity.ApiToken, new EnforcementResultBatchRequest(batch), stoppingToken);
                    _queue.RemoveFlushed(batch.Count);
                    _logger.LogInformation("Flushed {Sent} enforcement result(s) to the manager ({Accepted} accepted).", batch.Count, response.Inserted);
                    if (batch.Count < BatchSize) break;
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to flush queued enforcement results -- still buffered locally; retrying next cycle.");
            }
        }
    }
}
