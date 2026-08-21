using System.Net.Http.Headers;
using System.Net.Http.Json;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Options;
using Microsoft.Extensions.Options;

namespace EndpointDlp.Agent.Services;

// Talks only to the Express manager API -- never to Supabase directly.
public class ManagerApiClient
{
    private readonly HttpClient _http;
    private readonly IOptionsMonitor<AgentOptions> _options;

    public ManagerApiClient(HttpClient http, IOptionsMonitor<AgentOptions> options)
    {
        _http = http;
        _options = options;
    }

    private string BaseUrl => _options.CurrentValue.ManagerBaseUrl.TrimEnd('/');

    public async Task<RegisterResponse> RegisterAsync(RegisterRequest request, CancellationToken ct)
    {
        using var response = await _http.PostAsJsonAsync($"{BaseUrl}/api/agents/register", request, ct);
        response.EnsureSuccessStatusCode();

        var result = await response.Content.ReadFromJsonAsync<RegisterResponse>(cancellationToken: ct);
        return result ?? throw new InvalidOperationException("Manager returned an empty register response.");
    }

    public async Task<HeartbeatResponse> HeartbeatAsync(string apiToken, HeartbeatRequest request, CancellationToken ct)
    {
        using var message = new HttpRequestMessage(HttpMethod.Post, $"{BaseUrl}/api/agents/heartbeat")
        {
            Content = JsonContent.Create(request),
        };
        message.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiToken);

        using var response = await _http.SendAsync(message, ct);
        response.EnsureSuccessStatusCode();

        var result = await response.Content.ReadFromJsonAsync<HeartbeatResponse>(cancellationToken: ct);
        return result ?? throw new InvalidOperationException("Manager returned an empty heartbeat response.");
    }

    public async Task<PolicyResponse> GetPolicyAsync(string apiToken, CancellationToken ct)
    {
        using var message = new HttpRequestMessage(HttpMethod.Get, $"{BaseUrl}/api/agents/policy");
        message.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiToken);

        using var response = await _http.SendAsync(message, ct);
        response.EnsureSuccessStatusCode();

        var result = await response.Content.ReadFromJsonAsync<PolicyResponse>(cancellationToken: ct);
        return result ?? throw new InvalidOperationException("Manager returned an empty policy response.");
    }

    public async Task<PolicyAckResponse> AckPolicyAsync(string apiToken, PolicyAckRequest request, CancellationToken ct)
    {
        using var message = new HttpRequestMessage(HttpMethod.Post, $"{BaseUrl}/api/agents/policy/ack")
        {
            Content = JsonContent.Create(request),
        };
        message.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiToken);

        using var response = await _http.SendAsync(message, ct);
        response.EnsureSuccessStatusCode();

        var result = await response.Content.ReadFromJsonAsync<PolicyAckResponse>(cancellationToken: ct);
        return result ?? throw new InvalidOperationException("Manager returned an empty policy ack response.");
    }

    public async Task<FileEventBatchResponse> UploadFileEventsAsync(string apiToken, FileEventBatchRequest request, CancellationToken ct)
    {
        using var message = new HttpRequestMessage(HttpMethod.Post, $"{BaseUrl}/api/agents/file-events")
        {
            Content = JsonContent.Create(request),
        };
        message.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiToken);

        using var response = await _http.SendAsync(message, ct);
        response.EnsureSuccessStatusCode();

        var result = await response.Content.ReadFromJsonAsync<FileEventBatchResponse>(cancellationToken: ct);
        return result ?? throw new InvalidOperationException("Manager returned an empty file-events response.");
    }

public async Task<PrintEventBatchResponse> UploadPrintEventsAsync(string apiToken, PrintEventBatchRequest request, CancellationToken ct)
    {
        using var message = new HttpRequestMessage(HttpMethod.Post, $"{BaseUrl}/api/agents/print-events")
        {
            Content = JsonContent.Create(request),
        };
        message.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiToken);

        using var response = await _http.SendAsync(message, ct);
        response.EnsureSuccessStatusCode();

        var result = await response.Content.ReadFromJsonAsync<PrintEventBatchResponse>(cancellationToken: ct);
        return result ?? throw new InvalidOperationException("Manager returned an empty print-events response.");
    }

    public async Task<BrowserUploadEventBatchResponse> UploadBrowserUploadEventsAsync(string apiToken, BrowserUploadEventBatchRequest request, CancellationToken ct)
    {
        using var message = new HttpRequestMessage(HttpMethod.Post, $"{BaseUrl}/api/agents/browser-upload-events")
        {
            Content = JsonContent.Create(request),
        };
        message.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiToken);

        using var response = await _http.SendAsync(message, ct);
        response.EnsureSuccessStatusCode();

        var result = await response.Content.ReadFromJsonAsync<BrowserUploadEventBatchResponse>(cancellationToken: ct);
        return result ?? throw new InvalidOperationException("Manager returned an empty browser-upload-events response.");
    }
public async Task<RemoteCommandsResponse> GetPendingCommandsAsync(string apiToken, CancellationToken ct)
    {
        using var message = new HttpRequestMessage(HttpMethod.Get, $"{BaseUrl}/api/agents/commands");
        message.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiToken);

        using var response = await _http.SendAsync(message, ct);
        response.EnsureSuccessStatusCode();

        var result = await response.Content.ReadFromJsonAsync<RemoteCommandsResponse>(cancellationToken: ct);
        return result ?? throw new InvalidOperationException("Manager returned an empty commands response.");
    }

    public async Task AckCommandAsync(string apiToken, string commandId, CommandAckRequest request, CancellationToken ct)
    {
        using var message = new HttpRequestMessage(HttpMethod.Post, $"{BaseUrl}/api/agents/commands/{commandId}/ack")
        {
            Content = JsonContent.Create(request),
        };
        message.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiToken);

        using var response = await _http.SendAsync(message, ct);
        response.EnsureSuccessStatusCode();
    }
    public async Task ReportTamperAttemptAsync(string apiToken, CancellationToken ct)
    {
        using var message = new HttpRequestMessage(HttpMethod.Post, $"{BaseUrl}/api/agents/tamper-alert");
        message.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiToken);

        using var response = await _http.SendAsync(message, ct);
        response.EnsureSuccessStatusCode();
    }
}
