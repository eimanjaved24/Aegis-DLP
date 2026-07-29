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

    public async Task<ReportDetectionResponse> ReportDetectionAsync(string apiToken, ReportDetectionRequest request, CancellationToken ct)
    {
        using var message = new HttpRequestMessage(HttpMethod.Post, $"{BaseUrl}/api/agents/detections")
        {
            Content = JsonContent.Create(request),
        };
        message.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiToken);

        using var response = await _http.SendAsync(message, ct);
        response.EnsureSuccessStatusCode();

        var result = await response.Content.ReadFromJsonAsync<ReportDetectionResponse>(cancellationToken: ct);
        return result ?? throw new InvalidOperationException("Manager returned an empty detection report response.");
    }

    // Classification happens server-side (manager -> phishing-service), not
    // locally -- this is just the transport, same shape as
    // ReportDetectionAsync above. EnsureSuccessStatusCode will throw on the
    // 502 the manager returns if phishing-service itself is unreachable, so
    // callers should treat this the same as any other flaky-dependency call
    // (log and move on, don't let it break the scan cycle).
    public async Task<PhishingScanResponse> ScanUrlAsync(string apiToken, PhishingScanRequest request, CancellationToken ct)
    {
        using var message = new HttpRequestMessage(HttpMethod.Post, $"{BaseUrl}/api/agents/phishing/url-scan")
        {
            Content = JsonContent.Create(request),
        };
        message.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiToken);

        using var response = await _http.SendAsync(message, ct);
        response.EnsureSuccessStatusCode();

        var result = await response.Content.ReadFromJsonAsync<PhishingScanResponse>(cancellationToken: ct);
        return result ?? throw new InvalidOperationException("Manager returned an empty phishing scan response.");
    }

    // Same transport shape as ScanUrlAsync above -- see PhishingEmailScanRequest's
    // doc comment for why subject/body/sender come from OCR text rather than a
    // real email read.
    public async Task<PhishingEmailScanResponse> ScanEmailAsync(string apiToken, PhishingEmailScanRequest request, CancellationToken ct)
    {
        using var message = new HttpRequestMessage(HttpMethod.Post, $"{BaseUrl}/api/agents/phishing/email-scan")
        {
            Content = JsonContent.Create(request),
        };
        message.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiToken);

        using var response = await _http.SendAsync(message, ct);
        response.EnsureSuccessStatusCode();

        var result = await response.Content.ReadFromJsonAsync<PhishingEmailScanResponse>(cancellationToken: ct);
        return result ?? throw new InvalidOperationException("Manager returned an empty phishing email scan response.");
    }
}