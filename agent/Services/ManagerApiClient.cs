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

    public async Task<EndpointDlp.Agent.Services.Enforcement.EnforcementResultBatchResponse> UploadEnforcementResultsAsync(
        string apiToken, EndpointDlp.Agent.Services.Enforcement.EnforcementResultBatchRequest request, CancellationToken ct)
    {
        using var message = new HttpRequestMessage(HttpMethod.Post, $"{BaseUrl}/api/agents/enforcement-results")
        {
            Content = JsonContent.Create(request),
        };
        message.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiToken);

        using var response = await _http.SendAsync(message, ct);
        response.EnsureSuccessStatusCode();

        var result = await response.Content.ReadFromJsonAsync<EndpointDlp.Agent.Services.Enforcement.EnforcementResultBatchResponse>(cancellationToken: ct);
        return result ?? throw new InvalidOperationException("Manager returned an empty enforcement-results response.");
    }

    public async Task<UsbEventBatchResponse> UploadUsbEventsAsync(string apiToken, UsbEventBatchRequest request, CancellationToken ct)
    {
        using var message = new HttpRequestMessage(HttpMethod.Post, $"{BaseUrl}/api/agents/usb-events")
        {
            Content = JsonContent.Create(request),
        };
        message.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiToken);

        using var response = await _http.SendAsync(message, ct);
        response.EnsureSuccessStatusCode();

        var result = await response.Content.ReadFromJsonAsync<UsbEventBatchResponse>(cancellationToken: ct);
        return result ?? throw new InvalidOperationException("Manager returned an empty usb-events response.");
    }

    public async Task<UserActivityEventBatchResponse> UploadUserActivityEventsAsync(string apiToken, UserActivityEventBatchRequest request, CancellationToken ct)
    {
        using var message = new HttpRequestMessage(HttpMethod.Post, $"{BaseUrl}/api/agents/user-activity-events")
        {
            Content = JsonContent.Create(request),
        };
        message.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiToken);

        using var response = await _http.SendAsync(message, ct);
        response.EnsureSuccessStatusCode();

        var result = await response.Content.ReadFromJsonAsync<UserActivityEventBatchResponse>(cancellationToken: ct);
        return result ?? throw new InvalidOperationException("Manager returned an empty user-activity-events response.");
    }

    public async Task<BluetoothEventBatchResponse> UploadBluetoothEventsAsync(string apiToken, BluetoothEventBatchRequest request, CancellationToken ct)
    {
        using var message = new HttpRequestMessage(HttpMethod.Post, $"{BaseUrl}/api/agents/bluetooth-events")
        {
            Content = JsonContent.Create(request),
        };
        message.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiToken);

        using var response = await _http.SendAsync(message, ct);
        response.EnsureSuccessStatusCode();

        var result = await response.Content.ReadFromJsonAsync<BluetoothEventBatchResponse>(cancellationToken: ct);
        return result ?? throw new InvalidOperationException("Manager returned an empty bluetooth-events response.");
    }

    public async Task<NetworkEventBatchResponse> UploadNetworkEventsAsync(string apiToken, NetworkEventBatchRequest request, CancellationToken ct)
    {
        using var message = new HttpRequestMessage(HttpMethod.Post, $"{BaseUrl}/api/agents/network-events") { Content = JsonContent.Create(request) };
        message.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiToken);
        using var response = await _http.SendAsync(message, ct);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<NetworkEventBatchResponse>(cancellationToken: ct)
            ?? throw new InvalidOperationException("Manager returned an empty network-events response.");
    }

    public async Task UploadNetworkHealthAsync(string apiToken, NetworkHealthReport report, CancellationToken ct)
    {
        using var message = new HttpRequestMessage(HttpMethod.Post, $"{BaseUrl}/api/agents/network-health") { Content = JsonContent.Create(report) };
        message.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiToken);
        using var response = await _http.SendAsync(message, ct);
        response.EnsureSuccessStatusCode();
    }

    public async Task UploadBrowserExtensionStatusAsync(string apiToken, BrowserExtensionStatusRequest request, CancellationToken ct)
    {
        using var message = new HttpRequestMessage(HttpMethod.Post, $"{BaseUrl}/api/agents/browser-extension-status")
        {
            Content = JsonContent.Create(request),
        };
        message.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiToken);
        using var response = await _http.SendAsync(message, ct);
        response.EnsureSuccessStatusCode();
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

    public async Task<PhishingUrlEventBatchResponse> UploadPhishingUrlEventsAsync(string apiToken, PhishingUrlEventBatchRequest request, CancellationToken ct)
    {
        using var message = new HttpRequestMessage(HttpMethod.Post, $"{BaseUrl}/api/agents/phishing-url-events")
        {
            Content = JsonContent.Create(request),
        };
        message.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiToken);

        using var response = await _http.SendAsync(message, ct);
        response.EnsureSuccessStatusCode();

        var result = await response.Content.ReadFromJsonAsync<PhishingUrlEventBatchResponse>(cancellationToken: ct);
        return result ?? throw new InvalidOperationException("Manager returned an empty phishing-url-events response.");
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

    public async Task<UpdateCheckResponse> CheckForUpdateAsync(string apiToken, string currentVersion, CancellationToken ct)
    {
        using var message = new HttpRequestMessage(
            HttpMethod.Get,
            $"{BaseUrl}/api/agents/update-check?current_version={Uri.EscapeDataString(currentVersion)}");
        message.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiToken);

        using var response = await _http.SendAsync(message, ct);
        response.EnsureSuccessStatusCode();

        var result = await response.Content.ReadFromJsonAsync<UpdateCheckResponse>(cancellationToken: ct);
        return result ?? throw new InvalidOperationException("Manager returned an empty update-check response.");
    }

    // The download_url is a Supabase Storage signed URL, not a manager
    // endpoint -- absolute, already carries its own short-lived auth in
    // the query string, and needs no Bearer header. Safe to send through
    // this same HttpClient since it's never given a BaseAddress (every
    // other method here builds its own full "{BaseUrl}/..." URL for the
    // same reason).
    public async Task<byte[]> DownloadBuildAsync(string downloadUrl, CancellationToken ct)
    {
        using var response = await _http.GetAsync(downloadUrl, ct);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadAsByteArrayAsync(ct);
    }

    public async Task ReportUpdateStatusAsync(string apiToken, string buildId, UpdateStatusRequest request, CancellationToken ct)
    {
        using var message = new HttpRequestMessage(HttpMethod.Post, $"{BaseUrl}/api/agents/updates/{buildId}/status")
        {
            Content = JsonContent.Create(request),
        };
        message.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiToken);

        using var response = await _http.SendAsync(message, ct);
        response.EnsureSuccessStatusCode();
    }
    // --- Add this method to ManagerApiClient.cs, alongside
// UploadFileEventsAsync / UploadBrowserUploadEventsAsync. Nothing else in
// that file changes. ---

    public async Task<PiiScanEventBatchResponse> UploadPiiScanEventsAsync(string apiToken, PiiScanEventBatchRequest request, CancellationToken ct)
    {
        using var message = new HttpRequestMessage(HttpMethod.Post, $"{BaseUrl}/api/agents/pii-scan-events")
        {
            Content = JsonContent.Create(request),
        };
        message.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiToken);

        using var response = await _http.SendAsync(message, ct);
        response.EnsureSuccessStatusCode();

        var result = await response.Content.ReadFromJsonAsync<PiiScanEventBatchResponse>(cancellationToken: ct);
        return result ?? throw new InvalidOperationException("Manager returned an empty pii-scan-events response.");
    }

    public async Task<FileClassificationBatchResponse> UploadFileClassificationsAsync(string apiToken, FileClassificationBatchRequest request, CancellationToken ct)
    {
        using var message = new HttpRequestMessage(HttpMethod.Post, $"{BaseUrl}/api/agents/file-classifications")
        {
            Content = JsonContent.Create(request),
        };
        message.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiToken);

        using var response = await _http.SendAsync(message, ct);
        response.EnsureSuccessStatusCode();

        var result = await response.Content.ReadFromJsonAsync<FileClassificationBatchResponse>(cancellationToken: ct);
        return result ?? throw new InvalidOperationException("Manager returned an empty file-classifications response.");
    }

    public Task<TextFindingEventBatchResponse> UploadClipboardEventsAsync(string apiToken, ClipboardEventBatchRequest request, CancellationToken ct) =>
        PostEventBatchAsync<ClipboardEventBatchRequest, TextFindingEventBatchResponse>(apiToken, "clipboard-events", request, ct);

    public Task<ScreenshotEventBatchResponse> UploadScreenshotEventsAsync(string apiToken, ScreenshotEventBatchRequest request, CancellationToken ct) =>
        PostEventBatchAsync<ScreenshotEventBatchRequest, ScreenshotEventBatchResponse>(apiToken, "screenshot-events", request, ct);

    public Task<TextFindingEventBatchResponse> UploadScreenTextEventsAsync(string apiToken, ScreenTextEventBatchRequest request, CancellationToken ct) =>
        PostEventBatchAsync<ScreenTextEventBatchRequest, TextFindingEventBatchResponse>(apiToken, "screen-text-events", request, ct);

    public Task<WebcamEventBatchResponse> UploadWebcamEventsAsync(string apiToken, WebcamEventBatchRequest request, CancellationToken ct) =>
        PostEventBatchAsync<WebcamEventBatchRequest, WebcamEventBatchResponse>(apiToken, "webcam-events", request, ct);

    public Task<EmailDlpEventBatchResponse> UploadEmailDlpEventsAsync(string apiToken, EmailDlpEventBatchRequest request, CancellationToken ct) =>
        PostEventBatchAsync<EmailDlpEventBatchRequest, EmailDlpEventBatchResponse>(apiToken, "email-dlp-events", request, ct);

    private async Task<TResponse> PostEventBatchAsync<TRequest, TResponse>(string apiToken, string route, TRequest request, CancellationToken ct)
    {
        using var message = new HttpRequestMessage(HttpMethod.Post, $"{BaseUrl}/api/agents/{route}")
        {
            Content = JsonContent.Create(request),
        };
        message.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiToken);

        using var response = await _http.SendAsync(message, ct);
        response.EnsureSuccessStatusCode();

        var result = await response.Content.ReadFromJsonAsync<TResponse>(cancellationToken: ct);
        return result ?? throw new InvalidOperationException($"Manager returned an empty {route} response.");
    }
}

