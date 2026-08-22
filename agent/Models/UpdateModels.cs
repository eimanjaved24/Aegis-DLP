using System.Text.Json.Serialization;

namespace EndpointDlp.Agent.Models;

public record UpdateCheckResponse(
    [property: JsonPropertyName("update_available")] bool UpdateAvailable,
    [property: JsonPropertyName("build_id")] string? BuildId,
    [property: JsonPropertyName("version")] string? Version,
    [property: JsonPropertyName("sha256_hash")] string? Sha256Hash,
    [property: JsonPropertyName("signature")] string? Signature,
    [property: JsonPropertyName("download_url")] string? DownloadUrl);

public record UpdateStatusRequest(
    [property: JsonPropertyName("status")] string Status,
    [property: JsonPropertyName("error_message")] string? ErrorMessage);