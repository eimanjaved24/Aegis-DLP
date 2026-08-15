using System.Text.Json.Serialization;

namespace EndpointDlp.Agent.Models;

public record RemoteCommandItem(
    [property: JsonPropertyName("id")] string Id,
    [property: JsonPropertyName("command_type")] string CommandType,
    [property: JsonPropertyName("requested_at")] string RequestedAt);

public record RemoteCommandsResponse(
    [property: JsonPropertyName("commands")] List<RemoteCommandItem> Commands);

public record CommandAckRequest(
    [property: JsonPropertyName("status")] string Status,
    [property: JsonPropertyName("result")] string? Result);