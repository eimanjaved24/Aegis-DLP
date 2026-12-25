using System.Text.Json;
using System.Text.Json.Serialization;

namespace EndpointDlp.WebcamPrivacy.Capture;

/// <summary>
/// Settings for <see cref="WebcamCaptureService"/>. The JSON names are the
/// snake_case keys from docs/webcam-privacy-contract.md, so a future
/// <c>webcam_config</c> policy value can be parsed with <see cref="TryParse"/>.
///
/// Two ways to deal with bad values:
///   * <see cref="Validate"/> reports every problem (use it to show errors).
///   * <see cref="Normalize"/> returns a safe copy with every value clamped into
///     range (the service always runs on a normalized copy, so a bad policy
///     value can never produce an out-of-range capture rate).
///
/// The safe default is <c>enabled = false</c>: the camera is never touched
/// unless a policy explicitly turns it on.
/// </summary>
public sealed record WebcamCaptureOptions
{
    public const int MinFps = 2;
    public const int MaxFps = 10;
    public const int DefaultFps = 3;

    public const int MinFrameWidth = 160;
    public const int MaxFrameWidth = 1920;
    public const int MinFrameHeight = 120;
    public const int MaxFrameHeight = 1080;

    public const int MinBufferSize = 1;
    public const int MaxBufferSize = 10;

    public const int MinReconnectIntervalSeconds = 1;
    public const int MaxReconnectIntervalSeconds = 300;

    public const int MaxCameraId = 15;

    /// <summary>Master switch. When false the service never opens a camera.</summary>
    [JsonPropertyName("enabled")]
    public bool Enabled { get; init; } = false;

    /// <summary>OpenCV device index of the camera to use (0 = first camera).</summary>
    [JsonPropertyName("preferred_camera_id")]
    public int PreferredCameraId { get; init; } = 0;

    /// <summary>Frames per second to capture, 2 to 5.</summary>
    [JsonPropertyName("capture_fps")]
    public int CaptureFps { get; init; } = DefaultFps;

    /// <summary>Width of delivered frames in pixels. Frames are resized to this if the camera ignores the request.</summary>
    [JsonPropertyName("frame_width")]
    public int FrameWidth { get; init; } = 640;

    /// <summary>Height of delivered frames in pixels.</summary>
    [JsonPropertyName("frame_height")]
    public int FrameHeight { get; init; } = 480;

    /// <summary>Whether to keep trying to re-open the camera after it disconnects.</summary>
    [JsonPropertyName("reconnect_enabled")]
    public bool ReconnectEnabled { get; init; } = true;

    /// <summary>Seconds to wait between reconnect attempts (1 to 300).</summary>
    [JsonPropertyName("reconnect_interval")]
    public int ReconnectIntervalSeconds { get; init; } = 5;

    /// <summary>Most frames kept in memory for consumers. Older ones are dropped first.</summary>
    [JsonPropertyName("buffer_size")]
    public int BufferSize { get; init; } = 2;

    /// <summary>Time between frames at the (clamped) capture rate.</summary>
    [JsonIgnore]
    public TimeSpan FrameInterval =>
        TimeSpan.FromSeconds(1.0 / Math.Clamp(CaptureFps, MinFps, MaxFps));

    /// <summary>Reconnect delay, clamped into range.</summary>
    [JsonIgnore]
    public TimeSpan ReconnectInterval =>
        TimeSpan.FromSeconds(Math.Clamp(ReconnectIntervalSeconds, MinReconnectIntervalSeconds, MaxReconnectIntervalSeconds));

    /// <summary>Returns one message per invalid value. Empty means every value is in range.</summary>
    public IReadOnlyList<string> Validate()
    {
        var errors = new List<string>();
        Check(errors, "preferred_camera_id", PreferredCameraId, 0, MaxCameraId);
        Check(errors, "capture_fps", CaptureFps, MinFps, MaxFps);
        Check(errors, "frame_width", FrameWidth, MinFrameWidth, MaxFrameWidth);
        Check(errors, "frame_height", FrameHeight, MinFrameHeight, MaxFrameHeight);
        Check(errors, "reconnect_interval", ReconnectIntervalSeconds, MinReconnectIntervalSeconds, MaxReconnectIntervalSeconds);
        Check(errors, "buffer_size", BufferSize, MinBufferSize, MaxBufferSize);
        return errors;
    }

    public bool IsValid => Validate().Count == 0;

    /// <summary>A copy with every numeric value clamped into its allowed range.</summary>
    public WebcamCaptureOptions Normalize() => this with
    {
        PreferredCameraId = Math.Clamp(PreferredCameraId, 0, MaxCameraId),
        CaptureFps = Math.Clamp(CaptureFps, MinFps, MaxFps),
        FrameWidth = Math.Clamp(FrameWidth, MinFrameWidth, MaxFrameWidth),
        FrameHeight = Math.Clamp(FrameHeight, MinFrameHeight, MaxFrameHeight),
        ReconnectIntervalSeconds = Math.Clamp(ReconnectIntervalSeconds, MinReconnectIntervalSeconds, MaxReconnectIntervalSeconds),
        BufferSize = Math.Clamp(BufferSize, MinBufferSize, MaxBufferSize),
    };

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        AllowTrailingCommas = true,
        ReadCommentHandling = JsonCommentHandling.Skip,
    };

    /// <summary>
    /// Parses a snake_case JSON object. Missing keys keep their defaults. On any
    /// parse error returns false and hands back the safe defaults (disabled).
    /// Values are NOT clamped here; the service normalizes them.
    /// </summary>
    public static bool TryParse(string? json, out WebcamCaptureOptions options, out string? error)
    {
        options = new WebcamCaptureOptions();
        error = null;

        if (string.IsNullOrWhiteSpace(json))
        {
            error = "empty webcam configuration";
            return false;
        }

        try
        {
            var parsed = JsonSerializer.Deserialize<WebcamCaptureOptions>(json, JsonOptions);
            if (parsed is null)
            {
                error = "webcam configuration was null";
                return false;
            }

            options = parsed;
            return true;
        }
        catch (JsonException ex)
        {
            error = $"invalid webcam configuration: {ex.Message}";
            return false;
        }
    }

    private static void Check(List<string> errors, string name, int value, int min, int max)
    {
        if (value < min || value > max)
        {
            errors.Add($"{name} must be between {min} and {max} (was {value})");
        }
    }
}
