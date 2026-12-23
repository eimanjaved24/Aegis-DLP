namespace EndpointDlp.WebcamPrivacy.Detection;

/// <summary>One detected object. A frame can yield several, or none.</summary>
/// <param name="ClassName">"phone" or "camera".</param>
/// <param name="Confidence">0.0 - 1.0.</param>
/// <param name="BoundingBox">Pixels in the input frame.</param>
/// <param name="Timestamp">Copied from the input frame (capture time).</param>
/// <param name="ModelName">Identifies the model, e.g. "webcam-detector-pretrained".</param>
public sealed record DetectionResult(
    string ClassName,
    double Confidence,
    BoundingBox BoundingBox,
    DateTimeOffset Timestamp,
    string ModelName);
