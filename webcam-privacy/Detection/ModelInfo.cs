namespace EndpointDlp.WebcamPrivacy.Detection;

/// <param name="Name">Used as ModelName in results, e.g. "webcam-detector-pretrained".</param>
/// <param name="Status">"pretrained" (COCO, phone only) or "fine-tuned".</param>
/// <param name="InputSize">Square model input side in pixels.</param>
/// <param name="ClassMap">Model output class index -> contract class name.</param>
/// <param name="Sha256">Verified hash of the model bytes.</param>
public sealed record ModelInfo(
    string Name,
    string Status,
    int InputSize,
    IReadOnlyDictionary<int, string> ClassMap,
    string Sha256);
