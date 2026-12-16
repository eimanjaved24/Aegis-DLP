namespace EndpointDlp.WebcamPrivacy.Detection;

/// <summary>Class names from docs/webcam-privacy-contract.md.</summary>
public static class DetectionClass
{
    public const string Phone = "phone";
    public const string Camera = "camera";

    public static readonly IReadOnlyList<string> All = new[] { Phone, Camera };
}
