namespace EndpointDlp.WebcamPrivacy.Detection;

public sealed class DetectionOptions
{
    /// <summary>Path to the .onnx file.</summary>
    public string ModelPath { get; init; } = "";

    /// <summary>model-manifest.json (default: next to the model).</summary>
    public string? ManifestPath { get; init; }

    /// <summary>
    /// SHA-256 (hex) the model must have. The manifest next to the model only
    /// protects against corruption; to resist tampering pin the hash in compiled
    /// code or signed policy (same pattern as EmailModelManifest) and pass it here.
    /// </summary>
    public string? PinnedSha256 { get; init; }

    /// <summary>Detections below this are dropped by the engine.</summary>
    public double ConfidenceThreshold { get; init; } = 0.30;

    public double IouThreshold { get; init; } = 0.45;

    /// <summary>Classes to report. Must be supported by the model.</summary>
    public IReadOnlyCollection<string> TargetClasses { get; init; } = DetectionClass.All;

    /// <summary>Boxes smaller than this fraction of the frame are treated as noise.</summary>
    public double MinBoxAreaFraction { get; init; } = 0.0005;

    /// <summary>Boxes larger than this fraction of the frame are treated as noise.</summary>
    public double MaxBoxAreaFraction { get; init; } = 0.95;

    /// <summary>
    /// true (default): every model class is scored and a detection counts only if a wanted class wins, so look-alike
    /// classes the model knows (COCO's remote, book, laptop...) suppress false alarms. false: only the wanted classes
    /// are scored (more recall on a 2-class model, but a remote that scores 0.4 as a phone is reported).
    /// Measured on the author's webcam photos, competing cut false alarms from about 90% to 7% on a COCO model.
    /// </summary>
    public bool CompeteWithOtherClasses { get; init; } = true;

    /// <summary>ONNX Runtime threads. Keep low so the agent does not hog the CPU.</summary>
    public int IntraOpThreads { get; init; } = 2;

    public IReadOnlyList<string> Validate(bool requireModelPath = true)
    {
        var errors = new List<string>();
        if (requireModelPath && string.IsNullOrWhiteSpace(ModelPath))
            errors.Add("ModelPath is required");
        if (!(ConfidenceThreshold > 0 && ConfidenceThreshold <= 1))
            errors.Add("ConfidenceThreshold must be in (0, 1]");
        if (!(IouThreshold > 0 && IouThreshold < 1))
            errors.Add("IouThreshold must be in (0, 1)");
        if (TargetClasses is null || TargetClasses.Count == 0)
            errors.Add("TargetClasses must not be empty");
        else if (TargetClasses.Any(c => !DetectionClass.All.Contains(c)))
            errors.Add($"TargetClasses may only contain: {string.Join(", ", DetectionClass.All)}");
        if (!(MinBoxAreaFraction >= 0 && MinBoxAreaFraction < MaxBoxAreaFraction && MaxBoxAreaFraction <= 1))
            errors.Add("need 0 <= MinBoxAreaFraction < MaxBoxAreaFraction <= 1");
        if (IntraOpThreads < 1 || IntraOpThreads > 64)
            errors.Add("IntraOpThreads must be 1..64");
        return errors;
    }

    internal void ThrowIfInvalid(bool requireModelPath = true)
    {
        var errors = Validate(requireModelPath);
        if (errors.Count > 0)
            throw new ArgumentException("Invalid DetectionOptions: " + string.Join("; ", errors));
    }
}
