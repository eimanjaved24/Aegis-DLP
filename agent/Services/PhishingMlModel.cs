using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace EndpointDlp.Agent.Services;

// The phishing URL classifier: an L2-regularised logistic regression over
// PhishingUrlFeatures.ToVector(), trained offline by
// tools/PhishingModelTrainer (which calls the same feature extractor, so
// training and inference can't disagree about a feature) and shipped as
// PhishingModel/phishing-url-model.json next to the agent executable.
//
// Local and deterministic: a dot product and a sigmoid, no network, no
// external runtime. Loading is strict -- the file's SHA-256 must equal the
// hash pinned at build time (PhishingModelManifest), the feature version
// and feature names must match this build exactly, and every number must be
// finite. Anything else leaves the model Unavailable, with the reason. An
// unavailable model never means "safe": the analyzer simply has no ML score
// and the rule-based checks (feeds, typosquat) decide on their own.
public enum PhishingModelStatus
{
    Loaded,
    Missing,
    IntegrityMismatch,
    Corrupt,
    Incompatible,
}

public sealed class PhishingModelFile
{
    [JsonPropertyName("format")] public string Format { get; set; } = "";
    [JsonPropertyName("model_version")] public string ModelVersion { get; set; } = "";
    [JsonPropertyName("feature_version")] public string FeatureVersion { get; set; } = "";
    [JsonPropertyName("algorithm")] public string Algorithm { get; set; } = "";
    [JsonPropertyName("feature_names")] public List<string> FeatureNames { get; set; } = new();
    [JsonPropertyName("means")] public List<double> Means { get; set; } = new();
    [JsonPropertyName("stds")] public List<double> Stds { get; set; } = new();
    [JsonPropertyName("weights")] public List<double> Weights { get; set; } = new();
    [JsonPropertyName("bias")] public double Bias { get; set; }
    // ML-only detection threshold, chosen on the validation split (never the
    // test split) for high precision -- see the trainer.
    [JsonPropertyName("ml_only_threshold")] public double MlOnlyThreshold { get; set; }
    [JsonPropertyName("training")] public JsonElement? Training { get; set; }
    [JsonPropertyName("metrics")] public JsonElement? Metrics { get; set; }
}

public sealed record PhishingMlPrediction(double Probability, IReadOnlyList<(string Feature, double Contribution)> TopContributions);

public sealed class PhishingMlModel
{
    public const string Format = "aegis-phishing-lr/1";
    public const string RelativePath = "PhishingModel/phishing-url-model.json";
    public const long MaxFileBytes = 1024 * 1024;

    private readonly double[] _means;
    private readonly double[] _stds;
    private readonly double[] _weights;
    private readonly double _bias;

    public PhishingModelStatus Status { get; }
    public string? Reason { get; }
    public string? ModelVersion { get; }
    public double MlOnlyThreshold { get; }
    public bool IsLoaded => Status == PhishingModelStatus.Loaded;

    private PhishingMlModel(PhishingModelStatus status, string? reason, PhishingModelFile? file = null)
    {
        Status = status;
        Reason = reason;
        _means = file?.Means.ToArray() ?? Array.Empty<double>();
        _stds = file?.Stds.ToArray() ?? Array.Empty<double>();
        _weights = file?.Weights.ToArray() ?? Array.Empty<double>();
        _bias = file?.Bias ?? 0;
        ModelVersion = file?.ModelVersion;
        MlOnlyThreshold = file?.MlOnlyThreshold ?? 1.0;
    }

    public static PhishingMlModel Unavailable(PhishingModelStatus status, string reason) => new(status, reason);

    // Production: the file shipped next to the agent, checked against the
    // hash pinned in this build.
    public static PhishingMlModel LoadDefault() =>
        Load(Path.Combine(AppContext.BaseDirectory, RelativePath), PhishingModelManifest.Sha256);

    // The shipped model, loaded once per process on first use.
    private static readonly Lazy<PhishingMlModel> SharedInstance = new(LoadDefault);
    public static PhishingMlModel Shared() => SharedInstance.Value;

    // Never throws. expectedSha256 = null skips the integrity check (tests
    // and the trainer's own self-check only; production always pins).
    public static PhishingMlModel Load(string path, string? expectedSha256)
    {
        byte[] bytes;
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists)
            {
                return Unavailable(PhishingModelStatus.Missing, "Model file not found.");
            }
            if (info.Length > MaxFileBytes)
            {
                return Unavailable(PhishingModelStatus.Corrupt, $"Model file is larger than {MaxFileBytes} bytes.");
            }
            bytes = File.ReadAllBytes(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return Unavailable(PhishingModelStatus.Missing, $"Model file could not be read ({ex.GetType().Name}).");
        }

        if (expectedSha256 is not null)
        {
            var actual = Convert.ToHexString(SHA256.HashData(bytes));
            if (!string.Equals(actual, expectedSha256, StringComparison.OrdinalIgnoreCase))
            {
                return Unavailable(PhishingModelStatus.IntegrityMismatch, "Model file hash does not match the hash pinned in this build.");
            }
        }

        PhishingModelFile? file;
        try
        {
            file = JsonSerializer.Deserialize<PhishingModelFile>(bytes);
        }
        catch (JsonException)
        {
            return Unavailable(PhishingModelStatus.Corrupt, "Model file is not valid JSON.");
        }
        if (file is null)
        {
            return Unavailable(PhishingModelStatus.Corrupt, "Model file is empty.");
        }
        if (file.Format != Format)
        {
            return Unavailable(PhishingModelStatus.Incompatible, $"Model format '{file.Format}' is not '{Format}'.");
        }
        if (file.FeatureVersion != PhishingUrlFeatures.FeatureVersion
            || !file.FeatureNames.SequenceEqual(PhishingUrlFeatures.FeatureNames))
        {
            return Unavailable(PhishingModelStatus.Incompatible,
                $"Model was trained on features '{file.FeatureVersion}', this agent extracts '{PhishingUrlFeatures.FeatureVersion}'.");
        }
        var n = PhishingUrlFeatures.FeatureNames.Count;
        if (file.Means.Count != n || file.Stds.Count != n || file.Weights.Count != n)
        {
            return Unavailable(PhishingModelStatus.Corrupt, "Model parameter arrays do not match the feature count.");
        }
        if (!file.Means.Concat(file.Stds).Concat(file.Weights).Append(file.Bias).Append(file.MlOnlyThreshold).All(double.IsFinite)
            || file.Stds.Any(s => s <= 0)
            || file.MlOnlyThreshold is <= 0 or > 1
            || string.IsNullOrWhiteSpace(file.ModelVersion))
        {
            return Unavailable(PhishingModelStatus.Corrupt, "Model parameters are out of range.");
        }

        return new PhishingMlModel(PhishingModelStatus.Loaded, null, file);
    }

    // Probability that the URL is phishing, plus the features that pushed it
    // up the most (weight x standardized value) -- the "why" for evidence.
    // Null when the model isn't loaded.
    public PhishingMlPrediction? Predict(PhishingUrlFeatures features, int topContributions = 3)
    {
        if (!IsLoaded)
        {
            return null;
        }

        var x = features.ToVector();
        var z = _bias;
        var contributions = new (string, double)[x.Length];
        for (var i = 0; i < x.Length; i++)
        {
            var c = _weights[i] * ((x[i] - _means[i]) / _stds[i]);
            z += c;
            contributions[i] = (PhishingUrlFeatures.FeatureNames[i], c);
        }

        var probability = 1.0 / (1.0 + Math.Exp(-Math.Clamp(z, -40, 40)));
        var top = contributions
            .Where(t => t.Item2 > 0)
            .OrderByDescending(t => t.Item2)
            .ThenBy(t => t.Item1, StringComparer.Ordinal)
            .Take(topContributions)
            .Select(t => (t.Item1, Math.Round(t.Item2, 3)))
            .ToList();
        return new PhishingMlPrediction(Math.Round(probability, 4), top);
    }
}
