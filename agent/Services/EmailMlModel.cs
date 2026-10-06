using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace EndpointDlp.Agent.Services;

// The Aegis email classifier: logistic regression over EmailFeatureExtractor's
// dense features (standardized) plus hashed word-presence bins, trained
// offline on the CEAS_08 corpus by tools/EmailPhishingModelTrainer and
// shipped as PhishingModel/email-phishing-model.json. It is a custom model
// trained on CEAS data, not the original CEAS challenge system.
//
// Same loading contract as PhishingMlModel: the file's SHA-256 must equal
// EmailModelManifest.Sha256, the feature version/names and the hash-bucket
// count must match this build, every number must be finite; otherwise the
// model is Unavailable and email scanning continues on its deterministic
// indicators and URL analysis alone. Local, offline, deterministic.
public sealed class EmailModelFile
{
    [JsonPropertyName("format")] public string Format { get; set; } = "";
    [JsonPropertyName("model_version")] public string ModelVersion { get; set; } = "";
    [JsonPropertyName("feature_version")] public string FeatureVersion { get; set; } = "";
    [JsonPropertyName("algorithm")] public string Algorithm { get; set; } = "";
    [JsonPropertyName("dense_names")] public List<string> DenseNames { get; set; } = new();
    [JsonPropertyName("means")] public List<double> Means { get; set; } = new();
    [JsonPropertyName("stds")] public List<double> Stds { get; set; } = new();
    [JsonPropertyName("dense_weights")] public List<double> DenseWeights { get; set; } = new();
    [JsonPropertyName("hash_buckets")] public int HashBuckets { get; set; }
    [JsonPropertyName("hash_weights")] public List<double> HashWeights { get; set; } = new();
    [JsonPropertyName("bias")] public double Bias { get; set; }
    // Model-only detection threshold, chosen on the validation split.
    [JsonPropertyName("detection_threshold")] public double DetectionThreshold { get; set; }
    [JsonPropertyName("training")] public JsonElement? Training { get; set; }
    [JsonPropertyName("metrics")] public JsonElement? Metrics { get; set; }
}

public sealed record EmailMlPrediction(double Probability, IReadOnlyList<(string Feature, double Contribution)> TopDenseContributions);

public sealed class EmailMlModel
{
    public const string Format = "aegis-email-lr/1";
    public const string RelativePath = "PhishingModel/email-phishing-model.json";
    public const long MaxFileBytes = 2 * 1024 * 1024;

    private readonly double[] _means = Array.Empty<double>();
    private readonly double[] _stds = Array.Empty<double>();
    private readonly double[] _dense = Array.Empty<double>();
    private readonly double[] _hash = Array.Empty<double>();
    private readonly double _bias;

    public PhishingModelStatus Status { get; }
    public string? Reason { get; }
    public string? ModelVersion { get; }
    public double DetectionThreshold { get; } = 1.0;
    public bool IsLoaded => Status == PhishingModelStatus.Loaded;

    private EmailMlModel(PhishingModelStatus status, string? reason, EmailModelFile? file = null)
    {
        Status = status;
        Reason = reason;
        if (file is null) return;
        _means = file.Means.ToArray();
        _stds = file.Stds.ToArray();
        _dense = file.DenseWeights.ToArray();
        _hash = file.HashWeights.ToArray();
        _bias = file.Bias;
        ModelVersion = file.ModelVersion;
        DetectionThreshold = file.DetectionThreshold;
    }

    public static EmailMlModel Unavailable(PhishingModelStatus status, string reason) => new(status, reason);

    public static EmailMlModel LoadDefault() =>
        Load(Path.Combine(AppContext.BaseDirectory, RelativePath), EmailModelManifest.Sha256);

    private static readonly Lazy<EmailMlModel> SharedInstance = new(LoadDefault);
    public static EmailMlModel Shared() => SharedInstance.Value;

    // Never throws. expectedSha256 = null skips the integrity check (tests and
    // the trainer's self-check only).
    public static EmailMlModel Load(string path, string? expectedSha256)
    {
        byte[] bytes;
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists) return Unavailable(PhishingModelStatus.Missing, "Email model file not found.");
            if (info.Length > MaxFileBytes) return Unavailable(PhishingModelStatus.Corrupt, "Email model file is too large.");
            bytes = File.ReadAllBytes(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return Unavailable(PhishingModelStatus.Missing, $"Email model file could not be read ({ex.GetType().Name}).");
        }

        if (expectedSha256 is not null
            && !string.Equals(Convert.ToHexString(SHA256.HashData(bytes)), expectedSha256, StringComparison.OrdinalIgnoreCase))
        {
            return Unavailable(PhishingModelStatus.IntegrityMismatch, "Email model file hash does not match the hash pinned in this build.");
        }

        EmailModelFile? file;
        try
        {
            file = JsonSerializer.Deserialize<EmailModelFile>(bytes);
        }
        catch (JsonException)
        {
            return Unavailable(PhishingModelStatus.Corrupt, "Email model file is not valid JSON.");
        }
        if (file is null) return Unavailable(PhishingModelStatus.Corrupt, "Email model file is empty.");
        if (file.Format != Format) return Unavailable(PhishingModelStatus.Incompatible, $"Email model format '{file.Format}' is not '{Format}'.");
        if (file.FeatureVersion != EmailFeatureExtractor.FeatureVersion
            || !file.DenseNames.SequenceEqual(EmailFeatureExtractor.DenseNames)
            || file.HashBuckets != EmailFeatureExtractor.HashBuckets)
        {
            return Unavailable(PhishingModelStatus.Incompatible,
                $"Email model was trained on features '{file.FeatureVersion}', this agent extracts '{EmailFeatureExtractor.FeatureVersion}'.");
        }
        var n = EmailFeatureExtractor.DenseNames.Count;
        if (file.Means.Count != n || file.Stds.Count != n || file.DenseWeights.Count != n || file.HashWeights.Count != file.HashBuckets)
        {
            return Unavailable(PhishingModelStatus.Corrupt, "Email model parameter arrays do not match the feature count.");
        }
        if (!file.Means.Concat(file.Stds).Concat(file.DenseWeights).Concat(file.HashWeights).Append(file.Bias).Append(file.DetectionThreshold).All(double.IsFinite)
            || file.Stds.Any(s => s <= 0)
            || file.DetectionThreshold is <= 0 or > 1
            || string.IsNullOrWhiteSpace(file.ModelVersion))
        {
            return Unavailable(PhishingModelStatus.Corrupt, "Email model parameters are out of range.");
        }

        return new EmailMlModel(PhishingModelStatus.Loaded, null, file);
    }

    public EmailMlPrediction? Predict(EmailFeatures features, int top = 3)
    {
        if (!IsLoaded) return null;
        var z = _bias;
        var contributions = new (string, double)[_dense.Length];
        for (var i = 0; i < _dense.Length; i++)
        {
            var c = _dense[i] * ((features.Dense[i] - _means[i]) / _stds[i]);
            z += c;
            contributions[i] = (EmailFeatureExtractor.DenseNames[i], c);
        }
        double wordContribution = 0;
        foreach (var bin in features.HashedTokens)
        {
            if ((uint)bin < (uint)_hash.Length) wordContribution += _hash[bin];
        }
        z += wordContribution;

        var p = 1.0 / (1.0 + Math.Exp(-Math.Clamp(z, -40, 40)));
        var topList = contributions.Append(("message_wording", wordContribution))
            .Where(t => t.Item2 > 0)
            .OrderByDescending(t => t.Item2).ThenBy(t => t.Item1, StringComparer.Ordinal)
            .Take(top)
            .Select(t => (t.Item1, Math.Round(t.Item2, 3)))
            .ToList();
        return new EmailMlPrediction(Math.Round(p, 4), topList);
    }
}
