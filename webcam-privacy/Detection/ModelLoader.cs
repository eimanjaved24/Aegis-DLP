using System.Security.Cryptography;
using System.Text.Json;

namespace EndpointDlp.WebcamPrivacy.Detection;

/// <summary>The verified model bytes. Hand THESE to the runtime (not the path) so the
/// file cannot be swapped between the hash check and the load.</summary>
public sealed record LoadedModel(ModelInfo Info, byte[] ModelBytes);

public static class ModelLoader
{
    private static readonly string[] AllowedStatus = { "pretrained", "fine-tuned" };

    public static LoadedModel Load(DetectionOptions options)
    {
        var modelPath = options.ModelPath;
        if (string.IsNullOrWhiteSpace(modelPath) || !File.Exists(modelPath))
            throw new ModelUnavailableException($"Model file not found: '{modelPath}'");

        var manifestPath = options.ManifestPath
            ?? Path.Combine(Path.GetDirectoryName(Path.GetFullPath(modelPath))!, "model-manifest.json");
        if (!File.Exists(manifestPath))
            throw new ModelUnavailableException($"Model manifest not found: '{manifestPath}'");

        byte[] bytes;
        string manifestJson;
        try
        {
            bytes = File.ReadAllBytes(modelPath);
            manifestJson = File.ReadAllText(manifestPath);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new ModelUnavailableException("Could not read model or manifest: " + e.Message, e);
        }

        var manifest = ParseManifest(manifestJson);
        var actual = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();

        if (!string.Equals(actual, manifest.Sha256, StringComparison.OrdinalIgnoreCase))
            throw new ModelInitializationException(
                "Model hash does not match its manifest (file modified or corrupt); refusing to load.");
        if (options.PinnedSha256 is { } pinned &&
            !string.Equals(actual, pinned.Trim(), StringComparison.OrdinalIgnoreCase))
            throw new ModelInitializationException(
                "Model hash does not match the pinned hash; refusing to load.");

        var info = new ModelInfo(Path.GetFileNameWithoutExtension(modelPath),
                                 manifest.Status, manifest.ImgSz, manifest.ClassMap, actual);
        return new LoadedModel(info, bytes);
    }

    internal sealed record ParsedManifest(string Sha256, string Status, int ImgSz,
                                          IReadOnlyDictionary<int, string> ClassMap);

    internal static ParsedManifest ParseManifest(string json)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
                throw new ModelInitializationException("Manifest must be a JSON object.");

            var sha = RequireString(root, "sha256");
            if (sha.Length != 64 || !sha.All(Uri.IsHexDigit))
                throw new ModelInitializationException("Manifest sha256 must be 64 hex characters.");

            var status = RequireString(root, "status");
            if (!AllowedStatus.Contains(status))
                throw new ModelInitializationException($"Manifest status must be one of: {string.Join(", ", AllowedStatus)}.");

            if (!root.TryGetProperty("imgsz", out var sz) || sz.ValueKind != JsonValueKind.Number
                || !sz.TryGetInt32(out var imgsz) || imgsz < 32 || imgsz > 2048)
                throw new ModelInitializationException("Manifest imgsz must be an integer in 32..2048.");

            if (!root.TryGetProperty("output_class_map", out var map) || map.ValueKind != JsonValueKind.Object)
                throw new ModelInitializationException("Manifest output_class_map is missing.");
            var classMap = new Dictionary<int, string>();
            foreach (var p in map.EnumerateObject())
            {
                if (!int.TryParse(p.Name, out var idx) || idx < 0)
                    throw new ModelInitializationException($"output_class_map key '{p.Name}' is not a class index.");
                var name = p.Value.ValueKind == JsonValueKind.String ? p.Value.GetString() : null;
                if (name is null || !DetectionClass.All.Contains(name))
                    throw new ModelInitializationException(
                        $"output_class_map[{idx}] must be one of: {string.Join(", ", DetectionClass.All)}.");
                classMap[idx] = name;
            }
            if (classMap.Count == 0)
                throw new ModelInitializationException("output_class_map is empty.");

            return new ParsedManifest(sha.ToLowerInvariant(), status, imgsz, classMap);
        }
        catch (JsonException e)
        {
            throw new ModelInitializationException("Manifest is not valid JSON: " + e.Message, e);
        }
    }

    private static string RequireString(JsonElement root, string name)
    {
        if (root.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String
            && v.GetString() is { Length: > 0 } s)
            return s;
        throw new ModelInitializationException($"Manifest field '{name}' is missing or not a string.");
    }
}
