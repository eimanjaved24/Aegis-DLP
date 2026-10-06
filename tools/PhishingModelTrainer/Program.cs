using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using EndpointDlp.Agent.Services;

// Offline, deterministic trainer for the agent's phishing URL classifier.
//
//   dotnet run --project tools/PhishingModelTrainer -c Release -- \
//     --data <dir from fetch_datasets.py> --version phish-lr-YYYY.MM.DD --repo <repo root>
//
// Writes agent/PhishingModel/phishing-url-model.json, pins its SHA-256 in
// agent/Services/PhishingModelManifest.cs, and writes
// tools/phishing-model/model-card.md with the evaluation. Same inputs ->
// byte-identical outputs (fixed hashing-based split, fixed iteration order,
// no randomness).

var options = ParseArgs(args);
var dataDir = options["--data"];
var repo = options.GetValueOrDefault("--repo") ?? Directory.GetCurrentDirectory();
var version = options.GetValueOrDefault("--version") ?? "phish-lr-dev";
var epochs = int.Parse(options.GetValueOrDefault("--epochs") ?? "1500", CultureInfo.InvariantCulture);

const int MaxPerDomainPhishing = 20;
const int MaxPerDomainBenign = 15;
const double L2 = 1e-4;
const double TargetValidationPrecision = 0.98;
// ML-only detections alert with no rule behind them, so the deciding number
// is how often a benign page would be flagged: at most 0.5% on validation.
const double MaxValidationFalsePositiveRate = 0.005;

// ---- 1. Load and label --------------------------------------------------------
var phishRaw = ReadPhishTank(Path.Combine(dataDir, "phishtank.csv"));
var benignRaw = File.ReadAllLines(Path.Combine(dataDir, "benign_cc.txt")).Where(l => l.Length > 0).ToList();
var openPhishRaw = File.Exists(Path.Combine(dataDir, "openphish.txt"))
    ? File.ReadAllLines(Path.Combine(dataDir, "openphish.txt")).Where(l => l.Length > 0).ToList()
    : new List<string>();
Console.WriteLine($"raw: phishtank {phishRaw.Count}, benign {benignRaw.Count}, openphish {openPhishRaw.Count}");

var phish = Prepare(phishRaw, label: 1, MaxPerDomainPhishing, out var phishDropped);
var benign = Prepare(benignRaw, label: 0, MaxPerDomainBenign, out var benignDropped);

// Identical URL under both labels: label noise, drop from both.
var conflicts = phish.Select(s => s.Key).Intersect(benign.Select(s => s.Key)).ToHashSet();
phish.RemoveAll(s => conflicts.Contains(s.Key));
benign.RemoveAll(s => conflicts.Contains(s.Key));
var all = phish.Concat(benign).ToList();
Console.WriteLine($"prepared: phishing {phish.Count} ({phishDropped} dropped), benign {benign.Count} ({benignDropped} dropped), conflicts {conflicts.Count}");

// ---- 2. Group split by registrable domain (no domain in two splits) ----------------
string SplitOf(string group)
{
    var h = SHA256.HashData(Encoding.UTF8.GetBytes(group));
    var bucket = BitConverter.ToUInt32(h, 0) % 100;
    return bucket < 70 ? "train" : bucket < 80 ? "validation" : "test";
}
var train = all.Where(s => SplitOf(s.Group) == "train").ToList();
var validation = all.Where(s => SplitOf(s.Group) == "validation").ToList();
var test = all.Where(s => SplitOf(s.Group) == "test").ToList();
foreach (var (name, set) in new[] { ("train", train), ("validation", validation), ("test", test) })
{
    Console.WriteLine($"{name}: {set.Count} ({set.Count(s => s.Label == 1)} phishing, {set.Count(s => s.Label == 0)} benign, {set.Select(s => s.Group).Distinct().Count()} domains)");
}
var trainGroups = train.Select(s => s.Group).ToHashSet();
if (validation.Concat(test).Any(s => trainGroups.Contains(s.Group)))
{
    throw new InvalidOperationException("leakage: a registrable domain is in train and in validation/test");
}

// ---- 3. Standardize on train only --------------------------------------------
var n = PhishingUrlFeatures.FeatureNames.Count;
var means = new double[n];
var stds = new double[n];
foreach (var s in train) for (var j = 0; j < n; j++) means[j] += s.X[j];
for (var j = 0; j < n; j++) means[j] /= train.Count;
foreach (var s in train) for (var j = 0; j < n; j++) stds[j] += Math.Pow(s.X[j] - means[j], 2);
for (var j = 0; j < n; j++)
{
    stds[j] = Math.Sqrt(stds[j] / train.Count);
    if (stds[j] < 1e-9) stds[j] = 1; // constant in training: contributes nothing
}
double[] Z(double[] x) => x.Select((v, j) => (v - means[j]) / stds[j]).ToArray();
var trainZ = train.Select(s => Z(s.X)).ToArray();
var trainY = train.Select(s => (double)s.Label).ToArray();

// ---- 4. Logistic regression, class-balanced, L2, full-batch Adam --------------------
var pos = trainY.Count(y => y == 1);
var neg = trainY.Length - pos;
var wPos = trainY.Length / (2.0 * pos);
var wNeg = trainY.Length / (2.0 * neg);
var w = new double[n];
double b = 0;
var (mW, vW) = (new double[n], new double[n]);
double mB = 0, vB = 0;
const double Lr = 0.05, B1 = 0.9, B2 = 0.999, Eps = 1e-8;
for (var epoch = 1; epoch <= epochs; epoch++)
{
    var gW = new double[n];
    double gB = 0, loss = 0, wsum = 0;
    for (var i = 0; i < trainZ.Length; i++)
    {
        var p = Sigmoid(Dot(w, trainZ[i]) + b);
        var sw = trainY[i] == 1 ? wPos : wNeg;
        var err = (p - trainY[i]) * sw;
        for (var j = 0; j < n; j++) gW[j] += err * trainZ[i][j];
        gB += err;
        loss -= sw * (trainY[i] == 1 ? Math.Log(Math.Max(p, 1e-12)) : Math.Log(Math.Max(1 - p, 1e-12)));
        wsum += sw;
    }
    for (var j = 0; j < n; j++) gW[j] = gW[j] / wsum + L2 * w[j];
    gB /= wsum;
    for (var j = 0; j < n; j++)
    {
        mW[j] = B1 * mW[j] + (1 - B1) * gW[j];
        vW[j] = B2 * vW[j] + (1 - B2) * gW[j] * gW[j];
        w[j] -= Lr * (mW[j] / (1 - Math.Pow(B1, epoch))) / (Math.Sqrt(vW[j] / (1 - Math.Pow(B2, epoch))) + Eps);
    }
    mB = B1 * mB + (1 - B1) * gB;
    vB = B2 * vB + (1 - B2) * gB * gB;
    b -= Lr * (mB / (1 - Math.Pow(B1, epoch))) / (Math.Sqrt(vB / (1 - Math.Pow(B2, epoch))) + Eps);
    if (epoch % 250 == 0 || epoch == 1) Console.WriteLine($"epoch {epoch}: weighted log-loss {loss / wsum:F5}");
}

double Score(Sample s) => Sigmoid(Dot(w, Z(s.X)) + b);

// ---- 5. ML-only threshold from VALIDATION -------------------------------------------
// Lowest threshold whose validation false-positive rate is <= 0.5% and
// precision >= 0.98. Never chosen on the test split.
var valScored = validation.Select(s => (P: Score(s), s.Label)).OrderByDescending(t => t.P).ToList();
var mlOnlyThreshold = 0.99;
for (var i = 0; i <= 39; i++)
{
    var t = Math.Round(0.80 + i * 0.005, 3);
    var m = Metrics(valScored.Select(v => (v.P, v.Label)).ToList(), t);
    if (m.Tp + m.Fp >= 20 && m.Fpr <= MaxValidationFalsePositiveRate && m.Precision >= TargetValidationPrecision)
    {
        mlOnlyThreshold = t;
        break;
    }
}
Console.WriteLine($"ml_only_threshold (validation FPR <= {MaxValidationFalsePositiveRate}, precision >= {TargetValidationPrecision}): {mlOnlyThreshold}");

// ---- 6. Evaluate on TEST (never used for any choice above) ----------------------------
var testScored = test.Select(s => (P: Score(s), s.Label)).ToList();
var at50 = Metrics(testScored, 0.5);
var atMl = Metrics(testScored, mlOnlyThreshold);
var auc = RocAuc(testScored);
var thresholdTable = new[] { 0.5, 0.7, 0.8, 0.88, 0.9, 0.93, 0.95, 0.97, 0.99 }
    .Select(t => (T: t, Val: Metrics(valScored.Select(v => (v.P, v.Label)).ToList(), t), Test: Metrics(testScored, t))).ToList();
foreach (var row in thresholdTable)
{
    Console.WriteLine($"  t={row.T:0.00}  validation fpr {row.Val.Fpr:F4} prec {row.Val.Precision:F4} | test fpr {row.Test.Fpr:F4} prec {row.Test.Precision:F4} rec {row.Test.Recall:F4}");
}
Console.WriteLine($"test @0.50: {at50}");
Console.WriteLine($"test @{mlOnlyThreshold}: {atMl}");
Console.WriteLine($"test ROC-AUC: {auc:F4}");

// External hold-out: OpenPhish URLs whose domain was never in training.
var openPhish = Prepare(openPhishRaw, 1, int.MaxValue, out _).Where(s => !trainGroups.Contains(s.Group)).ToList();
var openRecall50 = openPhish.Count == 0 ? double.NaN : openPhish.Count(s => Score(s) >= 0.5) / (double)openPhish.Count;
var openRecallMl = openPhish.Count == 0 ? double.NaN : openPhish.Count(s => Score(s) >= mlOnlyThreshold) / (double)openPhish.Count;
Console.WriteLine($"openphish hold-out ({openPhish.Count} unseen-domain URLs): recall @0.5 {openRecall50:F4}, @{mlOnlyThreshold} {openRecallMl:F4}");

// ---- 7. Write artifacts -------------------------------------------------------------
var inv = CultureInfo.InvariantCulture;
JsonArray Arr(IEnumerable<double> xs) => new(xs.Select(x => (JsonNode)JsonValue.Create(Math.Round(x, 8))!).ToArray());
var model = new JsonObject
{
    ["format"] = PhishingMlModel.Format,
    ["model_version"] = version,
    ["feature_version"] = PhishingUrlFeatures.FeatureVersion,
    ["algorithm"] = "logistic_regression_l2_class_balanced",
    ["feature_names"] = new JsonArray(PhishingUrlFeatures.FeatureNames.Select(f => (JsonNode)JsonValue.Create(f)!).ToArray()),
    ["means"] = Arr(means),
    ["stds"] = Arr(stds),
    ["weights"] = Arr(w),
    ["bias"] = Math.Round(b, 8),
    ["ml_only_threshold"] = mlOnlyThreshold,
    ["training"] = new JsonObject
    {
        ["positives"] = "PhishTank online-valid (verified, online)",
        ["negatives"] = "Common Crawl crawled pages on Tranco-listed domains",
        ["split"] = "SHA-256(registrable domain) 70/10/20 train/validation/test",
        ["per_domain_cap"] = $"phishing {MaxPerDomainPhishing}, benign {MaxPerDomainBenign}",
        ["train"] = train.Count, ["validation"] = validation.Count, ["test"] = test.Count,
        ["epochs"] = epochs, ["l2"] = L2,
    },
    ["metrics"] = new JsonObject
    {
        ["test_at_0_5"] = at50.ToJson(), ["test_at_ml_only_threshold"] = atMl.ToJson(),
        ["test_roc_auc"] = Math.Round(auc, 4),
        ["openphish_holdout_urls"] = openPhish.Count,
        ["openphish_recall_at_0_5"] = double.IsNaN(openRecall50) ? null : Math.Round(openRecall50, 4),
        ["openphish_recall_at_ml_only_threshold"] = double.IsNaN(openRecallMl) ? null : Math.Round(openRecallMl, 4),
    },
};
var modelJson = model.ToJsonString(new JsonSerializerOptions { WriteIndented = true }).Replace("\r\n", "\n") + "\n";
var modelPath = Path.Combine(repo, "agent", "PhishingModel", "phishing-url-model.json");
Directory.CreateDirectory(Path.GetDirectoryName(modelPath)!);
File.WriteAllText(modelPath, modelJson, new UTF8Encoding(false));
var sha = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(modelPath)));

// Self-check: the agent's real loader accepts it with the pinned hash.
var loaded = PhishingMlModel.Load(modelPath, sha);
if (!loaded.IsLoaded) throw new InvalidOperationException($"agent loader rejected the model: {loaded.Reason}");

File.WriteAllText(Path.Combine(repo, "agent", "Services", "PhishingModelManifest.cs"),
    "namespace EndpointDlp.Agent.Services;\n\n" +
    "// Generated by tools/PhishingModelTrainer -- do not edit by hand. Pins the\n" +
    "// shipped model file (agent/PhishingModel/phishing-url-model.json) to this\n" +
    "// build: PhishingMlModel.LoadDefault refuses any other file contents.\n" +
    "public static class PhishingModelManifest\n{\n" +
    $"    public const string ModelVersion = \"{version}\";\n" +
    $"    public const string Sha256 = \"{sha}\";\n}}\n", new UTF8Encoding(false));

var card = new StringBuilder();
card.Append($"# Phishing URL model card -- `{version}`\n\n");
card.Append("Generated by `tools/PhishingModelTrainer`. See `README.md` in this folder for the pipeline. ");
card.Append("This is the **URL** classifier; the email classifier (trained on CEAS_08 and related corpora) has its own card: `email-model-card.md`.\n\n");
card.Append("| | |\n|---|---|\n");
card.Append($"| Algorithm | L2-regularised logistic regression (lambda {L2}), class-balanced, full-batch Adam, {epochs} epochs |\n");
card.Append($"| Features | `{PhishingUrlFeatures.FeatureVersion}`, {n} lexical URL features (agent `PhishingFeatureExtractor`) |\n");
card.Append("| Positives | PhishTank online-valid (verified + online), capped per registrable domain |\n");
card.Append("| Negatives | Common Crawl crawled HTML pages (HTTP 200) on Tranco-listed domains |\n");
card.Append("| Split | by SHA-256 of the registrable domain: 70% train / 10% validation / 20% test -- no domain in two splits |\n");
card.Append($"| Sizes | train {train.Count} ({train.Count(s => s.Label == 1)} phishing), validation {validation.Count}, test {test.Count} ({test.Count(s => s.Label == 1)} phishing) |\n");
card.Append($"| ML-only threshold | {mlOnlyThreshold} (lowest with validation false-positive rate <= {MaxValidationFalsePositiveRate:P1} and precision >= {TargetValidationPrecision}) |\n");
card.Append($"| SHA-256 | `{sha}` |\n\n");
card.Append("## Test-set results (domains never seen in training or threshold selection)\n\n");
card.Append("| Threshold | Accuracy | Precision | Recall | F1 | False-positive rate | False-negative rate | TP | FP | TN | FN |\n|---|---|---|---|---|---|---|---|---|---|---|\n");
card.Append(at50.Row("0.50")).Append(atMl.Row(mlOnlyThreshold.ToString(inv)));
card.Append($"\nROC-AUC: **{auc:F4}**\n\n");
card.Append("### By threshold\n\n| Threshold | Validation FPR | Validation precision | Test FPR | Test precision | Test recall |\n|---|---|---|---|---|---|\n");
foreach (var row in thresholdTable)
{
    card.Append($"| {row.T:0.00} | {row.Val.Fpr:F4} | {row.Val.Precision:F4} | {row.Test.Fpr:F4} | {row.Test.Precision:F4} | {row.Test.Recall:F4} |\n");
}
card.Append("\nBelow the ML-only threshold the score still feeds the confidence of rule-based detections; it just can't raise an event on its own.\n\n");
card.Append($"External hold-out (OpenPhish feed, {openPhish.Count} URLs on domains absent from training): recall {openRecall50:P1} at 0.50, {openRecallMl:P1} at the ML-only threshold.\n\n");
card.Append("## Top weights (standardized features)\n\n| Feature | Weight |\n|---|---|\n");
foreach (var (f, wt) in PhishingUrlFeatures.FeatureNames.Zip(w).OrderByDescending(t => Math.Abs(t.Second)).Take(15))
{
    card.Append($"| `{f}` | {wt:F3} |\n");
}
File.WriteAllText(Path.Combine(repo, "tools", "phishing-model", "model-card.md"), card.ToString().Replace("\r\n", "\n"), new UTF8Encoding(false));
Console.WriteLine($"wrote {modelPath} ({new FileInfo(modelPath).Length} bytes, sha256 {sha})");
return 0;

// ---------------------------------------------------------------------------
static Dictionary<string, string> ParseArgs(string[] a)
{
    var d = new Dictionary<string, string>();
    for (var i = 0; i + 1 < a.Length; i += 2) d[a[i]] = a[i + 1];
    if (!d.ContainsKey("--data")) throw new ArgumentException("--data <dir> is required");
    return d;
}

static List<Sample> Prepare(IEnumerable<string> urls, int label, int perDomainCap, out int dropped)
{
    var seen = new HashSet<string>(StringComparer.Ordinal);
    var parsed = new List<Sample>();
    dropped = 0;
    foreach (var raw in urls)
    {
        var u = PhishingUrlParser.TryParse(raw);
        if (u is null || u.IsPrivateOrLocal || !seen.Add(u.MatchKey))
        {
            dropped++;
            continue;
        }
        parsed.Add(new Sample(u.MatchKey, u.RegistrableDomain, label, PhishingFeatureExtractor.Extract(u).ToVector()));
    }
    // Deterministic per-domain cap: keep the URLs with the smallest hash.
    var capped = parsed
        .GroupBy(s => s.Group)
        .SelectMany(g => g.OrderBy(s => Hash(s.Key), StringComparer.Ordinal).Take(perDomainCap))
        .OrderBy(s => Hash(s.Key), StringComparer.Ordinal)
        .ToList();
    dropped += parsed.Count - capped.Count;
    return capped;
}

static string Hash(string s) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(s)));

static List<string> ReadPhishTank(string path)
{
    var rows = File.ReadAllLines(path);
    var header = SplitCsv(rows[0]);
    int Col(string name) => header.IndexOf(name);
    var (urlCol, verifiedCol, onlineCol) = (Col("url"), Col("verified"), Col("online"));
    var urls = new List<string>();
    foreach (var row in rows.Skip(1))
    {
        var f = SplitCsv(row);
        if (f.Count <= Math.Max(urlCol, Math.Max(verifiedCol, onlineCol))) continue;
        if (f[verifiedCol] == "yes" && f[onlineCol] == "yes") urls.Add(f[urlCol]);
    }
    return urls;
}

static List<string> SplitCsv(string line)
{
    var fields = new List<string>();
    var sb = new StringBuilder();
    var quoted = false;
    for (var i = 0; i < line.Length; i++)
    {
        var c = line[i];
        if (quoted)
        {
            if (c == '"' && i + 1 < line.Length && line[i + 1] == '"') { sb.Append('"'); i++; }
            else if (c == '"') quoted = false;
            else sb.Append(c);
        }
        else if (c == '"') quoted = true;
        else if (c == ',') { fields.Add(sb.ToString()); sb.Clear(); }
        else sb.Append(c);
    }
    fields.Add(sb.ToString());
    return fields;
}

static double Sigmoid(double z) => 1.0 / (1.0 + Math.Exp(-Math.Clamp(z, -40, 40)));

static double Dot(double[] a, double[] x)
{
    double s = 0;
    for (var i = 0; i < a.Length; i++) s += a[i] * x[i];
    return s;
}

static Eval Metrics(List<(double P, int Label)> scored, double threshold)
{
    int tp = 0, fp = 0, tn = 0, fn = 0;
    foreach (var (p, y) in scored)
    {
        var predicted = p >= threshold;
        if (predicted && y == 1) tp++;
        else if (predicted) fp++;
        else if (y == 0) tn++;
        else fn++;
    }
    return new Eval(tp, fp, tn, fn);
}

// Rank-based (Mann-Whitney) ROC-AUC, ties counted as half.
static double RocAuc(List<(double P, int Label)> scored)
{
    var ordered = scored.OrderBy(s => s.P).ToList();
    double rankSumPos = 0;
    var i = 0;
    while (i < ordered.Count)
    {
        var j = i;
        while (j + 1 < ordered.Count && ordered[j + 1].P == ordered[i].P) j++;
        var avgRank = (i + j) / 2.0 + 1;
        for (var k = i; k <= j; k++) if (ordered[k].Label == 1) rankSumPos += avgRank;
        i = j + 1;
    }
    double nPos = ordered.Count(s => s.Label == 1), nNeg = ordered.Count - nPos;
    return (rankSumPos - nPos * (nPos + 1) / 2) / (nPos * nNeg);
}

sealed record Sample(string Key, string Group, int Label, double[] X);

sealed record Eval(int Tp, int Fp, int Tn, int Fn)
{
    double Div(double a, double b) => b == 0 ? 0 : a / b;
    public double Accuracy => Div(Tp + Tn, Tp + Fp + Tn + Fn);
    public double Precision => Div(Tp, Tp + Fp);
    public double Recall => Div(Tp, Tp + Fn);
    public double F1 => Div(2 * Precision * Recall, Precision + Recall);
    public double Fpr => Div(Fp, Fp + Tn);
    public double Fnr => Div(Fn, Fn + Tp);
    public override string ToString() =>
        $"acc {Accuracy:F4} prec {Precision:F4} rec {Recall:F4} f1 {F1:F4} fpr {Fpr:F4} fnr {Fnr:F4} (TP {Tp} FP {Fp} TN {Tn} FN {Fn})";
    public string Row(string t) =>
        $"| {t} | {Accuracy:F4} | {Precision:F4} | {Recall:F4} | {F1:F4} | {Fpr:F4} | {Fnr:F4} | {Tp} | {Fp} | {Tn} | {Fn} |\n";
    public JsonObject ToJson() => new()
    {
        ["accuracy"] = Math.Round(Accuracy, 4), ["precision"] = Math.Round(Precision, 4), ["recall"] = Math.Round(Recall, 4),
        ["f1"] = Math.Round(F1, 4), ["false_positive_rate"] = Math.Round(Fpr, 4), ["false_negative_rate"] = Math.Round(Fnr, 4),
        ["tp"] = Tp, ["fp"] = Fp, ["tn"] = Tn, ["fn"] = Fn,
    };
}
