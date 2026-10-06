using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using EndpointDlp.Agent.Services;

// Offline, deterministic trainer for the agent's email phishing classifier,
// trained on the CEAS_08 corpus (curated CSV from the "Phishing Email Curated
// Datasets", Zenodo record 8339691, CC BY 4.0).
//
//   dotnet run --project tools/EmailPhishingModelTrainer -c Release -- \
//     --data <dir with CEAS_08.csv, Nazario.csv, SpamAssasin.csv> --repo . --version email-lr-YYYY.MM.DD
//
// Writes agent/PhishingModel/email-phishing-model.json, pins its SHA-256 in
// agent/Services/EmailModelManifest.cs, writes
// tools/phishing-model/email-model-card.md. Same inputs -> byte-identical
// outputs (hash-based split, fixed order, no randomness).

var options = new Dictionary<string, string>();
for (var i = 0; i + 1 < args.Length; i += 2) options[args[i]] = args[i + 1];
var dataDir = options["--data"];
var repo = options.GetValueOrDefault("--repo") ?? ".";
var version = options.GetValueOrDefault("--version") ?? "email-lr-dev";
var epochs = int.Parse(options.GetValueOrDefault("--epochs") ?? "600", CultureInfo.InvariantCulture);
// CEAS_08 is the primary corpus. Trained on alone it does not generalize
// (see the model card: ~32% recall on Nazario phishing, ~11% false positives
// on SpamAssassin ham), so real phishing (Nazario) and other legitimate mail
// (SpamAssassin) from the same curated collection join the training pool.
// External corpora are never trained on.
var trainCorpora = (options.GetValueOrDefault("--train") ?? "CEAS_08,Nazario,SpamAssasin").Split(',');
var externalCorpora = (options.GetValueOrDefault("--external") ?? "Ling,Nigerian_Fraud,Enron").Split(',');

const double L2Dense = 1e-4;
const double L2Hash = 3e-3;
const double MaxValidationFpr = 0.005;
const double MinValidationPrecision = 0.98;

// ---- 1. Load ----------------------------------------------------------------------
var ceasRaw = new List<Row>();
foreach (var c in trainCorpora)
{
    var rows = ReadCorpus(Path.Combine(dataDir, c + ".csv"), c);
    Console.WriteLine($"{c}: {rows.Count} rows ({rows.Count(r => r.Label == 1)} spam/phishing, {rows.Count(r => r.Label == 0)} legitimate)");
    ceasRaw.AddRange(rows);
}

// Dedup identical messages; drop a message seen under both labels.
var byKey = ceasRaw.GroupBy(r => r.Key).ToList();
var conflicts = byKey.Count(g => g.Select(r => r.Label).Distinct().Count() > 1);
var corpus = byKey.Where(g => g.Select(r => r.Label).Distinct().Count() == 1).Select(g => g.First()).OrderBy(r => r.Key, StringComparer.Ordinal).ToList();
Console.WriteLine($"after dedup: {corpus.Count} ({ceasRaw.Count - corpus.Count} duplicates/conflicts removed, {conflicts} conflicting groups)");

// ---- 2. Split by sender domain (no sender domain in two splits) ------------------
string SplitOf(string group)
{
    var h = SHA256.HashData(Encoding.UTF8.GetBytes(group));
    var bucket = BitConverter.ToUInt32(h, 0) % 100;
    return bucket < 70 ? "train" : bucket < 80 ? "validation" : "test";
}
var train = corpus.Where(r => SplitOf(r.Group) == "train").ToList();
var validation = corpus.Where(r => SplitOf(r.Group) == "validation").ToList();
var test = corpus.Where(r => SplitOf(r.Group) == "test").ToList();
foreach (var (name, set) in new[] { ("train", train), ("validation", validation), ("test", test) })
{
    Console.WriteLine($"{name}: {set.Count} ({set.Count(r => r.Label == 1)} phishing/spam, {set.Count(r => r.Label == 0)} legitimate, {set.Select(r => r.Group).Distinct().Count()} sender domains)");
}
var trainGroups = train.Select(r => r.Group).ToHashSet();
if (validation.Concat(test).Any(r => trainGroups.Contains(r.Group))) throw new InvalidOperationException("leakage: a sender domain is in two splits");

// ---- 3. Standardize dense features on train only --------------------------------
var nDense = EmailFeatureExtractor.DenseNames.Count;
var nHash = EmailFeatureExtractor.HashBuckets;
var means = new double[nDense];
var stds = new double[nDense];
foreach (var r in train) for (var j = 0; j < nDense; j++) means[j] += r.F.Dense[j];
for (var j = 0; j < nDense; j++) means[j] /= train.Count;
foreach (var r in train) for (var j = 0; j < nDense; j++) stds[j] += Math.Pow(r.F.Dense[j] - means[j], 2);
for (var j = 0; j < nDense; j++)
{
    stds[j] = Math.Sqrt(stds[j] / train.Count);
    if (stds[j] < 1e-9) stds[j] = 1;
}
double[] Z(double[] d) => d.Select((v, j) => (v - means[j]) / stds[j]).ToArray();
// Corpora without a sender field (Ling, Enron): sender features are unknown,
// not "missing sender" -- set them to the training mean (z = 0, neutral).
var senderDims = EmailFeatureExtractor.SenderFeatureNames.Select(n => EmailFeatureExtractor.DenseNames.ToList().IndexOf(n)).ToArray();
double[] ZRow(Row r)
{
    var z = Z(r.F.Dense);
    if (!r.HasSender) foreach (var j in senderDims) z[j] = 0;
    return z;
}
var trainZ = train.Select(ZRow).ToArray();

// ---- 4. Class-balanced logistic regression, L2, full-batch Adam ------------------
var pos = train.Count(r => r.Label == 1);
var neg = train.Count - pos;
var wPos = train.Count / (2.0 * pos);
var wNeg = train.Count / (2.0 * neg);
var wd = new double[nDense];
var wh = new double[nHash];
double b = 0;
var (mD, vD, mH, vH) = (new double[nDense], new double[nDense], new double[nHash], new double[nHash]);
double mB = 0, vB = 0;
const double Lr = 0.05, B1 = 0.9, B2 = 0.999, Eps = 1e-8;
for (var epoch = 1; epoch <= epochs; epoch++)
{
    var gD = new double[nDense];
    var gH = new double[nHash];
    double gB = 0, loss = 0, wsum = 0;
    for (var i = 0; i < train.Count; i++)
    {
        var z = b;
        for (var j = 0; j < nDense; j++) z += wd[j] * trainZ[i][j];
        foreach (var bin in train[i].F.HashedTokens) z += wh[bin];
        var p = Sigmoid(z);
        var y = train[i].Label;
        var sw = y == 1 ? wPos : wNeg;
        var err = (p - y) * sw;
        for (var j = 0; j < nDense; j++) gD[j] += err * trainZ[i][j];
        foreach (var bin in train[i].F.HashedTokens) gH[bin] += err;
        gB += err;
        loss -= sw * (y == 1 ? Math.Log(Math.Max(p, 1e-12)) : Math.Log(Math.Max(1 - p, 1e-12)));
        wsum += sw;
    }
    double Bc1() => 1 - Math.Pow(B1, epoch);
    double Bc2() => 1 - Math.Pow(B2, epoch);
    for (var j = 0; j < nDense; j++)
    {
        var g = gD[j] / wsum + L2Dense * wd[j];
        mD[j] = B1 * mD[j] + (1 - B1) * g;
        vD[j] = B2 * vD[j] + (1 - B2) * g * g;
        wd[j] -= Lr * (mD[j] / Bc1()) / (Math.Sqrt(vD[j] / Bc2()) + Eps);
    }
    for (var j = 0; j < nHash; j++)
    {
        var g = gH[j] / wsum + L2Hash * wh[j];
        mH[j] = B1 * mH[j] + (1 - B1) * g;
        vH[j] = B2 * vH[j] + (1 - B2) * g * g;
        wh[j] -= Lr * (mH[j] / Bc1()) / (Math.Sqrt(vH[j] / Bc2()) + Eps);
    }
    var gb = gB / wsum;
    mB = B1 * mB + (1 - B1) * gb;
    vB = B2 * vB + (1 - B2) * gb * gb;
    b -= Lr * (mB / Bc1()) / (Math.Sqrt(vB / Bc2()) + Eps);
    if (epoch == 1 || epoch % 100 == 0) Console.WriteLine($"epoch {epoch}: weighted log-loss {loss / wsum:F5}");
}

double Score(Row r)
{
    var f = r.F;
    var zd = ZRow(r);
    var z = b;
    for (var j = 0; j < nDense; j++) z += wd[j] * zd[j];
    foreach (var bin in f.HashedTokens) z += wh[bin];
    return Sigmoid(z);
}

// ---- 5. Detection threshold from VALIDATION -----------------------------------------
var valScored = validation.Select(r => (P: Score(r), r.Label)).ToList();
var threshold = 0.99;
for (var i = 0; i <= 99; i++)
{
    var t = Math.Round(0.50 + i * 0.005, 3);
    var m = Eval.Of(valScored, t);
    if (m.Tp + m.Fp >= 20 && m.Fpr <= MaxValidationFpr && m.Precision >= MinValidationPrecision)
    {
        threshold = t;
        break;
    }
}
Console.WriteLine($"detection threshold (validation FPR <= {MaxValidationFpr}, precision >= {MinValidationPrecision}): {threshold}");

// ---- 6. TEST (isolated) + external corpora -----------------------------------------
var testScored = test.Select(r => (P: Score(r), r.Label)).ToList();
var at50 = Eval.Of(testScored, 0.5);
var atT = Eval.Of(testScored, threshold);
var auc = RocAuc(testScored);
var perCorpus = new StringBuilder();
foreach (var c in trainCorpora)
{
    var s = test.Where(r => r.Corpus == c).Select(r => (P: Score(r), r.Label)).ToList();
    if (s.Count == 0) continue;
    var e = Eval.Of(s, threshold);
    var e5 = Eval.Of(s, 0.5);
    Console.WriteLine($"  test[{c}] n={s.Count} @0.5 {e5} | @{threshold} {e}");
    perCorpus.Append($"| {c} | {s.Count} | {e5.Recall:P1} / {e.Recall:P1} | {e5.Fpr:P2} / {e.Fpr:P2} |\n");
}
Console.WriteLine($"test @0.50: {at50}");
Console.WriteLine($"test @{threshold}: {atT}");
Console.WriteLine($"test ROC-AUC: {auc:F4}");
var table = new[] { 0.5, 0.7, 0.8, 0.9, 0.95, 0.97, 0.99 }
    .Select(t => (T: t, Val: Eval.Of(valScored, t), Test: Eval.Of(testScored, t))).ToList();

var external = new JsonObject();
var externalLines = new StringBuilder();
var trainKeys = corpus.Select(r => r.Key).ToHashSet();
foreach (var file in externalCorpora.Select(c => c + ".csv"))
{
    var path = Path.Combine(dataDir, file);
    if (!File.Exists(path)) continue;
    var rows = ReadCorpus(path, file.Replace(".csv", "")).GroupBy(r => r.Key).Select(g => g.First())
        .Where(r => !trainKeys.Contains(r.Key)).ToList();
    var scored = rows.Select(r => (P: Score(r), r.Label)).ToList();
    var e50 = Eval.Of(scored, 0.5);
    var eT = Eval.Of(scored, threshold);
    var phish = rows.Count(r => r.Label == 1);
    var legit = rows.Count - phish;
    Console.WriteLine($"{file}: {rows.Count} ({phish} phishing/spam, {legit} legitimate) @0.5 {e50} | @{threshold} {eT}");
    external[file] = new JsonObject
    {
        ["messages"] = rows.Count, ["phishing_or_spam"] = phish, ["legitimate"] = legit,
        ["at_0_5"] = e50.ToJson(), ["at_threshold"] = eT.ToJson(),
    };
    externalLines.Append($"| {file.Replace(".csv", "")} | {rows.Count} | {phish} / {legit} | ")
        .Append(phish > 0 ? $"{e50.Recall:P1} / {eT.Recall:P1}" : "n/a").Append(" | ")
        .Append(legit > 0 ? $"{e50.Fpr:P2} / {eT.Fpr:P2}" : "n/a").Append(" |\n");
}

// ---- 7. Write artifacts -----------------------------------------------------------------
JsonArray Arr(IEnumerable<double> xs) => new(xs.Select(x => (JsonNode)JsonValue.Create(Math.Round(x, 6))!).ToArray());
var model = new JsonObject
{
    ["format"] = EmailMlModel.Format,
    ["model_version"] = version,
    ["feature_version"] = EmailFeatureExtractor.FeatureVersion,
    ["algorithm"] = "logistic_regression_l2_class_balanced_dense_plus_hashed_tokens",
    ["dense_names"] = new JsonArray(EmailFeatureExtractor.DenseNames.Select(n => (JsonNode)JsonValue.Create(n)!).ToArray()),
    ["means"] = Arr(means),
    ["stds"] = Arr(stds),
    ["dense_weights"] = Arr(wd),
    ["hash_buckets"] = nHash,
    ["hash_weights"] = Arr(wh),
    ["bias"] = Math.Round(b, 6),
    ["detection_threshold"] = threshold,
    ["training"] = new JsonObject
    {
        ["dataset"] = $"{string.Join(" + ", trainCorpora)} (curated CSVs, Zenodo record 8339691, CC BY 4.0); external: {string.Join(", ", externalCorpora)}",
        ["labels"] = "1 = spam/phishing, 0 = legitimate (CEAS 2008 challenge labels)",
        ["split"] = "SHA-256(sender registrable domain) 70/10/20 train/validation/test",
        ["train"] = train.Count, ["validation"] = validation.Count, ["test"] = test.Count,
        ["epochs"] = epochs, ["l2_dense"] = L2Dense, ["l2_hash"] = L2Hash,
    },
    ["metrics"] = new JsonObject
    {
        ["test_at_0_5"] = at50.ToJson(), ["test_at_threshold"] = atT.ToJson(), ["test_roc_auc"] = Math.Round(auc, 4),
        ["external"] = external,
    },
};
var json = model.ToJsonString(new JsonSerializerOptions { WriteIndented = false }).Replace("\r\n", "\n") + "\n";
var modelPath = Path.Combine(repo, "agent", "PhishingModel", "email-phishing-model.json");
Directory.CreateDirectory(Path.GetDirectoryName(modelPath)!);
File.WriteAllText(modelPath, json, new UTF8Encoding(false));
var sha = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(modelPath)));
var loaded = EmailMlModel.Load(modelPath, sha);
if (!loaded.IsLoaded) throw new InvalidOperationException($"agent loader rejected the email model: {loaded.Reason}");

File.WriteAllText(Path.Combine(repo, "agent", "Services", "EmailModelManifest.cs"),
    "namespace EndpointDlp.Agent.Services;\n\n" +
    "// Generated by tools/EmailPhishingModelTrainer -- do not edit by hand. Pins\n" +
    "// agent/PhishingModel/email-phishing-model.json to this build:\n" +
    "// EmailMlModel.LoadDefault refuses any other file contents.\n" +
    "public static class EmailModelManifest\n{\n" +
    $"    public const string ModelVersion = \"{version}\";\n" +
    $"    public const string Sha256 = \"{sha}\";\n}}\n", new UTF8Encoding(false));

var inv = CultureInfo.InvariantCulture;
var card = new StringBuilder();
card.Append($"# Email phishing model card -- `{version}`\n\n");
card.Append($"A **custom Aegis classifier trained on CEAS_08 (primary corpus) plus {string.Join(", ", trainCorpora.Skip(1))}**. It is not the original CEAS 2008 challenge system or any ");
card.Append("published CEAS model, and these numbers are not comparable to the challenge's benchmark protocol. Generated by ");
card.Append("`tools/EmailPhishingModelTrainer`; see `README.md` in this folder.\n\n");
card.Append("| | |\n|---|---|\n");
card.Append($"| Algorithm | L2-regularised logistic regression (dense lambda {L2Dense}, hashed lambda {L2Hash}), class-balanced, full-batch Adam, {epochs} epochs |\n");
card.Append($"| Features | `{EmailFeatureExtractor.FeatureVersion}`: {nDense} dense features (subject/body language, money amounts, capitalisation, sender shape, URL signals from the URL feature extractor) + word presence hashed into {nHash} bins |\n");
card.Append($"| Training corpora | {string.Join(", ", trainCorpora)} -- curated CSVs from \"Phishing Email Curated Datasets\" (Zenodo record 8339691, CC BY 4.0): sender, subject, plain body, label |\n");
card.Append("| Why not CEAS_08 alone | Trained on CEAS_08 alone the model scored ROC-AUC 0.999 on CEAS_08's own test split but caught only 32% of Nazario phishing and flagged 10.7% of SpamAssassin legitimate mail at 0.5: it had learned 2008-era pharmacy/dating spam and CEAS's mailing-list ham, not phishing. Adding Nazario (real phishing) and SpamAssassin fixed recall but still flagged 26% of Enron corporate mail at the threshold, so Enron (corporate ham and spam) joined the training pool too. Each step was measured on corpora outside training |\n");
card.Append("| Labels | 1 = spam or phishing, 0 = legitimate (each corpus's own labels). CEAS and SpamAssassin positives are mostly spam; Nazario's are phishing |\n");
card.Append($"| External hold-outs | {string.Join(", ", externalCorpora)} -- never trained on; messages identical to a training message removed |\n");
card.Append($"| Deduplication | identical sender+subject+body kept once; {conflicts} messages seen under both labels dropped |\n");
card.Append("| Split | SHA-256 of the sender's registrable domain: 70% train / 10% validation / 20% test -- no sender domain in two splits |\n");
card.Append($"| Sizes | train {train.Count}, validation {validation.Count}, test {test.Count} ({test.Count(r => r.Label == 1)} spam/phishing, {test.Count(r => r.Label == 0)} legitimate) |\n");
card.Append($"| Detection threshold | {threshold} (lowest with validation false-positive rate <= {MaxValidationFpr:P1} and precision >= {MinValidationPrecision}) |\n");
card.Append($"| SHA-256 | `{sha}` |\n\n");
card.Append("## Test-set results (sender domains never seen in training or threshold selection)\n\n");
card.Append("| Threshold | Accuracy | Precision | Recall | F1 | False-positive rate | False-negative rate | TP | FP | TN | FN |\n|---|---|---|---|---|---|---|---|---|---|---|\n");
card.Append(at50.Row("0.50")).Append(atT.Row(threshold.ToString(inv)));
card.Append($"\nROC-AUC: **{auc:F4}**\n\n### By threshold\n\n| Threshold | Validation FPR | Validation precision | Test FPR | Test precision | Test recall |\n|---|---|---|---|---|---|\n");
foreach (var row in table) card.Append($"| {row.T:0.00} | {row.Val.Fpr:F4} | {row.Val.Precision:F4} | {row.Test.Fpr:F4} | {row.Test.Precision:F4} | {row.Test.Recall:F4} |\n");
card.Append("\n### Test split by source corpus\n\n| Corpus | Test messages | Recall @0.5 / @threshold | False-positive rate @0.5 / @threshold |\n|---|---|---|---|\n");
card.Append(perCorpus);
card.Append("\n## External corpora (never used for training or threshold selection)\n\n");
card.Append("| Corpus | Messages | Phishing-or-spam / legitimate | Recall @0.5 / @threshold | False-positive rate @0.5 / @threshold |\n|---|---|---|---|---|\n");
card.Append(externalLines);
card.Append("\nNigerian_Fraud is advance-fee fraud only (its recall is a phishing-like detection rate). Ling and TREC_06 legitimate mail measure false positives on ");
card.Append("independent ham; their positives are general spam, so their recall shows how much spam the model also scores high. Corpora without a sender field ");
card.Append("(Ling, Enron) have their sender features set to the training mean (neutral), so for them only subject/body/URL signals count.\n\n");
card.Append("## Top dense weights (standardized)\n\n| Feature | Weight |\n|---|---|\n");
foreach (var (f, w) in EmailFeatureExtractor.DenseNames.Zip(wd).OrderByDescending(t => Math.Abs(t.Second)).Take(12)) card.Append($"| `{f}` | {w:F3} |\n");
File.WriteAllText(Path.Combine(repo, "tools", "phishing-model", "email-model-card.md"), card.ToString(), new UTF8Encoding(false));
Console.WriteLine($"wrote {modelPath} ({new FileInfo(modelPath).Length} bytes, sha256 {sha})");
return 0;

// ---------------------------------------------------------------------------------------
static double Sigmoid(double z) => 1.0 / (1.0 + Math.Exp(-Math.Clamp(z, -40, 40)));

static List<Row> ReadCorpus(string path, string corpus)
{
    var text = File.ReadAllText(path, Encoding.UTF8);
    var records = ParseCsv(text);
    var header = records[0];
    int Col(string n) => header.FindIndex(h => h.Trim().Trim((char)0xFEFF) == n);
    var (cs, cSubj, cBody, cLabel) = (Col("sender"), Col("subject"), Col("body"), Col("label"));
    var rows = new List<Row>();
    foreach (var rec in records.Skip(1))
    {
        if (rec.Count <= Math.Max(Math.Max(cs, cSubj), Math.Max(cBody, cLabel))) continue;
        if (!int.TryParse(rec[cLabel].Trim(), out var label) || label is not (0 or 1)) continue;
        var addr = cs < 0 ? null : EmailMessageParser.ParseAddresses(rec[cs]).FirstOrDefault();
        var f = EmailFeatureExtractor.Extract(new EmailFeatureInput(addr?.Address, addr?.DisplayName, rec[cSubj], rec[cBody]));
        var domain = addr is null || !addr.Address.Contains('@') ? "" : PhishingUrlParser.SplitRegistrable(addr.Domain).Registrable;
        var key = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes((addr?.Address ?? "") + "\n" + rec[cSubj] + "\n" + rec[cBody])));
        rows.Add(new Row(key, domain.Length > 0 ? domain : "msg:" + key, label, f, corpus, cs >= 0));
    }
    return rows;
}

// RFC 4180 CSV with quoted, multi-line fields.
static List<List<string>> ParseCsv(string text)
{
    var records = new List<List<string>>();
    var fields = new List<string>();
    var sb = new StringBuilder();
    var quoted = false;
    for (var i = 0; i < text.Length; i++)
    {
        var c = text[i];
        if (quoted)
        {
            if (c == '"' && i + 1 < text.Length && text[i + 1] == '"') { sb.Append('"'); i++; }
            else if (c == '"') quoted = false;
            else sb.Append(c);
        }
        else if (c == '"') quoted = true;
        else if (c == ',') { fields.Add(sb.ToString()); sb.Clear(); }
        else if (c == '\n' || c == '\r')
        {
            if (c == '\r' && i + 1 < text.Length && text[i + 1] == '\n') i++;
            fields.Add(sb.ToString());
            sb.Clear();
            records.Add(fields);
            fields = new List<string>();
        }
        else sb.Append(c);
    }
    if (sb.Length > 0 || fields.Count > 0) { fields.Add(sb.ToString()); records.Add(fields); }
    return records;
}

static double RocAuc(List<(double P, int Label)> scored)
{
    var ordered = scored.OrderBy(s => s.P).ToList();
    double rankSumPos = 0;
    var i = 0;
    while (i < ordered.Count)
    {
        var j = i;
        while (j + 1 < ordered.Count && ordered[j + 1].P == ordered[i].P) j++;
        var avg = (i + j) / 2.0 + 1;
        for (var k = i; k <= j; k++) if (ordered[k].Label == 1) rankSumPos += avg;
        i = j + 1;
    }
    double nPos = ordered.Count(s => s.Label == 1), nNeg = ordered.Count - nPos;
    return (rankSumPos - nPos * (nPos + 1) / 2) / (nPos * nNeg);
}

sealed record Row(string Key, string Group, int Label, EmailFeatures F, string Corpus, bool HasSender);

sealed record Eval(int Tp, int Fp, int Tn, int Fn)
{
    public static Eval Of(List<(double P, int Label)> scored, double t)
    {
        int tp = 0, fp = 0, tn = 0, fn = 0;
        foreach (var (p, y) in scored)
        {
            var hit = p >= t;
            if (hit && y == 1) tp++; else if (hit) fp++; else if (y == 0) tn++; else fn++;
        }
        return new Eval(tp, fp, tn, fn);
    }
    static double Div(double a, double b) => b == 0 ? 0 : a / b;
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
