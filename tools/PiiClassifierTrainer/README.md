# PII Classifier Trainer

Trains the binary "is this candidate genuine PII or a false positive"
classifier that `PiiClassifierService` (agent-side) uses to score every
candidate `PiiDetector.Scan()` finds. This is a **separate console tool**,
not part of the agent build -- training happens once, offline, on your
dev machine; only the resulting `pii_classifier.zip` model file ships to
the agent.

## Why this is separate from the agent

The agent should never train a model on-device: that would mean shipping
a labeled training dataset (and the training pipeline itself) to every
endpoint, and re-training on every launch, for no benefit. Real DLP
products train centrally and deploy a static model artifact -- this
mirrors that.

## Setup and first run

```
cd tools/PiiClassifierTrainer
dotnet restore
dotnet run
```

`dotnet restore` needs real internet access to nuget.org to pull down
`Microsoft.ML` -- if you're on a restricted network, run this somewhere
that isn't.

You'll see accuracy/AUC/F1 metrics printed, followed by:

```
Model saved to <path>/pii_classifier.zip
Copy this file to agent/Models/pii_classifier.zip to deploy it.
```

Do exactly that:

```
mkdir ..\..\agent\Models    (if it doesn't already exist)
copy bin\Debug\net8.0\pii_classifier.zip ..\..\agent\Models\pii_classifier.zip
```

Then build the agent as normal (`dotnet build` in `agent/`) -- the
`.csproj`'s `<None Include="Models\pii_classifier.zip">` item copies it
next to the built exe automatically from there on.

**If you skip this step entirely**, the agent still works -- 
`PiiClassifierService` detects the missing model file and `PiiDetector`
falls back to the flat confidence values this project shipped with
before this milestone (checksum-valid = 0.90, email = 0.70, etc.).
Nothing crashes; you just don't get the classifier's context-aware
scoring until you actually train and deploy a model.

## About `training_data.csv`

This ships with **80 hand-authored rows** (10 per detection type, 50/50
true/false split) -- a starter dataset, not a production-grade one. Be
honest with yourself (and in your defense) about what this does and
doesn't prove: the accuracy/AUC numbers this prints tell you the model
learned *these 80 examples'* patterns, not that it generalizes well to
real, unseen text it's never encountered. Treat the metrics as a sanity
check that the pipeline works end to end, not as a claim about real-world
accuracy.

To meaningfully improve it, add more rows -- ideally from real
(de-identified) OCR/clipboard text your own testing produces, not more
hand-imagined sentences. Two rules that matter when adding rows:

1. **Feature counts must match what `PiiDetector.cs` actually computes.**
   `PositiveKeywordHits`/`NegativeKeywordHits` are a literal count of
   `PiiDetector.PositiveKeywords[type]` / `PiiDetector.NegativeKeywords`
   substring matches (case-insensitive) against your `ContextWindow`
   text. If you add a row where the numbers don't match what counting
   those exact lists against your own text would produce, you're
   training on a feature that doesn't correspond to reality --
   training/serving skew, one of the most common real ML bugs.
2. **No literal commas in `ContextWindow`.** The loader splits on `,`;
   a comma inside that field will misalign every column after it. Use a
   space or nothing instead.

## Re-training after adding rows

Just `dotnet run` again -- it's deterministic (seeded), so re-running on
unchanged data produces the same model.