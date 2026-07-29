using EndpointDlp.Agent.Models;
using Microsoft.ML;

namespace PiiClassifierTrainer;

// Run this with `dotnet run` from this folder. Produces pii_classifier.zip
// in the output directory -- copy that file to agent/Models/ (create the
// folder if it doesn't exist) so PiiClassifierService can find it at
// AppContext.BaseDirectory/Models/pii_classifier.zip once the agent is
// built and run.
//
// Re-run this any time training_data.csv changes (more labeled rows
// added, existing rows corrected) -- there is no "online learning" here;
// each run is a fresh, deterministic (seed: 1) train from scratch.
public static class Program
{
    public static void Main()
    {
        var mlContext = new MLContext(seed: 1);

        var csvPath = Path.Combine(AppContext.BaseDirectory, "training_data.csv");
        Console.WriteLine($"Loading training data from {csvPath}");

        var dataView = mlContext.Data.LoadFromTextFile<PiiCandidateFeatures>(
            csvPath, hasHeader: true, separatorChar: ',');

        var split = mlContext.Data.TrainTestSplit(dataView, testFraction: 0.2, seed: 1);

        // FeaturizeText on the surrounding-words context is what lets the
        // model pick up on contextual signal beyond the two hand-picked
        // keyword-count columns (PositiveKeywordHits/NegativeKeywordHits)
        // -- e.g. it can learn that "documentation"/"tutorial" correlate
        // with false positives even though those specific words aren't in
        // PiiDetector's hardcoded NegativeKeywords list.
        var pipeline = mlContext.Transforms.Text
            .FeaturizeText(outputColumnName: "ContextFeaturized", inputColumnName: nameof(PiiCandidateFeatures.ContextWindow))
            .Append(mlContext.Transforms.Categorical.OneHotEncoding(
                outputColumnName: "TypeEncoded", inputColumnName: nameof(PiiCandidateFeatures.DetectionType)))
            .Append(mlContext.Transforms.Concatenate("Features",
                "TypeEncoded", "ContextFeaturized",
                nameof(PiiCandidateFeatures.Length),
                nameof(PiiCandidateFeatures.DigitRatio),
                nameof(PiiCandidateFeatures.HasChecksum),
                nameof(PiiCandidateFeatures.ChecksumValid),
                nameof(PiiCandidateFeatures.PositiveKeywordHits),
                nameof(PiiCandidateFeatures.NegativeKeywordHits)))
            .Append(mlContext.Transforms.NormalizeMinMax("Features"))
            .Append(mlContext.BinaryClassification.Trainers.SdcaLogisticRegression(
                labelColumnName: nameof(PiiCandidateFeatures.Label), featureColumnName: "Features"));

        Console.WriteLine("Training...");
        var model = pipeline.Fit(split.TrainSet);

        Console.WriteLine("Evaluating on held-out test split...");
        var predictions = model.Transform(split.TestSet);
        var metrics = mlContext.BinaryClassification.Evaluate(predictions, labelColumnName: nameof(PiiCandidateFeatures.Label));

        Console.WriteLine();
        Console.WriteLine($"Accuracy:  {metrics.Accuracy:P2}");
        Console.WriteLine($"AUC:       {metrics.AreaUnderRocCurve:P2}");
        Console.WriteLine($"F1 Score:  {metrics.F1Score:P2}");
        Console.WriteLine();
        Console.WriteLine(
            "Note: this starter dataset is small (242 hand-authored rows across 21 classifier-backed "
            + "detection types -- bulk_pii_export is a 22nd type but is a scan-level aggregate signal "
            + "with no rows here, see PiiDetector.cs). These metrics tell you the "
            + "model learned the training data's patterns, not that it will generalize well to real, "
            + "unseen text -- treat them as a sanity check, not a production accuracy claim. Expand "
            + "training_data.csv with real labeled examples over time for a meaningfully better model.");

        var outputPath = Path.Combine(AppContext.BaseDirectory, "pii_classifier.zip");
        mlContext.Model.Save(model, dataView.Schema, outputPath);
        Console.WriteLine();
        Console.WriteLine($"Model saved to {outputPath}");
        Console.WriteLine("Copy this file to agent/Models/pii_classifier.zip to deploy it.");
    }
}