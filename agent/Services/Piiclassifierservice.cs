using EndpointDlp.Agent.Models;
using Microsoft.ML;

namespace EndpointDlp.Agent.Services;

// Loads the model trained offline by tools/PiiClassifierTrainer and scores
// candidates PiiDetector's regex/checksum stage has already found. This
// class only ever does inference -- training happens once, ahead of time,
// as its own console tool, not on the endpoint. Running training itself
// inside the agent would mean shipping a labeled dataset to every
// endpoint and re-training on every launch, for no benefit: the whole
// point of training separately is that the model artifact (a single .zip)
// is what ships, not the training data or process.
//
// Kept as a lazily-initialized static, matching PiiDetector's own static
// design (see that file's header) rather than introducing DI for what's
// otherwise a single static-class-based module -- avoids changing the
// call sites in ScreenIntelligenceWorker/ClipboardMonitorWorker, which
// call PiiDetector.Scan(text) directly today.
public static class PiiClassifierService
{
    // Resolved once, relative to the running exe -- same pattern
    // appsettings.json/tessdata use (see EndpointDlp.Agent.csproj's
    // <None Include> item for this file).
    private static readonly string ModelPath =
        Path.Combine(AppContext.BaseDirectory, "Models", "pii_classifier.zip");

    private static readonly object InitLock = new();
    private static MLContext? _mlContext;
    private static PredictionEngine<PiiCandidateFeatures, PiiPrediction>? _engine;
    private static bool _loadAttempted;

    // Predict() calls into ML.NET's PredictionEngine, which is not
    // thread-safe for concurrent Predict() calls on the same instance --
    // ScreenIntelligenceWorker and ClipboardMonitorWorker each run on
    // their own timer and could call this concurrently. A lock is enough
    // here (not a PredictionEnginePool): this agent's traffic is a few
    // scans per second at most, not a high-throughput server workload, so
    // lock contention is not a real concern.
    private static readonly object PredictLock = new();

    // Returns null if the model file isn't present (not yet trained/
    // deployed to this machine) or fails to load -- callers must treat
    // null as "no ML signal available" and fall back to the
    // regex+checksum+keyword result alone, never as "definitely not PII".
    // A missing model must never crash detection entirely.
    public static PiiPrediction? Predict(PiiCandidateFeatures features)
    {
        EnsureLoaded();
        if (_engine is null)
        {
            return null;
        }

        lock (PredictLock)
        {
            try
            {
                return _engine.Predict(features);
            }
            catch
            {
                // A malformed/incompatible model file (e.g. schema drift
                // between an old .zip and a newer PiiCandidateFeatures)
                // should degrade to "no ML signal", not take detection
                // down entirely.
                return null;
            }
        }
    }

    // Exposed so a worker can log the outcome once at startup, instead of
    // this only being observable indirectly via detection confidence
    // values later. True only once the model file has actually been
    // parsed into a usable PredictionEngine -- a missing or corrupt file
    // leaves this false and Predict() keeps returning null.
    public static bool IsModelLoaded
    {
        get
        {
            EnsureLoaded();
            return _engine is not null;
        }
    }

    public static void EnsureLoaded()
    {
        if (_loadAttempted)
        {
            return;
        }

        lock (InitLock)
        {
            if (_loadAttempted)
            {
                return;
            }

            _loadAttempted = true;

            if (!File.Exists(ModelPath))
            {
                return; // not trained/deployed yet -- Predict() will return null
            }

            try
            {
                _mlContext = new MLContext(seed: 1);
                var model = _mlContext.Model.Load(ModelPath, out _);
                _engine = _mlContext.Model.CreatePredictionEngine<PiiCandidateFeatures, PiiPrediction>(model);
            }
            catch
            {
                _mlContext = null;
                _engine = null;
            }
        }
    }
}