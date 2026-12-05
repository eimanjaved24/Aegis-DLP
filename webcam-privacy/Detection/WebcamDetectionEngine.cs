namespace EndpointDlp.WebcamPrivacy.Detection;

/// <summary>
/// Phone/camera detector. <see cref="Detect"/> takes one BGR24 frame and returns
/// the raw detections for it (possibly none, possibly several). It does NOT decide
/// whether to enforce anything: feed the results to <see cref="DetectionStabilizer"/>
/// for temporal confirmation, and let the enforcement module act on that.
///
/// Intended for ONE consumer thread (the capture module's latest-frame loop);
/// calls are serialised internally, so concurrent use is safe but not faster.
/// Frames are never stored, saved, logged or transmitted, and the frame buffer
/// is only read.
/// </summary>
public sealed class WebcamDetectionEngine : IDisposable
{
    private readonly IInferenceBackend _backend;
    private readonly DetectionOptions _options;
    private readonly Dictionary<int, string> _activeClassMap;
    private readonly float[] _inputBuffer;
    private readonly object _gate = new();
    private bool _disposed;

    public ModelInfo Model { get; }

    /// <summary>Classes this engine can currently report (model support intersected with TargetClasses).</summary>
    public IReadOnlyCollection<string> ActiveClasses => _activeClassMap.Values.ToArray();

    /// <summary>Loads, verifies (hash) and starts the real ONNX Runtime model.</summary>
    public static WebcamDetectionEngine Create(DetectionOptions options)
    {
        options.ThrowIfInvalid();
        var loaded = ModelLoader.Load(options);
        var backend = new OnnxInferenceBackend(loaded.ModelBytes, options.IntraOpThreads, loaded.Info.InputSize);
        try
        {
            return new WebcamDetectionEngine(backend, loaded.Info, options);
        }
        catch
        {
            backend.Dispose();
            throw;
        }
    }

    /// <summary>For tests and custom runtimes: supply the backend yourself.</summary>
    public WebcamDetectionEngine(IInferenceBackend backend, ModelInfo model, DetectionOptions options)
    {
        ArgumentNullException.ThrowIfNull(backend);
        ArgumentNullException.ThrowIfNull(model);
        ArgumentNullException.ThrowIfNull(options);
        options.ThrowIfInvalid(requireModelPath: false);

        if (backend.InputSize != model.InputSize)
            throw new ModelInitializationException(
                $"Backend input size {backend.InputSize} does not match model manifest size {model.InputSize}.");

        _activeClassMap = model.ClassMap
            .Where(kv => options.TargetClasses.Contains(kv.Value))
            .ToDictionary(kv => kv.Key, kv => kv.Value);
        if (_activeClassMap.Count == 0)
            throw new ModelInitializationException(
                $"The model ({model.Status}) supports [{string.Join(", ", model.ClassMap.Values.Distinct())}] " +
                $"but TargetClasses is [{string.Join(", ", options.TargetClasses)}]; nothing could be detected.");

        _backend = backend;
        _options = options;
        Model = model;
        _inputBuffer = new float[3 * model.InputSize * model.InputSize];
    }

    /// <exception cref="InvalidFrameException">The frame is not a valid BGR24 frame.</exception>
    /// <exception cref="DetectionInferenceException">Inference failed or its output was unusable.</exception>
    /// <exception cref="ObjectDisposedException"/>
    public IReadOnlyList<DetectionResult> Detect(DetectionFrame frame)
    {
        if (frame.Validate() is { } problem)
            throw new InvalidFrameException(problem);

        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);

            var letterbox = YoloPreprocessor.Preprocess(frame, Model.InputSize, _inputBuffer);

            InferenceOutput output;
            try
            {
                output = _backend.Run(_inputBuffer);
            }
            catch (WebcamDetectionException)
            {
                throw;
            }
            catch (Exception e)
            {
                throw new DetectionInferenceException("Model inference failed: " + e.Message, e);
            }

            var candidates = YoloPostprocessor.Decode(
                output, _activeClassMap, _options.ConfidenceThreshold, _options.IouThreshold,
                letterbox, frame.Width, frame.Height, _options.CompeteWithOtherClasses);

            double frameArea = (double)frame.Width * frame.Height;
            var results = new List<DetectionResult>(candidates.Count);
            foreach (var c in candidates)
            {
                var box = new BoundingBox(c.X1, c.Y1, c.X2 - c.X1, c.Y2 - c.Y1);
                double fraction = box.Area / frameArea;
                if (fraction < _options.MinBoxAreaFraction || fraction > _options.MaxBoxAreaFraction)
                    continue; // implausibly small/large for a phone or camera: treat as noise
                results.Add(new DetectionResult(c.ClassName, c.Confidence, box, frame.TimestampUtc, Model.Name));
            }
            return results;
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            _backend.Dispose();
        }
    }
}
