namespace EndpointDlp.WebcamPrivacy.Detection;

/// <summary>Base type for failures the caller is expected to handle (log, retry, disable).</summary>
public class WebcamDetectionException : Exception
{
    public WebcamDetectionException(string message, Exception? inner = null) : base(message, inner) { }
}

/// <summary>Model or manifest file is missing/unreadable.</summary>
public sealed class ModelUnavailableException : WebcamDetectionException
{
    public ModelUnavailableException(string message, Exception? inner = null) : base(message, inner) { }
}

/// <summary>Model was found but cannot be used (bad manifest, hash mismatch, runtime load failure, wrong shape).</summary>
public sealed class ModelInitializationException : WebcamDetectionException
{
    public ModelInitializationException(string message, Exception? inner = null) : base(message, inner) { }
}

/// <summary>Inference ran but failed, or produced output the engine cannot interpret.</summary>
public sealed class DetectionInferenceException : WebcamDetectionException
{
    public DetectionInferenceException(string message, Exception? inner = null) : base(message, inner) { }
}

/// <summary>The caller passed a frame that is not a valid BGR24 frame (a caller bug, not a runtime fault).</summary>
public sealed class InvalidFrameException : ArgumentException
{
    public InvalidFrameException(string message) : base(message, "frame") { }
}
