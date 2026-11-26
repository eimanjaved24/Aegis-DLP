namespace EndpointDlp.WebcamPrivacy.Detection;

/// <summary>Raw model output: row-major data plus its shape, e.g. [1, 84, 8400].</summary>
public readonly record struct InferenceOutput(float[] Data, int[] Shape);

/// <summary>
/// Seam between the engine and the neural-network runtime, so everything
/// around inference (preprocessing, decoding, filtering) is unit-testable
/// with a fake backend and no model file.
/// </summary>
public interface IInferenceBackend : IDisposable
{
    /// <summary>Side of the square input the model expects.</summary>
    int InputSize { get; }

    /// <summary>Runs one inference. <paramref name="input"/> is NCHW float32, RGB, 0..1, length 3*S*S.</summary>
    InferenceOutput Run(float[] input);
}
