using Microsoft.ML.OnnxRuntime;
using Microsoft.ML.OnnxRuntime.Tensors;

namespace EndpointDlp.WebcamPrivacy.Detection;

/// <summary>CPU ONNX Runtime backend. Loads from verified bytes, batch size 1.</summary>
internal sealed class OnnxInferenceBackend : IInferenceBackend
{
    private readonly InferenceSession _session;
    private readonly string _inputName;
    private bool _disposed;

    public int InputSize { get; }

    public OnnxInferenceBackend(byte[] modelBytes, int intraOpThreads, int expectedInputSize)
    {
        try
        {
            using var so = new SessionOptions
            {
                IntraOpNumThreads = intraOpThreads,
                InterOpNumThreads = 1,
                ExecutionMode = ExecutionMode.ORT_SEQUENTIAL,
                GraphOptimizationLevel = GraphOptimizationLevel.ORT_ENABLE_ALL,
            };
            _session = new InferenceSession(modelBytes, so);
        }
        catch (Exception e)
        {
            throw new ModelInitializationException("ONNX Runtime could not load the model: " + e.Message, e);
        }

        try
        {
            if (_session.InputMetadata.Count != 1)
                throw new ModelInitializationException("Model must have exactly one input.");
            var input = _session.InputMetadata.First();
            _inputName = input.Key;
            var dims = input.Value.Dimensions;
            if (dims.Length != 4 || dims[1] != 3)
                throw new ModelInitializationException("Model input must be [1, 3, H, W].");
            // Static exports report real sizes; a dynamic axis reports -1.
            int h = dims[2], w = dims[3];
            if (h > 0 && w > 0 && h != w)
                throw new ModelInitializationException($"Only square model inputs are supported (got {w}x{h}).");
            InputSize = h > 0 ? h : expectedInputSize;
            if (InputSize != expectedInputSize)
                throw new ModelInitializationException(
                    $"Manifest says input size {expectedInputSize} but the model expects {InputSize}.");
        }
        catch
        {
            _session.Dispose();
            throw;
        }
    }

    public InferenceOutput Run(float[] input)
    {
        if (_disposed) throw new ObjectDisposedException(nameof(OnnxInferenceBackend));
        var tensor = new DenseTensor<float>(input.AsMemory(), new[] { 1, 3, InputSize, InputSize });
        using var results = _session.Run(new[] { NamedOnnxValue.CreateFromTensor(_inputName, tensor) });
        var first = results.First();
        var shape = first.AsTensor<float>().Dimensions.ToArray();
        return new InferenceOutput(first.AsEnumerable<float>().ToArray(), shape);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _session.Dispose();
    }
}
