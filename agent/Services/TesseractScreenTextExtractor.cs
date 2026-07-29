using Tesseract;

namespace EndpointDlp.Agent.Services;

public class TesseractScreenTextExtractor : IScreenTextExtractor, IDisposable
{
    private readonly ILogger<TesseractScreenTextExtractor> _logger;
    private readonly Lazy<TesseractEngine?> _engine;

    public TesseractScreenTextExtractor(ILogger<TesseractScreenTextExtractor> logger)
    {
        _logger = logger;
        _engine = new Lazy<TesseractEngine?>(CreateEngine);
    }

    public string ExtractText(byte[] pngBytes)
    {
        var engine = _engine.Value;
        if (engine is null)
        {
            return string.Empty;
        }

        try
        {
            using var rawImg = Pix.LoadFromMemory(pngBytes);
            using var grayImg = rawImg.ConvertRGBToGray();
            using var scaledImg = grayImg.Scale(2.0f, 2.0f);

            using var page = engine.Process(scaledImg, PageSegMode.SparseText);
            return page.GetText() ?? string.Empty;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "OCR pass failed for this capture -- skipping this cycle.");
            return string.Empty;
        }
    }

    private TesseractEngine? CreateEngine()
    {
        var tessdataPath = Path.Combine(AppContext.BaseDirectory, "tessdata");
        if (!File.Exists(Path.Combine(tessdataPath, "eng.traineddata")))
        {
            _logger.LogWarning(
                "tessdata\\eng.traineddata not found next to the agent executable ({Path}) -- " +
                "screen intelligence will not run until it's present. See README for setup.",
                tessdataPath);
            return null;
        }

        try
        {
            return new TesseractEngine(tessdataPath, "eng", EngineMode.Default);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to initialize the Tesseract engine -- screen intelligence disabled.");
            return null;
        }
    }

    public void Dispose()
    {
        if (_engine.IsValueCreated)
        {
            _engine.Value?.Dispose();
        }
    }
}