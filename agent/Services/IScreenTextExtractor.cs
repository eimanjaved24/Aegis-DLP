namespace EndpointDlp.Agent.Services;

// Abstraction for turning a captured screen image into text (Tesseract
// today; a future milestone could swap in a different OCR engine without
// touching ScreenIntelligenceWorker), same reasoning as IUsbEnforcer
// abstracting "how do we actually block USB" away from PolicyWorker.
public interface IScreenTextExtractor
{
    // Returns empty string on any failure (missing tessdata, corrupt
    // image, etc.) rather than throwing -- a bad OCR pass on one capture
    // should never crash the worker loop, it should just mean "nothing
    // found this cycle", logged at Warning by the caller.
    string ExtractText(byte[] pngBytes);
}
