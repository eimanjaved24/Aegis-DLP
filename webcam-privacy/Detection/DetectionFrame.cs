namespace EndpointDlp.WebcamPrivacy.Detection;

/// <summary>
/// One input frame for the detector, as defined in docs/webcam-privacy-contract.md:
/// BGR24, 3 bytes per pixel in B,G,R order, row-major, top row first.
/// The buffer is only READ (the capture module may share it with other
/// subscribers) and is never retained after <see cref="WebcamDetectionEngine.Detect"/> returns.
/// </summary>
/// <param name="Bgr24">Pixel data.</param>
/// <param name="Width">Width in pixels.</param>
/// <param name="Height">Height in pixels.</param>
/// <param name="StrideBytes">Bytes per row (&gt;= Width * 3). Read it; do not assume Width * 3.</param>
/// <param name="TimestampUtc">When the frame was read from the camera.</param>
public readonly record struct DetectionFrame(
    ReadOnlyMemory<byte> Bgr24,
    int Width,
    int Height,
    int StrideBytes,
    DateTimeOffset TimestampUtc)
{
    public const int MaxDimension = 16384;

    /// <summary>Returns null when the frame is usable, otherwise why it is not.</summary>
    public string? Validate()
    {
        if (Width <= 0 || Height <= 0)
            return "width and height must be positive";
        if (Width > MaxDimension || Height > MaxDimension)
            return $"frame larger than {MaxDimension}px in one dimension";
        long minStride = (long)Width * 3;
        if (StrideBytes < minStride)
            return $"stride {StrideBytes} is smaller than width*3 ({minStride})";
        long required = (long)(Height - 1) * StrideBytes + minStride;
        if (Bgr24.Length < required)
            return $"buffer has {Bgr24.Length} bytes but at least {required} are required";
        return null;
    }
}
