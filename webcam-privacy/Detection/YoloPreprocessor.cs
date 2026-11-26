namespace EndpointDlp.WebcamPrivacy.Detection;

/// <summary>How a frame was fitted into the square model input.</summary>
internal readonly record struct LetterboxInfo(double Ratio, int PadX, int PadY, int ScaledWidth, int ScaledHeight);

/// <summary>
/// BGR24 frame -> letterboxed NCHW float32 RGB tensor (0..1), grey (114) padding.
/// Bilinear resize with OpenCV's pixel-centre convention. Mirrors
/// tools/webcam-detection/wcd/reference.py:preprocess.
/// </summary>
internal static class YoloPreprocessor
{
    public const float PadValue = 114f / 255f;

    public static LetterboxInfo Preprocess(DetectionFrame frame, int size, float[] dest)
    {
        if (dest.Length != 3 * size * size)
            throw new ArgumentException("dest must hold 3*size*size floats", nameof(dest));

        int w = frame.Width, h = frame.Height, stride = frame.StrideBytes;
        var src = frame.Bgr24.Span;

        double ratio = Math.Min((double)size / h, (double)size / w);
        int nw = Math.Clamp((int)Math.Round(w * ratio), 1, size);
        int nh = Math.Clamp((int)Math.Round(h * ratio), 1, size);
        int padX = (size - nw) / 2, padY = (size - nh) / 2;

        Array.Fill(dest, PadValue);

        // Horizontal sampling table (same for every row).
        var x0 = new int[nw];
        var x1 = new int[nw];
        var fx = new float[nw];
        BuildAxis(w, nw, x0, x1, fx);
        var y0 = new int[nh];
        var y1 = new int[nh];
        var fy = new float[nh];
        BuildAxis(h, nh, y0, y1, fy);

        int plane = size * size;
        const float inv255 = 1f / 255f;
        for (int y = 0; y < nh; y++)
        {
            int row0 = y0[y] * stride, row1 = y1[y] * stride;
            float wy = fy[y];
            int dstRow = (padY + y) * size + padX;
            for (int x = 0; x < nw; x++)
            {
                int a = row0 + x0[x] * 3, b = row0 + x1[x] * 3;
                int c = row1 + x0[x] * 3, d = row1 + x1[x] * 3;
                float wx = fx[x];
                int o = dstRow + x;
                // src is B,G,R; planes are R,G,B.
                for (int ch = 0; ch < 3; ch++)
                {
                    float top = src[a + ch] + (src[b + ch] - src[a + ch]) * wx;
                    float bot = src[c + ch] + (src[d + ch] - src[c + ch]) * wx;
                    dest[(2 - ch) * plane + o] = (top + (bot - top) * wy) * inv255;
                }
            }
        }
        return new LetterboxInfo(ratio, padX, padY, nw, nh);
    }

    private static void BuildAxis(int srcLen, int dstLen, int[] i0, int[] i1, float[] frac)
    {
        double scale = (double)srcLen / dstLen;
        for (int i = 0; i < dstLen; i++)
        {
            double s = (i + 0.5) * scale - 0.5;
            if (s < 0) s = 0;
            int lo = (int)Math.Floor(s);
            if (lo >= srcLen - 1)
            {
                i0[i] = i1[i] = srcLen - 1;
                frac[i] = 0f;
            }
            else
            {
                i0[i] = lo;
                i1[i] = lo + 1;
                frac[i] = (float)(s - lo);
            }
        }
    }
}
