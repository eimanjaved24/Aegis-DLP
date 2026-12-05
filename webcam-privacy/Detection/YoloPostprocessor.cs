namespace EndpointDlp.WebcamPrivacy.Detection;

/// <summary>A decoded box in original-frame pixels, before area filtering.</summary>
internal readonly record struct Candidate(string ClassName, double Confidence, double X1, double Y1, double X2, double Y2);

/// <summary>
/// Decodes a YOLOv8 head output of shape [1, 4+nc, N] (cx, cy, w, h, class scores). Mirrors reference.py:decode.
/// compete = false: only the wanted classes are scored, so an object the model calls "remote" 0.40 /
///   "cell phone" 0.35 still counts as a phone (higher recall, more look-alike false alarms).
/// compete = true: every class is scored and a detection counts only if a WANTED class wins, so a "remote" that
///   scores higher than "cell phone" is not reported (needs a model that has look-alike classes, e.g. COCO).
/// </summary>
internal static class YoloPostprocessor
{
    public static List<Candidate> Decode(
        InferenceOutput output,
        IReadOnlyDictionary<int, string> classMap,
        double confThreshold,
        double iouThreshold,
        LetterboxInfo lb,
        int frameWidth,
        int frameHeight,
        bool compete = false)
    {
        var shape = output.Shape;
        var data = output.Data;
        if (shape is null || data is null || shape.Length != 3 || shape[0] != 1 || shape[1] <= 4 || shape[1] >= shape[2])
            throw new DetectionInferenceException(
                $"Unexpected model output shape [{string.Join(",", shape ?? Array.Empty<int>())}]; expected [1, 4+classes, N].");
        int channels = shape[1], n = shape[2], numClasses = channels - 4;
        if (data.LongLength != (long)channels * n)
            throw new DetectionInferenceException("Model output size does not match its shape.");

        var classIdx = classMap.Keys.OrderBy(k => k).ToArray();
        if (classIdx.Length == 0 || classIdx[^1] >= numClasses)
            throw new DetectionInferenceException(
                $"Model has {numClasses} classes but the class map references index {(classIdx.Length == 0 ? -1 : classIdx[^1])}.");

        var scoreClasses = compete ? Enumerable.Range(0, numClasses).ToArray() : classIdx;
        var found = new List<Candidate>();
        for (int a = 0; a < n; a++)
        {
            int best = -1;
            float bestScore = float.NegativeInfinity;
            foreach (int c in scoreClasses)
            {
                float s = data[(4 + c) * n + a];
                if (s > bestScore) { bestScore = s; best = c; }
            }
            if (!(bestScore >= confThreshold)) continue; // also drops NaN
            if (!classMap.TryGetValue(best, out var className)) continue; // a look-alike class won (compete mode)

            float cx = data[a], cy = data[n + a], bw = data[2 * n + a], bh = data[3 * n + a];
            if (!float.IsFinite(cx) || !float.IsFinite(cy) || !float.IsFinite(bw) || !float.IsFinite(bh)) continue;

            double x1 = Clip((cx - bw / 2.0 - lb.PadX) / lb.Ratio, 0, frameWidth);
            double y1 = Clip((cy - bh / 2.0 - lb.PadY) / lb.Ratio, 0, frameHeight);
            double x2 = Clip((cx + bw / 2.0 - lb.PadX) / lb.Ratio, 0, frameWidth);
            double y2 = Clip((cy + bh / 2.0 - lb.PadY) / lb.Ratio, 0, frameHeight);
            found.Add(new Candidate(className, bestScore, x1, y1, x2, y2));
        }

        var kept = Nms(found, iouThreshold);
        // Degenerate after clipping (box lay almost entirely outside the frame).
        kept.RemoveAll(c => c.X2 - c.X1 < 1 || c.Y2 - c.Y1 < 1);
        return kept;
    }

    private static double Clip(double v, double lo, double hi) => v < lo ? lo : v > hi ? hi : v;

    /// <summary>Greedy per-class NMS; result sorted by confidence, highest first.</summary>
    internal static List<Candidate> Nms(List<Candidate> items, double iouThreshold)
    {
        var kept = new List<Candidate>();
        foreach (var group in items.GroupBy(c => c.ClassName))
        {
            var sorted = group.OrderByDescending(c => c.Confidence).ToList();
            var dead = new bool[sorted.Count];
            for (int i = 0; i < sorted.Count; i++)
            {
                if (dead[i]) continue;
                kept.Add(sorted[i]);
                for (int j = i + 1; j < sorted.Count; j++)
                    if (!dead[j] && Iou(sorted[i], sorted[j]) > iouThreshold) dead[j] = true;
            }
        }
        return kept.OrderByDescending(c => c.Confidence).ToList();
    }

    private static double Iou(Candidate a, Candidate b)
    {
        double ix = Math.Max(0, Math.Min(a.X2, b.X2) - Math.Max(a.X1, b.X1));
        double iy = Math.Max(0, Math.Min(a.Y2, b.Y2) - Math.Max(a.Y1, b.Y1));
        double inter = ix * iy;
        double areaA = (a.X2 - a.X1) * (a.Y2 - a.Y1), areaB = (b.X2 - b.X1) * (b.Y2 - b.Y1);
        return inter / Math.Max(areaA + areaB - inter, 1e-9);
    }
}
