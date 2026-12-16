namespace EndpointDlp.WebcamPrivacy.Detection;

public sealed class StabilizerOptions
{
    /// <summary>Hits needed inside the window to confirm. Default 2 (of 3 frames).</summary>
    public int ConfirmationHits { get; init; } = 2;

    /// <summary>How many most-recent processed frames the hits are counted over.</summary>
    public int WindowFrames { get; init; } = 3;

    /// <summary>Observations older than this are forgotten, so a stalled detector cannot
    /// confirm from stale frames. At 2-5 FPS the default 3 s covers the window.</summary>
    public TimeSpan MaxObservationAge { get; init; } = TimeSpan.FromSeconds(3);

    /// <summary>Minimum time between two "new confirmation" signals for the same class.</summary>
    public TimeSpan Cooldown { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>Weak detections below this do not count as hits (0 = accept everything the engine returned).</summary>
    public double MinHitConfidence { get; init; } = 0.0;

    public IReadOnlyList<string> Validate()
    {
        var e = new List<string>();
        if (ConfirmationHits < 1) e.Add("ConfirmationHits must be >= 1");
        if (WindowFrames < ConfirmationHits) e.Add("WindowFrames must be >= ConfirmationHits");
        if (WindowFrames > 100) e.Add("WindowFrames must be <= 100");
        if (MaxObservationAge <= TimeSpan.Zero) e.Add("MaxObservationAge must be > 0");
        if (Cooldown < TimeSpan.Zero) e.Add("Cooldown must be >= 0");
        if (MinHitConfidence < 0 || MinHitConfidence > 1) e.Add("MinHitConfidence must be in [0, 1]");
        return e;
    }
}

/// <param name="Detection">Most recent confirming detection (its confidence and box).</param>
/// <param name="Hits">Hits currently inside the window.</param>
/// <param name="WindowFrames">Frames currently inside the window.</param>
/// <param name="IsNew">True on the transition to confirmed, at most once per cooldown. False while the
/// object simply remains present.</param>
public sealed record ConfirmedDetection(DetectionResult Detection, int Hits, int WindowFrames, bool IsNew)
{
    public string ClassName => Detection.ClassName;
}

/// <summary>
/// Turns per-frame detections into confirmed ones: a class is confirmed when it was seen in at
/// least <c>ConfirmationHits</c> of the last <c>WindowFrames</c> processed frames (within
/// <c>MaxObservationAge</c>). A single weak detection never confirms by itself. Windows are counted in
/// processed frames, so the behaviour is the same whether the pipeline runs at 2 or 5 FPS.
/// Not thread-safe: call from the same single consumer thread as the engine.
/// </summary>
public sealed class DetectionStabilizer
{
    private sealed class ClassState
    {
        public readonly Queue<(DateTimeOffset At, DetectionResult? Hit)> Window = new();
        public bool Confirmed;
        public DateTimeOffset? LastNewAt;
    }

    private readonly StabilizerOptions _o;
    private readonly Dictionary<string, ClassState> _state = new();
    private DateTimeOffset _lastFrameAt = DateTimeOffset.MinValue;

    public DetectionStabilizer(StabilizerOptions? options = null)
    {
        _o = options ?? new StabilizerOptions();
        var errors = _o.Validate();
        if (errors.Count > 0)
            throw new ArgumentException("Invalid StabilizerOptions: " + string.Join("; ", errors));
    }

    /// <summary>Record one processed frame (pass an empty list when nothing was detected) and
    /// return every class that is currently confirmed.</summary>
    public IReadOnlyList<ConfirmedDetection> Update(IReadOnlyList<DetectionResult> frameResults, DateTimeOffset frameTimestamp)
    {
        // Timestamps should not go backwards; clamp rather than corrupt the window.
        if (frameTimestamp < _lastFrameAt) frameTimestamp = _lastFrameAt;
        _lastFrameAt = frameTimestamp;

        var best = new Dictionary<string, DetectionResult>();
        foreach (var r in frameResults)
        {
            if (r.Confidence < _o.MinHitConfidence) continue;
            if (!best.TryGetValue(r.ClassName, out var cur) || r.Confidence > cur.Confidence)
                best[r.ClassName] = r;
            if (!_state.ContainsKey(r.ClassName)) _state[r.ClassName] = new ClassState();
        }

        var confirmed = new List<ConfirmedDetection>();
        foreach (var (cls, st) in _state)
        {
            best.TryGetValue(cls, out var hit);
            st.Window.Enqueue((frameTimestamp, hit));
            while (st.Window.Count > _o.WindowFrames ||
                   (st.Window.Count > 0 && frameTimestamp - st.Window.Peek().At > _o.MaxObservationAge))
                st.Window.Dequeue();

            int hits = st.Window.Count(w => w.Hit is not null);
            if (hits >= _o.ConfirmationHits)
            {
                var latest = st.Window.Last(w => w.Hit is not null).Hit!;
                bool isNew = false;
                if (!st.Confirmed)
                {
                    st.Confirmed = true;
                    if (st.LastNewAt is null || frameTimestamp - st.LastNewAt.Value >= _o.Cooldown)
                    {
                        isNew = true;
                        st.LastNewAt = frameTimestamp;
                    }
                }
                confirmed.Add(new ConfirmedDetection(latest, hits, st.Window.Count, isNew));
            }
            else
            {
                st.Confirmed = false;
            }
        }
        return confirmed;
    }

    /// <summary>Forget everything (e.g. after the camera reconnects or the policy changes).</summary>
    public void Reset()
    {
        _state.Clear();
        _lastFrameAt = DateTimeOffset.MinValue;
    }
}
