using Xunit;

namespace EndpointDlp.WebcamPrivacy.Detection.Tests;

public class StabilizerTests
{
    private static readonly IReadOnlyList<DetectionResult> None = Array.Empty<DetectionResult>();

    private static IReadOnlyList<ConfirmedDetection> Step(DetectionStabilizer s, double sec, params (string Cls, double Conf)[] dets) =>
        s.Update(dets.Select(d => Fx.Det(d.Cls, d.Conf, Fx.T0.AddSeconds(sec))).ToList(), Fx.T0.AddSeconds(sec));

    [Fact]
    public void A_single_detection_never_confirms()
    {
        var s = new DetectionStabilizer();
        Assert.Empty(Step(s, 0, ("phone", 0.99)));
    }

    [Fact]
    public void Two_hits_confirm_and_only_the_first_is_new()
    {
        var s = new DetectionStabilizer();
        Step(s, 0.0, ("phone", 0.6));
        var second = Assert.Single(Step(s, 0.33, ("phone", 0.7)));
        Assert.True(second.IsNew);
        Assert.Equal("phone", second.ClassName);
        Assert.Equal(2, second.Hits);
        var third = Assert.Single(Step(s, 0.66, ("phone", 0.8)));
        Assert.False(third.IsNew);
        Assert.True(Fx.Near(third.Detection.Confidence, 0.8));
    }

    [Fact]
    public void A_missed_frame_inside_the_window_still_confirms()
    {
        var s = new DetectionStabilizer();
        Step(s, 0.0, ("phone", 0.6));
        Assert.Empty(Step(s, 0.33));
        Assert.Single(Step(s, 0.66, ("phone", 0.6)));
    }

    [Fact]
    public void Confirmation_clears_after_the_object_disappears()
    {
        var s = new DetectionStabilizer();
        Step(s, 0.0, ("phone", 0.6));
        Assert.Single(Step(s, 0.33, ("phone", 0.6)));
        Assert.Single(Step(s, 0.66));      // window [hit, hit, miss] -> still 2 hits
        Assert.Empty(Step(s, 1.0));        // window [hit, miss, miss] -> 1 hit
    }

    [Fact]
    public void Cooldown_suppresses_repeat_new_signals()
    {
        var s = new DetectionStabilizer(new StabilizerOptions { Cooldown = TimeSpan.FromSeconds(5) });
        Step(s, 0.0, ("phone", 0.6));
        Assert.True(Assert.Single(Step(s, 0.3, ("phone", 0.6))).IsNew);
        Step(s, 0.6); Step(s, 0.9); Step(s, 1.2);                     // object gone -> cleared
        Step(s, 1.5, ("phone", 0.6));
        Assert.False(Assert.Single(Step(s, 1.8, ("phone", 0.6))).IsNew);  // confirmed again but inside cooldown
        Step(s, 2.1); Step(s, 2.4); Step(s, 2.7);                     // cleared again
        Step(s, 6.0, ("phone", 0.6));
        Assert.True(Assert.Single(Step(s, 6.3, ("phone", 0.6))).IsNew);   // cooldown over
    }

    [Fact]
    public void Stale_observations_expire()
    {
        var s = new DetectionStabilizer(new StabilizerOptions { MaxObservationAge = TimeSpan.FromSeconds(3) });
        Step(s, 0, ("phone", 0.9));
        Assert.Empty(Step(s, 10, ("phone", 0.9)));   // the first hit is 10 s old: it must not count
    }

    [Fact]
    public void Weak_detections_below_min_hit_confidence_do_not_count()
    {
        var s = new DetectionStabilizer(new StabilizerOptions { MinHitConfidence = 0.5 });
        Step(s, 0.0, ("phone", 0.4));
        Assert.Empty(Step(s, 0.3, ("phone", 0.45)));
        Step(s, 0.6, ("phone", 0.7));
        Assert.Single(Step(s, 0.9, ("phone", 0.7)));
    }

    [Fact]
    public void Classes_are_confirmed_independently()
    {
        var s = new DetectionStabilizer();
        Step(s, 0.0, ("phone", 0.6), ("camera", 0.6));
        var r = Step(s, 0.3, ("phone", 0.6));
        Assert.Equal("phone", Assert.Single(r).ClassName);
    }

    [Fact]
    public void Best_detection_per_frame_is_used_when_several_of_a_class_appear()
    {
        var s = new DetectionStabilizer();
        Step(s, 0.0, ("phone", 0.5), ("phone", 0.9));
        var r = Assert.Single(Step(s, 0.3, ("phone", 0.6)));
        Assert.Equal(2, r.Hits);          // two frames, not three detections
    }

    [Theory]
    [InlineData(200)]
    [InlineData(333)]
    [InlineData(500)]
    public void Behaves_the_same_at_2_to_5_fps(int intervalMs)
    {
        var s = new DetectionStabilizer();
        double dt = intervalMs / 1000.0;
        Assert.Empty(Step(s, 0, ("camera", 0.7)));
        Assert.True(Assert.Single(Step(s, dt, ("camera", 0.7))).IsNew);
        Step(s, 2 * dt); Step(s, 3 * dt);
        Assert.Empty(Step(s, 4 * dt));
    }

    [Fact]
    public void Reset_forgets_everything()
    {
        var s = new DetectionStabilizer();
        Step(s, 0, ("phone", 0.6));
        s.Reset();
        Assert.Empty(Step(s, 0.3, ("phone", 0.6)));
    }

    [Fact]
    public void Timestamps_going_backwards_do_not_break_it()
    {
        var s = new DetectionStabilizer();
        Step(s, 5, ("phone", 0.6));
        Assert.Single(Step(s, 4, ("phone", 0.6)));
    }

    [Fact]
    public void Invalid_options_are_rejected()
    {
        Assert.Throws<ArgumentException>(() => new DetectionStabilizer(new StabilizerOptions { ConfirmationHits = 0 }));
        Assert.Throws<ArgumentException>(() => new DetectionStabilizer(new StabilizerOptions { ConfirmationHits = 4, WindowFrames = 3 }));
        Assert.Throws<ArgumentException>(() => new DetectionStabilizer(new StabilizerOptions { MaxObservationAge = TimeSpan.Zero }));
        Assert.Throws<ArgumentException>(() => new DetectionStabilizer(new StabilizerOptions { Cooldown = TimeSpan.FromSeconds(-1) }));
        Assert.Throws<ArgumentException>(() => new DetectionStabilizer(new StabilizerOptions { MinHitConfidence = 2 }));
    }
}
