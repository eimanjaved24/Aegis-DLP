using EndpointDlp.Agent.Services;
using Xunit;

namespace EndpointDlp.Agent.Tests;

public class ClipboardSensitivityTrackerTests
{
    private static ClipboardSensitivity Card(uint seq) => new(seq);

    [Fact]
    public void SensitiveCopy_IsActiveForThatSequence()
    {
        var t = new ClipboardSensitivityTracker();
        t.ObserveChange(10);
        Assert.True(t.RecordVerdict(10, Card(10)));

        Assert.NotNull(t.TryGetActive(10));
        Assert.True(t.IsSensitiveNow(10));
    }

    [Fact]
    public void SensitiveCopy_ThenNonSensitiveCopy_ThenPaste_IsNotSensitive()
    {
        // The defect in the historical tracker: the old sensitive item
        // stayed pending after plain text replaced it on the clipboard.
        var t = new ClipboardSensitivityTracker();
        t.ObserveChange(10);
        t.RecordVerdict(10, Card(10));

        t.ObserveChange(11);
        Assert.Null(t.TryGetActive(11)); // cleared before the new content is even scanned
        t.RecordVerdict(11, null);

        Assert.Null(t.TryGetActive(11));
    }

    [Fact]
    public void MissedChange_DifferentSequenceStillNeverMatches()
    {
        // The poll never saw sequence 11, but the paste-time check uses
        // the live sequence number, which no longer matches.
        var t = new ClipboardSensitivityTracker();
        t.ObserveChange(10);
        t.RecordVerdict(10, Card(10));

        Assert.Null(t.TryGetActive(11));
    }

    [Fact]
    public void StaleVerdict_ArrivingAfterNewerCopy_IsRejected()
    {
        var t = new ClipboardSensitivityTracker();
        t.ObserveChange(10);
        t.ObserveChange(11); // user copied again while 10 was being scanned

        Assert.False(t.RecordVerdict(10, Card(10)));
        Assert.Null(t.TryGetActive(10));
        Assert.Null(t.TryGetActive(11));
    }

    [Fact]
    public void VerdictWithoutObservedChange_IsRejected()
    {
        var t = new ClipboardSensitivityTracker();
        Assert.False(t.RecordVerdict(5, Card(5)));
        Assert.Null(t.TryGetActive(5));
    }

    [Fact]
    public void SameSequenceObservedAgain_KeepsVerdict()
    {
        var t = new ClipboardSensitivityTracker();
        t.ObserveChange(10);
        t.RecordVerdict(10, Card(10));
        t.ObserveChange(10);

        Assert.NotNull(t.TryGetActive(10));
    }

    [Fact]
    public void Clear_DropsEverything()
    {
        var t = new ClipboardSensitivityTracker();
        t.ObserveChange(10);
        t.RecordVerdict(10, Card(10));

        t.Clear();

        Assert.Null(t.TryGetActive(10));
        Assert.False(t.RecordVerdict(10, Card(10))); // needs a fresh ObserveChange
    }

    [Fact]
    public void MismatchedVerdictSequence_Throws()
    {
        var t = new ClipboardSensitivityTracker();
        t.ObserveChange(10);
        Assert.Throws<ArgumentException>(() => t.RecordVerdict(10, Card(9)));
    }

    [Fact]
    public void Instances_DoNotShareState()
    {
        var a = new ClipboardSensitivityTracker();
        var b = new ClipboardSensitivityTracker();
        a.ObserveChange(10);
        a.RecordVerdict(10, Card(10));

        Assert.Null(b.TryGetActive(10));
    }

    [Fact]
    public void ConcurrentObserveAndQuery_NeverReturnsVerdictForOtherSequence()
    {
        var t = new ClipboardSensitivityTracker();
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(300));
        var writer = Task.Run(() =>
        {
            for (uint s = 1; !cts.IsCancellationRequested; s++)
            {
                t.ObserveChange(s);
                t.RecordVerdict(s, s % 2 == 0 ? Card(s) : null);
            }
        });

        var bad = 0;
        for (uint q = 1; !cts.IsCancellationRequested; q++)
        {
            var v = t.TryGetActive(q % 1000);
            if (v is not null && v.Sequence != q % 1000) bad++;
        }
        writer.Wait();
        Assert.Equal(0, bad);
    }

    // The paste hook's lock-free read must follow exactly the same rules.
    [Fact]
    public void LockFreeRead_FollowsTheSameRules()
    {
        var t = new ClipboardSensitivityTracker();
        Assert.False(t.IsSensitiveNow(10));          // no verdict -> allow

        t.ObserveChange(10);
        Assert.False(t.IsSensitiveNow(10));          // pending -> allow
        t.RecordVerdict(10, Card(10));
        Assert.True(t.IsSensitiveNow(10));
        Assert.False(t.IsSensitiveNow(11));          // different (unobserved) content

        t.ObserveChange(11);                          // new content
        Assert.False(t.IsSensitiveNow(10));
        Assert.False(t.IsSensitiveNow(11));
        t.RecordVerdict(11, null);                    // non-sensitive
        Assert.False(t.IsSensitiveNow(11));

        t.ObserveChange(12);
        t.RecordVerdict(12, Card(12));
        t.Clear();                                    // policy off / restart
        Assert.False(t.IsSensitiveNow(12));
    }

    [Fact]
    public void LockFreeRead_StaleVerdictNeverActivates()
    {
        var t = new ClipboardSensitivityTracker();
        t.ObserveChange(10);
        t.ObserveChange(11);
        Assert.False(t.RecordVerdict(10, Card(10)));
        Assert.False(t.IsSensitiveNow(10));
        Assert.False(t.IsSensitiveNow(11));
    }
}
