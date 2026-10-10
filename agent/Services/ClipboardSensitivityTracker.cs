namespace EndpointDlp.Agent.Services;

// A verdict for one specific clipboard content, identified by the Windows
// clipboard sequence number (GetClipboardSequenceNumber) it was scanned at.
// Holds nothing about the content itself. Block: the clipboard policy blocks
// pastes of it (subject to the destination rules); otherwise pastes of it
// are only reported.
public sealed record ClipboardSensitivity(uint Sequence, bool Block = true);

// Hand-off between clipboard scanning (which decides whether the current
// clipboard content is sensitive) and paste handling (which has to answer
// "is what's about to be pasted sensitive?" synchronously, on the
// keyboard-hook thread or the clipboard guard's render callback).
//
// Every verdict is tied to the sequence number of the content it describes,
// and is only ever reported for that same sequence number:
//
//   * ObserveChange(seq): the clipboard changed -- any verdict for an
//     older content is dropped immediately, before the new content is
//     even scanned.
//   * RecordVerdict(seq, ...): accepted only if seq is still the latest
//     observed change, so a slow scan can't resurrect a stale verdict.
//   * TryGetActive(currentSeq) / TryGetNow: the verdict only if it is for
//     currentSeq -- a different sequence number can never match.
//   * Alias(original, current): the clipboard guard re-published the SAME
//     content (delayed rendering), which gives it a new sequence number;
//     the verdict follows it, and reports keep naming the original
//     sequence the service scanned.
//
// No time-based expiry: with the verdict tied to content, "sensitive"
// stays true exactly as long as that content is on the clipboard.
public sealed class ClipboardSensitivityTracker
{
    private readonly object _lock = new();
    private uint? _latestObserved;

    // Immutable, swapped whole, read lock-free by the paste hook.
    private sealed record Active(uint Original, uint Current, bool Block);
    private Active? _active;

    public void ObserveChange(uint sequence)
    {
        lock (_lock)
        {
            _latestObserved = sequence;
            var active = _active;
            if (active is not null && active.Current != sequence && active.Original != sequence)
            {
                Volatile.Write(ref _active, null);
            }
        }
    }

    // verdict null = scanned and not sensitive. Returns false (and changes
    // nothing) when the verdict is for content that has since been replaced.
    public bool RecordVerdict(uint sequence, ClipboardSensitivity? verdict)
    {
        if (verdict is not null && verdict.Sequence != sequence)
        {
            throw new ArgumentException("Verdict sequence must match the scanned sequence.", nameof(verdict));
        }

        lock (_lock)
        {
            if (_latestObserved != sequence)
            {
                return false;
            }
            Volatile.Write(ref _active, verdict is null ? null : new Active(sequence, sequence, verdict.Block));
            return true;
        }
    }

    // The guard re-published the content of `original` as `current`.
    public bool Alias(uint original, uint current)
    {
        lock (_lock)
        {
            var active = _active;
            if (active is null || active.Original != original)
            {
                return false;
            }
            _latestObserved = current;
            Volatile.Write(ref _active, active with { Current = current });
            return true;
        }
    }

    public ClipboardSensitivity? TryGetActive(uint currentSequence)
    {
        var active = Volatile.Read(ref _active);
        return active is not null && active.Current == currentSequence ? new ClipboardSensitivity(active.Original, active.Block) : null;
    }

    // For the paste hook: no lock, no allocation. reportSequence is the
    // sequence the service knows the content by.
    public bool TryGetNow(uint currentSequence, out uint reportSequence, out bool block)
    {
        var active = Volatile.Read(ref _active);
        if (active is not null && active.Current == currentSequence)
        {
            reportSequence = active.Original;
            block = active.Block;
            return true;
        }
        reportSequence = 0;
        block = false;
        return false;
    }

    // Policy turned off, or the process that owns the clipboard session is
    // restarting: nothing previously known may keep driving enforcement.
    public void Clear()
    {
        lock (_lock)
        {
            _latestObserved = null;
            Volatile.Write(ref _active, null);
        }
    }

    // True only if the verdict in force is a BLOCKING one for exactly
    // currentSequence.
    public bool IsSensitiveNow(uint currentSequence) => TryGetNow(currentSequence, out _, out var block) && block;
}
