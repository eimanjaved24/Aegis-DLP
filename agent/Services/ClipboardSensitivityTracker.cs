namespace EndpointDlp.Agent.Services;

// A sensitive verdict for one specific clipboard content, identified by
// the Windows clipboard sequence number (GetClipboardSequenceNumber) it was
// scanned at. Only the detector's masked value is held -- never the text.
public sealed record ClipboardSensitivity(uint Sequence, string DetectionType, string MaskedValue);

// Hand-off between clipboard scanning (which decides whether the current
// clipboard content is sensitive) and paste interception (which has to
// answer "is what's about to be pasted sensitive?" synchronously, on the
// keyboard-hook thread).
//
// Corrected from split/clipboard-monitoring's version, which held "the
// last sensitive copy" with a time-based expiry: copying a card number
// and then copying plain text left the card number pending, so pasting
// the plain text was blocked. Here every verdict is tied to the sequence
// number of the content it describes, and is only ever reported for that
// same sequence number:
//
//   * ObserveChange(seq): the clipboard changed -- any verdict for an
//     older content is dropped immediately, before the new content is
//     even scanned.
//   * RecordVerdict(seq, ...): accepted only if seq is still the latest
//     observed change, so a slow scan can't resurrect a stale verdict.
//   * TryGetActive(currentSeq): returns the verdict only if it is for
//     currentSeq -- even if a change was never observed (a missed poll),
//     a different sequence number can never match.
//
// No time-based expiry: with the verdict tied to content, "sensitive"
// stays true exactly as long as that content is on the clipboard.
//
// Not static and holds no global state: one instance per clipboard
// session owner (a DI singleton, or one per helper process).
public sealed class ClipboardSensitivityTracker
{
    private readonly object _lock = new();
    private uint? _latestObserved;
    private ClipboardSensitivity? _sensitive;

    public void ObserveChange(uint sequence)
    {
        lock (_lock)
        {
            _latestObserved = sequence;
            if (_sensitive is not null && _sensitive.Sequence != sequence)
            {
                _sensitive = null;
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
            _sensitive = verdict;
            return true;
        }
    }

    public ClipboardSensitivity? TryGetActive(uint currentSequence)
    {
        lock (_lock)
        {
            return _sensitive is not null && _sensitive.Sequence == currentSequence ? _sensitive : null;
        }
    }

    // Policy turned off, or the process that owns the clipboard session is
    // restarting: nothing previously known may keep driving enforcement.
    public void Clear()
    {
        lock (_lock)
        {
            _latestObserved = null;
            _sensitive = null;
        }
    }
}
