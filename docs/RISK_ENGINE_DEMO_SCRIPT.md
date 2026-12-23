# Risk engine: demo script
Prepare: migrations 0062 to 0068 applied, server running, signed in as an admin with MFA, the
device high threshold at its default (50). Do not enable the escalation job for the demo.

1. **Event scoring.** Copy a harmless file to a USB drive. Wait about a minute. In
   UEBA, Risk scores, Highest risk: the user and device appear with a medium score. Say:
   each event gets its own score from severity, source weight and confidence; this is event
   risk, not the behaviour score.
2. **User and device.** Click the user row. Behaviour score and composite are shown
   separately. State that behaviour shows "Insufficient data" unless the user has a ready
   baseline, and the composite then uses events only. (If the detection job has produced a
   behaviour score, show it here.)
3. **Source filter and change.** Filter by source `file`; point at "Since yesterday".
4. **Settings.** Risk settings: set device medium 10, high 20, critical 30 with a reason; save.
   History shows the new version with who and why. User thresholds are untouched.
5. **Escalation.** Wait 30 seconds, then Risk escalations, Evaluate now: one critical device
   escalation opens. Acknowledge with a note, then Resolve. Evaluate again: "1 suppressed".
6. **Reset.** Risk settings: device 25 / 50 / 75, reason `reset`, save.
7. **Honest limits to state.** Default weights and rules are uncalibrated proposals; only
   file events were checked live; other sources are covered by tests; no central event
   engine exists yet; performance numbers are synthetic.
