namespace EndpointDlp.Agent.Services;

// The in-memory on/off switch for URL phishing detection -- PolicyWorker
// flips this whenever the resolved policy set changes (see
// ApplyEffectivePolicies's detect_phishing_url handling), and
// PhishingUrlDetector reads it at the top of every tick. No OS-level
// action is ever taken for this policy type (detection/logging only,
// same as browser upload detection), so there is nothing here that can
// "fail" the way IUsbEnforcer.Block()/Unblock() can -- this is a plain
// singleton flag, not an IXxxEnforcer, on purpose.
//
// Same conceptual shape the split/phishing-detection branch used
// (PhishingWarningState.NotifyEnabled) -- reused here as a pattern, not
// as code: that branch's PolicyWorker/Program.cs predate this agent's
// current six-hosted-service shape by several milestones, so the actual
// wiring is hand-written fresh against current Program.cs/PolicyWorker.cs
// rather than diffed/ported from that branch.
public class PhishingDetectionState
{
    // Defaults to false: detection must be explicitly enabled per policy,
    // never on by default. PhishingUrlDetector checks this before doing
    // any browser polling at all, not just before reporting -- so "off"
    // means zero address-bar reads happen, not just "reads happen but
    // nothing gets sent".
    public volatile bool Enabled;

    // The detect_phishing_url policy's phishing_config and id, applied by
    // PolicyWorker alongside Enabled. Replaced as a whole (reference write).
    public volatile PhishingAnalysisSettings Settings = PhishingAnalysisSettings.Default;
    public volatile string? PolicyId;

    // phishing_config's email settings (migration 0036). Default: email
    // scanning off.
    public volatile EmailPhishingSettings EmailSettings = EmailPhishingSettings.Default;
}
