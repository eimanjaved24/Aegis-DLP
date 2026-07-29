namespace EndpointDlp.Agent.Services;

// Mirrors ClipboardEnforcementState's role but for the warn_on_phishing
// policy: PolicyWorker sets NotifyEnabled on every poll cycle based on
// whether warn_on_phishing is currently enabled for this endpoint (see
// PolicyWorker.ApplyEffectivePolicies). ScreenIntelligenceWorker reads it
// right before showing a notification for a phishing_email/phishing_url
// verdict -- a plain volatile flag is enough here, same reasoning as
// ClipboardEnforcementState: no OS-level action to fail, just an
// in-memory switch that always "succeeds" when set.
public class PhishingWarningState
{
    private volatile bool _notifyEnabled;

    public bool NotifyEnabled
    {
        get => _notifyEnabled;
        set => _notifyEnabled = value;
    }
}