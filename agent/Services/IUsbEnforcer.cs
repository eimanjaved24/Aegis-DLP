namespace EndpointDlp.Agent.Services;

// Abstraction for one enforcement channel (USB mass storage today;
// clipboard/printing/etc. in later milestones follow the same
// Block()/Unblock()/IsCurrentlyBlocked() shape with their own
// implementation). Block()/Unblock() must be idempotent -- calling either
// when already in that state is a safe no-op, not an error.
public interface IUsbEnforcer
{
    UsbEnforcementResult Block();
    UsbEnforcementResult Unblock();
    bool IsCurrentlyBlocked();
}

// Success/Changed are deliberately separate: Changed=false with
// Success=true means "already in the desired state, nothing to do" (not
// worth alarming about), while Success=false always means the enforcement
// action itself failed and must not be treated as applied. Detail is
// human-readable, written straight to the log -- it's what answers "what
// actually changed, and why did it fail" during the Incident Management
// milestone later, so it should be specific, not just "ok"/"error".
public record UsbEnforcementResult(bool Success, bool Changed, string Detail);
