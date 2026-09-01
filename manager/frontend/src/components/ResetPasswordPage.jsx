import { useEffect, useState } from 'react';
import { supabase } from '../supabaseClient';
import { useAuth } from '../hooks/useAuth';
import { friendlyAuthError } from '../lib/authErrors';
import MfaChallengeGate from './MfaChallengeGate';

// Rendered when useAuth's passwordRecovery flag is set (Supabase parsed a
// recovery token from the URL and already established a recovery session --
// there's no separate route for this, App.jsx just swaps this in).
//
// MFA wrinkle: a password-reset link creates the recovery session at aal1,
// and Supabase refuses an email/password update from below aal2 when the
// account has MFA enabled ("AAL2 session is required to update email or
// password when MFA is enabled"). So for MFA accounts the page first runs
// the user through the same TOTP challenge as login (MfaChallengeGate),
// which elevates the session to aal2, and only then shows the password
// form. Non-MFA accounts skip straight to the form.
export default function ResetPasswordPage() {
  const { clearPasswordRecovery } = useAuth();
  // 'checking' | 'challenge' | 'password'
  const [step, setStep] = useState('checking');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState(null);
  const [done, setDone] = useState(false);

  useEffect(() => {
    let cancelled = false;

    (async () => {
      try {
        const { data: aal } = await supabase.auth.mfa.getAuthenticatorAssuranceLevel();
        if (cancelled) return;
        // Same aal2 gate LoginPage applies after password sign-in: a
        // verified factor exists and this session hasn't completed the
        // challenge yet, so a code is required before the password can
        // change. Already at aal2 (or no MFA at all) -> straight to form.
        setStep(aal?.nextLevel === 'aal2' && aal?.currentLevel !== 'aal2' ? 'challenge' : 'password');
      } catch {
        // Can't tell the assurance level -- let the password attempt
        // surface whatever the real problem is rather than dead-ending.
        if (!cancelled) setStep('password');
      }
    })();

    return () => {
      cancelled = true;
    };
  }, []);

  async function handleSubmit(e) {
    e.preventDefault();
    if (password !== confirmPassword) {
      setError("Passwords don't match.");
      return;
    }

    setSubmitting(true);
    setError(null);
    try {
      const { error: updateError } = await supabase.auth.updateUser({ password });
      if (updateError) throw updateError;
      setDone(true);
    } catch (err) {
      setError(friendlyAuthError(err));
    } finally {
      setSubmitting(false);
    }
  }

  if (step === 'checking') {
    return (
      <div className="flex min-h-screen items-center justify-center bg-slate-100 p-8">
        <p className="text-slate-500">Preparing...</p>
      </div>
    );
  }

  if (step === 'challenge') {
    // onVerified fires after the TOTP code verifies, which upgrades the
    // session to aal2 -- the password form below can then update the
    // password without Supabase rejecting it.
    return <MfaChallengeGate onVerified={() => setStep('password')} title="Verify your authentication code to continue" />;
  }

  return (
    <div className="flex min-h-screen items-center justify-center bg-slate-100 p-8">
      <div className="w-full max-w-sm rounded-lg border border-slate-200 bg-white p-6 shadow-sm">
        <h1 className="mb-6 text-xl font-semibold text-slate-900">Set a new password</h1>

        {done ? (
          <div className="space-y-4">
            <p className="text-sm text-slate-600">Password updated.</p>
            <button
              type="button"
              onClick={clearPasswordRecovery}
              className="w-full rounded-md bg-slate-900 px-3 py-2 text-sm font-medium text-white hover:bg-slate-800"
            >
              Continue
            </button>
          </div>
        ) : (
          <form onSubmit={handleSubmit} className="space-y-4">
            <input
              autoFocus
              required
              type="password"
              minLength={8}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="New password"
              className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
            />
            <input
              required
              type="password"
              minLength={8}
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              placeholder="Confirm new password"
              className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
            />
            {error && <p className="text-sm text-red-600">{error}</p>}
            <button
              type="submit"
              disabled={submitting}
              className="w-full rounded-md bg-slate-900 px-3 py-2 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-50"
            >
              {submitting ? 'Saving...' : 'Update password'}
            </button>
          </form>
        )}
      </div>
    </div>
  );
}
