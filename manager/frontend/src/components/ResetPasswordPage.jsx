import { useEffect, useRef, useState } from 'react';
import { supabase } from '../supabaseClient';
import { useAuth } from '../hooks/useAuth';
import { friendlyAuthError } from '../lib/authErrors';
import AuthLayout from './AuthLayout';
import MfaChallengeForm from './MfaChallengeForm';
import useShake from './useShake';
import PasswordChecklist from './PasswordChecklist';
import { isStrongPassword } from '../lib/passwordRules';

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
  const [showPw, setShowPw] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState(null);
  const [invalid, setInvalid] = useState(null); // 'pw' | 'confirm' | null
  const [done, setDone] = useState(false);
  const [mfaUnlocked, setMfaUnlocked] = useState(false);

  const [cardRef, shake] = useShake();
  const pwRef = useRef(null);
  const confirmRef = useRef(null);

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

  function fail(text, field) {
    setError(text);
    setInvalid(field || null);
    if (field === 'pw') pwRef.current?.focus();
    if (field === 'confirm') confirmRef.current?.focus();
    shake();
  }

  function clearFeedback() {
    setError(null);
    setInvalid(null);
  }

  async function handleSubmit(e) {
    e.preventDefault();
    if (submitting) return;
    if (password.length < 8) {
      fail('Password must be at least 8 characters.', 'pw');
      return;
    }
    if (!isStrongPassword(password)) {
      fail('Password must meet all the requirements below.', 'pw');
      return;
    }
    if (password !== confirmPassword) {
      fail("Passwords don't match.", 'confirm');
      return;
    }

    setSubmitting(true);
    setError(null);
    try {
      const { error: updateError } = await supabase.auth.updateUser({ password });
      if (updateError) throw updateError;
      setDone(true);
    } catch (err) {
      fail(friendlyAuthError(err));
    } finally {
      setSubmitting(false);
    }
  }

  async function cancelChallenge() {
    // Abandon the recovery: drop its session and go back to the login page.
    try {
      await supabase.auth.signOut();
    } finally {
      clearPasswordRecovery();
    }
  }

  let content;
  if (step === 'checking') {
    content = (
      <div>
        <h2>Set a new password</h2>
        <p className="sub">Preparing…</p>
      </div>
    );
  } else if (step === 'challenge') {
    // onVerified fires after the TOTP code verifies, which upgrades the
    // session to aal2 -- the password form below can then update the
    // password without Supabase rejecting it.
    content = (
      <MfaChallengeForm
        title="Verify your authentication code to continue"
        setUnlocked={setMfaUnlocked}
        shake={shake}
        onCancel={cancelChallenge}
        cancelLabel="Cancel"
        onVerified={() => {
          setMfaUnlocked(false);
          setStep('password');
        }}
      />
    );
  } else if (done) {
    content = (
      <>
        <div>
          <h2>Password updated</h2>
          <p className="sub">Your new password is saved. You can continue to the console.</p>
        </div>
        <button className="btn" type="button" data-state="done" onClick={clearPasswordRecovery} style={{ marginTop: 24 }}>
          <span>Continue</span>
        </button>
      </>
    );
  } else {
    content = (
      <>
        <div>
          <h2>Set a new password</h2>
          <p className="sub">Choose a new password for your Aegis-DLP account.</p>
        </div>
        <form onSubmit={handleSubmit} noValidate>
          <label htmlFor="al-new-pw">New password</label>
          <div className="field">
            <input
              id="al-new-pw"
              ref={pwRef}
              type={showPw ? 'text' : 'password'}
              autoComplete="new-password"
              autoFocus
              placeholder="At least 8 characters"
              value={password}
              aria-invalid={invalid === 'pw' ? 'true' : undefined}
              onChange={(e) => {
                setPassword(e.target.value);
                clearFeedback();
              }}
            />
            <button
              className="toggle"
              type="button"
              aria-pressed={showPw}
              aria-label={showPw ? 'Hide password' : 'Show password'}
              onClick={() => setShowPw((s) => !s)}
            >
              {showPw ? 'Hide' : 'Show'}
            </button>
          </div>
          <PasswordChecklist password={password} />

          <label htmlFor="al-confirm-pw">Confirm new password</label>
          <input
            id="al-confirm-pw"
            ref={confirmRef}
            type={showPw ? 'text' : 'password'}
            autoComplete="new-password"
            placeholder="Repeat the new password"
            value={confirmPassword}
            aria-invalid={invalid === 'confirm' ? 'true' : undefined}
            onChange={(e) => {
              setConfirmPassword(e.target.value);
              clearFeedback();
            }}
          />

          <button
            className="btn"
            type="submit"
            data-state={submitting ? 'loading' : 'idle'}
            disabled={submitting}
            style={{ marginTop: 24 }}
          >
            <span className="spin" />
            <span>{submitting ? 'Saving…' : 'Update password'}</span>
          </button>
          <p className="msg" role="alert" aria-live="polite">
            {error}
          </p>
        </form>
      </>
    );
  }

  return (
    <AuthLayout unlocked={done || mfaUnlocked} cardRef={cardRef}>
      {content}
      <p className="note">Authorized personnel only. Sessions are logged.</p>
    </AuthLayout>
  );
}