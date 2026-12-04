import { useEffect, useRef, useState } from 'react';
import { supabase } from '../supabaseClient';
import { friendlyAuthError } from '../lib/authErrors';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// Card contents for the TOTP challenge: lists factors, opens a challenge, and
// verifies the entered code. Render it inside <AuthLayout>. The parent owns
// the layout's `unlocked` flag and shake, passed in as `setUnlocked` / `shake`,
// so the shield can open and the card can shake from in here.
//
// Used by LoginPage (right after password sign-in), by MfaChallengeGate (App.jsx
// safety net for an aal1 session whose role requires aal2, e.g. the tab was
// closed mid-challenge) and by ResetPasswordPage (recovery sessions).
export default function MfaChallengeForm({
  onVerified,
  title = 'Enter your authentication code',
  onCancel,
  cancelLabel = 'Cancel',
  setUnlocked,
  shake,
}) {
  const [factorId, setFactorId] = useState(null);
  const [challengeId, setChallengeId] = useState(null);
  const [code, setCode] = useState('');
  const [status, setStatus] = useState('idle'); // 'idle' | 'loading' | 'done'
  const [error, setError] = useState(null);
  const [invalid, setInvalid] = useState(false);
  const [initializing, setInitializing] = useState(true);
  const codeRef = useRef(null);

  useEffect(() => {
    let cancelled = false;

    async function init() {
      try {
        const { data: factors, error: factorsError } = await supabase.auth.mfa.listFactors();
        if (factorsError) throw factorsError;
        const totpFactor = factors.totp.find((f) => f.status === 'verified');
        if (!totpFactor) throw new Error('MFA is required but no verified factor was found.');

        const { data: challenge, error: challengeError } = await supabase.auth.mfa.challenge({
          factorId: totpFactor.id,
        });
        if (challengeError) throw challengeError;

        if (cancelled) return;
        setFactorId(totpFactor.id);
        setChallengeId(challenge.id);
      } catch (err) {
        if (!cancelled) setError(friendlyAuthError(err));
      } finally {
        if (!cancelled) setInitializing(false);
      }
    }

    init();
    return () => {
      cancelled = true;
    };
  }, []);

  function fail(text) {
    setError(text);
    setInvalid(true);
    codeRef.current?.focus();
    shake?.();
  }

  async function handleSubmit(e) {
    e.preventDefault();
    if (status !== 'idle' || !challengeId) return;
    if (!/^\d{6}$/.test(code)) {
      fail('Enter the 6-digit code from your authenticator app.');
      return;
    }

    setStatus('loading');
    setError(null);
    try {
      const { error: verifyError } = await supabase.auth.mfa.verify({ factorId, challengeId, code });
      if (verifyError) throw verifyError;
      // Let the shield unlock before handing over to the next screen.
      setStatus('done');
      setUnlocked?.(true);
      await sleep(1000);
      onVerified?.();
    } catch (err) {
      setStatus('idle');
      fail(friendlyAuthError(err));
    }
  }

  const loading = status === 'loading';
  const done = status === 'done';

  return (
    <>
      <div>
        <h2>{title}</h2>
        <p className="sub">Open your authenticator app and enter the 6-digit code.</p>
      </div>

      {initializing ? (
        <p className="msg info">Preparing MFA challenge…</p>
      ) : (
        <form onSubmit={handleSubmit} noValidate>
          <label htmlFor="al-code">Authentication code</label>
          <input
            id="al-code"
            ref={codeRef}
            className="code"
            type="text"
            autoFocus
            inputMode="numeric"
            autoComplete="one-time-code"
            maxLength={6}
            placeholder="000000"
            value={code}
            aria-invalid={invalid ? 'true' : undefined}
            onChange={(e) => {
              setCode(e.target.value.replace(/\D/g, ''));
              setInvalid(false);
              setError(null);
            }}
          />
          <button
            className="btn"
            type="submit"
            data-state={status}
            disabled={loading || done || !challengeId}
            style={{ marginTop: 20 }}
          >
            <span className="spin" />
            <span>{done ? 'Verified' : loading ? 'Verifying…' : 'Verify'}</span>
          </button>
          <p className="msg" role="alert" aria-live="polite">
            {error}
          </p>
        </form>
      )}

      {onCancel && (
        <p className="swap">
          <button type="button" className="lnk" onClick={onCancel} disabled={done}>
            {cancelLabel}
          </button>
        </p>
      )}
    </>
  );
}
