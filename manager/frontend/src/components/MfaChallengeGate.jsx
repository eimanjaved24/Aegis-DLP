import { useEffect, useState } from 'react';
import { supabase } from '../supabaseClient';
import { friendlyAuthError } from '../lib/authErrors';

// Self-contained TOTP challenge: lists factors, opens a challenge, and
// verifies the entered code. Used both by LoginPage (right after password
// sign-in) and by App.jsx as a safety net for a session that's aal1 despite
// the role requiring aal2 (e.g. the tab was closed mid-challenge and
// reopened with the persisted aal1 session restored from storage).
export default function MfaChallengeGate({ onVerified, title = 'Enter your authentication code' }) {
  const [factorId, setFactorId] = useState(null);
  const [challengeId, setChallengeId] = useState(null);
  const [code, setCode] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState(null);
  const [initializing, setInitializing] = useState(true);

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

  async function handleSubmit(e) {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      const { error: verifyError } = await supabase.auth.mfa.verify({ factorId, challengeId, code });
      if (verifyError) throw verifyError;
      onVerified?.();
    } catch (err) {
      setError(friendlyAuthError(err));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="flex min-h-screen items-center justify-center bg-slate-100 p-8">
      <div className="w-full max-w-sm rounded-lg border border-slate-200 bg-white p-6 shadow-sm">
        <h1 className="mb-6 text-xl font-semibold text-slate-900">{title}</h1>
        {initializing ? (
          <p className="text-sm text-slate-500">Preparing MFA challenge...</p>
        ) : (
          <form onSubmit={handleSubmit} className="space-y-4">
            <input
              autoFocus
              required
              inputMode="numeric"
              pattern="[0-9]{6}"
              maxLength={6}
              value={code}
              onChange={(e) => setCode(e.target.value)}
              placeholder="123456"
              className="w-full rounded-md border border-slate-300 px-3 py-2 text-center font-mono text-lg tracking-widest"
            />
            {error && <p className="text-sm text-red-600">{error}</p>}
            <button
              type="submit"
              disabled={submitting || !challengeId}
              className="w-full rounded-md bg-slate-900 px-3 py-2 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-50"
            >
              {submitting ? 'Verifying...' : 'Verify'}
            </button>
          </form>
        )}
      </div>
    </div>
  );
}
