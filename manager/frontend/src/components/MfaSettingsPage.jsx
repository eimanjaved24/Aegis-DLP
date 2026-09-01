import { useEffect, useState } from 'react';
import { supabase } from '../supabaseClient';
import { useAuth } from '../hooks/useAuth';
import { friendlyAuthError } from '../lib/authErrors';

// Used two ways: as a normal settings page (mandatory=false, reachable from
// nav, can navigate away any time) and as a blocking gate App.jsx renders
// in place of the whole app when an admin/super_admin role has no verified
// MFA factor yet (mandatory=true, no way to dismiss it).
export default function MfaSettingsPage({ mandatory = false, onDone }) {
  const { refresh } = useAuth();
  const [loading, setLoading] = useState(true);
  const [enrolledFactor, setEnrolledFactor] = useState(null);
  const [enrolling, setEnrolling] = useState(null); // { factorId, qrCode, secret } | null
  const [code, setCode] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState(null);

  async function loadFactors() {
    setLoading(true);
    const { data, error: listError } = await supabase.auth.mfa.listFactors();
    if (!listError) {
      setEnrolledFactor(data.totp.find((f) => f.status === 'verified') || null);
    }
    setLoading(false);
  }

  useEffect(() => {
    loadFactors();
  }, []);

  async function handleStartEnroll() {
    setError(null);
    const { data, error: enrollError } = await supabase.auth.mfa.enroll({ factorType: 'totp' });
    if (enrollError) {
      setError(friendlyAuthError(enrollError));
      return;
    }
    setEnrolling({ factorId: data.id, qrCode: data.totp.qr_code, secret: data.totp.secret });
  }

  async function handleConfirmEnroll(e) {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      const { error: verifyError } = await supabase.auth.mfa.challengeAndVerify({
        factorId: enrolling.factorId,
        code,
      });
      if (verifyError) throw verifyError;
      setEnrolling(null);
      setCode('');
      await loadFactors();
      await refresh();
      if (mandatory && onDone) onDone();
    } catch (err) {
      setError(friendlyAuthError(err));
    } finally {
      setSubmitting(false);
    }
  }

  async function handleDisable() {
    if (!window.confirm('Disable MFA? You can re-enable it any time from this page.')) return;
    setError(null);
    const { error: unenrollError } = await supabase.auth.mfa.unenroll({
      factorId: enrolledFactor.id,
    });
    if (unenrollError) {
      setError(friendlyAuthError(unenrollError));
      return;
    }
    await loadFactors();
    await refresh();
  }

  if (loading) {
    return <p className="p-6 text-slate-500">Loading MFA status...</p>;
  }

  return (
    <div className={mandatory ? 'flex min-h-screen items-center justify-center bg-slate-100 p-8' : ''}>
      <div className={mandatory ? 'w-full max-w-md rounded-lg border border-slate-200 bg-white p-6 shadow-sm' : 'max-w-md space-y-4'}>
        <h1 className="text-xl font-semibold text-slate-900">
          {mandatory ? 'Set up multi-factor authentication' : 'Multi-factor authentication'}
        </h1>
        {mandatory && (
          <p className="mb-4 text-sm text-slate-600">
            Your role requires MFA before you can use the console. Scan the QR code with an
            authenticator app (e.g. Google Authenticator, 1Password) to continue.
          </p>
        )}

        {error && <p className="mb-3 text-sm text-red-600">{error}</p>}

        {enrolledFactor && !enrolling && (
          <div className="space-y-3">
            <p className="text-sm text-green-700">MFA is enabled.</p>
            {!mandatory && (
              <button
                type="button"
                onClick={handleDisable}
                className="rounded-md border border-red-300 px-3 py-2 text-sm font-medium text-red-600 hover:bg-red-50"
              >
                Disable MFA
              </button>
            )}
          </div>
        )}

        {!enrolledFactor && !enrolling && (
          <button
            type="button"
            onClick={handleStartEnroll}
            className="rounded-md bg-slate-900 px-3 py-2 text-sm font-medium text-white hover:bg-slate-800"
          >
            Set up MFA
          </button>
        )}

        {enrolling && (
          <form onSubmit={handleConfirmEnroll} className="space-y-4">
            <img
              src={enrolling.qrCode}
              alt="TOTP enrollment QR code"
              className="mx-auto h-40 w-40 rounded-md border border-slate-200"
            />
            <p className="text-center text-xs text-slate-500">
              Can't scan?{' '}
              <span className="break-all font-mono">{enrolling.secret}</span>
            </p>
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
            <button
              type="submit"
              disabled={submitting}
              className="w-full rounded-md bg-slate-900 px-3 py-2 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-50"
            >
              {submitting ? 'Verifying...' : 'Confirm'}
            </button>
          </form>
        )}
      </div>
    </div>
  );
}
