import { useState } from 'react';
import { supabase } from '../supabaseClient';
import MfaChallengeGate from './MfaChallengeGate';

// Internal steps: 'credentials' (sign in or sign up) -> 'mfa-challenge'
// (only if the account has a verified TOTP factor) -> done. 'forgot' is a
// side-branch back to 'credentials'. Supabase issues a session at aal1
// immediately on password sign-in even for MFA accounts -- the app (here)
// is responsible for prompting the TOTP challenge before treating login as
// complete, which is why this isn't just a single form.
export default function LoginPage() {
  const [mode, setMode] = useState('signin'); // 'signin' | 'signup' | 'forgot'
  const [step, setStep] = useState('credentials');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState(null);
  const [notice, setNotice] = useState(null);

  async function handleCredentialsSubmit(e) {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    setNotice(null);

    try {
      if (mode === 'signup') {
        const { data, error: signUpError } = await supabase.auth.signUp({ email, password });
        if (signUpError) throw signUpError;
        if (!data.session) {
          setNotice('Account created. Check your email to confirm it, then sign in.');
          setMode('signin');
          setSubmitting(false);
          return;
        }
        // Email confirmations disabled -- signUp already returned a session.
        // Login recording happens centrally in useAuth.jsx once the session
        // is fully authenticated -- nothing to do here.
        setSubmitting(false);
        return;
      }

      const { error: signInError } = await supabase.auth.signInWithPassword({ email, password });
      if (signInError) throw signInError;

      const { data: aal, error: aalError } = await supabase.auth.mfa.getAuthenticatorAssuranceLevel();
      if (aalError) throw aalError;

      if (aal.nextLevel === 'aal2' && aal.currentLevel !== 'aal2') {
        setStep('mfa-challenge');
        setSubmitting(false);
        return;
      }

      // Login recording happens centrally in useAuth.jsx once the session
      // is fully authenticated -- nothing to do here.
      setSubmitting(false);
    } catch (err) {
      setError(err.message);
      setSubmitting(false);
    }
  }

  async function handleForgotSubmit(e) {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    setNotice(null);

    try {
      const { error: resetError } = await supabase.auth.resetPasswordForEmail(email, {
        redirectTo: window.location.origin,
      });
      if (resetError) throw resetError;
      setNotice('If that email has an account, a password reset link has been sent.');
      setMode('signin');
    } catch (err) {
      setError(err.message);
    } finally {
      setSubmitting(false);
    }
  }

  if (step === 'mfa-challenge') {
    // In practice, App.jsx's own MFA gate takes over before this branch
    // ever renders for an MFA-required account (see useAuth.jsx's comment
    // on the login-recording effect for why) -- kept as a defensive
    // fallback rather than removed, in case that timing ever changes.
    return <MfaChallengeGate onVerified={() => {}} />;
  }

  if (mode === 'forgot') {
    return (
      <AuthShell title="Reset your password">
        <form onSubmit={handleForgotSubmit} className="space-y-4">
          <input
            autoFocus
            required
            type="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="you@example.com"
            className="w-full rounded-md border border-line-strong px-3 py-2 text-sm"
          />
          {error && <p className="text-sm text-red-400">{error}</p>}
          <button
            type="submit"
            disabled={submitting}
            className="w-full rounded-md bg-accent px-3 py-2 text-sm font-medium text-white hover:bg-accent-hover disabled:opacity-50"
          >
            {submitting ? 'Sending...' : 'Send reset link'}
          </button>
          <button
            type="button"
            onClick={() => setMode('signin')}
            className="w-full text-center text-sm text-ink-muted hover:underline"
          >
            Back to sign in
          </button>
        </form>
      </AuthShell>
    );
  }

  return (
    <AuthShell title={mode === 'signup' ? 'Create an account' : 'Sign in'}>
      <form onSubmit={handleCredentialsSubmit} className="space-y-4">
        <input
          autoFocus
          required
          type="email"
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          placeholder="you@example.com"
          className="w-full rounded-md border border-line-strong px-3 py-2 text-sm"
        />
        <input
          required
          type="password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          placeholder="Password"
          minLength={8}
          className="w-full rounded-md border border-line-strong px-3 py-2 text-sm"
        />
        {notice && <p className="text-sm text-ink-muted">{notice}</p>}
        {error && <p className="text-sm text-red-400">{error}</p>}
        <button
          type="submit"
          disabled={submitting}
          className="w-full rounded-md bg-accent px-3 py-2 text-sm font-medium text-white hover:bg-accent-hover disabled:opacity-50"
        >
          {submitting ? 'Please wait...' : mode === 'signup' ? 'Sign up' : 'Sign in'}
        </button>
        <div className="flex items-center justify-between text-sm">
          <button
            type="button"
            onClick={() => setMode(mode === 'signup' ? 'signin' : 'signup')}
            className="text-ink-muted hover:underline"
          >
            {mode === 'signup' ? 'Have an account? Sign in' : "Don't have an account? Sign up"}
          </button>
          {mode === 'signin' && (
            <button type="button" onClick={() => setMode('forgot')} className="text-ink-muted hover:underline">
              Forgot password?
            </button>
          )}
        </div>
      </form>
    </AuthShell>
  );
}

function AuthShell({ title, children }) {
  return (
    <div className="flex min-h-screen items-center justify-center bg-surface-0 p-8">
      <div className="w-full max-w-sm rounded-lg border border-line bg-surface-2 p-6 shadow-sm">
        <h1 className="mb-6 text-xl font-semibold text-ink">{title}</h1>
        {children}
      </div>
    </div>
  );
}