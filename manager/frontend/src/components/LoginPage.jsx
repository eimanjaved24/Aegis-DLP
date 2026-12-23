import { useRef, useState } from 'react';
import { Eye, EyeOff, KeyRound, Lock, LogIn, Mail, ScrollText, ShieldCheck, UserCheck } from 'lucide-react';
import { supabase, setKeepSignedIn } from '../supabaseClient';
import { recordLogin } from '../lib/api';
import { friendlyAuthError } from '../lib/authErrors';
import MfaChallengeForm from './MfaChallengeForm';
import AuthLayout from './AuthLayout';
import useShake from './useShake';
import PasswordChecklist from './PasswordChecklist';
import { isStrongPassword } from '../lib/passwordRules';

// Internal steps: 'credentials' (sign in / sign up / forgot) -> 'mfa-challenge'
// (only if the account has a verified TOTP factor) -> done. Supabase issues a
// session at aal1 immediately on password sign-in even for MFA accounts, so
// this page is responsible for prompting the TOTP challenge before treating
// login as complete.
//
// `onHold(true)` tells App.jsx to keep this page on screen even though a
// session now exists. Without it the console would replace the page the moment
// Supabase stores the session, and the shield-unlock animation would never
// be seen. It is released (`onHold(false)`) after the animation, or on error.

const EMAIL_RE = /^\S+@\S+\.\S+$/;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/* ---------- page ---------- */

const COPY = {
  signin: { title: 'Sign in', sub: 'Access the Aegis-DLP admin console.', cta: 'Sign in', busy: 'Verifying…' },
  signup: { title: 'Create an account', sub: 'Set up your Aegis-DLP console account.', cta: 'Sign up', busy: 'Creating account…' },
  forgot: { title: 'Reset your password', sub: "Enter your work email and we'll send you a reset link.", cta: 'Send reset link', busy: 'Sending…' },
};

export default function LoginPage({ onHold }) {
  const hold = (v) => onHold?.(v);

  const [mode, setMode] = useState('signin'); // 'signin' | 'signup' | 'forgot'
  const [step, setStep] = useState('credentials');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPw, setShowPw] = useState(false);
  const [keep, setKeep] = useState(true);
  const [status, setStatus] = useState('idle'); // 'idle' | 'loading' | 'done'
  const [ssoBusy, setSsoBusy] = useState(false);
  const [msg, setMsg] = useState({ text: '', ok: false });
  const [invalid, setInvalid] = useState(null); // 'email' | 'pw' | null
  const [unlocked, setUnlocked] = useState(false);

  const [cardRef, shake] = useShake();
  const emailRef = useRef(null);
  const pwRef = useRef(null);

  // Shows an error, optionally flagging + focusing a field, and shakes the card.
  function fail(text, field) {
    setMsg({ text, ok: false });
    setInvalid(field || null);
    if (field === 'email') emailRef.current?.focus();
    if (field === 'pw') pwRef.current?.focus();
    shake();
    return false;
  }

  function clearFeedback() {
    setInvalid(null);
    setMsg({ text: '', ok: false });
  }

  function switchMode(next) {
    setMode(next);
    clearFeedback();
    setShowPw(false);
  }

  async function completeLogin() {
    try {
      await recordLogin();
    } catch {
      // Non-fatal -- don't block access to the console over a logging call.
    }
  }

  // Success: unlock the shield, show "Signed in", then let App.jsx move on.
  async function playSuccess() {
    setStatus('done');
    setUnlocked(true);
    setMsg({ text: 'Welcome back. Opening the console…', ok: true });
    completeLogin();
    await sleep(1500);
    hold(false);
  }

  function validate() {
    if (!EMAIL_RE.test(email.trim())) return fail('Enter a valid work email.', 'email');
    if (mode !== 'forgot' && password.length < 8) return fail('Password must be at least 8 characters.', 'pw');
    if (mode === 'signup' && !isStrongPassword(password)) return fail('Password must meet all the requirements below.', 'pw');
    return true;
  }

  async function handleSubmit(e) {
    e.preventDefault();
    if (status !== 'idle' || !validate()) return;
    const cleanEmail = email.trim();

    setStatus('loading');
    setMsg({ text: '', ok: false });

    if (mode === 'forgot') {
      try {
        const { error } = await supabase.auth.resetPasswordForEmail(cleanEmail, {
          redirectTo: window.location.origin,
        });
        if (error) throw error;
        setMode('signin');
        setMsg({ text: 'If that email has an account, a password reset link has been sent.', ok: true });
      } catch (err) {
        fail(friendlyAuthError(err));
      } finally {
        setStatus('idle');
      }
      return;
    }

    hold(true);
    setKeepSignedIn(keep);
    try {
      if (mode === 'signup') {
        const { data, error } = await supabase.auth.signUp({ email: cleanEmail, password });
        if (error) throw error;
        if (!data.session) {
          setMode('signin');
          setStatus('idle');
          setMsg({ text: 'Account created. Check your email to confirm it, then sign in.', ok: true });
          hold(false);
          return;
        }
        // Email confirmations disabled -- signUp already returned a session.
        await playSuccess();
        return;
      }

      const { error: signInError } = await supabase.auth.signInWithPassword({ email: cleanEmail, password });
      if (signInError) throw signInError;

      const { data: aal, error: aalError } = await supabase.auth.mfa.getAuthenticatorAssuranceLevel();
      if (aalError) throw aalError;

      if (aal.nextLevel === 'aal2' && aal.currentLevel !== 'aal2') {
        setStep('mfa-challenge');
        return;
      }

      await playSuccess();
    } catch (err) {
      setStatus('idle');
      fail(friendlyAuthError(err));
      hold(false);
    }
  }

  async function handleSso() {
    if (!EMAIL_RE.test(email.trim())) {
      fail('Enter your work email first so we can find your SSO provider.', 'email');
      return;
    }
    setSsoBusy(true);
    setMsg({ text: '', ok: false });
    setKeepSignedIn(keep);
    try {
      const domain = email.trim().split('@')[1];
      const { data, error } = await supabase.auth.signInWithSSO({ domain });
      if (error) throw error;
      if (data?.url) window.location.assign(data.url);
    } catch (err) {
      fail(friendlyAuthError(err));
    } finally {
      setSsoBusy(false);
    }
  }

  async function cancelMfa() {
    // Back out of the code step: drop the aal1 session and return to the form.
    try {
      await supabase.auth.signOut();
    } finally {
      setStep('credentials');
      setStatus('idle');
      setPassword('');
      setUnlocked(false);
      hold(false);
    }
  }

  if (step === 'mfa-challenge') {
    return (
      <AuthLayout unlocked={unlocked} cardRef={cardRef}>
        <MfaChallengeForm
          setUnlocked={setUnlocked}
          shake={shake}
          onCancel={cancelMfa}
          cancelLabel="Use a different account"
          onVerified={async () => {
            await completeLogin();
            hold(false);
          }}
        />
      </AuthLayout>
    );
  }

  const copy = COPY[mode];
  const loading = status === 'loading';
  const done = status === 'done';

  return (
    <AuthLayout unlocked={unlocked} cardRef={cardRef}>
      <div>
        <h2>{copy.title}</h2>
        <p className="sub">{copy.sub}</p>
      </div>
      <form onSubmit={handleSubmit} noValidate>
        <label htmlFor="al-email">Work email</label>
        <div className="field ic plain">
          <Mail className="lead" aria-hidden="true" />
          <input
            id="al-email"
            ref={emailRef}
            type="email"
            autoComplete="username"
            placeholder="analyst@company.com"
            value={email}
            aria-invalid={invalid === 'email' ? 'true' : undefined}
            onChange={(e) => {
              setEmail(e.target.value);
              clearFeedback();
            }}
          />
        </div>

        {mode !== 'forgot' && (
          <>
            <label htmlFor="al-pw">Password</label>
            <div className="field ic">
              <Lock className="lead" aria-hidden="true" />
              <input
                id="al-pw"
                ref={pwRef}
                type={showPw ? 'text' : 'password'}
                autoComplete={mode === 'signup' ? 'new-password' : 'current-password'}
                placeholder={mode === 'signup' ? 'Create a strong password' : 'At least 8 characters'}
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
                {showPw ? <EyeOff aria-hidden="true" /> : <Eye aria-hidden="true" />}
              </button>
            </div>
            {mode === 'signup' && <PasswordChecklist password={password} />}
            <div className="row">
              <label className="check" style={{ margin: 0 }}>
                <input type="checkbox" checked={keep} onChange={(e) => setKeep(e.target.checked)} /> Keep me signed in
              </label>
              {mode === 'signin' && (
                <button type="button" className="lnk" onClick={() => switchMode('forgot')}>
                  Forgot password?
                </button>
              )}
            </div>
          </>
        )}
        {mode === 'forgot' && <div style={{ height: 20 }} />}

        <button
          className="btn"
          type="submit"
          data-state={status}
          disabled={loading || done}
        >
          <span className="spin" />
          {!loading && !done && <LogIn className="bi" aria-hidden="true" />}
          <span>{done ? 'Signed in' : loading ? copy.busy : copy.cta}</span>
        </button>
        <p className={`msg${msg.ok ? ' ok' : ''}`} role="alert" aria-live="polite">
          {msg.text}
        </p>

        {mode === 'signin' && (
          <>
            <div className="or">or</div>
            <button className="sso" type="button" onClick={handleSso} disabled={ssoBusy || loading || done}>
              <KeyRound aria-hidden="true" />
              {ssoBusy ? 'Redirecting…' : 'Continue with SSO'}
            </button>
          </>
        )}
      </form>
      {mode === 'signin' && (
        <ul className="trust">
          <li><ShieldCheck aria-hidden="true" />MFA for admins</li>
          <li><UserCheck aria-hidden="true" />Role-based access</li>
          <li><ScrollText aria-hidden="true" />Sessions logged</li>
        </ul>
      )}
      <p className="note"><ShieldCheck aria-hidden="true" />Authorized personnel only. Sessions are logged.</p>
      <p className="swap">
        {mode === 'signin' && (
          <>
            Don&apos;t have an account?{' '}
            <button type="button" className="lnk" onClick={() => switchMode('signup')}>
              Sign up
            </button>
          </>
        )}
        {mode === 'signup' && (
          <>
            Have an account?{' '}
            <button type="button" className="lnk" onClick={() => switchMode('signin')}>
              Sign in
            </button>
          </>
        )}
        {mode === 'forgot' && (
          <button type="button" className="lnk" onClick={() => switchMode('signin')}>
            Back to sign in
          </button>
        )}
      </p>
    </AuthLayout>
  );
}