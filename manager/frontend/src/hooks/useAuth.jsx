import { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import { supabase } from '../supabaseClient';
import { recordLogin } from '../lib/api';

const AuthContext = createContext(null);

const MFA_REQUIRED_ROLES = new Set(['admin', 'super_admin']);

export function AuthProvider({ children }) {
  const [session, setSession] = useState(null);
  const [role, setRole] = useState(null);
  const [aal, setAal] = useState({ currentLevel: null, nextLevel: null });
  const [loading, setLoading] = useState(true);
  // Set when Supabase redirects back here from a password-reset email --
  // there's no router in this app, so onAuthStateChange's PASSWORD_RECOVERY
  // event (fired from the URL fragment Supabase's client already parsed)
  // is what tells App.jsx to show the reset-password screen instead of the
  // normal login/dashboard flow.
  const [passwordRecovery, setPasswordRecovery] = useState(false);

  const refresh = useCallback(async (activeSession) => {
    const userId = activeSession?.user?.id;
    if (!userId) {
      setRole(null);
      setAal({ currentLevel: null, nextLevel: null });
      return;
    }

    const [{ data: profile }, { data: aalData }] = await Promise.all([
      supabase.from('profiles').select('role').eq('id', userId).maybeSingle(),
      supabase.auth.mfa.getAuthenticatorAssuranceLevel(),
    ]);

    setRole(profile?.role ?? null);
    setAal(aalData ?? { currentLevel: null, nextLevel: null });
  }, []);

  useEffect(() => {
    let cancelled = false;

    supabase.auth.getSession().then(async ({ data: { session: initialSession } }) => {
      if (cancelled) return;
      setSession(initialSession);
      await refresh(initialSession);
      if (!cancelled) setLoading(false);
    });

    const { data: listener } = supabase.auth.onAuthStateChange(async (event, newSession) => {
      if (event === 'PASSWORD_RECOVERY') setPasswordRecovery(true);
      setSession(newSession);
      await refresh(newSession);
    });

    return () => {
      cancelled = true;
      listener.subscription.unsubscribe();
    };
  }, [refresh]);

  const signOut = useCallback(() => supabase.auth.signOut(), []);

  const mfaRequired = role ? MFA_REQUIRED_ROLES.has(role) : false;
  // "Enrolled" means a verified factor exists (nextLevel can reach aal2);
  // "verified" means *this session* actually completed the challenge.
  const mfaEnrolled = aal.nextLevel === 'aal2';
  const mfaVerified = aal.currentLevel === 'aal2';

  const isFullyAuthenticated = Boolean(session) && (!mfaRequired || mfaVerified);

  // Records exactly one login-history row per genuine sign-in, regardless
  // of which screen actually completed it (LoginPage's own MFA step,
  // App.jsx's separate MfaChallengeGate, or no MFA at all). This used to
  // live in LoginPage.jsx's completeLogin(), called after each of those
  // paths individually -- but for any MFA-required account, the moment
  // signInWithPassword() resolves, this provider's session state flips to
  // non-null and App.jsx swaps LoginPage out for its own MFA gate before
  // LoginPage's own onVerified callback ever runs, so that call was
  // silently dead code. Keying off isFullyAuthenticated here instead means
  // it fires correctly no matter which component happens to be mounted
  // when the session actually becomes usable.
  const hasRecordedLoginRef = useRef(false);
  useEffect(() => {
    if (isFullyAuthenticated && !hasRecordedLoginRef.current) {
      hasRecordedLoginRef.current = true;
      recordLogin().catch(() => {
        // Non-fatal -- don't block console access over a logging call.
      });
    }
    if (!session) {
      hasRecordedLoginRef.current = false; // allow recording again next sign-in, same tab
    }
  }, [isFullyAuthenticated, session]);

  const value = {
    session,
    user: session?.user ?? null,
    role,
    loading,
    mfaRequired,
    mfaEnrolled,
    mfaVerified,
    // True once the session is fully usable: signed in, and if the role
    // mandates MFA, that MFA has actually been verified this session.
    isFullyAuthenticated,
    signOut,
    refresh: () => refresh(session),
    passwordRecovery,
    clearPasswordRecovery: () => setPasswordRecovery(false),
  };

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used within an AuthProvider');
  return ctx;
}