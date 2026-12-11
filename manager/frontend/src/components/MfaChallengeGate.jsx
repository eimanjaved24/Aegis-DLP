import { useState } from 'react';
import AuthLayout from './AuthLayout';
import MfaChallengeForm from './MfaChallengeForm';
import useShake from './useShake';

// Full-screen TOTP challenge. Used by App.jsx as a safety net for a session
// that's aal1 despite the role requiring aal2 (e.g. the tab was closed
// mid-challenge and reopened with the persisted aal1 session). LoginPage and
// ResetPasswordPage render MfaChallengeForm inside their own layout instead.
export default function MfaChallengeGate(props) {
  const [cardRef, shake] = useShake();
  const [unlocked, setUnlocked] = useState(false);
  return (
    <AuthLayout unlocked={unlocked} cardRef={cardRef}>
      <MfaChallengeForm {...props} setUnlocked={setUnlocked} shake={shake} />
    </AuthLayout>
  );
}
