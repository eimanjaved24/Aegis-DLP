import { useState } from 'react';
import { AuthProvider, useAuth } from './hooks/useAuth';
import Dashboard from './components/Dashboard';
import EndpointsTable from './components/EndpointsTable';
import LoginPage from './components/LoginPage';
import ResetPasswordPage from './components/ResetPasswordPage';
import MfaSettingsPage from './components/MfaSettingsPage';
import MfaChallengeGate from './components/MfaChallengeGate';
import UsersPage from './components/UsersPage';
import LoginHistoryPage from './components/LoginHistoryPage';
import PoliciesPage from './components/PoliciesPage';
import DetectionsPage from './components/DetectionsPage';
import {
  DashboardIcon,
  MonitorIcon,
  ShieldIcon,
  AlertIcon,
  UsersIcon,
  ClockIcon,
  LockIcon,
  LogoutIcon,
  PinIcon,
} from './components/Icons';

const LOGIN_HISTORY_ROLES = new Set(['admin', 'auditor', 'super_admin']);

// Same tier colors UsersPage uses for the role select, kept in sync so a
// role means the same color everywhere in the console, not just on the
// Users page.
const ROLE_BADGE_CLASSES = {
  super_admin: 'bg-violet-500/15 text-violet-300',
  admin: 'bg-blue-500/15 text-blue-300',
  auditor: 'bg-amber-500/15 text-amber-400',
  read_only: 'bg-surface-3 text-ink-muted',
};

const ROLE_LABELS = {
  super_admin: 'Super admin',
  admin: 'Admin',
  auditor: 'Auditor',
  read_only: 'Read only',
};

function AppShell() {
  const { session, user, role, loading, mfaRequired, mfaEnrolled, isFullyAuthenticated, passwordRecovery, signOut, refresh } =
    useAuth();
  const [tab, setTab] = useState('dashboard');
  const [pinned, setPinned] = useState(false);
  const [hovered, setHovered] = useState(false);

  if (loading) {
    return <FullScreenMessage>Loading...</FullScreenMessage>;
  }

  // Supabase parsed a password-reset link's token from the URL and set up
  // a recovery session -- this takes priority over everything else.
  if (passwordRecovery) {
    return <ResetPasswordPage />;
  }

  if (!session) {
    return <LoginPage />;
  }

  // admin/super_admin can't use any part of the console without MFA.
  if (mfaRequired && !mfaEnrolled) {
    return <MfaSettingsPage mandatory onDone={refresh} />;
  }
  // Enrolled but this session never completed the challenge (e.g. the tab
  // was closed mid-challenge and reopened with the persisted aal1 session).
  if (mfaRequired && !isFullyAuthenticated) {
    return <MfaChallengeGate onVerified={refresh} title="Verify your authentication code to continue" />;
  }

  const navGroups = [
    {
      label: 'Monitoring',
      items: [
        { id: 'dashboard', label: 'Dashboard', icon: DashboardIcon },
        { id: 'endpoints', label: 'Endpoints', icon: MonitorIcon },
        { id: 'policies', label: 'Policies', icon: ShieldIcon },
        { id: 'alerts', label: 'Alerts', icon: AlertIcon },
      ],
    },
    {
      label: 'Administration',
      items: [
        ...(LOGIN_HISTORY_ROLES.has(role) ? [{ id: 'login-history', label: 'Login History', icon: ClockIcon }] : []),
        ...(role === 'super_admin' ? [{ id: 'users', label: 'Users', icon: UsersIcon }] : []),
        { id: 'security', label: 'Security', icon: LockIcon },
      ],
    },
  ].filter((group) => group.items.length > 0);

  const expanded = pinned || hovered;
  const email = user?.email || '';
  const initial = email.charAt(0).toUpperCase() || '?';

  return (
    <div className="flex min-h-screen bg-surface-0">
      {/* Sidebar -- collapsed to icons by default, expands on hover; the
          pin button keeps it expanded without needing the mouse there. */}
      <aside
        onMouseEnter={() => setHovered(true)}
        onMouseLeave={() => setHovered(false)}
        className={`relative flex shrink-0 flex-col gap-1 border-r border-line bg-surface-1 p-3 shadow-xl shadow-black/20 transition-[width] duration-200 ease-out ${
          expanded ? 'w-56' : 'w-16'
        }`}
      >
        <div className="mb-3 flex items-center gap-2 px-2 py-2">
          <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md bg-accent text-sm font-bold text-white">
            A
          </span>
          <span
            className={`overflow-hidden whitespace-nowrap text-sm font-semibold text-ink transition-all duration-200 ${
              expanded ? 'max-w-[140px] opacity-100' : 'max-w-0 opacity-0'
            }`}
          >
            Aegis DLP
          </span>
          <button
            type="button"
            onClick={() => setPinned((p) => !p)}
            title={pinned ? 'Unpin sidebar' : 'Keep sidebar open'}
            className={`ml-auto flex h-6 w-6 shrink-0 items-center justify-center rounded transition-all duration-200 ${
              expanded ? 'max-w-[24px] opacity-100' : 'max-w-0 overflow-hidden opacity-0'
            } ${pinned ? 'text-accent-light' : 'text-ink-faint hover:text-ink-muted'}`}
          >
            <PinIcon width="14" height="14" />
          </button>
        </div>

        {navGroups.map((group) => (
          <div key={group.label} className="mb-2">
            <div
              className={`overflow-hidden whitespace-nowrap px-3 text-[10px] font-semibold uppercase tracking-wider text-ink-faint transition-all duration-200 ${
                expanded ? 'mb-1 max-h-4 opacity-100' : 'max-h-0 opacity-0'
              }`}
            >
              {group.label}
            </div>
            {group.items.map((t) => {
              const isActive = tab === t.id;
              return (
                <button
                  key={t.id}
                  type="button"
                  onClick={() => setTab(t.id)}
                  className={`group relative flex w-full items-center gap-3 rounded-md py-2.5 pl-3 pr-2 text-left text-sm font-medium transition-colors ${
                    isActive ? 'bg-accent/15 text-accent-light' : 'text-ink-muted hover:bg-surface-2 hover:text-ink'
                  }`}
                >
                  <span
                    className={`absolute left-0 top-1/2 h-5 w-0.5 -translate-y-1/2 rounded-full bg-accent transition-opacity ${
                      isActive ? 'opacity-100' : 'opacity-0'
                    }`}
                  />
                  <t.icon width="18" height="18" className="shrink-0" />
                  <span
                    className={`overflow-hidden whitespace-nowrap transition-all duration-200 ${
                      expanded ? 'max-w-[160px] opacity-100' : 'max-w-0 opacity-0'
                    }`}
                  >
                    {t.label}
                  </span>
                </button>
              );
            })}
          </div>
        ))}

        <button
          type="button"
          onClick={signOut}
          className="mt-auto flex items-center gap-3 rounded-md py-2.5 pl-3 pr-2 text-left text-sm font-medium text-ink-faint transition-colors hover:bg-surface-2 hover:text-ink-muted"
        >
          <LogoutIcon width="18" height="18" className="shrink-0" />
          <span
            className={`overflow-hidden whitespace-nowrap transition-all duration-200 ${
              expanded ? 'max-w-[160px] opacity-100' : 'max-w-0 opacity-0'
            }`}
          >
            Sign out
          </span>
        </button>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        {/* Top bar */}
        <header className="flex items-center justify-between border-b border-line bg-surface-1 px-6 py-3 shadow-sm shadow-black/10">
          <div>
            <h1 className="text-base font-semibold text-ink">Aegis DLP Manager</h1>
            <p className="text-xs text-ink-faint">
              Ensure your organization's data security standards and stop the loss of sensitive data.
            </p>
          </div>
          <div className="flex items-center gap-2.5 rounded-full border border-line bg-surface-2 py-1 pl-1 pr-3">
            <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-full bg-accent/20 text-xs font-semibold text-accent-light">
              {initial}
            </span>
            <span className="text-xs text-ink-muted">{email}</span>
            {role && (
              <span
                className={`rounded-full px-2 py-0.5 text-[10px] font-medium capitalize ${
                  ROLE_BADGE_CLASSES[role] || ROLE_BADGE_CLASSES.read_only
                }`}
              >
                {ROLE_LABELS[role] || role}
              </span>
            )}
          </div>
        </header>

        <main className="flex-1 overflow-y-auto p-6">
          <div className="mx-auto max-w-6xl">
            {tab === 'dashboard' && <Dashboard />}
            {tab === 'endpoints' && <EndpointsTable />}
            {tab === 'policies' && <PoliciesPage />}
            {tab === 'alerts' && <DetectionsPage />}
            {tab === 'login-history' && <LoginHistoryPage />}
            {tab === 'users' && <UsersPage />}
            {tab === 'security' && <MfaSettingsPage />}
          </div>
        </main>
      </div>
    </div>
  );
}

function FullScreenMessage({ children }) {
  return (
    <div className="flex min-h-screen items-center justify-center bg-surface-0">
      <p className="text-ink-muted">{children}</p>
    </div>
  );
}

export default function App() {
  return (
    <AuthProvider>
      <AppShell />
    </AuthProvider>
  );
}