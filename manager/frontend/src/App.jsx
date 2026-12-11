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
import FileActivityPage from './components/FileActivityPage';
import BrowserActivityPage from './components/BrowserActivityPage';
import PrintActivityPage from './components/PrintActivityPage';
import UsbDevicesPage from './components/UsbDevicesPage';
import BluetoothDevicesPage from './components/BluetoothDevicesPage';
import ScreenshotActivityPage from './components/ScreenshotActivityPage';
import NetworkMonitoringPage from './components/NetworkMonitoringPage';
import IncidentsPage from './components/IncidentsPage';
import AlertCenter from './components/AlertCenter';
import DesktopNotifier from './components/DesktopNotifier';
import ReportsPage from './components/ReportsPage';
import NotificationsPage from './components/NotificationsPage';
import AuditLogsPage from './components/AuditLogsPage';

const LOGIN_HISTORY_ROLES = new Set(['admin', 'auditor', 'super_admin']);
// Audit log reads through GET /api/audit-logs, gated exactly like login
// history (admin/auditor/super_admin -- see routes/auditLogs.js), so the
// tab uses the same role set.
const AUDIT_LOG_ROLES = new Set(['admin', 'auditor', 'super_admin']);
// The Incidents page reads through GET/PATCH /api/incidents, which are
// admin+ routes (see routes/incidents.js) -- so the tab is admin-only.
// The Alert Center bell is visible to every role (alerts are read_only+).
const INCIDENTS_ROLES = new Set(['admin', 'super_admin']);
// Reports reads through GET /api/reports and the export routes, which are
// admin/auditor/super_admin (see routes/reports.js REPORT_ROLES) -- keep
// this set in sync with that.
const REPORTS_ROLES = new Set(['admin', 'auditor', 'super_admin']);
// Gates routes/notificationSettings.js (all but desktop-types),
// routes/agentBuilds.js (both admin+ only), and DesktopNotifier's
// rendering below (desktop toasts are an admin/super_admin-only
// concern, same boundary as everything else notification-related --
// AlertCenter itself stays visible to every role on purpose, only the
// toast side effect is restricted). Keep in sync with those.
const NOTIFICATIONS_ROLES = new Set(['admin', 'super_admin']);

function AppShell() {
  const { session, role, loading, mfaRequired, mfaEnrolled, isFullyAuthenticated, passwordRecovery, signOut, refresh } =
    useAuth();
  const [tab, setTab] = useState('dashboard');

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

  const tabs = [
    { id: 'dashboard', label: 'Dashboard' },
    { id: 'endpoints', label: 'Endpoints' },
    { id: 'policies', label: 'Policies' },
    { id: 'file-activity', label: 'File Activity' },
    { id: 'browser-activity', label: 'Browser Activity' },
    { id: 'print-activity', label: 'Print Activity' },
    { id: 'usb-devices', label: 'USB Devices' },
    { id: 'bluetooth-devices', label: 'Bluetooth Devices' },
    { id: 'screenshot-activity', label: 'Screenshot Activity' },
    { id: 'network', label: 'Network Monitoring' },
    ...(INCIDENTS_ROLES.has(role) ? [{ id: 'incidents', label: 'Incidents' }] : []),
    ...(REPORTS_ROLES.has(role) ? [{ id: 'reports', label: 'Reports' }] : []),
    ...(NOTIFICATIONS_ROLES.has(role) ? [{ id: 'notifications', label: 'Update Notification' }] : []),
    ...(LOGIN_HISTORY_ROLES.has(role) ? [{ id: 'login-history', label: 'Login History' }] : []),
    ...(AUDIT_LOG_ROLES.has(role) ? [{ id: 'audit-log', label: 'Audit Log' }] : []),
    ...(role === 'super_admin' ? [{ id: 'users', label: 'Users' }] : []),
    { id: 'security', label: 'Security' },
  ];

  return (
    <div className="min-h-screen bg-slate-100 p-8">
      <div className="mx-auto max-w-6xl">
        <div className="mb-6 flex items-center justify-between">
          <h1 className="text-2xl font-semibold text-slate-900">Aegis DLP Manager</h1>
          <nav className="flex items-center gap-2">
            {tabs.map((t) => (
              <button
                key={t.id}
                type="button"
                onClick={() => setTab(t.id)}
                className={`rounded-md px-3 py-1.5 text-sm font-medium ${
                  tab === t.id ? 'bg-slate-900 text-white' : 'text-slate-600 hover:bg-slate-200'
                }`}
              >
                {t.label}
              </button>
            ))}
            <AlertCenter />
            {NOTIFICATIONS_ROLES.has(role) && <DesktopNotifier />}
            <button
              type="button"
              onClick={signOut}
              className="rounded-md px-3 py-1.5 text-sm font-medium text-slate-500 hover:bg-slate-200"
            >
              Sign out
            </button>
          </nav>
        </div>
        {tab === 'dashboard' && <Dashboard />}
        {tab === 'endpoints' && <EndpointsTable />}
        {tab === 'policies' && <PoliciesPage />}
        {tab === 'file-activity' && <FileActivityPage />}
        {tab === 'browser-activity' && <BrowserActivityPage />}
        {tab === 'print-activity' && <PrintActivityPage />}
        {tab === 'usb-devices' && <UsbDevicesPage />}
        {tab === 'bluetooth-devices' && <BluetoothDevicesPage />}
        {tab === 'screenshot-activity' && <ScreenshotActivityPage />}
        {tab === 'network' && <NetworkMonitoringPage />}
        {tab === 'incidents' && <IncidentsPage />}
        {tab === 'reports' && <ReportsPage />}
        {tab === 'notifications' && <NotificationsPage />}
        {tab === 'login-history' && <LoginHistoryPage />}
        {tab === 'audit-log' && <AuditLogsPage />}
        {tab === 'users' && <UsersPage />}
        {tab === 'security' && <MfaSettingsPage />}
      </div>
    </div>
  );
}

function FullScreenMessage({ children }) {
  return (
    <div className="flex min-h-screen items-center justify-center bg-slate-100">
      <p className="text-slate-500">{children}</p>
    </div>
  );
}

function App() {
  return (
    <AuthProvider>
      <AppShell />
    </AuthProvider>
  );
}

export default App;