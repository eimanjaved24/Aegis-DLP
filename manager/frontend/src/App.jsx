import { useState } from 'react';
import { AuthProvider, useAuth } from './hooks/useAuth';
import { useTab } from './hooks/useTab';
import ConsoleShell from './console/ConsoleShell';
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
import WebcamSecurityPage from './components/WebcamSecurityPage';
import EmailDlpPage from './components/EmailDlpPage';
import NetworkMonitoringPage from './components/NetworkMonitoringPage';
import IncidentsPage from './components/IncidentsPage';
import TriageAssistant from './components/TriageAssistant';
import AlertCenter from './components/AlertCenter';
import DesktopNotifier from './components/DesktopNotifier';
import ReportsPage from './components/ReportsPage';
import NotificationsPage from './components/NotificationsPage';
import AuditLogsPage from './components/AuditLogsPage';
import UebaPage from './components/UebaPage';
import CentralSecurityPage from './components/CentralSecurityPage';
import EnforcementCenterPage from './components/EnforcementCenterPage';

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
// UEBA reads (routes/ueba*.js, routes/userSessions.js) are admin / auditor /
// super_admin; read_only gets 403, so the tab is hidden for it.
const UEBA_ROLES = new Set(['admin', 'auditor', 'super_admin']);
// Who sat in front of the camera: the same roles as the API and the table's RLS.
const WEBCAM_ROLES = new Set(['admin', 'auditor', 'super_admin']);
// Enforcement Center reads (routes/enforcement.js) are admin / auditor /
// super_admin; remote actions inside it are admin / super_admin only.
const ENFORCEMENT_ROLES = new Set(['admin', 'auditor', 'super_admin']);

function AppShell() {
  const { session, role, loading, mfaRequired, mfaEnrolled, isFullyAuthenticated, passwordRecovery, signOut, refresh } =
    useAuth();
  const [openedTab, setTab] = useTab();
  // The login page holds itself on screen while it plays its unlock animation
  // (a session already exists by then), and for its own MFA step.
  const [loginHold, setLoginHold] = useState(false);

  if (loading) {
    return <FullScreenMessage>Loading...</FullScreenMessage>;
  }

  // Supabase parsed a password-reset link's token from the URL and set up
  // a recovery session -- this takes priority over everything else.
  if (passwordRecovery) {
    return <ResetPasswordPage />;
  }

  if (!session || loginHold) {
    return <LoginPage onHold={setLoginHold} />;
  }

  // admin/super_admin can't use any part of the console without MFA.
  if (mfaRequired && !mfaEnrolled) {
    return <MfaSettingsPage mandatory onDone={refresh} />;
  }
  // Enrolled but this session never completed the challenge (e.g. the tab
  // was closed mid-challenge and reopened with the persisted aal1 session).
  if (mfaRequired && !isFullyAuthenticated) {
    return <MfaChallengeGate onVerified={refresh} onCancel={signOut} cancelLabel="Sign out" title="Verify your authentication code to continue" />;
  }

  const tabs = [
    { id: 'dashboard', label: 'Dashboard' },
    { id: 'charts', label: 'Charts' },
    { id: 'live-map', label: 'Live Map' },
    { id: 'endpoints', label: 'Endpoints' },
    { id: 'policies', label: 'Policies' },
    { id: 'file-activity', label: 'File Activity' },
    { id: 'browser-activity', label: 'Browser Activity' },
    { id: 'print-activity', label: 'Print Activity' },
    { id: 'usb-devices', label: 'USB Devices' },
    { id: 'bluetooth-devices', label: 'Bluetooth Devices' },
    { id: 'screenshot-activity', label: 'Screenshot Activity' },
    ...(WEBCAM_ROLES.has(role) ? [{ id: 'webcam-security', label: 'Webcam Security' }] : []),
    ...(WEBCAM_ROLES.has(role) ? [{ id: 'email-dlp', label: 'Email DLP' }] : []),
    { id: 'network', label: 'Network Monitoring' },
    ...(ENFORCEMENT_ROLES.has(role) ? [{ id: 'enforcement', label: 'Enforcement Center' }] : []),
    ...(INCIDENTS_ROLES.has(role) ? [{ id: 'incidents', label: 'Incidents' }] : []),
    ...(UEBA_ROLES.has(role) ? [{ id: 'ueba', label: 'User Behaviour (UEBA)' }] : []),
    ...(UEBA_ROLES.has(role) ? [{ id: 'central-security', label: 'Security Intelligence' }] : []),
    ...(REPORTS_ROLES.has(role) ? [{ id: 'reports', label: 'Reports' }] : []),
    ...(NOTIFICATIONS_ROLES.has(role) ? [{ id: 'notifications', label: 'Update Notification' }] : []),
    ...(LOGIN_HISTORY_ROLES.has(role) ? [{ id: 'login-history', label: 'Login History' }] : []),
    ...(AUDIT_LOG_ROLES.has(role) ? [{ id: 'audit-log', label: 'Audit Log' }] : []),
    ...(role === 'super_admin' ? [{ id: 'users', label: 'Users' }] : []),
    { id: 'security', label: 'Security' },
  ];

  // An address naming a page that does not exist, or that this role cannot open.
  const tab = tabs.some((x) => x.id === openedTab) ? openedTab : 'dashboard';

  // The console shell (sidebar, top bar, themes) renders the Dashboard and
  // Charts pages itself; every other tab is passed in as children and shown
  // on a light panel until it is restyled.
  return (
    <ConsoleShell
      tabs={tabs}
      tab={tab}
      onTab={setTab}
      onSignOut={() => {
        setTab('dashboard'); // the next person to sign in starts on the dashboard
        return signOut();
      }}
      assistant={INCIDENTS_ROLES.has(role) ? TriageAssistant : null}
      extras={
        <>
          <AlertCenter />
          {NOTIFICATIONS_ROLES.has(role) && <DesktopNotifier />}
        </>
      }
    >
      {tab === 'endpoints' && <EndpointsTable />}
      {tab === 'policies' && <PoliciesPage />}
      {tab === 'file-activity' && <FileActivityPage />}
      {tab === 'browser-activity' && <BrowserActivityPage />}
      {tab === 'print-activity' && <PrintActivityPage />}
      {tab === 'usb-devices' && <UsbDevicesPage />}
      {tab === 'bluetooth-devices' && <BluetoothDevicesPage />}
      {tab === 'screenshot-activity' && <ScreenshotActivityPage />}
      {tab === 'webcam-security' && WEBCAM_ROLES.has(role) && <WebcamSecurityPage />}
      {tab === 'email-dlp' && WEBCAM_ROLES.has(role) && <EmailDlpPage />}
      {tab === 'network' && <NetworkMonitoringPage />}
      {tab === 'enforcement' && ENFORCEMENT_ROLES.has(role) && <EnforcementCenterPage />}
      {tab === 'incidents' && <IncidentsPage />}
      {tab === 'ueba' && UEBA_ROLES.has(role) && <UebaPage />}
      {tab === 'central-security' && UEBA_ROLES.has(role) && <CentralSecurityPage />}
      {tab === 'reports' && <ReportsPage />}
      {tab === 'notifications' && <NotificationsPage />}
      {tab === 'login-history' && <LoginHistoryPage />}
      {tab === 'audit-log' && <AuditLogsPage />}
      {tab === 'users' && <UsersPage />}
      {tab === 'security' && <MfaSettingsPage />}
    </ConsoleShell>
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