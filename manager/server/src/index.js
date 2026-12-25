require('dotenv').config();

const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const morgan = require('morgan');

const { router: agentsRouter } = require('./routes/agents');
const endpointsRouter = require('./routes/endpoints');
const enrollmentCodesRouter = require('./routes/enrollmentCodes');
const groupsRouter = require('./routes/groups');
const authRouter = require('./routes/auth');
const usersRouter = require('./routes/users');
const policiesRouter = require('./routes/policies');
const fileEventsRouter = require('./routes/fileEvents');
const browserUploadEventsRouter = require('./routes/browserUploadEvents');
const printEventsRouter = require('./routes/printEvents');
const usbDevicesRouter = require('./routes/usbDevices');
const bluetoothDevicesRouter = require('./routes/bluetoothDevices');
const screenshotEventsRouter = require('./routes/screenshotEvents');
const networkMonitoringRouter = require('./routes/networkMonitoring');
const { router: piiScanEventsRouter } = require('./routes/piiScanEvents');
const incidentsRouter = require('./routes/incidents');
const alertsRouter = require('./routes/alerts');
const reportsRouter = require('./routes/reports');
const agentBuildsRouter = require('./routes/agentBuilds');
const notificationSettingsRouter = require('./routes/notificationSettings');
const auditLogsRouter = require('./routes/auditLogs');
const uebaRouter = require('./routes/ueba');
const uebaBaselinesRouter = require('./routes/uebaBaselines');
const uebaWorkingHoursRouter = require('./routes/uebaWorkingHours');
const uebaRiskRouter = require('./routes/uebaRisk');
const userSessionsRouter = require('./routes/userSessions');
const uebaAlertsRouter = require('./routes/uebaAlerts');
const centralRouter = require('./routes/central');
const explanationsRouter = require('./routes/explanations');
const triageRouter = require('./routes/triage');
const enforcementRouter = require('./routes/enforcement');
const { startOfflineSweeper } = require('./lib/offlineSweeper');
const { startNotifier } = require('./lib/notifier');
const { startNetworkRetention } = require('./lib/networkRetention');
const { startUserActivityRetention } = require('./lib/userActivityRetention');
const { startWebcamRetention } = require('./lib/webcamRetention');
const webcamEventsRouter = require('./routes/webcamEvents');
const emailDlpEventsRouter = require('./routes/emailDlpEvents');
const { supabase } = require('./lib/supabaseClient');
const { startUebaSync } = require('./lib/ueba/sync');
const { startCentralSync } = require('./lib/central/sync');
const { startUebaBaselineRefresh } = require('./lib/ueba/baseline/scheduler');
const { startUebaPersistenceSweeper } = require('./lib/uebaPersistenceSweeper');
const { startUebaDetectionJob } = require('./lib/ueba/detection/scheduler');
const { startUebaRiskJob } = require('./lib/ueba/risk/scheduler');
const { startRiskEscalationJob } = require('./lib/ueba/risk/escalationJob');
const { startNetworkUebaJob } = require('./lib/network/networkUeba');
const { refreshDueBaselines } = require('./lib/ueba/baseline/scheduler');
const { pruneLiveness } = require('./lib/ueba/liveness');
const { loadConfig: loadBaselineConfig } = require('./lib/ueba/baseline/config');
const { trustProxySetting } = require('./lib/ip');

const app = express();
const PORT = Number(process.env.PORT || 4000);
const allowedOrigins = (process.env.FRONTEND_ORIGIN || '')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

// Which proxies may name the client in X-Forwarded-For (see lib/ip.js).
app.set('trust proxy', trustProxySetting(process.env.TRUST_PROXY));

app.use(helmet());
app.use(
  cors({
    origin: allowedOrigins.length > 0 ? allowedOrigins : '*',
  })
);
// Express's 100kb default is smaller than a full agent batch (up to 1000
// file events, each carrying paths and a hash), which rejected every upload
// once a backlog built up. 2mb fits the largest accepted batch.
app.use(express.json({ limit: '2mb' }));
app.use(morgan('dev'));

app.get('/health', (req, res) => res.json({ ok: true }));

// Agent-facing routes authenticate via API token, not Supabase Auth --
// unaffected by the auth middleware used everywhere else below.
app.use('/api/agents', agentsRouter);
app.use('/api', endpointsRouter);
app.use('/api', enrollmentCodesRouter);
app.use('/api', groupsRouter);
app.use('/api', authRouter);
app.use('/api', usersRouter);
app.use('/api', policiesRouter);
app.use('/api', fileEventsRouter);
app.use('/api', browserUploadEventsRouter);
app.use('/api', printEventsRouter);
app.use('/api', usbDevicesRouter);
app.use('/api', bluetoothDevicesRouter);
app.use('/api', screenshotEventsRouter);
app.use('/api', webcamEventsRouter);
app.use('/api', emailDlpEventsRouter);
app.use('/api', networkMonitoringRouter);
app.use('/api', piiScanEventsRouter);
app.use('/api', incidentsRouter);
app.use('/api', alertsRouter);
app.use('/api', reportsRouter);
app.use('/api', agentBuildsRouter);
app.use('/api', notificationSettingsRouter);
app.use('/api', auditLogsRouter);
app.use('/api', uebaRouter);
app.use('/api', uebaBaselinesRouter);
app.use('/api', uebaWorkingHoursRouter);
app.use('/api', uebaRiskRouter);
app.use('/api', userSessionsRouter);
app.use('/api', uebaAlertsRouter);
app.use('/api', centralRouter);
app.use('/api', explanationsRouter);
app.use('/api', triageRouter);
app.use('/api', enforcementRouter);

app.use((req, res) => {
  res.status(404).json({ error: 'not found' });
});

// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  console.error('[unhandled]', err);
  res.status(500).json({ error: 'internal error' });
});

// HOST (optional): the address to listen on, e.g. 127.0.0.1 behind a reverse
// proxy. Unset = every interface, as before.
app.listen(...(process.env.HOST ? [PORT, process.env.HOST] : [PORT]), () => {
  console.log(`Endpoint DLP manager API listening on port ${PORT}`);
  startOfflineSweeper();
  startNotifier();
  startNetworkRetention();
  startUserActivityRetention();
  startWebcamRetention();
  // UEBA-Lite background jobs, each opt-in via its own *_ENABLED variable
  // (see .env.example): event sync -> baseline refresh -> persistence sweep.
  startUebaSync();
  // Central engine (opt-in, CENTRAL_SYNC_ENABLED, migrations 0075-0076):
  // every source table -> canonical security events.
  startCentralSync();
  // Daily detection (opt-in, UEBA_DETECTION_JOB_ENABLED). When enabled it runs
  // the baseline refresh itself after each detection pass, so a refresh can
  // never swallow a day that was not scored yet.
  const detectionJob = startUebaDetectionJob(supabase, {
    refresh: async ({ skipUserIds }) => {
      await refreshDueBaselines({ batch: Math.min(200, Math.max(1, Number(process.env.UEBA_BASELINE_REFRESH_BATCH || 25))), skipUserIds });
      await pruneLiveness({ retentionDays: loadBaselineConfig().livenessRetentionDays });
    },
  });
  startUebaBaselineRefresh({ drivenByDetectionJob: Boolean(detectionJob) });
  startUebaPersistenceSweeper(supabase);
  // Risk pipeline (opt-in, UEBA_RISK_JOB_ENABLED): risk score -> behavioural
  // alerts -> risk escalation, per user, under its own lease. Separate from
  // the detection job so that job's timing and failure semantics are unchanged.
  const riskJob = startUebaRiskJob(supabase);
  // Risk escalations for users and devices (opt-in, RISK_ESCALATION_JOB_ENABLED, migration 0066).
  startRiskEscalationJob(supabase);
  // Network behaviour analytics (opt-in, NETWORK_UEBA_JOB_ENABLED, migration
  // 0057): daily network roll-up -> baselines -> anomalies; a person's counted
  // anomalies join UEBA as activity 'network:<metric>'.
  const networkUebaJob = startNetworkUebaJob(supabase);
  const stoppable = [detectionJob, riskJob, networkUebaJob].filter(Boolean);
  if (stoppable.length > 0) {
    // Graceful shutdown: finish (or interrupt between users) the runs in hand and release the leases.
    let stopping = false;
    for (const signal of ['SIGTERM', 'SIGINT']) {
      process.once(signal, async () => {
        if (stopping) return;
        stopping = true;
        await Promise.all(stoppable.map((job) => job.stop()));
        process.exit(0);
      });
    }
  }
});