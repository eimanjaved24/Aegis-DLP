require('dotenv').config();

const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const morgan = require('morgan');

const agentsRouter = require('./routes/agents');
const endpointsRouter = require('./routes/endpoints');
const enrollmentCodesRouter = require('./routes/enrollmentCodes');
const groupsRouter = require('./routes/groups');
const authRouter = require('./routes/auth');
const usersRouter = require('./routes/users');
const policiesRouter = require('./routes/policies');
const detectionsRouter = require('./routes/detections');
const { startOfflineSweeper } = require('./lib/offlineSweeper');

const app = express();
const PORT = Number(process.env.PORT || 4000);
const allowedOrigins = (process.env.FRONTEND_ORIGIN || '')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

// Behind a reverse proxy (nginx/Caddy/etc. terminating TLS) in production,
// this makes req.ip reflect X-Forwarded-For instead of the proxy's address.
app.set('trust proxy', true);

app.use(helmet());
app.use(
  cors({
    origin: allowedOrigins.length > 0 ? allowedOrigins : '*',
  })
);
app.use(express.json());
app.use(morgan('dev'));

app.get('/health', (req, res) => res.json({ ok: true }));

// Agent-facing routes authenticate via API token, not Supabase Auth --
// unaffected by the auth middleware used everywhere else below.
app.use('/api/agents', agentsRouter);
app.use('/api', detectionsRouter);
app.use('/api', require('./routes/phishingUrls'));
app.use('/api', require('./routes/phishingEmails'));
app.use('/api', endpointsRouter);
app.use('/api', enrollmentCodesRouter);
app.use('/api', groupsRouter);
app.use('/api', authRouter);
app.use('/api', usersRouter);
app.use('/api', policiesRouter);

// detectionsRouter itself defines both /agents/detections (agent token)
// and /detections (console, Supabase Auth) -- mounted under /api like the
// agent-facing routes in agentsRouter's own sub-path, both are fine
// sharing the /api prefix since the paths themselves don't collide.


app.use((req, res) => {
  res.status(404).json({ error: 'not found' });
});

// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  console.error('[unhandled]', err);
  res.status(500).json({ error: 'internal error' });
});

app.listen(PORT, () => {
  console.log(`Endpoint DLP manager API listening on port ${PORT}`);
  startOfflineSweeper();
});