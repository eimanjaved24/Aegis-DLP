// UEBA-Lite Round 3: working-hours configuration for the after-hours baseline.
//
// Aegis had no working-hours or time-zone setting, so this is the minimal
// mechanism: a schedule per organisation, per endpoint or per user, resolved
// per event as user > endpoint > org > none. There is NO built-in default: with
// nothing configured the after-hours baseline reports 'unconfigured' rather
// than guessing a universal 9-to-5.
//
// A schedule:
//   tz        IANA time zone the hours are expressed in (DST is handled by the
//             database's time-zone rules, so "09:00" stays 09:00 local all year)
//   workdays  ISO weekdays, 1 = Monday .. 7 = Sunday
//   start     'HH:MM' inclusive          end  'HH:MM' exclusive
//             end earlier than start = overnight shift (22:00 -> 06:00)

const { supabase: defaultClient } = require('../../supabaseClient');
const { canonicalUserIdForQuery, UUID_RE } = require('../identity');
const { UebaInputError } = require('../repository');
const { isValidTzShape } = require('./config');

const SCOPES = Object.freeze(['org', 'user', 'endpoint']);
const HHMM = /^([01]\d|2[0-3]):([0-5]\d)$/;

function parseSubject(scope, subject) {
  if (!SCOPES.includes(scope)) throw new UebaInputError('scope must be org, user or endpoint');
  if (scope === 'org') return null;
  if (scope === 'user') {
    const uid = canonicalUserIdForQuery(subject);
    if (!uid) throw new UebaInputError('userId is not valid');
    return uid;
  }
  if (typeof subject !== 'string' || !UUID_RE.test(subject)) throw new UebaInputError('endpointId must be a UUID');
  return subject.toLowerCase();
}

// Validates a request body -> { tz, workdays, start, end }. Throws UebaInputError.
function parseSchedule(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw new UebaInputError('request body must be a JSON object');
  const allowed = new Set(['tz', 'workdays', 'start', 'end']);
  for (const k of Object.keys(body)) {
    if (!allowed.has(k)) throw new UebaInputError(`unknown field: ${k}`);
  }
  if (!isValidTzShape(body.tz)) throw new UebaInputError('tz must be an IANA time zone name');
  const wd = body.workdays;
  if (!Array.isArray(wd) || wd.length < 1 || wd.length > 7 || !wd.every((d) => Number.isInteger(d) && d >= 1 && d <= 7)) {
    throw new UebaInputError('workdays must be 1-7 ISO weekdays (1 = Monday .. 7 = Sunday)');
  }
  if (typeof body.start !== 'string' || !HHMM.test(body.start) || typeof body.end !== 'string' || !HHMM.test(body.end)) {
    throw new UebaInputError('start and end must be HH:MM (24-hour)');
  }
  if (body.start === body.end) throw new UebaInputError('start and end must differ');
  return { tz: body.tz, workdays: [...new Set(wd)].sort((a, b) => a - b), start: body.start, end: body.end };
}

function translate(error) {
  if (error.code === '22023') return new UebaInputError(error.message);
  if (error.code === 'P0002') return new UebaInputError(error.message);
  return new Error(error.message);
}

async function getWorkingHours(scope, subject, { client = defaultClient } = {}) {
  const subj = parseSubject(scope, subject);
  const { data, error } = await client.rpc('ueba_working_hours_get', { p_scope: scope, p_subject: subj });
  if (error) throw translate(error);
  return data || null;
}

async function setWorkingHours(scope, subject, body, { client = defaultClient } = {}) {
  const subj = parseSubject(scope, subject);
  const s = parseSchedule(body);
  const { data, error } = await client.rpc('ueba_working_hours_set', {
    p_scope: scope, p_subject: subj, p_tz: s.tz, p_workdays: s.workdays, p_start: s.start, p_end: s.end,
  });
  if (error) throw translate(error);
  return data;
}

async function deleteWorkingHours(scope, subject, { client = defaultClient } = {}) {
  const subj = parseSubject(scope, subject);
  const { data, error } = await client.rpc('ueba_working_hours_delete', { p_scope: scope, p_subject: subj });
  if (error) throw translate(error);
  return data === true;
}

module.exports = { SCOPES, parseSchedule, parseSubject, getWorkingHours, setWorkingHours, deleteWorkingHours };
