// Calendar-day helpers for the daily pipeline. Pure; no database.
//
// A "day" is a local calendar date string 'YYYY-MM-DD' in the baseline's IANA
// time zone. Instants (the day's start and end) are computed by the database
// with the same expression the baselines use, so DST days are 23-25 hours
// there; this module only does calendar arithmetic on date strings, which is
// time-zone independent.

const DAY_RE = /^(\d{4})-(\d{2})-(\d{2})$/;

function isValidDay(day) {
  if (typeof day !== 'string') return false;
  const m = DAY_RE.exec(day);
  if (!m) return false;
  const [y, mo, d] = [Number(m[1]), Number(m[2]), Number(m[3])];
  if (y < 2000 || y > 2100) return false;
  const dt = new Date(Date.UTC(y, mo - 1, d));
  return dt.getUTCFullYear() === y && dt.getUTCMonth() === mo - 1 && dt.getUTCDate() === d;
}

function addDays(day, n) {
  const m = DAY_RE.exec(day);
  return new Date(Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]) + n)).toISOString().slice(0, 10);
}

// The local calendar date of an instant in a time zone. Throws RangeError for
// an unknown zone (callers validate tz first).
function localDate(instant, tz) {
  const d = instant instanceof Date ? instant : new Date(instant);
  if (Number.isNaN(d.getTime())) throw new RangeError('invalid instant');
  const parts = new Intl.DateTimeFormat('en-US', {
    timeZone: tz, year: 'numeric', month: '2-digit', day: '2-digit',
  }).formatToParts(d);
  const get = (type) => parts.find((p) => p.type === type).value;
  return `${get('year')}-${get('month')}-${get('day')}`;
}

function daysBetween(fromDay, toDayExclusive) {
  const a = DAY_RE.exec(fromDay); const b = DAY_RE.exec(toDayExclusive);
  return Math.round((Date.UTC(b[1], b[2] - 1, b[3]) - Date.UTC(a[1], a[2] - 1, a[3])) / 86400000);
}

module.exports = { isValidDay, addDays, localDate, daysBetween };
