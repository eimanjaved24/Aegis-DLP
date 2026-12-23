import { useEffect, useState } from 'react';
import { fetchReport, downloadReportExport } from '../lib/api';
import StatTile from './StatTile';

// Grouped the way the spec itself groups them: an "Overview" bucket
// (summary + the two cross-channel rankings) versus "Per-Channel" reports
// (USB, Printing) that each drill into one specific event source. Same 5
// report types/backend routes as before -- this is purely how they're
// organized in the picker, not a new report type.
const REPORT_GROUPS = [
  {
    label: 'Overview',
    types: [
      { value: 'summary', label: 'Summary' },
      { value: 'top-users', label: 'Top Users' },
      { value: 'top-violation-types', label: 'Top Violation Types' },
    ],
  },
  {
    label: 'Per-Channel',
    types: [
      { value: 'usb', label: 'USB' },
      { value: 'file-copy', label: 'File Copy' },
      { value: 'printing', label: 'Printing' },
      { value: 'browser-upload', label: 'Browser Upload' },
    ],
  },
  {
    label: 'Compliance',
    types: [{ value: 'compliance', label: 'GDPR Art. 88 / PCI-DSS 12.10' }],
  },
];

const EXPORT_FORMATS = ['csv', 'pdf', 'xlsx'];

// Quick range presets -- convenience over the manual date pickers, not a
// replacement for them. Applies to whichever report type is currently
// selected (the date-range param works the same way for all 5), not just
// Summary, even though "daily/weekly/monthly" in the spec was written
// specifically about the Summary report.
const RANGE_PRESETS = [
  { label: 'Today', days: 0 },
  { label: 'This Week', days: 7 },
  { label: 'This Month', days: 30 },
];

// Defaults to the trailing 7 days, matching the server's default range
// (see resolveRange() in reportQueries.js) so the page's first render
// and an unfiltered API call show the same window.
function defaultDateInput(daysAgo) {
  const d = new Date();
  d.setDate(d.getDate() - daysAgo);
  return d.toISOString().slice(0, 10);
}

export default function ReportsPage() {
  const [type, setType] = useState('summary');
  const [from, setFrom] = useState(defaultDateInput(7));
  const [to, setTo] = useState(defaultDateInput(0));
  const [report, setReport] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [exporting, setExporting] = useState(null); // which format is currently downloading, or null

  function runFetch(nextType, nextFrom, nextTo) {
    setLoading(true);
    setError(null);
    return fetchReport(nextType, { from: nextFrom, to: nextTo })
      .then(setReport)
      .catch((err) => setError(err.message))
      .finally(() => setLoading(false));
  }

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    fetchReport(type, { from, to })
      .then((result) => {
        if (!cancelled) setReport(result);
      })
      .catch((err) => {
        if (!cancelled) setError(err.message);
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
    // Deliberately not re-running on every keystroke -- from/to only take
    // effect once "Apply" (or a preset button) is used, same UX as File
    // Activity's filters.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [type]);

  function applyRange(e) {
    e.preventDefault();
    runFetch(type, from, to);
  }

  function applyPreset(days) {
    const nextTo = defaultDateInput(0);
    const nextFrom = defaultDateInput(days);
    setFrom(nextFrom);
    setTo(nextTo);
    runFetch(type, nextFrom, nextTo);
  }

  async function handleExport(format) {
    setExporting(format);
    setError(null);
    try {
      await downloadReportExport(type, format, { from, to });
    } catch (err) {
      setError(err.message);
    } finally {
      setExporting(null);
    }
  }

  // Ranked "label, count" shape -- true for Summary's source breakdown,
  // Top Users, Top Violation Types, and USB's event-type breakdown.
  // Printing (3 columns: printer/outcome/count) stays a plain table since
  // it isn't a flat ranking.
  const isRanked =
    !!report &&
    report.columns.length === 2 &&
    report.rows.length > 0 &&
    report.rows.every((r) => typeof r[report.columns[1].key] === 'number');

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between">
        <h2 className="text-lg font-semibold text-slate-900">Reports</h2>
      </div>
      <p className="text-xs text-slate-400">
        Built against today's file/print/browser-upload activity tables. Some report types include a note
        below the results explaining what's approximate for now and what upgrades automatically once the
        incidents table (a parallel round 2 track) lands.
      </p>

      <form onSubmit={applyRange} className="flex flex-wrap items-end gap-3 rounded-lg border border-slate-200 bg-white p-3">
        <Field label="Report type">
          <select
            value={type}
            onChange={(e) => setType(e.target.value)}
            className="rounded-md border border-slate-300 px-2 py-1.5 text-sm"
          >
            {REPORT_GROUPS.map((group) => (
              <optgroup key={group.label} label={group.label}>
                {group.types.map((rt) => (
                  <option key={rt.value} value={rt.value}>
                    {rt.label}
                  </option>
                ))}
              </optgroup>
            ))}
          </select>
        </Field>

        <Field label="Quick range">
          <div className="flex gap-1">
            {RANGE_PRESETS.map((preset) => (
              <button
                key={preset.label}
                type="button"
                onClick={() => applyPreset(preset.days)}
                className="rounded-md border border-slate-300 px-2 py-1.5 text-xs font-medium text-slate-600 hover:bg-slate-100"
              >
                {preset.label}
              </button>
            ))}
          </div>
        </Field>

        <Field label="From">
          <input
            type="date"
            value={from}
            onChange={(e) => setFrom(e.target.value)}
            className="rounded-md border border-slate-300 px-2 py-1.5 text-sm"
          />
        </Field>
        <Field label="To">
          <input
            type="date"
            value={to}
            onChange={(e) => setTo(e.target.value)}
            className="rounded-md border border-slate-300 px-2 py-1.5 text-sm"
          />
        </Field>
        <button type="submit" className="rounded-md bg-slate-900 px-3 py-2 text-sm font-medium text-white hover:bg-slate-800">
          Apply
        </button>

        <div className="ml-auto flex items-center gap-2">
          {EXPORT_FORMATS.map((format) => (
            <button
              key={format}
              type="button"
              disabled={!report || exporting !== null}
              onClick={() => handleExport(format)}
              className="rounded-md border border-slate-300 px-3 py-2 text-sm font-medium text-slate-600 hover:bg-slate-100 disabled:opacity-50"
            >
              {exporting === format ? 'Exporting...' : `Export ${format.toUpperCase()}`}
            </button>
          ))}
        </div>
      </form>

      {error && <p className="text-sm text-red-600">{error}</p>}

      {loading && <p className="px-1 text-sm text-slate-400">Loading...</p>}

      {!loading && report && (
        <>
          {report.stats.length > 0 && (
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
              {report.stats.map((stat) => (
                <StatTile key={stat.label} label={stat.label} value={stat.value} />
              ))}
            </div>
          )}

          {report.note && (
            <p className="rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-800">
              {report.note}
            </p>
          )}

          {report.rows.length === 0 && (
            <div className="rounded-lg border border-slate-200 bg-white px-4 py-6 text-center text-sm text-slate-400">
              No data for this range.
            </div>
          )}

          {report.rows.length > 0 && isRanked && (
            <RankedBarList columns={report.columns} rows={report.rows} />
          )}

          {report.rows.length > 0 && !isRanked && (
            <div className="overflow-x-auto rounded-lg border border-slate-200">
              <table className="min-w-full divide-y divide-slate-200 text-sm">
                <thead className="bg-slate-50">
                  <tr>
                    {report.columns.map((col) => (
                      <Th key={col.key}>{col.label}</Th>
                    ))}
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 bg-white">
                  {report.rows.map((row, i) => (
                    <tr key={i} className="hover:bg-slate-50">
                      {report.columns.map((col) => (
                        <td
                          key={col.key}
                          className={`px-4 py-3 text-slate-600 ${report.type === 'compliance' ? 'align-top' : 'whitespace-nowrap'}`}
                        >
                          {row[col.key]}
                        </td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </div>
  );
}

// A horizontal ranked bar list for any "label, count" shaped report --
// makes better use of the page's width than a two-column table for data
// that's fundamentally a ranking, and the proportional bar + hover state
// reads faster than a column of bare numbers. No new dependency: the bar
// is just a positioned div sized by percentage, same approach as every
// other custom component in this file (StatTile, Field, Th).
function RankedBarList({ columns, rows }) {
  const [labelKey, countKey] = [columns[0].key, columns[1].key];
  const maxValue = Math.max(...rows.map((r) => Number(r[countKey]) || 0), 0);

  return (
    <div className="overflow-hidden rounded-lg border border-slate-200 bg-white">
      <div className="flex items-center justify-between border-b border-slate-100 bg-slate-50 px-4 py-2 text-xs font-semibold uppercase tracking-wide text-slate-500">
        <span>{columns[0].label}</span>
        <span>{columns[1].label}</span>
      </div>
      <div className="divide-y divide-slate-100">
        {rows.map((row, i) => {
          const value = Number(row[countKey]) || 0;
          const pct = maxValue > 0 ? (value / maxValue) * 100 : 0;
          return (
            <div key={i} className="group relative flex items-center justify-between px-4 py-2.5 transition-colors hover:bg-slate-50">
              <div
                className="absolute inset-y-0 left-0 bg-slate-100 transition-all group-hover:bg-slate-200"
                style={{ width: `${pct}%` }}
                aria-hidden="true"
              />
              <span className="relative z-10 text-sm text-slate-700">{row[labelKey]}</span>
              <span className="relative z-10 text-sm font-semibold text-slate-900">{value}</span>
            </div>
          );
        })}
      </div>
    </div>
  );
}

function Field({ label, children }) {
  return (
    <label className="flex flex-col gap-1 text-xs font-medium text-slate-500">
      {label}
      {children}
    </label>
  );
}

function Th({ children }) {
  return (
    <th className="px-4 py-3 text-left text-xs font-semibold uppercase tracking-wide text-slate-500">
      {children}
    </th>
  );
}