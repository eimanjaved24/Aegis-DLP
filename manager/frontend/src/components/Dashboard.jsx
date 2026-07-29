import { useMemo } from 'react';
import { useEndpoints } from '../hooks/useEndpoints';
import { useDetections } from '../hooks/useDetections';
import StatTile from './StatTile';

// Metrics with no backing data source yet (no policy-violation counter,
// no USB block counter -- see README). They render as fixed placeholders
// instead of silently lying with a fake "0".
const NOT_YET_AVAILABLE = 'Not yet available';

const TYPE_LABELS = {
  card_number: 'Card number',
  iban: 'IBAN',
  national_id: 'National ID',
  email: 'Email address',
  phone: 'Phone number',
  sensitive_file: 'Sensitive file',
  passport_number: 'Passport number',
  ip_address: 'IP address',
  cloud_credential: 'Cloud credential',
  order_id: 'Order ID',
  invoice_number: 'Invoice number',
  tracking_number: 'Tracking number',
  discount_code: 'Discount code',
  gift_card_code: 'Gift card code',
  product_barcode: 'Product barcode',
  sku: 'SKU',
  rma_number: 'Return/RMA number',
  wallet_transaction_id: 'Wallet transaction ID',
  loyalty_member_id: 'Loyalty member ID',
  db_connection_string: 'Database connection string',
  internal_cost_price: 'Internal cost price',
  employee_salary: 'Employee salary',
  bulk_pii_export: 'Bulk PII export',
  payment_gateway_secret_key: 'Payment gateway secret key',
  admin_credential_pair: 'Admin panel credentials',
  vendor_payout_account: 'Vendor payout account',
  refund_override_code: 'Refund override code',
  phishing_url: 'Phishing URL',
  phishing_email: 'Phishing Email',
};

// A detection's context.source tells us which pipeline produced it.
// Screen-sourced rows predate the `context` column and still don't send
// one (see 0008_clipboard_detections.sql), so "no context" / source
// missing means screen OCR, not "unknown". Everything else
// (clipboard_text/clipboard_file/clipboard_paste) is the clipboard
// pipeline, whichever half of it (copy vs paste-destination) produced it.
function isScreenSource(d) {
  const source = d.context?.source;
  return !source || source === 'screen';
}

function isClipboardSource(d) {
  return !isScreenSource(d);
}

const CLIPBOARD_SOURCE_LABELS = {
  clipboard_text: 'Copied text',
  clipboard_file: 'Copied file',
  clipboard_paste: 'Pasted',
  clipboard_blocked_paste: 'Blocked paste',
};

// clipboard_blocked_paste means the paste never actually happened --
// worth its own color so it doesn't read as "another leak" alongside
// clipboard_paste, which is the opposite outcome.
function isBlockedPasteSource(d) {
  return d.context?.source === 'clipboard_blocked_paste';
}

// Same thresholds DetectionsPage uses for its risk-score coloring --
// kept in sync so a detection's color means the same thing everywhere.
// Severity still reads low-to-high in urgency (emerald -> gold -> pink ->
// violet), just pulled from a richer jewel-tone palette instead of plain
// red/orange/yellow/green, so it sits comfortably next to the violet
// sidebar accent instead of clashing with it.
const RISK_TIERS = ['critical', 'high', 'medium', 'low'];
const RISK_LABELS = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low' };
const RISK_COLORS = { critical: '#a855f7', high: '#ec4899', medium: '#f4b740', low: '#34d399' };

function riskBucket(score) {
  if (score >= 70) return 'critical';
  if (score >= 40) return 'high';
  if (score >= 20) return 'medium';
  return 'low';
}

function buildDailyCounts(detections, days = 14) {
  const counts = new Array(days).fill(0);
  const now = new Date();
  const startOfToday = new Date(now.getFullYear(), now.getMonth(), now.getDate());
  for (const d of detections) {
    const day = new Date(d.detected_at);
    const dayStart = new Date(day.getFullYear(), day.getMonth(), day.getDate());
    const diffDays = Math.round((startOfToday - dayStart) / 86400000);
    const idx = days - 1 - diffDays;
    if (idx >= 0 && idx < days) counts[idx] += 1;
  }
  return counts;
}

function RingStat({ value, total, centerLabel }) {
  const radius = 50;
  const circumference = 2 * Math.PI * radius;
  const pct = total > 0 ? value / total : 0;
  const dash = Math.max(0, Math.min(1, pct)) * circumference;

  return (
    <div className="relative h-32 w-32 shrink-0">
      <svg viewBox="0 0 120 120" width="128" height="128" className="-rotate-90">
        <circle cx="60" cy="60" r={radius} fill="none" stroke="var(--color-surface-3)" strokeWidth="13" />
        {value > 0 && (
          <circle
            cx="60"
            cy="60"
            r={radius}
            fill="none"
            stroke="#f87171"
            strokeWidth="13"
            strokeLinecap="round"
            strokeDasharray={`${dash} ${circumference - dash}`}
          />
        )}
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="text-2xl font-semibold text-ink">{value}</span>
        <span className="text-[10px] text-ink-faint">{centerLabel}</span>
      </div>
    </div>
  );
}

function TrendSparkline({ counts }) {
  const w = 320;
  const h = 72;
  const pad = 4;
  const max = Math.max(1, ...counts);
  const stepX = (w - pad * 2) / Math.max(1, counts.length - 1);

  const points = counts.map((c, i) => [pad + i * stepX, h - pad - (c / max) * (h - pad * 2)]);
  const linePath = points.map((p, i) => `${i === 0 ? 'M' : 'L'}${p[0].toFixed(1)},${p[1].toFixed(1)}`).join(' ');
  const areaPath = `${linePath} L${points[points.length - 1][0].toFixed(1)},${h - pad} L${points[0][0].toFixed(1)},${h - pad} Z`;

  return (
    <svg viewBox={`0 0 ${w} ${h}`} className="w-full" preserveAspectRatio="none">
      <path d={areaPath} fill="var(--color-accent)" fillOpacity="0.15" />
      <path d={linePath} fill="none" stroke="var(--color-accent)" strokeWidth="2" />
    </svg>
  );
}

function SeverityDonut({ counts, total }) {
  const radius = 44;
  const circumference = 2 * Math.PI * radius;
  let cumulative = 0;

  return (
    <div className="flex items-center gap-5">
      <div className="relative h-28 w-28 shrink-0">
        <svg viewBox="0 0 120 120" width="112" height="112" className="-rotate-90">
          <circle cx="60" cy="60" r={radius} fill="none" stroke="var(--color-surface-3)" strokeWidth="14" />
          {total > 0 &&
            RISK_TIERS.map((tier) => {
              const count = counts[tier] || 0;
              if (!count) return null;
              const dash = (count / total) * circumference;
              const offset = cumulative;
              cumulative += dash;
              return (
                <circle
                  key={tier}
                  cx="60"
                  cy="60"
                  r={radius}
                  fill="none"
                  stroke={RISK_COLORS[tier]}
                  strokeWidth="14"
                  strokeDasharray={`${dash} ${circumference - dash}`}
                  strokeDashoffset={-offset}
                />
              );
            })}
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className="text-xl font-semibold text-ink">{total}</span>
          <span className="text-[10px] text-ink-faint">total</span>
        </div>
      </div>
      <ul className="min-w-0 flex-1 space-y-1.5 text-sm">
        {RISK_TIERS.map((tier) => (
          <li key={tier} className="flex items-center justify-between gap-3">
            <span className="flex items-center gap-2 text-ink-muted">
              <span className="h-2.5 w-2.5 rounded-full" style={{ background: RISK_COLORS[tier] }} />
              {RISK_LABELS[tier]}
            </span>
            <span className="text-ink-faint">{counts[tier] || 0}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

// One distinct tone per detection type, cycling through the same
// jewel-tone family as the severity donut (violet/pink/gold/emerald) plus
// two extras (cyan, blue) so all six known types stay visually distinct.
const TYPE_COLORS = [
  '#8b5cf6', '#22d3ee', '#34d399', '#f4b740', '#ec4899', '#60a5fa', '#fb7185', '#a3e635', '#fbbf24',
];

function TypeBreakdownBars({ counts, max }) {
  const entries = Object.entries(TYPE_LABELS);
  return (
    <ul className="space-y-2.5">
      {entries.map(([type, label], i) => (
        <li key={type} className="flex items-center gap-3 text-sm">
          <span className="w-28 shrink-0 truncate text-ink-muted">{label}</span>
          <div className="h-2 flex-1 rounded-full bg-surface-3">
            <div
              className="h-2 rounded-full"
              style={{
                width: `${max > 0 ? ((counts[type] || 0) / max) * 100 : 0}%`,
                background: TYPE_COLORS[i % TYPE_COLORS.length],
              }}
            />
          </div>
          <span className="w-6 shrink-0 text-right text-ink-faint">{counts[type] || 0}</span>

        </li>
      ))}
    </ul>
  );
}

// Same treatment as DetectionsPage's TypeCell -- phishing_url and
// phishing_email are externally-facing threats, not data-exfiltration
// signals like the PII types around them, so they get a distinct badge
// instead of plain text here too. Kept as its own small component
// (rather than importing DetectionsPage's) since the two pages'
// surrounding markup differs enough that sharing one JSX shape isn't
// worth a cross-file dependency.
function TypeLabel({ type }) {
  const label = TYPE_LABELS[type] || type;
  if (type !== 'phishing_url' && type !== 'phishing_email') {
    return <>{label}</>;
  }
  return (
    <span className="inline-flex items-center gap-1.5 rounded-full bg-rose-500/15 px-2 py-0.5 text-xs font-semibold text-rose-300">
      <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-rose-400" />
      {label}
    </span>
  );
}

function AlertList({ items, emptyMessage, showSourceBadge }) {
  if (items.length === 0) {
    return <p className="text-sm text-ink-faint">{emptyMessage}</p>;
  }

  return (
    <ul className="divide-y divide-line">
      {items.map((d) => (
        <li key={d.id} className="flex items-center justify-between gap-3 py-2 text-sm">
          <span className="min-w-0 text-ink">
            <TypeLabel type={d.detection_type} />
            <span className="ml-2 font-mono text-xs text-ink-faint">{d.masked_value}</span>
            {d.occurrence_count > 1 && (
              <span
                className="ml-2 rounded-full bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-amber-300"
                title={`Seen ${d.occurrence_count} times -- merged into one alert`}
              >
                ×{d.occurrence_count}
              </span>
            )}
            {showSourceBadge && d.context?.source && (
              <span
                className={`ml-2 rounded-full px-2 py-0.5 text-[10px] font-medium uppercase tracking-wide ${
                  isBlockedPasteSource(d)
                    ? 'bg-emerald-500/15 text-emerald-300'
                    : 'bg-surface-0 text-ink-muted'
                }`}
              >
                {CLIPBOARD_SOURCE_LABELS[d.context.source] || d.context.source}
              </span>
            )}
          </span>
          <span className="shrink-0 text-xs text-ink-faint">
            {new Date(d.detected_at).toLocaleString()}
          </span>
        </li>
      ))}
    </ul>
  );
}

export default function Dashboard() {
  const { endpoints, loading: endpointsLoading, error: endpointsError } = useEndpoints();
  const { detections, loading: detectionsLoading, error: detectionsError } = useDetections();

  const stats = useMemo(() => {
    const total = endpoints.length;
    const online = endpoints.filter((e) => e.status === 'online').length;
    return { total, online, offline: total - online };
  }, [endpoints]);

  const { screenDetections, clipboardDetections } = useMemo(() => {
    return {
      screenDetections: detections.filter(isScreenSource),
      clipboardDetections: detections.filter(isClipboardSource),
    };
  }, [detections]);

  const openDetectionsCount = useMemo(
    () => detections.filter((d) => d.status === 'open').length,
    [detections]
  );

  const dailyCounts = useMemo(() => buildDailyCounts(detections), [detections]);

  const riskCounts = useMemo(() => {
    const counts = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const d of detections) counts[riskBucket(d.risk_score)] += 1;
    return counts;
  }, [detections]);

  const typeCounts = useMemo(() => {
    const counts = {};
    for (const d of detections) counts[d.detection_type] = (counts[d.detection_type] || 0) + 1;
    return counts;
  }, [detections]);

  // Real count now that block_sensitive_clipboard enforcement exists --
  // covers both text and file pastes suppressed by PasteWatcher, since
  // that's one enforcement mechanism either way (see PasteWatcher.cs).
  // Separate from openDetectionsCount: a blocked paste is a *stopped*
  // event (worth "good" tone), not an open item needing triage.
  const blockedClipboardTransfersCount = useMemo(
    () => detections.filter((d) => d.context?.source === 'clipboard_blocked_paste').length,
    [detections]
  );

  // Real count, same "backed by an actual field" reasoning as
  // blockedClipboardTransfersCount above -- open phishing_url alerts
  // specifically, since this is a distinct threat category worth
  // surfacing on its own rather than only inside the by-type breakdown
  // further down the page.
  const openPhishingUrlCount = useMemo(
    () => detections.filter((d) => d.detection_type === 'phishing_url' && d.status === 'open').length,
    [detections]
  );

  // Same reasoning, separate tile from the URL count above -- email
  // phishing goes through a different extraction path (OCR-based, see
  // EmailContentExtractor.cs) and is worth tracking on its own so it's
  // clear at a glance whether that path is actually catching anything.
  const openPhishingEmailCount = useMemo(
    () => detections.filter((d) => d.detection_type === 'phishing_email' && d.status === 'open').length,
    [detections]
  );

  const maxTypeCount = Math.max(1, ...Object.values(typeCounts));

  const recentScreenDetections = screenDetections.slice(0, 5);
  const recentClipboardDetections = clipboardDetections.slice(0, 5);

  const loading = endpointsLoading || detectionsLoading;
  const error = endpointsError || detectionsError;

  if (loading) {
    return <p className="p-6 text-ink-muted">Loading dashboard...</p>;
  }
  if (error) {
    return <p className="p-6 text-red-400">Failed to load dashboard: {error}</p>;
  }

  return (
    <div className="space-y-6">
      <div className="rounded-lg border border-line bg-surface-2 p-6">
        <div className="mb-4 flex items-center justify-between">
          <h2 className="text-xs font-semibold uppercase tracking-wide text-ink-muted">
            Sensitive data detected -- last 14 days
          </h2>
          <span className="text-xs text-ink-faint">{detections.length} total since first detection</span>
        </div>
        <div className="flex flex-col items-center gap-6 sm:flex-row">
          <RingStat value={openDetectionsCount} total={detections.length} centerLabel="still open" />
          <div className="min-w-0 flex-1">
            <TrendSparkline counts={dailyCounts} />
          </div>
        </div>
      </div>

      <div className="grid grid-cols-2 gap-4 sm:grid-cols-3 lg:grid-cols-4">
        <StatTile label="Total endpoints" value={stats.total} />
        <StatTile label="Online" value={stats.online} tone="good" />
        <StatTile label="Offline" value={stats.offline} tone={stats.offline > 0 ? 'critical' : 'neutral'} />
        <StatTile
          label="Sensitive data detected"
          value={openDetectionsCount}
          tone={openDetectionsCount > 0 ? 'critical' : 'neutral'}
        />
        <StatTile
          label="Phishing URLs flagged"
          value={openPhishingUrlCount}
          tone={openPhishingUrlCount > 0 ? 'critical' : 'neutral'}
        />
        <StatTile
          label="Phishing emails flagged"
          value={openPhishingEmailCount}
          tone={openPhishingEmailCount > 0 ? 'critical' : 'neutral'}
        />
        <StatTile label="Risk score" value="—" note={NOT_YET_AVAILABLE} />
        <StatTile label="Policy violations" value="—" note={NOT_YET_AVAILABLE} />
        <StatTile label="Blocked USB attempts" value="—" note={NOT_YET_AVAILABLE} />
        <StatTile
          label="Blocked clipboard transfers"
          value={blockedClipboardTransfersCount}
          tone={blockedClipboardTransfersCount > 0 ? 'good' : 'neutral'}
        />
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="rounded-lg border border-line bg-surface-2 p-6">
          <h2 className="mb-4 text-xs font-semibold uppercase tracking-wide text-ink-muted">
            Detections by type
          </h2>
          <TypeBreakdownBars counts={typeCounts} max={maxTypeCount} />
        </div>
        <div className="rounded-lg border border-line bg-surface-2 p-6">
          <h2 className="mb-4 text-xs font-semibold uppercase tracking-wide text-ink-muted">
            Detections by risk
          </h2>
          <SeverityDonut counts={riskCounts} total={detections.length} />
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="rounded-lg border border-line bg-surface-2 p-6">
          <div className="mb-2 flex items-center justify-between">
            <h2 className="text-xs font-semibold uppercase tracking-wide text-ink-muted">
              Screen monitoring (OCR)
            </h2>
            <span className="rounded-full bg-surface-0 px-2 py-0.5 text-xs font-medium text-ink-muted">
              {screenDetections.length}
            </span>
          </div>
          <AlertList
            items={recentScreenDetections}
            emptyMessage="No alerts yet. They appear here once the agent's OCR pass flags PII on-screen."
          />
        </div>

        <div className="rounded-lg border border-line bg-surface-2 p-6">
          <div className="mb-2 flex items-center justify-between">
            <h2 className="text-xs font-semibold uppercase tracking-wide text-ink-muted">
              Clipboard monitoring
            </h2>
            <span className="rounded-full bg-surface-0 px-2 py-0.5 text-xs font-medium text-ink-muted">
              {clipboardDetections.length}
            </span>
          </div>
          <AlertList
            items={recentClipboardDetections}
            emptyMessage="No alerts yet. They appear here once the agent flags a sensitive copy or paste."
            showSourceBadge
          />
        </div>
      </div>
    </div>
  );
}