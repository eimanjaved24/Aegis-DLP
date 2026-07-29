import { Fragment, useMemo, useState } from 'react';
import { useDetections } from '../hooks/useDetections';
import { useEndpoints } from '../hooks/useEndpoints';
import { useAuth } from '../hooks/useAuth';
import { updateDetectionStatus } from '../lib/api';
import PageHeader from './PageHeader';

const CAN_TRIAGE_ROLES = new Set(['admin', 'super_admin']);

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

const STATUS_LABELS = {
  open: 'Open',
  acknowledged: 'Acknowledged',
  resolved: 'Resolved',
  false_positive: 'False positive',
};

const STATUS_CLASSES = {
  open: 'bg-red-500/15 text-red-400',
  acknowledged: 'bg-amber-500/15 text-amber-400',
  resolved: 'bg-green-500/15 text-green-400',
  false_positive: 'bg-surface-0 text-ink-muted',
};

const STATUS_FILTERS = ['all', 'open', 'acknowledged', 'resolved', 'false_positive'];

// Which pipeline produced a detection. Screen-sourced rows predate the
// `context` column and still don't send one (see
// 0008_clipboard_detections.sql), so a missing/'screen' source means OCR,
// not "unknown".
const SOURCE_FILTERS = ['all', 'screen', 'clipboard'];
const SOURCE_LABELS = { all: 'All sources', screen: 'Screen (OCR)', clipboard: 'Clipboard' };

const CLIPBOARD_SOURCE_LABELS = {
  clipboard_text: 'Copied text',
  clipboard_file: 'Copied file',
  clipboard_paste: 'Pasted',
  clipboard_blocked_paste: 'Blocked paste',
};

function sourceBucket(d) {
  const source = d.context?.source;
  return !source || source === 'screen' ? 'screen' : 'clipboard';
}

function sourceDisplay(d) {
  const source = d.context?.source;
  if (!source || source === 'screen') return 'Screen (OCR)';
  return CLIPBOARD_SOURCE_LABELS[source] || source;
}

// clipboard_blocked_paste is the opposite outcome from clipboard_paste --
// the paste never actually happened -- so it gets its own color rather
// than reading as just another leak alongside the ones that got through.
function isBlockedPasteSource(d) {
  return d.context?.source === 'clipboard_blocked_paste';
}

function riskTone(riskScore) {
  if (riskScore >= 70) return 'text-red-400';
  if (riskScore >= 40) return 'text-amber-400';
  return 'text-ink-muted';
}

// "Why was this flagged" -- surfaces the same structural signals
// PiiDetector.BuildMatch used to reach its confidence number (see
// 0011_detection_explainability.sql), instead of the risk score being an
// unexplained black box. Older rows (reported before this milestone, or
// clipboard paste-correlation re-reports) simply have nulls here.
function ScoreSourceBadge({ detection: d }) {
  if (!d.score_source) {
    return <span className="text-xs text-ink-faint">Not available</span>;
  }
  const isMl = d.score_source === 'ml';
  const isAggregate = d.score_source === 'aggregate_heuristic';
  const label = isMl
    ? `ML classifier${d.ml_probability != null ? ` · ${Math.round(d.ml_probability * 100)}%` : ''}`
    : isAggregate
      ? 'Aggregate pattern'
      : 'Rule-based fallback';
  const title = isMl
    ? 'Scored by the trained ML.NET classifier (tools/PiiClassifierTrainer)'
    : isAggregate
      ? 'Not scored per-value -- this alert fires on the count of other matches in the same scan (see bulk_pii_export)'
      : 'No trained model deployed on this endpoint -- scored with the fixed fallback confidence';
  return (
    <span
      className={`rounded-full px-2.5 py-1 text-xs font-medium ${
        isMl ? 'bg-sky-500/15 text-sky-300' : isAggregate ? 'bg-violet-500/15 text-violet-300' : 'bg-surface-0 text-ink-muted'
      }`}
      title={title}
    >
      {label}
    </span>
  );
}

function ExplainabilityPanel({ detection: d }) {
  const hasAnySignal =
    d.score_source != null ||
    d.has_checksum != null ||
    d.positive_keyword_hits != null ||
    d.negative_keyword_hits != null;

  if (!hasAnySignal) {
    return (
      <p className="text-xs text-ink-faint">
        No explainability data for this alert (reported before this feature, or a paste-correlation re-report of an
        already-flagged clipboard item).
      </p>
    );
  }

  return (
    <dl className="grid grid-cols-2 gap-x-6 gap-y-2 text-xs sm:grid-cols-4">
      <div>
        <dt className="text-ink-faint">Scoring method</dt>
        <dd className="mt-0.5"><ScoreSourceBadge detection={d} /></dd>
      </div>
      <div>
        <dt className="text-ink-faint">Checksum</dt>
        <dd className="mt-0.5 text-ink">
          {d.has_checksum == null
            ? 'N/A for this type'
            : d.has_checksum
              ? d.checksum_valid
                ? 'Valid (Luhn/mod-97 passed)'
                : 'Invalid'
              : 'No checksum exists for this type'}
        </dd>
      </div>
      <div>
        <dt className="text-ink-faint">Supporting keywords nearby</dt>
        <dd className="mt-0.5 text-ink">{d.positive_keyword_hits ?? '—'}</dd>
      </div>
      <div>
        <dt className="text-ink-faint">Suppressive keywords nearby</dt>
        <dd className="mt-0.5 text-ink">{d.negative_keyword_hits ?? '—'}</dd>
      </div>
    </dl>
  );
}

// phishing_url and phishing_email get their own badge treatment in the
// Type column rather than the plain text every PII type uses -- both are
// categorically different (externally-facing threats, not sensitive data
// the endpoint is leaking), so they should read as visually distinct at a
// glance rather than blending into the PII-type list above/below them.
function TypeCell({ type }) {
  const label = TYPE_LABELS[type] || type;
  if (type !== 'phishing_url' && type !== 'phishing_email') {
    return <span className="font-medium text-ink">{label}</span>;
  }
  return (
    <span
      className="inline-flex items-center gap-1.5 rounded-full bg-rose-500/15 px-2.5 py-1 text-xs font-semibold text-rose-300"
      title="Externally-facing threat, scored by phishing-service's ML model -- not a data-exfiltration alert like the PII types"
    >
      <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-rose-400" />
      {label}
    </span>
  );
}

export default function DetectionsPage() {
  const { detections, loading, error } = useDetections();
  const { endpoints } = useEndpoints();
  const { role } = useAuth();
  const canTriage = CAN_TRIAGE_ROLES.has(role);

  const [statusFilter, setStatusFilter] = useState('open');
  const [sourceFilter, setSourceFilter] = useState('all');
  const [actionError, setActionError] = useState(null);
  const [updatingId, setUpdatingId] = useState(null);
  const [expandedId, setExpandedId] = useState(null);

  const endpointById = useMemo(() => {
    const map = new Map();
    for (const e of endpoints) map.set(e.id, e.display_name || e.hostname);
    return map;
  }, [endpoints]);

  const filtered = useMemo(() => {
    return detections
      .filter((d) => statusFilter === 'all' || d.status === statusFilter)
      .filter((d) => sourceFilter === 'all' || sourceBucket(d) === sourceFilter);
  }, [detections, statusFilter, sourceFilter]);

  async function handleStatusChange(detection, status) {
    setActionError(null);
    setUpdatingId(detection.id);
    try {
      await updateDetectionStatus(detection.id, status);
    } catch (err) {
      setActionError(err.message);
    } finally {
      setUpdatingId(null);
    }
  }

  if (loading) {
    return <p className="p-6 text-ink-muted">Loading alerts...</p>;
  }
  if (error) {
    return <p className="p-6 text-red-400">Failed to load alerts: {error}</p>;
  }

  return (
    <div className="space-y-3">
      <PageHeader
        title="Alerts"
        description="PII and phishing URLs flagged by the OCR screen pipeline and the clipboard pipeline. See README for detection types covered."
        action={
          <>
            <div className="flex gap-1 rounded-md border border-line bg-surface-2 p-1">
              {SOURCE_FILTERS.map((s) => (
                <button
                  key={s}
                  type="button"
                  onClick={() => setSourceFilter(s)}
                  className={`rounded px-2.5 py-1 text-xs font-medium ${
                    sourceFilter === s ? 'bg-accent text-white' : 'text-ink-muted hover:bg-surface-0'
                  }`}
                >
                  {SOURCE_LABELS[s]}
                </button>
              ))}
            </div>
            <div className="flex gap-1 rounded-md border border-line bg-surface-2 p-1">
              {STATUS_FILTERS.map((s) => (
                <button
                  key={s}
                  type="button"
                  onClick={() => setStatusFilter(s)}
                  className={`rounded px-2.5 py-1 text-xs font-medium capitalize ${
                    statusFilter === s ? 'bg-accent text-white' : 'text-ink-muted hover:bg-surface-0'
                  }`}
                >
                  {s === 'all' ? 'All statuses' : STATUS_LABELS[s]}
                </button>
              ))}
            </div>
          </>
        }
      />

      {actionError && <p className="text-sm text-red-400">{actionError}</p>}

      <div className="overflow-x-auto rounded-lg border border-line">
        <table className="min-w-full divide-y divide-line text-sm">
          <thead className="bg-surface-1">
            <tr>
              <Th>Type</Th>
              <Th>Source</Th>
              <Th>Endpoint</Th>
              <Th>Masked value</Th>
              <Th>Risk</Th>
              <Th>Why flagged</Th>
              <Th>Detected</Th>
              <Th>Status</Th>
              {canTriage && <Th>Actions</Th>}
            </tr>
          </thead>
          <tbody className="divide-y divide-line bg-surface-2">
            {filtered.length === 0 && (
              <tr>
                <td colSpan={canTriage ? 9 : 8} className="px-4 py-6 text-center text-ink-faint">
                  {statusFilter === 'all' && sourceFilter === 'all'
                    ? 'No alerts yet. They appear here once the agent flags something on-screen or on the clipboard.'
                    : 'No alerts match the current filters.'}
                </td>
              </tr>
            )}
            {filtered.map((d) => {
              const isExpanded = expandedId === d.id;
              return (
                <Fragment key={d.id}>
                  <tr className="hover:bg-surface-1">
                    <td className="whitespace-nowrap px-4 py-3">
                      <TypeCell type={d.detection_type} />
                    </td>
                    <td className="whitespace-nowrap px-4 py-3">
                      <span
                        className={`rounded-full px-2.5 py-1 text-xs font-medium ${
                          isBlockedPasteSource(d)
                            ? 'bg-emerald-500/15 text-emerald-300'
                            : sourceBucket(d) === 'screen'
                              ? 'bg-violet-500/15 text-violet-300'
                              : 'bg-teal-500/15 text-teal-300'
                        }`}
                      >
                        {sourceDisplay(d)}
                      </span>
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 text-ink-muted">
                      {endpointById.get(d.endpoint_id) || 'Unknown endpoint'}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-xs text-ink-muted">
                      {d.masked_value}
                    </td>
                    <td className={`whitespace-nowrap px-4 py-3 font-semibold ${riskTone(d.risk_score)}`}>
                      {d.risk_score}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3">
                      <button
                        type="button"
                        onClick={() => setExpandedId(isExpanded ? null : d.id)}
                        className="flex items-center gap-1.5 hover:opacity-80"
                      >
                        <ScoreSourceBadge detection={d} />
                        <span className="text-ink-faint">{isExpanded ? '▲' : '▼'}</span>
                      </button>
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 text-ink-muted">
                      {new Date(d.detected_at).toLocaleString()}
                      {d.occurrence_count > 1 && (
                        <div className="mt-0.5 flex items-center gap-1.5 text-xs">
                          <span
                            className="rounded-full bg-amber-500/15 px-1.5 py-0.5 font-semibold text-amber-300"
                            title={`Seen ${d.occurrence_count} times -- merged into one alert instead of ${d.occurrence_count} duplicate rows`}
                          >
                            ×{d.occurrence_count}
                          </span>
                          <span className="text-ink-faint">
                            last seen {new Date(d.last_seen_at).toLocaleString()}
                          </span>
                        </div>
                      )}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3">
                      <span className={`rounded-full px-2.5 py-1 text-xs font-medium ${STATUS_CLASSES[d.status]}`}>
                        {STATUS_LABELS[d.status]}
                      </span>
                    </td>
                    {canTriage && (
                      <td className="whitespace-nowrap px-4 py-3">
                        <select
                          value={d.status}
                          disabled={updatingId === d.id}
                          onChange={(e) => handleStatusChange(d, e.target.value)}
                          className="rounded-md border border-line px-2 py-1 text-xs text-ink disabled:opacity-50"
                        >
                          {STATUS_FILTERS.filter((s) => s !== 'all').map((s) => (
                            <option key={s} value={s}>
                              {STATUS_LABELS[s]}
                            </option>
                          ))}
                        </select>
                      </td>
                    )}
                  </tr>
                  {isExpanded && (
                    <tr className="bg-surface-1">
                      <td colSpan={canTriage ? 9 : 8} className="px-4 py-3">
                        <ExplainabilityPanel detection={d} />
                      </td>
                    </tr>
                  )}
                </Fragment>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function Th({ children }) {
  return (
    <th className="px-4 py-3 text-left text-xs font-semibold uppercase tracking-wide text-ink-muted">
      {children}
    </th>
  );
}