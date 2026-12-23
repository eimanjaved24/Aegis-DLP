import { useState } from 'react';
import Modal from './Modal';
import IncidentExplanation from './IncidentExplanation';
import { updateIncident } from '../lib/api';
import { SOURCE_LABELS, STATUS_LABELS, ACTION_LABELS } from './incidentLabels';

// Detail view + triage form for a single incident (PATCH /api/incidents/:id,
// admin+). Shows the full record and lets the admin move the incident
// through the status lifecycle and attach a resolution note. resolved_by is
// stamped server-side from the acting user when the status moves to a
// terminal value (see routes/incidents.js) -- it can't be set from here.
export default function IncidentDetailModal({ incident, onClose, onSaved }) {
  const [status, setStatus] = useState(incident.status);
  const [resolutionNote, setResolutionNote] = useState(incident.resolution_note || '');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState(null);

  const endpointName = incident.endpoints?.display_name || incident.endpoints?.hostname || 'Unknown endpoint';

  async function handleSubmit(e) {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      const updates = { status };
      if (resolutionNote !== incident.resolution_note) {
        updates.resolution_note = resolutionNote;
      }
      await updateIncident(incident.id, updates);
      onSaved();
      onClose();
    } catch (err) {
      setError(err.message);
      setSubmitting(false);
    }
  }

  return (
    <Modal title="Incident details" onClose={onClose}>
      <div className="space-y-4">
        <div className="space-y-1 text-sm">
          <Row label="Endpoint" value={endpointName} />
          <Row label="Source" value={SOURCE_LABELS[incident.source] || incident.source} />
          <Row label="Action" value={ACTION_LABELS[incident.action_taken] || incident.action_taken} />
          <Row label="Reported" value={new Date(incident.created_at).toLocaleString()} />
          <Row label="Last updated" value={new Date(incident.updated_at).toLocaleString()} />
          {incident.file_path && <Row label="File" value={incident.file_path} mono />}
          {incident.resolver?.email && <Row label="Resolved by" value={incident.resolver.email} />}
        </div>

        <div>
          <p className="text-xs font-semibold uppercase tracking-wide text-slate-500">Summary</p>
          <p className="mt-1 text-sm text-slate-700">{incident.summary}</p>
        </div>

        <IncidentExplanation incidentId={incident.id} />

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label className="mb-1 block text-sm font-medium text-slate-700">Status</label>
            <select
              value={status}
              onChange={(e) => setStatus(e.target.value)}
              className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
            >
              {Object.entries(STATUS_LABELS).map(([value, label]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
            </select>
            <p className="mt-1 text-xs text-slate-400">
              Moving to Resolved or False positive records you as the resolver.
            </p>
          </div>
          <div>
            <label className="mb-1 block text-sm font-medium text-slate-700">Resolution note</label>
            <textarea
              value={resolutionNote}
              onChange={(e) => setResolutionNote(e.target.value)}
              rows={3}
              placeholder="What was found, and how it was closed out..."
              className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
            />
          </div>
          {error && <p className="text-sm text-red-600">{error}</p>}
          <button
            type="submit"
            disabled={submitting}
            className="w-full rounded-md bg-slate-900 px-3 py-2 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-50"
          >
            {submitting ? 'Saving...' : 'Save changes'}
          </button>
        </form>
      </div>
    </Modal>
  );
}

function Row({ label, value, mono }) {
  return (
    <div className="flex items-start justify-between gap-3">
      <span className="shrink-0 text-slate-500">{label}</span>
      <span
        className={`min-w-0 text-right text-slate-900 ${mono ? 'break-all font-mono text-xs' : ''}`}
      >
        {value}
      </span>
    </div>
  );
}
