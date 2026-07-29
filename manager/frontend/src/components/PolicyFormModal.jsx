import { useState } from 'react';
import Modal from './Modal';
import { useEndpoints } from '../hooks/useEndpoints';
import { useGroups } from '../hooks/useGroups';
import { createPolicy, updatePolicy } from '../lib/api';

const POLICY_TYPES = [
  { value: 'block_usb_storage', label: 'Block USB storage' },
  { value: 'block_sensitive_clipboard', label: 'Block sensitive clipboard/file transfers' },
  { value: 'warn_on_phishing', label: 'Warn user on flagged phishing email/link' },
];

export default function PolicyFormModal({ policy, onClose, onSaved }) {
  const { endpoints } = useEndpoints();
  const { groups } = useGroups();
  const isEdit = Boolean(policy);

  const [name, setName] = useState(policy?.name || '');
  const [type, setType] = useState(policy?.type || POLICY_TYPES[0].value);
  const [enabled, setEnabled] = useState(policy ? policy.enabled : true);
  const [targetType, setTargetType] = useState(policy?.target_type || 'all');
  const [targetId, setTargetId] = useState(policy?.target_type === 'all' ? '' : policy?.target_id || '');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState(null);

  async function handleSubmit(e) {
    e.preventDefault();
    if (targetType !== 'all' && !targetId) {
      setError(`Select a ${targetType === 'device' ? 'endpoint' : 'group'} to target.`);
      return;
    }
    setSubmitting(true);
    setError(null);

    const payload = {
      name: name.trim(),
      type,
      enabled,
      target_type: targetType,
      target_id: targetType === 'all' ? null : targetId,
    };

    try {
      if (isEdit) {
        await updatePolicy(policy.id, payload);
      } else {
        await createPolicy(payload);
      }
      onSaved();
      onClose();
    } catch (err) {
      setError(err.message);
      setSubmitting(false);
    }
  }

  return (
    <Modal title={isEdit ? 'Edit policy' : 'New policy'} onClose={onClose}>
      <form onSubmit={handleSubmit} className="space-y-4">
        <div>
          <label className="mb-1 block text-sm font-medium text-ink">Name</label>
          <input
            autoFocus
            required
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="e.g. Block USB on Finance laptops"
            className="w-full rounded-md border border-line-strong px-3 py-2 text-sm"
          />
        </div>

        <div>
          <label className="mb-1 block text-sm font-medium text-ink">Type</label>
          <select
            value={type}
            onChange={(e) => setType(e.target.value)}
            className="w-full rounded-md border border-line-strong px-3 py-2 text-sm"
          >
            {POLICY_TYPES.map((t) => (
              <option key={t.value} value={t.value}>
                {t.label}
              </option>
            ))}
          </select>
        </div>

        <label className="flex items-center gap-2 text-sm text-ink">
          <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
          Enabled
        </label>

        <div>
          <span className="mb-1 block text-sm font-medium text-ink">Target</span>
          <div className="space-y-2">
            <label className="flex items-center gap-2 text-sm text-ink">
              <input
                type="radio"
                name="targetType"
                checked={targetType === 'all'}
                onChange={() => {
                  setTargetType('all');
                  setTargetId('');
                }}
              />
              All endpoints
            </label>
            <label className="flex items-center gap-2 text-sm text-ink">
              <input
                type="radio"
                name="targetType"
                checked={targetType === 'device'}
                onChange={() => {
                  setTargetType('device');
                  setTargetId('');
                }}
              />
              Specific endpoint
            </label>
            {targetType === 'device' && (
              <select
                required
                value={targetId}
                onChange={(e) => setTargetId(e.target.value)}
                className="ml-6 w-[calc(100%-1.5rem)] rounded-md border border-line-strong px-3 py-2 text-sm"
              >
                <option value="" disabled>
                  Select an endpoint...
                </option>
                {endpoints.map((ep) => (
                  <option key={ep.id} value={ep.id}>
                    {ep.display_name || ep.hostname}
                  </option>
                ))}
              </select>
            )}
            <label className="flex items-center gap-2 text-sm text-ink">
              <input
                type="radio"
                name="targetType"
                checked={targetType === 'group'}
                onChange={() => {
                  setTargetType('group');
                  setTargetId('');
                }}
              />
              Group
            </label>
            {targetType === 'group' && (
              <select
                required
                value={targetId}
                onChange={(e) => setTargetId(e.target.value)}
                className="ml-6 w-[calc(100%-1.5rem)] rounded-md border border-line-strong px-3 py-2 text-sm"
              >
                <option value="" disabled>
                  Select a group...
                </option>
                {groups.map((g) => (
                  <option key={g.id} value={g.id}>
                    {g.name}
                  </option>
                ))}
              </select>
            )}
          </div>
        </div>

        {error && <p className="text-sm text-red-400">{error}</p>}
        <button
          type="submit"
          disabled={submitting}
          className="w-full rounded-md bg-accent px-3 py-2 text-sm font-medium text-white hover:bg-accent-hover disabled:opacity-50"
        >
          {submitting ? 'Saving...' : isEdit ? 'Save changes' : 'Create policy'}
        </button>
      </form>
    </Modal>
  );
}