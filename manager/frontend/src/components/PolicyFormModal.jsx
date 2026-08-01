import { useState } from 'react';
import Modal from './Modal';
import { useEndpoints } from '../hooks/useEndpoints';
import { useGroups } from '../hooks/useGroups';
import { createPolicy, updatePolicy } from '../lib/api';

const POLICY_TYPES = [
  { value: 'block_usb_storage', label: 'Block USB storage' },
  { value: 'block_file_copy', label: 'Block file copy (USB, by extension)' },
  { value: 'block_sensitive_clipboard', label: 'Block sensitive clipboard/file transfers' },
  { value: 'monitor_clipboard', label: 'Monitor clipboard (audit only, no blocking)' },
];

// "*.pdf", ".PDF", "pdf" all normalize to "pdf" for display -- Express
// re-normalizes on submit regardless (see routes/policies.js), this is
// just so the chip list looks consistent as you type.
function normalizeExtensionInput(value) {
  return value.trim().toLowerCase().replace(/^\*?\.*/, '');
}

export default function PolicyFormModal({ policy, onClose, onSaved }) {
  const { endpoints } = useEndpoints();
  const { groups } = useGroups();
  const isEdit = Boolean(policy);

  const [name, setName] = useState(policy?.name || '');
  const [type, setType] = useState(policy?.type || POLICY_TYPES[0].value);
  const [enabled, setEnabled] = useState(policy ? policy.enabled : true);
  const [targetType, setTargetType] = useState(policy?.target_type || 'all');
  const [targetId, setTargetId] = useState(policy?.target_type === 'all' ? '' : policy?.target_id || '');
  const [extensions, setExtensions] = useState(policy?.extensions || []);
  const [extensionInput, setExtensionInput] = useState('');
  const [excludedGroupId, setExcludedGroupId] = useState(policy?.excluded_group_id || '');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState(null);

  function addExtensionChip() {
    const cleaned = normalizeExtensionInput(extensionInput);
    if (cleaned && !extensions.includes(cleaned)) {
      setExtensions((current) => [...current, cleaned]);
    }
    setExtensionInput('');
  }

  function handleExtensionInputKeyDown(e) {
    if (e.key === 'Enter' || e.key === ',') {
      e.preventDefault();
      addExtensionChip();
    } else if (e.key === 'Backspace' && !extensionInput && extensions.length > 0) {
      setExtensions((current) => current.slice(0, -1));
    }
  }

  function removeExtension(ext) {
    setExtensions((current) => current.filter((e) => e !== ext));
  }

  async function handleSubmit(e) {
    e.preventDefault();
    if (targetType !== 'all' && !targetId) {
      setError(`Select a ${targetType === 'device' ? 'endpoint' : 'group'} to target.`);
      return;
    }
    if (type === 'block_file_copy' && extensions.length === 0) {
      setError('Add at least one file extension to block.');
      return;
    }
    if (excludedGroupId && targetType === 'group' && excludedGroupId === targetId) {
      setError('The excluded group cannot be the same group this policy targets.');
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
      extensions: type === 'block_file_copy' ? extensions : null,
      excluded_group_id: excludedGroupId || null,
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
          <label className="mb-1 block text-sm font-medium text-slate-700">Name</label>
          <input
            autoFocus
            required
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="e.g. Block USB on Finance laptops"
            className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
          />
        </div>

        <div>
          <label className="mb-1 block text-sm font-medium text-slate-700">Type</label>
          <select
            value={type}
            onChange={(e) => setType(e.target.value)}
            className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
          >
            {POLICY_TYPES.map((t) => (
              <option key={t.value} value={t.value}>
                {t.label}
              </option>
            ))}
          </select>
        </div>

        {type === 'block_file_copy' && (
          <div>
            <label className="mb-1 block text-sm font-medium text-slate-700">Blocked extensions</label>
            <div className="flex flex-wrap items-center gap-1.5 rounded-md border border-slate-300 px-2 py-1.5">
              {extensions.map((ext) => (
                <span
                  key={ext}
                  className="inline-flex items-center gap-1 rounded-full bg-slate-100 px-2 py-0.5 text-xs font-medium text-slate-700"
                >
                  *.{ext}
                  <button
                    type="button"
                    onClick={() => removeExtension(ext)}
                    className="text-slate-400 hover:text-slate-700"
                    aria-label={`Remove ${ext}`}
                  >
                    ×
                  </button>
                </span>
              ))}
              <input
                value={extensionInput}
                onChange={(e) => setExtensionInput(e.target.value)}
                onKeyDown={handleExtensionInputKeyDown}
                onBlur={addExtensionChip}
                placeholder={extensions.length === 0 ? 'e.g. pdf, then Enter' : 'Add another...'}
                className="min-w-[8rem] flex-1 border-none px-1 py-0.5 text-sm outline-none"
              />
            </div>
            <p className="mt-1 text-xs text-slate-400">
              Type an extension (with or without the dot) and press Enter or comma. Reactive detection on USB
              drives only -- see the Policies page note below.
            </p>
          </div>
        )}

        <label className="flex items-center gap-2 text-sm text-slate-700">
          <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
          Enabled
        </label>

        <div>
          <span className="mb-1 block text-sm font-medium text-slate-700">Target</span>
          <div className="space-y-2">
            <label className="flex items-center gap-2 text-sm text-slate-700">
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
            <label className="flex items-center gap-2 text-sm text-slate-700">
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
                className="ml-6 w-[calc(100%-1.5rem)] rounded-md border border-slate-300 px-3 py-2 text-sm"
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
            <label className="flex items-center gap-2 text-sm text-slate-700">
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
                className="ml-6 w-[calc(100%-1.5rem)] rounded-md border border-slate-300 px-3 py-2 text-sm"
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

        <div>
          <label className="mb-1 block text-sm font-medium text-slate-700">Exclude group (optional)</label>
          <select
            value={excludedGroupId}
            onChange={(e) => setExcludedGroupId(e.target.value)}
            className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
          >
            <option value="">No exclusion</option>
            {groups.map((g) => (
              <option key={g.id} value={g.id}>
                {g.name}
              </option>
            ))}
          </select>
          <p className="mt-1 text-xs text-slate-400">
            Endpoints in this group are skipped by this policy no matter how the target above matches them --
            e.g. "All endpoints" target + "IT" excluded means everyone except IT.
          </p>
        </div>

        {error && <p className="text-sm text-red-600">{error}</p>}
        <button
          type="submit"
          disabled={submitting}
          className="w-full rounded-md bg-slate-900 px-3 py-2 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-50"
        >
          {submitting ? 'Saving...' : isEdit ? 'Save changes' : 'Create policy'}
        </button>
      </form>
    </Modal>
  );
}
