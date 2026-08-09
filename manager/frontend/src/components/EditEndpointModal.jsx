import { useState } from 'react';
import Modal from './Modal';
import { updateEndpoint } from '../lib/api';
import { useGroups } from '../hooks/useGroups';

export default function EditEndpointModal({ endpoint, onClose, onSaved }) {
  const { groups } = useGroups();
  const [displayName, setDisplayName] = useState(endpoint.display_name || endpoint.hostname);
  const [groupId, setGroupId] = useState(endpoint.group_id || '');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState(null);

  async function handleSubmit(e) {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      await updateEndpoint(endpoint.id, {
        display_name: displayName,
        group_id: groupId || null,
      });
      onSaved();
      onClose();
    } catch (err) {
      setError(err.message);
      setSubmitting(false);
    }
  }

  return (
    <Modal title="Edit endpoint" onClose={onClose}>
      <form onSubmit={handleSubmit} className="space-y-4">
        <div>
          <label className="mb-1 block text-sm font-medium text-slate-700">Display name</label>
          <input
            autoFocus
            required
            value={displayName}
            onChange={(e) => setDisplayName(e.target.value)}
            className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
          />
          <p className="mt-1 text-xs text-slate-400">
            Manager-only label. Actual hostname ({endpoint.hostname}) is still reported by the
            agent.
          </p>
        </div>
        <div>
          <label className="mb-1 block text-sm font-medium text-slate-700">Group</label>
          <select
            value={groupId}
            onChange={(e) => setGroupId(e.target.value)}
            className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
          >
            <option value="">No group</option>
            {groups.map((group) => (
              <option key={group.id} value={group.id}>
                {group.name}
              </option>
            ))}
          </select>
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
    </Modal>
  );
}
