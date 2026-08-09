import { useState } from 'react';
import Modal from './Modal';
import { useGroups } from '../hooks/useGroups';
import { createGroup, renameGroup, deleteGroup } from '../lib/api';

export default function GroupManagerModal({ onClose }) {
  const { groups, loading, error } = useGroups();
  const [newName, setNewName] = useState('');
  const [actionError, setActionError] = useState(null);
  const [editingId, setEditingId] = useState(null);
  const [editingName, setEditingName] = useState('');

  async function handleCreate(e) {
    e.preventDefault();
    if (!newName.trim()) return;
    setActionError(null);
    try {
      await createGroup(newName.trim());
      setNewName('');
    } catch (err) {
      setActionError(err.message);
    }
  }

  function startEdit(group) {
    setEditingId(group.id);
    setEditingName(group.name);
  }

  async function handleRename(e, id) {
    e.preventDefault();
    setActionError(null);
    try {
      await renameGroup(id, editingName.trim());
      setEditingId(null);
    } catch (err) {
      setActionError(err.message);
    }
  }

  async function handleDelete(group) {
    if (
      !window.confirm(`Delete group "${group.name}"? Endpoints in it will become ungrouped.`)
    ) {
      return;
    }
    setActionError(null);
    try {
      await deleteGroup(group.id);
    } catch (err) {
      setActionError(err.message);
    }
  }

  return (
    <Modal title="Manage groups" onClose={onClose}>
      <form onSubmit={handleCreate} className="mb-4 flex gap-2">
        <input
          value={newName}
          onChange={(e) => setNewName(e.target.value)}
          placeholder="New group name"
          className="flex-1 rounded-md border border-slate-300 px-3 py-2 text-sm"
        />
        <button
          type="submit"
          className="rounded-md bg-slate-900 px-3 py-2 text-sm font-medium text-white hover:bg-slate-800"
        >
          Add
        </button>
      </form>

      {actionError && <p className="mb-2 text-sm text-red-600">{actionError}</p>}
      {loading && <p className="text-sm text-slate-500">Loading groups...</p>}
      {error && <p className="text-sm text-red-600">Failed to load groups: {error}</p>}

      {!loading && !error && (
        <ul className="max-h-64 space-y-2 overflow-y-auto">
          {groups.length === 0 && <li className="text-sm text-slate-400">No groups yet.</li>}
          {groups.map((group) => (
            <li
              key={group.id}
              className="flex items-center justify-between gap-2 rounded-md border border-slate-200 px-3 py-2"
            >
              {editingId === group.id ? (
                <form onSubmit={(e) => handleRename(e, group.id)} className="flex flex-1 gap-2">
                  <input
                    autoFocus
                    value={editingName}
                    onChange={(e) => setEditingName(e.target.value)}
                    className="flex-1 rounded-md border border-slate-300 px-2 py-1 text-sm"
                  />
                  <button type="submit" className="text-sm font-medium text-slate-900 hover:underline">
                    Save
                  </button>
                  <button
                    type="button"
                    onClick={() => setEditingId(null)}
                    className="text-sm text-slate-500 hover:underline"
                  >
                    Cancel
                  </button>
                </form>
              ) : (
                <>
                  <span className="text-sm text-slate-900">{group.name}</span>
                  <div className="flex gap-3">
                    <button
                      type="button"
                      onClick={() => startEdit(group)}
                      className="text-sm text-slate-600 hover:text-slate-900"
                    >
                      Rename
                    </button>
                    <button
                      type="button"
                      onClick={() => handleDelete(group)}
                      className="text-sm text-red-600 hover:text-red-800"
                    >
                      Delete
                    </button>
                  </div>
                </>
              )}
            </li>
          ))}
        </ul>
      )}
    </Modal>
  );
}
