import { useState } from 'react';
import Modal from './Modal';
import { useEndpoints } from '../hooks/useEndpoints';
import { useGroups } from '../hooks/useGroups';
import { uploadAgentBuild } from '../lib/api';

const VERSION_RE = /^\d+\.\d+\.\d+$/;

export default function BuildFormModal({ onClose, onSaved }) {
  const { endpoints } = useEndpoints();
  const { groups } = useGroups();

  const [version, setVersion] = useState('');
  const [targetType, setTargetType] = useState('all');
  const [targetId, setTargetId] = useState('');
  const [releaseNotes, setReleaseNotes] = useState('');
  const [file, setFile] = useState(null);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState(null);

  async function handleSubmit(e) {
    e.preventDefault();
    setError(null);

    if (!VERSION_RE.test(version.trim())) {
      setError('Version must look like MAJOR.MINOR.PATCH, e.g. 1.2.0.');
      return;
    }
    if (targetType !== 'all' && !targetId) {
      setError(`Select a ${targetType === 'device' ? 'endpoint' : 'group'} to target.`);
      return;
    }
    if (!file) {
      setError('Choose a build file to upload.');
      return;
    }

    setSubmitting(true);
    try {
      await uploadAgentBuild({ version: version.trim(), targetType, targetId, releaseNotes, file });
      onSaved();
      onClose();
    } catch (err) {
      setError(err.message);
      setSubmitting(false);
    }
  }

  return (
    <Modal title="Upload build" onClose={onClose}>
      <form onSubmit={handleSubmit} className="space-y-4">
        <div>
          <label className="mb-1 block text-sm font-medium text-slate-700">Version</label>
          <input
            autoFocus
            required
            value={version}
            onChange={(e) => setVersion(e.target.value)}
            placeholder="1.2.0"
            className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
          />
          <p className="mt-1 text-xs text-slate-400">MAJOR.MINOR.PATCH only -- this is what agents compare against their current version.</p>
        </div>

        <div>
          <label className="mb-1 block text-sm font-medium text-slate-700">Build file</label>
          <input
            required
            type="file"
            onChange={(e) => setFile(e.target.files?.[0] || null)}
            className="w-full text-sm text-slate-600 file:mr-3 file:rounded-md file:border-0 file:bg-slate-100 file:px-3 file:py-1.5 file:text-sm file:font-medium file:text-slate-700 hover:file:bg-slate-200"
          />
        </div>

        <div>
          <span className="mb-1 block text-sm font-medium text-slate-700">Target</span>
          <div className="space-y-2">
            <label className="flex items-center gap-2 text-sm text-slate-700">
              <input
                type="radio"
                name="buildTargetType"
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
                name="buildTargetType"
                checked={targetType === 'device'}
                onChange={() => {
                  setTargetType('device');
                  setTargetId('');
                }}
              />
              Specific endpoint <span className="text-xs text-slate-400">(pilot/canary)</span>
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
                name="buildTargetType"
                checked={targetType === 'group'}
                onChange={() => {
                  setTargetType('group');
                  setTargetId('');
                }}
              />
              Group <span className="text-xs text-slate-400">(pilot/canary)</span>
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
          <p className="mt-1.5 text-xs text-slate-400">
            Starts rolling out to this target immediately -- target a small group first, then widen to everyone once
            you're confident.
          </p>
        </div>

        <div>
          <label className="mb-1 block text-sm font-medium text-slate-700">Release notes (optional)</label>
          <textarea
            value={releaseNotes}
            onChange={(e) => setReleaseNotes(e.target.value)}
            rows={2}
            className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
          />
        </div>

        {error && <p className="text-sm text-red-600">{error}</p>}
        <button
          type="submit"
          disabled={submitting}
          className="w-full rounded-md bg-slate-900 px-3 py-2 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-50"
        >
          {submitting ? 'Uploading...' : 'Upload and start rollout'}
        </button>
      </form>
    </Modal>
  );
}