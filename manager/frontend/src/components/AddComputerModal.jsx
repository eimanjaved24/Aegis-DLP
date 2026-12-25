import { useEffect, useState } from 'react';
import Modal from './Modal';
import { generateEnrollmentCode } from '../lib/api';

// New endpoints are only ever created by the agent's own
// POST /api/agents/register, gated by a single-use, time-limited
// enrollment code. This modal's only job is minting one and handing it to
// the admin to paste into install.ps1 -EnrollmentCode.
export default function AddComputerModal({ onClose }) {
  const [code, setCode] = useState(null);
  const [expiresAt, setExpiresAt] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [remainingMs, setRemainingMs] = useState(null);
  const [copied, setCopied] = useState(false);

  async function requestNewCode() {
    setLoading(true);
    setError(null);
    setCopied(false);
    try {
      const result = await generateEnrollmentCode();
      setCode(result.code);
      setExpiresAt(result.expires_at);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    requestNewCode();
  }, []);

  useEffect(() => {
    if (!expiresAt) return undefined;
    const tick = () => setRemainingMs(new Date(expiresAt).getTime() - Date.now());
    tick();
    const interval = setInterval(tick, 1000);
    return () => clearInterval(interval);
  }, [expiresAt]);

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(code);
      setCopied(true);
    } catch {
      // Clipboard API unavailable (e.g. non-HTTPS context) -- the code is
      // already shown selectable on screen, so this is a no-op fallback.
    }
  }

  const expired = remainingMs !== null && remainingMs <= 0;

  return (
    <Modal title="Add computer" onClose={onClose}>
      {loading && <p className="text-sm text-slate-500">Generating enrollment code...</p>}
      {error && <p className="text-sm text-red-600">{error}</p>}

      {!loading && !error && code && (
        <div className="space-y-4">
          <p className="text-sm text-slate-600">
            Windows: run <code className="rounded bg-slate-100 px-1 py-0.5">install.ps1</code> on the target
            machine with this code:
          </p>

          <div className="rounded-md bg-slate-50 p-3 text-center">
            <p className="font-mono text-2xl tracking-widest text-slate-900">{code}</p>
            <p className={`mt-1 text-xs ${expired ? 'text-red-600' : 'text-slate-500'}`}>
              {expired ? 'Expired -- generate a new code' : `Expires in ${formatCountdown(remainingMs)}`}
            </p>
          </div>

          <pre className="overflow-x-auto rounded-md bg-slate-900 p-3 text-xs text-slate-100">
            {`.\\install.ps1 -EnrollmentCode ${code}`}
          </pre>

          <p className="text-sm text-slate-600">
            Linux (Ubuntu): run the installer and type the code when it asks, so it stays out of the shell history:
          </p>
          <pre className="overflow-x-auto rounded-md bg-slate-900 p-3 text-xs text-slate-100">
            {'sudo ./install.sh --manager-url https://YOUR_MANAGER'}
          </pre>

          <div className="flex gap-2">
            <button
              type="button"
              onClick={handleCopy}
              disabled={expired}
              className="flex-1 rounded-md border border-slate-300 px-3 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
            >
              {copied ? 'Copied!' : 'Copy code'}
            </button>
            <button
              type="button"
              onClick={requestNewCode}
              className="flex-1 rounded-md bg-slate-900 px-3 py-2 text-sm font-medium text-white hover:bg-slate-800"
            >
              Generate another
            </button>
          </div>
        </div>
      )}
    </Modal>
  );
}

function formatCountdown(ms) {
  if (ms === null || ms <= 0) return '0:00:00';
  const totalSeconds = Math.floor(ms / 1000);
  const hours = Math.floor(totalSeconds / 3600);
  const minutes = Math.floor((totalSeconds % 3600) / 60);
  const seconds = totalSeconds % 60;
  return `${hours}:${String(minutes).padStart(2, '0')}:${String(seconds).padStart(2, '0')}`;
}
