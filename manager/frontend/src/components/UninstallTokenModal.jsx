import { useEffect, useState } from 'react';
import Modal from './Modal';
import { generateUninstallToken } from '../lib/api';

// Self-protection (spec M) -- shown when an admin clicks "Uninstall Token"
// on an endpoint row. Mints a single-use, 1-hour token scoped to this
// specific endpoint (see routes/endpoints.js POST /:id/uninstall-token) --
// same lazy-generate-on-open, copy, countdown, regenerate shape as
// AddComputerModal's enrollment code, since this is the same underlying
// pattern (a single-use admin-issued code an operator pastes into a
// script) just for the opposite lifecycle event.
export default function UninstallTokenModal({ endpoint, onClose }) {
  const [token, setToken] = useState(null);
  const [expiresAt, setExpiresAt] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [remainingMs, setRemainingMs] = useState(null);
  const [copied, setCopied] = useState(false);

  const label = endpoint.display_name || endpoint.hostname;

  async function requestNewToken() {
    setLoading(true);
    setError(null);
    setCopied(false);
    try {
      const result = await generateUninstallToken(endpoint.id);
      setToken(result.token);
      setExpiresAt(result.expires_at);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    requestNewToken();
    // eslint-disable-next-line react-hooks/exhaustive-deps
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
      await navigator.clipboard.writeText(token);
      setCopied(true);
    } catch {
      // Clipboard API unavailable (e.g. non-HTTPS context) -- the token is
      // already shown selectable on screen, so this is a no-op fallback.
    }
  }

  const expired = remainingMs !== null && remainingMs <= 0;

  return (
    <Modal title={`Uninstall token for ${label}`} onClose={onClose}>
      {loading && <p className="text-sm text-slate-500">Generating uninstall token...</p>}
      {error && <p className="text-sm text-red-600">{error}</p>}

      {!loading && !error && token && (
        <div className="space-y-4">
          <p className="text-sm text-slate-600">
            Hand this to whoever is running{' '}
            <code className="rounded bg-slate-100 px-1 py-0.5">uninstall.ps1</code> on this
            machine. Single-use -- it cannot be retrieved again once you close this window.
          </p>

          <div className="rounded-md bg-slate-50 p-3 text-center">
            <p className="break-all font-mono text-sm text-slate-900">{token}</p>
            <p className={`mt-1 text-xs ${expired ? 'text-red-600' : 'text-slate-500'}`}>
              {expired ? 'Expired -- generate a new token' : `Expires in ${formatCountdown(remainingMs)}`}
            </p>
          </div>

          <pre className="overflow-x-auto rounded-md bg-slate-900 p-3 text-xs text-slate-100">
            {`.\\uninstall.ps1 -UninstallToken ${token}`}
          </pre>

          <p className="text-xs text-amber-700">
            Generating this token has already notified every admin -- see the Alert Center.
          </p>

          <div className="flex gap-2">
            <button
              type="button"
              onClick={handleCopy}
              disabled={expired}
              className="flex-1 rounded-md border border-slate-300 px-3 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
            >
              {copied ? 'Copied!' : 'Copy token'}
            </button>
            <button
              type="button"
              onClick={requestNewToken}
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
  if (ms === null || ms <= 0) return '0:00';
  const totalSeconds = Math.floor(ms / 1000);
  const minutes = Math.floor(totalSeconds / 60);
  const seconds = totalSeconds % 60;
  return `${minutes}:${String(seconds).padStart(2, '0')}`;
}