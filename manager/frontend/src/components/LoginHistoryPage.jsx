import { useEffect, useState } from 'react';
import { fetchLoginHistory } from '../lib/api';
import { summarizeUserAgent } from '../lib/userAgent';
import PageHeader from './PageHeader';

const PAGE_SIZE = 50;

export default function LoginHistoryPage() {
  const [entries, setEntries] = useState([]);
  const [page, setPage] = useState(1);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    fetchLoginHistory(page, PAGE_SIZE)
      .then((result) => {
        if (cancelled) return;
        setEntries(result.data);
        setTotal(result.total);
      })
      .catch((err) => {
        if (!cancelled) setError(err.message);
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [page]);

  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  if (loading) return <p className="p-6 text-ink-muted">Loading login history...</p>;
  if (error) return <p className="p-6 text-red-400">Failed to load login history: {error}</p>;

  return (
    <div className="space-y-3">
      <PageHeader title="Login history" description="Authentication activity across all users." />

      <div className="overflow-x-auto rounded-lg border border-line">
        <table className="min-w-full divide-y divide-line text-sm">
          <thead className="bg-surface-1">
            <tr>
              <Th>Email</Th>
              <Th>Logged in at</Th>
              <Th>IP Address</Th>
              <Th>Device</Th>
            </tr>
          </thead>
          <tbody className="divide-y divide-line bg-surface-2">
            {entries.length === 0 && (
              <tr>
                <td colSpan={4} className="px-4 py-6 text-center text-ink-faint">
                  No login history yet.
                </td>
              </tr>
            )}
            {entries.map((entry) => {
              const summary = summarizeUserAgent(entry.user_agent);
              return (
                <tr key={entry.id} className="hover:bg-surface-1">
                  <td className="whitespace-nowrap px-4 py-3 font-medium text-ink">
                    {entry.email}
                  </td>
                  <td className="whitespace-nowrap px-4 py-3 text-ink-muted">
                    {new Date(entry.logged_in_at).toLocaleString()}
                  </td>
                  <td className="whitespace-nowrap px-4 py-3 text-ink-muted">
                    {entry.ip_address || '—'}
                  </td>
                  <td
                    className="max-w-xs truncate px-4 py-3 text-ink-muted"
                    title={entry.user_agent || ''}
                  >
                    {summary || entry.user_agent || '—'}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {totalPages > 1 && (
        <div className="flex items-center justify-between text-sm text-ink-muted">
          <button
            type="button"
            disabled={page <= 1}
            onClick={() => setPage((p) => p - 1)}
            className="rounded-md border border-line-strong px-3 py-1.5 disabled:opacity-50"
          >
            Previous
          </button>
          <span>
            Page {page} of {totalPages}
          </span>
          <button
            type="button"
            disabled={page >= totalPages}
            onClick={() => setPage((p) => p + 1)}
            className="rounded-md border border-line-strong px-3 py-1.5 disabled:opacity-50"
          >
            Next
          </button>
        </div>
      )}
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