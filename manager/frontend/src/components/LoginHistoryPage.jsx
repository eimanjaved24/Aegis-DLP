import { useEffect, useState } from 'react';
import { fetchLoginHistory } from '../lib/api';
import { cachedFirst } from '../lib/cache';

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
    cachedFirst(fetchLoginHistory(page, PAGE_SIZE), (result) => {
        if (cancelled) return;
        setEntries(result.data);
        setTotal(result.total);
        setLoading(false);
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

  if (loading) return <p className="p-6 text-slate-500">Loading login history...</p>;
  if (error) return <p className="p-6 text-red-600">Failed to load login history: {error}</p>;

  return (
    <div className="space-y-3">
      <div className="overflow-x-auto rounded-lg border border-slate-200">
        <table className="min-w-full divide-y divide-slate-200 text-sm">
          <thead className="bg-slate-50">
            <tr>
              <Th>Email</Th>
              <Th>Logged in at</Th>
              <Th>IP Address</Th>
              <Th>User Agent</Th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 bg-white">
            {entries.length === 0 && (
              <tr>
                <td colSpan={4} className="px-4 py-6 text-center text-slate-400">
                  No login history yet.
                </td>
              </tr>
            )}
            {entries.map((entry) => (
              <tr key={entry.id} className="hover:bg-slate-50">
                <td className="whitespace-nowrap px-4 py-3 font-medium text-slate-900">
                  {entry.email}
                </td>
                <td className="whitespace-nowrap px-4 py-3 text-slate-600">
                  {new Date(entry.logged_in_at).toLocaleString()}
                </td>
                <td className="whitespace-nowrap px-4 py-3 text-slate-600">
                  {entry.ip_address || '—'}
                </td>
                <td className="max-w-xs truncate px-4 py-3 text-slate-600" title={entry.user_agent || ''}>
                  {entry.user_agent || '—'}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {totalPages > 1 && (
        <div className="flex items-center justify-between text-sm text-slate-600">
          <button
            type="button"
            disabled={page <= 1}
            onClick={() => setPage((p) => p - 1)}
            className="rounded-md border border-slate-300 px-3 py-1.5 disabled:opacity-50"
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
            className="rounded-md border border-slate-300 px-3 py-1.5 disabled:opacity-50"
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
    <th className="px-4 py-3 text-left text-xs font-semibold uppercase tracking-wide text-slate-500">
      {children}
    </th>
  );
}
