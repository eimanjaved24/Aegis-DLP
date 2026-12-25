import { useCallback, useEffect, useState } from 'react';
import { cachedFirst } from '../../lib/cache';

// Small shared pieces for the Security Intelligence screens.
export function Badge({ className = '', title, children }) {
  return <span title={title} className={`inline-block rounded px-1.5 py-0.5 text-xs font-medium ${className}`}>{children}</span>;
}

export function Card({ title, children, className = '' }) {
  return (
    <div className={`rounded-lg border border-slate-200 bg-white p-3 ${className}`}>
      {title && <h3 className="mb-2 text-sm font-semibold text-slate-800">{title}</h3>}
      {children}
    </div>
  );
}

export function Stat({ label, value, tone, hint }) {
  return (
    <div className="rounded-lg border border-slate-200 bg-white p-3" title={hint}>
      <p className="text-xs uppercase tracking-wide text-slate-500">{label}</p>
      <p className={`mt-1 inline-block rounded px-1.5 text-2xl font-semibold ${tone || 'text-slate-900'}`}>{value}</p>
    </div>
  );
}

export const Loading = () => <p className="py-6 text-center text-sm text-slate-400">Loading…</p>;
export const Empty = ({ children }) => <p className="rounded-lg border border-dashed border-slate-300 p-6 text-center text-sm text-slate-500">{children}</p>;
export function ErrorBox({ message, onRetry }) {
  return (
    <div role="alert" className="rounded-lg border border-red-200 bg-red-50 p-3 text-sm text-red-700">
      {message}{' '}
      {onRetry && <button type="button" onClick={onRetry} className="underline">Try again</button>}
    </div>
  );
}

export function Table({ head, children }) {
  return (
    <div className="overflow-x-auto rounded-lg border border-slate-200">
      <table className="min-w-full divide-y divide-slate-200 text-sm">
        <thead className="bg-slate-50">
          <tr>{head.map((h) => <th key={h} className="px-3 py-2 text-left text-xs font-medium uppercase tracking-wide text-slate-500">{h}</th>)}</tr>
        </thead>
        <tbody className="divide-y divide-slate-100 bg-white">{children}</tbody>
      </table>
    </div>
  );
}

// Loads one document.
export function useLoad(fetcher, deps) {
  const [state, setState] = useState({ data: null, loading: true, error: null });
  const [reload, setReload] = useState(0);
  useEffect(() => {
    let alive = true;
    setState((s) => ({ ...s, loading: true, error: null }));
    cachedFirst(fetcher(), (data) => alive && setState({ data, loading: false, error: null }))
      .catch((e) => alive && setState({ data: null, loading: false, error: e.message }));
    return () => { alive = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, reload]);
  return { ...state, retry: () => setReload((n) => n + 1) };
}

// Loads a keyset-paginated list; `more` appends the next page.
export function usePaged(fetcher, query) {
  const key = JSON.stringify(query);
  const [state, setState] = useState({ rows: [], next: null, loading: true, error: null });
  const [reload, setReload] = useState(0);
  useEffect(() => {
    let alive = true;
    setState((s) => ({ ...s, loading: true, extended: false, error: null }));
    // `extended`: more pages were added while this was loading; keep them.
    cachedFirst(fetcher(JSON.parse(key)), (r) => alive && setState((s) => (s.extended ? s : { rows: r.data || [], next: r.next_cursor || null, loading: false, error: null })))
      .catch((e) => alive && setState({ rows: [], next: null, loading: false, error: e.message }));
    return () => { alive = false; };
  }, [fetcher, key, reload]);
  const more = useCallback(() => {
    if (!state.next) return;
    setState((s) => ({ ...s, loading: true, extended: true }));
    fetcher({ ...JSON.parse(key), cursor: state.next })
      .then((r) => setState((s) => ({ rows: [...s.rows, ...(r.data || [])], next: r.next_cursor || null, loading: false, error: null, extended: true })))
      .catch((e) => setState((s) => ({ ...s, loading: false, error: e.message })));
  }, [fetcher, key, state.next]);
  return { ...state, more, retry: () => setReload((n) => n + 1) };
}
