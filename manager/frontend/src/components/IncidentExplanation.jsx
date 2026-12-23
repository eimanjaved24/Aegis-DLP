import { useEffect, useRef, useState } from 'react';
import { fetchExplanation, requestAiExplanation } from '../lib/explainApi';
import { Badge, ErrorBox, useLoad } from './central/ui';

const DIRECTORY_NOTE = {
  not_configured: 'Role not shown: no company directory is connected.',
  not_in_directory: 'Role not shown: this account is not in the company directory.',
  ambiguous: 'Role not shown: more than one directory account matches.',
  unavailable: 'Role not shown: the company directory did not answer.',
};
const RISK_STYLE = {
  low: 'bg-slate-100 text-slate-700', medium: 'bg-amber-100 text-amber-800', high: 'bg-orange-100 text-orange-800', critical: 'bg-red-100 text-red-800',
};

// Why was this incident raised? Plain-language explanation from stored
// records, who the user is, and an optional AI summary on request.
export default function IncidentExplanation({ incidentId }) {
  const { data: x, loading, error, retry } = useLoad(() => fetchExplanation(incidentId), [incidentId]);
  return (
    <section aria-label="Explanation" aria-busy={loading} className="space-y-3 rounded-lg border border-slate-200 bg-slate-50 p-3 text-sm text-slate-700">
      <h3 className="text-sm font-semibold text-slate-900">Explanation</h3>
      {loading && <p className="text-slate-500">Reading the evidence…</p>}
      {error && <ErrorBox message={`The explanation could not be loaded: ${error}`} onRetry={retry} />}
      {x && !loading && (
        <>
          <p className="break-words font-medium text-slate-900">{x.headline}</p>
          <Facts title="What happened" facts={x.what} />
          <Facts title="Why it was flagged" facts={x.why} />
          <Facts title="What was done" facts={x.response} />
          <People users={x.users} facts={x.who} />
          <Facts title="What is not known" facts={x.unknown} />
          <Section title="What to check next">
            <ol className="list-decimal space-y-0.5 pl-5">{x.checks.map((c) => <li key={c}>{c}</li>)}</ol>
          </Section>
          {x.ai_available && <AiSummary key={incidentId} incidentId={incidentId} />}
        </>
      )}
    </section>
  );
}

function Section({ title, children }) {
  return (
    <div>
      <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-500">{title}</h4>
      <div className="mt-1">{children}</div>
    </div>
  );
}

function Facts({ title, facts }) {
  if (!facts?.length) return null;
  return (
    <Section title={title}>
      <ul className="list-disc space-y-0.5 pl-5">{facts.map((f) => <li key={f.id} className="break-words">{f.text}</li>)}</ul>
    </Section>
  );
}

function People({ users, facts }) {
  // Lines about the person are shown in their card; the rest is device context.
  const device = facts.filter((f) => f.about === 'device');
  if (!users.length && !device.length) return null;
  return (
    <Section title="Who and where">
      <div className="space-y-2">
        {users.map((u) => <Person key={u.name} u={u} />)}
        {device.length > 0 && <ul className="list-disc space-y-0.5 pl-5">{device.map((f) => <li key={f.id}>{f.text}</li>)}</ul>}
        {users.length > 0 && <p className="text-xs text-slate-500">A person’s role is context only. It does not change the severity.</p>}
      </div>
    </Section>
  );
}

function Person({ u }) {
  const p = u.directory.profile;
  return (
    <div className="rounded-md border border-slate-200 bg-white p-2">
      <p className="break-words">
        <b>{p?.display_name || u.name}</b>
        {p?.display_name && <span className="text-slate-500"> ({u.name})</span>}{' '}
        {u.risk_level && <Badge className={RISK_STYLE[u.risk_level]} title="Behaviour risk (UEBA)">{u.risk_level} behaviour risk</Badge>}
      </p>
      <p className="text-xs text-slate-500">Named because: {u.basis}.</p>
      {p ? (
        <dl className="mt-1 grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5">
          {[['Job title', p.title], ['Department', p.department], ['Manager', p.manager], ['Groups', p.groups.join(', ')]].map(([k, v]) => (
            <div key={k} className="contents"><dt className="text-slate-500">{k}</dt><dd className="break-words">{v || 'not set'}</dd></div>
          ))}
        </dl>
      ) : <p className="mt-1 text-xs text-slate-500">{DIRECTORY_NOTE[u.directory.status]}</p>}
      {p?.privileged && <Badge className="mt-1 mr-1 bg-amber-100 text-amber-800">Administrator account</Badge>}
      {p?.disabled && <Badge className="mt-1 bg-red-100 text-red-800">Account is disabled</Badge>}
    </div>
  );
}

function AiSummary({ incidentId }) {
  const [state, setState] = useState({ busy: false, error: null, result: null });
  const alive = useRef(true);
  useEffect(() => { alive.current = true; return () => { alive.current = false; }; }, []);

  async function run() {
    setState({ busy: true, error: null, result: null });
    try {
      const result = await requestAiExplanation(incidentId);
      if (alive.current) setState({ busy: false, error: null, result });
    } catch (err) {
      if (alive.current) setState({ busy: false, error: err.message, result: null });
    }
  }

  const { busy, error, result } = state;
  if (!result) {
    return (
      <div className="border-t border-slate-200 pt-3">
        {error && <div className="mb-2"><ErrorBox message={error} /></div>}
        <button type="button" onClick={run} disabled={busy}
          className="rounded-md border border-slate-300 bg-white px-3 py-1.5 text-sm font-medium text-slate-800 hover:bg-slate-100 disabled:opacity-50">
          {busy ? 'Writing…' : error ? 'Try the AI summary again' : 'Summarise with AI'}
        </button>
        <p className="mt-1 text-xs text-slate-500">Sends the facts to Anthropic’s Claude without names, file names, paths or addresses. A job title and department are included if known.</p>
      </div>
    );
  }
  const text = new Map(['what', 'why', 'response', 'who', 'unknown'].flatMap((s) => result[s].map((f) => [f.id, f.text])));
  const { ai } = result;
  return (
    <div aria-live="polite" className="space-y-2 rounded-md border border-indigo-200 bg-indigo-50 p-3">
      <p><Badge className="bg-indigo-100 text-indigo-800">Written by AI</Badge> <span className="text-xs text-slate-600">It can be wrong. Check it against the facts above.</span></p>
      <p>{ai.summary}</p>
      <ul className="space-y-1">
        {ai.reasons.map((r) => (
          <li key={r.text}>
            {r.text}
            <details className="text-xs text-slate-600">
              <summary className="cursor-pointer">Based on {r.facts.length} {r.facts.length === 1 ? 'fact' : 'facts'}</summary>
              <ul className="list-disc pl-5">{r.facts.map((id) => <li key={id} className="break-words">{text.get(id)}</li>)}</ul>
            </details>
          </li>
        ))}
      </ul>
      {ai.questions.length > 0 && (
        <Section title="Questions to answer first"><ul className="list-disc space-y-0.5 pl-5">{ai.questions.map((q) => <li key={q}>{q}</li>)}</ul></Section>
      )}
      <p className="text-xs text-slate-500">Model: {ai.model}</p>
    </div>
  );
}
