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

const REASONS_SHOWN = 2;

// Why was this incident raised? The key points are always visible; the full
// reasons, the people and the limits of the evidence open on request.
export default function IncidentExplanation({ incidentId }) {
  const { data: x, loading, error, retry } = useLoad(() => fetchExplanation(incidentId), [incidentId]);
  return (
    <section aria-label="Explanation" aria-busy={loading} className="rounded-lg border border-slate-200 bg-slate-50 p-4 text-sm text-slate-700">
      {loading && <p className="text-slate-500">Reading the evidence…</p>}
      {error && <ErrorBox message={`The explanation could not be loaded: ${error}`} onRetry={retry} />}
      {x && !loading && (
        <div className="space-y-4">
          <div>
            <p className="text-xs font-medium text-slate-500">Explanation</p>
            <h3 className="break-words text-base font-semibold text-slate-900">{x.headline}</h3>
          </div>
          <Section title="What happened"><Lines facts={x.what} /></Section>
          {x.why.length > 0 && <Section title="Why it was flagged"><Lines facts={x.why.slice(0, REASONS_SHOWN)} /></Section>}
          <Section title="What was done"><Lines facts={x.response} /></Section>
          <div className="divide-y divide-slate-200 border-t border-slate-200">
            {x.why.length > REASONS_SHOWN && <Fold title="More reasons" note={x.why.length - REASONS_SHOWN}><Lines facts={x.why.slice(REASONS_SHOWN)} /></Fold>}
            <People users={x.users} facts={x.who} />
            {x.unknown.length > 0 && <Fold title="What is not known" note={x.unknown.length}><Lines facts={x.unknown} /></Fold>}
            <Fold title="What to check next" note={x.checks.length}>
              <ol className="list-decimal space-y-1 pl-5">{x.checks.map((c) => <li key={c}>{c}</li>)}</ol>
            </Fold>
          </div>
          {x.ai_available && <AiSummary key={incidentId} incidentId={incidentId} />}
        </div>
      )}
    </section>
  );
}

function Section({ title, children }) {
  return (
    <div>
      <h4 className="text-xs font-medium text-slate-500">{title}</h4>
      <div className="mt-0.5">{children}</div>
    </div>
  );
}

function Fold({ title, note, children }) {
  return (
    <details>
      <summary className="cursor-pointer py-2 font-medium text-slate-800">{title} <span className="font-normal text-slate-500">({note})</span></summary>
      <div className="pb-3 pl-4">{children}</div>
    </details>
  );
}

function Lines({ facts }) {
  return <ul className="space-y-1">{facts.map((f) => <li key={f.id} className="break-words">{f.text}</li>)}</ul>;
}

function People({ users, facts }) {
  // Lines about the person are shown in their card; the rest is device context.
  const device = facts.filter((f) => f.about === 'device');
  if (!users.length && !device.length) return null;
  const names = users.map((u) => u.directory.profile?.display_name || u.name).join(', ');
  return (
    <Fold title="Who and where" note={names || 'device only'}>
      <div className="space-y-2">
        {users.map((u) => <Person key={u.name} u={u} />)}
        {device.length > 0 && <Lines facts={device} />}
        {users.length > 0 && <p className="text-xs text-slate-500">A person’s role is context only. It does not change the severity.</p>}
      </div>
    </Fold>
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
