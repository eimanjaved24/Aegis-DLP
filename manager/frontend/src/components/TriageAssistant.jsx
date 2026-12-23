import { useEffect, useRef, useState } from 'react';
import IncidentDetailModal from './IncidentDetailModal';
import { SOURCE_LABELS, STATUS_LABELS } from './incidentLabels';
import { Badge, Empty, ErrorBox, useLoad } from './central/ui';
import { askTriage, fetchTriageIncident, fetchTriageQueue } from '../lib/triageApi';
import { formatRelativeTime } from '../lib/time';

const BAND = {
  first: ['Look at first', 'bg-red-100 text-red-800'],
  soon: ['Look at soon', 'bg-amber-100 text-amber-800'],
  later: ['Can wait', 'bg-slate-100 text-slate-700'],
};
const STARTERS = ['What should I look at first?', 'Give me an overview', 'Which critical alerts are not acknowledged?', 'Who changed a policy this week?'];
const MAX_QUESTION = 1000;

// Side panel with a chat about open incidents, alerts and the audit log. It only
// reads; an incident is changed in its own window, which opens from here.
export default function TriageAssistant({ open: shown, onClose }) {
  const queue = useLoad(fetchTriageQueue, [shown]); // up to date each time it opens
  const [turns, setTurns] = useState([]);
  const [conversation, setConversation] = useState(null);
  const [busy, setBusy] = useState(false);
  const [useAi, setUseAi] = useState(true);
  const [open, setOpen] = useState(null); // the incident shown in the modal
  const [openError, setOpenError] = useState(null);
  const session = useRef(0); // answers to an earlier conversation are ignored
  const counter = useRef(0);
  useEffect(() => () => { session.current = -1; }, []);

  const aiAvailable = Boolean(queue.data?.ai_available);

  async function ask(question, incidentId) {
    const text = question.trim();
    if (!text || busy) return;
    const mine = session.current;
    counter.current += 1;
    const key = counter.current;
    setBusy(true);
    setTurns((t) => [...t.filter((x) => !x.error || x.question !== text), { key, question: text, incidentId }]);
    const finish = (part) => {
      if (session.current !== mine) return;
      setTurns((t) => t.map((x) => (x.key === key ? { ...x, ...part } : x)));
      setBusy(false);
    };
    try {
      const answer = await askTriage({ question: text, use_ai: useAi, ...(conversation && { conversation_id: conversation }), ...(incidentId && { incident_id: incidentId }) });
      if (session.current === mine) setConversation(answer.conversation_id);
      finish({ answer });
    } catch (err) {
      finish({ error: err.message });
    }
  }

  function startOver() {
    session.current += 1;
    setTurns([]); setConversation(null); setBusy(false);
  }

  async function openIncident(id) {
    setOpenError(null);
    try { setOpen(await fetchTriageIncident(id)); } catch (err) { setOpenError(`The incident could not be opened: ${err.message}`); }
  }

  // Escape closes the panel, but not from behind an open incident.
  useEffect(() => {
    if (!shown || open) return undefined;
    const onKey = (e) => { if (e.key === 'Escape') onClose(); };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [shown, open, onClose]);

  return (
    <>
      <aside aria-label="Alert Triage Assistant" hidden={!shown} className={`fixed inset-y-0 end-0 z-40 w-full max-w-xl flex-col border-s border-slate-200 bg-white shadow-xl ${shown ? 'flex' : ''}`}>
        <header className="flex items-start justify-between gap-3 border-b border-slate-200 px-4 py-3">
          <div>
            <h2 className="text-lg font-semibold text-slate-900">Alert Triage Assistant</h2>
            <p className="text-xs text-slate-500">It only reads. You make the decisions.</p>
          </div>
          <div className="flex shrink-0 items-center gap-2">
            {turns.length > 0 && <button type="button" onClick={startOver} className="rounded-md border border-slate-300 px-2 py-1 text-xs font-medium text-slate-700 hover:bg-slate-100">New conversation</button>}
            <button type="button" aria-label="Close the assistant" onClick={onClose} className="rounded-md px-2 py-1 text-slate-700 hover:bg-slate-100">✕</button>
          </div>
        </header>
        {openError && <div className="p-3"><ErrorBox message={openError} /></div>}
        <Chat turns={turns} busy={busy} ask={ask} onOpen={openIncident} aiAvailable={aiAvailable} useAi={useAi} setUseAi={setUseAi} shown={shown}>
          <Queue queue={queue} busy={busy} onOpen={openIncident} onExplain={(id) => ask('Explain this incident', id)} />
        </Chat>
      </aside>
      {open && <IncidentDetailModal incident={open} onClose={() => setOpen(null)} onSaved={queue.retry} />}
    </>
  );
}

function Chat({ turns, busy, ask, onOpen, aiAvailable, useAi, setUseAi, shown, children }) {
  const [draft, setDraft] = useState('');
  const log = useRef(null); const input = useRef(null);
  const last = turns[turns.length - 1];

  useEffect(() => { if (shown) input.current?.focus(); }, [shown]);

  // Show the newest question at the top of the log, so a long answer is read from its start.
  useEffect(() => {
    const box = log.current; const el = box?.querySelector('[data-turn]:last-of-type');
    if (box) box.scrollTop = el ? el.offsetTop - box.offsetTop - 8 : 0;
  }, [turns.length, last?.answer, last?.error]);

  function submit(e) {
    e?.preventDefault();
    if (!draft.trim() || busy) return;
    ask(draft); setDraft('');
  }
  const send = (q) => { ask(q); input.current?.focus(); };

  return (
    <section aria-label="Conversation" className="flex min-h-0 flex-1 flex-col">
      <div ref={log} role="log" aria-live="polite" aria-busy={busy} className="min-h-0 flex-1 space-y-5 overflow-y-auto p-4 text-sm text-slate-700">
        {!turns.length && (
          <div className="space-y-5">
            <div className="space-y-3">
              <p>Pick a question or type your own. You can name a device or a person.</p>
              <Suggestions list={STARTERS} onPick={send} disabled={busy} />
            </div>
            {children}
          </div>
        )}
        {turns.map((t, i) => (
          <div key={t.key} data-turn className="space-y-2">
            <p className="ml-auto w-fit max-w-[85%] whitespace-pre-wrap break-words rounded-lg bg-slate-100 px-3 py-2 text-slate-900">{t.question}</p>
            {t.answer && <Answer a={t.answer} onOpen={onOpen} />}
            {t.error && <ErrorBox message={t.error} onRetry={busy || i !== turns.length - 1 ? undefined : () => ask(t.question, t.incidentId)} />}
            {!t.answer && !t.error && <p className="text-slate-500">Reading the records…</p>}
            {t.answer && i === turns.length - 1 && t.answer.suggestions.length > 0 && <Suggestions list={t.answer.suggestions} onPick={send} disabled={busy} />}
          </div>
        ))}
      </div>

      <form onSubmit={submit} className="space-y-1 border-t border-slate-200 p-3">
        <div className="flex items-end gap-2">
          <textarea
            ref={input} value={draft} rows={2} maxLength={MAX_QUESTION} aria-label="Your question" placeholder="Ask about incidents, alerts, devices or changes"
            onChange={(e) => setDraft(e.target.value)}
            onKeyDown={(e) => { if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing) submit(e); }}
            className="min-w-0 flex-1 resize-none rounded-md border border-slate-300 px-3 py-2 text-sm"
          />
          <button type="submit" disabled={busy || !draft.trim()} className="rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-50">Ask</button>
        </div>
        {aiAvailable && (
          <label className="flex items-center gap-2 text-xs text-slate-700">
            <input type="checkbox" checked={useAi} onChange={(e) => setUseAi(e.target.checked)} /> Answer with AI (Claude)
          </label>
        )}
        {aiAvailable && useAi && <p className="text-xs text-slate-500">Known device, user, account and policy names are replaced before your question goes to the AI service. Do not type passwords or personal data.</p>}
      </form>
    </section>
  );
}

function Suggestions({ list, onPick, disabled }) {
  return (
    <div className="flex flex-wrap gap-2">
      {list.map((q) => (
        <button key={q} type="button" disabled={disabled} onClick={() => onPick(q)} className="rounded-2xl border border-slate-300 bg-slate-100 px-3 py-1.5 text-start text-xs font-medium text-slate-900 hover:border-slate-400 disabled:opacity-50">{q}</button>
      ))}
    </div>
  );
}

function Answer({ a, onOpen }) {
  const byLabel = new Map(a.incidents.map((i) => [i.label, i]));
  const rich = (s) => <Rich text={s} byLabel={byLabel} onOpen={onOpen} />;
  return (
    <div className="space-y-2 break-words">
      {a.restarted && <p className="text-xs text-slate-500">The earlier conversation had ended, so this is a new one. Incident labels start again at INC-1.</p>}
      {a.ai_problem && <p className="rounded-md bg-amber-50 px-3 py-2 text-amber-800">{a.ai_problem} This is the built-in answer instead.</p>}
      {a.mode === 'ai' ? <AiText text={a.text} rich={rich} /> : (
        <>
          <p className="font-semibold text-slate-900">{rich(a.title)}</p>
          <Lines list={a.lines} rich={rich} />
          {a.more?.length > 0 && (
            <details>
              <summary className="cursor-pointer text-slate-500">More reasons, people and open questions ({a.more.length})</summary>
              <div className="mt-1"><Lines list={a.more} rich={rich} /></div>
            </details>
          )}
        </>
      )}
      {a.notes.map((n) => <p key={n} className="text-xs text-slate-500">{n}</p>)}
      {a.incidents.length > 0 && (
        <details className="text-xs">
          <summary className="cursor-pointer text-slate-500">Incidents in this answer ({a.incidents.length})</summary>
          <ul className="mt-1 space-y-1">
            {a.incidents.map((i) => (
              <li key={i.label}>
                <button type="button" onClick={() => onOpen(i.id)} className="font-medium text-slate-900 underline">{i.label}</button>{' '}
                {SOURCE_LABELS[i.source] || i.source}, {(STATUS_LABELS[i.status] || i.status).toLowerCase()}: {i.summary}
              </li>
            ))}
          </ul>
        </details>
      )}
      <p className="text-xs text-slate-500">
        {a.mode === 'ai' && `Written by AI (${a.model}). It can be wrong; check the incident before you decide. `}
        {a.looked_at.length > 0 && `Looked at: ${a.looked_at.join('; ')}.`}
        {a.mode === 'ai' && a.looked_at.length === 0 && 'No records were looked up for this answer.'}
      </p>
    </div>
  );
}

function Lines({ list, rich }) {
  return list.length > 0 && <ul className="list-disc space-y-1 pl-5">{list.map((l, i) => <li key={i}>{rich(l)}</li>)}</ul>;
}

// The AI is asked for plain sentences and "- " lists; anything else is shown as typed.
function AiText({ text, rich }) {
  const blocks = [];
  for (const raw of text.split('\n')) {
    const s = raw.trim(); const item = /^[-•]\s+(.*)/.exec(s);
    const prev = blocks[blocks.length - 1];
    if (item && prev?.items) prev.items.push(item[1]);
    else if (item) blocks.push({ items: [item[1]] });
    else if (s) blocks.push({ p: s });
  }
  return blocks.map((b, i) => (b.items
    ? <Lines key={i} list={b.items} rich={rich} />
    : <p key={i}>{rich(b.p)}</p>));
}

// Incident labels become buttons and stored times are shown in local time.
function Rich({ text, byLabel, onOpen }) {
  return text.split(/(\bINC-\d+\b|\b\d{4}-\d\d-\d\dT\d\d:\d\dZ)/).map((part, i) => {
    if (i % 2 === 0) return part;
    if (part.startsWith('INC-')) {
      const x = byLabel.get(part);
      return x ? <button key={i} type="button" title={`Open: ${x.summary}`} onClick={() => onOpen(x.id)} className="font-medium text-slate-900 underline">{part}</button> : part;
    }
    const at = new Date(part);
    return Number.isNaN(at.getTime()) ? part : <time key={i} dateTime={part}>{at.toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' })}</time>;
  });
}

function Queue({ queue, busy, onOpen, onExplain }) {
  const { data, loading, error, retry } = queue;
  return (
    <section aria-label="Look at first" aria-busy={loading} className="min-w-0 space-y-2">
      <div className="flex items-center justify-between">
        <h3 className="text-sm font-semibold text-slate-900">Most urgent now</h3>
        <button type="button" onClick={retry} disabled={loading} className="text-xs text-slate-700 underline disabled:opacity-50">{loading ? 'Loading…' : 'Refresh'}</button>
      </div>
      {error && <ErrorBox message={error} onRetry={retry} />}
      {data && !data.items.length && <Empty>No open incidents.</Empty>}
      {data?.items.length > 0 && (
        <ul className="divide-y divide-slate-200 rounded-lg border border-slate-200">
          {data.items.map((x) => {
            const [text, style] = BAND[x.band];
            return (
              <li key={x.id} className="space-y-1 p-3">
                <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                  <Badge className={style} title={`${x.score} points. Used only to sort this list.`}>{text}</Badge>
                  <span className="min-w-0 break-words font-medium text-slate-900">{SOURCE_LABELS[x.source] || x.source} on {x.device}</span>
                  <span className="ms-auto text-xs text-slate-500">{formatRelativeTime(x.created_at)}</span>
                </div>
                <p className="truncate text-xs text-slate-500" title={`${x.summary}\n\nWhy: ${x.reasons.join('; ')}`}>{x.summary}</p>
                <div className="flex gap-3 text-xs font-medium">
                  <button type="button" onClick={() => onOpen(x.id)} className="text-slate-900 underline">Open</button>
                  <button type="button" disabled={busy} onClick={() => onExplain(x.id)} className="text-slate-900 underline disabled:opacity-50">Ask about it</button>
                  {x.similar > 0 && <span className="ms-auto font-normal text-slate-500">{x.similar} more like this</span>}
                </div>
              </li>
            );
          })}
        </ul>
      )}
      {data?.notes.map((n) => <p key={n} className="text-xs text-slate-500">{n}</p>)}
    </section>
  );
}
