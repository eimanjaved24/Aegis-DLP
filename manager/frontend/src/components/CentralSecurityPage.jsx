import { useState } from 'react';
import Failures from './central/Failures';
import Incidents from './central/Incidents';
import Overview from './central/Overview';
import Timeline from './central/Timeline';

// Security Intelligence: the central engine's view across every source. Read-only.
// Readable by admin, auditor and super_admin (the server returns 403 to anyone else).
const SECTIONS = [
  ['overview', 'Overview'],
  ['timeline', 'Event timeline'],
  ['incidents', 'Correlated incidents'],
  ['failures', 'Processing failures'],
];

export default function CentralSecurityPage() {
  const [section, setSection] = useState('overview');
  const [incident, setIncident] = useState(null);
  const openIncident = (id) => { setIncident(id); setSection('incidents'); };
  const go = (id) => { setSection(id); if (id !== 'incidents') setIncident(null); };
  return (
    <div className="space-y-3">
      <h2 className="text-lg font-semibold text-slate-900">Security Intelligence</h2>
      <p className="text-xs text-slate-400">
        Events from every source, put into one format, rated, and linked across sources. Links are leads for investigation, not proof of wrongdoing.
        Facts marked <i>inferred</i> were worked out from context; <i>confirmed</i> means the operating system tied them to the user. The original records stay in each source{"'"}s own page.
      </p>
      <div className="flex flex-wrap gap-1 border-b border-slate-200">
        {SECTIONS.map(([id, text]) => (
          <button key={id} type="button" onClick={() => go(id)} aria-pressed={section === id}
            className={`px-3 py-2 text-sm ${section === id ? 'border-b-2 border-slate-900 font-medium text-slate-900' : 'text-slate-500 hover:text-slate-800'}`}>
            {text}
          </button>
        ))}
      </div>
      {section === 'overview' && <Overview />}
      {section === 'timeline' && <Timeline onOpenIncident={openIncident} />}
      {section === 'incidents' && <Incidents selected={incident} onSelect={setIncident} />}
      {section === 'failures' && <Failures />}
    </div>
  );
}
