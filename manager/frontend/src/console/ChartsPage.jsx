import { useState } from 'react';
import { SOURCE_LABELS } from '../components/incidentLabels';
import { BubbleGrid, Radar, Treemap } from './charts';
import RangePicker from './RangePicker';
import { useReveal } from './useReveal';
import { useConsoleData } from './useConsoleData';

const SHORT = { usb: 'USB', file_copy: 'Files', clipboard: 'Clipboard', printing: 'Print', browser_upload: 'Upload', phishing_url: 'Phish URL', phishing_email: 'Phish mail', pii_discovery: 'PII', screen_text: 'Screen', bluetooth: 'Bluetooth', network: 'Network', screenshot: 'Screenshot', webcam: 'Webcam' };
const DAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];

function Card({ cls, title, desc, children }) {
  return (
    <div className={`ac-card ${cls}`}>
      <h2 className="ac-h2">{title}</h2>
      <p className="ac-d">{desc}</p>
      {children}
    </div>
  );
}

export default function ChartsPage({ t }) {
  const on = useReveal();
  const [range, setRange] = useState('auto');
  const { data, error, loading } = useConsoleData(range);

  // The radar needs at least 3 axes, so it always plots every known source
  // (zero where nothing happened) rather than only the ones with data.
  const radarItems = Object.keys(SHORT).map((k) => ({ label: SHORT[k], value: data?.bySource.find(([s]) => s === k)?.[1] || 0 }));
  const treeItems = (data?.bySource || []).map(([k, v]) => ({ label: SOURCE_LABELS[k] || k, value: v }));
  const empty = data && data.total === 0;

  return (
    <div className="ac-pg">
      <h1 className="ac-h1">{t('Charts')}</h1>
      <p className="ac-sub">{t('Explore incident patterns across channels and time.')}</p>
      <RangePicker value={range} onChange={setRange} />
      {data?.expanded && <p className="ac-note">No incidents in the last 14 days, so this shows the {data.rangeLabel}.</p>}
      {error && <p className="ac-err">Some data failed to load: {error}</p>}
      {loading && <p className="ac-empty">Loading…</p>}
      {empty && <p className="ac-empty">No incidents in the {data.rangeLabel}, so there is nothing to chart here.</p>}
      {data && !empty && (
        <>
          <div className="ac-grid">
            <Card cls="ac-c6" title="Incident mix by source" desc={`Relative volume per source, ${data.rangeLabel}`}>
              <Radar on={on} items={radarItems} />
            </Card>
            <Card cls="ac-c6" title="When incidents happen" desc="Weekday by hour, bubble size = number of incidents (local time)">
              <BubbleGrid on={on} matrix={data.matrix} dayLabels={DAYS} />
            </Card>
          </div>
          <div className="ac-grid">
            <Card cls="ac-c12" title="Incidents by source" desc={`Share of the ${data.rangeLabel}`}>
              <Treemap on={on} items={treeItems} />
            </Card>
          </div>
        </>
      )}
    </div>
  );
}