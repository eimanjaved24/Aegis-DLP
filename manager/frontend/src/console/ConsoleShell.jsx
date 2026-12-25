import { useEffect, useRef, useState, useSyncExternalStore } from 'react';
import {
  Activity, BarChart3, Bell, Bluetooth, Camera, ClipboardCheck, Circle, FileText, Globe, History,
  LayoutDashboard, Lock, MapPin, MessageSquare, Monitor, Network, Printer, ScrollText, ShieldAlert, TriangleAlert, Usb, Users,
} from 'lucide-react';
import AegisLogo from '../components/AegisLogo';
import { isReading, onReadingChange } from '../lib/api';
import { supabase } from '../supabaseClient';
import './console.css';
import './legacy.css';
import './readability.css';
import ChartsPage from './ChartsPage';
import ConsoleDashboard from './ConsoleDashboard';
import { makeT } from './i18n';
import { THEMES, useConsolePrefs } from './prefs';
import LiveMap from './LiveMap';
// Which sidebar group each tab id belongs to. Tabs the App adds later that are
// not listed here still appear, under "MORE", so nothing silently disappears.
const GROUPS = [
  ['OVERVIEW', ['dashboard', 'charts', 'live-map', 'incidents', 'ueba', 'central-security']],
  ['PROTECTION', ['endpoints', 'policies', 'file-activity', 'browser-activity', 'print-activity', 'usb-devices', 'bluetooth-devices', 'screenshot-activity', 'webcam-security', 'email-dlp', 'network', 'enforcement']],
  ['ADMIN', ['reports', 'notifications', 'login-history', 'audit-log', 'users', 'security']],
];
const CONSOLE_TABS = new Set(['dashboard', 'charts', 'live-map']);

// One icon per sidebar tab. Tabs not listed here fall back to a small circle.
const NAV_ICONS = {
  dashboard: LayoutDashboard,
  charts: Activity,
  'live-map': MapPin,
  incidents: TriangleAlert,
  'central-security': ShieldAlert,
  endpoints: Monitor,
  policies: ClipboardCheck,
  'file-activity': FileText,
  'browser-activity': Globe,
  'print-activity': Printer,
  'usb-devices': Usb,
  'bluetooth-devices': Bluetooth,
  'screenshot-activity': Camera,
  network: Network,
  reports: BarChart3,
  notifications: Bell,
  'login-history': History,
  'audit-log': ScrollText,
  users: Users,
  security: Lock,
};

// Open-incident count for the sidebar badge (readable by every role).
function useOpenIncidents() {
  const [n, setN] = useState(null);
  useEffect(() => {
    let alive = true;
    const load = async () => {
      const { count } = await supabase.from('incidents').select('id', { count: 'exact', head: true }).eq('status', 'open');
      if (alive) setN(count ?? null);
    };
    load();
    const id = setInterval(load, 60000);
    return () => {
      alive = false;
      clearInterval(id);
    };
  }, []);
  return n;
}

function Opts({ name, value, list, onPick, t }) {
  return (
    <div className="ac-opts">
      {list.map(([v, label, dot]) => (
        <button key={v} type="button" className="ac-opt" aria-pressed={value === v} onClick={() => onPick(name, v)}>
          {dot && <i className="ac-dotc" style={{ background: dot }} />}
          {t(label)}
        </button>
      ))}
    </div>
  );
}

export default function ConsoleShell({ tabs, tab, onTab, onSignOut, extras, assistant: Assistant, children }) {
  const { prefs, set, reset } = useConsolePrefs();
  const t = makeT(prefs.lang);
  const [drawer, setDrawer] = useState(false);
  const [replay, setReplay] = useState(0);
  const [q, setQ] = useState('');
  const search = useRef(null);
  // The Triage Assistant is a side panel over any page. It stays mounted once opened, so closing it keeps the conversation.
  const [assistant, setAssistant] = useState({ used: false, open: false });
  const assistantButton = useRef(null);
  const openIncidents = useOpenIncidents();
  const updating = useSyncExternalStore(onReadingChange, isReading);

  // Ctrl/Cmd+K focuses the jump box; Escape closes the drawer.
  useEffect(() => {
    const onKey = (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        search.current?.focus();
      } else if (e.key === 'Escape') {
        setDrawer(false);
      }
    };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, []);

  const byId = new Map(tabs.map((x) => [x.id, x]));
  const known = new Set(GROUPS.flatMap((g) => g[1]));
  const groups = GROUPS.map(([name, ids]) => [name, ids.map((id) => byId.get(id)).filter(Boolean)]);
  const extra = tabs.filter((x) => !known.has(x.id));
  if (extra.length) groups.push(['MORE', extra]);

  const needle = q.trim().toLowerCase();
  const hits = needle ? tabs.filter((x) => t(x.label).toLowerCase().includes(needle)).slice(0, 6) : [];
  const go = (id) => {
    onTab(id);
    setQ('');
  };

  return (
    <div
      className="ac"
      data-mode={prefs.mode}
      data-theme={prefs.theme}
      data-density={prefs.density}
      data-layout={prefs.layout}
      data-container={prefs.container}
      dir={prefs.dir}
      lang={prefs.lang}
    >
      <div className="ac-bg" aria-hidden="true">
        <span className="ac-bg-grid" />
        <span className="ac-bg-scan" />
        <span className="ac-bg-orb o1" />
        <span className="ac-bg-orb o2" />
      </div>
      {updating && <div className="ac-updating" role="status" aria-label={t('Updating…')} />}
      <div className="ac-app">
        <aside className="ac-side" aria-label="Main navigation">
          <div className="ac-brand">
            <AegisLogo variant="horizontal" size={44} detail="full" plate={prefs.mode === 'light'} />
          </div>
          {groups.map(([name, items]) =>
            items.length === 0 ? null : (
              <div key={name} style={{ display: 'contents' }}>
                <div className="ac-grp">{t(name)}</div>
                {items.map((x) => {
                  const Icon = NAV_ICONS[x.id] || Circle;
                  return (
                    <button key={x.id} type="button" className={`ac-nav${tab === x.id ? ' act' : ''}`} aria-current={tab === x.id ? 'page' : undefined} onClick={() => onTab(x.id)}>
                      <Icon className="ac-ni" aria-hidden="true" />
                      {t(x.label)}
                      {x.id === 'incidents' && openIncidents > 0 && <b className="hot">{openIncidents}</b>}
                    </button>
                  );
                })}
              </div>
            ),
          )}
        </aside>

        <main className="ac-main">
          <div className="ac-top">
            <div className="ac-sw">
              <input
                ref={search}
                className="ac-search"
                placeholder={`${t('Search or jump to…')} (Ctrl K)`}
                aria-label={t('Search or jump to…')}
                value={q}
                onChange={(e) => setQ(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' && hits[0]) go(hits[0].id);
                  if (e.key === 'Escape') setQ('');
                }}
              />
              {hits.length > 0 && (
                <div className="ac-hits">
                  {hits.map((h) => (
                    <button key={h.id} type="button" className="ac-hit" onClick={() => go(h.id)}>{t(h.label)}</button>
                  ))}
                </div>
              )}
            </div>
            <span className="ac-sp" />
            {Assistant && (
              <button ref={assistantButton} className="ac-btn ghost" type="button" aria-label={t('Triage Assistant')} title={t('Triage Assistant')} aria-expanded={assistant.open} onClick={() => setAssistant({ used: true, open: !assistant.open })}>
                <MessageSquare size={16} aria-hidden="true" style={{ display: 'inline', verticalAlign: '-3px', marginInlineEnd: 6 }} />
                {t('Assistant')}
              </button>
            )}
            <button className="ac-btn ghost" type="button" onClick={() => set('mode', prefs.mode === 'light' ? 'dark' : 'light')}>
              {t(prefs.mode === 'light' ? 'Dark mode' : 'Light mode')}
            </button>
            <button className="ac-btn ghost" type="button" onClick={() => setDrawer(true)}>{t('Customize')}</button>
            {CONSOLE_TABS.has(tab) && <button className="ac-btn" type="button" onClick={() => setReplay((n) => n + 1)}>{t('Replay')}</button>}
            {extras && <div className="ac-chip">{extras}</div>}
            <button className="ac-btn ghost" type="button" onClick={onSignOut}>{t('Sign out')}</button>
          </div>

          {tab === 'dashboard' && <ConsoleDashboard key={replay} t={t} />}
          {tab === 'charts' && <ChartsPage key={replay} t={t} />}
          {tab === 'live-map' && <LiveMap key={replay} t={t} />}
          {!CONSOLE_TABS.has(tab) && <div className="ac-legacy">{children}</div>}
        </main>
      </div>

      {Assistant && assistant.used && (
        <div className="ac-legacy" style={{ padding: 0 }}>
          <Assistant open={assistant.open} onClose={() => { setAssistant({ used: true, open: false }); assistantButton.current?.focus(); }} />
        </div>
      )}

      <div className={`ac-scrim${drawer ? ' open' : ''}`} onClick={() => setDrawer(false)} />
      <div className={`ac-drawer${drawer ? ' open' : ''}`} role="dialog" aria-modal="true" aria-label={t('Customize')} aria-hidden={!drawer}>
        <h2 style={{ fontSize: 15, display: 'flex', justifyContent: 'space-between', margin: 0 }}>
          {t('Customize')}
          <button className="ac-x" type="button" aria-label="Close" onClick={() => setDrawer(false)}>✕</button>
        </h2>
        <p className="ac-d">{t('Changes apply instantly and are remembered.')}</p>
        <h3>{t('Mode')}</h3>
        <Opts t={t} name="mode" value={prefs.mode} onPick={set} list={[['light', 'Light'], ['dark', 'Dark']]} />
        <h3>{t('Color theme')}</h3>
        <Opts t={t} name="theme" value={prefs.theme} onPick={set} list={THEMES} />
        <h3>{t('Density')}</h3>
        <Opts t={t} name="density" value={prefs.density} onPick={set} list={[['compact', 'Compact'], ['comfortable', 'Comfortable'], ['spacious', 'Spacious']]} />
        <h3>{t('Layout')}</h3>
        <Opts t={t} name="layout" value={prefs.layout} onPick={set} list={[['sidebar', 'Sidebar'], ['topnav', 'Top nav']]} />
        <h3>{t('Container')}</h3>
        <Opts t={t} name="container" value={prefs.container} onPick={set} list={[['fluid', 'Fluid'], ['boxed', 'Boxed']]} />
        <h3>{t('Direction')}</h3>
        <Opts t={t} name="dir" value={prefs.dir} onPick={set} list={[['ltr', 'LTR'], ['rtl', 'RTL']]} />
        <h3>{t('Language')}</h3>
        <Opts t={t} name="lang" value={prefs.lang} onPick={set} list={[['en', 'English'], ['de', 'Deutsch'], ['fr', 'Français']]} />
        <button className="ac-opt" type="button" style={{ width: '100%', flex: 'none', marginTop: 14 }} onClick={reset}>{t('Reset to default')}</button>
      </div>
    </div>
  );
}