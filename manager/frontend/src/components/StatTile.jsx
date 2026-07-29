// Stat tile contract: label (sentence case, no trailing colon), value
// (semibold, proportional figures), optional note for tiles that aren't
// backed by real data yet. Status color (good/critical) is reserved for
// state that's actually true today (online/offline counts) -- placeholder
// tiles stay in muted ink so they never masquerade as live data.
export default function StatTile({ label, value, tone = 'neutral', note }) {
  const toneClass =
    tone === 'good' ? 'text-[#34d399]' : tone === 'critical' ? 'text-[#f87171]' : 'text-ink';

  return (
    <div className="rounded-lg border border-line bg-surface-2 p-4">
      <p className="text-xs font-semibold uppercase tracking-wide text-ink-muted">{label}</p>
      <p className={`mt-1 text-2xl font-semibold ${toneClass}`}>{value}</p>
      {note && <p className="mt-1 text-xs text-ink-faint">{note}</p>}
    </div>
  );
}