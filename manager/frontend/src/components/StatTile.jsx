// Stat tile contract: label (sentence case, no trailing colon), value
// (semibold, proportional figures), optional note for tiles that aren't
// backed by real data yet. Status color (good/critical) is reserved for
// state that's actually true today (online/offline counts) -- placeholder
// tiles stay in muted ink so they never masquerade as live data.
export default function StatTile({ label, value, tone = 'neutral', note }) {
  const toneClass =
    tone === 'good' ? 'text-[#0ca30c]' : tone === 'critical' ? 'text-[#d03b3b]' : 'text-slate-900';

  return (
    <div className="rounded-lg border border-slate-200 bg-white p-4">
      <p className="text-xs font-semibold uppercase tracking-wide text-slate-500">{label}</p>
      <p className={`mt-1 text-2xl font-semibold ${toneClass}`}>{value}</p>
      {note && <p className="mt-1 text-xs text-slate-400">{note}</p>}
    </div>
  );
}
