import { RANGES } from './useConsoleData';

const label = (r) => (r === 'auto' ? 'Auto' : r === 'all' ? 'All time' : `${r} days`);

// Time-range selector shared by the Dashboard and Charts pages.
export default function RangePicker({ value, onChange }) {
  return (
    <div className="ac-range" role="group" aria-label="Time range">
      {RANGES.map((r) => (
        <button key={r} type="button" className="ac-opt" aria-pressed={value === r} onClick={() => onChange(r)}>
          {label(r)}
        </button>
      ))}
    </div>
  );
}
