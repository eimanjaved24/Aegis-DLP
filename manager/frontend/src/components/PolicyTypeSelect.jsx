import { useEffect, useId, useMemo, useRef, useState } from 'react';
import { MODE_LABELS, POLICY_TYPE_GROUPS, POLICY_TYPES } from '../lib/policyTypes';

const BADGE_CLASS = {
  monitor: 'bg-emerald-100 text-emerald-800',
  enforce: 'bg-amber-100 text-amber-800',
  legacy: 'bg-slate-100 text-slate-600',
};

export function ModeBadge({ mode }) {
  return (
    <span className={`shrink-0 rounded px-2 py-0.5 text-[11px] font-medium ${BADGE_CLASS[mode]}`}>
      {MODE_LABELS[mode]}
    </span>
  );
}

// Grouped, keyboard-accessible type picker. The list opens in the page flow
// (not a floating popup) so the modal's scroll area never clips it.
// `unavailableLabel` is shown when the current value is not in the list
// (e.g. detect_screen_text on an existing policy).
export default function PolicyTypeSelect({ value, onChange, unavailableLabel }) {
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(0);
  const rootRef = useRef(null);
  const listId = useId();

  const indexByValue = useMemo(() => new Map(POLICY_TYPES.map((t, i) => [t.value, i])), []);
  const selected = POLICY_TYPES.find((t) => t.value === value);

  useEffect(() => {
    if (!open) return undefined;
    function onDocMouseDown(e) {
      if (rootRef.current && !rootRef.current.contains(e.target)) setOpen(false);
    }
    document.addEventListener('mousedown', onDocMouseDown);
    return () => document.removeEventListener('mousedown', onDocMouseDown);
  }, [open]);

  useEffect(() => {
    if (open) document.getElementById(`${listId}-${active}`)?.scrollIntoView({ block: 'nearest' });
  }, [open, active, listId]);

  function toggle() {
    if (!open) setActive(indexByValue.get(value) ?? 0);
    setOpen((o) => !o);
  }

  function choose(item) {
    onChange(item.value);
    setOpen(false);
  }

  function handleKeyDown(e) {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      if (!open) {
        toggle();
        return;
      }
      const step = e.key === 'ArrowDown' ? 1 : -1;
      setActive((i) => (i + step + POLICY_TYPES.length) % POLICY_TYPES.length);
    } else if (e.key === 'Enter' && open) {
      e.preventDefault();
      choose(POLICY_TYPES[active]);
    } else if (e.key === 'Escape' && open) {
      e.stopPropagation();
      setOpen(false);
    }
  }

  return (
    <div ref={rootRef}>
      <button
        type="button"
        role="combobox"
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-controls={listId}
        aria-activedescendant={open ? `${listId}-${active}` : undefined}
        onClick={toggle}
        onKeyDown={handleKeyDown}
        className="flex w-full items-center justify-between gap-2 rounded-md border border-slate-300 px-3 py-2 text-left text-sm"
      >
        <span className={selected ? '' : 'italic text-slate-500'}>
          {selected ? selected.label : unavailableLabel || 'Select a policy type'}
        </span>
        <span className="flex items-center gap-2">
          {selected && <ModeBadge mode={selected.mode} />}
          <span aria-hidden="true" className="text-xs text-slate-400">{open ? '▲' : '▼'}</span>
        </span>
      </button>

      {open && (
        <div
          id={listId}
          role="listbox"
          className="mt-1 max-h-80 overflow-y-auto rounded-md border border-slate-300"
        >
          {POLICY_TYPE_GROUPS.map((group) => (
            <div key={group.label} role="group" aria-label={group.label}>
              <div className="px-3 pb-1 pt-2 text-[11px] font-medium uppercase tracking-wide text-slate-400">
                {group.label}
              </div>
              {group.items.map((item) => {
                const index = indexByValue.get(item.value);
                return (
                  <div
                    key={item.value}
                    id={`${listId}-${index}`}
                    role="option"
                    aria-selected={item.value === value}
                    onMouseEnter={() => setActive(index)}
                    onClick={() => choose(item)}
                    className={`flex cursor-pointer items-center justify-between gap-2 px-3 py-1.5 text-sm ${
                      index === active ? 'bg-slate-100' : ''
                    } ${item.value === value ? 'font-medium' : ''}`}
                  >
                    <span>{item.label}</span>
                    <ModeBadge mode={item.mode} />
                  </div>
                );
              })}
            </div>
          ))}
        </div>
      )}

      {selected && <p className="mt-2 text-xs text-slate-500">{selected.desc}</p>}
    </div>
  );
}