import { useEffect, useLayoutEffect, useRef, useState } from 'react';

// Dependency-free SVG charts. Each takes `on` (true once the entrance
// animation should play) from useReveal(), so a page can replay them.

const reduceMotion = () => typeof matchMedia === 'function' && matchMedia('(prefers-reduced-motion: reduce)').matches;

export function CountUp({ to }) {
  const [v, setV] = useState(0);
  useEffect(() => {
    if (typeof to !== 'number') return undefined;
    if (reduceMotion()) {
      setV(to);
      return undefined;
    }
    const t0 = performance.now();
    let raf;
    const step = (t) => {
      const p = Math.min(1, (t - t0) / 900);
      setV(Math.round(to * (1 - (1 - p) ** 3)));
      if (p < 1) raf = requestAnimationFrame(step);
    };
    raf = requestAnimationFrame(step);
    return () => cancelAnimationFrame(raf);
  }, [to]);
  return typeof to === 'number' ? v : '—';
}

// A path that draws itself in. The length is measured, then the dash offset
// transitions from "all hidden" to 0.
function DrawPath({ d, on, delay = 0, stroke }) {
  const ref = useRef(null);
  const [len, setLen] = useState(0);
  useLayoutEffect(() => {
    if (ref.current && ref.current.getTotalLength) setLen(ref.current.getTotalLength());
  }, [d]);
  return (
    <path
      ref={ref}
      d={d}
      className="ac-ln"
      stroke={stroke}
      style={len ? { strokeDasharray: len, strokeDashoffset: on ? 0 : len, transitionDelay: `${delay}ms` } : undefined}
    />
  );
}

const cls = (base, on) => (on ? `${base} ac-on` : base);

export function LineChart({ labels, series, on }) {
  const W = 620, H = 200, p = 26, n = labels.length;
  const top = Math.max(4, Math.ceil(Math.max(0, ...series.flatMap((s) => s.values)) / 4) * 4);
  const X = (i) => p + (n > 1 ? (i * (W - 2 * p)) / (n - 1) : 0);
  const Y = (v) => H - p - (v / top) * (H - 2 * p);
  const path = (vals) => vals.map((v, i) => `${i ? 'L' : 'M'}${X(i).toFixed(1)} ${Y(v).toFixed(1)}`).join('');
  const first = series[0];
  const every = Math.max(1, Math.ceil(n / 5));
  return (
    <svg className="ac-ch" viewBox={`0 0 ${W} ${H}`} role="img" aria-label={series.map((s) => s.name).join(' and ')}>
      {[0, 1, 2, 3, 4].map((k) => (
        <g key={k}>
          <line className="ac-gl" x1={p} x2={W - p} y1={Y((k * top) / 4)} y2={Y((k * top) / 4)} />
          <text className="ac-ax" x="2" y={Y((k * top) / 4) + 3}>{Math.round((k * top) / 4)}</text>
        </g>
      ))}
      {labels.map((l, i) =>
        i % every === 0 ? (
          <text key={i} className="ac-ax" x={X(i)} y={H - 6} textAnchor="middle">{l}</text>
        ) : null,
      )}
      <path className={cls('ac-ar', on)} fill={first.color} d={`${path(first.values)}L${X(n - 1)} ${Y(0)}L${X(0)} ${Y(0)}Z`} />
      {series.map((s, i) => (
        <DrawPath key={s.name} d={path(s.values)} on={on} stroke={s.color} delay={i * 250} />
      ))}
      {series.map((s) =>
        s.values.map((v, i) => (
          <circle key={`${s.name}-${i}`} className={n <= 31 ? cls('ac-dp', on) : undefined} cx={X(i)} cy={Y(v)} r={n <= 31 ? 3 : 6} fill={n <= 31 ? s.color : 'transparent'} style={n <= 31 ? { transitionDelay: `${900 + i * 30}ms` } : undefined}>
            <title>{`${labels[i]} — ${s.name}: ${v}`}</title>
          </circle>
        )),
      )}
    </svg>
  );
}

// Concentric rings; each ring's arc is that item's share of the total.
export function RadialRings({ items, on }) {
  const total = items.reduce((a, i) => a + i.value, 0) || 1;
  return (
    <>
      <svg className="ac-ch" viewBox="0 0 160 160" style={{ maxWidth: 190, margin: '0 auto' }} role="img" aria-label="Share by category">
        <g transform="rotate(-90 80 80)">
          {items.map((it, i) => {
            const r = 64 - i * 12, C = 2 * Math.PI * r;
            const arc = (it.value / total) * 0.75 * C;
            return (
              <g key={it.label}>
                <circle className="ac-seg" cx="80" cy="80" r={r} stroke="var(--line)" strokeDasharray={`${C} 999`} style={{ transition: 'none' }} />
                <circle className="ac-seg" cx="80" cy="80" r={r} stroke={it.color} strokeDasharray={`${on ? arc : 0} 999`} style={{ transitionDelay: `${i * 150}ms` }} />
              </g>
            );
          })}
        </g>
      </svg>
      {items.map((it) => (
        <div className="ac-lg" key={it.label}>
          <span><i style={{ background: it.color }} />{it.label}</span>
          <b style={{ color: 'var(--ink)' }}>{Math.round((it.value / total) * 100)}%</b>
        </div>
      ))}
    </>
  );
}

export function Radar({ items, on }) {
  const cx = 150, cy = 125, R = 88, n = items.length;
  const max = Math.max(1, ...items.map((i) => i.value));
  const pt = (i, v) => {
    const a = -Math.PI / 2 + (i * 2 * Math.PI) / n;
    return [cx + Math.cos(a) * R * (v / 100), cy + Math.sin(a) * R * (v / 100)];
  };
  const ring = (k) => items.map((_, i) => pt(i, k * 25).map((x) => x.toFixed(1)).join(',')).join(' ');
  const shape = items.map((it, i) => pt(i, (it.value / max) * 100).map((x) => x.toFixed(1)).join(',')).join(' ');
  return (
    <svg className="ac-ch" viewBox="0 0 300 250" role="img" aria-label="Incident mix by source">
      {[1, 2, 3, 4].map((k) => <polygon key={k} className="ac-gl" fill="none" points={ring(k)} />)}
      {items.map((it, i) => {
        const e = pt(i, 100), l = pt(i, 120);
        return (
          <g key={it.label}>
            <line className="ac-gl" x1={cx} y1={cy} x2={e[0]} y2={e[1]} />
            <text className="ac-ax" x={l[0]} y={l[1] + 3} textAnchor="middle">{it.label}</text>
          </g>
        );
      })}
      <polygon className={cls('ac-poly', on)} points={shape} fill="var(--a1)" stroke="var(--a1)" />
    </svg>
  );
}

const TM_COLORS = ['--a1', '--a2', '--a3', '--a4', '--mute'];

export function Treemap({ items, on }) {
  const total = items.reduce((a, i) => a + i.value, 0) || 1;
  return (
    <div className="ac-tmw">
      {items.map((it, i) => (
        <div key={it.label} className={cls('ac-tm', on)} style={{ background: `var(${TM_COLORS[i % TM_COLORS.length]})`, '--g': it.value, transitionDelay: `${i * 100}ms` }}>
          {it.label}
          <small>{Math.round((it.value / total) * 100)}%</small>
        </div>
      ))}
    </div>
  );
}

export function Bars({ items, on }) {
  const max = Math.max(1, ...items.map((i) => i.value));
  return items.map((it, i) => (
    <div className="ac-row" key={it.label}>
      <span style={{ color: it.color }}>{it.label}</span>
      <div className="ac-bar">
        <div className={cls('ac-fill', on)} style={{ '--w': `${(it.value / max) * 100}%`, background: it.color, transitionDelay: `${i * 120}ms` }} />
      </div>
      <span>{it.value}</span>
    </div>
  ));
}

// 7 weekdays x 24 hours; bubble size = number of incidents in that slot.
export function BubbleGrid({ matrix, dayLabels, on }) {
  const W = 620, H = 230, px = 44, py = 18;
  const max = Math.max(1, ...matrix.flat());
  const X = (h) => px + (h * (W - px - 16)) / 23;
  const Y = (d) => py + (d * (H - py - 26)) / 6;
  const dots = [];
  matrix.forEach((row, d) =>
    row.forEach((c, h) => {
      if (c > 0) dots.push({ d, h, c });
    }),
  );
  return (
    <svg className="ac-ch" viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Incidents by weekday and hour">
      {dayLabels.map((l, d) => (
        <g key={l}>
          <line className="ac-gl" x1={px} x2={W - 16} y1={Y(d)} y2={Y(d)} />
          <text className="ac-ax" x="2" y={Y(d) + 3}>{l}</text>
        </g>
      ))}
      {[0, 6, 12, 18, 23].map((h) => (
        <text key={h} className="ac-ax" x={X(h)} y={H - 6} textAnchor="middle">{String(h).padStart(2, '0')}:00</text>
      ))}
      {dots.map((o, i) => (
        <circle key={`${o.d}-${o.h}`} className={cls('ac-dp', on)} cx={X(o.h)} cy={Y(o.d)} r={3 + 8 * Math.sqrt(o.c / max)} fill="var(--a1)" style={{ transitionDelay: `${Math.min(i * 22, 900)}ms` }}>
          <title>{`${dayLabels[o.d]} ${String(o.h).padStart(2, '0')}:00 — ${o.c}`}</title>
        </circle>
      ))}
    </svg>
  );
}
