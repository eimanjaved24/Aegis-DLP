import { useEffect, useId, useRef, useState } from 'react';
import './AuthLayout.css';

/* ---------- shield artwork ---------- */

const ACCENT_CELLS = {
  '22,-11': '#C8F169',
  '0,22': '#C8F169',
  '0,-33': '#E1FFEF',
  '11,-11': '#E1FFEF',
  '22,0': '#E1FFEF',
};

function buildCells() {
  const cells = [];
  [0, 11, 22, 33].forEach((x) => {
    for (let y = -66; y < 66; y += 11) {
      if (y + 8.5 < -58 || y > 62) continue;
      const twinkle = Math.random() < 0.2;
      cells.push({
        key: `${x},${y}`,
        x,
        y,
        fill: ACCENT_CELLS[`${x},${y}`] || '#3EE6A8',
        style: {
          '--o': Math.max(0.12, 1 - 0.88 * ((x + 4.25) / 42)).toFixed(2),
          '--d': `${(1.0 + (x / 33) * 0.5 + ((y + 66) / 130) * 0.5).toFixed(2)}s`,
          ...(twinkle && {
            '--t': `${(3 + Math.random() * 3).toFixed(1)}s`,
            '--td': `${(3.2 + Math.random() * 3).toFixed(1)}s`,
          }),
        },
        twinkle,
      });
    }
  });
  return cells;
}

export function LoginMark({ cells, className = '', unlocked = false, svgRef }) {
  // Own gradient / clip ids per instance, since the page renders two marks
  // (big one on the brand side, compact one for small screens).
  const p = `aegl${useId().replace(/[^a-zA-Z0-9]/g, '')}`;
  const cls = `${className} ${unlocked ? 'unlocked' : ''}`.trim() || undefined;
  return (
    <svg ref={svgRef} className={cls} viewBox="-48 -66 96 138" role="img" aria-label="Aegis DLP shield">
      <defs>
        <linearGradient id={`${p}-g`} x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#3EE6A8" />
          <stop offset="1" stopColor="#0EA571" />
        </linearGradient>
        <clipPath id={`${p}-c`}>
          <path d="M0 -56 L40 -42 V4 C40 32 22 50 0 62 Z" />
        </clipPath>
      </defs>
      <path
        className="rim"
        pathLength="1"
        d="M0 -56 L40 -42 V4 C40 32 22 50 0 62 C-22 50 -40 32 -40 4 V-42 Z"
        transform="scale(1.1)"
        fill="none"
        stroke="#3EE6A8"
        strokeWidth="1.4"
        opacity=".6"
      />
      <g fill="#3EE6A8" opacity=".9">
        {[
          [0, -61.6],
          [44, -46.2],
          [-44, -46.2],
          [44, 4.4],
          [-44, 4.4],
          [0, 68.2],
        ].map(([cx, cy], i) => (
          <circle key={i} className="rivet" style={{ '--i': i }} cx={cx} cy={cy} r="2" />
        ))}
      </g>
      <path className="lh" d="M0 -56 L-40 -42 V4 C-40 32 -22 50 0 62 Z" fill={`url(#${p}-g)`} />
      <g clipPath={`url(#${p}-c)`}>
        <g>
          {cells.map((c) => (
            <rect
              key={c.key}
              className={c.twinkle ? 'cell tw' : 'cell'}
              style={c.style}
              x={c.x}
              y={c.y}
              width="8.5"
              height="8.5"
              rx="1"
              fill={c.fill}
            />
          ))}
        </g>
        <line className="scan" x1="0" y1="-2" x2="36" y2="-2" stroke="#F0FFF7" strokeWidth="1.2" opacity=".85" />
        <g className="tile" style={{ '--i': 0 }}>
          <rect x="11" y="-33" width="19.5" height="19.5" rx="2.8" fill="#06100C" stroke="#3EE6A8" strokeWidth=".9" />
          <g
            transform="translate(20.75,-23.25) scale(.95)"
            fill="none"
            stroke="#E1FFEF"
            strokeWidth="1.3"
            strokeLinecap="round"
            strokeLinejoin="round"
          >
            <path d="M-5 0 H5 M-1 0 L1.2 -3 H3.2 M0 0 L2 3 H4" />
            <circle cx="-5" cy="0" r="1.2" fill="#E1FFEF" />
          </g>
        </g>
        <g className="tile" style={{ '--i': 1 }}>
          <rect x="11" y="11" width="19.5" height="19.5" rx="2.8" fill="#06100C" stroke="#3EE6A8" strokeWidth=".9" />
          <g
            transform="translate(20.75,20.75)"
            fill="none"
            stroke="#E1FFEF"
            strokeWidth="1.3"
            strokeLinecap="round"
            strokeLinejoin="round"
          >
            <path d="M-3.5 -5 H1 L3.8 -2.2 V5 H-3.5 Z" />
            <path d="M1 -5 V-2.2 H3.8" />
          </g>
        </g>
      </g>
      <path
        className="dot"
        d="M-6.75 11 H2 L8 -2"
        fill="none"
        stroke="#F0FFF7"
        strokeWidth="1.1"
        strokeLinejoin="round"
        opacity=".75"
      />
      <circle className="dot" cx="8" cy="-2" r="1.8" fill="#06100C" stroke="#F0FFF7" strokeWidth="1" />
      <circle className="dot" cx="36" cy="-2" r="2.2" fill="#F0FFF7" />
      <circle className="ping" cx="36" cy="-2" r="2.2" fill="none" stroke="#3EE6A8" strokeWidth=".8" />
      <g transform="translate(-18 3) scale(1.25) translate(18 -3)">
        <path
          className="shackle"
          d="M-23 2 V-4 a5 5 0 0 1 10 0 V2"
          fill="none"
          stroke="#06100C"
          strokeWidth="3.2"
          strokeLinecap="round"
        />
        <rect x="-27" y="2" width="18" height="15" rx="3" fill="#06100C" />
        <circle cx="-18" cy="9.5" r="2" fill="#B6F7D8" />
      </g>
    </svg>
  );
}

/* ---------- sample activity feed ---------- */

const FEED_EVENTS = [
  ['USB write blocked on LAB-PC-07', '#F87171'],
  ['Clipboard paste held: ID number pattern', '#FBBF24'],
  ['Upload to personal cloud stopped', '#F87171'],
  ['UEBA: after-hours file access flagged', '#FBBF24'],
  ['Print job logged, 14 pages', '#3EE6A8'],
  ['Phishing link blocked in browser', '#F87171'],
  ['Bluetooth transfer allowed by policy', '#3EE6A8'],
  ['Agent online: FIN-LT-22', '#3EE6A8'],
];

function feedItem(id, fresh) {
  const [text, color] = FEED_EVENTS[id % FEED_EVENTS.length];
  return { id, text, color, fresh };
}


/* ---------- ambient background + key points ---------- */

// Faint data packets travelling along the 48px grid lines. `k` is the grid
// line index (x or y = k * 48px), `t` the seconds per pass, `d` the delay.
const PACKETS = [
  { dir: 'h', k: 2, t: 9, d: 1.2 },
  { dir: 'h', k: 5, t: 12, d: 4.5 },
  { dir: 'h', k: 8, t: 10, d: 7.8 },
  { dir: 'h', k: 11, t: 13, d: 2.6 },
  { dir: 'v', k: 2, t: 11, d: 3.1 },
  { dir: 'v', k: 5, t: 9, d: 6.2 },
  { dir: 'v', k: 8, t: 12, d: 0.9 },
  { dir: 'v', k: 10, t: 10, d: 8.4 },
];

// Glowing nodes on grid crossings that pulse slowly. [column, row, delay].
const NODES = [
  [2, 3, 0],
  [8, 2, 1.1],
  [10, 7, 2.2],
  [3, 9, 0.6],
  [6, 12, 1.7],
  [9, 5, 2.9],
];

const iconProps = {
  width: 18,
  height: 18,
  viewBox: '0 0 24 24',
  fill: 'none',
  stroke: 'currentColor',
  strokeWidth: 1.7,
  strokeLinecap: 'round',
  strokeLinejoin: 'round',
  'aria-hidden': true,
};

const POINTS = [
  {
    label: 'Policy enforcement',
    sub: 'Block, hold or allow',
    icon: (
      <svg {...iconProps}>
        <path d="M12 3 4.5 6v5.5c0 4.4 3 7.6 7.5 9.5 4.5-1.9 7.5-5.1 7.5-9.5V6L12 3Z" />
        <path d="m9 12 2.2 2.2L15.5 10" />
      </svg>
    ),
  },
  {
    label: 'Real-time alerts',
    sub: 'Incidents as they happen',
    icon: (
      <svg {...iconProps}>
        <path d="M6 9a6 6 0 1 1 12 0c0 6 2.5 7.5 2.5 7.5h-17S6 15 6 9Z" />
        <path d="M10 20a2 2 0 0 0 4 0" />
      </svg>
    ),
  },
  {
    label: 'Audit trail',
    sub: 'Every action logged',
    icon: (
      <svg {...iconProps}>
        <path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8l-5-5Z" />
        <path d="M14 3v5h5M9 13h6M9 17h6" />
      </svg>
    ),
  },
];

/**
 * Shared split-screen shell for every signed-out screen: animated brand panel
 * on the left, the card (children) on the right. Children render inside the
 * card, below the compact logo that shows on small screens.
 *
 *   unlocked  opens the shield's padlock (success state)
 *   cardRef   lets the page shake the card on errors (see useShake)
 */
export default function AuthLayout({ children, unlocked = false, cardRef }) {
  const [cells] = useState(buildCells);
  const [feed, setFeed] = useState(() => [feedItem(2, false), feedItem(1, false), feedItem(0, false)]);
  const nextFeedId = useRef(3);
  const brandRef = useRef(null);
  const markRef = useRef(null);

  // Sample activity feed: a new line slides in every 2.8s.
  useEffect(() => {
    if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return undefined;
    const t = setInterval(() => {
      if (document.hidden) return;
      const id = nextFeedId.current++;
      setFeed((prev) => [feedItem(id, true), ...prev].slice(0, 3));
    }, 2800);
    return () => clearInterval(t);
  }, []);

  // Gentle tilt of the shield that follows the pointer.
  function handleTilt(e) {
    const brand = brandRef.current;
    const mark = markRef.current;
    if (!brand || !mark) return;
    const b = brand.getBoundingClientRect();
    const px = (e.clientX - b.left) / b.width - 0.5;
    const py = (e.clientY - b.top) / b.height - 0.5;
    mark.style.setProperty('--ry', `${(px * 10).toFixed(1)}deg`);
    mark.style.setProperty('--rx', `${(-py * 8).toFixed(1)}deg`);
  }
  function resetTilt() {
    markRef.current?.style.setProperty('--ry', '0deg');
    markRef.current?.style.setProperty('--rx', '0deg');
  }

  return (
    <div className="al">
      <main className="wrap">
        <section
          className="brand"
          aria-label="Aegis DLP"
          ref={brandRef}
          onPointerMove={handleTilt}
          onPointerLeave={resetTilt}
        >
          <div className="ambient" aria-hidden="true">
            <span className="sweep" />
            {PACKETS.map((p, i) => (
              <span
                key={i}
                className={`packet ${p.dir}`}
                style={{ '--k': p.k, '--t': `${p.t}s`, '--d': `${p.d}s` }}
              />
            ))}
            {NODES.map(([c, r, d], i) => (
              <span key={i} className="node" style={{ '--c': c, '--r': r, '--nd': `${d}s` }} />
            ))}
          </div>
          <LoginMark className="mark" cells={cells} unlocked={unlocked} svgRef={markRef} />
          <h1 className="word">
            AEGIS <span>DLP</span>
          </h1>
          <p className="tag">Endpoint data loss prevention</p>
          <p className="desc">
            See and control how sensitive data leaves your endpoints. Detect risky activity, enforce policy and keep a
            full audit trail from one console.
          </p>
          <ul className="chips">
            {['USB', 'Clipboard', 'Print', 'Browser upload', 'Bluetooth', 'Network', 'PII discovery'].map((c) => (
              <li key={c}>{c}</li>
            ))}
          </ul>
          <ul className="points">
            {POINTS.map((p, i) => (
              <li key={p.label} style={{ '--i': i }}>
                {p.icon}
                <b>{p.label}</b>
                <small>{p.sub}</small>
              </li>
            ))}
          </ul>
          <div className="feed">
            <h3>Sample activity</h3>
            <ul aria-hidden="true">
              {feed.map((f) => (
                <li key={f.id} className={f.fresh ? 'in' : undefined} style={{ '--c': f.color }}>
                  {f.text}
                </li>
              ))}
            </ul>
          </div>
        </section>

        <section className="auth">
          <span className="orb o1" aria-hidden="true" />
          <span className="orb o2" aria-hidden="true" />
          <span className="radar" aria-hidden="true" />
          <div className="card" ref={cardRef}>
            <div className="mlogo">
              <LoginMark cells={cells} unlocked={unlocked} />
              <b>
                AEGIS <span>DLP</span>
              </b>
            </div>
            {children}
          </div>
        </section>
      </main>
    </div>
  );
}