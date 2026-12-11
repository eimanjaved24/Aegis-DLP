import { useId } from 'react';

/**
 * Aegis-DLP logo for the admin dashboard.
 *
 *   <AegisLogo variant="horizontal" size={32} />      sidebar header
 *   <AegisLogo variant="stacked" size={96} tagline /> login page
 *   <AegisMark size={28} />                            collapsed sidebar, small spots
 *
 * Text colors come from CSS variables with dark-theme fallbacks, so the wordmark
 * follows your theme tokens:
 *   --text (#E6EAF2)   --accent (#22D3EE)   --text-muted (#8B97AD)
 * Shield colours come from three optional CSS variables, so the logo can follow
 * your theme. If they are not set, the original brand colours are used:
 *   --logo-1 (#22D3EE, main)   --logo-2 (#3B82F6, gradient end)   --logo-3 (#6366F1, accent squares)
 *
 * On a LIGHT background pass `plate`: it puts a dark shield behind the artwork so
 * the fading data squares stay visible (the art is designed for dark backgrounds).
 * Pair it with a dark --text. Default is off, so nothing changes unless you ask.
 */

const C1 = 'var(--logo-1, #22D3EE)';
const C2 = 'var(--logo-2, #3B82F6)';
const C3 = 'var(--logo-3, #6366F1)';
const PALE = 'color-mix(in srgb, var(--logo-1, #22D3EE) 22%, white)';
const PALER = 'color-mix(in srgb, var(--logo-1, #22D3EE) 10%, white)';

const ACCENT_CELLS = {
  '22,-11': C3,
  '0,22': C3,
  '0,-33': PALE,
  '11,-11': PALE,
  '22,0': PALE,
};

// The data half of the shield: a grid of squares that fades out to the right.
const CELLS = [];
for (const x of [0, 11, 22, 33]) {
  for (let y = -66; y < 66; y += 11) {
    if (y + 8.5 < -58 || y > 62) continue;
    CELLS.push({
      x,
      y,
      opacity: Math.max(0.12, 1 - 0.88 * ((x + 4.25) / 42)),
      fill: ACCENT_CELLS[`${x},${y}`] || C1,
    });
  }
}

// Dark shield silhouette used behind the art on light backgrounds.
function Plate({ scale = 1 }) {
  return (
    <path
      d="M0 -56 L40 -42 V4 C40 32 22 50 0 62 C-22 50 -40 32 -40 4 V-42 Z"
      transform={`scale(${scale})`}
      fill="#0B0F17"
    />
  );
}

function Defs({ p }) {
  return (
    <defs>
      <linearGradient id={`${p}-g1`} x1="0" y1="0" x2="1" y2="1">
        <stop offset="0" style={{ stopColor: C1 }} />
        <stop offset="1" style={{ stopColor: C2 }} />
      </linearGradient>
      <clipPath id={`${p}-rclip`}>
        <path d="M0 -56 L40 -42 V4 C40 32 22 50 0 62 Z" />
      </clipPath>
    </defs>
  );
}

function Halves({ p }) {
  return (
    <>
      <path d="M0 -56 L-40 -42 V4 C-40 32 -22 50 0 62 Z" fill={`url(#${p}-g1)`} />
      <g clipPath={`url(#${p}-rclip)`}>
        {CELLS.map((c) => (
          <rect
            key={`${c.x},${c.y}`}
            x={c.x}
            y={c.y}
            width="8.5"
            height="8.5"
            rx="1"
            fill={c.fill}
            opacity={c.opacity.toFixed(2)}
          />
        ))}
      </g>
    </>
  );
}

function FullMark({ p, plate }) {
  const glyph = { fill: 'none', stroke: PALE, strokeWidth: 1.3, strokeLinecap: 'round', strokeLinejoin: 'round' };
  return (
    <>
      {plate && <Plate scale={1.1} />}
      <path
        d="M0 -56 L40 -42 V4 C40 32 22 50 0 62 C-22 50 -40 32 -40 4 V-42 Z"
        transform="scale(1.1)"
        fill="none"
        stroke={C1}
        strokeWidth="1.4"
        opacity="0.6"
      />
      <g fill={C1} opacity="0.9">
        {[[0, -61.6], [44, -46.2], [-44, -46.2], [44, 4.4], [-44, 4.4], [0, 68.2]].map(([cx, cy]) => (
          <circle key={`${cx},${cy}`} cx={cx} cy={cy} r="2" />
        ))}
      </g>
      <Halves p={p} />
      <g clipPath={`url(#${p}-rclip)`}>
        <line x1="0" y1="-2" x2="36" y2="-2" stroke={PALER} strokeWidth="1.2" opacity="0.85" />
        <rect x="11" y="-33" width="19.5" height="19.5" rx="2.8" fill="#0B0F17" stroke={C1} strokeWidth="0.9" />
        <g transform="translate(20.75,-23.25) scale(0.95)" {...glyph}>
          <path d="M-5 0 H5 M-1 0 L1.2 -3 H3.2 M0 0 L2 3 H4" />
          <circle cx="-5" cy="0" r="1.2" fill={PALE} />
        </g>
        <rect x="11" y="11" width="19.5" height="19.5" rx="2.8" fill="#0B0F17" stroke={C1} strokeWidth="0.9" />
        <g transform="translate(20.75,20.75)" {...glyph}>
          <path d="M-3.5 -5 H1 L3.8 -2.2 V5 H-3.5 Z" />
          <path d="M1 -5 V-2.2 H3.8" />
        </g>
      </g>
      <path d="M-6.75 11 H2 L8 -2" fill="none" stroke={PALER} strokeWidth="1.1" strokeLinejoin="round" opacity="0.75" />
      <circle cx="8" cy="-2" r="1.8" fill="#0B0F17" stroke={PALER} strokeWidth="1" />
      <circle cx="36" cy="-2" r="2.2" fill={PALER} />
      <g transform="translate(-18 3) scale(1.25) translate(18 -3)">
        <path d="M-23 2 V-4 a5 5 0 0 1 10 0 V2" fill="none" stroke="#0B0F17" strokeWidth="3.2" strokeLinecap="round" />
        <rect x="-27" y="2" width="18" height="15" rx="3" fill="#0B0F17" />
        <circle cx="-18" cy="9.5" r="2" fill={C1} />
      </g>
    </>
  );
}

/**
 * The shield on its own. `size` is the height in px.
 * detail: 'auto' (simple halves under 36px), 'full', or 'simple'.
 */
export function AegisMark({ size = 40, detail = 'auto', className, style, title = 'Aegis DLP', plate = false }) {
  const p = `aegis${useId().replace(/[^a-zA-Z0-9]/g, '')}`;
  const simple = detail === 'simple' || (detail === 'auto' && size < 36);
  const viewBox = simple ? '-42 -58 84 122' : '-48 -66 96 138';
  const aspect = simple ? 84 / 122 : 96 / 138;
  return (
    <svg
      role="img"
      aria-label={title}
      viewBox={viewBox}
      height={size}
      width={Math.round(size * aspect)}
      className={className}
      style={{ flex: 'none', ...style }}
    >
      <Defs p={p} />
      {simple ? (
        <>
          {plate && <Plate />}
          <Halves p={p} />
        </>
      ) : (
        <FullMark p={p} plate={plate} />
      )}
    </svg>
  );
}

const colors = {
  text: 'var(--text, #E6EAF2)',
  accent: 'var(--accent, #22D3EE)',
  muted: 'var(--text-muted, #8B97AD)',
};

/**
 * Shield + wordmark.
 * variant: 'horizontal' (default) | 'stacked' | 'mark'
 * size: height of the shield in px; the text scales with it.
 */
export default function AegisLogo({
  variant = 'horizontal',
  size = 40,
  tagline = false,
  plate = false,
  detail = 'auto',
  className,
  style,
}) {
  if (variant === 'mark') return <AegisMark size={size} detail={detail} plate={plate} className={className} style={style} />;

  const stacked = variant === 'stacked';
  const wordSize = stacked ? size * 0.26 : size * 0.4;

  return (
    <div
      className={className}
      style={{
        display: 'inline-flex',
        flexDirection: stacked ? 'column' : 'row',
        alignItems: 'center',
        gap: stacked ? size * 0.14 : size * 0.3,
        fontFamily: "Inter, 'Segoe UI', system-ui, sans-serif",
        ...style,
      }}
    >
      <AegisMark size={size} detail={detail} plate={plate} />
      <div style={{ textAlign: stacked ? 'center' : 'left', lineHeight: 1.15 }}>
        <div style={{ fontSize: wordSize, fontWeight: 700, letterSpacing: '0.16em', color: colors.text }}>
          AEGIS <span style={{ color: colors.accent }}>DLP</span>
        </div>
        {tagline && (
          <div style={{ fontSize: wordSize * 0.36, letterSpacing: '0.06em', color: colors.muted, marginTop: wordSize * 0.2 }}>
            Endpoint data loss prevention
          </div>
        )}
      </div>
    </div>
  );
}
