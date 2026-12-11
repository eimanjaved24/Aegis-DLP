import { passwordRules } from '../lib/passwordRules';

// Live "strong password" cards shown under a new-password field. Each rule
// turns green with a tick as soon as the typed password meets it.
export default function PasswordChecklist({ password }) {
  const rules = passwordRules(password);
  const met = rules.filter((r) => r.ok).length;
  const level = !password ? 'empty' : met === rules.length ? 'strong' : met >= 3 ? 'fair' : 'weak';
  const label = { empty: 'Not set yet', weak: 'Weak', fair: 'Fair', strong: 'Strong' }[level];

  return (
    <div className="pw-rules" data-level={level}>
      <div className="pw-head">
        <span>Password strength</span>
        <b aria-live="polite">{label}</b>
      </div>
      <div className="pw-bar" aria-hidden="true">
        {rules.map((r, i) => (
          <i key={r.id} className={i < met ? 'on' : ''} />
        ))}
      </div>
      <ul className="pw-list" aria-label="Password requirements">
        {rules.map((r) => (
          <li key={r.id} className={r.ok ? 'ok' : ''}>
            <span className="pw-ic" aria-hidden="true">{r.ok ? '✓' : ''}</span>
            {r.label}
            <span className="pw-sr">{r.ok ? ' (met)' : ' (not met)'}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}