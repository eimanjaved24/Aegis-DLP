// Password rules used by the sign-up and reset-password forms.
// Keep these in one place so the checklist and the validation never disagree.

export const PASSWORD_RULES = [
  { id: 'len', label: '8+ characters', test: (p) => p.length >= 8 },
  { id: 'upper', label: 'Uppercase letter', test: (p) => /[A-Z]/.test(p) },
  { id: 'lower', label: 'Lowercase letter', test: (p) => /[a-z]/.test(p) },
  { id: 'num', label: 'Number (0–9)', test: (p) => /[0-9]/.test(p) },
  { id: 'sym', label: 'Special character (!@#$…)', test: (p) => /[^A-Za-z0-9\s]/.test(p) },
];

// [{ id, label, ok }] for the given password.
export function passwordRules(password = '') {
  return PASSWORD_RULES.map(({ id, label, test }) => ({ id, label, ok: test(password) }));
}

export function isStrongPassword(password = '') {
  return PASSWORD_RULES.every((r) => r.test(password));
}