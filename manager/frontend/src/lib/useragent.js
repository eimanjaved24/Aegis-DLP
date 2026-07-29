// Turns a raw user-agent string into a short "Browser on OS" summary for
// display in tables. The full raw string is still available separately
// (callers pass it as a title/tooltip) -- this is purely a readability
// layer, not a replacement for the underlying data.
const BROWSER_PATTERNS = [
  { label: 'Edge', re: /Edg\// },
  { label: 'Chrome', re: /Chrome\// },
  { label: 'Firefox', re: /Firefox\// },
  { label: 'Safari', re: /Version\/.*Safari\// },
];

const OS_PATTERNS = [
  { label: 'Windows', re: /Windows/ },
  { label: 'macOS', re: /Mac OS X/ },
  { label: 'iOS', re: /iPhone|iPad/ },
  { label: 'Android', re: /Android/ },
  { label: 'Linux', re: /Linux/ },
];

export function summarizeUserAgent(userAgent) {
  if (!userAgent) return null;

  const browser = BROWSER_PATTERNS.find((p) => p.re.test(userAgent))?.label;
  const os = OS_PATTERNS.find((p) => p.re.test(userAgent))?.label;

  if (!browser && !os) return null;
  if (browser && os) return `${browser} on ${os}`;
  return browser || os;
}