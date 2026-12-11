import { useCallback, useEffect, useState } from 'react';

// Appearance preferences, remembered per browser. Same storage key as the
// design preview, so choices made there carry over.
const KEY = 'aegis-ui';

export const THEMES = [
  ['aegis', 'Aegis', '#22D3EE'],
  ['forest', 'Forest', '#5fcf9b'],
  ['sulphur', 'Sulphur', '#d6e649'],
  ['terracotta', 'Terracotta', '#e8784c'],
  ['mauve', 'Mauve', '#e29ac7'],
  ['vermilion', 'Vermilion', '#ff5a36'],
  ['citrine', 'Citrine', '#f5c542'],
];

const ALLOWED = {
  mode: ['light', 'dark'],
  theme: THEMES.map((t) => t[0]),
  density: ['compact', 'comfortable', 'spacious'],
  layout: ['sidebar', 'topnav'],
  container: ['fluid', 'boxed'],
  dir: ['ltr', 'rtl'],
  lang: ['en', 'de', 'fr'],
};

function systemMode() {
  return typeof matchMedia === 'function' && matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
}

function defaults() {
  return { mode: systemMode(), theme: 'aegis', density: 'comfortable', layout: 'sidebar', container: 'fluid', dir: 'ltr', lang: 'en' };
}

function read() {
  const base = defaults();
  try {
    const saved = JSON.parse(localStorage.getItem(KEY) || 'null');
    if (saved && typeof saved === 'object') {
      for (const k of Object.keys(ALLOWED)) {
        if (ALLOWED[k].includes(saved[k])) base[k] = saved[k]; // ignore stale or tampered values
      }
    }
  } catch {
    /* unreadable storage: fall back to defaults */
  }
  return base;
}

export function useConsolePrefs() {
  const [prefs, setPrefs] = useState(read);

  useEffect(() => {
    try {
      localStorage.setItem(KEY, JSON.stringify(prefs));
    } catch {
      /* storage blocked: preferences just won't persist */
    }
  }, [prefs]);

  const set = useCallback((key, value) => setPrefs((p) => ({ ...p, [key]: value })), []);
  const reset = useCallback(() => setPrefs(defaults()), []);
  return { prefs, set, reset };
}
