import { useCallback, useEffect, useState } from 'react';

// The open page is kept in the address as #/<tab id>, so a browser refresh,
// a bookmark and the back button all open the right page. Supabase's own
// password-reset and SSO links also use the hash (#access_token=...); those
// have no "/" after the "#", so they never match here.
const HOME = 'dashboard';
const read = () => /^#\/([a-z-]+)$/.exec(window.location.hash)?.[1] ?? HOME;

export function useTab() {
  const [tab, setTab] = useState(read);

  useEffect(() => {
    const onHash = () => setTab(read());
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  const openTab = useCallback((id) => {
    setTab(id);
    if (read() !== id) window.location.hash = `/${id}`;
  }, []);

  return [tab, openTab];
}
