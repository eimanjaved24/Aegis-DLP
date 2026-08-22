import { useEffect, useRef, useState } from 'react';
import { useAlerts } from '../hooks/useAlerts';
import { fetchDesktopNotificationTypes } from '../lib/api';

// Fires a real browser Notification() toast for any newly-arrived alert
// whose type has an enabled 'desktop' rule (GET /api/notification-rules/
// desktop-types). Mounted once in App.jsx's persistent header, alongside
// <AlertCenter /> -- each caller of useAlerts() gets its own realtime
// channel (see that hook's own comment), which is the established
// pattern here, not a shortcut; this is a distinct concern (a side
// effect, not the bell UI) so it gets its own subscription rather than
// reaching into AlertCenter's.
//
// The Notification API requires a real user click to grant permission
// (a page can't silently start sending desktop notifications) and only
// works in a secure context (HTTPS, or localhost for dev) -- both
// expected, not bugs. Renders nothing once permission is granted or
// denied; shows a small "Enable desktop alerts" prompt only while
// permission is still unasked.
export default function DesktopNotifier() {
  const { alerts } = useAlerts();
  const [desktopTypes, setDesktopTypes] = useState(new Set());
  const [permission, setPermission] = useState(
    typeof Notification !== 'undefined' ? Notification.permission : 'unsupported'
  );
  const seenIds = useRef(new Set());
  const initialized = useRef(false);

  useEffect(() => {
    fetchDesktopNotificationTypes()
      .then((data) => setDesktopTypes(new Set(data.alert_types || [])))
      .catch(() => {
        // Non-fatal -- desktop toasts just won't fire if this call
        // fails; nothing else in the console depends on it.
      });
  }, []);

  useEffect(() => {
    // First run: seed seenIds with whatever alerts useAlerts() already
    // had loaded (its own initial fetchAlerts() batch) WITHOUT firing a
    // toast for any of them -- only alerts that arrive after this point,
    // via the realtime channel, should ever trigger one. Without this
    // guard, opening the console would immediately fire up to 50 toasts
    // for alerts that already existed.
    if (!initialized.current) {
      alerts.forEach((a) => seenIds.current.add(a.id));
      initialized.current = true;
      return;
    }

    for (const alert of alerts) {
      if (seenIds.current.has(alert.id)) continue;
      // Marked seen unconditionally, even if permission isn't granted or
      // the type isn't desktop-routed -- deliberately, so that granting
      // permission later never triggers a retroactive burst of toasts
      // for alerts that arrived while it was still unasked. An alert
      // missed because permission wasn't granted yet stays missed, which
      // is less surprising than a sudden pile of "old" notifications the
      // moment someone finally clicks "Enable."
      seenIds.current.add(alert.id);
      if (permission === 'granted' && desktopTypes.has(alert.type)) {
        new Notification('Aegis DLP alert', {
          body: alert.message || alert.type,
          tag: alert.id,
        });
      }
    }
  }, [alerts, desktopTypes, permission]);

  async function handleEnable() {
    if (typeof Notification === 'undefined') return;
    const result = await Notification.requestPermission();
    setPermission(result);
  }

  if (permission !== 'default') return null;

  return (
    <button
      type="button"
      onClick={handleEnable}
      className="rounded-md px-2 py-1 text-xs font-medium text-slate-500 hover:bg-slate-200"
    >
      Enable desktop alerts
    </button>
  );
}