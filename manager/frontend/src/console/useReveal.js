import { useEffect, useState } from 'react';

// True one paint after mount, so CSS transitions have a "from" state to
// animate from. Charts take this as their `on` prop; remounting a page
// (the Replay button) replays every animation.
export function useReveal() {
  const [on, setOn] = useState(false);
  useEffect(() => {
    let raf = requestAnimationFrame(() => {
      raf = requestAnimationFrame(() => setOn(true));
    });
    return () => cancelAnimationFrame(raf);
  }, []);
  return on;
}
