import { useRef } from 'react';

// Returns [ref, shake]: attach ref to the .card element and call shake() to
// replay the error shake animation on it.
export default function useShake() {
  const ref = useRef(null);
  function shake() {
    const el = ref.current;
    if (!el) return;
    el.classList.remove('shake');
    void el.offsetWidth; // restart the animation
    el.classList.add('shake');
  }
  return [ref, shake];
}
