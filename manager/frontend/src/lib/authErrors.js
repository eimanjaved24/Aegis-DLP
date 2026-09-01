// Maps the raw errors Supabase's auth client hands back into messages a
// non-developer can act on. The big one: when the browser can't reach the
// Supabase project at all (wrong or placeholder VITE_SUPABASE_URL in
// manager/frontend/.env, project down, no network), the underlying fetch
// rejects and every auth call -- sign in, sign up, forgot-password --
// surfaces as "Failed to fetch" (Chrome) / "NetworkError when attempting
// to fetch resource" (Firefox) with no HTTP status. That's cryptic and
// looks like a bug in the app when it's really a config problem, so it
// gets translated into a message naming the fix.
//
// Everything else (wrong password, unverified email, bad recovery token,
// etc.) comes back as a real server response with a useful message and a
// status, so those pass straight through unchanged.
export function friendlyAuthError(err) {
  if (
    err &&
    !err.status &&
    /failed to fetch|networkerror|network error|load failed/i.test(err.message || '')
  ) {
    return 'Could not reach the Supabase server. Check VITE_SUPABASE_URL and VITE_SUPABASE_ANON_KEY in manager/frontend/.env, then restart the frontend.';
  }
  return err?.message || 'Something went wrong. Please try again.';
}
