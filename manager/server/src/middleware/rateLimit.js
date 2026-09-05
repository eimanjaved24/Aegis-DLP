const { rateLimit } = require('express-rate-limit');

const expressRateLimiter = rateLimit;

// express-rate-limit's default in-memory store is acceptable here: the manager
// server is a single Node process (src/index.js starts one listener). For
// multi-process / multi-host deployments, swap the `store` for a shared one
// (e.g. rate-limit-redis) -- the limits below are independent of the store
// implementation.
//
// All agent-facing limits are keyed on the *client IP* alone. Credentials,
// bearer tokens, JWTs, enrollment codes, and uninstall tokens are never used
// as keys: the limiter must still throttle an attacker who holds none of them,
// and a "valid" secret must never become a get-out-of-rate-limit-free card
// (a stolen bearer token is exactly what a compromised-agent attacker has).
//
// req.ip is trusted for this because src/index.js sets `trust proxy`, so the
// address honors X-Forwarded-For through the terminating reverse proxy.
// The default keyGenerator in express-rate-limit v8 is IPv6-safe (it
// normalizes IPv4-mapped IPv6 like ::ffff:1.2.3.4), so an IPv6 bypass is not
// possible. The default key generator is used instead of passing a custom one
// to avoid the IPv6 validation warning that appears when a bespoke generator
// is provided.

function createLimiter(options) {
  return expressRateLimiter({
    standardHeaders: true,
    legacyHeaders: false,
    ...options,
  });
}

// ---- Selected limits (and why) -------------------------------------------
//
// register            -> 20 requests / 10 minutes per IP
//   Enrollment-code-protected and called once per device install (or when
//   the agent loses its config). generateEnrollmentCode produces 8 chars
//   drawn from a 32-symbol alphabet (40 bits of entropy), so the code space
//   itself is the primary defense against guessing; this limit is a secondary
//   throttle that stops single-IP tight-loop code guessing. 20/10 min still
//   accommodates a small NAT'ed office enrolling a handful of agents without
//   false positives.
//
// uninstall-verify    -> 10 requests / 1 minute per IP
//   Bearer-authenticated AND requires a valid, single-use uninstall token
//   (1-hour TTL). The endpoint is only called during an actual uninstall, so
//   the limit mainly caps volumetric request flooding by a compromised agent.
//
// tamper-alert        -> 10 requests / 1 minute per IP
//   Bearer-authenticated; just persists one alert row. The limit caps
//   log/alert-noise flooding from a compromised agent. No brute-force target,
//   so the limit is purely volumetric.
// -------------------------------------------------------------------------

const RATE_LIMIT_DEFAULTS = {
  register: { windowMs: 600_000, max: 20 },
  uninstallVerify: { windowMs: 60_000, max: 10 },
  tamperAlert: { windowMs: 60_000, max: 10 },
};

const registerLimiter = createLimiter({
  windowMs: RATE_LIMIT_DEFAULTS.register.windowMs,
  max: RATE_LIMIT_DEFAULTS.register.max,
  message: { error: 'too many registration attempts, try again later' },
});

const uninstallVerifyLimiter = createLimiter({
  windowMs: RATE_LIMIT_DEFAULTS.uninstallVerify.windowMs,
  max: RATE_LIMIT_DEFAULTS.uninstallVerify.max,
  message: { error: 'too many uninstall verification attempts, try again later' },
});

const tamperAlertLimiter = createLimiter({
  windowMs: RATE_LIMIT_DEFAULTS.tamperAlert.windowMs,
  max: RATE_LIMIT_DEFAULTS.tamperAlert.max,
  message: { error: 'too many tamper alerts, try again later' },
});

module.exports = {
  createLimiter,
  RATE_LIMIT_DEFAULTS,
  registerLimiter,
  uninstallVerifyLimiter,
  tamperAlertLimiter,
};
