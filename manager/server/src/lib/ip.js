// Express's req.ip already honors X-Forwarded-For when `trust proxy` is
// configured; this just normalizes the IPv4-mapped IPv6 form (::ffff:1.2.3.4)
// that Node reports for IPv4 connections on a dual-stack socket.
function getClientIp(req) {
  const ip = req.ip || req.socket?.remoteAddress || '';
  return ip.startsWith('::ffff:') ? ip.slice(7) : ip;
}

// Express's `trust proxy` value. Trusting everyone would let any client pick its
// own address and so get past the per-address limits (rateLimit.js), so the
// default is a proxy on this machine. TRUST_PROXY names others: addresses or
// subnets (comma-separated), or the number of proxies in front.
function trustProxySetting(value) {
  const v = (value || '').trim();
  if (!v) return 'loopback';
  return /^\d+$/.test(v) ? Number(v) : v;
}

module.exports = { getClientIp, trustProxySetting };
