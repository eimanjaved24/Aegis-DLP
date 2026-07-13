// Express's req.ip already honors X-Forwarded-For when `trust proxy` is
// configured; this just normalizes the IPv4-mapped IPv6 form (::ffff:1.2.3.4)
// that Node reports for IPv4 connections on a dual-stack socket.
function getClientIp(req) {
  const ip = req.ip || req.socket?.remoteAddress || '';
  return ip.startsWith('::ffff:') ? ip.slice(7) : ip;
}

module.exports = { getClientIp };
