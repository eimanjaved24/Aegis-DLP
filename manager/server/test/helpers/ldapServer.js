// TEST ONLY. A very small LDAP server (RFC 4511: bind, search, unbind) on a
// local port, so the directory lookup is tested over a real connection.
// Supports equality filters only, which is all the lookup sends.
const net = require('node:net');

const len = (n) => (n < 128 ? Buffer.from([n]) : Buffer.from([0x82, n >> 8, n & 255]));
const tlv = (tag, ...parts) => { const b = Buffer.concat(parts.map((x) => (Buffer.isBuffer(x) ? x : Buffer.from(x)))); return Buffer.concat([Buffer.from([tag]), len(b.length), b]); };
const int = (n, tag = 0x02) => tlv(tag, Buffer.from(n > 127 ? [n >> 8, n & 255] : [n]));
const result = (tag, code) => tlv(tag, int(code, 0x0a), tlv(0x04, ''), tlv(0x04, ''));

function read(buf, at = 0) { // -> { tag, body, end } or null when incomplete
  if (buf.length < at + 2) return null;
  let n = buf[at + 1]; let p = at + 2;
  if (n & 0x80) { const k = n & 0x7f; if (buf.length < p + k) return null; n = 0; for (let i = 0; i < k; i += 1) n = n * 256 + buf[p + i]; p += k; }
  return buf.length < p + n ? null : { tag: buf[at], body: buf.subarray(p, p + n), end: p + n };
}
function children(buf) { const out = []; for (let at = 0; at < buf.length;) { const x = read(buf, at); out.push(x); at = x.end; } return out; }

// match(attribute, valueBuffer) -> [{ dn, attributes: { name: [values] } }]
async function startLdapServer({ bindDn, password, match, silent = false }) {
  const seen = { binds: 0, searches: [] };
  const sockets = new Set();
  const server = net.createServer((socket) => {
    sockets.add(socket); socket.on('close', () => sockets.delete(socket)); socket.on('error', () => {});
    let pending = Buffer.alloc(0);
    socket.on('data', (chunk) => {
      if (silent) return;
      pending = Buffer.concat([pending, chunk]);
      for (let m = read(pending); m; m = read(pending)) {
        pending = pending.subarray(m.end);
        const [id, op] = children(m.body);
        const send = (body) => socket.write(tlv(0x30, tlv(0x02, id.body), body));
        const parts = op.tag === 0x42 ? [] : children(op.body);
        if (op.tag === 0x60) {
          seen.binds += 1;
          send(result(0x61, parts[1].body.toString() === bindDn && parts[2].body.toString() === password ? 0 : 49));
        } else if (op.tag === 0x63) {
          const limit = parts[3].body[0];
          const [attribute, value] = children(parts[6].body);
          seen.searches.push({ base: parts[0].body.toString(), filterTag: parts[6].tag, attribute: attribute.body.toString(), value: value.body });
          const entries = match(attribute.body.toString(), value.body);
          for (const e of entries.slice(0, limit || entries.length)) {
            send(tlv(0x64, tlv(0x04, e.dn), tlv(0x30, ...Object.entries(e.attributes).map(([k, v]) => tlv(0x30, tlv(0x04, k), tlv(0x31, ...v.map((x) => tlv(0x04, x))))))));
          }
          send(result(0x65, limit && entries.length > limit ? 4 : 0));
        } else socket.end();
      }
    });
  });
  await new Promise((r) => { server.listen(0, '127.0.0.1', r); });
  return { url: `ldap://127.0.0.1:${server.address().port}`, seen, close: () => { sockets.forEach((s) => s.destroy()); return new Promise((r) => { server.close(r); }); } };
}
module.exports = { startLdapServer };
