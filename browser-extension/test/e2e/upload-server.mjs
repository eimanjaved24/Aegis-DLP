// Local test destination for the real-browser tests. Never a third-party
// service: listens on 127.0.0.1 only and records exactly what arrives.
//
//   GET  /            test page (native form, JS fetch upload, drop zone,
//                     an input inside a CLOSED shadow root)
//   POST /upload      multipart upload; records each file's name, size, sha256
//   GET  /received    what arrived so far (JSON)
//   POST /reset       forget it
import http from 'node:http';
import crypto from 'node:crypto';

const PAGE = `<!doctype html><html><head><meta charset="utf-8"><title>Aegis-DLP upload test page</title></head><body>
<h1>Upload test page (local)</h1>
<form id="nativeForm" action="/upload" method="post" enctype="multipart/form-data">
  <input id="nativeFile" name="f" type="file" multiple><button id="nativeSubmit" type="submit">Submit form</button>
</form>
<p><input id="jsFile" type="file" multiple> (uploads with fetch as soon as files are selected)</p>
<div id="dropZone" style="width:300px;height:80px;border:2px dashed #888">Drop files here (uploads with fetch)</div>
<shadow-upload id="shadowUpload"></shadow-upload>
<pre id="log"></pre>
<script>
  window.__uploads = [];
  const log = (m) => { document.getElementById('log').textContent += m + '\\n'; };
  async function send(files, via) {
    const fd = new FormData();
    for (const f of files) fd.append('f', f, f.name);
    const r = await fetch('/upload?via=' + via, { method: 'POST', body: fd });
    window.__uploads.push({ via, count: files.length, status: r.status });
    log(via + ': sent ' + files.length);
  }
  document.getElementById('jsFile').addEventListener('change', (e) => {
    const files = [...e.target.files];
    window.__lastJsSelection = files.length;
    if (files.length) send(files, 'js');
  });
  const dz = document.getElementById('dropZone');
  dz.addEventListener('dragover', (e) => e.preventDefault());
  dz.addEventListener('drop', (e) => { e.preventDefault(); const files = [...e.dataTransfer.files]; if (files.length) send(files, 'drop'); });
  customElements.define('shadow-upload', class extends HTMLElement {
    constructor() {
      super();
      const root = this.attachShadow({ mode: 'closed' });
      const input = document.createElement('input');
      input.type = 'file';
      input.id = 'shadowFile';
      input.addEventListener('change', () => { if (input.files.length) send([...input.files], 'shadow'); });
      root.append('Closed shadow root input: ', input);
      window.__shadowInput = input;
    }
  });
</script></body></html>`;

export function startUploadServer(port = 0) {
  const received = [];
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1');
    if (req.method === 'GET' && url.pathname === '/') {
      res.writeHead(200, { 'content-type': 'text/html' });
      return res.end(PAGE);
    }
    if (req.method === 'GET' && url.pathname === '/received') {
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify(received));
    }
    if (req.method === 'POST' && url.pathname === '/reset') {
      received.length = 0;
      res.writeHead(204);
      return res.end();
    }
    if (req.method === 'POST' && url.pathname === '/upload') {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const body = Buffer.concat(chunks);
        const boundary = /boundary=(.+)$/.exec(req.headers['content-type'] || '')?.[1];
        const via = url.searchParams.get('via') || 'form';
        if (boundary) {
          for (const part of body.toString('latin1').split(`--${boundary}`)) {
            const m = /filename="([^"]*)"\r\n(?:[^\r\n]+\r\n)*\r\n([\s\S]*)\r\n$/.exec(part);
            if (m && m[1]) {
              const data = Buffer.from(m[2], 'latin1');
              received.push({ via, name: m[1], size: data.length, sha256: crypto.createHash('sha256').update(data).digest('hex') });
            } else if (m && !m[1]) {
              received.push({ via, name: '', size: 0, empty: true });
            }
          }
        }
        res.writeHead(200, { 'content-type': 'text/plain' });
        res.end('ok');
      });
      return undefined;
    }
    res.writeHead(404);
    return res.end();
  });
  return new Promise((resolve) => server.listen(port, '127.0.0.1', () => resolve({ server, port: server.address().port, received })));
}
