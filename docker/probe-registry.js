// Throwaway probe helper: logs every request (port, method, url, host,
// authorization) and answers 404, so a test sees where pnpm sent it.
// 4873/4874: http registries; 4875: CONNECT proxy; 4877: https registry with
// a self-signed certificate (/tmp/tls/cert.pem). 4876 is left closed.
const http = require('http');
const https = require('https');
const fs = require('fs');
const log = (line) => fs.appendFileSync('/po/reqs.log', line + '\n');
const handler = (port) => (req, res) => {
  log(`${port} ${req.method} ${req.url} host=${req.headers.host} auth=${req.headers.authorization ? 'present' : '-'}`);
  res.writeHead(404, { 'content-type': 'application/json' });
  res.end('{"error":"not found"}');
};
for (const port of [4873, 4874, 4875]) {
  const server = http.createServer(handler(port));
  server.on('connect', (req, sock) => {
    log(`${port} CONNECT ${req.url}`);
    sock.end('HTTP/1.1 403 Forbidden\r\n\r\n');
  });
  server.listen(port, '127.0.0.1');
}
https.createServer({ key: fs.readFileSync('/tmp/tls/key.pem'), cert: fs.readFileSync('/tmp/tls/cert.pem') }, handler(4877))
  .listen(4877, '127.0.0.1');
