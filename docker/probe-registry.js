// Throwaway probe helper: logs every request (port, method, url, host,
// authorization) and answers 404, so a test sees where pnpm sent it.
const http = require('http');
const fs = require('fs');
for (const port of [4873, 4874, 4875]) {
  const server = http.createServer((req, res) => {
    fs.appendFileSync('/po/reqs.log',
      `${port} ${req.method} ${req.url} host=${req.headers.host} auth=${req.headers.authorization || '-'}\n`);
    res.writeHead(404, { 'content-type': 'application/json' });
    res.end('{"error":"not found"}');
  });
  // An https proxy is asked with CONNECT; log it and refuse.
  server.on('connect', (req, sock) => {
    fs.appendFileSync('/po/reqs.log', `${port} CONNECT ${req.url} auth=${req.headers['proxy-authorization'] || '-'}\n`);
    sock.end('HTTP/1.1 403 Forbidden\r\n\r\n');
  });
  server.listen(port, '127.0.0.1');
}
