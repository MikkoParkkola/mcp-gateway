// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
// Test registry for scripts/ci/smoke-full-npx.sh, run inside the -full image.
// Logs every request (port, method, url, whether an Authorization header came)
// to $LOG. Serves the packages whose tarballs sit in $PKGS as <name>.tgz, with
// their publish time set to now, so a release-age delay can be seen to bite.
//   4873, 4874: http registries     4875: CONNECT proxy (logs, then refuses)
//   4877: https registry with a certificate from the test CA in $TLS
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const path = require('node:path');
const crypto = require('node:crypto');
const { LOG, PKGS, TLS } = process.env;
const log = (line) => fs.appendFileSync(LOG, `${line}\n`);

function serve(port) {
  return (req, res) => {
    log(`${port} ${req.method} ${req.url} auth=${req.headers.authorization ? 'present' : '-'}`);
    // A proxied request names the whole URL; the path is what counts.
    const pathname = /^https?:\/\//.test(req.url) ? new URL(req.url).pathname : req.url.split('?')[0];
    const url = decodeURIComponent(pathname).slice(1);
    const tarball = url.match(/^(.+)\/-\/(.+\.tgz)$/);
    if (tarball) {
      const file = path.join(PKGS, `${tarball[1].replace('/', '__')}.tgz`);
      if (fs.existsSync(file)) { res.writeHead(200); res.end(fs.readFileSync(file)); return; }
    }
    // pnpm 12 also asks for one version: /<name>/<version or dist-tag>.
    const one = !tarball && url.match(/^((?:@[^/]+\/)?[^/@]+)\/([^/]+)$/);
    const name = one ? one[1] : url;
    const file = path.join(PKGS, `${name.replace('/', '__')}.tgz`);
    if (!tarball && fs.existsSync(file)) {
      const data = fs.readFileSync(file);
      const integrity = `sha512-${crypto.createHash('sha512').update(data).digest('base64')}`;
      const version = '1.0.0';
      const proto = port === 4877 ? 'https' : 'http';
      const now = new Date().toISOString();
      const manifest = {
        name, version, bin: JSON.parse(fs.readFileSync(`${file}.bin`, 'utf8')),
        // The tarball lives where the metadata was asked for (a proxied
        // request's Host is the made-up registry name).
        dist: { integrity, tarball: `${proto}://${req.headers.host}/${name}/-/${name.split('/').pop()}-${version}.tgz` },
      };
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify(one ? manifest : {
        name,
        'dist-tags': { latest: version },
        time: { created: now, modified: now, [version]: now },
        versions: { [version]: manifest },
      }));
      return;
    }
    res.writeHead(404, { 'content-type': 'application/json' });
    res.end('{"error":"not found"}');
  };
}
for (const port of [4873, 4874, 4875]) {
  const server = http.createServer(serve(port));
  server.on('connect', (req, sock) => { log(`${port} CONNECT ${req.url}`); sock.end('HTTP/1.1 403 Forbidden\r\n\r\n'); });
  server.listen(port, '127.0.0.1');
}
https.createServer({ key: fs.readFileSync(`${TLS}/key.pem`), cert: fs.readFileSync(`${TLS}/cert.pem`) }, serve(4877))
  .listen(4877, '127.0.0.1');
