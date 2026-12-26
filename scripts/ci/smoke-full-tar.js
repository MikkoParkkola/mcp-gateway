#!/usr/bin/env node
// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
// Rows for the -full image's npm on tar 8.2.0 (docker/tar-adapter), through
// the installed npm's own pacote, the code an `npx` install runs. The
// fixtures are built here. Run inside the image by smoke-full-image.sh; exits
// 1 if a row fails, and gives every extraction 20 s, so a hang fails too.
'use strict';
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const zlib = require('node:zlib');
const NPM = process.env.SMOKE_NPM || '/usr/lib/node_modules/npm';
const pacote = require(`${NPM}/node_modules/pacote`);
const Arborist = require(`${NPM}/node_modules/@npmcli/arborist`);
const work = fs.mkdtempSync(path.join(os.tmpdir(), 'smoke-tar-'));
const cache = path.join(work, 'cache');
let failed = 0;
const row = (name, ok, info) => { console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}: ${info}`); if (!ok) failed++; };

// A ustar archive: [name, data, type ('0' file, '1' hard link, '2' symlink), link].
function tgz(entries) {
  const blocks = [];
  for (const [name, data = '', type = '0', link = ''] of entries) {
    const body = Buffer.from(data);
    const h = Buffer.alloc(512);
    const oct = (n, len) => n.toString(8).padStart(len - 1, '0') + '\0';
    h.write(name, 0, 100); h.write(oct(0o644, 8), 100); h.write(oct(0, 8), 108); h.write(oct(0, 8), 116);
    h.write(oct(type === '0' ? body.length : 0, 12), 124); h.write(oct(0, 12), 136); h.fill(' ', 148, 156);
    h.write(type, 156); h.write(link, 157, 100); h.write('ustar\0', 257); h.write('00', 263);
    h.write(oct(h.reduce((a, b) => a + b, 0), 7), 148); h[155] = 0x20;
    blocks.push(h);
    if (type === '0') blocks.push(body, Buffer.alloc((512 - (body.length % 512)) % 512));
  }
  blocks.push(Buffer.alloc(1024));
  return zlib.gzipSync(Buffer.concat(blocks));
}
const PKG = ['package/package.json', '{"name":"fixture","version":"1.0.0"}'];
const put = (name, buf) => { const f = path.join(work, `${name}.tgz`); fs.writeFileSync(f, buf); return f; };
// Every extraction gets 20 s; a stall rejects with TIMEOUT instead of leaving
// the script to exit 0 with the row unreported. The timer is not unref'd: it
// is what keeps node alive through a stall.
const bounded = (job) => Promise.race([job,
  new Promise((_, reject) => setTimeout(() => reject(new Error('TIMEOUT after 20 s')), 20000))]);
const timedOut = (err) => !!err && /TIMEOUT/.test(err.message);
async function extract(file) {
  const dest = fs.mkdtempSync(path.join(work, 'out-'));
  const target = path.join(dest, 'a', 'b');
  try { await bounded(pacote.extract(`file:${file}`, target, { cache })); return { dest, target, err: null }; }
  catch (err) { return { dest, target, err }; }
}

(async () => {
  let r = await extract(put('plain', tgz([PKG, ['package/data.txt', 'exact bytes\n'], ['package/.gitignore', 'x\n']])));
  row('plain file, right bytes', !r.err && fs.readFileSync(path.join(r.target, 'data.txt'), 'utf8') === 'exact bytes\n', r.err ? r.err.message : 'ok');
  row('.gitignore becomes .npmignore', !r.err && fs.existsSync(path.join(r.target, '.npmignore')) && !fs.existsSync(path.join(r.target, '.gitignore')), r.err ? r.err.message : fs.readdirSync(r.target).join(','));
  r = await extract(put('links', tgz([PKG, ['package/t.txt', 't'], ['package/sym', '', '2', 't.txt'], ['package/hard', '', '1', 'package/t.txt'], ['package/abs', '', '2', '/etc/passwd']])));
  const names = r.err ? [] : fs.readdirSync(r.target);
  row('symlink, hardlink and absolute link dropped', !r.err && !names.some((n) => ['sym', 'hard', 'abs'].includes(n)), r.err ? r.err.message : names.join(','));
  r = await extract(put('escape', tgz([PKG, ['package/../../escaped.txt', 'out'], ['package/ok.txt', 'ok']])));
  const outside = [path.join(r.dest, 'escaped.txt'), path.join(r.dest, 'a', 'escaped.txt')].filter((f) => fs.existsSync(f));
  row('../ writes nothing outside the target', outside.length === 0 && !timedOut(r.err), r.err ? `error: ${r.err.message}` : `in target: ${fs.readdirSync(r.target).join(',')}`);
  const big = tgz([PKG, ['package/big.bin', require('node:crypto').randomBytes(11 * 1024 * 1024)]]);
  r = await extract(put('cutoff', big.subarray(0, big.length >> 1)));
  row('cut-off tarball fails', !!r.err && !/TIMEOUT/.test(r.err.message), r.err ? `${r.err.code || ''} ${r.err.message}` : 'no error');
  const damaged = Buffer.from(big);
  for (let i = damaged.length >> 1; i < (damaged.length >> 1) + 4096; i++) damaged[i] ^= 0xff;
  r = await extract(put('damaged', damaged));
  row('damaged tarball fails', !!r.err && !/TIMEOUT/.test(r.err.message), r.err ? `${r.err.code || ''} ${r.err.message}` : 'no error');
  const dir = fs.mkdtempSync(path.join(work, 'dir-'));
  fs.writeFileSync(path.join(dir, 'package.json'), '{"name":"dirpkg","version":"1.0.0"}');
  fs.writeFileSync(path.join(dir, 'x.txt'), 'from a folder\n');
  const dest = fs.mkdtempSync(path.join(work, 'dird-'));
  try {
    await bounded(pacote.extract(`file:${dir}`, dest, { cache, Arborist }));
    row('local folder round trip (tar.c)', fs.readFileSync(path.join(dest, 'x.txt'), 'utf8') === 'from a folder\n', 'ok');
  } catch (err) { row('local folder round trip (tar.c)', false, err.message); }
  console.log(`tar rows: ${failed} failed`);
  process.exit(failed ? 1 : 0);
})();
