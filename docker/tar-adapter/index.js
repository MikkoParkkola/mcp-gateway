// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
// npm 12 calls tar 7's stream API; tar 8 (the only line with the node-tar
// fixes) takes promises and `opt.input`. This stands in for npm's own
// node_modules/tar and hands the calls npm makes on an install to the real
// tar 8 beside it (./node_modules/tar). Anything else throws with its name.
'use strict';
const { Writable, Readable, PassThrough } = require('node:stream');
const tar = require('./node_modules/tar');

// tar.x(opt): pacote pipes a tarball into the returned stream and waits for
// 'end' or 'error'. The bytes go to tar 8's extract as its input.
function x(opt) {
  const input = new PassThrough();
  let done;
  const out = new Writable({
    write(chunk, encoding, cb) {
      if (input.write(chunk)) cb();
      else input.once('drain', cb);
    },
    final(cb) {
      input.end();
      done.then(() => { cb(); out.emit('end'); }, cb);
    },
    destroy(err, cb) { input.destroy(err || undefined); cb(err); },
  });
  done = tar.extract({ ...opt, input });
  done.catch((err) => out.destroy(err));
  return out;
}

// tar.c(opt, files) with no opt.file: a Node stream of the archive's bytes.
function c(opt, files) {
  if (opt && opt.file) throw new Error('tar adapter: tar.c with opt.file is not offered');
  return Readable.fromWeb(tar.create(opt, files));
}

const offered = { x, c };
module.exports = new Proxy(offered, {
  get(target, name) {
    if (typeof name === 'symbol' || name === '__esModule' || name === 'then') return undefined;
    if (name in target) return target[name];
    return () => { throw new Error(`tar adapter: tar.${String(name)} is not offered in this image`); };
  },
});
