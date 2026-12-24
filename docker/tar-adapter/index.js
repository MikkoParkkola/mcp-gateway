// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
// npm 12 calls tar 7's stream API; tar 8 (the only line with the node-tar
// fixes) takes promises and `opt.input`. This stands in for npm's own
// node_modules/tar and hands npm's calls to the real tar 8 beside it
// (./node_modules/tar). Anything else throws with its name.
'use strict';
const fs = require('node:fs');
const { Writable, Readable, PassThrough } = require('node:stream');
const { pipeline } = require('node:stream/promises');
const tar = require('./node_modules/tar');

// tar 7 spelled the entry callback `onentry`; tar 8 spells it `onEntry`.
const opts = ({ onentry, ...rest } = {}) => (onentry ? { ...rest, onEntry: onentry } : rest);

// A stream to write an archive into, feeding a tar 8 reader (`run(input)`,
// which returns a promise). 'end' once the reader is done, 'error' on failure.
function feed(run) {
  const input = new PassThrough();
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
  const done = run(input);
  done.catch((err) => out.destroy(err));
  return out;
}

// tar.x / tar.extract: a stream (pacote, node-gyp's pipeline), or with
// opt.file a promise (node-gyp's cached headers). The stream's 'finish'
// waits for the extraction, so the pipeline settles once it is done.
function x(opt = {}) {
  if (!opt.file) return feed((input) => tar.extract({ ...opts(opt), input }));
  const { file, ...rest } = opt;
  return pipeline(fs.createReadStream(file), x(rest));
}

// tar.t / tar.list: npm writes the whole archive with end(buffer) and reads
// the entries right after, so the listing runs synchronously inside end().
// That buffers the archive, which npm already holds in memory as one buffer,
// so this adds no new limit; extraction (x) never takes this path.
function t(opt = {}) {
  const chunks = [];
  const out = new Writable({ write(chunk, encoding, cb) { chunks.push(Buffer.from(chunk)); cb(); } });
  out.end = (chunk) => {
    if (chunk) chunks.push(Buffer.from(chunk));
    try { tar.listSync({ ...opts(opt), input: Buffer.concat(chunks) }); out.emit('finish'); out.emit('end'); }
    catch (err) { out.emit('error', err); }
    return out;
  };
  return out;
}

// tar.c / tar.create with no opt.file: a Node stream of the archive's bytes.
function c(opt, files) {
  if (opt && opt.file) throw new Error('tar adapter: tar.c with opt.file is not offered in this image');
  return Readable.fromWeb(tar.create(opts(opt), files));
}

// tar 7 also took a file list, a callback, and (for list) opt.file. npm's
// calls pass none of those beyond what each function names here; any other
// shape fails by name instead of being half-honoured.
const shaped = (name, fn, arity) => (...args) => {
  const opt = args[0];
  if (args.length > arity || Array.isArray(opt) || typeof opt === 'function'
      || (name === 'c' && !Array.isArray(args[1])) || (name === 't' && opt && opt.file)) {
    throw new Error(`tar adapter: tar.${name} called with a file list, a callback or opt.file it does not offer`);
  }
  return fn(...args);
};
const offered = {};
for (const [name, fn, arity] of [['x', x, 1], ['t', t, 1], ['c', c, 2]]) offered[name] = shaped(name, fn, arity);
Object.assign(offered, { extract: offered.x, list: offered.t, create: offered.c });
module.exports = new Proxy(offered, {
  get(target, name) {
    if (typeof name === 'symbol' || name === '__esModule' || name === 'then') return undefined;
    if (name in target) return target[name];
    return () => { throw new Error(`tar adapter: tar.${String(name)} is not offered in this image`); };
  },
});
