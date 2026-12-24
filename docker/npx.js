#!/usr/bin/env -S node --disable-warning=ExperimentalWarning
// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
// npx for the -full image, which ships no npm. Each start installs the
// packages into a throwaway pnpm project, so every dependency's install script
// runs as it does under npx, then replaces this process with the program
// (process.execve): the pid stays the backend's. Supported: -y/--yes,
// -q/--quiet, -p/--package (repeatable), -c '<command>' with -p, and
// `npx <pkg> [args]`. Anything else fails loudly. No secret is ever passed in
// a process's arguments, and no value is ever printed.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

function die(message) {
  process.stderr.write(`npx: ${message}; this image runs npx through pnpm (see docs/DEPLOYMENT.md)\n`);
  process.exit(64);
}
const isExecutable = (file) => {
  try { fs.accessSync(file, fs.constants.X_OK); return fs.statSync(file).isFile(); } catch { return false; }
};
// Node ignores SIGPIPE, and an ignored signal stays ignored across execve; a
// handled one is reset to the default. A handler makes the program start with
// SIGPIPE as it would if started directly.
const replaceWith = (file, args, env) => {
  process.on('SIGPIPE', () => {});
  process.execve(file, [file, ...args], env);
};

// ---- Options -------------------------------------------------------------
const argv = process.argv.slice(2);
const specs = [];
let quiet = false;
let shellCommand = null; // null: no -c given; a string (possibly empty): -c given
let i = 0;
for (; i < argv.length; i++) {
  const arg = argv[i];
  if (arg === '-y' || arg === '--yes') continue;
  if (arg === '-q' || arg === '--quiet') { quiet = true; continue; }
  if (arg === '-p' || arg === '--package') {
    if (i + 1 >= argv.length) die(`${arg} needs a package`);
    specs.push(argv[++i]);
    continue;
  }
  if (arg.startsWith('--package=')) { specs.push(arg.slice('--package='.length)); continue; }
  if (arg === '-c') {
    if (i + 1 >= argv.length) die('-c needs a command');
    shellCommand = argv[++i];
    continue;
  }
  if (arg === '--') { i++; break; }
  if (arg.startsWith('-')) die(`unsupported option '${arg}'`);
  break;
}
const rest = argv.slice(i);
let program = null;
if (shellCommand !== null) {
  if (rest.length) die('-c takes no further arguments');
  if (!specs.length) die('-c needs -p/--package naming what to install');
} else if (specs.length) {
  if (!rest.length) die('-p needs the command to run');
  program = rest.shift(); // with -p the first positional is always the command
} else {
  if (!rest.length) die('no package or command given');
  // Like npx, a bin installed in the project wins over a download: the working
  // folder's node_modules/.bin, then each parent folder's, up to the root.
  if (!rest[0].includes('/')) {
    for (let dir = process.cwd(); ; dir = path.dirname(dir)) {
      const bin = path.join(dir, 'node_modules', '.bin', rest[0]);
      if (isExecutable(bin)) replaceWith(bin, rest.slice(1), process.env);
      if (path.dirname(dir) === dir) break;
    }
  }
  specs.push(rest.shift());
}
// Relative package paths are the caller's: resolve them before the install
// runs in another folder.
for (let s = 0; s < specs.length; s++) {
  if (/^\.\.?\//.test(specs[s])) specs[s] = path.resolve(specs[s]);
  else if (/^file:\.\.?\//.test(specs[s])) specs[s] = `file:${path.resolve(specs[s].slice(5))}`;
}
// Git packages come from any repository with no registry in between, and so
// does a tarball fetched from a URL. The npm this image used to ship refused
// both by default, so the shim keeps refusing them: git+…, git:, git@host:,
// host shortcuts (github: and the like), the user/repo form, and http(s) URLs.
for (const spec of specs) {
  if (/^https?:\/\//i.test(spec)) {
    die(`'${spec}' is a tarball URL; this image installs packages from a registry or a local path only`);
  }
  const name = spec.replace(/@[^@/]*$/, '');
  if (/^git(\+[a-z]+)?:/i.test(spec) || /^git@/i.test(spec) || /^(github|gitlab|bitbucket|gist):/i.test(spec)
      || (/^[^@./][^/:]*\/[^/]+$/.test(name) && !fs.existsSync(spec))) {
    die(`'${spec}' is a git package; this image installs packages from a registry or a local path only`);
  }
}

// ---- Settings --------------------------------------------------------------
// npm reads npm_config_* from the environment; pnpm 12 reads only some, and
// some of those only from an .npmrc. Each setting is collected in every
// spelling (npm_config_/NPM_CONFIG_ and pnpm_config_/PNPM_CONFIG_), checked in
// all of them, then the pnpm spelling wins.
//  - registry, https-proxy, proxy, strict-ssl, offline: passed as pnpm_config_*
//    (each proven by a smoke row);
//  - host tokens (//host/:_authToken): pnpm reads npm's spelling (proven), so
//    they stay in the environment as they are and never reach a file;
//  - scoped registries and cafile: pnpm reads them only from an .npmrc;
//  - other settings that decide where packages come from or what may run:
//    refused by name. Any other npm_config_* name: one warning.
const ENV_PROVEN = new Set(['registry', 'https-proxy', 'proxy', 'strict-ssl', 'offline']);
const SILENT = new Set(['cache', 'loglevel', 'ignore-scripts', 'minimum-release-age']);
const REFUSED = new Set(['allow-git', 'ca', 'cert', 'key', 'certfile', 'keyfile', 'userconfig',
  'globalconfig', 'noproxy', 'no-proxy', 'always-auth', '_auth', '_password', 'username']);
// npm's own folding: lower case, and every underscore but a leading one read
// as a dash; //host keys and @scope keys keep their underscores.
const fold = (raw) => {
  const s = raw.toLowerCase();
  return s.startsWith('//') || s.startsWith('@') ? s : s[0] + s.slice(1).replace(/_/g, '-');
};
const isToken = (name) => name.startsWith('//') && name.endsWith(':_authtoken');
const settings = new Map(); // name -> { npm: [values], pnpm: [values] }
for (const [key, value] of Object.entries(process.env)) {
  const m = /^(p?npm)_config_(.+)$/i.exec(key);
  if (!m) continue;
  const side = m[1].toLowerCase();
  const name = fold(m[2]);
  if (/[\r\n]/.test(key) || /[\r\n]/.test(value)) die(`setting '${name}' (from ${key}) holds a line break`);
  if (!settings.has(name)) settings.set(name, { npm: [], pnpm: [] });
  settings.get(name)[side].push(value);
}
const winner = (name) => {
  const s = settings.get(name);
  for (const side of ['pnpm', 'npm']) {
    if (!s || !s[side].length) continue;
    if (new Set(s[side]).size > 1) die(`setting '${name}' is set twice with different values`);
    return s[side][0];
  }
  return undefined;
};
const isTrue = (v) => v !== undefined && /^(true|1)$/i.test(v);

const env = { ...process.env };
const rcLines = [];
const warned = [];
for (const [name, s] of settings) {
  const isScopeRegistry = /^@[^:]+:registry$/.test(name);
  for (const value of [...s.npm, ...s.pnpm]) {
    if (name === 'registry' || isScopeRegistry) {
      let url;
      try { url = new URL(value); } catch { die(`setting '${name}' is not a URL`); }
      if (url.username || url.password) die(`setting '${name}' holds a user name or password; use a //host/:_authToken`);
    }
    if ((isScopeRegistry || name === 'cafile') && value.includes('${')) {
      die(`setting '${name}' holds \${, which an .npmrc would expand`);
    }
  }
  if (ENV_PROVEN.has(name)) {
    env[`pnpm_config_${name.replace(/-/g, '_')}`] = winner(name);
  } else if (isScopeRegistry || name === 'cafile') {
    // A relative cafile is the caller's, like a relative package path.
    rcLines.push(`${name}=${name === 'cafile' ? path.resolve(winner(name)) : winner(name)}`);
  } else if (isToken(name) || SILENT.has(name)) {
    // left as it is
  } else if (s.npm.length && (REFUSED.has(name) || name.startsWith('//') || name.startsWith('@'))) {
    die(`npm setting '${name}' is not carried over to pnpm; unset it or use a .npmrc`);
  } else if (s.npm.length && !s.pnpm.length) {
    warned.push(name);
  }
}
for (const name of warned) process.stderr.write(`npx: npm setting '${name}' has no effect under pnpm\n`);

// The caller's own project .npmrc, found as npm finds it: the nearest folder
// up from the working folder holding package.json or node_modules, else the
// working folder. Its lines come first in the throwaway project's .npmrc.
let projectDir = process.cwd();
for (let dir = process.cwd(); ; dir = path.dirname(dir)) {
  if (fs.existsSync(path.join(dir, 'package.json')) || fs.existsSync(path.join(dir, 'node_modules'))) {
    projectDir = dir;
    break;
  }
  if (path.dirname(dir) === dir) break;
}
let callerRc = '';
try { callerRc = fs.readFileSync(path.join(projectDir, '.npmrc'), 'utf8'); } catch { /* none */ }
const callerIgnoresScripts = /^\s*ignore-scripts\s*=\s*true\s*$/im.test(callerRc);
const ignoreScripts = isTrue(winner('ignore-scripts')) || callerIgnoresScripts;

// ---- Project ---------------------------------------------------------------
// One fresh project per start, on container-local storage, named after this
// pid. The store and cache stay under the gateway's per-backend
// npm_config_cache, so its cache repair still clears them. A read-only /tmp
// (the Helm chart's root filesystem) falls back to HOME, which stays writable.
if (process.env.npm_config_cache) {
  for (const k of Object.keys(env)) if (/^pnpm_config_(store|cache)_dir$/i.test(k)) delete env[k];
  env.pnpm_config_store_dir = path.join(process.env.npm_config_cache, 'pnpm-store');
  env.pnpm_config_cache_dir = path.join(process.env.npm_config_cache, 'pnpm-cache');
}
process.umask(0o077);
const uid = process.getuid();
let runs = null;
for (const dir of [path.join(process.env.TMPDIR || '/tmp', `npx-${uid}`), path.join(process.env.HOME || '/', '.cache', 'npx-run')]) {
  try {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    fs.accessSync(dir, fs.constants.W_OK);
    runs = dir;
    break;
  } catch { /* try the next */ }
}
if (!runs) die('no writable folder for the npx project (tried TMPDIR or /tmp, and HOME)');
const st = fs.lstatSync(runs);
if (st.isSymbolicLink() || !st.isDirectory() || st.uid !== uid) die(`${runs} is a symlink or not owned by uid ${uid}`);
fs.chmodSync(runs, 0o700);
// pnpm keeps its store locks in $XDG_RUNTIME_DIR when that is a private folder
// of ours, else in /tmp, which a read-only root filesystem lacks. Only pnpm's
// install sees this; the program keeps the environment it was given.
if (!env.XDG_RUNTIME_DIR) env.XDG_RUNTIME_DIR = runs;
for (const name of fs.readdirSync(runs)) {
  if (!/^\d+$/.test(name)) continue;
  if (name === String(process.pid) || !fs.existsSync(`/proc/${name}`)) {
    fs.rmSync(path.join(runs, name), { recursive: true, force: true });
  }
}
const project = path.join(runs, String(process.pid));
fs.mkdirSync(project, { mode: 0o700 });
// updateNotifier off: no request for pnpm's own metadata, so a private
// registry sees no public request (row 4).
const yaml = ['updateNotifier: false'];
// npx takes a version as soon as it is published; a user who sets pnpm's
// minimum release age (a protection against fresh, unvetted releases) keeps it.
if (!(settings.get('minimum-release-age') || { pnpm: [] }).pnpm.length) yaml.push('minimumReleaseAge: 0');
if (!ignoreScripts) yaml.push('dangerouslyAllowAllBuilds: true');
const write = (name, text) => fs.writeFileSync(path.join(project, name), text, { mode: 0o600 });
write('package.json', '{"name":"npx-run","private":true}\n');
write('pnpm-workspace.yaml', `${yaml.join('\n')}\n`);
const rcFile = path.join(project, '.npmrc');
let installed;
try {
  // The caller's .npmrc may hold a token: written 0600 and removed as soon as
  // the install ends, whatever happens.
  write('.npmrc', `${callerRc}${callerRc && !callerRc.endsWith('\n') ? '\n' : ''}${rcLines.join('\n')}\n`);
  installed = spawnSync('pnpm', [...(quiet ? ['--silent'] : []), 'add', '-w',
    ...(ignoreScripts ? ['--ignore-scripts'] : []), '--', ...specs], {
    cwd: project,
    env,
    // stdin is the backend's protocol channel and stdout its answers: pnpm gets neither.
    stdio: ['ignore', 2, 2],
  });
} finally {
  fs.rmSync(rcFile, { force: true });
}
if (installed.error) die(`could not run pnpm (${installed.error.code || installed.error.message})`);
if (installed.status !== 0) process.exit(installed.status === null ? 1 : installed.status);

// ---- Exec ------------------------------------------------------------------
const bin = path.join(project, 'node_modules', '.bin');
const runEnv = { ...process.env, PATH: `${bin}${path.delimiter}${process.env.PATH || ''}` };
if (shellCommand !== null) {
  // The shell keeps this pid while the command's children run under it.
  replaceWith('/bin/sh', ['-c', shellCommand], runEnv);
}
if (program === null) {
  // Without -p, the program npx picks: the bin named after the package, else
  // its only bin (several names for one file count as one).
  const deps = Object.keys(JSON.parse(fs.readFileSync(path.join(project, 'package.json'), 'utf8')).dependencies || {});
  const manifest = JSON.parse(fs.readFileSync(path.join(project, 'node_modules', deps[0], 'package.json'), 'utf8'));
  const own = manifest.name.split('/').pop();
  const bins = typeof manifest.bin === 'string' ? { [own]: manifest.bin } : manifest.bin || {};
  const files = new Set(Object.values(bins).map((f) => path.normalize(f)));
  program = bins[own] ? own : files.size === 1 ? Object.keys(bins)[0] : null;
  if (!program) die(`cannot tell which program of ${specs[0]} to run; name it with -p`);
}
// With -p the command is looked up like any command, the project's bins first,
// so `npx -p typescript node` finds node.
const found = program.includes('/') ? program
  : runEnv.PATH.split(path.delimiter).map((d) => path.join(d, program)).find(isExecutable);
if (!found || !isExecutable(found)) die(`no program '${program}' among the installed packages or on PATH`);
replaceWith(found, rest, runEnv);
