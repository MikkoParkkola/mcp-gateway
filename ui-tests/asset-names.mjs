// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
// The served UI asset set, computed the way the gateway does (src/gateway/ui/shell.rs build_set): node's
// own copy, so the fixture server can serve what the gateway serves. A lib row (shell_build_tests.rs T3) runs this
// file as a script and compares its outcome with Rust's on the real tree and on every small tree. Node stdlib only.

import { createHash } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const UI = join(ROOT, 'src/gateway/ui');
const PREFIX = '/ui/assets/';
const FRAME_TAGS = ['<style id="frame">', '</style>'];
const SCREENS_TAGS = ['<script type="application/json" id="screens">', '</script>'];
const SERVED_EXTENSIONS = ['css', 'js', 'json', 'woff2', 'svg', 'png'];

/** A build failure: `kind` is one of the eight kinds Rust gives too. */
class BuildError extends Error {
  constructor(kind, message) {
    super(message);
    this.kind = kind;
  }
}

const nameChar = (c) => /[A-Za-z0-9_.-]/.test(c);

/**
 * Each reference's name range [start, end): the longest name-class run after the prefix. A bare prefix is a
 * reference to the empty name, which no asset has, so the build refuses it (strict, as in Rust).
 */
function references(text) {
  const found = [];
  let from = 0;
  for (;;) {
    const at = text.indexOf(PREFIX, from);
    if (at < 0) return found;
    const start = at + PREFIX.length;
    let end = start;
    while (end < text.length && nameChar(text[end])) end += 1;
    found.push([start, end]);
    from = end;
  }
}

/** `text` with each referenced name replaced by `to(name)`; a name `to` gives undefined stays as written. */
function mapReferences(text, to) {
  let out = '';
  let last = 0;
  for (const [start, end] of references(text)) {
    const name = text.slice(start, end);
    out += text.slice(last, start) + (to(name) ?? name);
    last = end;
  }
  return out + text.slice(last);
}

const namesIn = (text) => references(text).map(([start, end]) => text.slice(start, end));

/** Refuses unless the document holds exactly one element with these tags, and it is empty (zero bytes between). */
function emptyElement(document, [open, close], [countKind, emptyKind]) {
  const count = document.split(open).length - 1;
  if (count !== 1) throw new BuildError(countKind, `${count} elements ${open}`);
  const start = document.indexOf(open) + open.length;
  const end = document.indexOf(close, start);
  if (end < 0) throw new BuildError(countKind, `${open} is never closed`);
  if (end !== start) throw new BuildError(emptyKind, `${open} is not empty`);
}

/** `document` with `content` put into its (empty) element opened by `open`. */
function fill(document, open, content) {
  const at = document.indexOf(open);
  const cut = at < 0 ? document.length : at + open.length;
  return document.slice(0, cut) + content + document.slice(cut);
}

/** Whether one `import { ... } from '<spec>'` statement names register (before any `as`) from the shell. */
function registerFromShell(statement) {
  const open = statement.indexOf('{');
  const close = statement.indexOf('}');
  if (open < 0 || close < 0) return false;
  const named = statement
    .slice(open + 1, close)
    .split(',')
    .some((name) => name.trim().split(/\s+/)[0] === 'register');
  const rest = statement.slice(close + 1).trim();
  if (!rest.startsWith('from')) return false;
  const spec = rest.slice('from'.length).trim().replace(/;+$/, '').trim().replace(/^['"]+|['"]+$/g, '');
  return named && spec === '/ui/assets/shell.js';
}

/**
 * Whether a module's HEADER imports register from the shell (delta D1): the leading run of blank lines, line
 * comments, block comments and import statements, ending at the first other line.
 */
function importsRegister(text) {
  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i].trim();
    if (line === '' || line.startsWith('//')) continue;
    if (line.startsWith('/*')) {
      let rest = line;
      while (!rest.includes('*/')) {
        i += 1;
        if (i >= lines.length) return false;
        rest = lines[i];
      }
      continue;
    }
    if (!line.startsWith('import')) return false;
    if (line.startsWith('import {')) {
      let statement = line;
      while (!statement.includes('}')) {
        i += 1;
        if (i >= lines.length) return false;
        statement += lines[i];
      }
      if (registerFromShell(statement)) return true;
    }
  }
  return false;
}

const digest = (bytes, encoding) => createHash('sha256').update(bytes).digest(encoding);

/** The plain name's stem, the first 12 hex digits of the SHA-256 of `bytes`, its extension. */
function servedName(plain, bytes) {
  const hex = digest(bytes, 'hex').slice(0, 12);
  const dot = plain.lastIndexOf('.');
  return dot < 0 ? `${plain}.${hex}` : `${plain.slice(0, dot)}.${hex}${plain.slice(dot)}`;
}

/** Whether an asset's text is scanned for references and rewritten: css and js. */
const isText = (name) => /\.(css|js)$/.test(name);
/** Byte order for ASCII names, as Rust's BTreeMap sorts them. */
const byName = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

/**
 * Builds the served set from source-form files [{ name, path, bytes }], in Rust's check order: name-collision,
 * frame elements, screens elements, unknown-reference, cycle, screen-without-css. `manifest` is 'derive' or
 * { asWritten: text }. Returns { assets: [{ plain, served, bytes }], document, manifest: [[stem, js, css]] }.
 */
export function buildSet(files, document, frameCss, manifest) {
  const byFile = new Map();
  for (const file of files) {
    const first = byFile.get(file.name);
    if (first) throw new BuildError('name-collision', `${file.name}: ${first.path} and ${file.path}`);
    byFile.set(file.name, file);
  }
  emptyElement(document, FRAME_TAGS, ['frame-elements', 'frame-not-empty']);
  emptyElement(document, SCREENS_TAGS, ['screens-elements', 'screens-not-empty']);

  const names = [...byFile.keys()].sort(byName);
  const textOf = (name) => {
    if (!isText(name)) return undefined;
    try {
      return new TextDecoder('utf-8', { fatal: true }).decode(byFile.get(name).bytes);
    } catch {
      return undefined;
    }
  };
  const deps = new Map(names.map((name) => [name, textOf(name) === undefined ? [] : namesIn(textOf(name))]));
  const written = typeof manifest === 'object' ? manifest.asWritten : '';
  const owners = [
    ...deps,
    ['index.html', namesIn(document)],
    ['frame.css', namesIn(frameCss)],
    ['the written screens', namesIn(written)],
  ];
  for (const [owner, refs] of owners) {
    const name = refs.find((ref) => !byFile.has(ref));
    if (name !== undefined) throw new BuildError('unknown-reference', `${owner}: ${PREFIX}${name} names no asset`);
  }

  const order = [];
  const stack = [];
  const visit = (name) => {
    if (order.includes(name)) return;
    const at = stack.indexOf(name);
    if (at >= 0) throw new BuildError('cycle', [...stack.slice(at), name].join(' -> '));
    stack.push(name);
    for (const dep of deps.get(name)) visit(dep);
    stack.pop();
    order.push(name);
  };
  for (const name of names) visit(name);

  const served = new Map();
  const assets = [];
  for (const name of order) {
    const text = textOf(name);
    const bytes =
      text === undefined ? byFile.get(name).bytes : Buffer.from(mapReferences(text, (n) => served.get(n)), 'utf8');
    served.set(name, servedName(name, bytes));
    assets.push({ plain: name, served: served.get(name), bytes });
  }
  assets.sort((a, b) => byName(a.plain, b.plain));
  const rewrite = (text) => mapReferences(text, (n) => served.get(n));

  const screens = [];
  for (const name of names) {
    if (!name.endsWith('.js')) continue;
    const stem = name.slice(0, -'.js'.length);
    const text = textOf(name);
    if (text === undefined || !importsRegister(text)) continue;
    const css = served.get(`${stem}.css`);
    if (css === undefined) {
      throw new BuildError('screen-without-css', `${stem}: ${name} imports register but ${stem}.css is missing`);
    }
    screens.push([stem, served.get(name), css]);
  }
  screens.sort((a, b) => byName(a[0], b[0]));

  const content =
    typeof manifest === 'object'
      ? rewrite(manifest.asWritten)
      : `{${screens.map(([stem, js, css]) => `"${stem}": {"js": "${PREFIX}${js}", "css": "${PREFIX}${css}"}`).join(', ')}}`;
  const framed = fill(rewrite(document), FRAME_TAGS[0], rewrite(frameCss));
  return { assets, document: fill(framed, SCREENS_TAGS[0], content), manifest: screens };
}

/** A served name with its 12-hex label removed (shell.<hex>.js is shell.js); any other name is kept. */
function plainName(served) {
  const parts = served.split('.');
  if (parts.length < 3 || !/^[0-9a-fA-F]{12}$/.test(parts[parts.length - 2])) return served;
  return [...parts.slice(0, -2), parts[parts.length - 1]].join('.');
}

/** `document` with its first element's content cut out, and that content ('' when there is no element). */
function takeElement(document, [open, close]) {
  const at = document.indexOf(open);
  if (at < 0) return [document, ''];
  const start = at + open.length;
  const end = document.indexOf(close, start);
  if (end < 0) return [document, ''];
  return [document.slice(0, start) + document.slice(end), document.slice(start, end)];
}

/**
 * C2 only (goes at C3 with Rust's): today's hashed tree in source form, as Rust's normalise does. Known served
 * names and the references to them become plain; an unknown hashed reference stays; the frame and screens elements
 * are emptied and the screens text comes back as the written manifest.
 */
export function normalise(assets, document, frameCss) {
  const known = new Map(assets.map(({ name }) => [name, plainName(name)]));
  const plain = (text) => mapReferences(text, (n) => known.get(n));
  const files = assets.map(({ name, path, bytes }) => {
    const plainAs = known.get(name);
    let out = bytes;
    if (isText(plainAs)) {
      try {
        out = Buffer.from(plain(new TextDecoder('utf-8', { fatal: true }).decode(bytes)), 'utf8');
      } catch {
        out = bytes;
      }
    }
    return { name: plainAs, path: plainName(path), bytes: out };
  });
  const [unframed] = takeElement(plain(document), FRAME_TAGS);
  const [bare, written] = takeElement(unframed, SCREENS_TAGS);
  return { files, document: bare, frameCss: plain(frameCss), written };
}

/** Every served file under the asset folder as { name, path, bytes }; path is relative, joined with '/'. */
function readTree(dir = join(UI, 'shell'), prefix = '') {
  const found = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = prefix + entry.name;
    if (entry.isDirectory()) {
      found.push(...readTree(join(dir, entry.name), `${path}/`));
    } else if (SERVED_EXTENSIONS.includes(entry.name.slice(entry.name.lastIndexOf('.') + 1))) {
      found.push({ name: entry.name, path, bytes: readFileSync(join(dir, entry.name)) });
    }
  }
  return found;
}

/** The policy for a built document: csp-base.txt with its frame's SHA-256 source, as shell.rs csp() builds it. */
function policy(document) {
  const [, frame] = takeElement(document, FRAME_TAGS);
  const source = `'sha256-${digest(Buffer.from(frame, 'utf8'), 'base64')}'`;
  return readFileSync(join(UI, 'csp-base.txt'), 'utf8').trimEnd().replaceAll('{frame}', source);
}

/** The outcome both sides print for T3: the served map, the document's SHA-256, the policy and the screens. */
function outcome(build) {
  try {
    const set = build();
    return {
      ok: true,
      served: Object.fromEntries(set.assets.map((a) => [a.plain, a.served])),
      documentSha256: digest(Buffer.from(set.document, 'utf8'), 'hex'),
      csp: policy(set.document),
      manifest: set.manifest.map(([stem]) => stem),
    };
  } catch (err) {
    if (err instanceof BuildError) return { ok: false, kind: err.kind };
    throw err;
  }
}

/** The real tree, normalised and built with the derived manifest (as Rust's real_built(Derive)). */
function realOutcome() {
  const index = readFileSync(join(UI, 'shell/index.html'), 'utf8');
  const frame = readFileSync(join(UI, 'shell-src/frame.css'), 'utf8');
  const { files, document, frameCss } = normalise(readTree(), index, frame);
  return outcome(() => buildSet(files, document, frameCss, 'derive'));
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  const input = JSON.parse(Buffer.concat(chunks).toString('utf8'));
  const result = input.real
    ? realOutcome()
    : outcome(() =>
        buildSet(
          input.files.map(({ name, path, text }) => ({ name, path, bytes: Buffer.from(text, 'utf8') })),
          input.document,
          input.frameCss,
          input.manifest,
        ),
      );
  process.stdout.write(`${JSON.stringify(result)}\n`);
}
