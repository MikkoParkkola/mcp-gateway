// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import { appendFile, chmod, mkdir, readFile, writeFile } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { startGateway } from './gateway.mjs';
import { STUB } from './seeds.mjs';

// D12 probe for the To do page's spec (scratch, never merged): for each path the To do detail names as where a decision is made, a real
// gateway shows whether the item leaves the list at once, only after a configuration reload, or not at all.
// One JSON line per step on stdout. Run: JOURNEYS_GATEWAY_BIN=<bin> node journeys/d12.probe.mjs
const REPO = dirname(dirname(dirname(fileURLToPath(import.meta.url))));
const BIN = process.env.JOURNEYS_GATEWAY_BIN;
const WAIT_MS = 45_000;
const say = (o) => console.log(JSON.stringify({ d12: o }));
const pause = (ms) => new Promise((r) => { setTimeout(r, ms); });

/** A loadable capability named `name` in `dir`, pinned by the gateway's own `cap pin`; returns its path and pinned text. */
async function pinnedCapability(dir, name, env) {
  const model = await readFile(join(REPO, 'capabilities', 'automation', 'agent_search.yaml'), 'utf8');
  const body = model.replace(/^sha256:.*\n/m, '').replace(/^name: agent_search$/m, `name: ${name}`);
  const path = join(dir, `${name}.yaml`);
  await writeFile(path, body);
  const r = spawnSync(BIN, ['cap', 'pin', path], { env, encoding: 'utf8', timeout: 30_000 });
  say({ setup: `cap pin ${name}`, status: r.status, out: `${r.stdout}${r.stderr}`.trim().slice(0, 300) });
  return { path, pinned: await readFile(path, 'utf8') };
}

/** The open decisions, retried through a 503 while a source is not ready. */
async function decisions(gw) {
  for (let i = 0; i < 30; i += 1) {
    const reply = await gw.api('/ui/api/decisions');
    if (reply.status === 200) return (await reply.json()).decisions;
    await pause(1000);
  }
  throw new Error('GET /ui/api/decisions never answered 200');
}

/** Seconds until no item matches, polling each second up to WAIT_MS; null if it is still there. */
async function secondsUntilGone(gw, match) {
  const start = Date.now();
  while (Date.now() - start < WAIT_MS) {
    if (!(await decisions(gw)).some(match)) return Math.round((Date.now() - start) / 100) / 10;
    await pause(1000);
  }
  return null;
}

/** Waits until an item matches (it must exist before its fix is tried); returns it or throws. */
async function present(gw, what, match) {
  const start = Date.now();
  while (Date.now() - start < WAIT_MS) {
    const found = (await decisions(gw)).find(match);
    if (found) return found;
    await pause(1000);
  }
  throw new Error(`stop and report: no item for ${what} appeared within ${WAIT_MS / 1000} s`);
}

/** One D12 leg: do the fix, then time the item's leaving; if it stays, reload the configuration and time it again. */
async function leg(gw, label, match, fix, replacedBy) {
  const before = await present(gw, label, match);
  await fix();
  const now = await secondsUntilGone(gw, match);
  let afterReload = null;
  if (now === null) {
    const reload = await fetch(`${gw.origin}/ui/api/reload`, { method: 'POST', headers: { Authorization: `Bearer ${gw.adminKey}` } });
    say({ leg: label, reload: reload.status });
    afterReload = await secondsUntilGone(gw, match);
  }
  const replaced = replacedBy ? (await decisions(gw)).filter(replacedBy).map((d) => d.kind) : [];
  say({ leg: label, kind: before.kind, reason: before.reason ?? null, leftWithin_s: now, leftAfterReload_s: afterReload, replacedBy: replaced });
}

const capOf = (kind, name) => (d) => d.kind === kind && (d.tool === name || JSON.stringify(d).includes(name));
const serverCommand = (home, name) => `${process.execPath} ${STUB} ${join(home, `stub-${name}.log`)}`;

const gw = await startGateway({ seed: 'fresh' });
try {
  const env = { ...process.env, MCP_GATEWAY_TEST_HOME_DIR: gw.home, HOME: gw.decoy };
  // Capabilities: five pinned files, each loaded at start under its own name.
  const capDir = join(gw.home, 'd12-caps');
  await mkdir(capDir, { recursive: true });
  const caps = {};
  for (const name of ['d12_pin', 'd12_restore', 'd12_perm', 'd12_syntax', 'd12_back']) caps[name] = await pinnedCapability(capDir, name, env);
  // init writes `capabilities: directories: [capabilities]` (relative to the working directory); point it at ours.
  const config = await readFile(gw.configPath, 'utf8');
  const capAnchor = /^capabilities:\n {2}directories:\n {4}- capabilities$/m;
  if (!capAnchor.test(config)) throw new Error('stop and report: init\'s capabilities block is not the expected one');
  await writeFile(gw.configPath, config.replace(capAnchor, `capabilities:\n  directories:\n    - "${capDir}"`));
  // Client config files: two servers to adopt, and one file the gateway may not read.
  const mcpDir = join(gw.home, '.config', 'mcp');
  await mkdir(mcpDir, { recursive: true });
  const server = (n) => ({ command: process.execPath, args: [STUB, join(gw.home, `stub-${n}.log`)] });
  await writeFile(join(mcpDir, 'd12-adopt.json'), JSON.stringify({ mcpServers: { 'd12-hand': server('d12-hand'), 'd12-add': server('d12-add') } }));
  await writeFile(join(mcpDir, 'd12-locked.json'), JSON.stringify({ mcpServers: {} }));
  await chmod(join(mcpDir, 'd12-locked.json'), 0o000);
  await gw.restart();
  say({ setup: 'restarted with capabilities and client files' });

  // Make each capability item: an edit that keeps the old pin line (changed), then the unreadable ones.
  for (const { path } of Object.values(caps)) await appendFile(path, '\n# d12 edit\n');
  const pinLine = (text) => text.match(/^sha256:.*$/m)[0];
  await present(gw, 'd12_perm changed', capOf('capability_changed', 'd12_perm'));
  await chmod(caps.d12_perm.path, 0o000);
  const edited = async (name) => readFile(caps[name].path, 'utf8');
  // An unreadable item exists only for a file already recorded as changed, so each waits for its changed item first.
  await present(gw, 'd12_syntax changed', capOf('capability_changed', 'd12_syntax'));
  await present(gw, 'd12_back changed', capOf('capability_changed', 'd12_back'));
  await writeFile(caps.d12_syntax.path, (await edited('d12_syntax')).replace(/^sha256:.*$/m, 'sha256: not-a-pin'));
  await writeFile(caps.d12_back.path, (await edited('d12_back')).replace(/^sha256:.*$/m, 'sha256: not-a-pin'));

  // The legs, each with the fix the detail names.
  await leg(gw, 'adopt by hand edit of gateway.yaml', (d) => d.kind === 'adopt' && JSON.stringify(d).includes('d12-hand'), async () => {
    const text = await readFile(gw.configPath, 'utf8');
    const entry = `  d12-hand:\n    command: "${serverCommand(gw.home, 'd12-hand')}"\n`;
    if (/^backends: \{\}$/m.test(text)) await writeFile(gw.configPath, text.replace(/^backends: \{\}$/m, `backends:\n${entry}`));
    else if (/^backends:$/m.test(text)) await writeFile(gw.configPath, text.replace(/^backends:$/m, `backends:\n${entry}`));
    else await appendFile(gw.configPath, `\nbackends:\n${entry}`);
  });
  await leg(gw, 'adopt by Add a server', (d) => d.kind === 'adopt' && JSON.stringify(d).includes('d12-add'), async () => {
    const r = await fetch(`${gw.origin}/ui/api/backends`, { method: 'POST',
      headers: { Authorization: `Bearer ${gw.adminKey}`, 'Content-Type': 'application/json', Origin: gw.origin },
      body: JSON.stringify({ name: 'd12-add', command: serverCommand(gw.home, 'd12-add') }) });
    say({ leg: 'adopt by Add a server', post: r.status, body: (await r.text()).slice(0, 200) });
  });
  await leg(gw, 'changed capability re-pinned', capOf('capability_changed', 'd12_pin'), async () => {
    const r = spawnSync(BIN, ['cap', 'pin', caps.d12_pin.path], { env, encoding: 'utf8', timeout: 30_000 });
    say({ leg: 'changed capability re-pinned', pin: r.status });
  });
  await leg(gw, 'changed capability content put back', capOf('capability_changed', 'd12_restore'), async () => {
    await writeFile(caps.d12_restore.path, caps.d12_restore.pinned);
  });
  await leg(gw, 'unreadable capability permissions fixed', capOf('capability_unreadable', 'd12_perm'), async () => {
    await chmod(caps.d12_perm.path, 0o644);
  }, capOf('capability_changed', 'd12_perm'));
  await leg(gw, 'unreadable capability syntax fixed (edit kept)', capOf('capability_unreadable', 'd12_syntax'), async () => {
    await writeFile(caps.d12_syntax.path, (await edited('d12_syntax')).replace(/^sha256:.*$/m, pinLine(caps.d12_syntax.pinned)));
  }, capOf('capability_changed', 'd12_syntax'));
  await leg(gw, 'unreadable capability pinned content put back', capOf('capability_unreadable', 'd12_back'), async () => {
    await writeFile(caps.d12_back.path, caps.d12_back.pinned);
  }, capOf('capability_changed', 'd12_back'));
  await leg(gw, 'unreadable client file fixed', (d) => d.kind === 'client_config_unreadable' && JSON.stringify(d).includes('d12-locked'), async () => {
    await chmod(join(mcpDir, 'd12-locked.json'), 0o644);
  });
  say({ done: true, access_request: 'not run: needs a refused agent with a proven identity; the lead decides' });
} catch (e) {
  say({ error: String(e?.message ?? e) });
  process.exitCode = 1;
} finally {
  await gw.stop();
}
