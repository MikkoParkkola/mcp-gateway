// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
// Scrolling 10,000 Activity rows, on the phone profile (4x CPU, Fast 4G) and on
// desktop: frames per second from Chrome's own per-frame record of one long
// scroll gesture (scroll-read.mjs), with dropped frames, frames missing
// content, partial frames and long gaps beside it. Reported only on hosted
// runners; any gate belongs to a fixed runner, not to these rows.
//
// Deadlines: every load has one allowance (ALLOWANCE_MS), and each of its steps
// waits against the time left until it. A step past it makes the load invalid,
// recorded with the step and the time it expired at. The trace is read in a
// worker thread that is terminated at the deadline, so a reading that never
// ends cannot hold the row. Each load launches its own browser; a close that
// outlives its own bound (CLEANUP_MS) is abandoned and that browser's process
// is killed, so neither Playwright's teardown nor the next load waits on it.
// The only wait this file leaves unbounded is the test timeout itself, which
// is set above the sum of every load's allowance and cleanup bound.
import { mkdirSync, writeFileSync } from 'node:fs';
import { Worker } from 'node:worker_threads';
import { chromium } from '@playwright/test';
import { test, expect } from '../tests/base.mjs';
import { LOADS, RESULTS, applyProfile, loadContextOptions, rank, readRows, signedIn, writeRow } from './profile.mjs';
import { readFrames } from './scroll-read.mjs';

const DIR = `${RESULTS}perf/scroll/`;
const BUDGET_FPS = 60;
// Never blocking on hosted runners (lead ruling 2026-11-21).
const BLOCKING = { fps: false, missing: false };
const MODE = 'reported';

const ROW_COUNT = 10_000;
const PER_PAGE = 500;
const PAGE_COUNT = ROW_COUNT / PER_PAGE;
const DISTANCE_PX = 12_000;
const SPEED_PX_S = 3_000;
const FILL_MS = 60_000;
// Cold loads for S1 + S3, capped at 5 whatever PERF_LOADS says (lead ruling 2026-11-29): at CI's 20 a load costs
// 41.7 s on phone and 15.7 s on desktop (the 10k-row fill is 83% of it, register 2479), about 21 min a run. The p25
// of 5 is the 2nd-lowest load. Go back to 20 if a row's fps p25-to-max spread ever exceeds 2 fps (measured 0.24
// phone, 0.50 desktop).
const SCROLL_LOADS = Math.min(LOADS, 5);

// One load's allowance, itemised: the page load 10 s, the fill's own 60 s bound, a 1 s settle, a plain gesture
// (4.2 s measured) and a stressed one (6.84 s measured, the slowest), 1 s for the stress and its settle, two trace
// ends and parses (0.3 s each), and 5 s of slack: 88.64 s, rounded up.
const ALLOWANCE_MS = 90_000;
// How long a page, context or browser close may take before it is abandoned and the browser killed.
const CLEANUP_MS = 5_000;
// Writing the row's files and the summary.
const SUMMARY_RESERVE_MS = 10_000;

// ------------------------------------------------------------ the fixture

const fakeCall = (n) => ({
  id: `scroll-${n}`, kind: 'call', timestamp: new Date(Date.UTC(2026, 10, 19, 8) - n * 1000).toISOString(),
  outcome: 'ok', who: { credential_kind: 'api_key', account: 'ops' }, server: 'docs', tool: `tool.${n}`,
});

/**
 * Activity's list, 20 pages of 500 rows, cursors p1..p19. Answered with no Fast 4G wait on either profile
 * (lead ruling 2026-11-29): the pages only fill the list before the gesture, which asks for nothing, and with the wait
 * a hosted runner's phone fill ran out its 60 s bound at 7,500-8,000 rows on all 5 loads. The gesture keeps the full
 * phone profile (4x CPU).
 */
async function serveActivity(page, served) {
  await page.route((url) => url.pathname === '/ui/api/activity', async (route) => {
    const cursor = new URL(route.request().url()).searchParams.get('cursor');
    const at = cursor ? Number(cursor.slice(1)) : 0;
    served.push(at);
    const rows = Array.from({ length: PER_PAGE }, (_, i) => fakeCall(at * PER_PAGE + i));
    await route.fulfill({ json: { rows, next_cursor: at + 1 < PAGE_COUNT ? `p${at + 1}` : null } }).catch(() => {});
  });
}

/** This file launches its own browsers, so it keeps every request on the fixture server itself (tests/base.mjs does so for the default context). */
async function fixtureOnly(context, baseURL) {
  const home = new URL(baseURL).origin;
  await context.route('**/*', (route) => {
    const { origin, protocol } = new URL(route.request().url());
    return origin === home || protocol === 'data:' ? route.continue() : route.abort('blockedbyclient');
  });
}

// ------------------------------------------------------------ deadlines

class Expired extends Error {
  constructor(step, elapsedMs) {
    super(`${step} expired at ${elapsedMs} ms`);
    this.step = step;
    this.elapsedMs = elapsedMs;
  }
}

/** `promise`, or Expired(step) once the load's deadline passes. */
function byDeadline(load, step, promise) {
  const left = load.deadline - Date.now();
  if (left <= 0) return Promise.reject(new Expired(step, Date.now() - load.started));
  let timer;
  const late = new Promise((_, fail) => { timer = setTimeout(() => fail(new Expired(step, Date.now() - load.started)), left); });
  return Promise.race([promise, late]).finally(() => clearTimeout(timer));
}

/** Read the trace in a worker, terminated if the deadline comes first. */
function readInWorker(load, events, offsetPx, { hang = false } = {}) {
  const worker = new Worker(new URL('./scroll-read.mjs', import.meta.url));
  const answer = new Promise((ok, fail) => {
    worker.once('message', ok);
    worker.once('error', fail);
  });
  worker.postMessage({ events, offsetPx, distancePx: DISTANCE_PX, hang });
  return byDeadline(load, 'parse', answer).finally(() => worker.terminate());
}

/** Close within CLEANUP_MS, or abandon the close and kill the browser's process (`pid`). Returns what happened. */
async function closeBounded({ close, pid, kill = (id) => process.kill(id, 'SIGKILL') }) {
  let timer;
  const late = new Promise((ok) => { timer = setTimeout(() => ok('expired'), CLEANUP_MS); });
  const closed = Promise.resolve().then(close).then(() => 'closed', () => 'closed');
  const outcome = await Promise.race([closed, late]).finally(() => clearTimeout(timer));
  if (outcome === 'closed') return 'closed';
  if (pid) {
    try { kill(pid); } catch { /* already gone */ }
  }
  closed.catch(() => {});
  return 'cleanup_expired';
}

// ------------------------------------------------------------ one load

class Invalid extends Error {}

/** What a load stresses between its two gestures: nothing (one gesture), raster cost, or main-thread work. */
const STRESS = { plain: 'plain', raster: 'raster cost', busy: 'main-thread work' };

/** Bring the list's end into view until it holds every row and the last page was served, or the fill's bound passes. */
async function fill(page, served) {
  const started = Date.now();
  let rows = 0;
  while (Date.now() - started < FILL_MS) {
    rows = await page.locator('.activity-rows > a').count();
    if (rows >= ROW_COUNT && served.includes(PAGE_COUNT - 1)) break;
    await page.evaluate(() => window.scrollTo(0, document.documentElement.scrollHeight));
    await page.waitForTimeout(100);
  }
  return { complete: rows >= ROW_COUNT && served.includes(PAGE_COUNT - 1), rows, pages: served.length, cursorLeft: !served.includes(PAGE_COUNT - 1) };
}

async function toTopAndSettle(page) {
  await page.evaluate(() => window.scrollTo(0, 0));
  await page.waitForTimeout(1000);
}

/** One traced gesture, read in a worker. `hooks` replace a step for row S4. */
async function tracedGesture(load, page, cdp, profile, hooks) {
  let point = null;
  if (!hooks.gesture) {
    const box = await page.locator('.activity-rows').boundingBox();
    const view = page.viewportSize();
    const top = Math.max(box?.y ?? 0, 0);
    const bottom = Math.min((box?.y ?? 0) + (box?.height ?? 0), view.height);
    if (!box || bottom <= top) throw new Invalid('no visible part of the list to scroll');
    point = { x: box.x + box.width / 2, y: top + (bottom - top) / 2 };
  }
  const events = [];
  const take = ({ value }) => events.push(...value);
  cdp.on('Tracing.dataCollected', take);
  const complete = new Promise((ok) => cdp.once('Tracing.tracingComplete', ok));
  try {
    await cdp.send('Tracing.start', {
      transferMode: 'ReportEvents',
      traceConfig: { includedCategories: ['devtools.timeline', 'disabled-by-default-devtools.timeline.frame', 'cc', 'benchmark', 'input'] },
    });
    const sent = Date.now();
    await byDeadline(load, 'gesture', hooks.gesture ? hooks.gesture() : cdp.send('Input.synthesizeScrollGesture', {
      ...point, xDistance: 0, yDistance: -DISTANCE_PX, speed: SPEED_PX_S, preventFling: true,
      gestureSourceType: profile === 'phone' ? 'touch' : 'mouse',
    }));
    const wallMs = Date.now() - sent;
    await cdp.send('Tracing.end');
    await byDeadline(load, 'trace', hooks.traceComplete ? hooks.traceComplete() : complete);
    const offsetPx = await page.evaluate(() => window.scrollY);
    const reading = await readInWorker(load, events, offsetPx, { hang: hooks.parseHang === true });
    return { ...reading, wallMs, offsetPx };
  } finally {
    cdp.off('Tracing.dataCollected', take);
  }
}

/**
 * One cold load in its own browser: fill the list, read one gesture, and for a stressed load read a second one
 * after the stress. Never throws: an invalid load comes back with its reason (and the step that expired).
 */
async function measureLoad(baseURL, profile, { stress = STRESS.plain, hooks = {}, allowanceMs = ALLOWANCE_MS } = {}) {
  const load = { started: Date.now(), deadline: Date.now() + allowanceMs };
  const out = { valid: false, fill: null, readings: [], error: null, cleanup: null, ms: {} };
  const mark = (step, since) => { out.ms[step] = Date.now() - since; return Date.now(); };
  let t = Date.now();
  // A browser server, so the row knows the process to kill if a close never comes back.
  const server = await chromium.launchServer();
  const browser = await chromium.connect(server.wsEndpoint());
  try {
    const context = await browser.newContext(loadContextOptions(profile));
    await fixtureOnly(context, baseURL);
    const page = await context.newPage();
    // Phone: applyProfile's Emulation.setCPUThrottlingRate (rate 4) returned without error, or this throws.
    const cdp = (await applyProfile(page, profile)) ?? await context.newCDPSession(page);
    await signedIn(page, 'activity', { profile });
    const served = [];
    await serveActivity(page, served);
    await byDeadline(load, 'navigation', hooks.navigate ? hooks.navigate(page) : page.goto('/ui/activity/status'));
    t = mark('launch+navigation', t);
    out.fill = await byDeadline(load, 'fill', hooks.fill ? hooks.fill(page) : fill(page, served));
    t = mark('fill', t);
    if (!out.fill.complete) throw new Invalid(`the fill stopped short: ${out.fill.rows} rows, ${out.fill.pages} pages`);
    await toTopAndSettle(page);
    out.readings.push(await tracedGesture(load, page, cdp, profile, hooks));
    t = mark('settle+gesture+trace+parse', t);
    if (stress === STRESS.raster) {
      await page.evaluate(() => {
        for (const row of document.querySelectorAll('.activity-rows > a')) {
          row.style.boxShadow = '0 0 40px rgba(0, 0, 0, 0.5)';
          row.style.filter = 'blur(1px)';
        }
      });
    } else if (stress === STRESS.busy) {
      await page.evaluate(() => {
        const spin = () => {
          const until = performance.now() + 40;
          while (performance.now() < until) { /* the main-thread stall */ }
          requestAnimationFrame(spin);
        };
        requestAnimationFrame(spin);
      });
    }
    if (stress !== STRESS.plain) {
      await toTopAndSettle(page);
      out.readings.push(await tracedGesture(load, page, cdp, profile, hooks));
    }
    const bad = out.readings.find((r) => !r.valid);
    if (bad) throw new Invalid(bad.reason);
    out.valid = true;
  } catch (err) {
    out.error = err instanceof Expired ? { step: err.step, elapsedMs: err.elapsedMs, message: err.message }
      : { message: err instanceof Error ? err.message : String(err) };
  } finally {
    out.cleanup = await closeBounded({
      close: hooks.close ?? (async () => { await browser.close(); await server.close(); }),
      pid: server.process()?.pid,
      kill: hooks.kill,
    });
    mark('cleanup', t);
  }
  return out;
}

// ------------------------------------------------------------ the rows

/** The budget a row misses, by side. fps is a floor (under 60 misses); missing content is a ceiling (any misses). */
function misses(row, blocking = BLOCKING) {
  const found = { blocking: [], reported: [] };
  const side = (metric) => (blocking[metric] ? 'blocking' : 'reported');
  const p25 = row.fps?.p25;
  if (!Number.isFinite(p25)) found[side('fps')].push('fps p25 was not measured');
  else if (p25 < BUDGET_FPS) found[side('fps')].push(`fps p25 ${p25} is under ${BUDGET_FPS}`);
  const p75 = row.missing?.p75;
  if (Number.isFinite(p75) && p75 > 0) found[side('missing')].push(`missing-content frames p75 ${p75} is over 0`);
  return found;
}

const ranks = (values, low) => {
  if (values.length === 0) return { loads: 0, [low ? 'p25' : 'p75']: null, p50: null, max: null };
  const sorted = [...values].sort((a, b) => a - b);
  return { loads: sorted.length, [low ? 'p25' : 'p75']: rank(sorted, low ? 0.25 : 0.75), p50: rank(sorted, 0.5), max: sorted.at(-1) };
};

/** One (row, profile) summary entry from its valid readings and its errors. */
function scrollRow(page, profile, readings, errors, attempted) {
  const pick = (key) => readings.map((r) => r[key]);
  return {
    page,
    profile,
    mode: MODE,
    fps: { ...ranks(pick('fps'), true), budget: BUDGET_FPS, blocks: BLOCKING.fps },
    dropped: ranks(pick('dropped'), false),
    missing: { ...ranks(pick('missing'), false), blocks: BLOCKING.missing },
    partial: ranks(pick('partial'), false),
    gaps: ranks(pick('gaps'), false),
    loadsAttempted: attempted,
    loadsMeasured: readings.length,
    errors,
    coverage: attempted ? readings.length / attempted : 0,
  };
}

/** A failed load as one error line: its reason, and the step that expired with its time. */
const errorOf = (load) => (load.error?.step ? `${load.error.step} expired at ${load.error.elapsedMs} ms` : load.error?.message ?? 'invalid')
  + (load.cleanup === 'closed' ? '' : `; ${load.cleanup}`);

// Every load's allowance and cleanup bound, plus the summary: no load can reach the test timeout.
const timeFor = (loads) => loads * (ALLOWANCE_MS + CLEANUP_MS) + SUMMARY_RESERVE_MS;

/** Run `loads` loads of one kind; a load that could not finish in the test's time left is not started. */
async function runLoads(baseURL, profile, loads, opts) {
  const end = Date.now() + test.info().timeout - SUMMARY_RESERVE_MS;
  const done = [];
  const errors = [];
  for (let i = 0; i < loads; i++) {
    if (end - Date.now() < ALLOWANCE_MS + CLEANUP_MS) {
      errors.push('not run: time');
      continue;
    }
    const load = await measureLoad(baseURL, profile, opts);
    done.push(load);
    if (!load.valid || load.cleanup !== 'closed') errors.push(errorOf(load));
  }
  return { done, errors };
}

for (const profile of ['phone', 'desktop']) {
  test(`S1 + S3 ${profile}: fps p25 at 10,000 Activity rows is reported against ${BUDGET_FPS}`, async ({ baseURL }) => {
    test.setTimeout(timeFor(SCROLL_LOADS));
    const { done, errors } = await runLoads(baseURL, profile, SCROLL_LOADS, {});
    const readings = done.filter((l) => l.valid).map((l) => l.readings[0]);
    const result = scrollRow('scroll', profile, readings, errors, SCROLL_LOADS);
    const missed = misses(result);
    result.blocking = missed.blocking;
    result.reported = missed.reported;
    writeRow(DIR, result);
    console.log(JSON.stringify(result));
    console.log(JSON.stringify({ check: 'S1 step times (ms)', profile, loads: done.map((l) => l.ms) }));
    // S3, structural: every fill that completed holds all 10,000 rows and no cursor is left.
    for (const load of done.filter((l) => l.fill?.complete)) {
      expect({ rows: load.fill.rows, cursorLeft: load.fill.cursorLeft }).toEqual({ rows: ROW_COUNT, cursorLeft: false });
    }
    expect(missed.blocking).toEqual([]);
  });

  for (const [kind, stress] of [['raster', STRESS.raster], ['busy', STRESS.busy]]) {
    const row = kind === 'raster' ? 'S2' : 'S2b';
    test(`${row} ${profile}: the ${stress} drop between two gestures of one load is recorded`, async ({ baseURL }) => {
      test.setTimeout(timeFor(1));
      const { done, errors } = await runLoads(baseURL, profile, 1, { stress });
      const load = done.find((l) => l.valid);
      const [before, after] = load ? load.readings : [];
      // Recorded only on hosted runners: the band that S2 must exceed and S2b must stay under is the fixed runner's.
      const result = {
        page: kind,
        profile,
        mode: MODE,
        unstressed: before ? { fps: before.fps, missing: before.missing } : null,
        stressed: after ? { fps: after.fps, missing: after.missing } : null,
        drop: before && after ? before.fps - after.fps : null,
        errors,
      };
      writeRow(DIR, result);
      console.log(JSON.stringify(result));
    });
  }
}

// ------------------------------------------------------------ S4: the rules, without a browser where none is needed

const FROM = 1_000_000; // trace ts in microseconds
const TO = 2_000_000; // a 1 s gesture
const marks = (from = FROM, to = TO) => [{ name: 'InputHandlerProxy::HandleGestureScrollBegin', ph: 'X', ts: from },
  { name: 'InputHandlerProxy::HandleGestureScrollEnd', ph: 'X', ts: to }];
const frame = (ts, state = 'STATE_PRESENTED_ALL', more = {}) => ({
  name: 'PipelineReporter', ph: 'b', ts,
  args: { frame_reporter: { frame_source: 7, state, scroll_state: 'SCROLL_COMPOSITOR_THREAD', has_missing_content: false,
    checkerboarded_needs_raster: false, checkerboarded_needs_record: false, ...more } },
});
/** `n` frames spread evenly over [from, to). */
const frames = (n, from = FROM, to = TO, more = {}) => Array.from({ length: n }, (_, i) => frame(from + Math.round(((i + 0.5) * (to - from)) / n), 'STATE_PRESENTED_ALL', more));
const read = (events, offsetPx = 12_000) => readFrames(events, { offsetPx });

test('S4 the reading rules on hand-built frames', () => {
  // 60 presented scroll frames in a 1 s window, ts in microseconds: 60 fps, not 0.00006.
  expect(read([...marks(), ...frames(60)])).toMatchObject({ valid: true, fps: 60, presented: 60, dropped: 0, missing: 0, partial: 0, gaps: 0 });
  // R-a: another source's frames change nothing; the kept source is the one that scrolls first.
  expect(read([...marks(), ...frames(60), ...frames(30, 1_500_000, TO, { frame_source: 9 })]).fps).toBe(60);
  expect(read([...marks(), ...frames(30, FROM, TO, { frame_source: 9 }), ...frames(60, 1_100_000, TO)])).toMatchObject({ fps: 30, source: 9 });
  // R-b: the window is the gesture: frames outside it never count, a quiet half stays in the denominator.
  expect(read([...marks(), ...frames(20, 0, 900_000), ...frames(30, 1_500_000, TO), ...frames(20, 2_100_000, 3_000_000)])).toMatchObject({ fps: 30, gaps: 1 });
  // R-c: partial counts as presented; dropped, no-update and a still frame do not; missing counts each flagged frame once.
  const mixed = frames(60);
  mixed[0].args.frame_reporter.state = 'STATE_PRESENTED_PARTIAL';
  mixed[1].args.frame_reporter.state = 'STATE_DROPPED';
  mixed[2].args.frame_reporter.state = 'STATE_NO_UPDATE_DESIRED';
  mixed[3].args.frame_reporter.scroll_state = 'SCROLL_NONE';
  mixed[4].args.frame_reporter.has_missing_content = true;
  mixed[5].args.frame_reporter.checkerboarded_needs_raster = true;
  expect(read([...marks(), ...mixed])).toMatchObject({ valid: true, fps: 57, presented: 57, partial: 1, dropped: 1, missing: 2 });
  // R-d: fail closed.
  expect(read(frames(60))).toEqual({ valid: false, reason: 'gesture marks: 0 begin, 0 end' });
  expect(read([...marks(), marks()[0], ...frames(60)])).toEqual({ valid: false, reason: 'gesture marks: 2 begin, 1 end' });
  expect(read([...marks(FROM, FROM), ...frames(60)])).toEqual({ valid: false, reason: 'the gesture window has no length' });
  expect(read([...marks(), ...frames(1)])).toEqual({ valid: false, reason: '1 presented scroll frame(s) in the window' });
  // The offset rule on both sides: 89% of 12,000 px is invalid, 90% is valid.
  expect(read([...marks(), ...frames(60)], 10_680)).toEqual({ valid: false, reason: 'scrolled 10680 of 12000 px' });
  expect(read([...marks(), ...frames(60)], 10_800).valid).toBe(true);
});

test('S4 the floor gate: 60 passes, just under is a miss on its side, a missing reading is a miss', () => {
  const row = (p25, p75 = 0) => ({ fps: { p25 }, missing: { p75 } });
  expect(misses(row(60))).toEqual({ blocking: [], reported: [] });
  expect(misses(row(59.9))).toEqual({ blocking: [], reported: ['fps p25 59.9 is under 60'] });
  expect(misses(row(59.9), { fps: true, missing: false })).toEqual({ blocking: ['fps p25 59.9 is under 60'], reported: [] });
  expect(misses(row(null))).toEqual({ blocking: [], reported: ['fps p25 was not measured'] });
  expect(misses(row(61, 1)).reported).toEqual(['missing-content frames p75 1 is over 0']);
});

test('S4 the summary: both profiles, each with exactly its keys, and the run marked reported', () => {
  const reading = { fps: 61, dropped: 0, missing: 0, partial: 3, gaps: 0 };
  const rows = ['phone', 'desktop'].map((p) => {
    const r = scrollRow('scroll', p, [reading], [], 1);
    return { ...r, ...misses(r) };
  });
  const summary = foldScroll(rows);
  expect(Object.keys(summary.scroll).sort()).toEqual(['desktop', 'phone']);
  for (const p of ['phone', 'desktop']) {
    expect(Object.keys(summary.scroll[p]).sort()).toEqual(['blocking', 'coverage', 'dropped', 'errors', 'fps', 'gaps',
      'loadsAttempted', 'loadsMeasured', 'missing', 'mode', 'partial', 'reported']);
    expect(summary.scroll[p].mode).toBe('reported');
  }
});

test('S4 a step that never ends makes one invalid load, never a hung row', async ({ baseURL }) => {
  test.setTimeout(120_000);
  const never = () => new Promise(() => {});
  const filled = async () => ({ complete: true, rows: ROW_COUNT, pages: PAGE_COUNT, cursorLeft: false });
  const cases = [
    ['navigation', { navigate: never }],
    ['gesture', { navigate: async () => {}, fill: filled, gesture: never }],
    ['trace', { navigate: async () => {}, fill: filled, gesture: async () => {}, traceComplete: never }],
    ['parse', { navigate: async () => {}, fill: filled, gesture: async () => {}, traceComplete: async () => {}, parseHang: true }],
  ];
  for (const [step, hooks] of cases) {
    const started = Date.now();
    const load = await measureLoad(baseURL, 'desktop', { hooks, allowanceMs: 3_000 });
    expect({ step: load.error?.step, valid: load.valid, cleanup: load.cleanup }).toEqual({ step, valid: false, cleanup: 'closed' });
    expect(Date.now() - started, `${step}: the load ended near its deadline`).toBeLessThan(3_000 + CLEANUP_MS);
  }
});

test('S4 a close that never resolves is abandoned, its browser killed, and the row still written', async ({ baseURL }) => {
  test.setTimeout(60_000);
  const killed = [];
  const load = await measureLoad(baseURL, 'desktop', {
    allowanceMs: 2_000,
    hooks: {
      navigate: () => new Promise(() => {}),
      close: () => new Promise(() => {}),
      kill: (pid) => { killed.push(pid); process.kill(pid, 'SIGKILL'); },
    },
  });
  expect(load.cleanup).toBe('cleanup_expired');
  expect(killed).toHaveLength(1);
  expect(Number.isInteger(killed[0])).toBe(true);
  const dir = `${RESULTS}perf/scroll-s4/`;
  writeRow(dir, scrollRow('scroll', 'desktop', [], [errorOf(load)], 1));
  expect(readRows(dir).map((r) => r.errors)).toEqual([['navigation expired at ' + load.error.elapsedMs + ' ms; cleanup_expired']]);
});

/** The run's scroll rows by kind then profile: scroll (S1), raster (S2), busy (S2b). */
function foldScroll(rows) {
  const summary = {};
  for (const { page, profile, ...rest } of rows) {
    summary[page] ??= {};
    summary[page][profile] = rest;
  }
  return summary;
}

test.afterAll(() => {
  const summary = foldScroll(readRows(DIR).filter((r) => r.page));
  mkdirSync(DIR, { recursive: true });
  const text = JSON.stringify(summary, null, 2);
  writeFileSync(`${DIR}summary.json`, `${text}\n`);
  console.log(`summary ${DIR}summary.json`);
  console.log(text);
});
