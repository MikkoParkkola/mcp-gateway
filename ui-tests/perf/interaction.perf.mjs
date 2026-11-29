// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
// Tab switch, route switch and INP for every built screen, under the phone and
// desktop profiles that vitals.perf.mjs uses (profile.mjs). Reported only on
// hosted runners; any gate belongs to a fixed runner, not to these rows.
//
// BOUNDARY (the END CONDITION of delegate/9612/design.md:95, in short): a
// reading stops only once what the fixture answered can be seen in #content.
// That is the answer's marker text, or the tab's own button for a tab that
// fetches nothing, with no error, forbidden or not-built state beside it. The
// stop is the frame after the first frame where that holds. The shell tags a
// body data-rendered before its answer arrives, so that tag alone stops
// nothing; a cached copy already showing the marker does stop it. The shell
// uses no view transitions (I10 checks); adding one reopens this rule.
//
// Pages with a tab switch are found from the shell's tab bar, not from a list
// here. Run with one worker, as vitals.perf.mjs says.
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { test, expect } from '../tests/base.mjs';
import { BUILT, PAGES, shellReady, withFixturePages } from '../tests/shell.mjs';
import { LOADS, RESULTS, applyProfile, fulfillApi, loadContextOptions, readRows, spread, writeRow } from './profile.mjs';
import { P50_NOTE } from './profile.mjs';

const DIR = `${RESULTS}perf/interaction/`;
const SHELL_DIR = fileURLToPath(new URL('../../src/gateway/ui/shell/', import.meta.url));

const BUDGET_MS = { tab: 200, route: 200, inp: 200 };
// Never blocking on hosted runners (lead ruling 2026-11-21).
const BLOCKING = { tab: false, route: false, inp: false };
// The shell shows its loading state once a draw has taken this long (shell.js LOADING_MS).
const LOADING_MS = 300;
// Event Timing reports nothing shorter than this, so a click with no entry was faster.
const ET_THRESHOLD_MS = 16;
// How long a finished switch waits for its click's Event Timing entry.
const FLUSH_MS = 250;

// ------------------------------------------------------------ fixtures

const ADMIN = { enabled: true, signed_in: true, admin: true };
const H = (hh) => Date.UTC(2026, 10, 19, hh) / 1000;

// Strings the screens paint from these answers; a switch is over when its one shows.
const MARK = {
  server: 'perfmark-server',
  // A number no other answer here carries; a switch also refuses to start with it on screen.
  calls: '731',
  tool: 'perfmark.tool',
  call: 'perfmark.call',
  unused: 'perfmark-unused',
};

const TOOL = {
  name: MARK.tool, server: MARK.server, description: 'The marked tool', class: 'read', class_source: 'declared',
  schema: { type: 'object', properties: {} }, calls_1h: 40, calls_prev_1h: 30,
};
const ANSWERS = {
  status: {
    // Not one of the states the list folds into Answering groups, so its row shows its name.
    auth: ADMIN, server_count: 1, healthy_count: 0, degraded_count: 1, tool_count: 1, version: '4.0.0', uptime_secs: 3600,
    servers: [{
      name: MARK.server, state: 'unhealthy', running: true, reason: '3 recent failures; calls still go through.',
      next_retry_at: null, tools_cached: 1, calls_24h: 12, latency_p95_ms: 200,
    }],
  },
  overview: {
    // The calls tile is the one number both profiles show (phone folds the rest under More numbers).
    kpi: {
      servers_total: 1, servers_up: 1, tools_total: 1, uptime_secs: 3600, version: '4.0.0', calls_24h: Number(MARK.calls),
      calls_prev_24h: 600, blocks_24h: 0, blocks_prev_24h: 0, errors_24h: 0, errors_prev_24h: 0, counting_since: H(9),
    },
    latency: {
      from: H(14), to: H(15), servers: [{ name: 'perf-slowest', p95_ms: 1900, calls: 300 }], more: { count: 0 },
      slowest: { name: 'perf-slowest', p95_ms: 1900, calls: 300 },
    },
  },
  tools: { tools: [TOOL], total: 1 },
  activity: {
    rows: [{
      id: 'perf-1', kind: 'call', timestamp: '2026-11-19T08:00:00Z', outcome: 'ok',
      who: { credential_kind: 'api_key', account: 'ops' }, server: MARK.server, tool: MARK.call,
    }],
    next_cursor: null,
  },
  unused: { entries: [{ name: MARK.unused, store: 'files', written_at: '2026-11-19T08:00:00Z' }], errors: [] },
};

/** Each API path a measured tab reads, and the answer it gets. */
const ROUTES = new Map([
  ['/ui/api/status', 'status'],
  ['/ui/api/overview', 'overview'],
  ['/ui/api/tools', 'tools'],
  ['/ui/api/activity', 'activity'],
  ['/ui/api/settings/secrets/unused', 'unused'],
]);

/**
 * What a tab looks like once it is done: `{ text }` it paints from its answer,
 * or, for a tab that fetches nothing, `{ control }`, the label of its own
 * button (Gateway's intro also says "Reload now", so text alone would match
 * without the button). The settle before a click and the end of every switch
 * both read this, so they agree on every tab. null means the tab has no mark
 * yet; a newly built tab needs one here.
 */
function endMark(page, tab) {
  const marks = {
    'overview/status': { text: MARK.calls },
    'servers/status': { text: MARK.server },
    'tools/status': { text: MARK.tool },
    // Try's picker shows name, server and what the tool may do (tools.js toolOptionLabel).
    'tools/actions': { text: `${MARK.tool} ${MARK.server} · reads only` },
    'activity/status': { text: MARK.call },
    'gateway/actions': { control: 'Reload now' },
    'gateway/settings': { text: MARK.unused },
    // The fixture page I13 loads (fixtures/fixture-pages.mjs paints "<id> - <tab>").
    'costs/status': { text: 'costs - status' },
  };
  return marks[`${page}/${tab}`] ?? null;
}

/**
 * Answer the measured reads from this process; on phone each waits its Fast 4G
 * time first (profile.mjs fulfillApi). `latch(path)` may hand back a promise to
 * hold that answer on; `seen` gets every path as it is asked for.
 */
async function serve(page, profile, { latch = () => null, seen = [] } = {}) {
  await page.route((url) => ROUTES.has(url.pathname), async (route) => {
    const { pathname } = new URL(route.request().url());
    seen.push(pathname);
    const hold = latch(pathname);
    if (hold) await hold;
    await fulfillApi(route, profile, ANSWERS[ROUTES.get(pathname)]).catch(() => {});
  });
}

/** A promise the row opens itself. */
function gate() {
  let open;
  const shut = new Promise((ok) => { open = ok; });
  return { shut, open };
}

// ------------------------------------------------------------ in the page

/**
 * Init script: one Event Timing observer for the load, and every trusted click's
 * timestamp with the pointerdown before it. Per interaction it keeps the
 * longest entry, the longest processing span (processingEnd - processingStart),
 * and the start of each pointer and click entry, so a click is found by either
 * its own entry or its pointerdown's (a fast click after a slow press has only
 * the latter).
 */
function installMeter(threshold) {
  const byId = new Map();
  const clicks = [];
  const downs = [];
  let lastDown = null;
  const take = (list) => {
    for (const e of list) {
      if (!e.interactionId) continue;
      const had = byId.get(e.interactionId) ?? { duration: 0, processing: 0, starts: [] };
      had.duration = Math.max(had.duration, e.duration);
      had.processing = Math.max(had.processing, e.processingEnd - e.processingStart);
      if (['pointerdown', 'pointerup', 'click'].includes(e.name)) had.starts.push(e.startTime);
      byId.set(e.interactionId, had);
    }
  };
  const observer = new PerformanceObserver((list) => take(list.getEntries()));
  observer.observe({ type: 'event', durationThreshold: threshold, buffered: true });
  document.addEventListener('pointerdown', (e) => { if (e.isTrusted) lastDown = e.timeStamp; }, true);
  document.addEventListener('click', (e) => {
    if (!e.isTrusted) return;
    clicks.push(e.timeStamp);
    downs.push(lastDown);
  }, true);
  window.__meter = { byId, clicks, downs, take, observer };
}

/**
 * Start watching #content for `mark`; resolves window.__switch with the
 * timestamp of the frame after the first one that shows the mark and no banner,
 * or with { notBuilt } when the not-built state shows. Returns whether the mark
 * was already on screen when the watch began (a switch must start without it).
 */
function watchSwitch(mark) {
  const BANNER = '[data-state="error"], [data-state="forbidden"], [data-state="not-built"]';
  // A hidden element's innerText is its text all the same, so a control counts only when
  // checkVisibility() says it and its ancestors are shown.
  const shows = (content) => (mark.text !== undefined
    ? content.innerText.includes(mark.text)
    : [...content.querySelectorAll('button')]
      .some((b) => b.checkVisibility({ visibilityProperty: true }) && b.innerText.trim() === mark.control));
  const first = document.querySelector('#content [data-rendered]');
  // A not-built state already on screen (the tab just left) is not this switch's answer.
  const stale = document.querySelector('#content [data-state="not-built"]');
  window.__switch = new Promise((done) => {
    const frame = () => {
      const content = document.querySelector('#content');
      const notBuilt = content?.querySelector('[data-state="not-built"]');
      if (notBuilt && notBuilt !== stale) return done({ notBuilt: true });
      if (mark === null) {
        // No mark: wait for a new body only, so the row can say what kind of tab it is.
        const body = content?.querySelector('[data-rendered]');
        if (body && body !== first) return requestAnimationFrame((t) => done({ end: t, unmarked: true }));
      } else if (content && shows(content) && !content.querySelector(BANNER)) {
        // For a control mark, also say whether it is visible at the end frame (I14 checks).
        return requestAnimationFrame((t) => done({
          end: t,
          controlVisible: mark.control === undefined ? null
            : [...content.querySelectorAll('button')].some((b) => b.innerText.trim() === mark.control && b.checkVisibility({ visibilityProperty: true })),
        }));
      }
      return requestAnimationFrame(frame);
    };
    requestAnimationFrame(frame);
  });
  const content = document.querySelector('#content');
  return mark !== null && Boolean(content) && shows(content);
}

/**
 * The INP reading for the click at `clickTs` (its pointerdown at `downTs`):
 * wait two frames, then up to `flushMs` for an entry of its interaction,
 * draining the observer as it goes. No entry by then means the click took
 * under the threshold, so it reads as the threshold.
 */
async function flushClick({ clickTs, downTs = null, flushMs, threshold }) {
  const meter = window.__meter;
  await new Promise((ok) => requestAnimationFrame(() => requestAnimationFrame(ok)));
  const deadline = performance.now() + flushMs;
  const ours = (s) => Math.abs(s - clickTs) < 1 || (downTs !== null && Math.abs(s - downTs) < 1);
  const find = () => {
    meter.take(meter.observer.takeRecords());
    for (const [id, got] of meter.byId) if (got.starts.some(ours)) return { id, ...got };
    return null;
  };
  let hit = find();
  while (!hit && performance.now() < deadline) {
    await new Promise((ok) => setTimeout(ok, 10));
    hit = find();
  }
  return hit
    ? { ms: hit.duration, processing: hit.processing, interactionId: hit.id }
    : { ms: threshold, processing: null, interactionId: null };
}

// ------------------------------------------------------------ one load

// A switch or settle that has not ended by then is a failed load, not a reading.
const WAIT_MS = 15_000;

/** The built pages in the order the route nav lists them. */
const ROUTE_ORDER = PAGES.map(([id]) => id).filter((id) => BUILT.includes(id));
const nextBuilt = (id) => ROUTE_ORDER[(ROUTE_ORDER.indexOf(id) + 1) % ROUTE_ORDER.length];
/**
 * A page's first built tab: the first one with an end mark (the load checks the shell agrees). A page with
 * no mark is refused, never timed: a route to it would otherwise end on any new body, a wrong reading.
 */
function firstTab(id) {
  const tab = ['status', 'actions', 'settings'].find((t) => endMark(id, t) !== null);
  if (tab === undefined) throw new Error(`${id} has no tab with an end mark: add one to endMark before timing it`);
  return tab;
}

function withTimeout(promise, ms, what) {
  let timer;
  const late = new Promise((_, fail) => { timer = setTimeout(() => fail(new Error(what)), ms); });
  return Promise.race([promise, late]).finally(() => clearTimeout(timer));
}

/** Wait until the tab on screen shows its end mark with no banner; returns the tab and its end frame. */
async function settle(page, id, timeout = WAIT_MS) {
  await shellReady(page);
  return settleOnMark(page, id, timeout);
}

/** The mark half of settle: from now, until the current tab shows its end mark (I12 calls it alone). */
async function settleOnMark(page, id, timeout = WAIT_MS) {
  const tab = await page.evaluate(() => document.querySelector('nav.tabs a[aria-current="page"]')?.pathname.split('/').pop() ?? null);
  const mark = endMark(id, tab);
  if (mark === null) throw new Error(`${id} opened on tab ${tab}, which has no end mark`);
  await page.evaluate(watchSwitch, mark);
  const out = await withTimeout(page.evaluate(() => window.__switch), timeout, `${id}/${tab} never settled on ${JSON.stringify(mark)}`);
  if (out.notBuilt) throw new Error(`${id}/${tab} drew the not-built state`);
  return { tab, end: out.end };
}

/**
 * Click `target` and time it to the end of the switch to `mark`. `afterClick(page)`,
 * when given, starts as soon as the click is sent (a row's release timer); its
 * promise comes back as `released`.
 */
async function timedSwitch(page, target, mark, apiReads, afterClick) {
  if (await page.evaluate(watchSwitch, mark)) throw new Error(`${JSON.stringify(mark)} was on screen before the click`);
  const clicks = await page.evaluate(() => window.__meter.clicks.length);
  const asked = apiReads.length;
  await target.click();
  const released = afterClick ? afterClick(page) : null;
  const out = await withTimeout(page.evaluate(() => window.__switch), WAIT_MS, `no end on ${JSON.stringify(mark)} after the click`);
  const [clickTs, downTs] = await page.evaluate((n) => [window.__meter.clicks[n], window.__meter.downs[n]], clicks);
  if (clickTs === undefined || clickTs === null) throw new Error('the click never reached the page');
  return { ...out, clickTs, downTs, ms: out.end - clickTs, released: await released, reads: () => apiReads.slice(asked) };
}

/** What measureLoad times: both switches, or the tab switch alone (I13's fixture page has no route mark). */
const STEPS = { both: 'tab and route', tabOnly: 'tab only' };

/**
 * One cold load of page `id`: settle, the tab switch (when the page has a
 * second built tab), the route switch to the next built page, then INP over
 * those clicks. `prepare(page)` runs before navigation (a stall, a route);
 * `latch` holds a read (serve); `afterClick.tab` / `.route` start at that click.
 */
async function measureLoad(browser, id, profile, { prepare = async () => {}, latch, afterClick = {}, steps = STEPS.both } = {}) {
  const context = await browser.newContext(loadContextOptions(profile));
  try {
    const page = await context.newPage();
    const session = await applyProfile(page, profile);
    if (profile === 'phone' && !session) throw new Error('the phone profile has no CDP session');
    const apiReads = [];
    page.on('request', (req) => {
      const { pathname } = new URL(req.url());
      if (pathname.startsWith('/ui/api/')) apiReads.push(pathname);
    });
    await page.addInitScript(installMeter, ET_THRESHOLD_MS);
    await serve(page, profile, { latch });
    await prepare(page);
    const start = firstTab(id);
    await page.goto(`/ui/${id}/${start}`, { waitUntil: 'commit' });
    const opened = await settle(page, id);
    if (opened.tab !== start) throw new Error(`${id} opened on ${opened.tab}, not its first built tab ${start}`);

    const result = { tab: null, tabReason: null, route: null, inp: null, clicks: [] };
    const tabs = await page.evaluate(() => [...document.querySelectorAll('nav.tabs a')].map((a) => a.pathname.split('/').pop()));
    if (tabs.length < 2) result.tabReason = 'no second tab';
    else {
      const mark = endMark(id, tabs[1]);
      const sw = await timedSwitch(page, page.locator('nav.tabs a').nth(1), mark, apiReads, afterClick.tab);
      if (sw.notBuilt) result.tabReason = 'second tab not built';
      else if (mark === null) {
        // Give a read the tab may still start a moment, then judge what it asked for.
        await page.waitForTimeout(300);
        const own = sw.reads().filter((path) => path !== '/ui/api/gateway'); // shell.js refreshRestart reads it on every route
        if (own.length) throw new Error(`${id}/${tabs[1]} reads ${own.join(', ')} but has no end mark`);
        result.tabReason = 'second tab static';
      } else {
        result.tab = { ms: sw.ms, loading: sw.ms >= LOADING_MS, tab: tabs[1], clickTs: sw.clickTs, end: sw.end, released: sw.released };
        result.clicks.push({ clickTs: sw.clickTs, downTs: sw.downTs });
      }
    }

    if (steps === STEPS.both) {
      const to = nextBuilt(id);
      if (profile === 'phone') {
        // The route nav sits in the side sheet on phone; opening it is not timed.
        await page.locator('button.menu').click();
        await expect(page.locator(`nav.route-nav a[data-page="${to}"]`)).toBeVisible();
      }
      const link = page.locator(`nav.route-nav a[data-page="${to}"]`);
      const sw = await timedSwitch(page, link, endMark(to, firstTab(to)), apiReads, afterClick.route);
      if (sw.notBuilt) throw new Error(`the route to ${to} drew the not-built state`);
      if (sw.unmarked) throw new Error(`the route to ${to} ended on an unmarked body`);
      result.route = {
        ms: sw.ms, loading: sw.ms >= LOADING_MS, to, clickTs: sw.clickTs, end: sw.end, released: sw.released, controlVisible: sw.controlVisible,
      };
      result.clicks.push({ clickTs: sw.clickTs, downTs: sw.downTs });
    }

    const reads = [];
    for (const click of result.clicks) {
      reads.push(await page.evaluate(flushClick, { ...click, flushMs: FLUSH_MS, threshold: ET_THRESHOLD_MS }));
    }
    result.interactions = reads;
    result.inp = reads.length ? Math.max(...reads.map((r) => r.ms)) : null;
    // A dropped session drops the throttle; a phone sample without it must fail, not speed up.
    if (session) await session.send('Runtime.evaluate', { expression: '1' });
    return result;
  } finally {
    await context.close().catch(() => {});
  }
}

// ------------------------------------------------------------ the rows

/**
 * The budgets a row misses, split by whether they block. A p75 at or over its
 * budget misses; a p75 never measured misses too, except a tab switch the page
 * does not have (its `reason` says why).
 */
function misses(row, blocking = BLOCKING) {
  const found = { blocking: [], reported: [] };
  for (const metric of ['tab', 'route', 'inp']) {
    const side = blocking[metric] ? 'blocking' : 'reported';
    const { p75, reason } = row[metric];
    if (reason) continue;
    if (!Number.isFinite(p75)) found[side].push(`${metric} p75 was not measured`);
    else if (p75 >= BUDGET_MS[metric]) found[side].push(`${metric} p75 ${p75} ms is not under ${BUDGET_MS[metric]} ms`);
  }
  return found;
}

// A phone load measured 2.6 s locally (overview, 3 loads in 7.9 s) and 2.5 s in
// CI (UI tests run 46171137514: overview phone, 20 loads in 50.4 s); the row's
// time limit is 2.6 s per load, plus 20%.
const PHONE_LOAD_MS = 2600;
const ROW_TIMEOUT_MS = Math.ceil(LOADS * PHONE_LOAD_MS * 1.2);

test.describe.configure({ mode: 'default', timeout: Math.max(ROW_TIMEOUT_MS, 60_000) });

for (const id of BUILT) {
  for (const profile of ['phone', 'desktop']) {
    test(`${id} ${profile}: tab switch, route switch and INP p75 under 200 ms are reported`, async ({ browser }) => {
      const loads = [];
      const errors = [];
      for (let i = 0; i < LOADS; i++) {
        try {
          loads.push(await measureLoad(browser, id, profile));
        } catch (err) {
          errors.push(err instanceof Error ? err.message : String(err));
        }
      }
      const result = rowOf(id, profile, loads, errors);
      writeRow(DIR, result);
      console.log(JSON.stringify(result));
      // A dead meter fails: no load of this row reached a click.
      expect(loads.length, `every load failed: ${errors.join(' | ')}`).toBeGreaterThan(0);
      expect(result.blocking).toEqual([]);
    });
  }
}

/** A (page, profile) row from its loads: the spreads, the tab reason when there is one, and the misses. */
function rowOf(id, profile, loads, errors) {
  const reasons = [...new Set(loads.map((l) => l.tabReason).filter(Boolean))];
  const of = (pick) => loads.map(pick).filter(Number.isFinite);
  const result = {
    page: id,
    profile,
    loadsAttempted: loads.length + errors.length,
    loadsMeasured: loads.length,
    errors,
    tab: reasons.length
      ? { reason: reasons.join(', ') }
      : { ...spread(of((l) => l.tab?.ms)), loading: loads.filter((l) => l.tab?.loading).length, budget: BUDGET_MS.tab, blocks: BLOCKING.tab },
    route: {
      ...spread(of((l) => l.route?.ms)), loading: loads.filter((l) => l.route?.loading).length, to: nextBuilt(id),
      budget: BUDGET_MS.route, blocks: BLOCKING.route,
    },
    inp: { ...spread(of((l) => l.inp)), budget: BUDGET_MS.inp, blocks: BLOCKING.inp },
  };
  const missed = misses(result);
  result.blocking = missed.blocking;
  result.reported = missed.reported;
  return result;
}

// ------------------------------------------------------------ the meter can fail

/** Page time now, read once the row opens its latch. */
const pageNow = (page) => page.evaluate(() => performance.now());

/**
 * A latch on the n-th read of `path` (1-based), opened `ms` after the click
 * that afterClick starts on. Returns the latch for serve and the afterClick.
 */
function latchNth(path, n, ms) {
  const held = gate();
  let count = 0;
  return {
    latch: (asked) => (asked === path && (count += 1) === n ? held.shut : null),
    afterClick: async (page) => {
      await new Promise((ok) => setTimeout(ok, ms));
      const at = await pageNow(page);
      held.open();
      return at;
    },
  };
}

for (const profile of ['phone', 'desktop']) {
  test(`I5 tools ${profile}: a tab answer held 400 ms after the click ends the switch after the release, over 200 ms`, async ({ browser }) => {
    // The second tools read is the Actions tab's (the first is Status's).
    const { latch, afterClick } = latchNth('/ui/api/tools', 2, 400);
    const load = await measureLoad(browser, 'tools', profile, { latch, afterClick: { tab: afterClick } });
    console.log(JSON.stringify({ check: 'I5', profile, tab: load.tab }));
    expect(load.tab.end).toBeGreaterThan(load.tab.released);
    expect(load.tab.ms).toBeGreaterThan(200);
  });

  test(`I6 + I8 tools ${profile}: a 250 ms stall on the tab click shows in its entry and puts INP over 200 ms`, async ({ browser }) => {
    const stall = (page) => page.addInitScript(() => {
      document.addEventListener('click', (e) => {
        if (!e.target.closest?.('nav.tabs a')) return;
        const until = performance.now() + 250;
        while (performance.now() < until) { /* the stall */ }
      }, true);
    });
    const load = await measureLoad(browser, 'tools', profile, { prepare: stall });
    const tabClick = load.interactions[0];
    console.log(JSON.stringify({ check: 'I6', profile, tabClick, inp: load.inp }));
    // I8: the trusted click has an Event Timing entry, so the observer is live on this path.
    expect(tabClick.interactionId).not.toBe(null);
    expect(tabClick.processing).toBeGreaterThanOrEqual(250);
    expect(load.inp).toBeGreaterThan(200);
  });

  test(`I9 overview ${profile}: the route target's module held until 300 ms after the click ends the switch after the release, over 200 ms`, async ({ browser }) => {
    const target = nextBuilt('overview');
    const name = readdirSync(SHELL_DIR).find((f) => new RegExp(`^${target}\\.[0-9a-f]{12}\\.js$`).test(f));
    expect(name, `${target}'s module in ${SHELL_DIR}`).toBeTruthy();
    const held = gate();
    // Held from the start of the load, so the shell's idle preload cannot spend it before the click.
    const prepare = (page) => page.route(`**/ui/assets/${name}`, async (route) => { await held.shut; await route.continue(); });
    const afterClick = async (page) => {
      await new Promise((ok) => setTimeout(ok, 300));
      const at = await pageNow(page);
      held.open();
      return at;
    };
    const load = await measureLoad(browser, 'overview', profile, { prepare, afterClick: { route: afterClick } });
    console.log(JSON.stringify({ check: 'I9', profile, route: load.route }));
    expect(load.route.end).toBeGreaterThan(load.route.released);
    expect(load.route.ms).toBeGreaterThan(200);
  });
}

test('I7 the gate: at, under and missing values; a click with no entry reads 16 ms; a late entry is read', async ({ page }) => {
  const row = (tab, route, inp) => ({ tab: { p75: tab }, route: { p75: route }, inp: { p75: inp } });
  // Both sides of each budget, on the reported side while BLOCKING is false.
  expect(BLOCKING).toEqual({ tab: false, route: false, inp: false });
  expect(misses(row(200, 199, 199))).toEqual({ blocking: [], reported: ['tab p75 200 ms is not under 200 ms'] });
  expect(misses(row(199, 199, 199))).toEqual({ blocking: [], reported: [] });
  expect(misses(row(199, 200, 199)).reported).toEqual(['route p75 200 ms is not under 200 ms']);
  expect(misses(row(199, 199, 200)).reported).toEqual(['inp p75 200 ms is not under 200 ms']);
  // The flag decides the side, not the number.
  expect(misses(row(250, 1, 1), { tab: true, route: false, inp: false })).toEqual({ blocking: ['tab p75 250 ms is not under 200 ms'], reported: [] });
  // Never measured is a miss; a tab switch the page does not have is not.
  expect(misses(row(null, Number.NaN, 1)).reported).toEqual(['tab p75 was not measured', 'route p75 was not measured']);
  expect(misses({ tab: { reason: 'no second tab' }, route: { p75: 1 }, inp: { p75: 1 } })).toEqual({ blocking: [], reported: [] });

  // flushClick against a stand-in meter: what the flush does with an entry that never comes, and one that comes late.
  await page.setContent('<p>flush</p>');
  const flush = async (arrivesAfterMs) => {
    const clickTs = await page.evaluate((after) => {
      const queued = [];
      const byId = new Map();
      window.__meter = {
        byId,
        observer: { takeRecords: () => queued.splice(0) },
        take: (list) => { for (const e of list) byId.set(e.interactionId, { duration: e.duration, processing: 1, starts: [e.startTime] }); },
      };
      const at = performance.now();
      if (after !== null) setTimeout(() => queued.push({ interactionId: 9, duration: 72, startTime: at }), after);
      return at;
    }, arrivesAfterMs);
    return page.evaluate(flushClick, { clickTs, flushMs: FLUSH_MS, threshold: ET_THRESHOLD_MS });
  };
  expect(await flush(null)).toEqual({ ms: 16, processing: null, interactionId: null });
  expect(await flush(120)).toEqual({ ms: 72, processing: 1, interactionId: 9 });
  // A slow press with a fast click: only the pointerdown has an entry, and it is the click's interaction.
  const pressOnly = await page.evaluate(() => {
    const at = performance.now();
    const entry = { interactionId: 11, duration: 256, startTime: at - 40 };
    const byId = new Map();
    window.__meter = {
      byId,
      observer: { takeRecords: () => [] },
      take: () => byId.set(11, { duration: entry.duration, processing: 250, starts: [entry.startTime] }),
    };
    return { clickTs: at, downTs: entry.startTime };
  });
  expect(await page.evaluate(flushClick, { ...pressOnly, flushMs: FLUSH_MS, threshold: ET_THRESHOLD_MS }))
    .toEqual({ ms: 256, processing: 250, interactionId: 11 });
});

test('I10 a body marked rendered before its answer is not an end; the shell starts no view transition', async ({ browser }) => {
  // The Actions tab's tools read waits on this latch, opened only after the look below has run.
  const held = gate();
  let reads = 0;
  const latch = (path) => (path === '/ui/api/tools' && (reads += 1) === 2 ? held.shut : null);
  let before = null;
  const look = async (page) => {
    const clicked = Date.now();
    await new Promise((ok) => setTimeout(ok, 300));
    before = await page.evaluate((text) => ({
      marked: Boolean(document.querySelector('#content [data-rendered]')),
      shows: document.querySelector('#content').innerText.includes(text),
    }), endMark('tools', 'actions').text);
    // The release comes after that look, 400 ms after the click or later.
    await new Promise((ok) => setTimeout(ok, Math.max(0, 400 - (Date.now() - clicked))));
    const at = await pageNow(page);
    held.open();
    return at;
  };
  const load = await measureLoad(browser, 'tools', 'desktop', { latch, afterClick: { tab: look } });
  console.log(JSON.stringify({ check: 'I10', before, tab: load.tab }));
  expect(before).toEqual({ marked: true, shows: false });
  expect(load.tab.end).toBeGreaterThan(load.tab.released);
  const calls = readdirSync(SHELL_DIR).filter((f) => f.endsWith('.js'))
    .filter((f) => readFileSync(`${SHELL_DIR}${f}`, 'utf8').includes('startViewTransition'));
  expect(calls, 'a view transition would split the DOM update from what is shown').toEqual([]);
});

test('I11 a Gateway load settles on its painted Reload now, and never without that control', async ({ browser }) => {
  const open = async (changeButton) => {
    const context = await browser.newContext(loadContextOptions('desktop'));
    const page = await context.newPage();
    await serve(page, 'desktop');
    let changed = false;
    if (changeButton) {
      await page.route('**/ui/assets/gateway.*.js', async (route) => {
        const res = await route.fetch();
        const text = await res.text();
        const edited = text.replace("type: 'button' }, 'Reload now')", "type: 'button' }, 'Reload')");
        changed = edited !== text;
        await route.fulfill({ response: res, body: edited });
      });
    }
    await page.goto('/ui/gateway/actions', { waitUntil: 'commit' });
    return { context, page, changed: () => changed };
  };
  const plain = await open(false);
  try {
    expect((await settle(plain.page, 'gateway')).tab).toBe('actions');
  } finally {
    await plain.context.close();
  }
  const bare = await open(true);
  try {
    await expect(settle(bare.page, 'gateway', 3000)).rejects.toThrow('never settled');
    expect(bare.changed(), 'the fixture edit found the button').toBe(true);
    // The intro still says the words; only the control is gone, so text alone would have matched.
    await expect(bare.page.locator('#content')).toContainText('press Reload now');
  } finally {
    await bare.context.close();
  }
});

test('I12 a served first tab settles only on its mark, not on the body the shell marked first', async ({ browser }) => {
  const context = await browser.newContext(loadContextOptions('desktop'));
  try {
    const page = await context.newPage();
    const held = gate();
    await serve(page, 'desktop', { latch: (path) => (path === '/ui/api/tools' ? held.shut : null) });
    await page.goto('/ui/tools/status', { waitUntil: 'commit' });
    // The body the shell marks while the answer is out; shellReady would wait for it to show,
    // so the mark wait runs alone here, from the moment that marked body exists.
    await page.waitForSelector('#content [data-rendered]', { state: 'attached' });
    await expect(page.locator('nav.tabs a[aria-current="page"]')).toHaveAttribute('href', '/ui/tools/status');
    let settled = false;
    const done = settleOnMark(page, 'tools').then((out) => { settled = true; return out; });
    await new Promise((ok) => setTimeout(ok, 1000));
    const held1s = await page.evaluate(() => ({
      marked: Boolean(document.querySelector('#content [data-rendered]')),
      text: document.querySelector('#content')?.innerText.slice(0, 120),
    }));
    console.log(JSON.stringify({ check: 'I12', held1s }));
    expect(settled, 'settled before the answer').toBe(false);
    // The premise: a body the shell had already marked rendered was there all along.
    expect(held1s.marked).toBe(true);
    const released = await pageNow(page);
    held.open();
    const out = await done;
    expect(out.end).toBeGreaterThan(released);
  } finally {
    await context.close();
  }
});

test('I13 the summary says why a page has no tab reading', async ({ browser }) => {
  // One desktop load per page, folded the way the run's summary is, so a lost reason shows here.
  const row = async (id, opts) => rowOf(id, 'desktop', [await measureLoad(browser, id, 'desktop', opts)], []);
  const rows = [];
  for (const id of ['overview', 'activity', 'servers', 'tools', 'gateway']) rows.push(await row(id));
  // A fixture page whose second tab paints text and reads nothing.
  rows.push(await row('costs', { prepare: (page) => withFixturePages(page), steps: STEPS.tabOnly }));
  const summary = JSON.parse(JSON.stringify(foldSummary(rows)));
  const tab = (id) => summary[id].desktop.tab;
  expect(tab('overview')).toEqual({ reason: 'no second tab' });
  expect(tab('activity')).toEqual({ reason: 'no second tab' });
  expect(tab('servers')).toEqual({ reason: 'second tab not built' });
  expect(tab('costs')).toEqual({ reason: 'second tab static' });
  for (const id of ['tools', 'gateway']) {
    expect(Object.keys(tab(id)).sort()).toEqual(['blocks', 'budget', 'loading', 'loads', 'max', 'p50', 'p75']);
    expect(tab(id).loads).toBe(1);
    expect(Number.isFinite(tab(id).p75)).toBe(true);
  }
  // The load bookkeeping the summary carries for each page: one load asked for, one measured, nothing failed.
  for (const id of ['overview', 'activity', 'servers', 'tools', 'gateway', 'costs']) {
    const { loadsAttempted, loadsMeasured, errors, incomplete } = summary[id].desktop;
    expect({ id, loadsAttempted, loadsMeasured, errors, incomplete }).toEqual({ id, loadsAttempted: 1, loadsMeasured: 1, errors: [], incomplete: false });
  }
});

test('I15 a page with no end mark is refused, never timed', () => {
  // Access is a sidebar page with no mark here; a route to it would otherwise end on any new body.
  expect(() => firstTab('access')).toThrow('access has no tab with an end mark');
  expect(firstTab('gateway')).toBe('actions');
});

test('I14 a static tab ends on its control only once the control is visible, not while an ancestor hides it', async ({ page }) => {
  // The shell shows Gateway's button by the time a switch ends (CI and local runs), so this
  // stages the case directly: the same watcher, a button whose ancestor is hidden.
  await page.setContent('<div id="content"><div id="wrap" hidden><button>Reload now</button></div></div>');
  expect(await page.evaluate(watchSwitch, { control: 'Reload now' })).toBe(false);
  await page.evaluate(() => { window.__ended = false; window.__switch.then(() => { window.__ended = true; }); });
  await new Promise((ok) => setTimeout(ok, 300));
  expect(await page.evaluate(() => window.__ended), 'ended on a hidden button').toBe(false);
  await page.evaluate(() => { document.getElementById('wrap').hidden = false; });
  expect(await page.evaluate(() => window.__switch)).toMatchObject({ controlVisible: true });
});

/** The run's interaction rows, by page then profile. */
function foldSummary(rows) {
  const summary = {};
  for (const row of rows) {
    summary[row.page] ??= {};
    summary[row.page][row.profile] = {
      tab: row.tab, route: row.route, inp: row.inp, loadsAttempted: row.loadsAttempted, loadsMeasured: row.loadsMeasured,
      errors: row.errors, blocking: row.blocking, reported: row.reported, incomplete: row.loadsMeasured !== row.loadsAttempted,
    };
  }
  return summary;
}

test.afterAll(() => {
  const summary = foldSummary(readRows(DIR).filter((r) => r.page));
  // The p50 definition, so a shift in the tab, route or INP p50 series at this change is read as the definition.
  summary.p50 = P50_NOTE;
  mkdirSync(DIR, { recursive: true });
  const text = JSON.stringify(summary, null, 2);
  writeFileSync(`${DIR}summary.json`, `${text}\n`);
  console.log(`summary ${DIR}summary.json`);
  console.log(text);
});
