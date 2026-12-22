// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
// Tools › Status, most-called list: with no view, the screen lists
// the tools called in the last hour, ten at most, highest first, and the change
// against the hour before. An empty hour offers the whole catalogue. Search and
// ?view=all open today's A-to-Z list. The shell document is served as the
// gateway serves it; /ui/api answers are mocked for a signed-in admin.
import { test, expect, WIDTHS, blockingViolations } from './base.mjs';

const HOSTILE = '<img src=x onerror="window.__pwned=1">';

async function toolsScreen(page, { tools, status = 200, hold, answer = {} } = {}) {
  await page.route('**/ui/api/status', (r) => r.fulfill({ json: { auth: { enabled: true, signed_in: true, admin: true } } }));
  await page.route('**/ui/api/tools**', async (r) => {
    if (hold) await hold;
    return status === 200
      ? r.fulfill({ json: { tools, total: tools.length, ...answer } })
      : r.fulfill({ status, json: { error: 'refused' } });
  });
}

function tool(name, server, calls_1h, calls_prev_1h, description = '') {
  return { name, server, description, calls_1h, calls_prev_1h };
}

const mostCalled = (page) => page.getByRole('region', { name: 'Most called, last hour', exact: true });
const panelRow = (page, name) => mostCalled(page).locator('tbody tr').filter({ has: page.getByRole('link', { name, exact: true }) });
const catalogueRows = (page) => page.locator('#content table.t tbody tr.tool');
const search = (page) => page.getByRole('searchbox', { name: 'Search tools' });

// The catalogue draws a hidden marker ahead of the name. The expected names stay literals.
async function catalogueNames(page) {
  const names = await catalogueRows(page).locator('td:nth-child(1)').allTextContents();
  return names.map((n) => n.replace(/^[▸▾]\s*/, '').trim());
}

// 14 tools with distinct calls, listed lowest first, then 3 that were not called.
// Rank is by calls_1h, so the panel order is the reverse of this list's called tools.
const RANKED = [
  tool('quiet_one', 'alpha', 0, 0),
  tool('quiet_two', 'bravo', 0, 0),
  tool('quiet_three', 'charlie', 0, 0),
  tool('fir', 'alpha', 50, 10),
  tool('holly', 'alpha', 60, 10),
  tool('larch', 'alpha', 70, 10),
  tool('ranked_eleventh', 'alpha', 80, 10),
  tool('yarrow', 'alpha', 90, 10),
  tool('aspen', 'alpha', 100, 10),
  tool('birch', 'alpha', 200, 10),
  tool('cedar', 'alpha', 300, 10),
  tool('maple', 'alpha', 400, 10),
  tool('pebble', 'alpha', 500, 10),
  tool('anchor', 'alpha', 600, 10),
  tool('willow', 'alpha', 700, 10),
  tool('ember', 'alpha', 800, 10),
  tool('quartz', 'alpha', 900, 10),
];

// The sparkline rows' clock: 12:15 UTC, the middle of the 12:00 half hour; the newest entry starts at
// NEWEST and the oldest of the twelve eleven half hours before it. Counting began earlier still.
const NOW = Date.UTC(2026, 10, 28, 12, 15);
const NEWEST = Date.UTC(2026, 10, 28, 12, 0) / 1000;
const HALF = 1800;
const SERIES_TIMES = { series_start: NEWEST - 11 * HALF, counts_since: NEWEST - 20 * HALF };

test('M1: landing lists the ten most-called tools, highest first', async ({ page }) => {
  await toolsScreen(page, { tools: RANKED });
  await page.goto('/ui/tools/status');
  await expect(mostCalled(page).locator('tbody tr td:nth-child(1)')).toHaveText([
    'quartz',
    'ember',
    'willow',
    'anchor',
    'pebble',
    'maple',
    'cedar',
    'birch',
    'aspen',
    'yarrow',
  ]);
  await expect(mostCalled(page)).not.toContainText('ranked_eleventh');
  await expect(mostCalled(page)).not.toContainText('quiet_one');
  await expect(mostCalled(page)).not.toContainText('quiet_two');
  await expect(mostCalled(page)).not.toContainText('quiet_three');
});

test('M2: equal counts sort by name, then by server', async ({ page }) => {
  // Insertion order is neither name order nor server order.
  await toolsScreen(page, { tools: [
    tool('bravo', 'zulu', 10, 4),
    tool('alpha', 'zulu', 10, 4),
    tool('bravo', 'alpha', 10, 4),
  ] });
  await page.goto('/ui/tools/status');
  await expect(mostCalled(page).locator('tbody tr td:nth-child(1)')).toHaveText(['alpha', 'bravo', 'bravo']);
  await expect(mostCalled(page).locator('tbody tr td:nth-child(2)')).toHaveText(['zulu', 'alpha', 'zulu']);
});

test('M3: the change against the hour before is the exact text', async ({ page }) => {
  await toolsScreen(page, { tools: [
    tool('up_nine', 'alpha', 109, 100),
    tool('down_two', 'alpha', 98, 100),
    tool('flat', 'alpha', 50, 50),
    tool('round_zero', 'alpha', 1003, 1000),
    tool('fresh', 'alpha', 5, 0),
    tool('doubled', 'alpha', 2, 1),
  ] });
  await page.goto('/ui/tools/status');
  await expect(panelRow(page, 'up_nine').getByRole('cell', { name: '↗ 9% vs hour before', exact: true })).toBeVisible();
  await expect(panelRow(page, 'down_two').getByRole('cell', { name: '↘ 2% vs hour before', exact: true })).toBeVisible();
  await expect(panelRow(page, 'flat').getByRole('cell', { name: '→ no change', exact: true })).toBeVisible();
  await expect(panelRow(page, 'round_zero').getByRole('cell', { name: '→ no change', exact: true })).toBeVisible();
  await expect(panelRow(page, 'fresh').getByRole('cell', { name: 'new this hour', exact: true })).toBeVisible();
  await expect(panelRow(page, 'doubled').getByRole('cell', { name: '↗ 100% vs hour before', exact: true })).toBeVisible();
});

test('M4: call counts render with thousands separators', async ({ page }) => {
  await toolsScreen(page, { tools: [
    tool('many_calls', 'alpha', 1234, 100),
    tool('few_calls', 'alpha', 7, 1),
  ] });
  await page.goto('/ui/tools/status');
  await expect(panelRow(page, 'many_calls').getByRole('cell', { name: '1,234', exact: true })).toBeVisible();
  await expect(panelRow(page, 'few_calls').getByRole('cell', { name: '7', exact: true })).toBeVisible();
});

test('M5: an hour with no calls shows the empty line and the catalogue link', async ({ page }) => {
  const forty = Array.from({ length: 40 }, (_, i) => tool(`quiet_${String(i).padStart(2, '0')}`, 'alpha', 0, 0, 'Unused'));
  await toolsScreen(page, { tools: forty });
  await page.goto('/ui/tools/status');
  const panel = mostCalled(page);
  await expect(panel).toContainText('No tool calls in the last hour.');
  await expect(panel.getByRole('link')).toHaveCount(1);
  await expect(panel.getByRole('link', { name: 'See all 40 tools', exact: true })).toHaveAttribute('href', /\?view=all$/);
  await expect(panel.locator('tr')).toHaveCount(0);
});

test('M5b: an hour that was not measured says so, never "no calls"', async ({ page }) => {
  // Measured zeros beside counts the API reports as not measured (null).
  await toolsScreen(page, { tools: [
    tool('zero_one', 'alpha', 0, 0),
    tool('unmeasured_one', 'alpha', null, null),
    tool('unmeasured_two', 'bravo', null, 2),
  ] });
  await page.goto('/ui/tools/status');
  const panel = mostCalled(page);
  await expect(panel).toContainText('No count for the last hour yet.');
  await expect(panel).not.toContainText('No tool calls in the last hour.');
  await expect(panel.getByRole('link', { name: 'See all 3 tools', exact: true })).toBeVisible();
  // The other side: a measured call this hour is listed, and no empty line shows.
  await toolsScreen(page, { tools: [
    tool('called_one', 'alpha', 4, 1),
    tool('unmeasured_one', 'alpha', null, null),
  ] });
  await page.goto('/ui/tools/status');
  await expect(panelRow(page, 'called_one')).toHaveCount(1);
  await expect(mostCalled(page)).not.toContainText('No count for the last hour yet.');
  await expect(mostCalled(page)).not.toContainText('No tool calls in the last hour.');
});

test('M6: typing on Status opens the A-to-Z list and keeps every key', async ({ page }) => {
  // bravo_lookup matches by name. catalog_fetch matches by description.
  // delta_ping's server is bravo, and the search reads the server too.
  await toolsScreen(page, { tools: [
    tool('echo_time', 'alpha', 6, 1, 'Tells the time'),
    tool('delta_ping', 'bravo', 7, 1, 'Ping a host'),
    tool('catalog_fetch', 'alpha', 8, 1, 'Reads the bravo index'),
    tool('bravo_lookup', 'alpha', 9, 1, 'Looks up records'),
  ] });
  await page.goto('/ui/tools/status');
  await expect(mostCalled(page)).toBeVisible();
  // Key by key: the first key opens the catalogue, and the keys after it must
  // land in the catalogue's own search box.
  await search(page).click();
  await page.keyboard.type('bravo');
  await expect(page).toHaveURL('/ui/tools/status?view=all');
  await expect(search(page)).toHaveValue('bravo');
  await expect(search(page)).toBeFocused();
  await expect.poll(() => catalogueNames(page)).toEqual(['bravo_lookup', 'catalog_fetch', 'delta_ping']);
  // One history entry: Back returns to the panel in one step.
  await page.goBack();
  await expect(page).toHaveURL('/ui/tools/status');
  await expect(mostCalled(page)).toBeVisible();
  // Forward returns to the catalogue with the query it had.
  await page.goForward();
  await expect(page).toHaveURL('/ui/tools/status?view=all');
  await expect(search(page)).toHaveValue('bravo');

  await page.goto('/ui/tools/status');
  await search(page).press('Enter');
  await expect(page).toHaveURL('/ui/tools/status?view=all');
  await expect.poll(() => catalogueNames(page)).toEqual(['bravo_lookup', 'catalog_fetch', 'delta_ping', 'echo_time']);
});

test('M7: view=all opens the A-to-Z list', async ({ page }) => {
  // Call order is zulu_tool, middle_tool, alpha_tool. Name order is the reverse at both ends.
  await toolsScreen(page, { tools: [
    tool('middle_tool', 'alpha', 50, 1, 'Middle'),
    tool('zulu_tool', 'alpha', 90, 1, 'Last by name'),
    tool('alpha_tool', 'alpha', 10, 1, 'First by name'),
  ] });
  await page.goto('/ui/tools/status?view=all');
  await expect(catalogueRows(page)).toHaveCount(3);
  const names = await catalogueNames(page);
  expect(names[0]).toBe('alpha_tool');
  expect(names[2]).toBe('zulu_tool');
});

test('M8: a most-called name links to the tool page', async ({ page }) => {
  await toolsScreen(page, { tools: [
    tool('alpha_link', 'srv_a', 2, 1),
    tool('beta_link', 'srv_b', 9, 1),
  ] });
  await page.goto('/ui/tools/status');
  await expect(mostCalled(page).getByRole('link', { name: 'beta_link', exact: true })).toHaveAttribute('href', '/ui/tools/srv_b%3Abeta_link/status');
  await expect(mostCalled(page).getByRole('link', { name: 'alpha_link', exact: true })).toHaveAttribute('href', '/ui/tools/srv_a%3Aalpha_link/status');
});

test('M9: a hostile tool name is text', async ({ page }) => {
  await toolsScreen(page, { tools: [tool(HOSTILE, 'alpha', 3, 1, 'Plain')] });
  await page.goto('/ui/tools/status');
  const panel = mostCalled(page);
  await expect(panel.getByRole('link', { name: HOSTILE, exact: true })).toBeVisible();
  await expect(panel.locator('img')).toHaveCount(0);
  expect(await page.evaluate(() => window.__pwned)).toBeUndefined();
});

test('M5b: one tool reads "See all 1 tool"', async ({ page }) => {
  await toolsScreen(page, { tools: [tool('lonely', 'alpha', 0, 0)] });
  await page.goto('/ui/tools/status');
  await expect(mostCalled(page).getByRole('link', { name: 'See all 1 tool', exact: true })).toHaveAttribute('href', /\?view=all$/);
});

test('M11: a panel with rows also links to the whole catalogue', async ({ page }) => {
  await toolsScreen(page, { tools: RANKED });
  await page.goto('/ui/tools/status');
  await expect(mostCalled(page).getByRole('link', { name: 'See all 17 tools', exact: true })).toHaveAttribute('href', /\?view=all$/);
});

test('M12: the panel search starts empty after a catalogue search', async ({ page }) => {
  await toolsScreen(page, { tools: RANKED });
  await page.goto('/ui/tools/status?view=all');
  await search(page).fill('birch');
  // In-app navigation keeps the screen's module state, where a stale query would live.
  await page.locator('nav.route-nav a[data-page="tools"]').click();
  await expect(page).toHaveURL('/ui/tools/status');
  await expect(mostCalled(page)).toBeVisible();
  await expect(search(page)).toHaveValue('');
});

test('M21: Enter in the empty panel search opens every tool, whatever server the catalogue was left on', async ({ page }) => {
  await toolsScreen(page, { tools: [
    tool('alpha_read', 'alpha', 3, 1),
    tool('bravo_write', 'bravo', 2, 1),
    tool('bravo_list', 'bravo', 0, 0),
  ] });
  await page.goto('/ui/tools/status?view=all');
  // The premise: the catalogue narrowed to one server.
  await page.getByRole('combobox', { name: 'Server' }).selectOption('bravo');
  await expect.poll(() => catalogueNames(page)).toEqual(['bravo_list', 'bravo_write']);
  // In-app navigation keeps the screen's module state, where the server filter lives.
  await page.locator('nav.route-nav a[data-page="tools"]').click();
  await expect(page).toHaveURL('/ui/tools/status');
  await expect(mostCalled(page)).toBeVisible();
  await search(page).press('Enter');
  await expect(page).toHaveURL('/ui/tools/status?view=all');
  await expect.poll(() => catalogueNames(page)).toEqual(['alpha_read', 'bravo_list', 'bravo_write']);
});

for (const width of WIDTHS) {
  test(`M10: the landing panel passes axe and never scrolls sideways at ${width} px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    await toolsScreen(page, { tools: RANKED.map((t, i) => ({ ...t, calls_series: Array.from({ length: 12 }, (_, j) => (i + j) % 7) })), answer: SERIES_TIMES });
    await page.goto('/ui/tools/status');
    await expect(mostCalled(page).locator('tbody tr')).toHaveCount(10);
    expect(await blockingViolations(page)).toEqual([]);
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth)).toBe(true);
    // The table scrolls in its own region, reachable from the keyboard.
    await expect(page.getByRole('region', { name: 'Most called tools', exact: true })).toHaveAttribute('tabindex', '0');
  });
}

test('M13: keys typed while the catalogue reads its tools all land', async ({ page }) => {
  let reads = 0;
  let release;
  const gate = new Promise((ok) => { release = ok; });
  await page.route('**/ui/api/status', (r) => r.fulfill({ json: { auth: { enabled: true, signed_in: true, admin: true } } }));
  await page.route('**/ui/api/tools**', async (r) => {
    reads += 1;
    // A second read, if the catalogue makes one, is held while the user keeps typing.
    if (reads === 2) await gate;
    return r.fulfill({ json: { tools: RANKED, total: RANKED.length } });
  });
  await page.goto('/ui/tools/status');
  await expect(mostCalled(page)).toBeVisible();
  await search(page).click();
  await page.keyboard.type('b');
  await expect(page).toHaveURL('/ui/tools/status?view=all');
  await page.keyboard.type('irch');
  release();
  await expect(search(page)).toHaveValue('birch');
  await expect(search(page)).toBeFocused();
  await expect.poll(() => catalogueNames(page)).toEqual(['birch']);
  // The catalogue drew from the panel's read: one read in all.
  expect(reads).toBe(1);
});

test('M14: a count the API did not measure is never shown as a number', async ({ page }) => {
  // null is the API's "not measured", never zero.
  await toolsScreen(page, { tools: [
    { name: 'measured_now', server: 'alpha', description: '', calls_1h: 5, calls_prev_1h: null },
    { name: 'unmeasured_now', server: 'alpha', description: '', calls_1h: null, calls_prev_1h: 3 },
  ] });
  await page.goto('/ui/tools/status');
  await expect(panelRow(page, 'measured_now').getByRole('cell', { name: 'no count for the hour before', exact: true })).toBeVisible();
  await expect(mostCalled(page)).not.toContainText('unmeasured_now');
  await expect(mostCalled(page)).not.toContainText('Infinity');
  await expect(mostCalled(page)).not.toContainText('NaN');
});

test('M15: the palette entry All tools opens the catalogue', async ({ page }) => {
  await toolsScreen(page, { tools: RANKED });
  await page.goto('/ui/tools/status');
  await expect(mostCalled(page)).toBeVisible();
  await page.keyboard.press('Control+KeyK');
  await page.locator('dialog.palette [role="option"]', { hasText: 'All tools' }).click();
  await expect(page).toHaveURL('/ui/tools/status?view=all');
});

test('M16: text still being composed (an input method) does not leave the panel', async ({ page }) => {
  await toolsScreen(page, { tools: RANKED });
  await page.goto('/ui/tools/status');
  await expect(mostCalled(page)).toBeVisible();
  const compose = (data, isComposing) => page.locator('#tools-search').evaluate((el, [d, c]) => {
    el.value = d;
    el.dispatchEvent(new InputEvent('input', { data: d, isComposing: c, inputType: c ? 'insertCompositionText' : 'insertText', bubbles: true }));
  }, [data, isComposing]);
  await page.locator('#tools-search').dispatchEvent('compositionstart');
  await compose('ｂ', true);
  // Two timer turns: the jump is queued on one, so after two it would have run.
  await page.evaluate(() => new Promise((r) => setTimeout(() => setTimeout(r, 0), 0)));
  await expect(page).toHaveURL('/ui/tools/status');
  // Enter that confirms a composition is not a submit.
  await page.locator('#tools-search').evaluate((el) => {
    el.value = '';
    el.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', isComposing: true, bubbles: true }));
  });
  await page.evaluate(() => new Promise((r) => setTimeout(() => setTimeout(r, 0), 0)));
  await expect(page).toHaveURL('/ui/tools/status');
  await page.locator('#tools-search').dispatchEvent('compositionend');
  await compose('b', false);
  await expect(page).toHaveURL('/ui/tools/status?view=all');
});

test('M17: See all tools opens the catalogue without reloading the page', async ({ page }) => {
  await toolsScreen(page, { tools: RANKED });
  await page.goto('/ui/tools/status');
  await expect(mostCalled(page)).toBeVisible();
  // A full reload would lose this, and with it a key held only in memory.
  await page.evaluate(() => { window.__sameDocument = true; });
  const seeAll = mostCalled(page).getByRole('link', { name: 'See all 17 tools', exact: true });
  // A ctrl-click is the browser's (a new tab): the link must not cancel it. The
  // listener on document runs after the link's own, records, then cancels so no tab opens.
  const cancelled = await seeAll.evaluate((a) => {
    let seen = null;
    const note = (ev) => { seen = ev.defaultPrevented; ev.preventDefault(); };
    document.addEventListener('click', note);
    a.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true, button: 0, ctrlKey: true }));
    document.removeEventListener('click', note);
    return seen;
  });
  expect(cancelled).toBe(false);
  await expect(page).toHaveURL('/ui/tools/status');
  await seeAll.click();
  await expect(page).toHaveURL('/ui/tools/status?view=all');
  await expect(catalogueRows(page)).toHaveCount(17);
  expect(await page.evaluate(() => window.__sameDocument)).toBe(true);
  // Focus moves to the new content, as it does for every other in-app link.
  await expect(page.locator('#content')).toBeFocused();
});

test('M18: Back to all tools opens the catalogue without reloading the page', async ({ page }) => {
  await toolsScreen(page, { tools: RANKED });
  await page.goto('/ui/tools/alpha%3Abirch/status');
  await page.evaluate(() => { window.__sameDocument = true; });
  await page.getByRole('link', { name: 'Back to all tools', exact: true }).click();
  await expect(page).toHaveURL('/ui/tools/status?view=all');
  await expect(catalogueRows(page)).toHaveCount(17);
  expect(await page.evaluate(() => window.__sameDocument)).toBe(true);
  await expect(page.locator('#content')).toBeFocused();
});

/** Narrow the open catalogue by text and by server: one tool, quiet_two on bravo. */
async function narrowCatalogue(page) {
  await page.locator('#tools-search').fill('quiet');
  await page.locator('#tools-server').selectOption('bravo');
  await expect(catalogueRows(page)).toHaveCount(1);
}

test('M19: See all tools lists every tool, whatever the catalogue was last narrowed to', async ({ page }) => {
  await toolsScreen(page, { tools: RANKED });
  await page.goto('/ui/tools/status');
  const seeAll = mostCalled(page).getByRole('link', { name: 'See all 17 tools', exact: true });
  await seeAll.click();
  await narrowCatalogue(page);
  await page.goBack();
  await expect(page).toHaveURL('/ui/tools/status');
  await seeAll.click();
  await expect(page).toHaveURL('/ui/tools/status?view=all');
  // Clearing only one of the two would still leave 1 or 3 rows.
  await expect(catalogueRows(page)).toHaveCount(17);
  await expect(page.locator('#tools-search')).toHaveValue('');
  await expect(page.locator('#tools-server')).toHaveValue('');
});

test('M20: Back to all tools returns to the catalogue as it was narrowed', async ({ page }) => {
  await toolsScreen(page, { tools: RANKED });
  await page.goto('/ui/tools/status');
  await mostCalled(page).getByRole('link', { name: 'See all 17 tools', exact: true }).click();
  await narrowCatalogue(page);
  await catalogueRows(page).getByRole('button', { name: 'quiet_two', exact: true }).click();
  await page.getByRole('link', { name: 'Open quiet_two', exact: true }).click();
  await expect(page).toHaveURL('/ui/tools/bravo%3Aquiet_two/status');
  await page.getByRole('link', { name: 'Back to all tools', exact: true }).click();
  await expect(page).toHaveURL('/ui/tools/status?view=all');
  await expect(catalogueRows(page)).toHaveCount(1);
  await expect(catalogueRows(page)).toHaveText([/^▸ quiet_two\s*bravo/]);
  await expect(page.locator('#tools-search')).toHaveValue('quiet');
  await expect(page.locator('#tools-server')).toHaveValue('bravo');
});

// ---- The trend column (frame 48s): one sparkline per most-called row, between Calls and Change. ----
test.describe('trend column', () => {
  // A zone that is not UTC (Helsinki is UTC+2 in November), so "Since HH:MM" is the browser's own time.
  test.use({ timezoneId: 'Europe/Helsinki', locale: 'en-GB' });
  const trendCell = (row) => row.locator('td').nth(3);
  const series = (name, values) => ({ ...tool(name, 'alpha', 50, 10), calls_series: values });
  /** Open Tools › Status at `now` (ms) on the given tools and answer times. */
  async function trend(page, tools, times = SERIES_TIMES, now = NOW) {
    await page.clock.install({ time: now });
    await toolsScreen(page, { tools, answer: times });
    await page.goto('/ui/tools/status');
    await expect(mostCalled(page).locator('tbody tr')).toHaveCount(tools.length);
  }
  /** Every point of a row's line, across its polylines. */
  const points = (row) => trendCell(row).locator('svg polyline').evaluateAll((ls) => ls.flatMap((l) => l.getAttribute('points').trim().split(/\s+/)));
  /** Each most-called row's height, in whole pixels. */
  const rowHeights = (page) => mostCalled(page).locator('tbody tr').evaluateAll((rs) => rs.map((r) => Math.round(r.getBoundingClientRect().height)));
  const twelve = (top) => Array.from({ length: 12 }, (_, i) => (i === 5 ? top : (i % 4) + 1));

  test('M22 each most-called row draws its series between Calls and Change', async ({ page }) => {
    // The shell preloads the other screens after first paint, and overview's stylesheet imports the chart's
    // too; blocked, so the line's look below can only come from this screen's own stylesheet.
    await page.route('**/ui/assets/overview.*.css', (r) => r.abort());
    const gap = [1, 2, 3, 4, 5, null, 2, 3, 4, 5, 6, 7];
    // A fractional entry is no count: it breaks the line like a null, and the whole counts around it still draw.
    const mixed = [1, 2, 3, 4, 5, 2.5, 2, 3, 4, 5, 6, 7];
    await trend(page, [series('ash', twelve(9)), series('oak', twelve(40)), series('elm', twelve(5)), series('gap', gap), series('mixed', mixed)]);
    await expect(mostCalled(page).locator('thead th')).toHaveText(['Tool', 'Server', 'Calls, last hour', 'Since 08:30', 'Change']);
    for (const name of ['ash', 'oak', 'elm']) {
      await expect(trendCell(panelRow(page, name)).locator('svg')).toHaveCount(1);
      expect(await points(panelRow(page, name)), name).toHaveLength(12);
    }
    // Per-row scale: two rows with different maxima both reach the top of their own box.
    for (const name of ['ash', 'oak']) expect(Math.min(...(await points(panelRow(page, name))).map((p) => Number(p.split(',')[1]))), name).toBe(1);
    // A null breaks the line: two runs, no segment across the gap.
    for (const name of ['gap', 'mixed']) {
      await expect(trendCell(panelRow(page, name)).locator('svg polyline'), name).toHaveCount(2);
      const runs = await trendCell(panelRow(page, name)).locator('svg polyline').evaluateAll((ls) => ls.map((l) => l.getAttribute('points').trim().split(/\s+/).length));
      expect(runs, `${name}: points either side of the break`).toEqual([5, 6]);
    }
    // The line's look is the chart module's stylesheet, loaded on this page too.
    const look = await trendCell(panelRow(page, 'ash')).locator('svg polyline').first().evaluate((l) => ({ fill: getComputedStyle(l).fill, stroke: getComputedStyle(l).stroke }));
    expect(look.fill).toBe('none');
    expect(look.stroke).not.toBe('none');
  });

  // SPARK.2: the column names its true period (a start time from the answer), and each line has one
  // text alternative. The column's words are read from the screen module itself (its one copy).
  const wordsOf = (page) => page.evaluate(async () => (await import(JSON.parse(document.getElementById('screens').textContent).tools.js)).TREND_WORDS ?? null);
  const V = [5, 3, 4, 6, 9, 7, 5, 4, 6, 8, 7, 3];
  const late = [0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 6, 2];
  const at = (sec) => ({ series_start: SERIES_TIMES.series_start, counts_since: sec });
  const CASES = [
    // [case, times, now, values, header, points (null: no line), the text alternative's [lowest, highest, direction, first, last]]
    ['counting began before the series', SERIES_TIMES, NOW, V, 'Since 08:30', 12, [3, 9, 'falling', 5, 3]],
    // A half hour already under way when counting began is not drawn: the line starts at the first whole one.
    ['counting began 70 minutes ago', at(NOW / 1000 - 70 * 60), NOW, late, 'Since 13:30', 2, [2, 6, 'falling', 6, 2]],
    ['the series began yesterday evening', { series_start: Date.UTC(2026, 10, 27, 19, 30) / 1000, counts_since: Date.UTC(2026, 10, 27, 12, 0) / 1000 }, Date.UTC(2026, 10, 28, 1, 15), V, 'Since 27 Nov 21:30', 12, null],
    ['no counter store', { series_start: null, counts_since: null }, NOW, V, 'Trend', null, null],
    ['counting began exactly as the ninth entry ended', at(NEWEST - 2 * HALF), NOW, V, 'Since 13:00', 3, null],
    ['counting began one second before the ninth entry ended', at(NEWEST - 2 * HALF - 1), NOW, V, 'Since 13:00', 3, null],
    ['counting began ten seconds into the ninth entry', at(NEWEST - 3 * HALF + 10), NOW, V, 'Since 13:00', 3, null],
    ['no counts_since', at(null), NOW, V, 'Since 08:30', 12, null],
    ['counting began exactly as the newest half hour', at(NEWEST), NOW, V, 'Trend', null, null],
    ['counting began one second before the newest half hour', at(NEWEST - 1), NOW, V, 'Trend', null, null],
    ['counting began ten minutes into the newest half hour', at(NEWEST + 600), NOW, V, 'Trend', null, null],
  ];
  for (const [name, times, now, values, header, count, range] of CASES) {
    test(`M23 the column names its true period and each line has one text alternative: ${name}`, async ({ page }) => {
      await trend(page, [series('ash', values), series('oak', V)], times, now);
      const words = await wordsOf(page);
      expect(words, 'the screen module exports its trend words').not.toBeNull();
      await expect(mostCalled(page).locator('thead th').nth(3)).toHaveText(header);
      const cell = trendCell(panelRow(page, 'ash'));
      // One visually hidden element per cell, whatever it says.
      await expect(cell.locator('.sr-only')).toHaveCount(1);
      if (count === null) {
        await expect(mostCalled(page).locator('tbody svg')).toHaveCount(0);
        for (const n of ['ash', 'oak']) await expect(trendCell(panelRow(page, n)).locator('.sr-only')).toHaveText(words.none);
        await expect(mostCalled(page).getByText(words.note)).toHaveCount(0);
        return;
      }
      expect(await points(panelRow(page, 'ash'))).toHaveLength(count);
      await expect(cell.locator('svg')).toHaveAttribute('aria-hidden', 'true');
      await expect(cell.locator('.sr-only')).toContainText(header);
      if (range) await expect(cell.locator('.sr-only')).toHaveText(`${header}: ${range[2]}, from ${range[3]} to ${range[4]}, between ${range[0]} and ${range[1]}; ${words.partial}, calls per 30 min`);
      await expect(mostCalled(page).getByText(words.note)).toHaveCount(1);
    });
  }
  // The header's form does not follow the browser's language: an en-US browser still reads the day first and a 24-hour clock.
  test.describe('in an en-US browser', () => {
    test.use({ locale: 'en-US' });
    test('M23 the column names its true period in the same form whatever the browser language', async ({ page }) => {
      const [, times, now, values, header] = CASES.find(([name]) => name === 'the series began yesterday evening');
      await trend(page, [series('ash', values), series('oak', V)], times, now);
      await expect(mostCalled(page).locator('thead th').nth(3)).toHaveText(header);
    });
  });

  // The direction is said, not only the range (A11Y.1): a rising and a falling series with the same lowest and
  // highest counts read differently, and each says where it starts and ends.
  test('M25 the text alternative says the direction and the first and last counts', async ({ page }) => {
    const up = [2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13];
    const down = [...up].reverse();
    const flat = Array(12).fill(4);
    await trend(page, [series('up', up), series('down', down), series('flat', flat)]);
    const text = (n) => trendCell(panelRow(page, n)).locator('.sr-only').textContent();
    expect(await text('up')).toContain('rising, from 2 to 13, between 2 and 13');
    expect(await text('down')).toContain('falling, from 13 to 2, between 2 and 13');
    expect(await text('flat')).toContain('flat, from 4 to 4, between 4 and 4');
    expect(await text('up')).not.toBe(await text('down'));
  });

  // The "latest half hour is not over yet" words are said only when the newest entry is drawn (TREND.2).
  test('M26 a series with no count in the newest half hour does not claim a partial last point', async ({ page }) => {
    const words = () => wordsOf(page);
    const noNewest = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, null];
    await trend(page, [series('ash', V), series('gone', noNewest)]);
    const w = await words();
    await expect(trendCell(panelRow(page, 'ash')).locator('.sr-only')).toContainText(w.partial);
    await expect(trendCell(panelRow(page, 'gone')).locator('.sr-only')).not.toContainText(w.partial);
    // The note under the table is about the newest half hour: one row that draws it is enough.
    await expect(mostCalled(page).getByText(w.note)).toHaveCount(1);
  });
  test('M26 when no drawn row has a count in the newest half hour, the note is not shown', async ({ page }) => {
    const noNewest = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, null];
    await trend(page, [series('gone', noNewest), series('also', noNewest)]);
    const w = await wordsOf(page);
    await expect(trendCell(panelRow(page, 'gone')).locator('svg')).toHaveCount(1);
    await expect(mostCalled(page).getByText(w.note)).toHaveCount(0);
  });

  // A count between gaps is drawn (TREND.1): a run of one point is a dot, not an invisible segment.
  test('M27 a lone count between gaps is drawn as a mark', async ({ page }) => {
    await trend(page, [series('lone', [1, null, 2, null, 3, 4, 5, 6, 7, 8, 9, 10]), series('allone', [1, null, 2, null, 3, null, 4, null, 5, null, 6, null])]);
    const runs = (n) => trendCell(panelRow(page, n)).locator('svg polyline').evaluateAll((ls) => ls.map((l) => l.getAttribute('points').trim().split(/\s+/).length));
    // The lone runs are two equal points (a zero-length line): with a round cap that is a dot.
    expect(await runs('lone')).toEqual([2, 2, 8]);
    expect(await runs('allone')).toEqual([2, 2, 2, 2, 2, 2]);
    const cap = await trendCell(panelRow(page, 'lone')).locator('svg polyline').first().evaluate((l) => getComputedStyle(l).strokeLinecap);
    expect(cap).toBe('round');
  });


  // SPARK.3: a row with no trend says so and keeps the height of a row with a line. A series the trimming
  // cuts to one entry cannot share an answer with a line (the two times are the answer's): that is M23's
  // "Trend" cases, where every row reads the no-trend words.
  test('M24 a tool with no series shows no line, says so, and keeps its height', async ({ page }) => {
    const nulls = Array(12).fill(null);
    const one = [...Array(11).fill(null), 4];
    // Counts are whole numbers: a fractional entry is no count, so this row has none to draw.
    const frac = Array(12).fill(1.5);
    await trend(page, [{ ...tool('bare', 'alpha', 50, 10) }, series('nil', null), series('blank', nulls), series('single', one), series('frac', frac), series('drawn', V)]);
    const words = await wordsOf(page);
    for (const n of ['bare', 'nil', 'blank', 'single', 'frac']) {
      await expect(trendCell(panelRow(page, n)).locator('svg'), n).toHaveCount(0);
      await expect(trendCell(panelRow(page, n)).locator('.sr-only'), n).toHaveText(words.none);
    }
    await expect(trendCell(panelRow(page, 'drawn')).locator('svg')).toHaveCount(1);
    // One drawn row among no-trend rows is enough for the note.
    await expect(mostCalled(page).getByText(words.note)).toHaveCount(1);
    const heights = await rowHeights(page);
    expect(new Set(heights).size, `row heights ${heights}`).toBe(1);
  });

  // SPARK.3 across answers: when no row can draw ("Trend"), rows keep the height of rows with lines.
  test('M24 an answer with no trend keeps the row height of one with lines', async ({ page }) => {
    const tools = [series('ash', V), series('oak', V)];
    await trend(page, tools);
    // The baseline really draws: one line in each row.
    for (const n of ['ash', 'oak']) await expect(trendCell(panelRow(page, n)).locator('svg'), n).toHaveCount(1);
    const drawn = await rowHeights(page);
    // The same rows in an answer with no counter store: no row can draw.
    await page.unroute('**/ui/api/tools**');
    await toolsScreen(page, { tools, answer: { series_start: null, counts_since: null } });
    await page.reload();
    await expect(mostCalled(page).locator('thead th').nth(3)).toHaveText('Trend');
    await expect(mostCalled(page).locator('tbody svg')).toHaveCount(0);
    expect(await rowHeights(page)).toEqual(drawn);
  });

  // SPARK.4: the line is drawn complete; nothing moves, with or without reduced motion.
  for (const motion of ['no-preference', 'reduce']) {
    test(`M25 nothing in the trend column animates (${motion})`, async ({ page }) => {
      await page.emulateMedia({ reducedMotion: motion });
      await trend(page, [series('ash', V), series('oak', twelve(8))]);
      await expect(trendCell(panelRow(page, 'ash')).locator('svg')).toHaveCount(1);
      expect(await page.evaluate(() => document.getAnimations().length)).toBe(0);
    });
  }
});
