// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
// Costs › Status, the key list: today's spend against each key's own limit,
// its 7-day and 30-day spend, what happens at the limit, the blocked line,
// the reset subtitle, and the words the page uses for what it does not know.
// GET /ui/api/costs is mocked with literal bodies for a signed-in admin, and
// the page's clock is pinned so every time and percent is a literal.
import { test, expect, WIDTHS, blockingViolations } from './base.mjs';
import { shellReady, signedInAdmin } from './shell.mjs';

/** 2026-11-15 12:00:00 UTC, the page's pinned now. */
const NOW = Date.parse('2026-11-15T12:00:00Z');
const NOW_S = NOW / 1000;
const MIN = 60;
const HOUR = 3600;
const NA = 'not available';

/** One by_key row as the gateway sends it, the enforcer having answered. */
function key(name, over = {}) {
  return {
    api_key_name: name,
    window_24h: { tokens: 1000, cost_usd: 1.25 },
    window_7d: { tokens: 7000, cost_usd: 8.75 },
    window_30d: { tokens: 30000, cost_usd: 37.5 },
    hard_limit_usd: null,
    budget_status: 'Ok',
    by_tool: [],
    at_limit: null,
    blocking: false,
    blocked_since: null,
    rate_3h_usd_per_hour: null,
    today_usd: 0,
    daily_limit_usd: null,
    ...over,
  };
}

/** A whole answer: the keys, a reset 9 h 58 min ahead in Europe/Amsterdam, and the overview's 80 % threshold. */
function answer(rows, over = {}) {
  return {
    aggregate: {},
    by_key: rows,
    by_session: [],
    day_zone: 'Europe/Amsterdam',
    resets_at: NOW_S + 9 * HOUR + 58 * MIN,
    warn_at_percent: 80,
    ...over,
  };
}

/**
 * Open Costs › Status with /ui/api/costs answering `body` (or `status` with no
 * body). Returns a count of the reads the page made.
 */
async function costsScreen(page, { body, status = 200 } = {}) {
  const reads = { count: 0 };
  await page.clock.setFixedTime(NOW);
  await signedInAdmin(page);
  await page.route('**/ui/api/costs', (r) => {
    reads.count += 1;
    return status === 200 ? r.fulfill({ json: body }) : r.fulfill({ status, json: { error: 'not_found' } });
  });
  await page.goto('/ui/costs/status');
  await shellReady(page);
  return reads;
}

const content = (page) => page.locator('#content');
const table = (page) => content(page).locator('table.cost-table');
const keyRows = (page) => table(page).locator('tbody tr');
const subtitle = (page) => page.locator('.head .sub');

/** Each key row's five cells as text, in the order drawn. */
const cellTexts = (page) => keyRows(page).evaluateAll((trs) => trs.map((tr) => [...tr.cells].map((td) => td.textContent)));

/** The names in the order drawn. */
const names = async (page) => (await cellTexts(page)).map((cells) => cells[0]);

/** The five cells of the row for `name`. */
async function cellsOf(page, name) {
  const found = (await cellTexts(page)).find((cells) => cells[0] === name);
  expect(found, `a row for ${name}`).toBeTruthy();
  return found;
}
