// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
// R14(c): the classic page holding a key the gateway no longer accepts. A
// public status path answers that key 401, so the page drops its counts;
// clearing the key through its prompt brings back the headerless read and the
// counts with it. The status answers are stubbed; the HTML is the shipped page.
import { readFileSync } from 'node:fs';
import { test, expect } from './base.mjs';

const SHIPPED = readFileSync(new URL('../../src/gateway/ui/index.html', import.meta.url), 'utf8');
const PUBLIC_VIEW = {
  version: '4.0.0',
  server_count: 3,
  tool_count: 12,
  uptime_secs: 3600,
  auth: { enabled: true, signed_in: false, admin: false },
};

test('R14(c) a dead key empties the classic counts, and clearing it refills them', async ({ page }) => {
  await page.route(/\/ui\/(classic|api\/)/, (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path === '/ui/classic') {
      return route.fulfill({ contentType: 'text/html', headers: { 'cache-control': 'no-store' }, body: SHIPPED });
    }
    if (path !== '/ui/api/status') return route.fulfill({ json: {} });
    return route.request().headers().authorization
      ? route.fulfill({ status: 401, json: {} })
      : route.fulfill({ json: PUBLIC_VIEW });
  });
  await page.goto('/ui/classic#dashboard');
  await expect(page.locator('#d-servers'), 'R14(c) premise: the public counts show').toHaveText('3');

  page.once('dialog', (prompt) => prompt.accept('mcpg_dead_key'));
  await page.locator('#auth-btn').click();
  for (const field of ['#d-servers', '#d-tools', '#d-uptime']) {
    await expect(page.locator(field), `R14(c): ${field} falls back to its placeholder on a 401`).toHaveText('-');
  }
  await expect(page.locator('#auth-label'), 'R14(c): the page says it is not signed in').toHaveText('Not signed in');

  page.once('dialog', (prompt) => prompt.accept(''));
  await page.locator('#auth-btn').click();
  await expect(page.locator('#d-servers'), 'R14(c): with the key cleared the counts fill again').toHaveText('3');
});
