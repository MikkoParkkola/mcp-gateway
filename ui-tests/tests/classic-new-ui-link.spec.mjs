// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
// The classic page points to the new web UI, and calls it a preview, so a user
// on the old page can find the new one. The HTML is the shipped page; every API
// read is answered empty.
import { readFileSync } from 'node:fs';
import { test, expect } from './base.mjs';

const SHIPPED = readFileSync(new URL('../../src/gateway/ui/index.html', import.meta.url), 'utf8');

test('the classic page links to the new UI and calls it a preview', async ({ page }) => {
  await page.route(/\/ui\/(classic|api\/)/, (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path === '/ui/classic') {
      return route.fulfill({ contentType: 'text/html', headers: { 'cache-control': 'no-store' }, body: SHIPPED });
    }
    return route.fulfill({ json: {} });
  });
  await page.goto('/ui/classic');
  // In the sidebar, so the link is where a user of the classic page looks for pages.
  const link = page.locator('nav').getByRole('link', { name: /new web UI/i });
  await expect(link).toHaveCount(1);
  await expect(link).toContainText(/preview/i);
  const opened = page.waitForResponse((r) => new URL(r.url()).pathname === '/ui/overview');
  await link.click();
  expect((await opened).ok(), 'the new UI answers /ui/overview').toBe(true);
  await expect(page).toHaveURL(/\/ui\/overview$/);
});
