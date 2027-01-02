// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
// The classic page sends nobody to the unfinished new web UI, except to the one
// thing it cannot do itself: sign in to a server that waits for a person. The
// HTML is the shipped page; the status read is this file's own.
import { readFileSync } from 'node:fs';
import { test, expect } from './base.mjs';

const SHIPPED = readFileSync(new URL('../../src/gateway/ui/index.html', import.meta.url), 'utf8');

/** Open the classic Servers page with `servers` in an admin's status. */
async function openServers(page, servers) {
  const status = { auth: { signed_in: true, admin: true, enabled: true }, servers };
  await page.route(/\/ui\/(classic|api\/)/, (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path === '/ui/classic') {
      return route.fulfill({ contentType: 'text/html', headers: { 'cache-control': 'no-store' }, body: SHIPPED });
    }
    return route.fulfill({ json: path === '/ui/api/status' ? status : {} });
  });
  await page.goto('/ui/classic#servers');
}

const row = (page, name) => page.locator('#servers-tbody tr', { has: page.getByText(name, { exact: true }) });

test('the classic page has no link to the new UI', async ({ page }) => {
  await openServers(page, [{ name: 'plain', running: true, needs_sign_in: false }]);
  await expect(row(page, 'plain')).toBeVisible();
  await expect(page.locator('a[href^="/ui/overview"]')).toHaveCount(0);
  await expect(page.getByRole('link', { name: /new web UI/i })).toHaveCount(0);
  // Its address still opens it.
  const opened = await page.goto('/ui/overview');
  expect(opened.ok(), 'the new UI answers /ui/overview').toBe(true);
  await expect(page).toHaveURL(/\/ui\/overview/);
});

test('the sign-in link keeps the keyboard focus when the table refreshes', async ({ page }) => {
  await openServers(page, [
    { name: 'first', running: false, needs_sign_in: true },
    { name: 'second', running: false, needs_sign_in: true },
  ]);
  const link = page.getByRole('link', { name: 'Sign in to second', exact: true });
  await link.focus();
  const before = await link.elementHandle();
  await expect.poll(() => before.evaluate((el) => el.isConnected), { timeout: 15_000 }).toBe(false);
  await expect(link).toBeFocused();
});

test('a waiting server the gateway cannot sign in to says what it needs, without a link', async ({ page }) => {
  await openServers(page, [
    { name: 'own', running: false, needs_sign_in: true, sign_in: { status: 'waiting_elsewhere' } },
    { name: 'oauth', running: false, needs_sign_in: true, sign_in: { status: 'expired' } },
  ]);
  await expect(row(page, 'own')).toContainText('Needs sign-in');
  await expect(row(page, 'own')).toContainText('Sign in at the server itself, or turn on OAuth for it');
  await expect(row(page, 'own').getByRole('link')).toHaveCount(0);
  await expect(row(page, 'oauth').getByRole('link', { name: 'Sign in to oauth', exact: true })).toBeVisible();
  await expect(row(page, 'oauth')).not.toContainText('at the server itself');
});

test('a server that waits for a sign-in says so and links to it; another does neither', async ({ page }) => {
  const name = 'mail "& co/1';
  await openServers(page, [
    { name, running: false, needs_sign_in: true },
    { name: 'up', running: true, needs_sign_in: false },
    { name: 'stopped', running: false, needs_sign_in: false },
  ]);
  const waiting = row(page, name);
  await expect(waiting).toContainText('Needs sign-in');
  await expect(waiting).not.toContainText('Down');
  await expect(waiting.getByRole('link', { name: `Sign in to ${name}`, exact: true }))
    .toHaveAttribute('href', '/ui/servers/mail%20%22%26%20co%2F1/actions');
  for (const [other, word] of [['up', 'Running'], ['stopped', 'Down']]) {
    await expect(row(page, other)).toContainText(word);
    await expect(row(page, other)).not.toContainText(/sign.in/i);
    await expect(row(page, other).getByRole('link')).toHaveCount(0);
  }
});
