// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
// From the link `serve` prints to the sign-in of a server nobody has signed in to yet, by clicks only.
import { readFile } from 'node:fs/promises';
import { test, expect, until } from './gateway.mjs';

test.use({ seed: 'needsYou' });

/** The one-time link in the gateway's start-up output. */
async function dashboardLink(gw) {
  let link = null;
  await until(Date.now() + 10_000, 'the start-up output never showed the dashboard link', async () => {
    link = (await readFile(gw.logPath, 'utf8')).match(/http:\S+\/dashboard\?bootstrap=[\w-]+/)?.[0] ?? null;
    return link !== null;
  });
  return link;
}

const statisticsPage = (page) => page.getByRole('heading', { name: /Operator Dashboard/ });

test('the start-up link leads to the sign-in of a waiting server, and to the live statistics', async ({ page, gw }) => {
  await page.goto(await dashboardLink(gw));
  await expect(page).toHaveURL(`${gw.origin}/ui/overview/status`);
  const waiting = page.locator('#content a[href="/ui/servers/signin/actions"]');
  // The gateway reads the provider's metadata after its start; until then nobody is asked to sign in.
  await expect(async () => {
    await page.reload();
    await expect(waiting).toBeVisible({ timeout: 1_000 });
  }).toPass({ timeout: 15_000 });
  await waiting.click();
  const card = page.locator('.sp-card', { has: page.getByRole('button', { name: 'Sign in', exact: true }) });
  await expect(card.getByRole('heading', { name: 'Sign in', exact: true })).toBeVisible();

  await page.goto('/ui/overview/status');
  await page.getByRole('link', { name: 'Live statistics', exact: true }).click();
  await expect(statisticsPage(page)).toBeVisible();
});

test.describe('script off', () => {
  test.use({ javaScriptEnabled: false });

  test('the start-up link leads to the live statistics', async ({ page, gw }) => {
    await page.goto(await dashboardLink(gw));
    await expect(page).toHaveURL(`${gw.origin}/ui/overview/status`);
    await page.locator('#signin a[href="/dashboard"]').click();
    await expect(statisticsPage(page)).toBeVisible();
  });
});
