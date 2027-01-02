// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
// From the link `serve` prints to the sign-in of a server nobody has signed in to yet, by way of the classic page.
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

test('a person signed in by the start-up link finds the sign-in of a waiting server', async ({ page, gw }) => {
  await page.goto(await dashboardLink(gw));
  await expect(page.getByRole('heading', { name: /Operator Dashboard/ })).toBeVisible();

  await page.getByRole('link', { name: 'Servers', exact: true }).click();
  await expect(page).toHaveURL(`${gw.origin}/ui#servers`);
  const waiting = page.getByRole('link', { name: 'Sign in to signin', exact: true });
  // The gateway reads the provider's metadata after its start; until then nobody is asked to sign in.
  await expect(async () => {
    await page.reload();
    await expect(waiting).toBeVisible({ timeout: 1_000 });
  }).toPass({ timeout: 15_000 });
  await waiting.click();
  await expect(page).toHaveURL(`${gw.origin}/ui/servers/signin/actions`);
  await expect(page.locator('.sp-card').getByRole('button', { name: /^Sign in/ })).toBeVisible();
});
