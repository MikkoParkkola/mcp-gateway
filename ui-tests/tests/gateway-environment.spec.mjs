// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
// Gateway › Settings › General: the editable environment name. The card saves
// through the shared settings save flow; the routes it talks to are mocked
// here, while the shell, the flow and the tab are the real assets the fixture
// server serves from the ASSETS table. Signed in as an admin unless a row says
// otherwise: the top-bar chip is drawn for an admin only.
import { readFileSync } from 'node:fs';
import { test, expect, blockingViolations } from './base.mjs';
import { shellReady, withFixturePages } from './shell.mjs';

const PAGE = '/ui/gateway/settings';
const GATEWAY = '**/ui/api/gateway';
const PREVIEW = '**/ui/api/settings/diff';
const WRITE = '**/ui/api/settings';
const UNUSED = '**/ui/api/settings/secrets/unused';
const REV_OLD = 'c'.repeat(64);
const REV_NEW = 'd'.repeat(64);
const LOCKED_LINE = 'This name is longer than 128 characters or holds characters this page cannot show; change it in gateway.yaml.';
const CAP_LINE = 'At most 128 characters.';
const HELP_LINE = 'Empty uses the hostname, or "default" if the machine has none.';
const REREAD_LINE = 'Saved. Reload the page to see the name in use.';
const READ_FAILED = 'Could not read the environment name.';
const HIDDEN = JSON.parse(readFileSync(new URL('../fixtures/hidden-chars.json', import.meta.url), 'utf8')).ranges;

/** The environment block GET /ui/api/gateway answers with. */
const env = (name, source = 'config', exact = true) => ({ name, source, exact });

/** A diff of the environment line, from `was` to `now`, as the preview answers. */
const lineDiff = (was, now) =>
  `--- a/gateway.yaml\n+++ b/gateway.yaml\n@@ -1 +1 @@\n-environment: "${was}"\n+environment: "${now}"`;

/**
 * Open Gateway › Settings with the routes mocked. GET /ui/api/gateway answers
 * `initial` (the shell's chip and the card both read it) until a save has been
 * answered, then `after` in turn (the last repeats; a number answers that HTTP
 * status). `preview` and `write` turn a request body into { status?, json }.
 * Resolves to { sent, readsAfterSave }: the POST bodies seen, in order, and how
 * many times the gateway route was read after the save.
 */
async function open(page, { initial = env('prod-eu'), after = [env('staging')], preview, write, entries = [], hold = false } = {}) {
  const seen = { sent: [], readsAfterSave: 0, saved: false };
  // With `hold`, the first read (the shell's chip read, which starts before the
  // tab renders) waits until the row calls seen.release(answer).
  let held = hold ? new Promise((resolve) => { seen.release = resolve; }) : null;
  await page.route(GATEWAY, async (r) => {
    if (held) {
      const waiting = held;
      held = null;
      const late = await waiting;
      return typeof late === 'number'
        ? r.fulfill({ status: late, json: { error: 'unavailable' } })
        : r.fulfill({ json: { environment: late } });
    }
    let answer = initial;
    if (seen.saved) {
      answer = after[Math.min(seen.readsAfterSave, after.length - 1)];
      seen.readsAfterSave += 1;
    }
    return typeof answer === 'number'
      ? r.fulfill({ status: answer, json: { error: 'unavailable' } })
      : r.fulfill({ json: { environment: answer } });
  });
  await page.route(UNUSED, (r) => r.fulfill({ json: { entries, errors: [] } }));
  const posted = (r) => {
    const body = r.request().postDataJSON();
    seen.sent.push({ path: new URL(r.request().url()).pathname, body });
    return body;
  };
  await page.route(PREVIEW, (r) => {
    const body = posted(r);
    const a = preview ? preview(body) : { json: { revision: REV_OLD, diff: lineDiff('prod-eu', 'x') } };
    return r.fulfill({ status: a.status ?? 200, json: a.json });
  });
  await page.route(WRITE, (r) => {
    const body = posted(r);
    const a = write ? write(body) : { json: { revision: REV_NEW, changed: true, restart_required: [], reload: { changes: 'environment', restart_required: false }, comments: 'kept' } };
    if ((a.status ?? 200) === 200) seen.saved = true;
    return r.fulfill({ status: a.status ?? 200, json: a.json });
  });
  await page.goto(PAGE);
  await shellReady(page);
  return seen;
}

const card = (page) => page.getByRole('region', { name: 'General' });
const field = (page) => card(page).getByLabel('Environment name');
const review = (page) => card(page).getByRole('button', { name: 'Review change' });
const inUse = (page) => card(page).locator('.env-in-use');
const flowHost = (page) => card(page).locator('.env-flow');
const chip = (page) => page.locator('.top .env');
const dialog = (page) => page.locator('dialog.confirm');
const saveButton = (page) => dialog(page).getByRole('button', { name: 'Save environment name' });
const previews = (seen) => seen.sent.filter((s) => s.path === '/ui/api/settings/diff');
const writes = (seen) => seen.sent.filter((s) => s.path === '/ui/api/settings');

/** Type `name` into the field once it is there and editable (an assertion, so a missing field fails as one). */
async function typeName(page, name) {
  await expect(field(page)).toBeEditable();
  await field(page).fill(name);
}

/** Type `name` into the field and open the review with the button. */
async function reviewName(page, name) {
  await typeName(page, name);
  await review(page).click();
  await expect(flowHost(page).getByRole('button', { name: 'Save' })).toBeVisible();
}

/** From an open review, save and confirm in the dialog. */
async function saveAndConfirm(page) {
  await flowHost(page).getByRole('button', { name: 'Save' }).click();
  await saveButton(page).click();
}

test('E1 a configured name fills the field, says where it comes from, and leaves Review change off', async ({ page }) => {
  await open(page);
  await expect(card(page).getByRole('heading', { name: 'General' })).toBeVisible();
  await expect(field(page)).toHaveValue('prod-eu');
  await expect(inUse(page)).toHaveText('In use: prod-eu (set in gateway.yaml)');
  await expect(review(page)).toBeDisabled();
  await expect(field(page)).toBeEditable();
});

test('E2 a hostname fallback leaves the field empty and says what empty means', async ({ page }) => {
  await open(page, { initial: env('host-1', 'hostname') });
  await expect(field(page)).toHaveValue('');
  await expect(inUse(page)).toHaveText('In use: host-1 (the hostname)');
  await expect(card(page)).toContainText(HELP_LINE);
  await expect(review(page)).toBeDisabled();
});

test('E2b the default name reads as the default', async ({ page }) => {
  await open(page, { initial: env('default', 'default') });
  await expect(field(page)).toHaveValue('');
  await expect(inUse(page)).toHaveText('In use: default (the default)');
});

test('E3 Review change turns on only for a different name, spaces around it not counting', async ({ page }) => {
  const seen = await open(page);
  await typeName(page, 'staging');
  await expect(review(page)).toBeEnabled();
  await typeName(page, 'prod-eu');
  await expect(review(page)).toBeDisabled();
  await typeName(page, '  prod-eu \t');
  await expect(review(page)).toBeDisabled();
  expect(seen.sent).toEqual([]);
});

test('E4 Review change previews the trimmed name and holds the field until the flow ends', async ({ page }) => {
  const seen = await open(page);
  await reviewName(page, '  staging ');
  expect(previews(seen).map((s) => s.body)).toEqual([{ fields: [{ field: 'environment', value: { set: 'staging' } }] }]);
  await expect(field(page)).not.toBeEditable();
  await expect(field(page)).toHaveValue('  staging ');
});

test('E5 a confirmed save reads the name once, shows it in the card and the top bar, and settles the field', async ({ page }) => {
  const seen = await open(page, { after: [env('staging')] });
  await expect(chip(page)).toHaveText('prod-eu');
  await reviewName(page, 'staging');
  await saveAndConfirm(page);
  await expect(flowHost(page)).toContainText('Saved.');
  await expect(inUse(page)).toHaveText('In use: staging (set in gateway.yaml)');
  await expect(field(page)).toHaveValue('staging');
  await expect(chip(page)).toHaveText('staging');
  await expect(chip(page)).toHaveCount(1);
  await expect(field(page)).toBeEditable();
  await expect(review(page)).toBeDisabled();
  expect(seen.readsAfterSave, 'one read feeds the card and the chip').toBe(1);
});

test('E5b a re-read that the page cannot show whole locks the field after the save', async ({ page }) => {
  await open(page, { after: [env('n'.repeat(128), 'config', false)] });
  await reviewName(page, 'staging');
  await saveAndConfirm(page);
  await expect(card(page)).toContainText(LOCKED_LINE);
  await expect(field(page)).not.toBeEditable();
  await expect(review(page)).toBeDisabled();
});

test('E6 an emptied field removes the name, and the hostname comes back in the card and the chip', async ({ page }) => {
  const seen = await open(page, { after: [env('host-1', 'hostname')] });
  await reviewName(page, '');
  expect(previews(seen).at(-1).body).toEqual({ fields: [{ field: 'environment', value: { remove: true } }] });
  await saveAndConfirm(page);
  expect(writes(seen).at(-1).body.fields).toEqual([{ field: 'environment', value: { remove: true } }]);
  await expect(inUse(page)).toHaveText('In use: host-1 (the hostname)');
  await expect(field(page)).toHaveValue('');
  await expect(chip(page)).toHaveText('host-1');
  await expect(page.locator('.top .has-tip')).toHaveCount(1);
});

test('E7 a refused save keeps the review with the reason, and Back returns the typed name editable', async ({ page }) => {
  const refusal = { error: 'bad_value', field: 'environment', reason: 'must not start with a dash' };
  await open(page, { write: () => ({ status: 422, json: refusal }) });
  await reviewName(page, '-staging');
  await saveAndConfirm(page);
  await expect(dialog(page)).toContainText('environment: must not start with a dash');
  await dialog(page).getByRole('button', { name: 'Close' }).click();
  await expect(flowHost(page)).toContainText('environment: must not start with a dash');
  await expect(flowHost(page).getByRole('button', { name: 'Save' })).toBeVisible();
  await flowHost(page).getByRole('button', { name: 'Back' }).click();
  await expect(field(page)).toBeEditable();
  await expect(field(page)).toHaveValue('-staging');
});

test('E8 Back keeps the typed name and returns focus to what started the flow', async ({ page }) => {
  await open(page);
  await reviewName(page, 'staging');
  await flowHost(page).getByRole('button', { name: 'Back' }).click();
  await expect(field(page)).toHaveValue('staging');
  await expect(review(page)).toBeFocused();
  // Started from the field with Enter, focus goes back to the field.
  await field(page).focus();
  await page.keyboard.press('Enter');
  await expect(flowHost(page).getByRole('button', { name: 'Back' })).toBeVisible();
  await flowHost(page).getByRole('button', { name: 'Back' }).click();
  await expect(field(page)).toBeFocused();
});

test('E9 a preview that fails keeps the typed name editable and names the cause', async ({ page }) => {
  await open(page, { preview: () => ({ status: 503, json: { error: 'unavailable' } }) });
  await typeName(page, 'staging');
  await review(page).click();
  await expect(flowHost(page)).toContainText('Could not prepare the change.');
  await expect(field(page)).toBeEditable();
  await expect(field(page)).toHaveValue('staging');
});

test('E10 Enter in the field starts the same review, and a second Enter while it is open sends nothing', async ({ page }) => {
  const seen = await open(page);
  await typeName(page, 'staging');
  await field(page).press('Enter');
  await expect(flowHost(page).getByRole('button', { name: 'Save' })).toBeVisible();
  expect(previews(seen).map((s) => s.body)).toEqual([{ fields: [{ field: 'environment', value: { set: 'staging' } }] }]);
  await field(page).press('Enter');
  await review(page).click({ force: true });
  await expect(flowHost(page).getByRole('button', { name: 'Save' })).toBeVisible();
  expect(previews(seen)).toHaveLength(1);
});

test('E11 the field carries its tip, which says what an empty field means', async ({ page }) => {
  await open(page);
  const tip = card(page).locator('.has-tip');
  await expect(tip).toHaveCount(1);
  await tip.locator('button').focus();
  await expect(tip.locator('.tip')).toHaveClass(/open/);
  await expect(tip.locator('.tip')).toContainText('Until one is set, the hostname is used');
  await expect(tip.locator('.tip')).not.toContainText('Override');
});

test('E12 a save whose re-read fails says so, keeps the sent name and leaves the chip alone', async ({ page }) => {
  await open(page, { after: [503] });
  await expect(chip(page)).toHaveText('prod-eu');
  await reviewName(page, 'staging');
  await saveAndConfirm(page);
  await expect(flowHost(page)).toContainText(REREAD_LINE);
  await expect(field(page)).toHaveValue('staging');
  await expect(field(page)).toBeEditable();
  await expect(review(page)).toBeDisabled();
  await expect(chip(page)).toHaveText('prod-eu');
});

for (const width of [390, 1440]) {
  test(`E13 the card is a named region with a labelled field, clean for axe and narrow screens at ${width} px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    await open(page);
    await expect(card(page)).toBeVisible();
    await expect(field(page)).toBeVisible();
    expect(await blockingViolations(page)).toEqual([]);
    const sideways = await page.evaluate(() => document.documentElement.scrollWidth > innerWidth);
    expect(sideways, 'the page does not scroll sideways').toBe(false);
  });
}

test('E14 a redraw of the tab during a review keeps the review, the draft and the save', async ({ page }) => {
  const seen = await open(page, { entries: [{ name: 'old-token', store: 'files', written_at: null }] });
  await page.route('**/ui/api/settings/secrets/unused/**', (r) =>
    r.fulfill({ status: 409, json: { error: 'named', message: 'A setting still names this entry.' } }));
  await reviewName(page, 'staging');
  // A refused delete in the other card redraws the whole tab.
  await page.getByRole('button', { name: 'Delete old-token' }).click();
  await dialog(page).getByRole('button', { name: 'Delete entry old-token' }).click();
  await expect(dialog(page)).toContainText('A setting still names this entry.');
  await dialog(page).getByRole('button', { name: 'Close' }).click();
  await expect(flowHost(page).getByRole('button', { name: 'Save' })).toBeVisible();
  await expect(field(page)).toHaveValue('staging');
  await expect(field(page)).not.toBeEditable();
  await field(page).press('Enter');
  await review(page).click({ force: true });
  expect(previews(seen), 'no second preview after the redraw').toHaveLength(1);
  await saveAndConfirm(page);
  await expect(flowHost(page)).toContainText('Saved.');
  await expect(inUse(page)).toHaveText('In use: staging (set in gateway.yaml)');
});

/** Mark the chip element in the bar, so a row can tell it was not replaced. */
const markChip = (page) => page.evaluate(() => { document.querySelector('.top .env').dataset.mark = 'refreshed'; });

for (const [row, late] of [['E15', env('prod-eu')], ['E15b', 503]]) {
  test(`${row} a sign-in read that answers after a save's refresh (${typeof late === 'number' ? 'failing' : 'with the old name'}) leaves the new chip alone`, async ({ page }) => {
    const seen = await open(page, { hold: true, after: [env('staging')] });
    await reviewName(page, 'staging');
    await saveAndConfirm(page);
    await expect(chip(page)).toHaveText('staging');
    await markChip(page);
    const answered = page.waitForResponse((r) => new URL(r.url()).pathname === '/ui/api/gateway');
    seen.release(late);
    await answered;
    await page.evaluate(() => new Promise((done) => setTimeout(done, 100)));
    await expect(chip(page)).toHaveCount(1);
    await expect(chip(page)).toHaveText('staging');
    await expect(chip(page)).toHaveAttribute('data-mark', 'refreshed');
  });
}

test('E16 the field cleans like the gateway and holds a long name back instead of cutting it', async ({ page }) => {
  const seen = await open(page);
  await typeName(page, 'x'.repeat(200));
  await expect(field(page)).toHaveValue('x'.repeat(200));
  await expect(review(page)).toBeDisabled();
  await expect(card(page)).toContainText(CAP_LINE);
  expect(seen.sent).toEqual([]);
  // 128 characters outside the BMP are 256 UTF-16 units, and allowed.
  const rockets = '\u{1F680}'.repeat(128);
  await reviewName(page, rockets);
  expect(previews(seen).at(-1).body.fields[0].value).toEqual({ set: rockets });
  await flowHost(page).getByRole('button', { name: 'Back' }).click();
  await reviewName(page, 'blue​green᠎\t');
  expect(previews(seen).at(-1).body.fields[0].value).toEqual({ set: 'bluegreen' });
  await flowHost(page).getByRole('button', { name: 'Back' }).click();
  await reviewName(page, '​⁠ ');
  expect(previews(seen).at(-1).body.fields[0].value).toEqual({ remove: true });
});

test('E16b every hidden range in the shared table is dropped at both of its ends', async ({ page }) => {
  const seen = await open(page);
  for (const [first, last] of HIDDEN) {
    const name = `a${String.fromCodePoint(first)}${String.fromCodePoint(last)}z`;
    await reviewName(page, name);
    expect(previews(seen).at(-1).body.fields[0].value, `U+${first.toString(16)}..U+${last.toString(16)}`).toEqual({ set: 'az' });
    await flowHost(page).getByRole('button', { name: 'Back' }).click();
  }
});

test('E17 a failed read of the name fails the General card alone; the unused entries still draw', async ({ page }) => {
  await open(page, { initial: 503, entries: [{ name: 'old-token', store: 'files', written_at: null }] });
  await expect(card(page)).toContainText(READ_FAILED);
  await expect(field(page)).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Delete old-token' })).toBeVisible();
});

test('E18 a name the page cannot show whole is read-only, so a cut copy is never saved', async ({ page }) => {
  // gateway.yaml holds 200 characters; the route shows the first 128 and says the copy is not exact.
  const seen = await open(page, { initial: env('n'.repeat(128), 'config', false) });
  await expect(field(page)).toHaveValue('n'.repeat(128));
  await expect(field(page)).not.toBeEditable();
  await expect(card(page)).toContainText(LOCKED_LINE);
  await expect(review(page)).toBeDisabled();
  await field(page).focus();
  await page.keyboard.type('x');
  await page.keyboard.press('Backspace');
  await page.keyboard.press('Enter');
  await expect(field(page)).toHaveValue('n'.repeat(128));
  expect(seen.sent, 'no preview and no save of the cut name').toEqual([]);
});

test('E19a after an admin save refreshed the chip, a non-admin sign-in shows no chip', async ({ page }) => {
  await open(page, { after: [env('staging')] });
  await reviewName(page, 'staging');
  await saveAndConfirm(page);
  await expect(chip(page)).toHaveText('staging');
  const MEMBER = 'mcpg_member_key_9589';
  await page.route('**/ui/api/status', (r) => {
    const member = (r.request().headers().authorization ?? '') === `Bearer ${MEMBER}`;
    return r.fulfill({ json: { version: '4.0.0', auth: { enabled: true, signed_in: member, admin: false } } });
  });
  await page.route('**/dashboard/logout', (r) => r.fulfill({ status: 204, body: '' }));
  await page.locator('.top .signout').click();
  await expect(page.locator('#signin')).toBeVisible();
  await page.locator('#signin-key').fill(MEMBER);
  await page.keyboard.press('Enter');
  await expect(page.locator('.top .who')).toHaveText('Signed in');
  await expect(chip(page)).toHaveCount(0);
});

test('E19b a refresh while a non-admin is signed in draws no chip', async ({ page }) => {
  await withFixturePages(page, { probes: true });
  await page.route('**/ui/api/status', (r) =>
    r.fulfill({ json: { version: '4.0.0', auth: { enabled: true, signed_in: true, admin: false } } }));
  await page.goto('/ui/gateway/status');
  await shellReady(page);
  await expect(page.locator('.top .who')).toHaveText('Signed in');
  expect(await page.evaluate(() => typeof window.gatewayRefreshEnvironment)).toBe('function');
  await page.evaluate(() => window.gatewayRefreshEnvironment({ name: 'x', source: 'config', exact: true }));
  await page.evaluate(() => new Promise((done) => setTimeout(done, 100)));
  await expect(chip(page)).toHaveCount(0);
});
