// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
// The import panel, drawn above the add card when no server is chosen:
// finds from other clients' config files come in switched off, and each one is
// switched on by itself through the shell's confirm. Rows are named by the
// spec's ids. Every sentence is read from the panel's module (W, R), so these
// rows hold no copy of the wording.
import { test, expect, blockingViolations, WIDTHS } from './base.mjs';
import { shellReady, recordAnnouncements, announced } from './shell.mjs';
import { entry, fullView, fakeServerGateway, gate, replyWith } from './server-page.mjs';
import { readdirSync } from 'node:fs';
import { fileURLToPath, pathToFileURL } from 'node:url';

const SHELL_DIR = fileURLToPath(new URL('../../src/gateway/ui/shell/', import.meta.url));
const MODULE = readdirSync(SHELL_DIR).find((f) => /^server-import\.[0-9a-f]{12}\.js$/.test(f));
const { WORDS: W, REFUSALS: R } = await import(pathToFileURL(`${SHELL_DIR}${MODULE}`).href);

const panel = (page) => page.getByRole('region', { name: W.title });
const row = (page, name) => panel(page).getByRole('listitem', { name, exact: true });
const tick = (page, name) => row(page, name).getByRole('checkbox', { name, exact: true });
const bringIn = (page) => panel(page).getByRole('button', { name: /^Bring in \d+ servers?$/ });
const switchOn = (page, name) => row(page, name).getByRole('button', { name: W.switchOn });

/** A find as the discovery read lists it: ListedFind's members plus managed, adoptable and refusals. */
const find = (name, over = {}) => ({
  find_id: `id-${name}`, name, source: 'ClaudeDesktop', config_file: 'claude_desktop_config.json',
  transport: 'stdio', command: `npx -y ${name}-mcp`, url: null, env: {}, headers: {},
  refusals: [], managed: false, adoptable: true, ...over,
});
const refusedFind = (name, refusals, over = {}) => find(name, { refusals, adoptable: false, ...over });
const takenFind = (name) => find(name, { managed: true, adoptable: false, refusals: [{ reason: 'managed', field: 'name' }] });
const listing = (servers, over = {}) => ({ revision: 'r1', stale: false, servers, unreadable_files: [], radar: [], ...over });
const adopted = (name, revision) => ({ code: 201, body: { status: 'adopted', name, enabled: false, revision, args_copied_verbatim: true } });

/** Open the list-level Settings tab with every route the panel calls faked; counts list reads, adopts and previews. */
async function openImport(page, { discovery, adopt = () => ({ code: 404, body: {} }), keys, backend, clock = false } = {}) {
  if (clock) await page.clock.install();
  const seen = await fakeServerGateway(page, { status: fullView(entry('existing', 'running')), keys, backend });
  Object.assign(seen, { lists: 0, adopts: [], previews: 0 });
  await page.route('**/ui/api/discovery', (route) => { seen.lists += 1; return replyWith(route, discovery(seen.lists)); });
  await page.route('**/ui/api/discovery/adopt', (route) => {
    seen.adopts.push(route.request().postDataJSON());
    return replyWith(route, adopt(seen.adopts.at(-1), seen.adopts.length));
  });
  await page.route('**/ui/api/previews', (route) => { seen.previews += 1; return route.fulfill({ status: 404, json: {} }); });
  await page.goto('/ui/servers/settings');
  await shellReady(page);
  return seen;
}

const MIXED = [
  find('alpha', { env: { GITHUB_TOKEN: 'literal', LOG_LEVEL: 'env' } }),
  find('beta'),
  find('gamma', { source: 'Cursor', config_file: 'mcp.json', transport: 'http', command: null, url: 'https://gamma.lan/mcp' }),
  refusedFind('delta', [{ reason: 'literal_default', field: 'env.API_KEY' }, { reason: 'credential_in_url', field: 'url' }], { source: 'Cursor', config_file: 'mcp.json' }),
  takenFind('existing'),
];

test.describe('I1 what can and cannot be brought in is listed', () => {
  test('groups, ticked boxes, refusals in words, no managed row, the unreadable file, the line under the list', async ({ page }) => {
    await openImport(page, { discovery: () => listing(MIXED, { unreadable_files: [{ source: 'Zed', file: 'settings.json' }] }) });
    await expect(panel(page).getByText(W.group('ClaudeDesktop', 'claude_desktop_config.json', 2))).toBeVisible();
    await expect(panel(page).getByText(W.group('Cursor', 'mcp.json', 2))).toBeVisible();
    for (const name of ['alpha', 'beta', 'gamma']) await expect(tick(page, name)).toBeChecked();
    await expect(row(page, 'delta').getByRole('checkbox')).toHaveCount(0);
    for (const text of [R.literal_default, 'env.API_KEY', R.credential_in_url]) await expect(row(page, 'delta')).toContainText(text);
    await expect(row(page, 'existing')).toHaveCount(0);
    await expect(panel(page)).toContainText(W.unreadable('settings.json', 'Zed'));
    await expect(panel(page)).toContainText(W.underList);
    await expect(row(page, 'alpha')).toContainText(W.values(['GITHUB_TOKEN', 'LOG_LEVEL']));
    await expect(row(page, 'gamma')).toContainText('https://gamma.lan/mcp');
    await expect(panel(page)).not.toContainText('literal_default');
  });

  test('a stale list adds the muted line', async ({ page }) => {
    await openImport(page, { discovery: () => listing([find('alpha')], { stale: true }) });
    await expect(panel(page)).toContainText(W.stale);
  });

  test('markup in a name, a command and a value name stays text', async ({ page }) => {
    await openImport(page, { discovery: () => listing([find('<b>x</b>', { command: '<i>run</i>', env: { '<u>K</u>': 'literal' } })]) });
    for (const text of ['<b>x</b>', '<i>run</i>', '<u>K</u>']) await expect(panel(page)).toContainText(text);
    await expect(panel(page).locator('b, i, u')).toHaveCount(0);
  });

  test('nothing unmanaged and nothing unreadable: no panel, the add card stays', async ({ page }) => {
    await openImport(page, { discovery: () => listing([takenFind('existing')]) });
    await expect(page.getByRole('region', { name: 'Add a server' })).toBeVisible();
    await expect(panel(page)).toHaveCount(0);
  });

  test('only an unreadable file: the panel with that line and no button', async ({ page }) => {
    await openImport(page, { discovery: () => listing([], { unreadable_files: [{ source: 'Zed', file: 'settings.json' }] }) });
    await expect(panel(page)).toContainText(W.unreadable('settings.json', 'Zed'));
    await expect(bringIn(page)).toHaveCount(0);
  });

  test('only refused finds: no button and no select line', async ({ page }) => {
    await openImport(page, { discovery: () => listing([refusedFind('delta', [{ reason: 'invalid_name', field: 'name' }])]) });
    await expect(bringIn(page)).toHaveCount(0);
    await expect(panel(page)).not.toContainText(W.noneTicked);
  });
});

test.describe('I2 the run adopts one at a time and chains the revision (UI4.2)', () => {
  test('two adopts in list order, the second with the first 201\'s revision, one list read after', async ({ page }) => {
    await recordAnnouncements(page);
    const held = gate();
    const seen = await openImport(page, {
      discovery: () => listing(MIXED),
      adopt: (b, n) => (n === 1 ? { ...adopted('alpha', 'r2'), hold: held.shut } : adopted('gamma', 'r3')),
    });
    await tick(page, 'beta').uncheck();
    await bringIn(page).click();
    await expect.poll(() => seen.adopts.length).toBe(1);
    await expect(row(page, 'alpha')).toContainText(W.bringing('alpha'));
    await expect(row(page, 'gamma')).toContainText(W.waiting);
    await expect(bringIn(page)).toBeDisabled();
    await expect(tick(page, 'beta')).toBeDisabled();
    expect(seen.lists).toBe(1);
    held.open();
    await expect(panel(page)).toContainText(W.summary(2));
    expect(seen.adopts).toEqual([{ find_id: 'id-alpha', revision: 'r1' }, { find_id: 'id-gamma', revision: 'r2' }]);
    expect(seen.lists).toBe(2);
    for (const name of ['alpha', 'gamma']) {
      await expect(row(page, name)).toContainText(W.broughtIn);
      await expect(switchOn(page, name)).toBeVisible();
    }
    expect((await announced(page)).filter((t) => /bring|brought/i.test(t))).toHaveLength(2);
  });

  test('every box unticked: the button is disabled with its line', async ({ page }) => {
    await openImport(page, { discovery: () => listing(MIXED) });
    for (const name of ['alpha', 'beta', 'gamma']) await tick(page, name).uncheck();
    await expect(bringIn(page)).toBeDisabled();
    await expect(panel(page)).toContainText(W.noneTicked);
  });
});

const rest = (page) => panel(page).getByRole('button', { name: /^Bring in the rest \(\d+\)$/ });
const THREE = [find('alpha'), find('beta'), find('gamma')];

test.describe('I3 a partial result marks each failed server and offers the rest (UI4.10)', () => {
  test('the second refused for size, the third changed in its file; the rest re-sends only those two', async ({ page }) => {
    const seen = await openImport(page, {
      discovery: (n) => listing(THREE, { revision: n === 1 ? 'r1' : 'r5' }),
      adopt: (b, n) => {
        if (n === 1) return adopted('alpha', 'r2');
        if (n === 2) return { code: 422, body: { error: 'not_adoptable', refusals: [{ reason: 'value_too_large', field: 'env.BLOB' }] } };
        if (n === 3) return { code: 409, body: { error: 'find_changed' } };
        return adopted(b.find_id.slice(3), `r${n + 4}`);
      },
    });
    await bringIn(page).click();
    await expect(rest(page)).toHaveAccessibleName(W.rest(2));
    await expect(row(page, 'alpha')).toContainText(W.broughtIn);
    await expect(switchOn(page, 'alpha')).toBeVisible();
    await expect(row(page, 'beta')).toContainText(R.value_too_large);
    await expect(row(page, 'beta')).toContainText('env.BLOB');
    await expect(row(page, 'gamma')).toContainText(W.findChanged);
    await rest(page).click();
    await expect.poll(() => seen.adopts.length).toBe(5);
    expect(seen.adopts.slice(3)).toEqual([{ find_id: 'id-beta', revision: 'r5' }, { find_id: 'id-gamma', revision: 'r8' }]);
    await expect(rest(page)).toHaveCount(0);
    for (const name of ['alpha', 'beta', 'gamma']) await expect(row(page, name)).toContainText(W.broughtIn);
  });

  test('I3b a restart_pending answer: its sentence as text, the run goes on, the row stays in the rest', async ({ page }) => {
    const waiting = { code: 409, body: { error: 'restart_pending', message: 'A first key waits for a <b>restart</b>.', waiting_keys: ['ops'] } };
    const seen = await openImport(page, {
      discovery: () => listing(THREE),
      adopt: (b, n) => (n === 2 ? waiting : adopted(b.find_id.slice(3), `r${n + 1}`)),
    });
    await bringIn(page).click();
    await expect(rest(page)).toHaveAccessibleName(W.rest(1));
    expect(seen.adopts).toHaveLength(3);
    await expect(row(page, 'beta')).toContainText('A first key waits for a <b>restart</b>.');
    await expect(panel(page).locator('b')).toHaveCount(0);
    await expect(panel(page)).not.toContainText('restart_pending');
  });
});

test.describe('I4 a stale answer is tried once more with the revision it names', () => {
  const stale = (current) => ({ code: 409, body: { error: 'stale', current } });

  test('stale then 201: two requests for that find, the second with the named revision', async ({ page }) => {
    const seen = await openImport(page, {
      discovery: () => listing([find('alpha')]),
      adopt: (b, n) => (n === 1 ? stale('r9') : adopted('alpha', 'r10')),
    });
    await bringIn(page).click();
    await expect(row(page, 'alpha')).toContainText(W.broughtIn);
    expect(seen.adopts).toEqual([{ find_id: 'id-alpha', revision: 'r1' }, { find_id: 'id-alpha', revision: 'r9' }]);
  });

  test('stale twice: its sentence, no code on the page, and the next find goes with the last current', async ({ page }) => {
    const seen = await openImport(page, {
      discovery: () => listing([find('alpha'), find('beta')]),
      adopt: (b, n) => (n === 1 ? stale('r9') : n === 2 ? stale('r11') : adopted('beta', 'r12')),
    });
    await bringIn(page).click();
    await expect(row(page, 'alpha')).toContainText(W.staleTwice);
    await expect(row(page, 'beta')).toContainText(W.broughtIn);
    expect(seen.adopts[2]).toEqual({ find_id: 'id-beta', revision: 'r11' });
    await expect(panel(page)).not.toContainText('stale');
  });
});

test.describe('I5 only a 201 means brought in', () => {
  test('an adopt past the page\'s limit, then listed as managed: the exists-now line, no switch-on, not counted', async ({ page }) => {
    const seen = await openImport(page, {
      clock: true,
      discovery: (n) => listing(n === 1 ? [find('alpha'), find('beta')] : [takenFind('alpha'), find('beta')]),
      adopt: (b, n) => (n === 1 ? { code: 201, body: {}, hold: new Promise(() => {}) } : adopted('beta', 'r2')),
    });
    await bringIn(page).click();
    await expect.poll(() => seen.adopts.length).toBe(1);
    await page.clock.runFor(45_500);
    await expect(panel(page)).toContainText(W.summary(1));
    await expect(row(page, 'alpha')).toContainText(W.existsNow);
    await expect(row(page, 'alpha').getByRole('link')).toHaveAttribute('href', '/ui/servers/alpha/status');
    await expect(switchOn(page, 'alpha')).toHaveCount(0);
    await expect(rest(page)).toHaveCount(0);
  });

  test('control: the closing read still lists it unmanaged, so it is failed and in the rest', async ({ page }) => {
    const seen = await openImport(page, {
      clock: true,
      discovery: () => listing([find('alpha')]),
      adopt: () => ({ code: 201, body: {}, hold: new Promise(() => {}) }),
    });
    await bringIn(page).click();
    await expect.poll(() => seen.adopts.length).toBe(1);
    await page.clock.runFor(45_500);
    await expect(row(page, 'alpha')).toContainText(W.noConfirm);
    await expect(rest(page)).toHaveAccessibleName(W.rest(1));
  });

  test('I5b the closing read fails: answers kept, its line shown, the rest sends the last 201\'s revision', async ({ page }) => {
    const seen = await openImport(page, {
      discovery: (n) => (n === 1 ? listing([find('alpha'), find('beta')]) : { code: 503, body: { error: 'The scan timed out.' } }),
      adopt: (b, n) => (n === 1 ? adopted('alpha', 'r2') : n === 2 ? { code: 500, body: { error: 'x' } } : adopted('beta', 'r3')),
    });
    await bringIn(page).click();
    await expect(panel(page)).toContainText(W.reReadFailed);
    await expect(row(page, 'alpha')).toContainText(W.broughtIn);
    await rest(page).click();
    await expect.poll(() => seen.adopts.length).toBe(3);
    expect(seen.adopts[2]).toEqual({ find_id: 'id-beta', revision: 'r2' });
  });

  test('I5c a failed find the closing read no longer lists: gone from its file, and no rest when it was the only failure', async ({ page }) => {
    await openImport(page, {
      discovery: (n) => listing(n === 1 ? [find('alpha'), find('beta')] : [takenFind('alpha')]),
      adopt: (b, n) => (n === 1 ? adopted('alpha', 'r2') : { code: 409, body: { error: 'find_changed' } }),
    });
    await bringIn(page).click();
    await expect(row(page, 'beta')).toContainText(W.goneFromFile);
    await expect(rest(page)).toHaveCount(0);
  });
});

/** A key as GET /ui/api/keys lists it; only `name` and `backends` matter to the panel. */
const key = (name, backends) => ({ name, backends, role: 'user', addressable: true });
const brought = (name, over = {}) => ({ discovery: () => listing([find(name, over)]), adopt: () => adopted(name, 'r2') });

/** Bring `name` in, then open its switch-on confirm. */
async function toConfirm(page, opts) {
  const seen = await openImport(page, opts);
  await bringIn(page).click();
  await switchOn(page, opts.name ?? 'alpha').click();
  await expect(dialog(page)).toBeVisible();
  return seen;
}
const dialog = (page) => page.locator('dialog.confirm');
const confirmButton = (page, name) => dialog(page).getByRole('button', { name: `${W.verb} ${name}` });
const patches = (seen) => seen.backend.filter((r) => r.method === 'PATCH');

test.describe('I6 switching on is one server, one confirm, one request', () => {
  test('a command server: runs here; every tool; the matching keys; the Activity line; Cancel sends nothing', async ({ page }) => {
    const keys = { code: 200, body: { keys: [key('all', ['*']), key('mine', ['alpha']), key('other', ['beta'])] } };
    const seen = await toConfirm(page, { ...brought('alpha'), keys });
    await expect(dialog(page)).toContainText(W.runsHere('alpha'));
    await expect(dialog(page)).not.toContainText(W.runsThere('alpha', ''));
    await expect(dialog(page)).toContainText(W.everyTool);
    await expect(dialog(page)).toContainText(W.reachedBy(['all', 'mine'], 0));
    await expect(dialog(page)).toContainText(W.activity);
    await dialog(page).getByRole('button', { name: 'Cancel alpha' }).click();
    await expect(dialog(page)).toHaveCount(0);
    expect(patches(seen)).toEqual([]);
    await expect(switchOn(page, 'alpha')).toBeEnabled();
  });

  test('a URL server: reached there, not run here', async ({ page }) => {
    await toConfirm(page, brought('alpha', { transport: 'http', command: null, url: 'https://alpha.lan/mcp' }));
    await expect(dialog(page)).toContainText(W.runsThere('alpha', 'https://alpha.lan/mcp'));
    await expect(dialog(page)).not.toContainText(W.runsHere('alpha'));
  });

  test('five matching keys: three named and the rest counted; none: the no-key line', async ({ page }) => {
    const five = ['k1', 'k2', 'k3', 'k4', 'k5'].map((n) => key(n, ['alpha']));
    await toConfirm(page, { ...brought('alpha'), keys: { code: 200, body: { keys: five } } });
    await expect(dialog(page)).toContainText(W.reachedBy(['k1', 'k2', 'k3'], 2));
  });

  test('no matching key: the no-key line', async ({ page }) => {
    await toConfirm(page, { ...brought('alpha'), keys: { code: 200, body: { keys: [key('other', ['beta'])] } } });
    await expect(dialog(page)).toContainText(W.noKey);
  });

  for (const [label, keys] of [['failing', { code: 503, body: { error: 'busy' } }], ['held past 15 s', { code: 200, body: { keys: [] }, hold: new Promise(() => {}) }]]) {
    test(`the keys read ${label}: the could-not-read line, and switching on still works`, async ({ page }) => {
      const seen = await openImport(page, { ...brought('alpha'), keys, clock: true, backend: () => ({ code: 200, body: { status: 'updated', name: 'alpha', reload: { changes: 1, restart_required: false }, secrets_stored: 0 } }) });
      await bringIn(page).click();
      await switchOn(page, 'alpha').click();
      await page.clock.runFor(15_500);
      await expect(dialog(page)).toContainText(W.keysUnread);
      await confirmButton(page, 'alpha').click();
      await expect(row(page, 'alpha')).toContainText(W.on);
      expect(patches(seen)).toHaveLength(1);
    });
  }

  test('confirming sends exactly one PATCH {enabled: true} to that server; 200 reads switched on', async ({ page }) => {
    const seen = await toConfirm(page, { ...brought('alpha'), backend: () => ({ code: 200, body: { status: 'updated', name: 'alpha', reload: { changes: 1, restart_required: false }, secrets_stored: 0 } }) });
    await confirmButton(page, 'alpha').click();
    await expect(row(page, 'alpha')).toContainText(W.on);
    expect(patches(seen)).toEqual([{ method: 'PATCH', path: '/ui/api/backends/alpha', body: { enabled: true } }]);
    await expect(switchOn(page, 'alpha')).toHaveCount(0);
  });

  test('200 with restart_required: the after-restart sentence', async ({ page }) => {
    await toConfirm(page, { ...brought('alpha'), backend: () => ({ code: 200, body: { status: 'updated', name: 'alpha', reload: { changes: 1, restart_required: true }, secrets_stored: 0 } }) });
    await confirmButton(page, 'alpha').click();
    await expect(row(page, 'alpha')).toContainText(W.onAfterRestart);
  });

  const refusals = [
    ['404', { code: 404, body: { error: 'No such server.' } }, W.gone.reason, W.gone.next],
    ['409 with a sentence', { code: 409, body: { error: 'restart_pending', message: 'A key <i>waits</i>.', waiting_keys: [] } }, 'A key <i>waits</i>.', W.refusedNext],
    ['409 whose body cannot be read', { code: 409, raw: '<html>' }, W.refusedReason, W.refusedNext],
    ['403', { code: 403, body: {} }, W.forbiddenReason, W.forbiddenNext],
  ];
  for (const [label, answer, reason, next] of refusals) {
    test(`a ${label} is the dialog's refusal, with the screen's reason and next step; the row keeps its button`, async ({ page }) => {
      await toConfirm(page, { ...brought('alpha'), backend: () => answer });
      await confirmButton(page, 'alpha').click();
      await expect(dialog(page)).toContainText(reason);
      await expect(dialog(page)).toContainText(next);
      await expect(dialog(page).locator('i')).toHaveCount(0);
      await dialog(page).getByRole('button', { name: 'Cancel alpha' }).click();
      await expect(switchOn(page, 'alpha')).toBeVisible();
    });
  }
});

const UNCONFIRMED = 'The gateway did not confirm the outcome.';

test.describe('I6b, I6c an unconfirmed switch-on: the shell\'s dialog, then the row points to the server\'s page', () => {
  const cases = [
    ['a 500', { code: 500, body: { error: 'the backend change was not written' } }],
    ['a 503 (no replay: safe on this action, I6c)', { code: 503, body: { error: 'busy' } }],
    ['a 200 whose body cannot be read', { code: 200, raw: 'not json' }],
  ];
  for (const [label, answer] of cases) {
    test(`${label}: the shell's unconfirmed words; after close the row has no button, its line and the Status link`, async ({ page }) => {
      const seen = await openImport(page, { discovery: () => listing([find('alpha'), find('beta')]), adopt: (b, n) => adopted(b.find_id.slice(3), `r${n + 1}`), backend: () => answer });
      await bringIn(page).click();
      await switchOn(page, 'alpha').click();
      await confirmButton(page, 'alpha').click();
      await expect(dialog(page)).toContainText(UNCONFIRMED);
      await expect(dialog(page)).not.toContainText('The gateway is busy');
      await page.keyboard.press('Escape');
      await expect(dialog(page)).toHaveCount(0);
      await expect(switchOn(page, 'alpha')).toHaveCount(0);
      await expect(row(page, 'alpha')).toContainText(W.notConfirmed('alpha'));
      await expect(row(page, 'alpha').getByRole('link')).toHaveAttribute('href', '/ui/servers/alpha/status');
      await expect(switchOn(page, 'beta')).toBeVisible();
      expect(patches(seen)).toHaveLength(1);
    });
  }

  test('a PATCH held past 25 s, and one that answers 200 after it: unconfirmed, never switched on', async ({ page }) => {
    const late = gate();
    await openImport(page, { ...brought('alpha'), clock: true, backend: () => ({ code: 200, body: { status: 'updated', name: 'alpha', reload: { changes: 1, restart_required: false }, secrets_stored: 0 }, hold: late.shut }) });
    await bringIn(page).click();
    await switchOn(page, 'alpha').click();
    await confirmButton(page, 'alpha').click();
    await page.clock.runFor(25_500);
    await expect(dialog(page)).toContainText(UNCONFIRMED);
    late.open();
    await page.keyboard.press('Escape');
    await expect(row(page, 'alpha')).toContainText(W.notConfirmed('alpha'));
    await expect(row(page, 'alpha')).not.toContainText(W.on);
  });
});

test.describe('I7 discovery unavailable', () => {
  test('a 503: its sentence; the add card still draws', async ({ page }) => {
    await openImport(page, { discovery: () => ({ code: 503, body: { error: 'Discovery is not attached.' } }) });
    await expect(page.getByText('Discovery is not attached.')).toBeVisible();
    await expect(page.getByRole('region', { name: 'Add a server' })).toBeVisible();
  });

  test('held past 25 s: the panel\'s own sentence', async ({ page }) => {
    await openImport(page, { clock: true, discovery: () => ({ code: 200, body: {}, hold: new Promise(() => {}) }) });
    await page.clock.runFor(25_500);
    await expect(page.getByText(W.listFailed)).toBeVisible();
    await expect(page.getByRole('region', { name: 'Add a server' })).toBeVisible();
  });
});

test.describe('I8 the panel never starts a found server', () => {
  test('the line under the list, and no preview request from a whole run', async ({ page }) => {
    const seen = await openImport(page, { discovery: () => listing(THREE), adopt: (b, n) => adopted(b.find_id.slice(3), `r${n + 1}`) });
    await expect(panel(page)).toContainText(W.underList);
    await bringIn(page).click();
    await expect(panel(page)).toContainText(W.summary(3));
    expect(seen.previews).toBe(0);
  });
});

test.describe('I9 a name taken during the run', () => {
  test('two finds named alike: the first brought in, the second exists-now after the closing read, one switch-on', async ({ page }) => {
    const twins = [find('alpha'), find('alpha', { find_id: 'id-alpha-2', source: 'Cursor', config_file: 'mcp.json' })];
    await openImport(page, {
      discovery: (n) => listing(n === 1 ? twins : twins.map(() => takenFind('alpha'))),
      adopt: (b, n) => (n === 1 ? adopted('alpha', 'r2') : { code: 409, body: { error: 'not_adoptable', refusals: [{ reason: 'managed', field: 'name' }] } }),
    });
    await bringIn(page).click();
    await expect(panel(page)).toContainText(W.summary(1));
    await expect(panel(page)).toContainText(W.existsNow);
    await expect(panel(page).getByRole('button', { name: W.switchOn })).toHaveCount(1);
    await expect(rest(page)).toHaveCount(0);
  });
});

test.describe('I10 controls are held and the session is checked', () => {
  test('a second press during a run sends nothing more', async ({ page }) => {
    const held = gate();
    const seen = await openImport(page, { discovery: () => listing([find('alpha')]), adopt: () => ({ ...adopted('alpha', 'r2'), hold: held.shut }) });
    await bringIn(page).click();
    await expect.poll(() => seen.adopts.length).toBe(1);
    await bringIn(page).click({ force: true });
    held.open();
    await expect(row(page, 'alpha')).toContainText(W.broughtIn);
    expect(seen.adopts).toHaveLength(1);
  });

  test('a 401 on an adopt: the shell\'s sign-in takes over and no later adopt is sent', async ({ page }) => {
    const seen = await openImport(page, { discovery: () => listing(THREE), adopt: (b, n) => (n === 1 ? { code: 401, body: {} } : adopted('beta', 'r2')) });
    await bringIn(page).click();
    await expect(page.locator('#signin')).toBeVisible();
    await page.waitForTimeout(400);
    expect(seen.adopts).toHaveLength(1);
  });

  test('a 401 on the first list read: sign-in, and no panel drawn behind it', async ({ page }) => {
    await openImport(page, { discovery: () => ({ code: 401, body: {} }) });
    await expect(page.locator('#signin')).toBeVisible();
    await expect(panel(page)).toHaveCount(0);
  });
});

test.describe('I11 every refusal reason reads as a sentence, never a code', () => {
  for (const [reason, sentence] of Object.entries(R)) {
    test(`${reason}`, async ({ page }) => {
      await openImport(page, { discovery: () => listing([refusedFind('one', [{ reason, field: 'f' }])]) });
      await expect(row(page, 'one')).toContainText(sentence);
      await expect(panel(page)).not.toContainText(reason);
    });
  }
  test('a reason the table lacks: the fallback', async ({ page }) => {
    const { OTHER_REFUSAL } = await import(pathToFileURL(`${SHELL_DIR}${MODULE}`).href);
    await openImport(page, { discovery: () => listing([refusedFind('one', [{ reason: 'brand_new_reason', field: 'f' }])]) });
    await expect(row(page, 'one')).toContainText(OTHER_REFUSAL);
    await expect(panel(page)).not.toContainText('brand_new_reason');
  });
});

test.describe('A1 A2 accessibility and keyboard', () => {
  for (const width of WIDTHS) {
    test(`axe at ${width}: listed, partial, and with the confirm open`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 });
      await openImport(page, {
        discovery: () => listing(MIXED),
        adopt: (b, n) => (n === 2 ? { code: 409, body: { error: 'find_changed' } } : adopted(b.find_id.slice(3), `r${n + 1}`)),
      });
      expect(await blockingViolations(page, '#content')).toEqual([]);
      await bringIn(page).click();
      await expect(rest(page)).toBeVisible();
      expect(await blockingViolations(page, '#content')).toEqual([]);
      await switchOn(page, 'alpha').click();
      await expect(dialog(page)).toBeVisible();
      expect(await blockingViolations(page, 'dialog.confirm')).toEqual([]);
    });
  }

  test('keyboard only: tick, run, the rest and a switch-on with Tab, Space and Enter', async ({ page }) => {
    const seen = await openImport(page, {
      discovery: () => listing([find('alpha'), find('beta')]),
      adopt: (b, n) => (n === 2 ? { code: 500, body: { error: 'x' } } : adopted(b.find_id.slice(3), `r${n + 1}`)),
      backend: () => ({ code: 200, body: { status: 'updated', name: 'alpha', reload: { changes: 1, restart_required: false }, secrets_stored: 0 } }),
    });
    await tick(page, 'alpha').focus();
    await page.keyboard.press('Space');
    await page.keyboard.press('Space');
    await bringIn(page).focus();
    await page.keyboard.press('Enter');
    await rest(page).focus();
    await page.keyboard.press('Enter');
    await expect.poll(() => seen.adopts.length).toBe(3);
    await switchOn(page, 'alpha').focus();
    await page.keyboard.press('Enter');
    await confirmButton(page, 'alpha').focus();
    await page.keyboard.press('Enter');
    await expect(row(page, 'alpha')).toContainText(W.on);
  });
});
