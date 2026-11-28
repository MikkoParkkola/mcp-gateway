// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
// The Activity list screen harness the list rows and the integrity rows share.
import { expect } from './base.mjs';
import { shellReady, heldStream, frame, aborted } from './shell.mjs';

export const AT = Date.parse('2026-11-15T12:00:00Z');
export const HELLO = frame('hello', { kinds: ['status', 'reload', 'activity', 'config'], head: 'b1.s1.r1' });
export const CONTROL = 'Newer activity · show';
export const LOAD_MORE = 'Load more';

/** A call row as the list answers it. Every row of a page has its own tool, so its text is its own. */
export function callRow(tool, extra = {}) {
  return {
    id: `id-${tool}`,
    kind: 'call',
    timestamp: '2026-11-15T08:00:00Z',
    outcome: 'ok',
    who: { credential_kind: 'api_key', account: 'ops' },
    server: 'docs',
    tool,
    ...extra,
  };
}
/** `n` rows for page `p` of a query tagged `q`. */
export const rowsOf = (q, p, n = 2) => Array.from({ length: n }, (_, i) => callRow(`${q}.p${p}.r${i}`));
/** The text a row link shows for a row (the page runs in UTC). */
export const textOf = (row) => `08:00:00 ops ${row.tool} ok`;
let frameId = 1;
export const activityFrame = (row) => frame('activity', row, `b1.s1.r${(frameId += 1)}`);
/** A live-stream reset frame; its data names the log that was reset, or nothing. */
export const resetFrame = (kind) => frame('reset', kind === undefined ? {} : { kind }, `b1.s1.r${(frameId += 1)}`);

/**
 * The Activity screen with every list request held until the row answers it.
 * `sent` lists the requests in order; `failed` maps a request URL to the error
 * Chromium raised when the page aborted it.
 */
export class Screen {
  constructor(page) {
    this.page = page;
    this.sent = [];
    this.failed = new Map();
  }

  async install() {
    const { page } = this;
    await page.clock.install({ time: AT - 60_000 });
    await page.clock.pauseAt(AT);
    await page.route('**/ui/api/status', (route) => route.fulfill({ json: { auth: { enabled: true, signed_in: true, admin: true } } }));
    await page.route((url) => url.pathname === '/ui/api/activity', (route) => new Promise((done) => {
      const href = route.request().url();
      const settleWith = async (reply) => {
        // A request the page aborted takes no answer; that is what the rows check.
        await route.fulfill(reply).catch(() => {});
        done();
      };
      this.sent.push({
        href,
        params: Object.fromEntries(new URL(href).searchParams),
        answer: (body) => settleWith({ json: body }),
        fail: (status = 500) => settleWith({ status, json: {} }),
      });
    }));
    page.on('requestfailed', (req) => {
      if (new URL(req.url()).pathname === '/ui/api/activity') this.failed.set(req.url(), req.failure()?.errorText ?? null);
    });
    // Every node written into the announcer, in order.
    await page.addInitScript(() => {
      window.__said = [];
      addEventListener('DOMContentLoaded', () => {
        const live = document.getElementById('announcer');
        if (live) new MutationObserver((changes) => {
          for (const c of changes) for (const n of c.addedNodes) window.__said.push((n.textContent ?? '').trim());
        }).observe(live, { childList: true, subtree: true, characterData: true });
      });
    });
  }

  /** Open the screen, then connect the held stream and say hello. */
  async open(stream, path = '/ui/activity/status') {
    await this.page.goto(path);
    await shellReady(this.page);
    await expect.poll(stream.connects, { message: 'the stream connects once' }).toBe(1);
    await stream.send(HELLO);
  }

  /** The `i`-th list request (from 0), once it has been sent. */
  async request(i, what) {
    await expect.poll(() => this.sent.length, { message: `${what}: list request #${i + 1} goes out`, timeout: 5_000 }).toBeGreaterThan(i);
    return this.sent[i];
  }

  /** The first list request that fits `pred`, once one has been sent. */
  async requestWhere(pred, what) {
    await expect.poll(() => this.sent.some(pred), { message: `${what}: goes out`, timeout: 5_000 }).toBe(true);
    return this.sent.find(pred);
  }

  /** No list request beyond the first `n` in a 500 ms wait. */
  async quiet(n, what) {
    await this.page.waitForTimeout(500);
    expect(this.sent.length, `${what}: list requests sent`).toBe(n);
  }

  /** The request ended aborted on the wire. */
  async aborted(req, what) {
    await aborted(this.failed, req, what);
  }

  rows() { return this.page.locator('#content .activity-rows a'); }

  async texts() {
    return (await this.rows().allTextContents()).map((t) => t.replace(/\s+/g, ' ').trim());
  }

  /** Bring the end of the list into view, as reading down to it does. */
  async toEnd() {
    await this.rows().last().scrollIntoViewIfNeeded();
  }

  control() { return this.page.getByRole('button', { name: CONTROL, exact: true }); }

  said() { return this.page.evaluate(() => window.__said.length); }

  /** A button of the screen by its exact name. */
  button(name) { return this.page.locator('#content').getByRole('button', { name, exact: true }); }

  /** The one line after the rows that says how to get more. */
  slot() { return this.page.locator('#content .activity-more-error'); }

  emptyState() { return this.page.locator('#content [data-state="empty"]'); }

  /** What the focused element says, spaces folded as texts() folds a row. */
  focusedText() { return this.page.evaluate(() => (document.activeElement?.textContent ?? '').replace(/\s+/g, ' ').trim()); }

  /** Whether focus sits on the slot element itself. */
  focusOnSlot() { return this.page.evaluate(() => document.activeElement?.classList.contains('activity-more-error') ?? false); }

  /** Whether the observer's target after the rows is inside the viewport. */
  endInView() {
    return this.page.evaluate(() => {
      const box = document.querySelector('#content .activity-more').getBoundingClientRect();
      return box.bottom >= 0 && box.top <= innerHeight;
    });
  }

  /** How many times `text` was said: one announcer entry can join several messages. */
  heard(text) { return this.page.evaluate((t) => window.__said.join(' ').split(t).length - 1, text); }
}

/** A Screen and a held stream for this test, installed before the page loads. */
export async function screenFor(page, request, testInfo) {
  const stream = await heldStream(page, request, testInfo);
  const screen = new Screen(page);
  await screen.install();
  return { screen, stream };
}

/** A filter change: an outcome button, which commits at once (the search waits 300 ms). */
export const pickOutcome = (page, name) => page.locator('#content').getByRole('button', { name, exact: true }).click();

/** Clipboard for this page: 'ok' records the text; 'none', 'denied' and 'rejected' each fail one way. */
export async function clipboard(page, mode) {
  await page.addInitScript((m) => {
    window.__copied = [];
    let clip;
    if (m === 'ok') clip = { writeText: async (text) => { window.__copied.push(text); } };
    if (m === 'denied') clip = { writeText: () => Promise.reject(new DOMException('write denied', 'NotAllowedError')) };
    if (m === 'rejected') clip = { writeText: () => Promise.reject(new Error('write failed')) };
    Object.defineProperty(navigator, 'clipboard', { value: clip, configurable: true });
  }, mode);
}
export const copyButton = (page) => page.locator('#content').getByRole('button', { name: /copy as json/i });
