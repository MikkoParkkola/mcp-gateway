// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
// Gateway › Actions, Reload now: the fixtures its rows and the screen-gate entry share. The page's words and the
// mock gateway's words, each reload answer, the outcome lines they draw, and the mocked reload route.
import { signedInAdmin } from './shell.mjs';

const RELOAD = '**/ui/api/reload';

// The page's own words.
const INTRO = 'Changes to gateway.yaml are picked up on their own. If an edit has not taken effect, press Reload now: on a network filesystem, or a Docker bind mount from a Mac, the gateway may not see the file change.';
const NOTHING = 'Nothing changed: gateway.yaml matches what the gateway runs.';
const RELOADED = 'Reloaded.';
const NOT_APPLIED = 'These settings are not applied while a restart would not start.';
const REFUSED_409 = 'Not reloaded. The gateway runs as before.';
const REFUSED = 'Not reloaded.';
const UNCONFIRMED = 'Not confirmed: whether the gateway reloaded is not known. Try again.';

// The gateway's words: the mock's own, never the Rust constants.
const RR = 'server_address_changed';
const RS = 'config changed in fields that only a restart applies';
const SUMMARY = 'mock summary: backends changed';
const PENDING = 'mock summary — NOT YET APPLIED, restart required for: auth.enabled';
const ADDR = 'server address changed (restart required)';
const ADVICE = 'Restart the mock gateway now.';
// Two spaces inside a quoted path: the command must render, and so copy, exactly.
const CMD = "'/opt/mock  gw' serve --config '/srv/mock.yaml'";
const REFUSAL = 'A restart would not start: mock reason. Fix the config file first.';
const WARNED = `${PENDING} — WARNING: a restart would not start: mock reason`;
const H = '<img src=x onerror="window.__pwned=1">';

/** A 200 reload answer with `fields` over a no-restart base. */
const ok = (fields) => ({ status: 200, json: { status: 'ok', restart_required: false, restart_reason: null, ...fields } });
const CLASS2 = ok({ changes: SUMMARY });
const ADVICE_ANSWER = ok({ changes: ADDR, restart_required: true, restart_reason: RR, restart_advice: ADVICE, start_command: CMD });
const WIN_ANSWER = ok({ changes: PENDING, restart_required: true, restart_reason: RS, restart_advice: ADVICE });
const REFUSAL_ANSWER = ok({
  changes: WARNED, restart_required: true, restart_reason: RS, start_refusal: REFUSAL, restart_advice: ADVICE, start_command: CMD,
});
const A409 = { status: 409, json: { error: 'mock gate: the network posture refuses this file' } };
const A500 = { status: 500, json: { error: 'mock internal failure' } };
// A restart is waiting for named settings, with the advice and the start command (the journey's answer).
const PENDING_ANSWER = ok({ changes: PENDING, restart_required: true, restart_reason: RS, restart_advice: ADVICE, start_command: CMD });

// One `lines()` entry: tag, the data-line (or the block's data-kind), tone, glyph, text.
const P = (line, text, more = {}) => ({ tag: 'p', line, tone: null, glyph: null, text, ...more });
const head = (t) => P('head', t);
const changes = (t) => P('changes', t);
const label = (t) => P('label', t);
const sentence = (t) => P('sentence', t);
const waiting = (t) => P('advice', t, { tone: 'waiting', glyph: '↻' });
const command = (t) => ({ tag: 'code', line: 'advice', tone: null, glyph: null, text: t });
const warning = (t) => P('refusal', t, { tone: 'warning', glyph: '⚠' });

const OK_LINES = [head(RELOADED), changes(SUMMARY)];
const OK_SAID = `${RELOADED} ${SUMMARY}.`;
const ADVICE_LINES = [head(RELOADED), changes(ADDR), waiting(ADVICE), command(CMD)];
const ADVICE_SAID = `${RELOADED} ${ADDR}. ${ADVICE}`;
const WIN_LINES = [head(RELOADED), changes(PENDING), waiting(ADVICE)];
const WIN_SAID = `${RELOADED} ${PENDING}. ${ADVICE}`;
const REFUSAL_LINES = [warning(REFUSAL), label(NOT_APPLIED), changes(WARNED)];
const REFUSAL_SAID = `${REFUSAL} ${NOT_APPLIED} ${WARNED}.`;
const L409 = [head(REFUSED_409), sentence('mock gate: the network posture refuses this file')];
const S409 = `${REFUSED_409} mock gate: the network posture refuses this file.`;
const L500 = [head(UNCONFIRMED), sentence('mock internal failure')];
const S500 = `${UNCONFIRMED} mock internal failure.`;

/**
 * POST /ui/api/reload answers each request with the next of `replies` (the
 * last repeats): {status, json}, {status, body, contentType}, 'abort', or
 * {hold: true}, which waits for release(answer). Each request is kept as
 * {method, postData}.
 */
async function reloadScreen(page, replies) {
  const requests = [];
  const queue = [...replies];
  let held = null;
  await signedInAdmin(page);
  await page.route(RELOAD, async (r) => {
    requests.push({ method: r.request().method(), postData: r.request().postData() });
    const reply = queue.length > 1 ? queue.shift() : queue[0];
    if (reply === 'abort') return r.abort();
    const answer = reply?.hold ? await new Promise((resolve) => { held = resolve; }) : reply;
    if (answer.body !== undefined) {
      return r.fulfill({ status: answer.status, contentType: answer.contentType ?? 'text/plain', body: answer.body });
    }
    return r.fulfill({ status: answer.status, json: answer.json });
  });
  return { requests, release: (answer) => held(answer) };
}

const section = (page) => page.locator('#content #reload');
const button = (page) => section(page).locator('button');

export {
  RELOAD, INTRO, NOTHING, RELOADED, NOT_APPLIED, REFUSED_409, REFUSED, UNCONFIRMED,
  RR, RS, SUMMARY, PENDING, ADDR, ADVICE, CMD, REFUSAL, WARNED, H,
  ok, CLASS2, ADVICE_ANSWER, WIN_ANSWER, REFUSAL_ANSWER, A409, A500, PENDING_ANSWER,
  P, head, changes, label, sentence, waiting, command, warning,
  OK_LINES, OK_SAID, ADVICE_LINES, ADVICE_SAID, WIN_LINES, WIN_SAID, REFUSAL_LINES, REFUSAL_SAID, L409, S409, L500, S500,
  reloadScreen, section, button,
};
