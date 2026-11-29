// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
// The scroll row's reading of one gesture's trace, kept apart from the row file
// so it can run in a worker thread that the row terminates at the load's
// deadline (scroll.perf.mjs), and so its rules can be tested on hand-built
// events without a browser.
//
// The window is the browser's own record of the gesture: from the one
// InputHandlerProxy::HandleGestureScrollBegin event to the one ...End event of
// the `input` trace category. Anything before the first or after the last is
// outside it by definition, so neither the runner's round trips nor a quiet
// stall at either edge can move it, and a stall inside it stays in the
// denominator. Frames are Chrome's PipelineReporter records, counted once each
// (their async begin phase).
import { isMainThread, parentPort } from 'node:worker_threads';

export const BEGIN = 'InputHandlerProxy::HandleGestureScrollBegin';
export const END = 'InputHandlerProxy::HandleGestureScrollEnd';
const PRESENTED = new Set(['STATE_PRESENTED_ALL', 'STATE_PRESENTED_PARTIAL']);
// A load must have scrolled at least this share of the gesture's distance.
export const MIN_OFFSET_SHARE = 0.9;
// A gap between presented scroll frames longer than this is counted and reported, never judged.
const GAP_US = 50_000;

/**
 * One gesture's reading: fps, dropped, missing, partial and long gaps, or
 * { valid: false, reason } under the row's invalid-load rule.
 */
export function readFrames(events, { offsetPx, distancePx = 12_000 }) {
  const bad = (reason) => ({ valid: false, reason });
  const begins = events.filter((e) => e.name === BEGIN);
  const ends = events.filter((e) => e.name === END);
  if (begins.length !== 1 || ends.length !== 1) return bad(`gesture marks: ${begins.length} begin, ${ends.length} end`);
  const from = begins[0].ts;
  const to = ends[0].ts;
  const windowS = (to - from) / 1e6;
  if (!(windowS > 0)) return bad('the gesture window has no length');
  if (offsetPx < MIN_OFFSET_SHARE * distancePx) return bad(`scrolled ${offsetPx} of ${distancePx} px`);
  const inside = events.filter((e) => e.name === 'PipelineReporter' && e.ph === 'b' && e.ts >= from && e.ts <= to
    && e.args?.frame_reporter);
  const fr = (e) => e.args.frame_reporter;
  const moving = (e) => Boolean(fr(e).scroll_state) && fr(e).scroll_state !== 'SCROLL_NONE';
  // The kept source: the one whose first scrolling frame comes first. Only its frames count.
  const first = [...inside].sort((a, b) => a.ts - b.ts).find(moving);
  if (!first) return bad('no scrolling frame in the window');
  const source = fr(first).frame_source;
  const mine = inside.filter((e) => fr(e).frame_source === source).sort((a, b) => a.ts - b.ts);
  const shown = mine.filter((e) => moving(e) && PRESENTED.has(fr(e).state));
  if (shown.length < 2) return bad(`${shown.length} presented scroll frame(s) in the window`);
  const fps = shown.length / windowS;
  if (!Number.isFinite(fps)) return bad('fps is not finite');
  const stamps = [from, ...shown.map((e) => e.ts), to];
  let gaps = 0;
  for (let i = 1; i < stamps.length; i++) if (stamps[i] - stamps[i - 1] > GAP_US) gaps += 1;
  return {
    valid: true,
    windowS,
    source,
    fps,
    presented: shown.length,
    partial: mine.filter((e) => moving(e) && fr(e).state === 'STATE_PRESENTED_PARTIAL').length,
    dropped: mine.filter((e) => fr(e).state === 'STATE_DROPPED').length,
    missing: mine.filter((e) => fr(e).has_missing_content || fr(e).checkerboarded_needs_raster || fr(e).checkerboarded_needs_record).length,
    gaps,
  };
}

// As a worker: read one trace and post the reading. `hang` stands in for a parse that never ends (row S4).
if (!isMainThread) {
  parentPort.once('message', ({ events, offsetPx, distancePx, hang }) => {
    if (hang) for (;;) { /* never answers: the row must terminate this worker at its deadline */ }
    parentPort.postMessage(readFrames(events, { offsetPx, distancePx }));
  });
}
