// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
// The words a count shows when the gateway could not read the whole window: one module, so
// Activity and Policies never keep two copies. A leaf module: it imports nothing.
//
// Two count forms, one per widget, both saying "at least": the button form (Activity) and
// the table-cell form (Policies). One note set: the window and cap notes both screens show,
// the rotation note only Policies shows (Activity answers a rotation with an error and keeps
// its words), and Activity's own hint, since Policies has no range to narrow.

/** Appended to a button's count when the count is not finished. */
export const COUNT_MORE = '+';
/** The count stopped at the start of the window. */
export const COUNT_NOTE_WINDOW_PASSED =
  'These counts go back to where the window starts; calls written to the log out of time order may be left out.';
/** The count stopped where one read stops. */
export const COUNT_NOTE_CAP = 'These counts stop where a single read stops, so the real numbers may be larger.';
/** Activity only, after the cap note on the same line. */
export const COUNT_HINT_NARROW = 'Choose a shorter range to get exact counts.';
/** Policies only: the log rotated during the count. */
export const COUNT_NOTE_ROTATED = 'The log changed over while the count was running; reload the page for a fresh count.';
/** Policies' cell form for a count that is a lower bound; {n} is the grouped number. */
export const COUNT_CELL_AT_LEAST = 'at least {n}';
/** Policies' cell form when the part read held no hits. */
export const COUNT_CELL_NONE_READ = 'no hits in the part read';
