// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! gateway-undo: taking tool calls back.
//!
//! An agent's write is marked before it runs ("can be undone", "in part",
//! "never tried", "cannot"), and what taking it back would need is read
//! first and kept in memory for a limited time. An undo then checks that
//! nobody changed the item since, sends the call that takes the change back
//! with the rights of whoever asks, and reads the item to see that the
//! earlier state is there. Nothing is called undone that was not read back.
//!
//! The crate does no I/O of its own: a [`Door`] makes the calls.
//!
//! What it promises, and does not:
//! - an undo never writes over a change it did not make: when a touched
//!   field holds neither the old value nor the call's own, it refuses;
//! - one instant is not covered: a person's change between the last read and
//!   the undo's own write, where the product offers no conditional write;
//! - what no read shows (a notice already sent, a webhook already fired)
//!   does not come back, and a rule must say so in `leaves`.

mod again;
mod answer;
mod door;
mod journal;
mod keep;
mod look;
mod mark;
pub mod openapi;
mod report;
mod rule;
mod seen;
mod step;
mod template;
mod undo;
mod value;
mod write;

pub use door::{Door, Later, Purpose, Reply, ToolCall};
pub use journal::{Asker, Ended, Journal, Limits, Owner, Record, Selection, Standing};
pub use keep::looks_secret;
pub use mark::{Mark, Promise};
pub use report::{Outcome, Report, Step};
pub use rule::{CallTemplate, Effect, Find, Is, Restores, UndoBlock, UndoRule};
pub use seen::after;
pub use undo::{Options, undo};
pub use write::{Prepared, Write, Written, before};
