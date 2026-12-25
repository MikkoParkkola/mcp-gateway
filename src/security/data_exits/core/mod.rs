// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Whether a call may carry private data out after outside text was read.
//!
//! Pure decision logic: no I/O, no clock, no knowledge of the gateway. The
//! gateway feeds it calls and results; it answers pass or ask. It is built
//! twice from this one directory: as a module of the gateway, and as the
//! small crate `crates/data-exits`, where its property tests run.
//!
//! The rule, in one sentence: once a caller has been shown text an outsider
//! could have written, private data goes only to destinations that are
//! **known good**, and anything else is asked about. "Known good" is always
//! positive evidence. That a destination was *not* seen in outside text proves
//! nothing, because an attacker can spell it out and let the model rebuild it.

mod dest;
mod flow;
mod label;
mod ledger;
mod shipped;

pub use dest::{Approved, Destination, Kind, Url, links_in};
pub use flow::{Ask, Call, Marks, Reason, Verdict};
pub use label::{Carries, DataExitsConfig, Label, Link, Mark, Mode, Reach, Source, ToolLabels};
pub use ledger::{Ledger, Saved, Who};
pub use shipped::{shipped, shipped_tools};
