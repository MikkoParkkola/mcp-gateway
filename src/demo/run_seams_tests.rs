// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What a child process of the rows sets before it calls the demo's start.
//! Never set in the ordinary test program.

use std::sync::atomic::{AtomicBool, Ordering};

use crate::capability::CapabilityExecutor;

/// Stands in for the start's executor.
pub(crate) static EXECUTOR: parking_lot::Mutex<Option<CapabilityExecutor>> =
    parking_lot::Mutex::new(None);
/// Stop between the folder and the pack.
pub(crate) static HOLD: AtomicBool = AtomicBool::new(false);
/// What the stopped process prints, on a line of its own.
pub(crate) const MARK: &str = "held before the pack";

pub(super) async fn before_the_pack() {
    if HOLD.load(Ordering::SeqCst) {
        println!("{MARK}");
        std::future::pending::<()>().await;
    }
}
