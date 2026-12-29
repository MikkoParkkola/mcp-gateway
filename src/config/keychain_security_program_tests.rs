// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The macOS rows' stand-in for `/usr/bin/security`, one per thread.

use std::cell::RefCell;
use std::path::{Path, PathBuf};
thread_local! {
    static PROGRAM: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
}
/// Runs `body` with `program` standing in on this thread.
pub(crate) fn with<T>(program: &Path, body: impl FnOnce() -> T) -> T {
    struct Restore(Option<PathBuf>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let previous = self.0.take();
            PROGRAM.with(|slot| *slot.borrow_mut() = previous);
        }
    }
    let previous = PROGRAM.with(|slot| slot.borrow_mut().replace(program.to_owned()));
    let _restore = Restore(previous);
    body()
}
/// The stand-in, if this thread has one. Read it before a call moves to
/// another thread.
#[expect(dead_code, reason = "the `security` runner reads it once it exists")]
pub(crate) fn current() -> Option<PathBuf> {
    PROGRAM.with(|slot| slot.borrow().clone())
}
