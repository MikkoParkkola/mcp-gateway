// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A private directory held by handle (unix): judged once through the handle,
//! then every entry operation goes through the same handle, so what was
//! judged is what is used.

use std::path::Path;

/// Fired once a directory is judged and before any entry operation, while
/// only the handle pins it. A no-op outside tests.
pub(crate) fn after_dir_judged(path: &Path) {
    #[cfg(test)]
    seam::fire(path);
    #[cfg(not(test))]
    let _ = path;
}

/// Test builds only: one armed hook per thread, fired once at the next
/// [`after_dir_judged`] on this thread, so a row can swap the directory
/// between the judge and the use. Store calls run on the calling thread.
#[cfg(test)]
pub(crate) mod seam {
    use std::cell::RefCell;
    use std::path::Path;

    type Hook = Box<dyn FnOnce(&Path)>;
    thread_local! {
        static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }

    /// Arm `hook` for the next judge on this thread.
    pub(crate) fn arm(hook: impl FnOnce(&Path) + 'static) {
        HOOK.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
    }

    pub(super) fn fire(path: &Path) {
        // Taken out first: the hook may itself touch the directory.
        if let Some(hook) = HOOK.with(|h| h.borrow_mut().take()) {
            hook(path);
        }
    }
}
