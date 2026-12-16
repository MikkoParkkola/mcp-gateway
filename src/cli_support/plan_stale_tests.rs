// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The plan's snapshot and the secret batch's settle: an apply refuses a file that changed since it was planned (writing
//! nothing, creating no entry), a rollback that leaves entries behind says so, and the config lock is held until the
//! batch is kept or removed.

use super::plan_tests::{Home, LITERAL, WITH_KEY, plan_a};
use crate::config::Config;
use crate::config_persistence::{ApplyError, CommentLoss, plan_config, plan_skipping_substitution};
use std::sync::{Arc, Mutex};

/// The refusal's stable words.
const STALE: &str = "changed since it was planned";

/// `WITH_KEY` under a leading comment line `mark`, so a row can tell which version a message quotes.
fn marked(mark: &str) -> String {
    format!("# {mark}\n{WITH_KEY}")
}

/// Replace the config's bytes as an editor that ignores the lock would.
fn outside_write(home: &Home, bytes: &[u8]) {
    std::fs::write(&home.config, bytes).expect("an outside edit");
}

/// CFGW.1: a file edited after the plan is refused by name, the edit survives, and no store entry was made.
#[test]
fn apply_refuses_a_file_edited_after_the_plan() {
    let home = Home::new(&marked("OLDMARK"));
    let plan = plan_a(&home);
    let outside = marked("NEWMARK");
    outside_write(&home, outside.as_bytes());
    let refused = plan
        .apply_typed(home.store(4096))
        .expect_err("the file changed since the plan");
    let shown = refused.to_string();
    assert!(shown.contains(STALE), "the named refusal: {shown}");
    assert_eq!(home.text(), outside, "the outside edit is kept");
    assert!(home.calls().is_empty(), "no entry made: {:?}", home.calls());
}

/// CFGW.1, the refusal's text: it names the path and quotes nothing of the file, old or new.
#[test]
fn the_stale_refusal_names_the_path_and_quotes_no_file_text() {
    let home = Home::new(&marked("OLDMARK"));
    let plan = plan_a(&home);
    outside_write(&home, marked("NEWMARK").as_bytes());
    let shown = plan
        .apply_typed(home.store(4096))
        .expect_err("stale")
        .to_string();
    assert!(
        shown.contains(&home.config.display().to_string()),
        "the path is named: {shown}"
    );
    for text in ["OLDMARK", "NEWMARK", LITERAL, "echo a"] {
        assert!(!shown.contains(text), "{text} is not quoted: {shown}");
    }
}

/// CFGW.1: a file deleted after the plan is refused, and apply does not create it again.
#[test]
fn apply_refuses_a_file_deleted_after_the_plan() {
    let home = Home::new(WITH_KEY);
    let plan = plan_a(&home);
    std::fs::remove_file(&home.config).expect("an outside delete");
    let shown = plan
        .apply_typed(home.store(4096))
        .expect_err("deleted")
        .to_string();
    assert!(
        shown.contains("was deleted during the write"),
        "the target check's own refusal, kept in its own words: {shown}"
    );
    assert!(home.calls().is_empty(), "no entry made: {:?}", home.calls());
}

/// CFGW.1: a plan of "no file" is refused when a file appeared meanwhile, and that file is left as it is.
#[test]
fn apply_refuses_a_file_created_after_a_no_file_plan() {
    let home = Home::new(WITH_KEY);
    std::fs::remove_file(&home.config).expect("start with no file");
    let plan = plan_config(&home.config, CommentLoss::Refuse, |_: &mut Config| {
        Ok(super::SecretPlan::none())
    })
    .expect("a plan of a create");
    assert!(plan.view().creates, "planned as a create");
    let appeared = marked("APPEARED");
    outside_write(&home, appeared.as_bytes());
    let shown = plan
        .apply_typed(home.store(4096))
        .expect_err("a file appeared")
        .to_string();
    assert!(shown.contains(STALE), "the named refusal: {shown}");
    assert_eq!(home.text(), appeared, "the new file is untouched");
}

/// CFGW.1, no false alarm: the file untouched since the plan is applied as before.
#[test]
fn apply_writes_a_file_nobody_changed() {
    let home = Home::new(WITH_KEY);
    let plan = plan_a(&home);
    plan.apply_typed(home.store(4096)).expect("applied");
    assert!(
        !home.text().contains(LITERAL),
        "only the reference is written"
    );
}

/// CFGW.1: the compare is on content, not on timestamps: a rewrite with the same bytes is not a change.
#[test]
fn a_rewrite_with_identical_bytes_still_applies() {
    let home = Home::new(WITH_KEY);
    let plan = plan_a(&home);
    outside_write(&home, home.text().as_bytes());
    plan.apply_typed(home.store(4096))
        .expect("the same bytes are no change");
}

/// CFGW.1, the compare is byte-strict: a change that only swaps LF for CRLF, and one that only adds a byte-order mark,
/// are each refused as stale, by the compare itself (the file stays readable, so the refusal is not the reader's).
#[test]
fn a_change_of_line_endings_or_a_byte_order_mark_is_refused_as_stale() {
    let crlf = WITH_KEY.replace('\n', "\r\n");
    let bom = format!("\u{feff}{WITH_KEY}");
    for (what, replaced) in [("CRLF", crlf), ("a byte-order mark", bom)] {
        let home = Home::new(WITH_KEY);
        let plan = plan_a(&home);
        outside_write(&home, replaced.as_bytes());
        let shown = plan
            .apply_typed(home.store(4096))
            .expect_err(what)
            .to_string();
        assert!(shown.contains(STALE), "{what} is stale: {shown}");
        assert!(
            !shown.contains("can no longer be checked"),
            "{what} was refused by the compare, not by the reader: {shown}"
        );
        assert!(home.calls().is_empty(), "no entry made: {:?}", home.calls());
    }
}

/// CFGW.1, bytes not text: a file replaced by bytes that are not UTF-8 is refused as stale, not as a parse error.
#[test]
fn a_file_replaced_by_invalid_utf8_is_refused_as_stale() {
    let home = Home::new(WITH_KEY);
    let plan = plan_a(&home);
    outside_write(&home, &[0xff, 0xfe, b'\n', 0xc3]);
    let shown = plan
        .apply_typed(home.store(4096))
        .expect_err("replaced")
        .to_string();
    assert!(shown.contains(STALE), "stale, not a parse error: {shown}");
    assert!(home.calls().is_empty(), "no entry made: {:?}", home.calls());
}

/// CFGW.1, every failure of the check is the one refusal: the file replaced by a directory cannot be read, and that is
/// the named refusal too, with no store call.
#[test]
fn a_file_that_cannot_be_read_is_refused_as_stale() {
    let home = Home::new(WITH_KEY);
    let plan = plan_a(&home);
    std::fs::remove_file(&home.config).expect("take the file away");
    std::fs::create_dir(&home.config).expect("a directory in its place");
    let shown = plan
        .apply_typed(home.store(4096))
        .expect_err("unreadable")
        .to_string();
    assert!(shown.contains(STALE), "the named refusal: {shown}");
    assert!(home.calls().is_empty(), "no entry made: {:?}", home.calls());
}

/// A plan that moves no value to the store: it removes backend `a`, so it still changes the file.
fn plan_without_store(home: &Home) -> crate::config_persistence::ConfigPlan {
    plan_config(&home.config, CommentLoss::Rewrite, |config: &mut Config| {
        config.backends.remove("a");
        Ok(super::SecretPlan::none())
    })
    .expect("a plan")
}

/// A store that must never be opened: a plan with no value for the store never asks for one.
fn no_store() -> Result<super::Opened, String> {
    panic!("a plan that moves no value to the store opened the store")
}

/// CFGW.1 without a store: a stale file is refused, an unchanged one is written, and neither opens a store.
#[test]
fn a_plan_with_no_stored_value_is_checked_too() {
    let home = Home::new(&marked("OLDMARK"));
    let plan = plan_without_store(&home);
    let outside = marked("NEWMARK");
    outside_write(&home, outside.as_bytes());
    let shown = plan.apply_typed(no_store).expect_err("changed").to_string();
    assert!(shown.contains(STALE), "the named refusal: {shown}");
    assert_eq!(home.text(), outside, "the outside edit is kept");

    let home = Home::new(WITH_KEY);
    plan_without_store(&home)
        .apply_typed(no_store)
        .expect("an unchanged file is written");
    assert!(!home.text().contains("API_KEY"), "the backend is gone");
}

/// A plan whose apply fails after its entries exist: the substitution seam leaves the literal in place, and apply
/// refuses that, so it must settle the batch by removing the entries.
fn plan_failing_after_store(home: &Home) -> crate::config_persistence::ConfigPlan {
    plan_skipping_substitution(&home.config, CommentLoss::Refuse, |config: &mut Config| {
        super::plan::plan_backend_literals(config, &["a"], &[])
    })
    .expect("a plan")
}

/// The name a logged `create <name>` made.
fn created_name(home: &Home) -> String {
    let calls = home.calls();
    let create = calls.first().expect("a create was made");
    create.strip_prefix("create ").expect("a create").to_owned()
}

/// CFGW.2: a rollback that cannot remove an entry says which, and the entry is still there.
#[test]
fn a_rollback_that_leaves_an_entry_names_it() {
    use std::sync::atomic::Ordering;
    let home = Home::new(WITH_KEY);
    home.fail_delete.store(true, Ordering::SeqCst);
    let error = plan_failing_after_store(&home)
        .apply_typed(home.store(4096))
        .expect_err("the apply fails");
    let name = created_name(&home);
    match &error {
        ApplyError::RollbackIncomplete { cause, left } => {
            assert_eq!(left, std::slice::from_ref(&name), "the entry left, by name");
            assert!(cause.contains("still in the config"), "the cause: {cause}");
        }
        other @ ApplyError::Failed(_) => panic!("a plain failure hides the left entry: {other}"),
    }
    assert!(
        home.holds(&format!("create {name}")),
        "the entry is still stored"
    );
    assert!(!error.to_string().contains(LITERAL), "no value in the text");
}

/// CFGW.2, the other side: a rollback that removes everything is the plain failure it always was.
#[test]
fn a_clean_rollback_is_a_plain_failure() {
    let home = Home::new(WITH_KEY);
    let error = plan_failing_after_store(&home)
        .apply_typed(home.store(4096))
        .expect_err("the apply fails");
    assert!(matches!(error, ApplyError::Failed(_)), "{error}");
    assert!(
        !home.holds(&format!("create {}", created_name(&home))),
        "removed"
    );
}

/// CFGW.2 at the boundary: `apply` is `apply_with` plus the real store, and both give the error's text, which names
/// the entry left, so the message the binary prints is pinned too.
#[test]
fn the_printed_message_names_the_entry_left() {
    use std::sync::atomic::Ordering;
    let home = Home::new(WITH_KEY);
    home.fail_delete.store(true, Ordering::SeqCst);
    let printed = plan_failing_after_store(&home)
        .apply_with(home.store(4096))
        .expect_err("the apply fails");
    let name = created_name(&home);
    assert!(printed.contains(&name), "the entry is named: {printed}");
    assert!(printed.contains("rollback incomplete"), "{printed}");
    assert!(!printed.contains(LITERAL), "no value: {printed}");
}

/// CFGW.3: the config lock is held until the batch is settled. The store's delete (the settle) starts a second plan of
/// the same file and watches what it does. Held: the plan reports that it is waiting for the lock, and finishes only
/// after the first apply returned. Dropped early (today): the plan never waits and has finished before the delete
/// returns. A long timeout only guards against a hang; the pass or fail is the event seen first.
#[test]
fn a_second_plan_waits_until_the_first_batch_settles() {
    use std::sync::mpsc::channel;
    use std::time::{Duration, Instant};
    let home = Home::new(WITH_KEY);
    let waiting = Mutex::new(crate::config_persistence::when_waiting_for_lock(
        &home.config,
    ));
    let (done_tx, done_rx) = channel::<()>();
    let done_rx = Mutex::new(done_rx);
    let seen = Arc::new(Mutex::new(Vec::<&'static str>::new()));
    let second = Arc::new(Mutex::new(None::<std::thread::JoinHandle<()>>));
    let (path, seen_in, second_in) = (home.config.clone(), Arc::clone(&seen), Arc::clone(&second));
    *home.hook.lock().expect("hook") = Some(Arc::new(move |call: &str| {
        if call != "delete" {
            return;
        }
        let path = path.clone();
        let done = done_tx.clone();
        *second_in.lock().expect("second") = Some(std::thread::spawn(move || {
            let plan = plan_config(&path, CommentLoss::Refuse, |_: &mut Config| {
                Ok(super::SecretPlan::none())
            });
            drop(plan.expect("the second plan"));
            let _ = done.send(());
        }));
        let guard = Instant::now() + Duration::from_secs(20);
        let first = loop {
            if waiting.lock().expect("waiting").try_recv().is_ok() {
                break "waiting";
            }
            if done_rx.lock().expect("done").try_recv().is_ok() {
                break "finished";
            }
            assert!(Instant::now() < guard, "neither event came");
            std::thread::sleep(Duration::from_millis(5));
        };
        seen_in.lock().expect("seen").push(first);
    }));
    plan_failing_after_store(&home)
        .apply_typed(home.store(4096))
        .expect_err("the apply fails");
    if let Some(thread) = second.lock().expect("second").take() {
        thread.join().expect("the second plan ends");
    }
    assert_eq!(
        *seen.lock().expect("seen"),
        ["waiting"],
        "the second plan must be waiting for the lock while the batch settles, not already finished"
    );
}
/// CFGW.1, the second compare: an edit landing while the store step runs (made here inside the store's create) is
/// refused just before the write, the entries made are removed, and the edit survives.
#[test]
fn an_edit_during_the_store_step_is_refused_and_its_entries_removed() {
    let home = Home::new(&marked("OLDMARK"));
    let plan = plan_a(&home);
    let outside = marked("NEWMARK");
    let (path, text) = (home.config.clone(), outside.clone());
    *home.hook.lock().expect("hook") = Some(Arc::new(move |call: &str| {
        if call == "create" {
            std::fs::write(&path, &text).expect("an outside edit");
        }
    }));
    let shown = plan
        .apply_typed(home.store(4096))
        .expect_err("changed during the store step")
        .to_string();
    assert!(shown.contains(STALE), "the named refusal: {shown}");
    assert_eq!(home.text(), outside, "the outside edit is kept");
    let calls = home.calls();
    assert_eq!(calls.len(), 2, "a create, then its removal: {calls:?}");
    assert!(
        calls[0].starts_with("create ") && calls[1].starts_with("delete "),
        "{calls:?}"
    );
}
