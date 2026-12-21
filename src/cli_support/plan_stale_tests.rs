// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The plan's snapshot and the secret batch's settle: an apply refuses a file that changed since it was planned (writing
//! nothing, creating no entry), a rollback that leaves entries behind says so, and the config lock is held until the
//! batch is kept or removed.

use super::plan_tests::{Home, LITERAL, WITH_KEY, plan_a};
use crate::config::Config;
use crate::config_persistence::{
    ApplyError, CommentLoss, HookAt, plan_config, plan_skipping_substitution,
};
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

/// The stale-plan refusal's text: the error must be the plain failure carrying those words, so a rollback-incomplete
/// error never passes for it, and the entries it made (if any) are gone.
fn stale_text(error: ApplyError) -> String {
    match error {
        ApplyError::Failed(shown) => {
            assert!(shown.contains(STALE), "the named refusal: {shown}");
            shown
        }
        other @ ApplyError::RollbackIncomplete { .. } => {
            panic!("a rollback-incomplete error is not the stale refusal: {other}")
        }
    }
}

/// After a refusal the config path is exactly what the outside editor left: these bytes, never rewritten.
fn assert_left_as(home: &Home, outside: &[u8]) {
    assert_eq!(
        std::fs::read(&home.config).expect("the outside bytes"),
        outside,
        "the outside edit is intact"
    );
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
    stale_text(refused);
    assert_left_as(&home, outside.as_bytes());
    assert!(home.calls().is_empty(), "no entry made: {:?}", home.calls());
}

/// CFGW.1, the refusal's text: it names the path and quotes nothing of the file, old or new.
#[test]
fn the_stale_refusal_names_the_path_and_quotes_no_file_text() {
    let home = Home::new(&marked("OLDMARK"));
    let plan = plan_a(&home);
    outside_write(&home, marked("NEWMARK").as_bytes());
    let shown = stale_text(plan.apply_typed(home.store(4096)).expect_err("stale"));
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
    assert!(!home.config.exists(), "the deleted file is not recreated");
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
    stale_text(
        plan.apply_typed(home.store(4096))
            .expect_err("a file appeared"),
    );
    assert_left_as(&home, appeared.as_bytes());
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
        let shown = stale_text(plan.apply_typed(home.store(4096)).expect_err(what));
        assert!(
            !shown.contains("can no longer be checked"),
            "{what} was refused by the compare, not by the reader: {shown}"
        );
        assert_left_as(&home, replaced.as_bytes());
        assert!(home.calls().is_empty(), "no entry made: {:?}", home.calls());
    }
}

/// CFGW.1, bytes not text: a file replaced by bytes that are not UTF-8 is refused as stale, not as a parse error.
#[test]
fn a_file_replaced_by_invalid_utf8_is_refused_as_stale() {
    let home = Home::new(WITH_KEY);
    let plan = plan_a(&home);
    let invalid: &[u8] = &[0xff, 0xfe, b'\n', 0xc3];
    outside_write(&home, invalid);
    let shown = stale_text(plan.apply_typed(home.store(4096)).expect_err("replaced"));
    assert!(
        shown.contains("can no longer be checked"),
        "refused by the reader, which will not read text that is not UTF-8: {shown}"
    );
    assert_left_as(&home, invalid);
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
    let shown = stale_text(plan.apply_typed(home.store(4096)).expect_err("unreadable"));
    assert!(
        shown.contains("can no longer be checked"),
        "refused by the reader: {shown}"
    );
    assert!(home.config.is_dir(), "the directory is left as it is");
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
    stale_text(plan.apply_typed(no_store).expect_err("changed"));
    assert_left_as(&home, outside.as_bytes());

    let home = Home::new(WITH_KEY);
    plan_without_store(&home)
        .apply_typed(no_store)
        .expect("an unchanged file is written");
    assert!(!home.text().contains("API_KEY"), "the backend is gone");
}

/// CFGW.1, a plan with nothing to write: an apply that would write nothing still refuses a file that changed since the
/// plan, rather than report success on a config it never compared.
#[test]
fn an_apply_with_nothing_to_write_still_refuses_a_changed_file() {
    let home = Home::new(&marked("OLDMARK"));
    let plan = plan_config(&home.config, CommentLoss::Refuse, |_: &mut Config| {
        Ok(super::SecretPlan::none())
    })
    .expect("a plan");
    assert!(!plan.view().changes, "the plan changes nothing");
    let outside = marked("NEWMARK");
    outside_write(&home, outside.as_bytes());
    stale_text(plan.apply_typed(no_store).expect_err("changed"));
    assert_left_as(&home, outside.as_bytes());
}

/// CFGW.1, the final check sits immediately before the write, after the new text validated: an edit landing right
/// after that validation (the seam fires there, tied to the validation and not to the check) is refused, the entries
/// made are removed, and the edit survives. This row fails if the compare is ever moved above the validation.
#[test]
fn an_edit_landing_after_validation_is_refused_before_the_write() {
    let home = Home::new(&marked("OLDMARK"));
    let plan = plan_a(&home);
    let outside = marked("NEWMARK");
    let (path, text) = (home.config.clone(), outside.clone());
    let error = plan
        .apply_typed_with_hook(home.store(4096), HookAt::AfterValidation, move || {
            std::fs::write(&path, &text).expect("an outside edit");
        })
        .expect_err("changed after validation");
    stale_text(error);
    assert_left_as(&home, outside.as_bytes());
    let calls = home.calls();
    assert_eq!(calls.len(), 2, "a create, then its removal: {calls:?}");
    assert!(!home.holds(&calls[0]), "the entry made is gone");
}

/// CFGW.1, the same for an apply with nothing to write: an edit landing after the first check, right before the
/// apply would report success, is refused.
#[test]
fn an_edit_landing_before_a_no_write_apply_ends_is_refused() {
    let home = Home::new(&marked("OLDMARK"));
    let plan = plan_config(&home.config, CommentLoss::Refuse, |_: &mut Config| {
        Ok(super::SecretPlan::none())
    })
    .expect("a plan");
    assert!(!plan.view().changes, "the plan changes nothing");
    let outside = marked("NEWMARK");
    let (path, text) = (home.config.clone(), outside.clone());
    let error = plan
        .apply_typed_with_hook(no_store, HookAt::BeforeNoWriteCheck, move || {
            std::fs::write(&path, &text).expect("an outside edit");
        })
        .expect_err("changed after the first check");
    stale_text(error);
    assert_left_as(&home, outside.as_bytes());
}

/// CFGW.1, a config link re-pointed after the plan keeps the target check's own refusal (not the stale one), and
/// neither file is written or made an entry for.
#[cfg(unix)]
#[test]
fn a_config_link_re_pointed_after_the_plan_keeps_its_own_refusal() {
    let home = Home::new(WITH_KEY);
    let other = home.config.with_file_name("other.yaml");
    crate::gateway::test_helpers::write_owner_only(&other, WITH_KEY).expect("the other file");
    let link = home.config.with_file_name("linked.yaml");
    std::os::unix::fs::symlink(&home.config, &link).expect("a link to the config");
    let plan = plan_config(&link, CommentLoss::Refuse, |config: &mut Config| {
        super::plan::plan_backend_literals(config, &["a"], &[])
    })
    .expect("a plan");
    std::fs::remove_file(&link).expect("the link removed");
    std::os::unix::fs::symlink(&other, &link).expect("the link re-pointed");
    let ApplyError::Failed(shown) = plan.apply_typed(home.store(4096)).expect_err("re-pointed")
    else {
        panic!("a re-pointed config is a plain refusal");
    };
    assert!(
        shown.contains("moved during the write") && !shown.contains(STALE),
        "the target check's own words: {shown}"
    );
    assert!(home.calls().is_empty(), "no entry made: {:?}", home.calls());
    assert_left_as(&home, WITH_KEY.as_bytes());
    assert_eq!(
        std::fs::read(&other).expect("the other file"),
        WITH_KEY.as_bytes(),
        "the other file is untouched"
    );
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
    let home = Home::new(WITH_KEY);
    home.fail_deletes_of("");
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

/// Backend `a` with two literals, so two entries: the rollback row with exactly one failed delete.
fn two_keys() -> String {
    format!(
        "secrets:\n  store: files\nbackends:\n  a:\n    command: echo a\n    env:\n      API_KEY: {LITERAL}\n      AUTH_KEY: {LITERAL}\n"
    )
}

/// CFGW.2: with several entries and one failed delete, the error names only the one left, and the others are gone.
#[test]
fn a_rollback_with_one_failed_delete_names_only_that_entry() {
    let home = Home::new(&two_keys());
    home.fail_deletes_of("AUTH-KEY");
    let error = plan_failing_after_store(&home)
        .apply_typed(home.store(4096))
        .expect_err("the apply fails");
    let created: Vec<String> = home
        .calls()
        .into_iter()
        .filter(|call| call.starts_with("create "))
        .collect();
    assert_eq!(created.len(), 2, "two entries were made: {created:?}");
    assert_eq!(
        home.references().len(),
        2,
        "both creates returned a reference, so both entries existed before the rollback"
    );
    let ApplyError::RollbackIncomplete { left, .. } = &error else {
        panic!("one entry could not be removed, so the error must say so: {error}");
    };
    assert_eq!(left.len(), 1, "only one entry is left: {left:?}");
    // The full name of the entry whose delete failed, as the fake store recorded its create.
    let survivor = created
        .iter()
        .find(|call| call.contains("AUTH-KEY"))
        .and_then(|call| call.strip_prefix("create "))
        .expect("the store recorded that entry's create");
    assert_eq!(left[0], survivor, "the entry left, by its full name");
    for call in &created {
        let stays = call.contains("AUTH-KEY");
        assert_eq!(
            home.holds(call),
            stays,
            "{call}: stays only if its delete failed"
        );
    }
}

/// CFGW.2, the other side: a rollback that removes everything is the plain failure it always was. The entry existed
/// before the rollback (a create that returned a reference), so this cannot pass on a create that never happened.
#[test]
fn a_clean_rollback_is_a_plain_failure() {
    let home = Home::new(WITH_KEY);
    let error = plan_failing_after_store(&home)
        .apply_typed(home.store(4096))
        .expect_err("the apply fails");
    assert!(matches!(error, ApplyError::Failed(_)), "{error}");
    assert_eq!(home.references().len(), 1, "the create succeeded first");
    let calls = home.calls();
    assert_eq!(calls.len(), 2, "a create, then its removal: {calls:?}");
    assert!(!home.holds(&calls[0]), "removed");
}

/// CFGW.2 at the boundary: `apply` is `apply_with` plus the real store, and both give the error's text, which names
/// the entry left, so the message the binary prints is pinned too.
#[test]
fn the_printed_message_names_the_entry_left() {
    let home = Home::new(WITH_KEY);
    home.fail_deletes_of("");
    let printed = plan_failing_after_store(&home)
        .apply_with(home.store(4096))
        .expect_err("the apply fails");
    let name = created_name(&home);
    assert!(printed.contains(&name), "the entry is named: {printed}");
    assert!(printed.contains("rollback incomplete"), "{printed}");
    assert!(!printed.contains(LITERAL), "no value: {printed}");
}

/// What a second plan of the same file does while the first apply runs. `at` is the store call that starts it
/// (`"delete"`: the settle after a failed apply; `"create"`: the store step of an apply that is kept). From inside that
/// call it watches whether the second plan reports waiting for the lock or has already finished, and records the
/// order of events; a long timeout only guards against a hang, the verdict is the event seen first.
struct Probe {
    order: Arc<Mutex<Vec<&'static str>>>,
    /// The `API_KEY` of backend `a` as the second plan's edit saw it once it held the lock: what the first apply left.
    saw: Arc<Mutex<Option<String>>>,
    second: Arc<Mutex<Option<std::thread::JoinHandle<()>>>>,
    done: Arc<Mutex<std::sync::mpsc::Receiver<bool>>>,
}

impl Probe {
    fn arm(home: &Home, at: &'static str) -> Self {
        use std::sync::mpsc::channel;
        use std::time::{Duration, Instant};
        let waiting = Mutex::new(crate::config_persistence::when_waiting_for_lock(
            &home.config,
        ));
        let (done_tx, done_rx) = channel::<bool>();
        let done = Arc::new(Mutex::new(done_rx));
        let order = Arc::new(Mutex::new(Vec::<&'static str>::new()));
        let saw = Arc::new(Mutex::new(None::<String>));
        let second = Arc::new(Mutex::new(None::<std::thread::JoinHandle<()>>));
        let (path, order_in, second_in, done_in, saw_in) = (
            home.config.clone(),
            Arc::clone(&order),
            Arc::clone(&second),
            Arc::clone(&done),
            Arc::clone(&saw),
        );
        *home.hook.lock().expect("hook") = Some(Arc::new(move |call: &str| {
            if call == "deleted" {
                order_in.lock().expect("order").push("delete done");
            }
            if call != at {
                return;
            }
            let (path, done, order, saw) = (
                path.clone(),
                done_tx.clone(),
                Arc::clone(&order_in),
                Arc::clone(&saw_in),
            );
            *second_in.lock().expect("second") = Some(std::thread::spawn(move || {
                let planned = plan_config(&path, CommentLoss::Refuse, |config: &mut Config| {
                    *saw.lock().expect("saw") = config
                        .backends
                        .get("a")
                        .and_then(|backend| backend.env.get("API_KEY").cloned());
                    Ok(super::SecretPlan::none())
                });
                order.lock().expect("order").push("second plan done");
                let _ = done.send(planned.is_ok());
            }));
            let guard = Instant::now() + Duration::from_secs(20);
            let first = loop {
                if waiting.lock().expect("waiting").try_recv().is_ok() {
                    break "waiting";
                }
                if done_in.lock().expect("done").try_recv().is_ok() {
                    break "finished";
                }
                assert!(Instant::now() < guard, "neither event came");
                std::thread::sleep(Duration::from_millis(5));
            };
            order_in.lock().expect("order").push(first);
        }));
        Self {
            order,
            saw,
            second,
            done,
        }
    }

    /// After the first apply returned: the second plan must end (bounded, so a stuck waiter fails the row instead of
    /// hanging it) and must have succeeded; returns the recorded order and what the second plan's edit saw.
    fn finish(self) -> (Vec<&'static str>, Option<String>) {
        use std::time::Duration;
        let first = self.order.lock().expect("order").first().copied();
        if first == Some("waiting") {
            let planned = self
                .done
                .lock()
                .expect("done")
                .recv_timeout(Duration::from_secs(45))
                .expect("the second plan ends once the first apply is over");
            assert!(planned, "the second plan succeeded after the wait");
        }
        if let Some(thread) = self.second.lock().expect("second").take() {
            thread.join().expect("the second plan's thread ends");
        }
        let order = self.order.lock().expect("order").clone();
        let saw = self.saw.lock().expect("saw").clone();
        (order, saw)
    }
}

/// CFGW.3: the config lock is held until the batch is settled. The store's delete (the settle of a failed apply) starts
/// a second plan of the same file. Held: the plan reports it is waiting for the lock, and finishes only after the
/// delete is done. Dropped early (today): the plan never waits and has finished before the delete returns.
#[test]
fn a_second_plan_waits_until_the_first_batch_settles() {
    let home = Home::new(WITH_KEY);
    let probe = Probe::arm(&home, "delete");
    plan_failing_after_store(&home)
        .apply_typed(home.store(4096))
        .expect_err("the apply fails");
    let (order, saw) = probe.finish();
    assert_eq!(
        order,
        ["waiting", "delete done", "second plan done"],
        "the second plan must wait for the lock while the batch settles, and end after the delete is done"
    );
    assert_eq!(
        saw.as_deref(),
        Some(LITERAL),
        "the failed apply left the file as planned, and the second plan read it after the settle"
    );
}

/// CFGW.3, the kept side: a second plan started while the store step of an apply that succeeds runs waits too, and
/// finishes once that apply is over.
#[test]
fn a_second_plan_waits_while_an_applied_batch_is_stored() {
    let home = Home::new(WITH_KEY);
    let probe = Probe::arm(&home, "create");
    plan_a(&home)
        .apply_typed(home.store(4096))
        .expect("applied");
    let (order, saw) = probe.finish();
    assert_eq!(
        order,
        ["waiting", "second plan done"],
        "the second plan waits for the lock while the batch is stored"
    );
    // The settlement boundary: the second plan loaded the file only after the first apply had written it, so it read
    // exactly the reference the fake store recorded for the entry the first apply made.
    let recorded = home.references();
    assert_eq!(recorded.len(), 1, "the first apply stored one entry");
    assert_eq!(
        saw.as_deref(),
        Some(recorded[0].as_str()),
        "the second plan read what the first apply wrote, not the old file"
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
    let error = plan
        .apply_typed(home.store(4096))
        .expect_err("changed during the store step");
    stale_text(error);
    assert_left_as(&home, outside.as_bytes());
    let calls = home.calls();
    assert_eq!(calls.len(), 2, "a create, then its removal: {calls:?}");
    assert!(
        calls[0].starts_with("create ") && calls[1].starts_with("delete "),
        "{calls:?}"
    );
    assert_eq!(
        calls[0]["create ".len()..],
        calls[1]["delete ".len()..],
        "the entry created is the entry removed: {calls:?}"
    );
    assert!(!home.holds(&calls[0]), "that entry is gone from the store");
}
