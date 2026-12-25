// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Taking writes back: newest first, checking before each step that nobody
//! else's work would be lost, checking after it that the state is back, and
//! stopping at the first step that is not.

use crate::door::Door;
use crate::journal::{Asker, Ended, Journal, Record, Selection, Standing};
use crate::look;
use crate::mark::Promise;
use crate::report::{Outcome, Report, Step};
use crate::step::{self, Verdict};

/// How to undo.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Options {
    /// Check and report only.
    pub dry_run: bool,
    /// Also try a way back that was never tried.
    pub try_unproven: bool,
    /// Undo what can be undone and leave the rest. Without it, one write
    /// that cannot be undone means none is.
    pub leave_rest: bool,
}

/// Undo the writes `selection` names, as `asker`.
pub async fn undo(
    journal: &Journal,
    door: &dyn Door,
    selection: &Selection,
    asker: &Asker,
    options: Options,
) -> Report {
    let Some(_one_at_a_time) = journal.begin_undo() else {
        return nothing_done(
            "Another undo is running. Nothing was undone; try again when it has ended.",
        );
    };
    let (records, no_longer_kept) = journal.select(selection, asker, door.now_ms());
    if records.is_empty() {
        let mut report = nothing_done(if no_longer_kept == 0 {
            "No write was found that this names and you may undo. Writes are kept in memory for a limited time."
        } else {
            "The writes this names are no longer kept, so they cannot be undone here."
        });
        report.no_longer_kept = no_longer_kept;
        return report;
    }
    let newest = records[0].seq;
    let mut steps = check(journal, door, &records, asker, options).await;
    let blocked = steps
        .iter()
        .filter(|s| matches!(s.outcome, Outcome::CannotUndo | Outcome::Refused))
        .count();
    if options.dry_run || ((blocked > 0 || no_longer_kept > 0) && !options.leave_rest) {
        let summary = checked_words(&steps, blocked, no_longer_kept, options);
        return Report {
            complete: false,
            finished: false,
            changed: false,
            summary,
            steps,
            no_longer_kept,
        };
    }
    let mut stopped = None;
    for (record, step) in records.iter().zip(steps.iter_mut()) {
        if step.outcome != Outcome::Ready {
            continue;
        }
        if stopped.is_some() {
            step.outcome = Outcome::NotAttempted;
            "An earlier step stopped the undo.".clone_into(&mut step.why);
            continue;
        }
        // Read again: an undone delete may have given the item a new name.
        let Some(record) = journal.get(record.seq) else {
            step.outcome = Outcome::Refused;
            "It is no longer kept.".clone_into(&mut step.why);
            continue;
        };
        let (outcome, why) = step::take_back(journal, door, &record, options).await;
        step.outcome = outcome;
        step.why = why;
        let tolerated =
            options.leave_rest && matches!(outcome, Outcome::Refused | Outcome::CannotUndo);
        if !outcome.is_settled() && !tolerated {
            stopped = Some(step.id.clone());
        }
    }
    let late = if matches!(selection, Selection::Call(_)) {
        0
    } else {
        let (now, _) = journal.select(selection, asker, door.now_ms());
        now.iter().filter(|r| r.seq > newest).count()
    };
    finished(steps, no_longer_kept, late)
}

/// What the journal knows of a write, without asking the product.
fn known_verdict(
    journal: &Journal,
    record: &Record,
    asker: &Asker,
    options: Options,
) -> Option<Verdict> {
    let refuse = |why: &str| Some((Outcome::Refused, why.to_owned()));
    let cannot = |why: String| Some((Outcome::CannotUndo, why));
    match record.standing {
        Standing::Undone => {
            return Some((Outcome::NothingToUndo, "It was undone already.".to_owned()));
        }
        Standing::Stuck => {
            return refuse(
                "An earlier undo of this went wrong part-way. Look at the item in the product.",
            );
        }
        Standing::Stands | Standing::NothingToUndo => {}
    }
    if record.owner.personal && record.owner.principal != asker.principal {
        return refuse(
            "It was made with its caller's own account at the product, so only that caller can undo it.",
        );
    }
    if record.ended == Ended::Running {
        return refuse("The call is still running.");
    }
    if let Some(trouble) = &record.trouble {
        return cannot(crate::mark::Mark::no(trouble).words);
    }
    match record.mark.promise {
        Promise::No => cannot(record.mark.words.clone()),
        Promise::NothingToUndo => None,
        Promise::Yes | Promise::Partly | Promise::Unproven => {
            let rule = record.rule.as_ref()?;
            let (worked, failed) = journal.evidence(&crate::write::proof_key(record, rule));
            if failed > 0 {
                return cannot(
                    "Cannot be undone: an earlier undo of the same kind did not bring the state back.".to_owned(),
                );
            }
            if rule.proven.is_none() && worked == 0 && !options.try_unproven {
                return cannot(
                    "This way back has never been tried. Ask again allowing unproven ones to try it.".to_owned(),
                );
            }
            None
        }
    }
}

/// Check every write before touching any. The product is asked about the
/// newest write on each item; an older one is judged when its turn comes,
/// once the newer ones on the same item are undone.
async fn check(
    journal: &Journal,
    door: &dyn Door,
    records: &[Record],
    asker: &Asker,
    options: Options,
) -> Vec<Step> {
    let mut looked_at = Vec::new();
    let mut steps = Vec::with_capacity(records.len());
    for record in records {
        let (outcome, why) = if let Some(verdict) = known_verdict(journal, record, asker, options) {
            verdict
        } else {
            let key = record
                .item
                .as_ref()
                .map(|item| (record.server.clone(), look::key(item)));
            let later_first = key.as_ref().is_some_and(|k| looked_at.contains(k))
                || records.iter().any(|other| {
                    other.seq > record.seq
                        && other.server == record.server
                        && record
                            .item
                            .as_ref()
                            .zip(other.args.as_object())
                            .is_some_and(|(item, args)| {
                                item.iter().all(|(k, v)| args.get(k) == Some(v))
                            })
                });
            if later_first {
                (
                    Outcome::Ready,
                    "Will be undone after the later writes on the same item.".to_owned(),
                )
            } else {
                looked_at.extend(key);
                step::check(journal, door, record).await
            }
        };
        steps.push(Step {
            id: record.id.clone(),
            server: record.server.clone(),
            tool: record.tool.clone(),
            sent_ms: record.sent_ms,
            promised: record.mark.promise,
            outcome,
            why,
        });
    }
    steps
}

fn nothing_done(summary: &str) -> Report {
    Report {
        complete: false,
        finished: false,
        changed: false,
        summary: summary.to_owned(),
        steps: Vec::new(),
        no_longer_kept: 0,
    }
}

fn checked_words(
    steps: &[Step],
    blocked: usize,
    no_longer_kept: usize,
    options: Options,
) -> String {
    let total = steps.len();
    let mut words = if blocked == 0 {
        format!("{total} of {total} writes can be undone now.")
    } else {
        format!("{blocked} of {total} writes cannot be undone; the others can.")
    };
    if no_longer_kept > 0 {
        words = format!("{words} {no_longer_kept} older writes are no longer kept and would stay.");
    }
    if !options.dry_run {
        words = format!(
            "Nothing was undone: {words} Ask again leaving the rest to undo the others only."
        );
    }
    words
}

fn finished(steps: Vec<Step>, no_longer_kept: usize, late: usize) -> Report {
    let count = |outcome: Outcome| steps.iter().filter(|s| s.outcome == outcome).count();
    let total = steps.len();
    let settled = steps.iter().filter(|s| s.outcome.is_settled()).count();
    let changed =
        count(Outcome::Restored) + count(Outcome::RestoredInPart) + count(Outcome::Failed) > 0;
    let finished = settled == total && no_longer_kept == 0 && late == 0;
    let complete = finished && count(Outcome::RestoredInPart) == 0;
    let mut summary = if complete {
        format!("All {total} writes are undone, and each was read back to be sure.")
    } else if finished {
        format!("Of {total} writes, each was undone as far as it can be. NOT EVERYTHING IS BACK:")
    } else {
        format!("NOT FINISHED: {settled} of {total} writes are undone.")
    };
    for (outcome, words) in [
        (Outcome::RestoredInPart, "came back only in part"),
        (
            Outcome::Failed,
            "FAILED and must be looked at in the product",
        ),
        (Outcome::Refused, "refused"),
        (Outcome::CannotUndo, "cannot be undone"),
        (Outcome::NotAttempted, "not attempted"),
    ] {
        let n = count(outcome);
        if n > 0 {
            summary = format!("{summary} {n} {words}.");
        }
    }
    if no_longer_kept > 0 {
        summary = format!("{summary} {no_longer_kept} older writes are no longer kept and stay.");
    }
    if late > 0 {
        summary = format!("{summary} {late} more writes were made while this ran.");
    }
    Report {
        complete,
        finished,
        changed,
        summary,
        steps,
        no_longer_kept,
    }
}
