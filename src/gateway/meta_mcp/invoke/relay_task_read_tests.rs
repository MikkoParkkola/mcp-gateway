// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What reading a stored task's outcome leaves as a relay receipt.

use super::{
    PROSE, RelayKey, classified_only_meta, relay_meta, relayed_by_bob, stored_task, text_result,
};

/// AC1 (seat review): the error is classified like a pending
/// prompt, so a sensitive one needs no `sources` rule.
#[tokio::test]
async fn a_failed_task_error_is_receipted_by_its_classification() {
    // No `sources` rule: the error is receipted, and it is sensitive only if
    // the classification of its text says so; PROSE is ordinary text, so the
    // control is a non-relay.
    let (meta, firewall) = classified_only_meta();
    let mut stored = stored_task(|task| {
        task.fail(&crate::protocol::JsonRpcError {
            code: -32042,
            message: PROSE.to_owned(),
            data: None,
        })
        .expect("a live task takes its outcome");
    });
    stored.error_author = Some(crate::gateway::task_service::ErrorAuthor::Peer);
    let ((), staged) = meta
        .collecting_staged(async {
            meta.stage_stored_receipt(RelayKey::new("alice", true), None, &stored);
        })
        .await;
    staged.commit(true, &firewall.paired_generation_for_test());
    assert!(
        !relayed_by_bob(&firewall, PROSE),
        "ordinary error text is not sensitive without a rule"
    );
}

/// A task with several recorded targets stages nothing on a read
/// (a plan's result cannot be attributed to one target); the limit is stated
/// in the design doc. A single-target completed read is the control.
#[tokio::test]
async fn reading_a_multi_target_task_stages_no_receipt() {
    for targets in [1usize, 2] {
        let (meta, firewall) = relay_meta();
        let mut stored = stored_task(|task| {
            task.complete(&text_result(PROSE))
                .expect("a live task takes its outcome");
        });
        if targets == 2 {
            stored.targets.push(crate::gateway::task_service::Target {
                server: "alpha".to_owned(),
                tool: "other".to_owned(),
            });
        }
        let ((), staged) = meta
            .collecting_staged(async {
                meta.stage_stored_receipt(RelayKey::new("alice", true), None, &stored);
            })
            .await;
        staged.commit(true, &firewall.paired_generation_for_test());
        assert_eq!(relayed_by_bob(&firewall, PROSE), targets == 1, "{targets}");
    }
}

/// RECEIPT.1: reading a failed task renews a receipt only for an
/// error the gateway established as the peer's. A gateway error, an error of
/// unknown author (an older row) and an output-free row receipt nothing.
#[tokio::test]
async fn reading_a_failed_task_receipts_only_the_peer_error() {
    use crate::gateway::task_service::ErrorAuthor;
    use crate::protocol::JsonRpcError;
    for (output_free, author, expect_receipt) in [
        (false, Some(ErrorAuthor::Peer), true),
        (false, Some(ErrorAuthor::Gateway), false),
        (false, None, false),
        (true, Some(ErrorAuthor::Peer), false),
    ] {
        let (meta, firewall) = relay_meta();
        let mut stored = stored_task(|task| {
            task.fail(&JsonRpcError {
                code: -32042,
                message: PROSE.to_owned(),
                data: None,
            })
            .expect("a live task takes its outcome");
        });
        stored.output_free = output_free;
        stored.error_author = author;
        let ((), staged) = meta
            .collecting_staged(async {
                meta.stage_stored_receipt(RelayKey::new("alice", true), None, &stored);
            })
            .await;
        staged.commit(true, &firewall.paired_generation_for_test());
        assert_eq!(
            relayed_by_bob(&firewall, PROSE),
            expect_receipt,
            "output_free: {output_free}, author: {author:?}"
        );
    }
}

/// A read of an unvouched upstream row (its outcome withheld from the
/// caller) renews no receipt: the caller received the withheld answer, not
/// the stored result or error, so nothing of them was delivered to relay.
/// The same row vouched is the control, completed and failed alike.
#[tokio::test]
async fn reading_an_unvouched_row_stages_no_receipt() {
    use crate::gateway::task_service::{ErrorAuthor, Vouching};
    for vouching in [Vouching::Vouched, Vouching::Unvouched] {
        for failed in [false, true] {
            let (meta, firewall) = relay_meta();
            let mut stored = stored_task(|task| {
                if failed {
                    task.fail(&crate::protocol::JsonRpcError {
                        code: -32042,
                        message: PROSE.to_owned(),
                        data: None,
                    })
                } else {
                    task.complete(&text_result(PROSE))
                }
                .expect("a live task takes its outcome");
            });
            stored.error_author = failed.then_some(ErrorAuthor::Peer);
            stored.vouching = vouching;
            let ((), staged) = meta
                .collecting_staged(async {
                    meta.stage_stored_receipt(RelayKey::new("alice", true), None, &stored);
                })
                .await;
            staged.commit(true, &firewall.paired_generation_for_test());
            assert_eq!(
                relayed_by_bob(&firewall, PROSE),
                vouching == Vouching::Vouched,
                "{vouching:?}, failed: {failed}"
            );
        }
    }
}
