// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! One order for the writer and the reload: `before_apply` before the first-key question.

use super::{Gw, RefusalClass, ReplaceError, StatusChange, Waiting, ask, first_key_with, starter};

/// A public URL the running listener would serve in cleartext, with the TLS
/// terminator named so the file's own start is not refused for it.
const CLEARTEXT_PUBLIC_URL: &str =
    "  public_url: \"https://first-key.example.test\"\n  cleartext_http: tls_terminated_upstream\n";

/// The writer's refusal of `candidate` (a `Refuse` write, refused before any
/// write) and the reload's refusal of the same bytes put on disk by hand, on a
/// single-user gateway that has no key yet.
async fn refused_by_both(candidate: &str) -> (RefusalClass, String, String) {
    let gw = Gw::start(&starter(&[]));
    let (class, reason) = match gw.write(candidate, StatusChange::Refuse).await {
        Err(ReplaceError::ReloadRefused { class, reason }) => (class, reason),
        other => panic!("expected the writer's check to refuse the bytes, got {other:?}"),
    };
    assert!(!gw.wrote(), "the writer replaced the file before refusing");
    let reload = gw
        .hand_edit(candidate)
        .await
        .expect_err("the reload refuses the same bytes");
    (class, reason, reload)
}

/// R1-e: a first key the question answers Yes for, whose bytes the network
/// check before apply also refuses. Both paths give that check's own class
/// and text. Red at base: the writer asks the first-key question first and
/// answers its key-list refusal.
#[tokio::test]
async fn r1e_a_first_key_the_network_check_refuses_gets_its_refusal_on_both_paths() {
    let candidate = first_key_with(&format!("server:\n{CLEARTEXT_PUBLIC_URL}"));
    let premise = ask(&Gw::start(&starter(&[])), &candidate);
    assert!(
        matches!(premise, Waiting::Yes { .. }),
        "premise: {premise:?}"
    );
    let (class, reason, reload) = refused_by_both(&candidate).await;
    assert_eq!(class, RefusalClass::Posture, "{reason}");
    assert!(reason.contains("refusing to serve HTTP"), "{reason}");
    assert_eq!(reason, reload, "the writer and the reload say the same");
}

/// R1-e2: the same network fault in a first key whose own start would be
/// refused (two replicas with the modern protocol), so the question answers
/// Faulty. Both paths give the network check's refusal, never the start
/// check's text. Red at base: the writer answers Invalid with the start text.
#[tokio::test]
async fn r1e2_a_faulty_first_key_the_network_check_refuses_gets_its_refusal_on_both_paths() {
    let candidate = first_key_with(&format!(
        "server:\n  replicas: 2\n  modern_protocol: true\n{CLEARTEXT_PUBLIC_URL}"
    ));
    let premise = ask(&Gw::start(&starter(&[])), &candidate);
    assert!(
        matches!(premise, Waiting::Faulty { .. }),
        "premise: {premise:?}"
    );
    let (class, reason, reload) = refused_by_both(&candidate).await;
    assert_eq!(class, RefusalClass::Posture, "{reason}");
    assert!(reason.contains("refusing to serve HTTP"), "{reason}");
    assert!(!reason.contains("replicas"), "{reason}");
    assert_eq!(reason, reload, "the writer and the reload say the same");
}
