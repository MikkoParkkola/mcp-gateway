// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Each refusal has its own test; the first red row cannot hide the rest.
use super::test_support::{BASE, Route, client, decode};
use super::*;
use crate::config_persistence::keyedit::{GiveUp, Segment};
use crate::config_reload::ui_fields::FieldId;
use crate::config_reload::{
    BusyReason, Patch, PatchStep, PreviewRefused, Shown, UiPreview, UiRefused,
};
use crate::config_reload::{FileRevision, RefusalClass};
use axum::http::{StatusCode, header::RETRY_AFTER};

const CANARY: &str = "answer-payload-canary";
fn field() -> FieldId {
    FieldId::of("environment").expect("field")
}
fn patch() -> Patch {
    Patch {
        code: GiveUp::Anchor,
        reason: CANARY.into(),
        line: None,
        steps: vec![PatchStep::SetSecret {
            path: vec![
                Segment::Key("auth".into()),
                Segment::Key("bearer_token".into()),
            ],
        }],
    }
}
async fn check(refusal: UiRefused, asked: Asked, status: StatusCode, code: &str, retry: bool) {
    let response = answer(refusal, asked);
    assert_eq!(response.status(), status, "shared answer status");
    assert_eq!(response.headers().contains_key(RETRY_AFTER), retry);
    if retry {
        let header = response.headers().get(RETRY_AFTER).expect("Retry-After");
        let seconds = header
            .to_str()
            .expect("ASCII")
            .parse::<u64>()
            .expect("retry seconds");
        assert!(seconds > 0);
        if status == StatusCode::CONFLICT {
            assert_eq!(seconds, 1, "a refusal that clears by itself: retry in 1 s");
        }
    }
    let (_, body) = decode(response).await;
    assert_eq!(body["error"], code, "{body}");
    if matches!(
        code,
        "the config write is recovering; retry"
            | "the config is being written; retry"
            | "the secret store is busy; retry"
            | "the secret store did not answer; retry"
            | "the secret store refused the value"
    ) {
        assert_eq!(body, json!({"error": code}));
    }
    assert!(
        !body.to_string().contains(CANARY),
        "free text escaped: {body}"
    );
}
macro_rules! row {
    ($name:ident, $refusal:expr, $status:ident, $code:expr, $retry:expr) => {
        row!($name, Save, $refusal, $status, $code, $retry);
    };
    ($name:ident, $asked:ident, $refusal:expr, $status:ident, $code:expr, $retry:expr) => {
        #[doc = concat!("Red oracle: ", stringify!($name), " maps to ", stringify!($status), ", its code and retry contract, without payload text.")]
        #[tokio::test]
        async fn $name() { check($refusal, Asked::$asked, StatusCode::$status, $code, $retry).await; }
    };
}
row!(
    wrong_kind,
    UiRefused::WrongKind(field()),
    UNPROCESSABLE_ENTITY,
    "wrong_kind",
    false
);
row!(
    bad_value,
    UiRefused::BadValue(field(), CANARY.into()),
    UNPROCESSABLE_ENTITY,
    "bad_value",
    false
);
row!(
    bad_param,
    UiRefused::BadParam(field(), CANARY.into()),
    UNPROCESSABLE_ENTITY,
    "bad_param",
    false
);
row!(
    invalid,
    UiRefused::Invalid(CANARY.into()),
    UNPROCESSABLE_ENTITY,
    "invalid",
    false
);
row!(
    posture,
    UiRefused::ReloadRefused {
        class: RefusalClass::Posture
    },
    CONFLICT,
    "posture_refused",
    false
);
row!(
    reload_invalid,
    UiRefused::ReloadRefused {
        class: RefusalClass::Invalid
    },
    UNPROCESSABLE_ENTITY,
    "invalid",
    false
);
row!(
    shutting_down,
    UiRefused::ReloadRefused {
        class: RefusalClass::ShuttingDown
    },
    SERVICE_UNAVAILABLE,
    "shutting_down",
    true
);
row!(
    internal,
    UiRefused::ReloadRefused {
        class: RefusalClass::Internal
    },
    INTERNAL_SERVER_ERROR,
    "failed",
    false
);
row!(
    unsupported,
    UiRefused::Unsupported(CANARY.into()),
    CONFLICT,
    "unsupported",
    false
);
row!(
    no_audit_log,
    UiRefused::NoAuditLog,
    CONFLICT,
    "audit_log_required",
    false
);
row!(
    audit_refused,
    UiRefused::AuditRefused,
    SERVICE_UNAVAILABLE,
    "audit_log_required",
    false
);
row!(
    writer_refused,
    UiRefused::WriterRefused,
    CONFLICT,
    "failed",
    false
);
row!(
    unprovable,
    UiRefused::Unprovable(patch()),
    UNPROCESSABLE_ENTITY,
    "not_in_place",
    false
);
row!(
    stale,
    UiRefused::Stale(Box::new(UiPreview {
        revision: FileRevision::of(b"current"),
        shown: Shown::Patch(patch())
    })),
    CONFLICT,
    "stale",
    false
);
row!(
    stale_unpreviewable,
    UiRefused::StaleUnpreviewable(CANARY.into()),
    CONFLICT,
    "stale",
    true
);
row!(
    recovering,
    UiRefused::Preview(PreviewRefused::Recovering),
    CONFLICT,
    "the config write is recovering; retry",
    true
);
row!(
    recovering_on_the_diff,
    Diff,
    UiRefused::Preview(PreviewRefused::Recovering),
    SERVICE_UNAVAILABLE,
    "the config write is recovering; retry",
    true
);
row!(
    no_config_file,
    UiRefused::Preview(PreviewRefused::NoConfigFile),
    CONFLICT,
    "no_config_file",
    false
);
row!(
    untrusted,
    UiRefused::Preview(PreviewRefused::Untrusted(CANARY.into())),
    CONFLICT,
    "gateway.yaml could not be loaded",
    false
);
row!(
    unread,
    UiRefused::Preview(PreviewRefused::Unread(CANARY.into())),
    CONFLICT,
    "gateway.yaml could not be loaded",
    false
);
row!(
    untrusted_on_the_diff,
    Diff,
    UiRefused::Preview(PreviewRefused::Untrusted(CANARY.into())),
    SERVICE_UNAVAILABLE,
    "gateway.yaml could not be loaded",
    false
);
row!(
    unread_on_the_diff,
    Diff,
    UiRefused::Preview(PreviewRefused::Unread(CANARY.into())),
    SERVICE_UNAVAILABLE,
    "gateway.yaml could not be loaded",
    false
);
row!(
    busy,
    UiRefused::Busy(BusyReason::Locked),
    CONFLICT,
    "the config is being written; retry",
    true
);
// SAVE.5 (S5a-3): the vault lock's wait ran out before anything was written.
row!(
    vault_busy,
    UiRefused::Busy(BusyReason::Vault),
    CONFLICT,
    "the secret store is busy; retry",
    true
);
row!(
    busy_restart,
    UiRefused::Busy(BusyReason::Restart),
    CONFLICT,
    "a restart is being prepared; retry",
    true
);
row!(
    secret_timeout,
    UiRefused::SecretsRefused { timeout: true },
    SERVICE_UNAVAILABLE,
    "the secret store did not answer; retry",
    true
);
row!(
    secret_refused,
    UiRefused::SecretsRefused { timeout: false },
    UNPROCESSABLE_ENTITY,
    "the secret store refused the value",
    false
);
row!(
    failed,
    UiRefused::Failed(CANARY.into()),
    INTERNAL_SERVER_ERROR,
    "failed",
    false
);

async fn constructor(why: super::super::secret_slots::Unopened, status: StatusCode) {
    let Err(response) = secret_target(Err(why)) else {
        panic!("a failed open produced a target");
    };
    assert_eq!(
        response.headers().contains_key(RETRY_AFTER),
        status == StatusCode::SERVICE_UNAVAILABLE,
    );
    let (got, body) = decode(*response).await;
    if status == StatusCode::SERVICE_UNAVAILABLE {
        assert_eq!(
            body,
            json!({"error": "the secret store did not answer; retry"})
        );
    }
    assert_eq!(got, status, "{body}");
    assert!(!body.to_string().contains(CANARY));
}
/// Red oracle: an unavailable opener is 422.
#[tokio::test]
async fn unopened_unavailable() {
    constructor(
        super::super::secret_slots::Unopened::Unavailable,
        StatusCode::UNPROCESSABLE_ENTITY,
    )
    .await;
}
/// Red oracle: an operational opener failure is 500.
#[tokio::test]
async fn unopened_failed() {
    constructor(
        super::super::secret_slots::Unopened::Failed,
        StatusCode::INTERNAL_SERVER_ERROR,
    )
    .await;
}
/// Red oracle: a timed-out opener is 503.
#[tokio::test]
async fn unopened_timed_out() {
    constructor(
        super::super::secret_slots::Unopened::TimedOut,
        StatusCode::SERVICE_UNAVAILABLE,
    )
    .await;
}
/// Red oracle: a vault error is 500 and never includes its diagnostic payload.
#[tokio::test]
async fn vault_failed() {
    let dir = tempfile::tempdir().expect("dir");
    let store: super::super::secret_slots::Store =
        Arc::new(crate::secret_store::FilesStore::new(dir.path()));
    let Err(response) = secret_target(Ok((
        store,
        Err(crate::secret_store::StoreError::Failed(CANARY.into())),
    ))) else {
        panic!("a failed vault produced a target");
    };
    let (status, body) = decode(*response).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert!(!body.to_string().contains(CANARY));
}

/// SAVE.6 (S6b): an unopenable vault answers 500 and logs the word
/// `vault_open`, never what the opener said.
#[test]
fn s6b_a_vault_that_cannot_open_logs_its_word() {
    let scratch = tempfile::tempdir().expect("scratch dir");
    let files = crate::secret_store::FilesStore::new(scratch.path());
    let damaged = crate::secret_store::StoreError::Failed(CANARY.into());
    let openings = [
        Ok((
            Arc::new(files) as super::super::secret_slots::Store,
            Err(damaged),
        )),
        Err(super::super::secret_slots::Unopened::Failed),
    ];
    for opening in openings {
        let mut answered = None;
        let warns = crate::test_log_capture::warn_variants(|| {
            answered = secret_target(opening).err().map(|r| r.status());
        });
        assert_eq!(answered, Some(StatusCode::INTERNAL_SERVER_ERROR));
        let words: Vec<&str> = warns.iter().map(|(word, _)| word.as_str()).collect();
        assert_eq!(words, ["vault_open"], "{warns:?}");
        assert!(
            warns.iter().all(|(_, line)| !line.contains(CANARY)),
            "{warns:?}"
        );
    }
}

/// SAVE.6 (S6c, reload half): an internal reload failure stays told apart in
/// the refusal warn, by variant and by class.
#[test]
fn s6c_an_internal_reload_failure_logs_its_class() {
    let refusal = UiRefused::ReloadRefused {
        class: RefusalClass::Internal,
    };
    let warns = crate::test_log_capture::warn_variants(|| {
        drop(answer_for(refusal, &[], Asked::Save));
    });
    let words: Vec<&str> = warns.iter().map(|(word, _)| word.as_str()).collect();
    assert_eq!(words, ["reload_refused"], "{warns:?}");
    assert!(warns[0].1.contains("Internal"), "{warns:?}");
}

/// SAVE.6 (S6d, glm code seat): a vault lock wait's 409 logs the busy word,
/// never "failed", so a lock wait is told apart from a write that failed.
#[test]
fn s6d_a_vault_busy_refusal_logs_the_busy_word() {
    let warns = crate::test_log_capture::warn_variants(|| {
        drop(answer_for(
            UiRefused::Busy(BusyReason::Vault),
            &[],
            Asked::Save,
        ));
    });
    let words: Vec<&str> = warns.iter().map(|(word, _)| word.as_str()).collect();
    assert_eq!(words, ["busy"], "{warns:?}");
}

/// A save with no reload context attempted nothing: through the save handler, 409,
/// no Retry-After, gateway.yaml unchanged. The diff route, a read, keeps the 503 below.
#[tokio::test]
async fn reload_not_enabled_on_a_write() {
    let route = Route::new(BASE).await.without_reload().await;
    let before = route.text();
    let body = route.saved_body(&json!([])).to_string();
    let response = route.response(true, &body, client(true)).await;
    assert!(!response.headers().contains_key(RETRY_AFTER));
    let (status, body) = decode(response).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(
        body,
        json!({"error": "Config reload is not enabled on this gateway"})
    );
    assert_eq!(route.text(), before, "gateway.yaml unchanged");
}

#[tokio::test]
async fn reload_not_enabled() {
    let route = Route::new(BASE).await.without_reload().await;
    let body = json!({"fields": []}).to_string();
    let response = route.response(false, &body, client(true)).await;
    assert!(!response.headers().contains_key(RETRY_AFTER));
    let (status, body) = decode(response).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(
        body,
        json!({"error": "Config reload is not enabled on this gateway"})
    );
}

/// Review r1 (kimi): a writer refusal keeps the failed write's body byte for
/// byte; only its status moves, from 500 to the refusal's 409.
#[tokio::test]
async fn a_writer_refusal_keeps_the_failed_write_body() {
    let refused = answer(UiRefused::WriterRefused, Asked::Save);
    let failed = answer(UiRefused::Failed(FAILED.to_owned()), Asked::Save);
    assert_eq!(refused.status(), StatusCode::CONFLICT);
    assert_eq!(failed.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!refused.headers().contains_key(RETRY_AFTER));
    let (_, refused) = decode(refused).await;
    let (_, failed) = decode(failed).await;
    assert_eq!(refused, failed);
}
