// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! MIK-7938: a task notification's delivery record names the listener's
//! verified grant subject, as its `tasks/get` and invocation records do.

use std::sync::Arc;

use serde_json::{Value, json};

use super::{RecoveryCaller, task_frames};
use crate::gateway::auth::AuthenticatedClient;
use crate::identity_grants::GrantSubject;
use crate::protocol::RequestId;
use crate::protocol::subscriptions::SubscriptionId;
use crate::security::TransparencyLogger;
use crate::security::transparency_log::TransparencyLogConfig;

#[tokio::test]
async fn a_task_frame_record_names_the_listener_subject() {
    let (state, _store) = crate::gateway::router::tests::test_router_app_state().await;
    let dir = crate::test_dir_keep::kept_tempdir();
    let path = dir.path().join("audit.jsonl");
    let log = Arc::new(
        TransparencyLogger::open(Arc::new(TransparencyLogConfig {
            enabled: true,
            path: path.to_string_lossy().into_owned(),
            key_id: "t7938".to_string(),
            ..TransparencyLogConfig::default()
        }))
        .expect("open log"),
    );
    let mut app = Arc::try_unwrap(state).unwrap_or_else(|_| panic!("fixture state is exclusive"));
    let mut meta =
        Arc::try_unwrap(app.meta_mcp).unwrap_or_else(|_| panic!("fixture meta is exclusive"));
    meta.enable_transparency_log(log);
    app.meta_mcp = Arc::new(meta);
    let state = Arc::new(app);

    let reader = AuthenticatedClient {
        previous_secret: false,
        quota_principal: None,
        name: "anonymous".to_string(),
        rate_limit: 0,
        backends: vec![],
        allowed_tools: None,
        denied_tools: None,
        admin: false,
        // MIK-6704.IDENT.1a: a synthetic fixture, not an authorization path.
        principal: crate::gateway::record_principal::InternalPrincipal::new(
            "anonymous".to_string(),
        ),
        authenticated: false,
        credential_kind: crate::security::audit::CredentialKind::ApiKey,
    };
    let generation = state.live_config.generation();
    let caller = RecoveryCaller {
        generation: &generation,
        client: Some(&reader),
        oauth_agent_identity: None,
        cert_identity: None,
        api_key_name: None,
        agent_id: None,
        agent_declared: None,
        grant_subject: Some(GrantSubject::for_test(
            "mtls",
            "spiffe://example.invalid/t7938",
            None,
        )),
        verified_identity: None,
        admin: crate::gateway::authz::AdminStanding::None,
        input_capabilities: crate::protocol::meta::Declared::NONE,
        session_id: None,
    };
    let frames = task_frames(&state, "owner-7938", &caller);
    let notification = json!({"jsonrpc": "2.0", "method": "notifications/tasks",
                              "params": {"taskId": "t-7938", "status": "working"}});
    let frame = frames
        .frame(
            &notification,
            &SubscriptionId::of_request(RequestId::Number(1)),
            &reader,
        )
        .await
        .expect("a frame is built");
    let sent = frame.frame.clone();
    assert!(
        frame.delivery.delivered(&sent).await,
        "the frame is delivered"
    );

    let record = std::fs::read_to_string(&path)
        .expect("the log is written")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("log line is JSON"))
        .find(|row| row["response_stage"] == "notification_delivered")
        .expect("the frame's delivery is on the log");
    assert_eq!(record["who"]["authority"], "mtls", "{record}");
    assert_eq!(
        record["who"]["subject"], "spiffe://example.invalid/t7938",
        "{record}"
    );
    assert_eq!(record["caller"], "anonymous", "{record}");
}

/// The `notification_delivered` record of one task frame built for an
/// API-key reader whose previous-secret match is `previous_secret`, and
/// delivered, on a fixture state with a transparency log.
async fn delivered_frame_record(previous_secret: bool) -> Value {
    let (state, _store) = crate::gateway::router::tests::test_router_app_state().await;
    let dir = crate::test_dir_keep::kept_tempdir();
    let path = dir.path().join("audit.jsonl");
    let log = Arc::new(
        TransparencyLogger::open(Arc::new(TransparencyLogConfig {
            enabled: true,
            path: path.to_string_lossy().into_owned(),
            key_id: "t8672".to_string(),
            ..TransparencyLogConfig::default()
        }))
        .expect("open log"),
    );
    let mut app = Arc::try_unwrap(state).unwrap_or_else(|_| panic!("fixture state is exclusive"));
    let mut meta =
        Arc::try_unwrap(app.meta_mcp).unwrap_or_else(|_| panic!("fixture meta is exclusive"));
    meta.enable_transparency_log(log);
    app.meta_mcp = Arc::new(meta);
    let state = Arc::new(app);

    let reader = AuthenticatedClient {
        previous_secret,
        quota_principal: None,
        name: "frame-key-8672".to_string(),
        rate_limit: 0,
        backends: vec![],
        allowed_tools: None,
        denied_tools: None,
        admin: false,
        principal: crate::gateway::auth::principal_of("mik-8672-frame-key"),
        authenticated: true,
        credential_kind: crate::security::audit::CredentialKind::ApiKey,
    };
    let generation = state.live_config.generation();
    let caller = RecoveryCaller {
        generation: &generation,
        client: Some(&reader),
        oauth_agent_identity: None,
        cert_identity: None,
        api_key_name: Some(reader.name.as_str()),
        agent_id: None,
        agent_declared: None,
        grant_subject: None,
        verified_identity: None,
        admin: crate::gateway::authz::AdminStanding::None,
        input_capabilities: crate::protocol::meta::Declared::NONE,
        session_id: None,
    };
    // W3c-cap, the resume half (erratum 4): the owned context a `tasks/update`
    // resume builds from THIS request copies its own previous-secret match.
    assert_eq!(
        super::update_caller(&state, "owner-8672", None, &caller).previous_secret_for_test(),
        previous_secret,
        "update_caller dropped the request's own match"
    );
    let frames = task_frames(&state, "owner-8672", &caller);
    let notification = json!({"jsonrpc": "2.0", "method": "notifications/tasks",
                              "params": {"taskId": "t-8672", "status": "working"}});
    let frame = frames
        .frame(
            &notification,
            &SubscriptionId::of_request(RequestId::Number(1)),
            &reader,
        )
        .await
        .expect("a frame is built");
    let sent = frame.frame.clone();
    assert!(
        frame.delivery.delivered(&sent).await,
        "the frame is delivered"
    );

    std::fs::read_to_string(&path)
        .expect("the log is written")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("log line is JSON"))
        .find(|row| row["response_stage"] == "notification_delivered")
        .expect("the frame's delivery is on the log")
}

/// C4 (MIK-8672): a task frame delivery names the API-key credential.
#[tokio::test]
async fn a_task_frame_delivery_names_the_api_key_credential() {
    let record = delivered_frame_record(false).await;
    assert_eq!(record["who"]["credential_kind"], "api_key", "{record}");
    let principal = crate::gateway::auth::principal_of("mik-8672-frame-key");
    let keyed = principal.record_form(&crate::gateway::record_principal::test_record_key());
    assert_eq!(record["who"]["principal"], keyed.as_str(), "{record}");
}

/// W3c-cap, the resume half (erratum 4), named on its own: a `tasks/update`
/// resume builds its owned context from THIS request and copies its own
/// previous-secret match, true and false. The assertion sits in
/// [`delivered_frame_record`], where the request's fixture is built; the false
/// half also rejects a copy stuck at true. Its red is the planted fault
/// MW3c-d (the resume passes `false`), which the true half rejects.
#[tokio::test]
async fn w3c_cap_a_resume_copies_the_requests_match() {
    for flag in [true, false] {
        let _ = delivered_frame_record(flag).await;
    }
}

/// W3t (ROTATE.2, erratum 3): a task frame's delivery record carries the
/// match of the reader it was built for; the twin, the same reader with the
/// flag false, has none. The record is the API-key reader's (premise).
#[tokio::test]
async fn w3t_a_task_frame_delivery_carries_the_readers_flag() {
    for flag in [true, false] {
        let record = delivered_frame_record(flag).await;
        let who = &record["who"];
        assert_eq!(who["credential_kind"], "api_key", "premise: {record}");
        if flag {
            assert_eq!(who["previous_secret"], true, "unflagged: {record}");
        } else {
            assert!(who.get("previous_secret").is_none(), "flagged: {record}");
        }
    }
}
