// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `task_intent_for_call`: the three answers that are not "build a task" and
//! the caller-identity refusal that guards the durable record.

use serde_json::json;

use super::owner::task_owner_key;
use super::{TaskIntentRequest, task_intent_for_call};
use crate::config::AuthConfig;
use crate::gateway::auth::AuthenticatedClient;
use crate::gateway::router::tests::test_router_app_state_with_auth;
use crate::identity_grants::GrantSubject;
use crate::protocol::RequestId;
use crate::protocol::meta::Declared;
use crate::protocol::mrtr::RetryFields;

const TOOL: &str = "gateway_invoke";

fn request<'a>(
    arguments: &'a serde_json::Value,
    retry: &'a RetryFields,
    is_modern: bool,
) -> TaskIntentRequest<'a> {
    TaskIntentRequest {
        tool_name: TOOL,
        arguments,
        is_modern,
        retry,
        verified_identity: None,
        owner: "owner-a",
        client: None,
        oauth_agent_identity: None,
        cert_identity: None,
        api_key_name: None,
        agent_id: None,
        agent_declared: None,
        grant_subject: None,
        admin: crate::gateway::authz::AdminStanding::None,
        scope: crate::gateway::meta_mcp::InvokeScope {
            authorizer: &crate::gateway::authz::AllowAll,
            admin: crate::gateway::authz::AdminStanding::None,
            api_key_name: None,
            grant_key: None,
            agent_id: None,
            grant_subject: None,
            caller: crate::identity_propagation::CallerProof::Anonymous,
        },
        input_capabilities: Declared::default(),
        session_id: None,
        protocol_revision: None,
        surface_request: crate::gateway::recovery::SurfaceRequest::Configured,
    }
}

fn keyed() -> RetryFields {
    RetryFields {
        idempotency_key: Some("key-1".to_string()),
        ..RetryFields::default()
    }
}

async fn state(auth_enabled: bool) -> std::sync::Arc<crate::gateway::router::AppState> {
    let auth = AuthConfig {
        enabled: auth_enabled,
        ..AuthConfig::default()
    };
    test_router_app_state_with_auth(&auth).await.0
}

/// Err(code, message) of a refusal; `None` for any other outcome.
fn refusal(
    outcome: Result<
        Option<crate::gateway::task_service::TaskIntent>,
        Box<crate::protocol::JsonRpcResponse>,
    >,
) -> Option<(i32, String)> {
    let response = outcome.err()?;
    let error = response.error?;
    Some((error.code, error.message))
}

#[tokio::test]
async fn a_pre_task_revision_never_builds_a_task() {
    let state = state(false).await;
    let (args, retry) = (json!({}), keyed());
    let outcome = task_intent_for_call(&state, RequestId::Number(1), request(&args, &retry, false));
    assert!(matches!(outcome, Ok(None)));
}

#[tokio::test]
async fn a_resumed_call_is_not_a_new_task() {
    let state = state(false).await;
    let args = json!({});
    for retry in [
        RetryFields {
            request_state: Some("sealed".to_string()),
            ..keyed()
        },
        RetryFields {
            input_responses: Some(json!({})),
            ..keyed()
        },
    ] {
        let outcome =
            task_intent_for_call(&state, RequestId::Number(2), request(&args, &retry, true));
        assert!(matches!(outcome, Ok(None)));
    }
}

#[tokio::test]
async fn auth_on_with_an_empty_owner_refuses_task_creation() {
    let state = state(true).await;
    let (args, retry) = (json!({}), keyed());
    let unattributed = TaskIntentRequest {
        owner: "",
        ..request(&args, &retry, true)
    };
    let outcome = task_intent_for_call(&state, RequestId::Number(3), unattributed);
    let (code, message) = refusal(outcome).expect("a refusal");
    assert_eq!(code, -32600);
    assert_eq!(message, "task creation requires an authenticated caller");
}

/// MIK-7967: an API-key caller has no OIDC identity but does have an owner
/// (`credential:<principal>`); that owner is what the record answers to.
#[tokio::test]
async fn auth_on_with_a_credential_owner_and_no_identity_is_not_refused() {
    let state = state(true).await;
    let (args, retry) = (json!({}), keyed());
    let api_key_caller = TaskIntentRequest {
        owner: "credential:alpha",
        ..request(&args, &retry, true)
    };
    let outcome = task_intent_for_call(&state, RequestId::Number(4), api_key_caller);
    assert!(
        matches!(outcome, Ok(Some(_))),
        "an owned caller gets a task intent"
    );
}

#[tokio::test]
async fn auth_off_builds_a_task_for_a_keyed_call() {
    let state = state(false).await;
    let (args, retry) = (json!({}), keyed());
    let outcome = task_intent_for_call(&state, RequestId::Number(4), request(&args, &retry, true));
    assert!(matches!(outcome, Ok(Some(_))));
}

fn key_holder(principal: &str) -> AuthenticatedClient {
    AuthenticatedClient {
        previous_secret: false,
        quota_principal: None,
        name: principal.to_string(),
        rate_limit: 0,
        backends: vec!["*".to_string()],
        allowed_tools: None,
        denied_tools: None,
        admin: false,
        // MIK-6704.IDENT.1a: a synthetic fixture, not an authorization path.
        principal: crate::gateway::record_principal::InternalPrincipal::new(principal.to_string()),
        authenticated: true,
        credential_kind: crate::security::audit::CredentialKind::ApiKey,
    }
}

fn named(subject: &str) -> GrantSubject {
    GrantSubject::for_test("corp-sso".to_string(), subject.to_string(), None)
}

/// MIK-7967: distinct keys own apart, a proven subject splits one shared key,
/// and a subject with no credential owns nothing.
#[test]
fn task_owner_key_separates_keys_and_subjects_but_never_stands_in_for_a_key() {
    let (alpha, bravo) = (key_holder("alpha"), key_holder("bravo"));
    let (alice, bob) = (named("alice"), named("bob"));
    let no_subject = crate::gateway::router::identity::subject_key(None, None);
    let alice_proven = crate::gateway::router::identity::subject_key(Some(&alice), None);
    let bob_proven = crate::gateway::router::identity::subject_key(Some(&bob), None);
    assert_eq!(
        task_owner_key(no_subject.as_deref(), Some(&alpha)),
        "credential:alpha"
    );
    assert_ne!(
        task_owner_key(no_subject.as_deref(), Some(&alpha)),
        task_owner_key(no_subject.as_deref(), Some(&bravo)),
        "two keys own apart"
    );
    let alices = task_owner_key(alice_proven.as_deref(), Some(&alpha));
    assert!(alices.starts_with("subject:"), "{alices}");
    assert_ne!(
        alices,
        task_owner_key(bob_proven.as_deref(), Some(&alpha)),
        "two subjects behind one key own apart"
    );
    assert_eq!(
        task_owner_key(alice_proven.as_deref(), None),
        "",
        "no key, no owner"
    );
}

/// S3b1 premise (MIK-8293, lead ruling): an API-key task's worker carries its
/// owner, `credential:<principal>`, as its credential principal, while the live
/// caller carries the bare principal. S3b1 drives those two spellings directly,
/// so this pins that production builds them: the owner from `task_owner_key`,
/// the worker context from `task_intent_for_call`, as the task route does.
#[tokio::test]
async fn s3b1_premise_a_key_holders_task_worker_carries_the_prefixed_owner() {
    let state = state(true).await;
    let (args, retry) = (json!({}), keyed());
    let client = key_holder("digest-alice");
    let proven = crate::gateway::router::identity::subject_key(None, None);
    let owner = task_owner_key(proven.as_deref(), Some(&client));
    let api_key_caller = TaskIntentRequest {
        owner: &owner,
        client: Some(&client),
        ..request(&args, &retry, true)
    };
    let Ok(Some(intent)) = task_intent_for_call(&state, RequestId::Number(4), api_key_caller)
    else {
        panic!("setup: an API-key caller gets a task intent");
    };
    assert_eq!(
        intent.owned.credential_principal_for_test(),
        format!(
            "{}{}",
            crate::gateway::auth::CREDENTIAL_OWNER_PREFIX,
            client.principal.storage_form()
        ),
        "the task worker's principal is not the prefixed owner S3b1 assumes"
    );
}

/// W3c-cap, the intake half (erratum 4): the owned context a task-augmented
/// call builds for its worker copies the request's own previous-secret match,
/// true and false. Its red is the planted fault MW3c-c (the intake passes
/// `false`), which the true half rejects.
#[tokio::test]
async fn w3c_cap_a_tasks_owned_context_copies_the_requests_match() {
    let state = state(true).await;
    let (args, retry) = (json!({}), keyed());
    for flagged in [true, false] {
        let mut client = key_holder("digest-alice");
        client.previous_secret = flagged;
        let proven = crate::gateway::router::identity::subject_key(None, None);
        let owner = task_owner_key(proven.as_deref(), Some(&client));
        let caller = TaskIntentRequest {
            owner: &owner,
            client: Some(&client),
            ..request(&args, &retry, true)
        };
        let Ok(Some(intent)) = task_intent_for_call(&state, RequestId::Number(5), caller) else {
            panic!("premise ({flagged}): an API-key caller gets a task intent");
        };
        assert_eq!(
            intent.owned.previous_secret_for_test(),
            flagged,
            "the task's owned context changed the request's match"
        );
    }
}
