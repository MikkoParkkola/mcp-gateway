// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! MCP protocol handlers for prompts and logging.
//!
//! Implements `prompts/list`, `prompts/get`, `logging/setLevel`, and
//! `current_log_level`.
//!
//! Gateway-owned meta-prompts (names prefixed `gateway/`) are served inline
//! without forwarding to any backend, prepended to every `prompts/list`
//! response so clients always find them first.

use crate::error::rpc_codes::INVALID_PARAMS;
use futures::future::join_all;
use serde_json::{Value, json};
use tracing::{debug, warn};

use crate::protocol::{
    Content, JsonRpcResponse, LoggingLevel, LoggingSetLevelParams, Prompt, PromptArgument,
    PromptMessage, PromptsListResult, RequestId,
};

use super::super::meta_mcp_helpers::{extract_nested_optional_str, missing_parameter_response};
use super::{CallerStanding, MetaMcp};
use crate::gateway::meta_mcp_tool_defs::MetaToolExposure;
use crate::gateway::recovery::SurfaceRequest;

// ============================================================================
// Gateway-owned meta-prompts (served inline — no backend required)
// ============================================================================

/// Metadata for all gateway-owned static meta-prompts.
///
/// Names use a bare `gateway/` prefix (no backend component) so the
/// routing logic in `handle_prompts_get` can distinguish them without
/// splitting on `/` in a way that would conflict with backend names.
fn gateway_prompts() -> [Prompt; 2] {
    [
        Prompt {
            name: "gateway/gateway-discover".to_string(),
            title: Some("Discover Gateway Tools".to_string()),
            description: Some(
                "Walk through finding the right tool for a task using the search-first pattern."
                    .to_string(),
            ),
            arguments: vec![PromptArgument {
                name: "task".to_string(),
                description: Some("What you are trying to accomplish".to_string()),
                required: true,
            }],
        },
        Prompt {
            name: "gateway/gateway-compose".to_string(),
            title: Some("Compose a Gateway Workflow".to_string()),
            description: Some(
                "Build a multi-step workflow using composition chains and gateway tools."
                    .to_string(),
            ),
            arguments: vec![PromptArgument {
                name: "goal".to_string(),
                description: Some("The end-to-end outcome you want to achieve".to_string()),
                required: true,
            }],
        },
    ]
}

/// Prefix used to identify gateway-owned prompts in routing.
const GATEWAY_PROMPT_PREFIX: &str = "gateway/";

/// One message from the user with `text`.
fn user_message(text: String) -> Vec<PromptMessage> {
    vec![PromptMessage {
        role: "user".to_string(),
        content: Content::Text {
            text,
            annotations: None,
        },
    }]
}

/// The steps that are there, one to a line and numbered.
fn numbered(steps: impl IntoIterator<Item = Option<String>>) -> String {
    let lines = steps.into_iter().flatten().enumerate();
    let lines: Vec<String> = lines
        .map(|(n, step)| format!("{}. {step}", n + 1))
        .collect();
    lines.join("\n")
}

/// Serve the `gateway-discover` prompt for a given task.
fn discover_prompt_messages(task: &str, shown: &MetaToolExposure) -> Vec<PromptMessage> {
    let search = shown.search_tool();
    let intro = search.zip(shown.call_tool()).map(|(search, call)| {
        format!(
            "Please use {search} to find relevant tools, then call {call} with the best match.\n\n"
        )
    });
    let steps = numbered([
        search.map(|search| format!("Call {search}(query=\"<keyword from the task>\")")),
        search.map(|_| "Pick the best match from the results".to_owned()),
        shown
            .call_example("<server>", "<tool>")
            .map(|call| format!("Call {call}")),
        Some("Report the result".to_owned()),
    ]);
    let intro = intro.unwrap_or_default();
    user_message(format!("I want to: {task}\n\n{intro}Steps:\n{steps}"))
}

/// Serve the `gateway-compose` prompt for a given goal.
fn compose_prompt_messages(goal: &str, shown: &MetaToolExposure) -> Vec<PromptMessage> {
    let search = shown.search_tool();
    // Only this search answers with "chains_with".
    let chains = search == Some("gateway_search_tools");
    let via = shown.call_tool().map(|call| format!(" via {call}"));
    let steps = numbered([
        search.map(|search| format!("Call {search} to find candidate tools for each step")),
        chains.then(|| {
            "Check \"chains_with\" hints in results to find pre-defined composition paths"
                .to_owned()
        }),
        Some(format!(
            "Execute each step{}, feeding outputs into subsequent steps",
            via.unwrap_or_default()
        )),
        shown
            .is_exposed("gateway_cost_report")
            .then(|| "Use gateway_cost_report() at the end to summarise spend".to_owned()),
    ]);
    let advice = if chains {
        "\n\nPrefer composition chains over ad-hoc sequences when they are available."
    } else {
        ""
    };
    user_message(format!(
        "Build a multi-step workflow to: {goal}\n\n\
         Use gateway tools as building blocks:\n{steps}{advice}"
    ))
}

/// Try to serve a gateway-owned meta-prompt by name.
///
/// Returns `Some(JsonRpcResponse)` when the name matches a known prompt;
/// `None` when the name refers to a backend prompt and should be routed normally.
fn try_serve_gateway_prompt(
    id: RequestId,
    name: &str,
    arguments: Option<&Value>,
    shown: &MetaToolExposure,
) -> Option<JsonRpcResponse> {
    let messages = match name {
        "gateway/gateway-discover" => {
            let task =
                extract_nested_optional_str(arguments, "task").unwrap_or("complete the task");
            discover_prompt_messages(task, shown)
        }
        "gateway/gateway-compose" => {
            let goal =
                extract_nested_optional_str(arguments, "goal").unwrap_or("accomplish the goal");
            compose_prompt_messages(goal, shown)
        }
        _ => return None,
    };
    Some(JsonRpcResponse::success(
        id,
        json!({ "messages": messages }),
    ))
}

impl MetaMcp {
    /// Handle `prompts/list` — gateway meta-prompts + aggregated backend prompts.
    ///
    /// Gateway-owned meta-prompts (names prefixed `gateway/`) are prepended so
    /// clients always discover them first.  Backend prompts are namespaced as
    /// `"backend_name/original_name"` so `prompts/get` can route them correctly.
    ///
    /// Per caller, on the same terms as `handle_resources_list`
    /// (MIK-7334.CATALOGUE.1): the caller `client` and `verified_identity`
    /// prove selects the pool slot each backend's prompt catalogue is fetched
    /// from and cached on.
    ///
    /// # Panics
    ///
    /// Panics if `PromptsListResult` fails to serialize to JSON, which cannot
    /// occur in practice as the type derives `Serialize` with no fallible fields.
    pub async fn handle_prompts_list(
        &self,
        id: RequestId,
        _params: Option<&Value>,
        client: Option<&crate::gateway::auth::AuthenticatedClient>,
        verified_identity: Option<&crate::key_server::oidc::VerifiedIdentity>,
    ) -> JsonRpcResponse {
        // Prepend gateway-owned meta-prompts (served inline, no backend required).
        let mut all_prompts: Vec<Prompt> = gateway_prompts().into();

        // Fetch all backends in parallel; skip ones that fail or time out.
        // The credential is resolved per backend BEFORE the fetch, and a
        // backend the caller may not see is dropped here (fail-closed = omit).
        let caller = Self::handler_proof(client, verified_identity);
        let mut credentialed = Vec::new();
        for backend in self
            .backends
            .all_for(crate::gateway::meta_mcp::scoped_backends::Unscoped::Visibility)
        {
            if crate::gateway::authz::authorize_backend(client, &backend.name).is_err() {
                continue;
            }
            if let Ok(credential) = self.catalogue_credential_for(&backend, caller).await {
                credentialed.push((backend, credential));
            }
        }
        let timeout = self.prompts_resources_fetch_timeout;
        let results = join_all(credentialed.iter().map(
            |(backend, (headers, binding))| async move {
                let fetch =
                    backend.get_prompts_for_binding_lent(binding.as_deref(), headers.clone());
                match tokio::time::timeout(timeout, fetch).await {
                    Ok(Ok(prompts)) => Ok(prompts.as_ref().clone()),
                    Ok(Err(e)) => Err(e),
                    Err(_elapsed) => Err(crate::Error::BackendTimeout(backend.name.clone())),
                }
            },
        ))
        .await;

        for ((backend, _), prompts) in credentialed.iter().zip(results) {
            match prompts {
                Ok(prompts) => {
                    for prompt in prompts {
                        let mut prompt = prompt;
                        prompt.name = format!("{}/{}", backend.name, prompt.name);
                        all_prompts.push(prompt);
                    }
                }
                Err(e) => {
                    warn!(
                        backend = %backend.name,
                        error = %e,
                        "Failed to fetch prompts from backend"
                    );
                }
            }
        }

        let result = PromptsListResult {
            prompts: all_prompts,
            next_cursor: None,
        };
        JsonRpcResponse::success_serialized(id, result)
    }

    /// One of the gateway's own prompts, naming the tools that every caller on
    /// `surface` is shown: no prompt is about an admin tool.
    fn own_prompt(
        &self,
        id: &RequestId,
        params: Option<&Value>,
        surface: SurfaceRequest,
    ) -> Option<JsonRpcResponse> {
        let name = extract_nested_optional_str(params, "name")
            .filter(|name| name.starts_with(GATEWAY_PROMPT_PREFIX))?;
        let arguments = params.and_then(|p| p.get("arguments"));
        let counts = self.backend_counts();
        let shown = self.shown_meta_tools(CallerStanding::Standard, surface, counts);
        try_serve_gateway_prompt(id.clone(), name, arguments, &shown)
    }

    /// [`Self::handle_prompts_get`] for a request that may ask for the
    /// two-tool mode itself.
    pub(crate) async fn handle_prompts_get_on(
        &self,
        (id, surface): (RequestId, SurfaceRequest),
        params: Option<&Value>,
        client: Option<&crate::gateway::auth::AuthenticatedClient>,
        verified_identity: Option<&crate::key_server::oidc::VerifiedIdentity>,
    ) -> JsonRpcResponse {
        if let Some(response) = self.own_prompt(&id, params, surface) {
            return response;
        }
        self.handle_prompts_get(id, params, client, verified_identity)
            .await
    }

    /// Handle `prompts/get` — gateway meta-prompts take priority, then backend routing.
    ///
    /// Names prefixed `gateway/` are served inline without a backend round-trip.
    /// All other names are routed using the `"backend_name/original_name"` convention,
    /// on the terms of [`Self::forward_for_caller`].
    pub async fn handle_prompts_get(
        &self,
        id: RequestId,
        params: Option<&Value>,
        client: Option<&crate::gateway::auth::AuthenticatedClient>,
        verified_identity: Option<&crate::key_server::oidc::VerifiedIdentity>,
    ) -> JsonRpcResponse {
        let Some(name) = extract_nested_optional_str(params, "name") else {
            return missing_parameter_response(&id, "name");
        };

        // Gateway-owned meta-prompts are served inline — no backend round-trip.
        if name.starts_with(GATEWAY_PROMPT_PREFIX) {
            if let Some(response) = self.own_prompt(&id, params, SurfaceRequest::Configured) {
                return response;
            }
            return JsonRpcResponse::error(
                Some(id),
                -32002,
                format!("Unknown gateway prompt: '{name}'"),
            );
        }

        let Some((backend_name, original_name)) = name.split_once('/') else {
            return JsonRpcResponse::error(
                Some(id),
                INVALID_PARAMS,
                format!(
                    "Invalid prompt name format: '{name}'. Expected 'backend_name/prompt_name'"
                ),
            );
        };

        // MIK-8387 S5: for a scoped key, a backend outside its scope answers as
        // a missing one; its scope refusal still writes the audit line.
        let grant = crate::gateway::authz::BackendGrant::of(client);
        if let Some(absence) = self.scoped(grant).absence(backend_name) {
            if absence == super::scoped_backends::Absence::OutOfScope {
                let _ = Self::scope_refusal(&id, backend_name, "prompts/get", client);
                // Outside the key's scope: refused, not merely missing, as the
                // tools/call gate records it.
                crate::gateway::delivery_facts::raise(
                    crate::gateway::delivery_facts::ResponseEffect::Refused,
                );
            }
            return backend_missing(id, backend_name);
        }
        // Scope first, on the name, for any other caller.
        if let Some(refused) = Self::scope_refusal(&id, backend_name, "prompts/get", client) {
            crate::gateway::delivery_facts::raise(
                crate::gateway::delivery_facts::ResponseEffect::Refused,
            );
            return refused;
        }
        let Some(backend) = self
            .scoped(crate::gateway::authz::BackendGrant::of(client))
            .scoped_get(backend_name)
        else {
            return backend_missing(id, backend_name);
        };

        let mut forward_params = json!({ "name": original_name });
        if let Some(arguments) = params.and_then(|p| p.get("arguments")) {
            forward_params["arguments"] = arguments.clone();
        }

        let credential = match self
            .prompt_credential(
                &id,
                &backend,
                Self::handler_proof(client, verified_identity),
            )
            .await
        {
            Ok(credential) => credential,
            Err(refused) => return *refused,
        };
        let empty = json!({"messages": []});
        self.forward_catalogue(
            id,
            &backend,
            ("prompts/get", forward_params),
            credential,
            empty,
        )
        .await
    }

    /// Handle `logging/setLevel` — store level and broadcast to all backends.
    ///
    /// Updates the gateway-wide log level and forwards the request to every
    /// running backend.  Backends that fail to accept the level are logged
    /// but do not cause the overall request to fail.
    ///
    /// Ungated here on purpose: the HTTP router refuses non-admin callers
    /// before calling this, and stdio is the operator's own process. A third
    /// caller must apply its own admin gate.
    pub async fn handle_logging_set_level(
        &self,
        id: RequestId,
        params: Option<&Value>,
    ) -> JsonRpcResponse {
        let level_params: LoggingSetLevelParams =
            match params.map(|p| serde_json::from_value::<LoggingSetLevelParams>(p.clone())) {
                Some(Ok(p)) => p,
                Some(Err(e)) => {
                    return JsonRpcResponse::error(
                        Some(id),
                        INVALID_PARAMS,
                        format!("Invalid logging/setLevel params: {e}"),
                    );
                }
                None => {
                    return JsonRpcResponse::error(
                        Some(id),
                        INVALID_PARAMS,
                        "Missing params for logging/setLevel",
                    );
                }
            };

        *self.log_level.write() = level_params.level;
        debug!(level = ?level_params.level, "Logging level updated");

        let forward_params = serde_json::to_value(&level_params).unwrap_or_else(|err| {
            warn!(error = %err, "failed to serialize logging/setLevel params for backend forwarding");
            json!({})
        });
        for backend in self
            .backends
            .all_for(crate::gateway::meta_mcp::scoped_backends::Unscoped::Background)
        {
            // INV-2 (ADR-008): never drive the gateway-held OAuth token to an
            // isolated backend on behalf of an arbitrary caller on a multi-user
            // gateway. Skip isolated backends (MIK-6742 leak class).
            if self.meta_route_isolation_refused(&backend) {
                continue;
            }
            // The 2026-07-28 revision removed this method, and the backend
            // refuses it before the wire for a peer that speaks it (MIK-8186:
            // judged after that slot's own start). Such peers are skipped
            // quietly: the caller asked the gateway to set its own level, which
            // it did, and one backend that cannot be told is not a failure.
            if let Err(e) = backend
                .request("logging/setLevel", Some(forward_params.clone()))
                .await
                && crate::backend::removed_method_refusal_message(&e).is_none()
            {
                warn!(
                    backend = %backend.name,
                    error = %e,
                    "Failed to forward logging/setLevel to backend"
                );
            }
        }

        JsonRpcResponse::success(id, json!({}))
    }

    /// Get the current gateway-wide logging level.
    #[must_use]
    #[allow(dead_code)]
    pub fn current_log_level(&self) -> LoggingLevel {
        *self.log_level.read()
    }
}

// ============================================================================
// Tests
// ============================================================================

/// `prompts/get`'s answer for a backend the caller cannot reach (-32001).
fn backend_missing(id: RequestId, backend_name: &str) -> JsonRpcResponse {
    JsonRpcResponse::error(
        Some(id),
        -32001,
        format!("Backend not found: {backend_name}"),
    )
}

#[cfg(tp2)]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::RequestId;
    use serde_json::json;

    #[test]
    fn gateway_prompts_returns_exactly_two_entries() {
        // GIVEN/WHEN: calling gateway_prompts()
        // THEN: exactly 2 prompts are returned
        let prompts = gateway_prompts();
        assert_eq!(prompts.len(), 2);
    }

    #[test]
    fn gateway_prompts_names_use_gateway_prefix() {
        // GIVEN/WHEN: calling gateway_prompts()
        // THEN: all names start with "gateway/"
        for prompt in gateway_prompts() {
            assert!(
                prompt.name.starts_with(GATEWAY_PROMPT_PREFIX),
                "prompt '{}' must start with '{GATEWAY_PROMPT_PREFIX}'",
                prompt.name
            );
        }
    }

    #[test]
    fn gateway_prompts_have_required_arguments() {
        // GIVEN/WHEN: calling gateway_prompts()
        // THEN: each prompt declares at least one required argument
        for prompt in gateway_prompts() {
            assert!(
                !prompt.arguments.is_empty(),
                "prompt '{}' must have at least one argument",
                prompt.name
            );
            assert!(
                prompt.arguments.iter().any(|a| a.required),
                "prompt '{}' must have a required argument",
                prompt.name
            );
        }
    }

    /// A session that is shown every meta-tool.
    fn all() -> MetaToolExposure {
        MetaToolExposure::expose_all()
    }

    #[test]
    fn try_serve_gateway_prompt_returns_some_for_discover() {
        // GIVEN: discover prompt name with task argument
        let id = RequestId::Number(1);
        let args = json!({ "task": "search the web" });
        // WHEN: serving the prompt
        let resp = try_serve_gateway_prompt(id, "gateway/gateway-discover", Some(&args), &all());
        // THEN: Some response returned
        assert!(resp.is_some());
    }

    #[test]
    fn try_serve_gateway_prompt_returns_some_for_compose() {
        // GIVEN: compose prompt name with goal argument
        let id = RequestId::Number(2);
        let args = json!({ "goal": "analyse a company" });
        // WHEN: serving the prompt
        let resp = try_serve_gateway_prompt(id, "gateway/gateway-compose", Some(&args), &all());
        // THEN: Some response returned
        assert!(resp.is_some());
    }

    #[test]
    fn try_serve_gateway_prompt_returns_none_for_unknown_name() {
        // GIVEN: an unknown gateway prompt name
        let id = RequestId::Number(3);
        // WHEN: calling try_serve_gateway_prompt
        // THEN: None — falls through to backend routing
        let resp = try_serve_gateway_prompt(id, "gateway/unknown-prompt", None, &all());
        assert!(resp.is_none());
    }

    #[test]
    fn try_serve_gateway_prompt_response_contains_messages_array() {
        // GIVEN: discover prompt with task argument
        let id = RequestId::Number(4);
        let args = json!({ "task": "find weather data" });
        // WHEN: serving the prompt
        let resp =
            try_serve_gateway_prompt(id, "gateway/gateway-discover", Some(&args), &all()).unwrap();
        // THEN: result contains a non-empty messages array
        assert!(resp.error.is_none());
        let result = resp.result.unwrap();
        let messages = result["messages"].as_array().unwrap();
        assert!(!messages.is_empty());
    }

    #[test]
    fn discover_prompt_messages_embed_the_task() {
        // GIVEN: a specific task string
        // WHEN: generating discover prompt messages
        // THEN: the task appears in the first message text
        let messages = discover_prompt_messages("debug a Rust compiler error", &all());
        assert!(!messages.is_empty());
        if let Content::Text { text, .. } = &messages[0].content {
            assert!(text.contains("debug a Rust compiler error"));
        } else {
            panic!("Expected text content in discover prompt");
        }
    }

    #[test]
    fn compose_prompt_messages_embed_the_goal() {
        // GIVEN: a specific goal string
        // WHEN: generating compose prompt messages
        // THEN: the goal appears in the first message text
        let messages = compose_prompt_messages("publish a release to GitHub", &all());
        assert!(!messages.is_empty());
        if let Content::Text { text, .. } = &messages[0].content {
            assert!(text.contains("publish a release to GitHub"));
        } else {
            panic!("Expected text content in compose prompt");
        }
    }

    #[test]
    fn try_serve_gateway_prompt_uses_default_when_arguments_missing() {
        // GIVEN: discover prompt with no arguments
        let id = RequestId::Number(5);
        // WHEN: serving without arguments
        // THEN: response is still Some (uses fallback task text)
        let resp = try_serve_gateway_prompt(id, "gateway/gateway-discover", None, &all());
        assert!(resp.is_some());
    }

    // MIK-6746 R2-1 / MIK-6742 leak class: the meta route's `prompts/get` handler
    // must enforce the INV-2 OAuth isolation guard (ADR-008). On a multi-user
    // gateway, forwarding to a backend whose gateway-held OAuth login is not
    // per-user isolated would serve one user's credential view to another; the
    // handler must fail closed instead of forwarding with the static token.
    #[tokio::test]
    async fn prompts_get_refuses_oauth_isolated_backend_on_multi_user_gateway() {
        use crate::backend::{Backend, BackendRegistry};
        use crate::config::{BackendConfig, TransportConfig};
        use std::sync::Arc;

        // A backend with OAuth enabled and NOT blessed shared_account ->
        // oauth_requires_per_user_isolation() == true.
        let oauth: crate::config::OAuthConfig =
            serde_json::from_value(serde_json::json!({})).expect("default oauth config");
        assert!(oauth.enabled && !oauth.shared_account);
        let config = BackendConfig {
            transport: TransportConfig::Http {
                http_url: "https://mem.internal/mcp".to_string(),
                streamable_http: Some(true),
                protocol_version: None,
            },
            oauth: Some(oauth),
            ..BackendConfig::default()
        };
        let backend = Arc::new(Backend::new(
            "mem",
            config,
            &crate::config::FailsafeConfig::default(),
            std::time::Duration::from_secs(60),
        ));
        let registry = Arc::new(BackendRegistry::new());
        let _ = registry.register(backend);

        let m = MetaMcp::new(registry);
        m.set_multi_user(true);

        let params = serde_json::json!({ "name": "mem/echo" });
        let resp = m
            .handle_prompts_get(RequestId::Number(1), Some(&params), None, None)
            .await;

        let err = resp
            .error
            .expect("multi-user gateway must refuse prompts/get for an OAuth-isolated backend");
        assert!(
            err.message.contains("isolated per user"),
            "expected INV-2 isolation refusal, got: {}",
            err.message
        );
        let sole_user = crate::config::AuthConfig::SOLE_USER_REMEDY;
        assert!(err.message.contains(sole_user), "{}", err.message);
    }

    // MIK-6746 R2-1 BLOCKER-1/2: aggregation must OMIT an OAuth-isolated backend
    // on a multi-user gateway BEFORE any cold-cache metadata fetch. If the skip
    // did not run first, this test would hit the (unreachable) real HTTP transport
    // and hang; completing fast with no "mem/"-prefixed prompt proves fail-closed.
    #[tokio::test]
    async fn prompts_list_omits_oauth_isolated_backend_on_multi_user_gateway() {
        use crate::backend::{Backend, BackendRegistry};
        use crate::config::{BackendConfig, TransportConfig};
        use std::sync::Arc;

        let oauth: crate::config::OAuthConfig =
            serde_json::from_value(serde_json::json!({})).expect("default oauth config");
        let config = BackendConfig {
            transport: TransportConfig::Http {
                http_url: "https://mem.internal/mcp".to_string(),
                streamable_http: Some(true),
                protocol_version: None,
            },
            oauth: Some(oauth),
            ..BackendConfig::default()
        };
        let backend = Arc::new(Backend::new(
            "mem",
            config,
            &crate::config::FailsafeConfig::default(),
            std::time::Duration::from_secs(60),
        ));
        let registry = Arc::new(BackendRegistry::new());
        let _ = registry.register(backend);

        let m = MetaMcp::new(registry);
        m.set_multi_user(true);

        let resp = m
            .handle_prompts_list(RequestId::Number(1), None, None, None)
            .await;
        assert!(
            resp.error.is_none(),
            "list must not error: {:?}",
            resp.error
        );
        let prompts = resp
            .result
            .and_then(|v| v.get("prompts").cloned())
            .and_then(|v| v.as_array().cloned())
            .expect("prompts array");
        assert!(
            prompts.iter().all(|p| !p
                .get("name")
                .and_then(|n| n.as_str())
                .unwrap_or("")
                .starts_with("mem/")),
            "isolated backend 'mem' must be omitted from multi-user aggregation"
        );
    }
}
