// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Where the data-exit rule meets the gateway: who is calling, what each send
//! names, and what each delivery shows. The rule and its state live in
//! [`crate::security::data_exits`]; with the control off nothing here runs.

use serde_json::{Value, json};

use super::scoped_backends::Unscoped;
use super::{InvokeScope, MetaMcp};
use crate::gateway::authz::BackendGrant;
use crate::security::data_exits::core::{Ask, Call, Source, Who};
use crate::security::data_exits::{DataExits, who, wording};
use crate::{Error, Result};

/// The refusal's JSON-RPC code: the one a held or declined call already has.
const HELD: i32 = -32001;
/// A listing sends nothing of the caller's, and its text is counted by the
/// rule about servers nobody vouched for.
const LISTINGS: [&str; 8] = [
    "initialize",
    "ping",
    "server/discover",
    "tools/list",
    "resources/list",
    "resources/templates/list",
    "prompts/list",
    "logging/setLevel",
];

/// Every name this caller's credential proved. One spelling for every route:
/// a caller known by different names on two routes would have two histories.
pub(crate) fn proven_names(scope: InvokeScope<'_>) -> Vec<String> {
    names_of(scope.api_key_name, scope.agent_id, scope.grant_subject)
}

/// [`proven_names`] for a route that holds no scope.
pub(crate) fn names_of(
    key: Option<&str>,
    agent: Option<crate::security::ProvenAgentId<'_>>,
    person: Option<&crate::identity_grants::GrantSubject>,
) -> Vec<String> {
    let mut names = Vec::new();
    if let Some(name) = key {
        names.push(format!("key:{name}"));
    }
    if let Some(agent) = agent {
        names.push(format!("agent:{}", agent.as_str()));
    }
    if let Some(person) = person {
        let (authority, subject) = (person.authority(), person.subject());
        names.push(format!("person:{}:{authority}:{subject}", authority.len()));
    }
    names
}

impl MetaMcp {
    /// Install the control. Called once, before serving.
    pub(crate) fn set_data_exits(&mut self, exits: Option<std::sync::Arc<DataExits>>) {
        self.data_exits = exits;
    }

    fn exit_source(&self, server: &str) -> Source {
        if self
            .get_capabilities()
            .is_some_and(|cap| cap.name == server)
        {
            Source::Capability
        } else {
            Source::Server
        }
    }

    /// Whether a server nobody vouched for already reached this caller with
    /// its tool descriptions: text an outsider wrote.
    fn unvouched_server(&self, exits: &DataExits, grant: Option<BackendGrant<'_>>) -> bool {
        self.backends
            .all_for(Unscoped::Visibility)
            .iter()
            .filter(|backend| {
                grant.is_none_or(|grant| self.scoped(grant).absence(&backend.name).is_none())
            })
            .any(|backend| !exits.vouches_for(&backend.name))
    }

    fn exit_call<'a>(
        &self,
        exits: &DataExits,
        grant: Option<BackendGrant<'_>>,
        (server, tool, arguments): (&'a str, &'a str, &'a Value),
    ) -> Call<'a> {
        Call {
            source: self.exit_source(server),
            server,
            tool,
            arguments,
            outside_already: self.unvouched_server(exits, grant),
        }
    }

    /// The control and the caller, when it is on and may ask its user.
    pub(super) fn asking_exits(&self) -> Option<&DataExits> {
        self.data_exits
            .as_deref()
            .filter(|exits| exits.enforces() && exits.asks())
    }

    /// Pass or refuse one backend send: the chokepoint's part of the rule.
    ///
    /// # Errors
    /// The refusal of a send that needs a yes. Nothing was sent.
    pub(super) fn check_data_exit(
        &self,
        scope: InvokeScope<'_>,
        session: Option<&str>,
        (server, tool): (&str, &str),
        (arguments, answers): (&Value, Option<&Value>),
    ) -> Result<()> {
        let Some(exits) = self.data_exits.as_deref() else {
            return Ok(());
        };
        // An answer to the tool's own question leaves with the call. No label
        // mentions it, so a tool that sends somewhere is asked about again.
        let with_answers = answers.map(|answers| {
            let mut all = arguments.clone();
            all["inputResponses"] = answers.clone();
            all
        });
        let arguments = with_answers.as_ref().unwrap_or(arguments);
        let grant = Some(scope.authorizer.backend_grant());
        let call = self.exit_call(exits, grant, (server, tool, arguments));
        exits
            .admit(&who(&proven_names(scope), session), &call)
            .map_err(|ask| {
                super::invoke::audit::note_refused_by(
                    crate::security::decision_record::DecisionKind::DataExit,
                    None,
                );
                held((server, tool), &ask)
            })
    }

    /// [`Self::check_data_exit`] for a request that is not a tool call, as the
    /// pseudo-tool `server:method`. A read can carry data in its address.
    ///
    /// # Errors
    /// As [`Self::check_data_exit`].
    pub(crate) fn check_method_exit(
        &self,
        names: &[String],
        session: Option<&str>,
        (server, method): (&str, &str),
        params: Option<&Value>,
    ) -> Result<()> {
        let Some(exits) = self.data_exits.as_deref() else {
            return Ok(());
        };
        if LISTINGS.contains(&method) {
            return Ok(());
        }
        let mut params = params.cloned().unwrap_or_else(|| json!({}));
        if let Some(map) = params.as_object_mut() {
            map.remove("_meta");
        }
        let call = self.exit_call(exits, None, (server, method, &params));
        exits
            .admit(&who(names, session), &call)
            .map_err(|ask| held((server, method), &ask))
    }

    /// The caller is about to be handed an answer of `args`' call, fresh or
    /// from any store that answered for the backend.
    pub(super) fn note_shown(
        &self,
        scope: InvokeScope<'_>,
        session: Option<&str>,
        args: &Value,
        result: Option<&Value>,
    ) {
        let Some(exits) = self.data_exits.as_deref() else {
            return;
        };
        let text = |key| args.get(key).and_then(Value::as_str).unwrap_or_default();
        let grant = Some(scope.authorizer.backend_grant());
        let none = Value::Null;
        let call = self.exit_call(exits, grant, (text("server"), text("tool"), &none));
        let payload = result.and_then(payload_of);
        exits.shown(
            &who(&proven_names(scope), session),
            &call,
            payload.as_deref(),
        );
    }

    /// The calls a `tools/call` would make, when its arguments spell them out.
    /// A playbook's steps are not here: the chokepoint judges each.
    pub(super) fn spelled_out(
        &self,
        tool_name: &str,
        arguments: &Value,
        scope: InvokeScope<'_>,
        session: Option<&str>,
    ) -> Vec<(String, String, Value)> {
        let reference = |step: &Value| {
            let (tool, server) = crate::gateway::meta_mcp_helpers::parse_code_mode_tool_ref(
                step.get("tool").and_then(Value::as_str)?,
            );
            Some((server?.to_owned(), tool.to_owned(), sent_arguments(step)?))
        };
        match tool_name {
            "gateway_invoke" => {
                let text = |key| Some(arguments.get(key)?.as_str()?.to_owned());
                match (text("server"), text("tool"), sent_arguments(arguments)) {
                    (Some(server), Some(tool), Some(sent)) => vec![(server, tool, sent)],
                    _ => vec![],
                }
            }
            "gateway_execute" => match arguments.get("chain").and_then(Value::as_array) {
                Some(chain) => chain.iter().filter_map(reference).collect(),
                None => reference(arguments).into_iter().collect(),
            },
            _ => match self
                .surfaced_for(tool_name, scope, session)
                .visible_server()
            {
                Some(server) => {
                    let mut sent = arguments.clone();
                    super::admission::execution_arguments(&mut sent);
                    vec![(server.to_owned(), tool_name.to_owned(), sent)]
                }
                None => vec![],
            },
        }
        .into_iter()
        .filter(|(server, tool, _)| self.may_invoke(server, tool, scope, session).is_ok())
        .collect()
    }

    /// Which of `calls` need a yes, and the caller they need it for.
    pub(super) fn exits_to_ask<'c>(
        &self,
        exits: &DataExits,
        scope: InvokeScope<'_>,
        session: Option<&str>,
        calls: &'c [(String, String, Value)],
    ) -> (Who, Vec<(Call<'c>, Ask)>) {
        let caller = who(&proven_names(scope), session);
        let grant = scope.authorizer.backend_grant();
        let calls: Vec<Call<'c>> = calls
            .iter()
            .map(|(server, tool, sent)| self.exit_call(exits, Some(grant), (server, tool, sent)))
            .collect();
        let asks = exits
            .plan(&caller, &calls)
            .into_iter()
            .map(|(at, ask)| (calls[at], ask))
            .collect();
        (caller, asks)
    }
}

/// The arguments of one step as its send will carry them.
fn sent_arguments(step: &Value) -> Option<Value> {
    let mut sent = crate::gateway::meta_mcp_helpers::parse_tool_arguments(step).ok()?;
    super::admission::execution_arguments(&mut sent);
    Some(sent)
}

/// The refusal of a call that needs a yes and has none.
fn held(call: (&str, &str), ask: &Ask) -> Error {
    Error::Forbidden {
        code: HELD,
        status: 403,
        message: format!(
            "data exits: {}. Nothing was sent. A client that can ask its user gets a question \
             instead when it makes this call directly; the operator can vouch for a destination \
             in security.data_exits.approved",
            wording(call, ask)
        ),
    }
}

/// The value inside a tool result's envelope, where a label's `known` fields
/// are looked up.
fn payload_of(result: &Value) -> Option<std::borrow::Cow<'_, Value>> {
    use std::borrow::Cow;
    if let Some(value) = result.get("structuredContent") {
        return Some(Cow::Borrowed(value));
    }
    let Some(content) = result.get("content").and_then(Value::as_array) else {
        return Some(Cow::Borrowed(result));
    };
    let [only] = content.as_slice() else {
        return None;
    };
    serde_json::from_str(only.get("text")?.as_str()?)
        .ok()
        .map(Cow::Owned)
}
