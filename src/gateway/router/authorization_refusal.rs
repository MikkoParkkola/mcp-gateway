// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! How a refusal `gateway_access` gave an HTTP caller reads, to the caller
//! and in the log.

use gateway_access::call::Refusal;
use gateway_access::scope::ToolScope;
use tracing::warn;

use super::{AppState, refused};
use crate::gateway::auth::AuthenticatedClient;
use crate::gateway::authz::{
    Decision, ToolTarget, backend_refusal, name_refusal, policy_verdict, tool_policy_answer,
};
use crate::gateway::oauth::{
    Action, OAuthAgentIdentity, missing_scope, record_agent_scope_decision,
};
use crate::mtls::CertIdentity;
use crate::security::decision_record::DecisionKind;

/// The rules one HTTP caller was judged by, for the words of a refusal.
pub(super) struct CallerRules<'r, 'a> {
    pub(super) state: &'r AppState,
    pub(super) policy: &'r crate::security::ToolPolicy,
    pub(super) client: Option<&'r AuthenticatedClient>,
    pub(super) agent: Option<&'a OAuthAgentIdentity>,
    pub(super) certificate: Option<&'a CertIdentity>,
}

impl<'a> CallerRules<'_, 'a> {
    /// The refusal `gateway_access` gave, as the caller and the log read it.
    pub(super) fn refusal(&self, refusal: Refusal, target: ToolTarget<'a>) -> Decision<'a> {
        let by_client = |verdict| {
            let words = self.client.and_then(|client| {
                client
                    .tool_scope_answer(verdict, target.server, target.tool)
                    .err()
            });
            refused(DecisionKind::ClientToolScope, words.unwrap_or_default())
        };
        Decision::of(Err(match refusal {
            Refusal::Name => name_refusal(target.tool),
            Refusal::Backend => match self.client {
                Some(client) => backend_refusal(client, target.server),
                None => refused(DecisionKind::BackendScope, "No backend is granted"),
            },
            Refusal::ToolDenied | Refusal::ToolNotListed => {
                match tool_policy_answer(self.policy, policy_verdict(refusal), target) {
                    Err(refusal) => refusal,
                    Ok(_) => refused(DecisionKind::ToolPolicy, "Refused by the tool policy"),
                }
            }
            Refusal::NotInAllowList => by_client(ToolScope::NotAllowed),
            Refusal::InDenyList => by_client(ToolScope::Denied),
            Refusal::Certificate(rule) => return self.certificate_refusal(rule, target),
            Refusal::NoAgent => refused(
                DecisionKind::AgentScope,
                "Agent authentication is enabled but no validated agent identity was found",
            ),
            Refusal::AgentScope => return self.agent_refusal(target),
        }))
    }

    /// A refusal no rule decided (no certificate, no rule matched) names none.
    fn certificate_refusal(&self, rule: Option<usize>, target: ToolTarget<'a>) -> Decision<'a> {
        let refusal = refused(
            DecisionKind::Mtls,
            format!(
                "Tool '{}' on server '{}' is blocked by certificate policy",
                target.tool, target.server
            ),
        )
        .with_rule(
            rule.and_then(|rule| self.state.mtls_policy.rule_id(rule))
                .cloned(),
        );
        let certificate = self.certificate;
        Decision::recorded(Err(refusal), move || {
            let identity_label = certificate.map_or("<unauthenticated>", |id| id.display_name());
            warn!(
                server = target.server,
                tool = target.tool,
                identity = identity_label,
                "Tool invocation denied by mTLS policy"
            );
        })
    }

    fn agent_refusal(&self, target: ToolTarget<'a>) -> Decision<'a> {
        let Some(identity) = self.agent else {
            return Decision::of(Err(refused(DecisionKind::AgentScope, "No agent identity")));
        };
        let reason = missing_scope(
            &identity.client_id,
            target.server,
            target.tool,
            &Action::Execute,
        );
        let refusal = refused(DecisionKind::AgentScope, reason.clone());
        Decision::recorded(Err(refusal), move || {
            record_agent_scope_decision(
                identity,
                target.server,
                target.tool,
                &Action::Execute,
                &Err(reason),
            );
        })
    }
}
