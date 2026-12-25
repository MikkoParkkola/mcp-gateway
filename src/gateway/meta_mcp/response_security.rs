// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Final response security contract shared by external transport adapters.

pub(crate) use crate::security::response_policy::{ResponseCorrelation, ResponsePolicyTarget};

use crate::error::rpc_codes::INTERNAL_ERROR;
use std::sync::Arc;

/// A `gateway_invoke` result with its chain eligibility and upstream outcome.
pub(crate) type Sourced = (
    serde_json::Value,
    ChainSource,
    Option<std::sync::Arc<crate::protocol::UpstreamChain>>,
);

/// Map an authenticated external operation to its response-policy targets.
pub(crate) fn meta_response_targets(
    external_tool: &str,
    targets: &[crate::gateway::authz::CallTarget<'_>],
) -> Vec<ResponsePolicyTarget> {
    let discovery = matches!(
        external_tool,
        "tools/list" | "gateway_list_tools" | "gateway_search_tools" | "gateway_search"
    );
    if discovery || targets.is_empty() {
        return vec![ResponsePolicyTarget {
            server: "gateway".to_owned(),
            tool: if discovery {
                "tools/list"
            } else {
                external_tool
            }
            .to_owned(),
            origin: crate::security::response_policy::TargetOrigin::NoBackend,
        }];
    }
    let mut targets: Vec<_> = targets
        .iter()
        .map(|target| ResponsePolicyTarget::routed(&target.server, &target.tool))
        .collect();
    targets.sort();
    targets.dedup();
    targets
}

/// `targets` once this request's caller verdicts are taken (MIK-8356 fold
/// kimi F2): a target the request's memo records as withheld is dropped, so a
/// name answered as absent is attributed exactly as an absent name is (the
/// gateway's own target when none is left). The memo is fixed for the
/// request, so live backend state still cannot move the attribution.
pub(crate) fn without_withheld(
    external_tool: &str,
    mut targets: Vec<ResponsePolicyTarget>,
) -> Vec<ResponsePolicyTarget> {
    let before = targets.len();
    targets.retain(|target| {
        !matches!(
            super::visible::memo::recorded_visibility(&target.server, &target.tool),
            Some(super::visible::Visibility::Withheld(_))
        )
    });
    if targets.is_empty() && before > 0 {
        return meta_response_targets(external_tool, &[]);
    }
    targets
}

pub(crate) use crate::protocol::{ChainSource, UpstreamState};

/// Server-owned delivery metadata supplied after wrapping and protocol shaping.
pub(crate) struct ResponseDeliveryContext<'a> {
    pub method: &'a str,
    pub targets: &'a [ResponsePolicyTarget],
    pub correlation: ResponseCorrelation<'a>,
    pub signing: Option<&'a super::signing::SigningInvocationContext>,
    /// Eligibility of this result for a chain link.
    pub chain_source: ChainSource,
    /// `io.mcp-gateway/chain-nonce` captured from the request, if any.
    pub chain_nonce: Option<&'a str>,
    /// The request's pinned generation (on stdio, the line's): with the one
    /// published at scan time, what the answer is judged under (ADR-029,
    /// amended, item 5).
    pub(crate) generation: Option<&'a crate::config_reload::Generation>,
}

impl super::MetaMcp {
    /// A read judge for one stream written to `key` (MIK-7116.MIN.2).
    pub(crate) fn stream_judge(
        &self,
        guard: Option<std::sync::Arc<crate::gateway::outbound::Guard>>,
        key: Option<String>,
    ) -> crate::gateway::outbound::StreamJudge {
        let judge = crate::gateway::outbound::StreamJudge::new(
            guard,
            self.rejection_audit(),
            self.transparency_logger.clone(),
        );
        if let Some(key) = key {
            judge.bind(key);
        }
        judge
    }

    /// The stdio transport's read judge, over this Meta-MCP's firewall
    /// (MIK-7116.MIN.2).
    pub(crate) fn stdio_reads(&self) -> crate::gateway::outbound::StdioReads {
        #[cfg(feature = "firewall")]
        let guard = self.firewall.clone();
        #[cfg(not(feature = "firewall"))]
        let guard = None;
        crate::gateway::outbound::StdioReads::new(
            guard,
            self.rejection_audit(),
            self.transparency_logger.clone(),
        )
    }

    /// Complete all output mutations before recording the attempted response.
    /// Test-only since stdio records after its judge (MIK-7920).
    #[cfg(test)]
    pub(crate) async fn finalize_response_for_delivery(
        &self,
        response: crate::protocol::JsonRpcResponse,
        context: &ResponseDeliveryContext<'_>,
    ) -> crate::protocol::JsonRpcResponse {
        let response = self.finalize_content(response, context);
        self.record_delivery(
            response,
            &context.correlation,
            DeliveryCredential::of(None, self.record_key()),
            None,
        )
        .await
    }

    /// Everything of the finalization that decides the delivered content:
    /// firewall, scope clamp, chain, signing. The delivery record is not
    /// written here, so a caller can judge the finalized answer first and put
    /// its verdict in that record (MIK-7799).
    pub(crate) fn finalize_content(
        &self,
        response: crate::protocol::JsonRpcResponse,
        context: &ResponseDeliveryContext<'_>,
    ) -> crate::protocol::JsonRpcResponse {
        self.finalize_routed(response, context, None)
    }

    /// [`Self::finalize_content`] on the HTTP route: a `tools/call` is
    /// scanned by the router's own instance, which keeps that session's
    /// firewall state; every other method by this one (NFR.WORKLOAD.1).
    #[allow(clippy::too_many_lines)]
    pub(crate) fn finalize_routed(
        &self,
        mut response: crate::protocol::JsonRpcResponse,
        context: &ResponseDeliveryContext<'_>,
        router: Option<&super::invoke::egress::Firewall>,
    ) -> crate::protocol::JsonRpcResponse {
        use crate::protocol::JsonRpcResponse;

        let own = self.firewall.as_deref();
        let firewall = match context.method {
            "tools/call" => router.or(own),
            _ => own,
        };

        // One egress scan, every method and every part (MIK-8139 family):
        // a frame another pass already screened carries the mark.
        let at = super::invoke::egress::Egress {
            content: super::invoke::egress::ContentChecks::for_method(context.method),
            targets: context.targets,
            correlation: &context.correlation,
            api_key_name: None,
            firewall,
            generation: context.generation,
        };
        self.scan_egress(&mut response, &at);
        // MIK-7211.PARENT.6: the scope is settled before the chain link and the
        // MAC, which authenticate this in-memory result; a clamp left to the
        // serializer would change bytes they already cover.
        if let Some(result) = response.result.as_mut() {
            crate::protocol::cacheable::clamp_delivered_scope(result);
        }
        // After the firewall, before the v2 HMAC: the link covers the final
        // content and the MAC covers the link.
        // Egress: no result leaves with a chain this gateway did not just sign.
        if let Some(result) = response.result.as_mut() {
            crate::security::signature_chain::strip_chain(result);
        }
        let invoke_nonce =
            (context.signing).and_then(super::signing::SigningInvocationContext::invoke_nonce);
        self.emit_origin_link(
            &mut response,
            context.chain_source,
            context.chain_nonce,
            invoke_nonce,
        );
        // Top level only: a task's stored result was sealed at creation, and a
        // receipt this request did not mint is never sealed at any depth.
        if let Some(result) = response.result.as_mut() {
            // The scope was clamped above (PARENT.6), so the seal covers the
            // bytes as delivered (MIK-8398 C1g).
            self.seal_public_provenance(result);
        }

        // A disabled signer and ordinary/admission/refusal errors must never
        // validate captured nonce state or increment finalization failures.
        if self.message_signer.is_some()
            && response.error.is_none()
            && response.result.is_some()
            && let Some(signing) = context.signing
        {
            let signed = match signing.delivery() {
                Ok(super::signing::SigningDelivery::Unsigned) => Ok(()),
                Ok(super::signing::SigningDelivery::Signed { nonce }) => {
                    // Primitive failures count themselves; do not count twice.
                    self.finalize_gateway_invoke_response(&mut response, nonce)
                }
                Err(error) => {
                    #[cfg(feature = "metrics")]
                    telemetry_metrics::counter!("mcp_message_signing_failures_total").increment(1);
                    Err(error)
                }
            };
            if signed.is_err() {
                response = JsonRpcResponse::delivery_refusal_error(
                    response.id,
                    INTERNAL_ERROR,
                    "Response signing failed",
                );
            }
        }
        // Last, after every refusal that replaces the frame, and before the
        // frame leaves the delivery cell: what the answer carries folded is
        // counted (a replacing refusal keeps its own marker).
        crate::gateway::delivery_facts::stamp_folded(&mut response);
        response
    }
}

impl super::MetaMcp {
    /// Inspect a task's result once, at settlement, under the targets the
    /// synchronous call would have used (#2351), through the egress scan's
    /// result step: an interim task result keeps its question and handle
    /// whole. `tasks/get` serves what is settled, so a refusal here is what
    /// every read sees.
    ///
    /// # Errors
    /// [`crate::Error::ResponseFirewallRefused`] when the verdict refuses.
    pub(crate) fn inspect_task_result(
        &self,
        (targets, task_id): (&[ResponsePolicyTarget], &str),
        generation: Option<&crate::config_reload::Generation>,
        result: &mut serde_json::Value,
    ) -> crate::Result<()> {
        use super::invoke::egress::{Egress, EgressOutcome};
        let (server, tool) = targets.first().map_or(("gateway", "tasks/get"), |t| {
            (t.server.as_str(), t.tool.as_str())
        });
        let correlation = ResponseCorrelation {
            session_id: task_id,
            caller: "task",
            external_server: server,
            external_tool: tool,
            subject: None,
            trace_id: None,
            key: crate::security::response_policy::KeyOf::NotKnown,
        };
        // A task's result is a `tools/call` result: its content gates ran at
        // dispatch.
        let at = Egress {
            content: super::invoke::egress::ContentChecks::Dispatched,
            targets,
            correlation: &correlation,
            api_key_name: None,
            firewall: self.firewall.as_deref(),
            generation,
        };
        if self.firewall_result(result, &at) == EgressOutcome::Refused {
            tracing::warn!(task_id, "Firewall: task result blocked");
            return Err(crate::Error::ResponseFirewallRefused);
        }
        Ok(())
    }

    /// Admit the whole client-visible question artifact without rewriting it.
    /// The bridge supplies authenticated targets and excludes opaque state.
    #[cfg_attr(
        not(feature = "firewall"),
        allow(clippy::unused_self, clippy::unnecessary_wraps, unused_variables)
    )]
    pub(crate) fn enforce_firewall_challenge(
        &self,
        challenge: &serde_json::Value,
        (targets, correlation): (&[ResponsePolicyTarget], &ResponseCorrelation<'_>),
        generation: Option<&crate::config_reload::Generation>,
    ) -> crate::Result<()> {
        #[cfg(feature = "firewall")]
        if let Some(firewall) = &self.firewall {
            use crate::security::firewall::FirewallAction;
            use crate::security::response_policy::{ResponseArtifactKind, ResponseMutationPolicy};

            let mut inspected = challenge.clone();
            let verdict = firewall
                .check_response_artifact(
                    firewall.answer_policies(generation, self.current_generation().as_deref()),
                    &mut inspected,
                    targets,
                    correlation,
                    ResponseArtifactKind::BridgeChallenge,
                    ResponseMutationPolicy::Immutable,
                )
                .map_err(|_| crate::Error::ResponseFirewallRefused)?;
            if !verdict.allowed || verdict.action == FirewallAction::Block {
                return Err(crate::Error::ResponseFirewallRefused);
            }
        }
        #[cfg(not(feature = "firewall"))]
        let _ = (challenge, targets, correlation);
        Ok(())
    }
}

impl super::MetaMcp {
    /// Attach this gateway's origin link to an eligible success result: on
    /// every one under `emit: always`, else only when the request carried a
    /// chain nonce. The `gateway_invoke` nonce is a fallback value, never a
    /// trigger. A result that cannot carry a link is refused, not delivered
    /// unlinked.
    fn emit_origin_link(
        &self,
        response: &mut crate::protocol::JsonRpcResponse,
        source: ChainSource,
        chain_nonce: Option<&str>,
        invoke_nonce: Option<&str>,
    ) {
        use crate::security::signature_chain::{Hop, LinkSource, Upstream, attach_link};
        let upstream = response.chain_upstream.clone();
        let Some(ChainIdentity {
            signer,
            emit,
            max_links,
            ..
        }) = self.chain_signer.as_deref()
        else {
            return;
        };
        let src = match source {
            ChainSource::Backend => LinkSource::Live,
            ChainSource::Replay => LinkSource::Replay,
            ChainSource::NotEligible => return,
        };
        let triggered = *emit == crate::config::ChainEmit::Always || chain_nonce.is_some();
        let Some(result) = response.result.as_mut() else {
            return;
        };
        if response.error.is_some() || !triggered {
            return;
        }
        let nonce = chain_nonce.or(invoke_nonce);
        // A link that must be emitted and cannot be dated is a refused
        // delivery: never a link at 0, never an unlinked success, and a
        // verified prefix is never relabelled (MIK-8202).
        let Ok(ts) = crate::clock::unix_secs() else {
            *response = crate::protocol::JsonRpcResponse::delivery_refusal_error(
                response.id.take(),
                -32001,
                "Result cannot carry a signature chain link: the host clock reads before 1970",
            );
            return;
        };
        // No upstream outcome: an origin link. Otherwise preserve the verified
        // upstream links and append, or declare the upstream unverified.
        let hop = match upstream.as_deref() {
            None => Hop {
                prefix: &[],
                up: Upstream::None,
                input: None,
            },
            Some(u) => Hop {
                prefix: if u.state == UpstreamState::Verified {
                    &u.links
                } else {
                    &[]
                },
                up: match u.state {
                    UpstreamState::Verified => Upstream::Verified,
                    UpstreamState::Unverified => Upstream::Unverified,
                },
                input: Some(u.received.clone()),
            },
        };
        if let Err(rule) = attach_link(signer, result, &hop, src, nonce, ts, *max_links) {
            *response = crate::protocol::JsonRpcResponse::delivery_refusal_error(
                response.id.take(),
                -32001,
                &format!("Result cannot carry a signature chain link: {rule:?}"),
            );
        }
    }
}

/// Whether the response gates passed a result through or replaced or
/// transformed it (A3 R2'). Server-owned: never read back from the payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GateEffect {
    /// The backend's answer, unchanged by the gates.
    PassedThrough,
    /// Context integrity refused or transformed the result.
    Enforced,
    /// Context integrity kept nothing: the whole result was withheld. Every
    /// reader of `Enforced` treats it alike; only the delivering sites read
    /// the difference, to record the gateway's refusal.
    Withheld,
}

impl super::MetaMcp {
    /// Finish a direct-route response after its idempotency settle, so the
    /// stored body never carries a link: strip any chain from every method's
    /// result, then link a `tools/call` result the response gates passed
    /// through (`chain_source` set by the direct guards). A replay from the
    /// direct store records no origin and is never linked (A3 L1).
    pub(crate) fn finish_direct(
        &self,
        response: &mut crate::protocol::JsonRpcResponse,
        method: &str,
        chain_nonce: Option<&str>,
    ) {
        if let Some(result) = response.result.as_mut() {
            // PARENT.6: settle the scope before the link covers the content.
            crate::protocol::cacheable::clamp_delivered_scope(result);
            crate::security::signature_chain::strip_chain(result);
        }
        if method == "tools/call" && !response.wire_meta.delivery_refusal {
            let source = response.chain_source;
            self.emit_origin_link(response, source, chain_nonce, None);
        }
    }
}

/// Shape a meta-tool result into its reply. Only a success result takes the
/// dispatch's chain source (A3 R5); every error stays `NotEligible`.
pub(super) fn shape_meta_result(
    id: crate::protocol::RequestId,
    tool_name: &str,
    result: crate::Result<serde_json::Value>,
    shape: super::ResultShape,
    declared: crate::protocol::meta::Declared,
    chain: (
        ChainSource,
        Option<std::sync::Arc<crate::protocol::UpstreamChain>>,
    ),
) -> crate::protocol::JsonRpcResponse {
    let response = match result {
        Ok(mut content) => match shape {
            // MRTR.11a: an interim round must not be pretty-printed into
            // `content[0].text`. `wrap_tool_success` reads only a
            // top-level `isError` and buries `resultType` inside a JSON string, where
            // neither a protocol client nor the firewall's
            // `PreserveInputRequired` policy can read it — a question
            // committed as an answer. The task worker already escapes via
            // `super::ResultShape::Native`; this is the same escape for the
            // synchronous thread, gated so a backend cannot mint one.
            super::ResultShape::Wrapped | super::ResultShape::Compact => {
                match super::interim_promotion::promote_interim(&content, declared) {
                    super::interim_promotion::Promotion::Native => {
                        crate::protocol::JsonRpcResponse::success(id, content)
                    }
                    super::interim_promotion::Promotion::Wrap => {
                        let has_output_schema = tool_name == "gateway_search_tools";
                        if matches!(shape, super::ResultShape::Compact) {
                            let reply = super::compact::reply(content, has_output_schema);
                            return finish(
                                crate::protocol::JsonRpcResponse::success(id, reply),
                                chain,
                            );
                        }
                        let receipt = super::invoke::lift_receipt(&mut content);
                        let mut wrapped = crate::gateway::meta_mcp_helpers::wrap_tool_success(
                            id,
                            &content,
                            has_output_schema,
                        );
                        if let Some(receipt) = receipt
                            && let Some(result) = wrapped.result.as_mut()
                            && let Some(obj) = result.as_object_mut()
                        {
                            let meta = obj.entry("_meta".to_owned()).or_insert_with(|| {
                                serde_json::Value::Object(serde_json::Map::new())
                            });
                            if let Some(map) = meta.as_object_mut() {
                                map.insert("provenance".to_owned(), receipt);
                            }
                        }
                        wrapped
                    }
                    super::interim_promotion::Promotion::UpstreamFault(message) => {
                        super::error_response_preserving_status(
                            id,
                            &crate::Error::json_rpc(INTERNAL_ERROR, message),
                        )
                    }
                }
            }
            super::ResultShape::Native => crate::protocol::JsonRpcResponse::success(id, content),
        },
        Err(e) => super::error_response_preserving_status(id, &e),
    };
    finish(response, chain)
}

/// The shaped reply with its chain source and its cache mark.
fn finish(
    mut response: crate::protocol::JsonRpcResponse,
    chain: (
        ChainSource,
        Option<std::sync::Arc<crate::protocol::UpstreamChain>>,
    ),
) -> crate::protocol::JsonRpcResponse {
    if response.error.is_none() && response.result.is_some() {
        (response.chain_source, response.chain_upstream) = chain;
        if let Some(result) = response.result.as_mut() {
            mark_cached(result);
        }
    }
    response
}

/// A cache answered some part of this delivery: the shaped result says so in
/// its own `_meta` (`io.mcp-gateway/cache`), once, after shaping and before
/// any signature. Beside the payload, so the payload's bytes stay as a live
/// answer's. A Native result whose `_meta` the backend sent as a non-object
/// stays unmarked, since what a backend sent is never overwritten.
fn mark_cached(result: &mut serde_json::Value) {
    use crate::gateway::gateway_writes::{Layer, note};
    let Some(marker) = crate::gateway::delivery_facts::cache_hit::noted() else {
        return;
    };
    let Some(meta) = result.as_object_mut().and_then(|object| {
        object
            .entry("_meta")
            .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()))
            .as_object_mut()
    }) else {
        return;
    };
    meta.insert(
        crate::cache::HitMarker::MEMBER.to_owned(),
        marker.to_value(),
    );
    note(
        Layer::Answer,
        &["_meta", crate::cache::HitMarker::MEMBER],
        result,
    );
}

/// The chain outcome a gated result may keep (A3 R2', inc3 D4): a result the
/// gates replaced or transformed keeps neither eligibility nor upstream links.
pub(crate) fn chain_after_gates(
    effect: GateEffect,
    source: ChainSource,
    upstream: Option<std::sync::Arc<crate::protocol::UpstreamChain>>,
) -> (
    ChainSource,
    Option<std::sync::Arc<crate::protocol::UpstreamChain>>,
) {
    match effect {
        GateEffect::PassedThrough => (source, upstream),
        GateEffect::Enforced | GateEffect::Withheld => (ChainSource::NotEligible, None),
    }
}

/// The credential a delivery record names (MIK-8672): the same `credential_kind` and `principal` the
/// invocation record of the same caller carries (`AuditWho::from_request`, security/audit.rs:227).
/// Its principal is the keyed record form (MIK-8697 §16.11), typed so an
/// unkeyed string cannot reach the record.
#[derive(Clone, Debug)]
pub(in crate::gateway) struct DeliveryCredential {
    pub(in crate::gateway) kind: crate::security::audit::CredentialKind,
    pub(in crate::gateway) principal: crate::gateway::record_principal::RecordPrincipal,
    /// The request's own previous-secret match, as its invocation record
    /// carries it; false where no request's client is at hand.
    pub(in crate::gateway) previous_secret: bool,
}
impl DeliveryCredential {
    /// Exactly `AuditWho::from_request`'s fields for `client`: its kind, its
    /// principal and its previous-secret match.
    pub(in crate::gateway) fn of(
        client: Option<&crate::gateway::auth::AuthenticatedClient>,
        key: &crate::gateway::record_principal::RecordPrincipalKey,
    ) -> Self {
        Self {
            kind: crate::security::audit::CredentialKind::of(client),
            principal: crate::gateway::auth::AuthenticatedClient::record_principal_of(client, key),
            previous_secret: client.is_some_and(|c| c.previous_secret),
        }
    }
    /// The stdio transport.
    pub(in crate::gateway) fn stdio(
        key: &crate::gateway::record_principal::RecordPrincipalKey,
    ) -> Self {
        Self {
            kind: crate::security::audit::CredentialKind::LocalTransport,
            principal: crate::gateway::record_principal::InternalPrincipal::new(
                crate::gateway::server::STDIO_CREDENTIAL_PRINCIPAL.to_owned(),
            )
            .record_form(key),
            previous_secret: false,
        }
    }
}

mod error_answers;
pub(crate) use error_answers::{error_response_preserving_status, recovered_result_error};

mod signers;
pub(crate) use signers::ChainIdentity;

mod delivery_record;
pub(in crate::gateway) use delivery_record::record_answer_delivery;

#[path = "chain_receipt.rs"]
pub(crate) mod chain_receipt;

#[cfg(tp2)]
#[cfg(all(test, feature = "firewall"))]
#[path = "response_challenge_tests.rs"]
mod challenge_tests;

#[cfg(tp2)]
#[cfg(all(test, feature = "firewall"))]
#[path = "response_delivery_tests.rs"]
mod delivery_tests;

#[cfg(tp2)]
#[cfg(test)]
#[path = "chain_emission_tests.rs"]
mod chain_emission_tests;

impl super::MetaMcp {
    /// The process's bounded auditor of withheld frames (MIK-7116.MIN.2).
    pub(crate) fn rejection_audit(&self) -> Arc<crate::gateway::outbound::RejectionAudit> {
        Arc::clone(self.rejection_audit.get_or_init(|| {
            Arc::new(crate::gateway::outbound::RejectionAudit::new(
                self.transparency_logger.clone(),
                crate::gateway::outbound::REJECTION_AUDIT_PERMITS,
            ))
        }))
    }

    /// The transparency log, if enabled.
    pub(crate) fn transparency_log(&self) -> Option<&Arc<crate::security::TransparencyLogger>> {
        self.transparency_logger.as_ref()
    }
}
