// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

use gateway_access::grant::{Exposure, GrantAsk, GrantBasis, GrantRefusal};
use gateway_access::permit::{GrantCleared, clear_grant};

use super::matching::proven;
use super::{
    CapabilityExposure, DEFAULT_GRANT_LEASE_SECONDS, DateTime, Duration, GrantAgent, GrantAgentKey,
    GrantDataClass, GrantLeaseProposal, GrantRecommendation, GrantRecommendationAuditEvent,
    GrantRecommendationDecision, GrantRecommendationReason, GrantRecommendationRequest, GrantScope,
    GrantSubject, GrantToolRisk, IdentityGrant, IdentityGrantAuditEvent,
    IdentityGrantDecisionReason, IdentityGrantEvaluation, IdentityGrantRequest,
    LocalIdentityGrantStore, MAX_GRANT_LEASE_SECONDS, OwnedProvenAgentId, Utc, moment,
};

impl LocalIdentityGrantStore {
    /// Create an empty local grant store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Build a local store from persisted grant rows.
    #[must_use]
    pub fn from_grants(grants: impl IntoIterator<Item = IdentityGrant>) -> Self {
        let mut store = Self::new();
        for grant in grants {
            store.upsert(grant);
        }
        store
    }

    /// This store keyed under `key`: every row gets the id
    /// `RuleId::of("grant", key, row)`, which hashes the whole row, so any
    /// edit (a reason or an expiry too) gives the row a new id. The key is
    /// kept even for an empty store.
    ///
    /// The table has no production reader yet: naming the allowing grant in
    /// the decision record is the allow-path work that reads it. Recomputing
    /// a row's id in [`Self::upsert`] and [`Self::revoke`] is load-bearing,
    /// so the table never names a row as it was before an edit.
    #[must_use]
    pub(crate) fn with_rule_ids(mut self, key: &crate::security::rule_id::RuleKey) -> Self {
        self.ids = self
            .grants
            .iter()
            .map(|(grant_id, grant)| (grant_id.clone(), grant_rule_id(key, grant)))
            .collect();
        self.key = Some(key.clone());
        self
    }

    /// The keyed id of grant `grant_id`; `None` for an unkeyed store or a
    /// grant the store does not hold.
    #[must_use]
    pub(crate) fn rule_id(&self, grant_id: &str) -> Option<&crate::security::rule_id::RuleId> {
        self.ids.get(grant_id)
    }

    /// Recompute `grant_id`'s id from its current row, when the store is keyed.
    fn rekey(&mut self, grant_id: &str) {
        if let (Some(key), Some(grant)) = (&self.key, self.grants.get(grant_id)) {
            self.ids
                .insert(grant_id.to_string(), grant_rule_id(key, grant));
        }
    }

    /// Number of grant rows in the store.
    #[must_use]
    pub fn len(&self) -> usize {
        self.grants.len()
    }

    /// Whether the store contains no grant rows.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.grants.is_empty()
    }

    /// Iterate over all grant rows, ordered by grant id.
    pub fn values(&self) -> impl Iterator<Item = &IdentityGrant> {
        self.grants.values()
    }

    /// Insert or replace a grant.
    pub fn upsert(&mut self, grant: IdentityGrant) {
        let grant_id = grant.grant_id.clone();
        self.grants.insert(grant_id.clone(), grant);
        self.rekey(&grant_id);
    }

    /// Revoke an existing grant. Returns true when a grant was found.
    pub fn revoke(&mut self, grant_id: &str, revoked_at: DateTime<Utc>) -> bool {
        let Some(grant) = self.grants.get_mut(grant_id) else {
            return false;
        };
        grant.revoked_at = Some(revoked_at);
        self.rekey(grant_id);
        true
    }

    /// [`Self::evaluate`], with the matched grant's keyed id read under the
    /// same borrow as the match, so a reload cannot pair one row's match
    /// with another row's id. Only a matched grant names one.
    #[must_use]
    pub(crate) fn evaluate_explained(
        &self,
        request: &IdentityGrantRequest,
    ) -> (
        IdentityGrantEvaluation,
        Option<crate::security::rule_id::RuleId>,
        Option<GrantCleared>,
    ) {
        let (evaluation, cleared) = self.judge(request);
        let id = match (&evaluation.reason, &evaluation.grant_id) {
            (IdentityGrantDecisionReason::GrantMatched, Some(grant_id)) => {
                self.rule_id(grant_id).cloned()
            }
            _ => None,
        };
        (evaluation, id, cleared)
    }

    /// Evaluate one request against the local grant set.
    #[must_use]
    pub fn evaluate(&self, request: &IdentityGrantRequest) -> IdentityGrantEvaluation {
        self.judge(request).0
    }

    /// The evaluation, and the clearance `gateway_access` gives when the
    /// grants let the call through (ADR-036).
    fn judge(
        &self,
        request: &IdentityGrantRequest,
    ) -> (IdentityGrantEvaluation, Option<GrantCleared>) {
        let exposure = match request.exposure {
            CapabilityExposure::Public => Exposure::Public,
            CapabilityExposure::Shared => Exposure::Shared,
            CapabilityExposure::Personal => Exposure::Personal,
        };
        let ask = request.identity.as_ref().map(|identity| GrantAsk {
            person: identity.person(),
            agent: request.agent_id.as_ref().map(proven),
            capability: &request.capability,
            tool: request.tool.as_deref(),
            reach: request.scope.core(),
            now: moment(request.now),
        });
        // Rows decide only a personal capability, so only one reads them.
        let rows: Vec<_> = if exposure == Exposure::Personal && ask.is_some() {
            self.grants.values().map(IdentityGrant::row).collect()
        } else {
            Vec::new()
        };
        let owner = request.owner.as_ref().map(GrantSubject::person);
        let verdict = clear_grant(exposure, owner, ask, &rows);
        let (reason, row) = match &verdict {
            Ok(cleared) => match cleared.basis() {
                Some(GrantBasis::Public) => (IdentityGrantDecisionReason::PublicCapability, None),
                Some(GrantBasis::Row(row)) => (
                    IdentityGrantDecisionReason::GrantMatched,
                    self.grants.values().nth(row),
                ),
                _ => (IdentityGrantDecisionReason::SharedCapability, None),
            },
            Err(GrantRefusal::NoIdentity) => (IdentityGrantDecisionReason::MissingIdentity, None),
            Err(GrantRefusal::NoOwner) => (IdentityGrantDecisionReason::MissingOwner, None),
            Err(GrantRefusal::NotTheOwner) => (IdentityGrantDecisionReason::OwnerMismatch, None),
            Err(GrantRefusal::NoGrant) => (IdentityGrantDecisionReason::MissingGrant, None),
        };
        let grant_id = row.map(|grant| grant.grant_id.clone());
        #[cfg(test)]
        crate::access_oracle::same(
            "grant",
            &(verdict.is_ok(), reason.clone(), grant_id.clone()),
            &crate::access_oracle::grants::evaluate(self.grants.values(), request),
        );
        let evaluation = Self::outcome(request, verdict.is_ok(), reason, grant_id);
        (evaluation, verdict.ok())
    }

    /// Recommend the least-privilege grant action for one local workflow.
    #[must_use]
    pub fn recommend(&self, request: &GrantRecommendationRequest) -> GrantRecommendation {
        if matches!(
            request.exposure,
            CapabilityExposure::Public | CapabilityExposure::Shared
        ) {
            return Self::recommendation(
                request,
                GrantRecommendationDecision::AllowPublicOrShared,
                GrantRecommendationReason::PublicOrSharedCapability,
                "Public or shared capability does not need a personal grant.".to_string(),
                false,
                None,
            );
        }

        let evaluation = self.evaluate(&IdentityGrantRequest {
            identity: request.identity.clone(),
            agent_id: request.agent_id.clone(),
            capability: request.capability.clone(),
            tool: request.tool.clone(),
            scope: request.scope.clone(),
            exposure: request.exposure,
            owner: request.owner.clone(),
            now: request.now,
        });

        if evaluation.allowed {
            return Self::recommendation(
                request,
                GrantRecommendationDecision::UseExistingGrant,
                GrantRecommendationReason::ExistingGrant,
                "A live grant already covers this request.".to_string(),
                false,
                None,
            );
        }

        let Some(identity) = request.identity.as_ref() else {
            return Self::recommendation(
                request,
                GrantRecommendationDecision::Deny,
                GrantRecommendationReason::MissingIdentity,
                "Cannot recommend a personal grant without caller identity.".to_string(),
                false,
                None,
            );
        };

        let Some(owner) = request.owner.as_ref() else {
            return Self::recommendation(
                request,
                GrantRecommendationDecision::Deny,
                GrantRecommendationReason::MissingOwner,
                "Cannot recommend a personal grant without owner evidence.".to_string(),
                false,
                None,
            );
        };

        if owner != identity {
            return Self::recommendation(
                request,
                GrantRecommendationDecision::RequestAdmin,
                GrantRecommendationReason::CrossUserAccess,
                "Cross-user personal access requires delegated administrator review.".to_string(),
                true,
                None,
            );
        }

        let lease = Some(build_lease_proposal(request, identity, owner));
        if matches!(
            request.tool_risk,
            GrantToolRisk::High | GrantToolRisk::Destructive
        ) {
            return Self::recommendation(
                request,
                GrantRecommendationDecision::RequireConfirmation,
                GrantRecommendationReason::HighRiskTool,
                "Tool risk requires explicit confirmation before a lease is used.".to_string(),
                true,
                lease,
            );
        }

        if matches!(
            request.data_class,
            GrantDataClass::Personal | GrantDataClass::Sensitive
        ) || matches!(request.scope, GrantScope::Any)
        {
            return Self::recommendation(
                request,
                GrantRecommendationDecision::RequireConfirmation,
                GrantRecommendationReason::SensitiveOrBroadScope,
                "Scope or data class requires explicit confirmation before a lease is used."
                    .to_string(),
                true,
                lease,
            );
        }

        Self::recommendation(
            request,
            GrantRecommendationDecision::RecommendLease,
            GrantRecommendationReason::LeastPrivilegeLease,
            "Recommend a short least-privilege lease for this local workflow.".to_string(),
            true,
            lease,
        )
    }

    fn outcome(
        request: &IdentityGrantRequest,
        allowed: bool,
        reason: IdentityGrantDecisionReason,
        grant_id: Option<String>,
    ) -> IdentityGrantEvaluation {
        IdentityGrantEvaluation {
            allowed,
            reason: reason.clone(),
            grant_id: grant_id.clone(),
            audit: IdentityGrantAuditEvent {
                event: "identity_grant.evaluated".to_string(),
                timestamp: request.now,
                allowed,
                reason,
                subject: request.identity.clone(),
                agent_id: request.agent_id.as_ref().map(OwnedProvenAgentId::qualified),
                capability: request.capability.clone(),
                tool: request.tool.clone(),
                scope: request.scope.clone(),
                grant_id,
            },
        }
    }

    fn recommendation(
        request: &GrantRecommendationRequest,
        decision: GrantRecommendationDecision,
        reason: GrantRecommendationReason,
        explanation: String,
        confirmation_required: bool,
        lease: Option<GrantLeaseProposal>,
    ) -> GrantRecommendation {
        let lease_expires_at = lease.as_ref().map(|proposal| proposal.expires_at);
        GrantRecommendation {
            decision: decision.clone(),
            reason: reason.clone(),
            explanation,
            confirmation_required,
            lease,
            revoke_path: "Revoke the issued grant id or let the proposed lease expire.".to_string(),
            audit: GrantRecommendationAuditEvent {
                event: "identity_grant.recommended".to_string(),
                timestamp: request.now,
                decision,
                reason,
                subject: request.identity.clone(),
                agent_id: request.agent_id.as_ref().map(OwnedProvenAgentId::qualified),
                capability: request.capability.clone(),
                tool: request.tool.clone(),
                scope: request.scope.clone(),
                exposure: request.exposure,
                confirmation_required,
                lease_expires_at,
            },
        }
    }
}

fn build_lease_proposal(
    request: &GrantRecommendationRequest,
    identity: &GrantSubject,
    owner: &GrantSubject,
) -> GrantLeaseProposal {
    let lease_seconds = request
        .requested_lease_seconds
        .unwrap_or(DEFAULT_GRANT_LEASE_SECONDS)
        .clamp(60, MAX_GRANT_LEASE_SECONDS);

    GrantLeaseProposal {
        subject: identity.clone(),
        agent: request.agent_id.as_ref().map_or(GrantAgent::Any, |agent| {
            GrantAgent::Exact(GrantAgentKey {
                source: agent.proof(),
                id: agent.as_str().to_string(),
            })
        }),
        capability: request.capability.clone(),
        tool: request.tool.clone(),
        scope: request.scope.clone(),
        owner: Some(owner.clone()),
        // Clamped to MAX_GRANT_LEASE_SECONDS above, so always in range.
        expires_at: request.now
            + Duration::try_seconds(lease_seconds).unwrap_or(crate::duration_bound::delta!(
                seconds,
                MAX_GRANT_LEASE_SECONDS
            )),
        reason: request.reason.clone(),
        provenance: "identity_grant.recommendation".to_string(),
    }
}

/// A grant row's keyed id: the HMAC of its serde form under `key`.
fn grant_rule_id(
    key: &crate::security::rule_id::RuleKey,
    grant: &IdentityGrant,
) -> crate::security::rule_id::RuleId {
    // invariant: a derived Serialize of strings, enums and dates cannot fail.
    let bytes = serde_json::to_vec(grant).expect("a grant row serialises");
    crate::security::rule_id::RuleId::of("grant", key, &bytes)
}
