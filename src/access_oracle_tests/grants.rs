// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The identity grants as `LocalIdentityGrantStore::evaluate` judged them.

use crate::identity_grants::{
    CapabilityExposure, GrantAgent, GrantScope, IdentityGrant, IdentityGrantDecisionReason,
    IdentityGrantRequest,
};

type Evaluation = (bool, IdentityGrantDecisionReason, Option<String>);

pub(crate) fn evaluate<'a>(
    mut grants: impl Iterator<Item = &'a IdentityGrant>,
    request: &IdentityGrantRequest,
) -> Evaluation {
    use IdentityGrantDecisionReason as Reason;
    match request.exposure {
        CapabilityExposure::Public => return (true, Reason::PublicCapability, None),
        CapabilityExposure::Shared => return (true, Reason::SharedCapability, None),
        CapabilityExposure::Personal => {}
    }
    let Some(identity) = request.identity.as_ref() else {
        return (false, Reason::MissingIdentity, None);
    };
    let Some(owner) = request.owner.as_ref() else {
        return (false, Reason::MissingOwner, None);
    };
    if owner != identity {
        return (false, Reason::OwnerMismatch, None);
    }
    match grants.find(|grant| covers(grant, request)) {
        Some(grant) => (true, Reason::GrantMatched, Some(grant.grant_id.clone())),
        None => (false, Reason::MissingGrant, None),
    }
}

fn covers(row: &IdentityGrant, request: &IdentityGrantRequest) -> bool {
    let agent = match &row.agent {
        GrantAgent::Any => true,
        GrantAgent::Exact(key) => request
            .agent_id
            .as_ref()
            .is_some_and(|a| a.proof() == key.source && a.as_str() == key.id),
    };
    let identity = request.identity.as_ref();
    agent
        && row.revoked_at.is_none()
        && row
            .expires_at
            .is_none_or(|expires_at| expires_at > request.now)
        && Some(&row.subject) == identity
        && row
            .owner
            .as_ref()
            .is_none_or(|owner| Some(owner) == identity)
        && row.capability == request.capability
        && row
            .tool
            .as_deref()
            .is_none_or(|expected| Some(expected) == request.tool.as_deref())
        && (row.scope == request.scope
            || matches!(
                (&row.scope, &request.scope),
                (GrantScope::Any, _) | (GrantScope::Execute, GrantScope::Read)
            ))
}
