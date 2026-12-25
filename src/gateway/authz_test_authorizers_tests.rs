// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The authorizers tests judge with.

use super::{
    AuthorizationError, BackendGrant, Decision, QuotaPrincipal, ToolAuthorizer, ToolTarget,
    Transport,
};

/// Permits everything. Test-only, so a release build cannot reach it and the
/// guard cannot be defeated by satisfying the type permissively.
pub(crate) struct AllowAll;

impl ToolAuthorizer for AllowAll {
    fn generation(&self) -> Option<&crate::config_reload::Generation> {
        None
    }
    fn quota_principal(&self) -> Option<&QuotaPrincipal> {
        None
    }
    fn backend_grant(&self) -> BackendGrant<'_> {
        BackendGrant::Unscoped
    }
    fn decide<'a>(&'a self, target: ToolTarget<'a>) -> Decision<'a> {
        Decision::open(target)
    }
    fn admits_backend(&self, _server: &str) -> bool {
        true
    }
    fn transport(&self) -> Transport {
        Transport::Test
    }
    fn caller_name(&self) -> Option<&str> {
        None
    }
}

/// Refuses everything. Test-only, and the instrument for the chokepoint
/// coverage cases: every dispatch shape must be refused when it denies.
pub(crate) struct DenyAll;

impl ToolAuthorizer for DenyAll {
    fn generation(&self) -> Option<&crate::config_reload::Generation> {
        None
    }
    fn quota_principal(&self) -> Option<&QuotaPrincipal> {
        None
    }
    fn backend_grant(&self) -> BackendGrant<'_> {
        BackendGrant::Unscoped
    }
    fn decide<'a>(&'a self, target: ToolTarget<'a>) -> Decision<'a> {
        Decision::of(Err(AuthorizationError::forbidden(
            crate::security::decision_record::DecisionKind::ToolPolicy,
            -32003,
            format!(
                "denied by test authorizer: '{}' on '{}'",
                target.tool, target.server
            ),
        )))
    }
    fn admits_backend(&self, _server: &str) -> bool {
        false
    }
    fn transport(&self) -> Transport {
        Transport::Test
    }
    fn caller_name(&self) -> Option<&str> {
        None
    }
}

/// Denies one named tool and permits everything else. Test-only.
///
/// `DenyAll` cannot express "the run carried on to a step it WAS allowed to
/// take", because it denies that step too — so a case asserting a successor
/// executes needs a selective verdict or it asserts nothing about success.
pub(crate) struct DenyOne {
    pub(crate) tool: &'static str,
}

impl ToolAuthorizer for DenyOne {
    fn generation(&self) -> Option<&crate::config_reload::Generation> {
        None
    }
    fn quota_principal(&self) -> Option<&QuotaPrincipal> {
        None
    }
    fn backend_grant(&self) -> BackendGrant<'_> {
        BackendGrant::Unscoped
    }
    fn decide<'a>(&'a self, target: ToolTarget<'a>) -> Decision<'a> {
        if target.tool == self.tool {
            return Decision::of(Err(AuthorizationError::forbidden(
                crate::security::decision_record::DecisionKind::ToolPolicy,
                -32003,
                format!("denied by test authorizer: '{}'", target.tool),
            )));
        }
        Decision::open(target)
    }
    fn admits_backend(&self, _server: &str) -> bool {
        true
    }
    fn transport(&self) -> Transport {
        Transport::Test
    }
    fn caller_name(&self) -> Option<&str> {
        None
    }
}

/// Counts consultations, delegating the verdict. Test-only.
///
/// Counts per `(server, tool)` rather than in total: a whole-run count is
/// satisfied by a terminal refusal, and cannot distinguish "consulted once for
/// this step" from "consulted once for the whole playbook".
pub(crate) struct CountingAuthorizer<A: ToolAuthorizer> {
    inner: A,
    counts: std::sync::Mutex<std::collections::BTreeMap<String, usize>>,
}

impl<A: ToolAuthorizer> CountingAuthorizer<A> {
    pub(crate) fn new(inner: A) -> Self {
        Self {
            inner,
            counts: std::sync::Mutex::new(std::collections::BTreeMap::new()),
        }
    }

    /// Consultations recorded for one target.
    pub(crate) fn count_for(&self, server: &str, tool: &str) -> usize {
        self.counts
            .lock()
            .expect("counting authorizer mutex poisoned")
            .get(&format!("{server}:{tool}"))
            .copied()
            .unwrap_or(0)
    }
}

impl<A: ToolAuthorizer> ToolAuthorizer for CountingAuthorizer<A> {
    fn generation(&self) -> Option<&crate::config_reload::Generation> {
        self.inner.generation()
    }
    fn quota_principal(&self) -> Option<&QuotaPrincipal> {
        self.inner.quota_principal()
    }
    fn backend_grant(&self) -> BackendGrant<'_> {
        self.inner.backend_grant()
    }
    fn decide<'a>(&'a self, target: ToolTarget<'a>) -> Decision<'a> {
        *self
            .counts
            .lock()
            .expect("counting authorizer mutex poisoned")
            .entry(format!("{}:{}", target.server, target.tool))
            .or_insert(0) += 1;
        self.inner.decide(target)
    }
    fn admits_backend(&self, server: &str) -> bool {
        self.inner.admits_backend(server)
    }
    fn transport(&self) -> Transport {
        self.inner.transport()
    }
    fn caller_name(&self) -> Option<&str> {
        self.inner.caller_name()
    }
}
