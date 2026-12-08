// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Pins the public `config` paths of types that public config fields and
//! signatures name but whose own modules are crate-private. This file names
//! each through `mcp_gateway::config` as an outside caller would, so a path
//! that disappears is a compile error here, not a silent loss of a name.

use mcp_gateway::config::{
    ActorSpec, BodySpec, CapabilityErrorBudgetConfig, ContextActionRisk, ContextDataClass,
    ContextIntegrityAuditEvent, ContextIntegrityClassification, ContextIntegrityClassifier,
    ContextIntegrityDecisionExplanation, ContextIntegrityDecisionKind, ContextIntegrityEvaluation,
    ContextIntegrityFinding, ContextIntegrityInput, ContextIntegrityKernel, ContextIntegrityPolicy,
    ContextIntegrityPolicyMode, ContextIntegrityPolicyPreset, ContextIntegrityPolicyVerdict,
    ContextIntegrityTransformedContent, ContextProvenance, ContextTrustBoundary, EnvTimeSpec,
    ErrorBudgetConfig, KillSwitch, ProjectionMode, ProjectionSpec, Role, SecretResolver,
    SubjectSpec, UrlSpec,
};

/// One entry per re-exported type: the count below is the pin.
macro_rules! type_names {
    ($($t:ty),+ $(,)?) => { [$(std::any::type_name::<$t>()),+] };
}

#[test]
fn types_named_by_public_signatures_have_a_public_config_path() {
    let names = type_names![
        ActorSpec,
        BodySpec,
        CapabilityErrorBudgetConfig,
        ContextActionRisk,
        ContextDataClass,
        ContextIntegrityAuditEvent,
        ContextIntegrityClassification,
        ContextIntegrityClassifier,
        ContextIntegrityDecisionExplanation,
        ContextIntegrityDecisionKind,
        ContextIntegrityEvaluation,
        ContextIntegrityFinding,
        ContextIntegrityInput,
        ContextIntegrityKernel,
        ContextIntegrityPolicy,
        ContextIntegrityPolicyMode,
        ContextIntegrityPolicyPreset,
        ContextIntegrityPolicyVerdict,
        ContextIntegrityTransformedContent,
        ContextProvenance,
        ContextTrustBoundary,
        EnvTimeSpec,
        ErrorBudgetConfig,
        KillSwitch,
        ProjectionMode,
        ProjectionSpec,
        Role,
        SecretResolver,
        SubjectSpec,
        UrlSpec,
    ];
    assert_eq!(names.len(), 30, "the re-export set changed; update the pin");
    for name in names {
        assert!(name.starts_with("mcp_gateway::"), "{name}");
    }
}
