// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What a config write would move to the secret store, worked out before any store is opened: the field names (never
//! a value) and, for an adoption, each offered server's outcome.
//!
//! RED-STAGE STUB: it holds each field with its literal and its `Debug` is derived, so a literal shows in `{:?}` (row
//! D16's red). The green keeps the literals for `apply` and prints field names only.

use crate::cli_support::Outcome;

/// The literal values a write would move to the secret store, by field.
#[derive(Debug, Default)]
#[allow(
    dead_code,
    reason = "red-stage stub; the green's apply reads the literals"
)]
pub struct SecretPlan {
    fields: Vec<String>,
    literals: Vec<(String, String)>,
    outcomes: Vec<Outcome>,
}

impl SecretPlan {
    /// A plan of the `(field, literal)` pairs given, in order.
    pub(crate) fn of(literals: Vec<(String, String)>) -> Self {
        Self {
            fields: literals.iter().map(|(field, _)| field.clone()).collect(),
            literals,
            outcomes: Vec::new(),
        }
    }
    /// A plan that stores nothing.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    /// Each field bound for the store, as `backends.<name>.env.KEY` or a header, never a value.
    #[must_use]
    pub fn fields(&self) -> &[String] {
        &self.fields
    }

    /// Each offered server's outcome, in input order; empty unless the plan came from an adoption.
    #[must_use]
    pub fn outcomes(&self) -> &[Outcome] {
        &self.outcomes
    }
}
