// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What a config write would move to the secret store, worked out before any store is opened: the field names (never
//! a value) and, for an adoption, each offered server's outcome.
//!
//! The literals stay in memory for `ConfigPlan::apply`; `Debug` prints the field names and the outcomes only.

use crate::cli_support::Outcome;

/// One backend's literals a write would store: the backend's name, its outcome's place among an adoption's offered
/// servers (`None` for `add` and `setup`, whose oversized value refuses the write instead of skipping the server), and
/// each literal as `(header?, key, value)`.
#[derive(Clone)]
pub(crate) struct PlannedBackend {
    pub(crate) name: String,
    pub(crate) outcome: Option<usize>,
    pub(crate) literals: Vec<(bool, String, String)>,
}

/// The literal values a write would move to the secret store, by field.
#[derive(Default)]
pub struct SecretPlan {
    fields: Vec<String>,
    backends: Vec<PlannedBackend>,
    outcomes: Vec<Outcome>,
}

impl std::fmt::Debug for SecretPlan {
    /// Field names and outcomes only: never a value.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretPlan")
            .field("fields", &self.fields)
            .field("outcomes", &self.outcomes)
            .finish_non_exhaustive()
    }
}

impl SecretPlan {
    /// A plan of the backends given, in order, with an adoption's outcomes (empty for `add` and `setup`).
    pub(crate) fn of(backends: Vec<PlannedBackend>, outcomes: Vec<Outcome>) -> Self {
        let fields = backends
            .iter()
            .flat_map(|b| {
                b.literals.iter().map(move |(header, key, _)| {
                    format!(
                        "backends.{}.{}.{key}",
                        b.name,
                        if *header { "headers" } else { "env" }
                    )
                })
            })
            .collect();
        Self {
            fields,
            backends,
            outcomes,
        }
    }

    /// The planned backends with their literals, for `apply`.
    pub(crate) fn backends(&self) -> &[PlannedBackend] {
        &self.backends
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
