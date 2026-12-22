// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What a request asks a third party to do with an address the caller chose
//! (the marker): the per-parameter marker, the walk that finds the unanswered
//! properties, and the sentence generated from the marker.
//!
//! RED-PROOF STUB: every function answers as if nothing were marked, so the
//! rows that fix the interface compile and fail by assertion. The change that
//! adds the behaviour replaces this file.

// Red-proof stub only: nothing outside the rows calls these yet.
#![allow(dead_code)]

use serde_json::Value;

use super::CapabilityDefinition;

/// The key a property's schema carries.
pub(crate) const MARKER_KEY: &str = "service_loads_address";

/// What the request asks the service to do with the address in a property.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ServiceLoads {
    /// The request does not ask the service to load the address.
    NotAsked,
    /// The request asks the service to load the address.
    Load,
    /// The request asks the service to load and run the page at the address.
    LoadAndRun,
}

/// The marker of one property schema: `Ok(None)` when absent, an error for any
/// value other than the three words.
pub(crate) fn service_loads(property: &Value) -> Result<Option<ServiceLoads>, String> {
    let _ = property;
    Ok(None)
}

/// The names of the input properties that look like an address.
pub(crate) fn address_properties(input: &Value) -> Vec<String> {
    let _ = input;
    Vec::new()
}

/// The address-shaped properties of `def` with no valid marker.
pub(crate) fn unanswered_address_properties(def: &CapabilityDefinition) -> Vec<String> {
    let _ = def;
    Vec::new()
}

/// Every property of `def` marked `Load` or `LoadAndRun`, by name, sorted.
pub(crate) fn loaded_addresses(def: &CapabilityDefinition) -> Vec<(String, ServiceLoads)> {
    let _ = def;
    Vec::new()
}
