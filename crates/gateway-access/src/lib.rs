// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! gateway-access: who may call what, decided in one place and proved.
//!
//! Every access decision mcp-gateway makes about a tool call is a pure
//! function here: which backends and tools a credential reaches, how the tool
//! policy, the certificate policy, agent scopes and identity grants combine,
//! what an exchanged token may carry, when an email address may decide
//! anything, who is an admin, and which browser requests are answered. The
//! crate has no dependency, does no I/O, keeps no state and logs nothing.
//!
//! [`call`] judges a call by all of them, and [`permit`] makes the
//! [`permit::Permit`] without which the gateway cannot send it.
//!
//! # The proof
//!
//! The functions carry contracts for the Verus verifier, written as
//! attributes that a normal build drops. `scripts/proof/verify.sh` checks
//! them, for lists and names of any length, and then the statements in
//! `proof.rs` (what the decisions guarantee) and `witnesses.rs` (that no
//! statement is empty). What the proof takes on trust is listed in
//! `docs/adr/ADR-036-access-decisions-proved.md`.
//!
//! # Changing this crate
//!
//! Every function has a contract; one without is not proved. Keep messages,
//! logging, parsing and configuration in the gateway.

#![cfg_attr(verus_only, feature(proc_macro_hygiene))]
// Written the way the verifier reads it: indexed loops, whole matches and
// plain comparisons, where clippy would suggest iterator adapters and macros
// that carry no contract.
#![allow(
    clippy::collapsible_if,
    clippy::manual_range_contains,
    clippy::match_like_matches_macro,
    clippy::needless_as_bytes,
    clippy::ptr_arg,
    clippy::redundant_as_str,
    clippy::ref_option,
    clippy::struct_excessive_bools,
    clippy::unnested_or_patterns
)]

pub mod admin;
pub mod agent;
pub mod browser;
pub mod call;
pub mod certificate;
pub mod exchange;
pub mod grant;
pub mod identity;
pub mod name;
pub mod permit;
#[cfg(verus_only)]
mod proof;
pub mod scope;
pub mod text;
pub mod tools;
#[cfg(verus_only)]
mod witnesses;
