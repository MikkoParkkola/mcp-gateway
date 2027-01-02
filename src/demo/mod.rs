// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The large-catalogue demo: read-only tools of public services, held to a
//! reviewed list of operations.

pub(crate) mod answer;
pub(crate) mod check;
pub(crate) mod manifest;
mod request;
pub(crate) mod run;
pub(crate) mod told;

#[cfg(tp3)]
#[cfg(test)]
mod answer_tests;
#[cfg(tp3)]
#[cfg(test)]
mod check_tests;
#[cfg(tp3)]
#[cfg(test)]
mod child_tests;
#[cfg(tp3)]
#[cfg(test)]
mod limits_tests;
#[cfg(tp3)]
#[cfg(test)]
mod pack_tests;
#[cfg(test)]
#[path = "small_pack_tests.rs"]
pub(crate) mod small_pack;
