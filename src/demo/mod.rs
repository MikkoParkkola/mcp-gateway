// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The large-catalogue demo: read-only tools of public services, held to a
//! reviewed list of operations.

pub(crate) mod check;
pub(crate) mod manifest;

#[cfg(tp1)]
#[cfg(test)]
mod check_tests;
#[cfg(tp1)]
#[cfg(test)]
mod limits_tests;
#[cfg(tp1)]
#[cfg(test)]
mod small_pack;
