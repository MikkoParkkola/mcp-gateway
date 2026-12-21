// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Transforms of the provider seam. Only the response transform remains: it
//! projects and redacts fields in a tool's answer.

pub mod response;

pub use response::ResponseTransform;
