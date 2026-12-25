// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The gateway's data-exit rule, built on its own so it can be tested in
//! seconds. The source is the gateway's module of the same name: the gateway
//! compiles these very files, so what is tested here is what runs there.
#![deny(unsafe_code)]
#![warn(clippy::pedantic)]

#[path = "../../../src/security/data_exits/core/mod.rs"]
mod core;

pub use core::*;
