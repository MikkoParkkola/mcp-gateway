// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Marks official release builds with `cfg(mcp_gateway_official)`; the rule
//! lives in `scripts/dev/official-build.rs` so the heartbeat rows can test it.

#[path = "scripts/dev/official-build.rs"]
mod official_build;

fn main() {
    official_build::print_cargo_lines();
}
