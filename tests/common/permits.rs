// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What a test sends through a backend. A backend takes no bare method name
//! (ADR-036): a tool call goes out on a permit, as the gateway's do.

#![allow(dead_code, reason = "each test uses the part it needs")]

use gateway_access::admin::{Credential, makes_admin};
use gateway_access::call::{AgentGate, CertificateGate, Destination, Question, judge};
use gateway_access::permit::{
    OtherMethod, Permit, Scan, clear_admin, clear_content, clear_own_capability, permit,
};
use gateway_access::scope::admin_standing;
use gateway_access::tools::ToolRules;

/// The permit of whoever runs this test to call `tool` on `server`.
pub fn tool_call(server: &str, tool: &str) -> Permit {
    let off = ToolRules {
        enabled: false,
        default_allow: true,
        allow: Vec::new(),
        deny: Vec::new(),
    };
    let caller = judge(Question {
        server,
        tool,
        reach: None,
        tools: &off,
        certificate: CertificateGate::Off,
        agent: AgentGate::Off,
    })
    .ok()
    .and_then(|judged| judged.towards(Destination::Trusted))
    .expect("a plain tool name");
    let who = Credential::LocalOperator;
    permit(
        caller,
        clear_admin(true, admin_standing(makes_admin(who), &[])).expect("an admin"),
        clear_own_capability(who).expect("the local operator"),
        clear_content(Scan::Off).expect("no scan"),
    )
    .expect("both names given")
}

/// Any other method.
pub fn method(name: &str) -> Option<OtherMethod<'_>> {
    let other = OtherMethod::new(name);
    assert!(other.is_some(), "'{name}' needs a permit");
    other
}
