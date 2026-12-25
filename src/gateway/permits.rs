// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Permits for calls no configured rule applies to (ADR-036).
//!
//! A served call gets its permit at the dispatch chokepoint. The one other
//! caller is the person who started this process, on its own command line.

use gateway_access::admin::{Credential, makes_admin};
use gateway_access::call::{AgentGate, CertificateGate, Cleared, Destination, Question, judge};
use gateway_access::permit::{
    Permit, Scan, clear_admin, clear_content, clear_own_capability, permit,
};
use gateway_access::scope::{AdminStanding, admin_standing};
use gateway_access::tools::ToolRules;

use crate::{Error, Result};

/// A tool policy that is off.
static OFF: ToolRules = ToolRules {
    enabled: false,
    default_allow: true,
    allow: Vec::new(),
    deny: Vec::new(),
};

/// The clearance of a caller with no credential, certificate or agent rule,
/// under no tool policy; `None` when `tool` is not a plain name.
pub(crate) fn unscoped<'a>(server: &'a str, tool: &'a str) -> Option<Cleared<'a>> {
    judge(Question {
        server,
        tool,
        reach: None,
        tools: &OFF,
        certificate: CertificateGate::Off,
        agent: AgentGate::Off,
    })
    .ok()?
    .towards(Destination::Trusted)
}

/// The admin standing of the person who started this process.
pub(crate) fn local_operator_standing() -> AdminStanding {
    admin_standing(makes_admin(Credential::LocalOperator), &[])
}

/// The backend name a capability run from the command line is permitted under.
const COMMAND_LINE: &str = "command_line";

/// The permit of the person who started this process to run their own
/// `capability`, from the command line. Never for a served call.
///
/// # Errors
/// `Error::Config` when the capability's name is not one a call may name.
pub fn for_local_operator(capability: &str) -> Result<Permit> {
    let who = Credential::LocalOperator;
    unscoped(COMMAND_LINE, capability)
        .zip(clear_admin(true, local_operator_standing()))
        .zip(clear_own_capability(who).zip(clear_content(Scan::Off)))
        .and_then(|((caller, admin), (grant, content))| permit(caller, admin, grant, content))
        .ok_or_else(|| {
            Error::Config(format!(
                "'{capability}' is not a name a tool call may use (letters, digits, _ and -, \
                 at most 128)"
            ))
        })
}

/// A permit for a test that is not about who may call.
#[cfg(test)]
pub(crate) fn for_test(server: &str, tool: &str) -> Permit {
    let who = Credential::LocalOperator;
    let caller = unscoped(server, tool).expect("a plain tool name");
    let admin = clear_admin(true, local_operator_standing()).expect("an admin");
    let grant = clear_own_capability(who).expect("the local operator");
    let content = clear_content(Scan::Off).expect("no scan");
    permit(caller, admin, grant, content).expect("both names given")
}
