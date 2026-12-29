// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! CAP-016: instructions hidden in a tool file, found by the rule connected
//! servers are checked with (AX-010).

use super::Issue;
use crate::capability::CapabilityDefinition;
use crate::validator::rules::tool_poisoning::findings_in;
use crate::validator::{Severity, tool_text};

/// The check's code.
pub(crate) const HIDDEN_TEXT: &str = "CAP-016";

/// Judge every text of `cap` that can reach an agent.
///
/// The definition's own texts are read, not the served description: that one
/// only adds tags and field names, and read as prose it would refuse an
/// honest field called `shadow`.
pub(super) fn check_hidden_text(cap: &CapabilityDefinition, issues: &mut Vec<Issue>) {
    let entries = match tool_text::of_definition(cap) {
        Ok(entries) => entries,
        Err(error) => {
            issues.push(Issue::error(
                HIDDEN_TEXT,
                format!("the check for hidden instructions could not run: {error}"),
            ));
            return;
        }
    };
    let (findings, unlisted) = findings_in(&entries);
    for (severity, place, pattern) in findings {
        let message = format!("at `{place}`: looks like a hidden instruction (`{pattern}`)");
        issues.push(if severity == Severity::Fail {
            Issue::error(HIDDEN_TEXT, message)
        } else {
            Issue::warning(HIDDEN_TEXT, message)
        });
    }
    if unlisted > 0 {
        issues.push(Issue::warning(
            HIDDEN_TEXT,
            format!("and {unlisted} more findings like these"),
        ));
    }
}
