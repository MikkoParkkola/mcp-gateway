// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The operator's tool policy: allow list, then deny list, then the default.

use crate::text::any_covers;
#[cfg(verus_only)]
use crate::text::some_covers;
#[cfg(verus_only)]
use vstd::prelude::*;
#[cfg(verus_only)]
use vstd::string::*;

/// The operator's tool policy.
#[derive(Debug, Clone)]
#[cfg_attr(verus_only, verus_verify)]
pub struct ToolRules {
    /// Whether the policy is in force at all.
    pub enabled: bool,
    /// Whether a tool neither list covers is allowed.
    pub default_allow: bool,
    /// Patterns that allow a tool, read first.
    pub allow: Vec<String>,
    /// Patterns that deny a tool, read when no allow pattern covers it.
    pub deny: Vec<String>,
}

/// Which part of the tool policy decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_only, verus_verify)]
pub enum ToolVerdict {
    /// Allowed: the policy is off.
    Off,
    /// Allowed by an entry of the allow list.
    AllowList,
    /// Allowed: no entry covers it and the default allows.
    Default,
    /// Denied by an entry of the deny list.
    DenyList,
    /// Denied: no entry covers it and the default denies.
    DefaultDeny,
}

#[cfg(verus_only)]
verus! {

pub open spec fn tool_verdict(rules: ToolRules, server: Seq<u8>, tool: Seq<u8>) -> ToolVerdict {
    if !rules.enabled {
        ToolVerdict::Off
    } else if some_covers(rules.allow@, server, tool) {
        ToolVerdict::AllowList
    } else if some_covers(rules.deny@, server, tool) {
        ToolVerdict::DenyList
    } else if rules.default_allow {
        ToolVerdict::Default
    } else {
        ToolVerdict::DefaultDeny
    }
}

pub open spec fn verdict_allows(verdict: ToolVerdict) -> bool {
    match verdict {
        ToolVerdict::Off | ToolVerdict::AllowList | ToolVerdict::Default => true,
        ToolVerdict::DenyList | ToolVerdict::DefaultDeny => false,
    }
}

}

impl ToolRules {
    /// What the policy says about `tool` on `server`.
    #[must_use]
    #[cfg_attr(verus_only, verus_spec(verdict =>
        ensures verdict == tool_verdict(*self, server.spec_bytes(), tool.spec_bytes()),
    ))]
    pub fn judge(&self, server: &str, tool: &str) -> ToolVerdict {
        if !self.enabled {
            ToolVerdict::Off
        } else if any_covers(self.allow.as_slice(), server, tool) {
            ToolVerdict::AllowList
        } else if any_covers(self.deny.as_slice(), server, tool) {
            ToolVerdict::DenyList
        } else if self.default_allow {
            ToolVerdict::Default
        } else {
            ToolVerdict::DefaultDeny
        }
    }
}

impl ToolVerdict {
    /// Whether the policy lets the call through.
    #[must_use]
    #[cfg_attr(verus_only, verus_spec(yes =>
        ensures yes == verdict_allows(self),
    ))]
    pub fn allows(self) -> bool {
        match self {
            Self::Off | Self::AllowList | Self::Default => true,
            Self::DenyList | Self::DefaultDeny => false,
        }
    }
}
