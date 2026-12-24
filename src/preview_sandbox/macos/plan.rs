// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What the gateway tells the macOS `__preview-sandbox` (ADR-027): one JSON
//! argument, every field required and none unknown. The helper builds the
//! Seatbelt profile itself from `profile`, with the same builder the report
//! reads, so the text it runs is always the production one.

use std::collections::HashSet;
use std::ffi::OsString;

use serde::{Deserialize, Serialize};

use super::MARK;
use crate::preview_sandbox::helper_args::decode;

/// The helper's whole plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Plan {
    /// The argv, its first entry the program as an absolute path: nothing is
    /// looked up through `PATH`.
    pub(crate) target: Vec<String>,
    /// The target's whole environment, the marker excepted: the helper adds
    /// [`MARK`] and nothing else.
    pub(crate) env: Vec<(String, String)>,
    /// The preview id, the value of [`MARK`].
    pub(crate) mark: String,
    /// What the run profile is built from.
    pub(crate) profile: ProfilePlan,
    /// CPU seconds each process may use, soft and hard: past it the kernel
    /// sends SIGXCPU, which ends a process that keeps its default action.
    /// macOS sends no SIGKILL at the hard limit (measured on macOS 27.2), so
    /// one that catches or ignores SIGXCPU is not ended by this.
    pub(crate) cpu: u64,
    /// The user's process count when the gateway looked; the limit is this
    /// plus the shared headroom (`helper_args::PROCESS_HEADROOM`).
    pub(crate) processes: u64,
}

/// The run profile's inputs: canonical absolute paths, which the helper
/// checks against the file system before it builds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProfilePlan {
    /// The preview home, readable and writable.
    pub(crate) home: String,
    /// The gateway's state, config and data paths, denied last.
    pub(crate) protected: Vec<String>,
    /// Set when the target is node; the helper checks it again.
    #[serde(default)]
    pub(crate) node: Option<NodePlan>,
}

/// Node's canonical file and the user's own home (for nvm).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NodePlan {
    pub(crate) binary: String,
    pub(crate) user_home: String,
}

/// The plan in `arg`, decoded and checked.
///
/// # Errors
///
/// The refusal text: an argument that is not a plan, or a plan [`check`]
/// refuses.
pub(crate) fn parse(arg: Option<&OsString>) -> Result<Plan, String> {
    let plan: Plan = decode(arg)?;
    check(&plan)?;
    Ok(plan)
}

/// The largest CPU limit a plan may ask for, in seconds: far past the 30 s
/// preview, and far below `RLIM_INFINITY`, which would switch the limit off.
const MAX_CPU_SECONDS: u64 = 3600;

/// The largest process count a plan may carry: past any per-user limit
/// macOS allows, and far below `RLIM_INFINITY` once the headroom is added.
pub(super) const MAX_PROCESSES: u64 = 1_000_000;

/// Environment name prefixes macOS removes when it starts `sandbox-exec`
/// (a platform binary, so dyld drops them): a plan naming one would hand
/// the target an environment other than the one it states.
const STRIPPED: [&str; 2] = ["DYLD_", "__XPC_DYLD_"];

/// Refuse an empty field, a relative program, a NUL anywhere, an
/// environment entry that is unnamed, holds `=`, repeats, names the marker
/// or one macOS strips, a CPU limit of zero or past [`MAX_CPU_SECONDS`],
/// and a process count of zero or past [`MAX_PROCESSES`].
fn check(plan: &Plan) -> Result<(), String> {
    let refused = |why: &str| Err(format!("checking the plan ({why})"));
    let has_nul = |text: &String| text.contains('\0');
    match plan.target.first() {
        None => return refused("an empty target"),
        Some(program) if !program.starts_with('/') => {
            return refused("the program is not an absolute path");
        }
        Some(_) => {}
    }
    if plan.env.is_empty() {
        return refused("an empty environment");
    }
    let mut names = HashSet::new();
    for (name, _) in &plan.env {
        if name.is_empty() || name.contains('=') {
            return refused("an environment name that is empty or holds =");
        }
        if name == MARK {
            return refused("the environment already holds the marker");
        }
        if STRIPPED.iter().any(|prefix| name.starts_with(prefix)) {
            // The name alone: a value may be a secret.
            return Err(format!(
                "checking the plan (the environment name {name} is removed by macOS before the target starts)"
            ));
        }
        if !names.insert(name) {
            return refused("an environment name given twice");
        }
    }
    if plan.mark.is_empty() {
        return refused("an empty marker");
    }
    if plan.profile.home.is_empty() || plan.profile.protected.is_empty() {
        return refused("an empty profile path list");
    }
    if plan.profile.protected.iter().any(String::is_empty) {
        return refused("an empty protected path");
    }
    if let Some(node) = &plan.profile.node
        && [&node.binary, &node.user_home]
            .iter()
            .any(|path| !path.starts_with('/') || has_nul(*path))
    {
        return refused("a node path that is not absolute, or holds a NUL");
    }
    let texts = plan.target.iter().chain([&plan.mark, &plan.profile.home]);
    let env = plan.env.iter().flat_map(|(k, v)| [k, v]);
    if texts.chain(env).chain(&plan.profile.protected).any(has_nul) {
        return refused("a NUL byte");
    }
    if plan.cpu == 0 || plan.cpu > MAX_CPU_SECONDS {
        return refused("a CPU limit of zero or past an hour");
    }
    if plan.processes == 0 || plan.processes > MAX_PROCESSES {
        return refused("a process count of zero or past a million");
    }
    Ok(())
}

#[cfg(tp1)]
#[cfg(test)]
#[path = "plan_tests.rs"]
mod tests;
