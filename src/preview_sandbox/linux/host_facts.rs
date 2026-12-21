// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The host's settings and the refusal they give a failed start.

use std::fs;
use std::path::Path;

use crate::preview_sandbox::Refusal;

/// The host settings that decide which refusal a failed start gets.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct HostFacts {
    pub(super) max_user_namespaces: Option<String>,
    pub(super) apparmor_restricts_userns: Option<String>,
    pub(super) in_container: bool,
}

impl HostFacts {
    pub(super) fn read() -> Self {
        let sysctl = |path: &str| fs::read_to_string(path).ok().map(|s| s.trim().to_owned());
        Self {
            max_user_namespaces: sysctl("/proc/sys/user/max_user_namespaces"),
            apparmor_restricts_userns: sysctl(
                "/proc/sys/kernel/apparmor_restrict_unprivileged_userns",
            ),
            in_container: Path::new("/.dockerenv").exists()
                || Path::new("/run/.containerenv").exists(),
        }
    }

    /// Whether this host's `AppArmor` restricts unprivileged user namespaces,
    /// the fact a reported mount denial is judged by.
    pub(super) fn restricts_userns(&self) -> bool {
        self.apparmor_restricts_userns.as_deref() == Some("1")
    }
}

/// Name why `unshare` or the helper failed, from what it printed and the
/// host's own settings, so the refusal can say which one-time step fixes it.
/// Production reads this through the probe, which passes its facts; the
/// fetch rows name a helper's refusal with it.
#[cfg(test)]
pub(super) fn classify(stderr: &str) -> Refusal {
    classify_with(stderr, &HostFacts::read())
}

pub(super) fn classify_with(stderr: &str, host: &HostFacts) -> Refusal {
    let apparmor = host.apparmor_restricts_userns.as_deref() == Some("1");
    // The helper's own refusal names its step. On an AppArmor-restricted host
    // the namespaces can be created and the mounts inside them still denied,
    // which the one-time profile fixes too.
    if let Some(step) = stderr
        .lines()
        .find_map(|line| line.strip_prefix("preview-sandbox: refused at "))
    {
        let denied = step.contains("Permission denied") || step.contains("Operation not permitted");
        let mounting = ["mounting", "binding", "masking", "remounting", "pivoting"]
            .iter()
            .any(|verb| step.starts_with(verb));
        if apparmor && denied && mounting {
            return Refusal::AppArmorRestricted;
        }
        return Refusal::Step(step.to_owned());
    }
    if host.max_user_namespaces.as_deref() == Some("0") {
        return Refusal::UserNamespacesDisabled;
    }
    // A container first: its sysctls are the host's, but its seccomp denial
    // is what refused, and no AppArmor profile lifts that.
    if host.in_container {
        return Refusal::Container;
    }
    if apparmor {
        return Refusal::AppArmorRestricted;
    }
    Refusal::Step(format!("starting the namespaces ({})", stderr.trim()))
}
