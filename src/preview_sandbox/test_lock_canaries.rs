// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Locks the lock check refuses, one per place a refusal could quote a
//! package-chosen name, each carrying that name: `x y<b>`, outside npm's
//! name grammar. The lock check's unit rows and the route's rows read these
//! same texts, so the unit rows vet the exact lock each route row's fake npm
//! writes. Standard library only (`#[path]` in both crates); no single quote,
//! as the fake npm writes them inside one.
#![allow(
    dead_code,
    reason = "each crate that includes this file uses part of it"
)]

/// Both halves of the canary name, each of which must stay out of a refusal.
pub(crate) const CANARIES: [&str; 2] = ["x y", "<b>"];

/// A canary inside npm's name grammar, so the lock check's own reason does
/// quote it: only the control socket keeps it from the answer.
pub(crate) const REGISTRY_CANARY: &str = "r31-registry-canary";

/// An entry key with no `resolved`, named [`REGISTRY_CANARY`].
pub(crate) const REGISTRY_NAME: Slot = Slot {
    name: "registry-name",
    lock: r#"{"lockfileVersion":3,"packages":{"":{"dependencies":{"ok":"1.0.0"}},"node_modules/ok":{"version":"1.0.0","resolved":"https://registry.npmjs.org/ok/-/ok-1.0.0.tgz"},"node_modules/r31-registry-canary":{"version":"1.0.0"}}}"#,
    reason: "the install holds node_modules/r31-registry-canary, which is not from the registry",
};

/// One lock, and the reason the check gives for it (after "cannot be
/// previewed: ").
pub(crate) struct Slot {
    pub(crate) name: &'static str,
    pub(crate) lock: &'static str,
    pub(crate) reason: &'static str,
}

/// Key, peer, dependency range, missing dependency: one per refusing branch.
pub(crate) static SLOTS: [Slot; 4] = [
    Slot {
        name: "key",
        lock: r#"{"lockfileVersion":3,"packages":{"":{"dependencies":{"ok":"1.0.0"}},"node_modules/ok":{"version":"1.0.0","resolved":"https://registry.npmjs.org/ok/-/ok-1.0.0.tgz"},"node_modules/x y<b>":{"version":"1.0.0"}}}"#,
        reason: "the install holds the package, which is not from the registry",
    },
    Slot {
        name: "peer",
        lock: r#"{"lockfileVersion":3,"packages":{"":{"dependencies":{"ok":"1.0.0"}},"node_modules/ok":{"version":"1.0.0","resolved":"https://registry.npmjs.org/ok/-/ok-1.0.0.tgz","peerDependencies":{"x y<b>":"git+https://example.invalid/x.git"}}}}"#,
        reason: "the install holds a dependency of node_modules/ok, which is not from the registry",
    },
    Slot {
        name: "dep-range",
        lock: r#"{"lockfileVersion":3,"packages":{"":{"dependencies":{"ok":"1.0.0"}},"node_modules/ok":{"version":"1.0.0","resolved":"https://registry.npmjs.org/ok/-/ok-1.0.0.tgz","dependencies":{"x y<b>":"git+https://example.invalid/x.git"}}}}"#,
        reason: "the install holds a dependency of node_modules/ok, which is not from the registry",
    },
    Slot {
        name: "dep-missing",
        lock: r#"{"lockfileVersion":3,"packages":{"":{"dependencies":{"ok":"1.0.0"}},"node_modules/ok":{"version":"1.0.0","resolved":"https://registry.npmjs.org/ok/-/ok-1.0.0.tgz","dependencies":{"x y<b>":"^1.0.0"}}}}"#,
        reason: "a dependency, needed by node_modules/ok, has no entry in the lock",
    },
];
