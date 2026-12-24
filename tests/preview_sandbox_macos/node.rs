// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The node version call through the helper's own entry (ADR-027): the
//! target is an nvm-shaped node in the helper's home, a script that answers
//! `--version` with the given status and, run as the target, writes a file.
//! A node whose version call fails is the interpreter step's refusal and the
//! target never runs; one that answers runs.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;

use super::{err, helper_command, plan, rig};

/// A fake node under `user`'s nvm tree: `--version` exits `status`, any
/// other call writes `ran` into `marker`.
fn fake_node(user: &std::path::Path, status: u8, marker: &std::path::Path) -> PathBuf {
    let bin = user.join(".nvm/versions/node/v1.0.0/bin");
    fs::create_dir_all(&bin).unwrap();
    let node = bin.join("node");
    let script = format!(
        "#!/bin/sh\nif [ \"$1\" = --version ]; then exit {status}; fi\necho ran > '{}'\n",
        marker.display()
    );
    fs::write(&node, script).unwrap();
    fs::set_permissions(&node, fs::Permissions::from_mode(0o755)).unwrap();
    node
}

/// Kills m-interp-unchecked (no version call) and "the version call runs
/// after the target": the failing node refuses at the interpreter step and
/// its marker is never written; the control node runs and writes it.
#[test]
fn a_node_whose_version_call_fails_never_runs() {
    let rig = rig();
    for (status, runs) in [(3, false), (0, true)] {
        let user = tempfile::tempdir().unwrap();
        let user = fs::canonicalize(user.path()).unwrap();
        let marker = rig.public.join(format!("ran-{status}"));
        let node = fake_node(&user, status, &marker);
        let plan = plan(&rig, &[node.to_str().unwrap()], &[], 30);
        let out = helper_command(&plan, &user, "").output().unwrap();
        if runs {
            assert!(out.status.success(), "control: {}", err(&out));
            assert!(marker.exists(), "control: the target ran");
        } else {
            assert_eq!(out.status.code(), Some(97), "{}", err(&out));
            assert!(err(&out).contains("the interpreter"), "{}", err(&out));
            assert!(!marker.exists(), "the target never ran");
        }
    }
}
