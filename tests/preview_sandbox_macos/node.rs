// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The node version call through the helper's own entry (ADR-027): the
//! target is an nvm-shaped node in the helper's home, a script that answers
//! `--version` with the given status and, run as the target, writes a file.
//! A node whose version call fails is the interpreter step's refusal and the
//! target never runs; one that answers runs. And a real Homebrew node, which
//! cannot read the install's `etc`.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;

use super::{err, helper_command, inside, plan, required, rig};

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

/// The canonical file of an installed Homebrew node, whichever version.
pub(crate) fn homebrew_node() -> Option<PathBuf> {
    let kegs = fs::read_dir("/opt/homebrew/Cellar").ok()?.flatten();
    let nodes = kegs.filter(|keg| {
        let name = keg.file_name();
        name == "node" || name.to_string_lossy().starts_with("node@")
    });
    nodes
        .filter_map(|keg| fs::read_dir(keg.path()).ok())
        .flat_map(Iterator::flatten)
        .map(|version| version.path().join("bin/node"))
        .find(|node| node.is_file())
}

/// A real Homebrew node cannot read a file in the install's `etc` folder
/// under the preview's profile, while the same script reads a file the
/// profile allows, and reads that `etc` file outside the sandbox.
#[test]
fn a_homebrew_node_cannot_read_the_installs_etc() {
    use std::io::Write as _;
    const READ: &str = "try { console.log(require('fs').readFileSync(process.argv[1], 'utf8')) } \
                        catch (e) { console.log(e.code) }";
    let Some(node) = homebrew_node() else {
        required::skip_or_fail("a node installed with Homebrew");
        return;
    };
    let node = node.to_str().unwrap();
    let rig = rig();
    let mut canary = tempfile::NamedTempFile::new_in("/opt/homebrew/etc").unwrap();
    canary.write_all(b"secret").unwrap();
    let canary = canary.path().to_str().unwrap();
    let allowed = rig.public.join("allowed");
    fs::write(&allowed, "allowed").unwrap();

    let outside = std::process::Command::new(node)
        .args(["-e", READ, canary])
        .output()
        .unwrap();
    assert_eq!(outside.stdout, b"secret\n", "{}", err(&outside));
    for (path, said) in [
        (allowed.to_str().unwrap(), "allowed\n"),
        (canary, "EPERM\n"),
    ] {
        let out = inside(&rig, &[node, "-e", READ, path]);
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            said,
            "{path}: {}",
            err(&out)
        );
    }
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
