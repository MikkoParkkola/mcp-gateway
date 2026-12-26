// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The rows: descriptors (M1), canaries (M2), not found (M5), environment
//! (M6), limits (M7), unresolved paths (M8); the keychain and the home lock
//! are in `lock.rs`, the network and signal reach in `reach.rs`.

#[path = "lock.rs"]
mod lock;
#[path = "reach.rs"]
mod reach;

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::process::ExitStatusExt as _;
use std::process::Child;
use std::time::{Duration, Instant};

use super::{MARK, MARK_VALUE, Rig, err, helper, helper_command, inside, lines, plan, rig};
use super::{denied_inside, readable_inside};

/// M1: a descriptor inherited without close-on-exec refuses before the
/// target runs; the same wrapper without it runs the target.
#[test]
fn m1_a_stray_descriptor_refuses_before_the_target_runs() {
    let rig = rig();
    let ran = rig.public.join("ran");
    let target = ["/usr/bin/touch", ran.to_str().unwrap()];
    let plan = plan(&rig, &target, &[], 30);
    let out = helper(&plan, Some("exec 5</dev/null; "));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(97), "{stderr}");
    let named = stderr.contains(
        "checking descriptors (inherited: [5]; the gateway was started with extra open files)",
    );
    assert!(named, "{stderr}");
    assert!(!ran.exists(), "the target ran");

    let control = helper(&plan, None);
    assert!(control.status.success(), "{}", err(&control));
    assert!(ran.exists(), "the control's target did not run");
}

/// M2: canaries in the state, config and data folders (inside the allowed
/// home, so only their own denies hide them), in the user's real home, and
/// in that home's data-volume spelling, are unreadable inside; a sibling in
/// the same home reads back.
#[test]
fn m2_protected_places_cannot_be_read_inside() {
    let rig = rig();
    let public = rig.public.join("canary");
    fs::write(&public, b"public").unwrap();
    readable_inside(&rig, &public, b"public");
    for dir in &rig.protected {
        let canary = dir.join("canary");
        fs::write(&canary, b"protected").unwrap();
        denied_inside(&rig, &canary, b"protected");
    }
    let user_home = std::env::var_os("HOME").expect("HOME");
    let real = tempfile::tempdir_in(fs::canonicalize(user_home).unwrap()).unwrap();
    let canary = real.path().join("canary");
    fs::write(&canary, b"home").unwrap();
    denied_inside(&rig, &canary, b"home");
    let data = format!("/System/Volumes/Data{}", canary.display());
    let data = std::path::Path::new(&data);
    // A verified alias: the same file by device and inode, so a refusal
    // there is the profile's, never a path that does not exist. The home's
    // own deny of `/Users` covers this spelling too (measured with every
    // other read open and the data-volume deny out); that deny is a second
    // layer, which this row does not prove.
    let (here, there) = (fs::metadata(&canary).unwrap(), fs::metadata(data).unwrap());
    assert_eq!(
        (here.dev(), here.ino()),
        (there.dev(), there.ino()),
        "not an alias"
    );
    denied_inside(&rig, data, b"home");
}

/// The report's `listed_only` and `stat_only`, as the system holds them: the
/// root's names can be listed inside; `/private`, above the home, can be
/// stat'ed and not listed.
#[test]
fn the_root_can_be_listed_and_a_folder_above_the_home_only_statted() {
    let rig = rig();
    assert!(rig.home.starts_with("/private"), "premise");
    let root = inside(&rig, &["/bin/ls", "/"]);
    assert!(root.status.success(), "{}", err(&root));
    assert!(lines(&root).iter().any(|name| name == "private"));
    let above = inside(&rig, &["/bin/ls", "-d", "/private"]);
    assert!(above.status.success(), "{}", err(&above));
    let listed = inside(&rig, &["/bin/ls", "/private"]);
    assert!(!listed.status.success(), "/private was listed inside");
    assert!(listed.stdout.is_empty());
    let stderr = err(&listed);
    assert!(stderr.contains("Operation not permitted"), "{stderr}");
}

/// M5: a program that does not exist is refused by name; "not found" never
/// reaches the target as a run.
#[test]
fn m5_a_missing_program_is_refused_by_name() {
    let missing = inside(&rig(), &["/no/such/program"]);
    let stderr = err(&missing);
    assert_eq!(missing.status.code(), Some(97), "{stderr}");
    assert!(stderr.contains("finding /no/such/program"), "{stderr}");
}

/// M6: the target's environment is the plan's and the marker, nothing else.
#[test]
fn m6_the_target_gets_the_plans_environment_and_the_marker() {
    let rig = rig();
    let out = helper(&plan(&rig, &["/usr/bin/env"], &[("LANG", "C")], 30), None);
    assert!(out.status.success(), "{}", err(&out));
    let got: BTreeSet<String> = lines(&out).into_iter().collect();
    let home = rig.home.display();
    let want: BTreeSet<String> = [
        "PATH=/usr/bin:/bin".to_owned(),
        format!("HOME={home}"),
        "LANG=C".to_owned(),
        format!("{MARK}={MARK_VALUE}"),
    ]
    .into();
    assert_eq!(got, want);
}

/// The helper's file-size limit (`helper_args::FILE_SIZE`), in bytes.
const FILE_SIZE: u64 = 512 << 20;

/// M7: every limit holds inside the profile with hard equal to soft: file
/// size, descriptors, processes and CPU seconds. macOS's `/bin/sh` (bash
/// 3.2) prints `ulimit -f` in 1024-byte blocks even as `sh` (measured:
/// after `ulimit -f 1024`, getrlimit reads 1048576 bytes), so the file size
/// reads `FILE_SIZE / 1024`. M7c checks the bytes themselves.
#[test]
fn m7_the_limits_hold_inside_hard_equal_to_soft() {
    let rig = rig();
    let script = "for o in f n u t; do ulimit -S$o; ulimit -H$o; done";
    let out = helper(&plan(&rig, &["/bin/sh", "-c", script], &[], 7), None);
    assert!(out.status.success(), "{}", err(&out));
    let processes = (super::processes() + 256).to_string();
    let blocks = (FILE_SIZE / 1024).to_string();
    let want: Vec<String> = [blocks.as_str(), "1024", processes.as_str(), "7"]
        .iter()
        .flat_map(|v| [(*v).to_owned(), (*v).to_owned()])
        .collect();
    assert_eq!(lines(&out), want);
}

/// M7c: the file-size promise in bytes, without writing 512 MiB: in a sparse
/// file inside the home, one byte at offset `FILE_SIZE - 1` is written, one
/// byte at offset `FILE_SIZE` fails with "File too large". The shell ignores
/// SIGXFSZ, and `dd` inherits that, so the error is what shows.
#[test]
fn m7c_one_byte_past_the_file_size_limit_is_refused() {
    let rig = rig();
    let write =
        |at: u64| format!("/bin/dd if=/dev/zero of=sparse bs=1 count=1 seek={at} conv=notrunc");
    let script = format!(
        "trap '' XFSZ; {} 2>/dev/null && echo at-limit-written; {}; echo \"past=$?\"",
        write(FILE_SIZE - 1),
        write(FILE_SIZE)
    );
    let out = helper(&plan(&rig, &["/bin/sh", "-c", &script], &[], 30), None);
    let (stdout, said) = (lines(&out), err(&out));
    assert!(
        stdout.iter().any(|l| l == "at-limit-written"),
        "{stdout:?} {said}"
    );
    let past = stdout.iter().find_map(|l| l.strip_prefix("past="));
    assert!(
        past.is_some_and(|s| s != "0"),
        "the write past the limit: {stdout:?}"
    );
    assert!(said.contains("File too large"), "{said}");
    let size = std::fs::metadata(rig.home.join("sparse")).unwrap().len();
    assert_eq!(size, FILE_SIZE, "the file reached exactly the limit");
}

/// A helper run left to the row, killed and reaped on every path out,
/// a failed assertion included. The child comes first, and the drop waits
/// for it, so its folders go only after it is gone.
struct Spinner {
    child: Child,
    _folders: Rig,
}

impl Drop for Spinner {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spinner(cpu: u64) -> Spinner {
    let rig = rig();
    // A shell loop, which keeps SIGXCPU's default action. (Perl cannot even
    // start under the run profile: measured on macOS 27.2, it panics on a
    // refused sysconf.)
    let target = ["/bin/sh", "-c", "while :; do :; done"];
    let plan = plan(&rig, &target, &[], cpu);
    // The gateway's own isolated home: beside the preview home, in the
    // folder the spinner owns. The shell execs the helper, so the child's
    // pid is the spinner's.
    let gateway_home = rig.home.parent().unwrap().join("gateway");
    let mut command = helper_command(&plan, &gateway_home, "");
    let child = command.spawn().unwrap(); // spawn-check: waits for exit: Spinner kills and reaps it
    Spinner {
        child,
        _folders: rig,
    }
}

/// M7b: a spinner past its CPU seconds is ended by SIGXCPU; the control,
/// with room to spare, is still running.
#[test]
fn m7b_the_cpu_limit_ends_a_spinner() {
    let mut ended = spinner(1);
    let mut control = spinner(60);
    let give_up = Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(status) = ended.child.try_wait().unwrap() {
            break status;
        }
        let late = Instant::now() >= give_up;
        assert!(!late, "the spinner outlived its CPU limit");
        std::thread::sleep(Duration::from_millis(100));
    };
    assert_eq!(status.signal(), Some(24), "{status:?}: not SIGXCPU");
    let running = control.child.try_wait().unwrap().is_none();
    assert!(running, "the control ended");
}

/// M8: Seatbelt matches resolved paths, so a profile path given through a
/// link, or one that cannot be resolved, refuses the launch instead of
/// building a profile whose rules match nothing. The row makes its own
/// link, beside the home, to the home itself.
#[test]
fn m8_an_unresolved_profile_path_refuses_the_launch() {
    let rig = rig();
    let link = rig.home.parent().unwrap().join("home-link");
    std::os::unix::fs::symlink(&rig.home, &link).unwrap();
    assert_eq!(
        fs::canonicalize(&link).unwrap(),
        rig.home,
        "not a link to the home"
    );
    let mut through_link = plan(&rig, &["/usr/bin/true"], &[], 30);
    through_link["profile"]["home"] = link.to_str().unwrap().into();
    let out = helper(&through_link, None);
    let said = err(&out);
    assert_eq!(out.status.code(), Some(97), "{said}");
    assert!(
        said.contains("checking the home path (not canonical)"),
        "{said}"
    );

    let mut missing = plan(&rig, &["/usr/bin/true"], &[], 30);
    let gone = rig.home.join("no-such-folder");
    missing["profile"]["protected"][0] = gone.to_str().unwrap().into();
    let out = helper(&missing, None);
    let said = err(&out);
    assert_eq!(out.status.code(), Some(97), "{said}");
    assert!(said.contains("checking the protected path"), "{said}");
}

/// M8b: Seatbelt compares text, and `Path` equality does not, so a doubled
/// `/`, a trailing `/` and a `/./` in the home or a protected path are each
/// refused: none of them is the canonical text byte for byte.
#[test]
fn m8b_a_path_spelled_with_extra_slashes_or_dots_refuses_the_launch() {
    let rig = rig();
    let spellings = |path: &std::path::Path| {
        let (parent, name) = (path.parent().unwrap().display(), path.display());
        let leaf = path.file_name().unwrap().to_str().unwrap().to_owned();
        [
            format!("{parent}//{leaf}"),
            format!("{name}/"),
            format!("{parent}/./{leaf}"),
        ]
    };
    for spelled in spellings(&rig.home) {
        let mut odd = plan(&rig, &["/usr/bin/true"], &[], 30);
        odd["profile"]["home"] = spelled.clone().into();
        let said = err(&helper(&odd, None));
        let refused = said.contains("checking the home path (not canonical)");
        assert!(refused, "home {spelled:?}: {said}");
    }
    for spelled in spellings(&rig.protected[0]) {
        let mut odd = plan(&rig, &["/usr/bin/true"], &[], 30);
        odd["profile"]["protected"][0] = spelled.clone().into();
        let said = err(&helper(&odd, None));
        let refused = said.contains("checking the protected path (not canonical)");
        assert!(refused, "protected {spelled:?}: {said}");
    }
}
