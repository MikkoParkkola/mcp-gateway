// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `__preview-sandbox` on macOS (ADR-027): checks the plan's paths, builds
//! the run profile, sets the limits, refuses any descriptor other than 0 to
//! 2, then becomes `/usr/bin/sandbox-exec` running the target under that
//! profile. Every call is a safe rustix or std function, and any failure
//! refuses: the target never starts half-limited.
//!
//! Nothing outlives the gateway here: the helper becomes the target, so no
//! process of the gateway's stays to watch it. If the gateway crashes, the
//! per-process limits stay (CPU seconds, file size, descriptors, processes)
//! and the preview-wide ones end (the wall clock and the total memory, both
//! kept by the gateway). The CPU limit's SIGXCPU ends a process that spins
//! with that signal's default action; macOS sends no SIGKILL at the hard
//! limit. One that catches or ignores SIGXCPU, one that sleeps, or a forking
//! one whose children each count their own time runs on under the run
//! profile (no network, none of the protected paths, writes only in its
//! home) until someone ends it. No later gateway start promises to find it,
//! and a logout ends it only if macOS ends that user's processes.
//!
//! Exit status [`crate::preview_sandbox::helper_args::REFUSED`] is the
//! helper's own refusal before the hand-over to `sandbox-exec`, but the
//! program run after the hand-over may also return it, so a 97 alone proves
//! nothing about where a launch stopped: the launch needs independent
//! evidence that the target started. After the hand-over, `sandbox-exec`
//! itself may fail to start the target (a profile the kernel will not load,
//! a target the profile cannot read), with its own status and words; the
//! gateway must treat that start failure as a refusal too, never as a
//! server that ran.

use std::convert::Infallible;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

use rustix::process::{Resource, Rlimit, setrlimit};

use super::MARK;
use super::node::{Node, classify};
use super::plan::Plan;
use super::profile::{self, ProfileInputs, Reach};
use crate::preview_sandbox::Refusal;
use crate::preview_sandbox::helper_args::{
    FILE_SIZE, OPEN_FILES, PROCESS_HEADROOM, check_descriptors, refuse,
};

/// The one sandbox launcher, by absolute path.
const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";

/// Run the plan: returns only on a refusal.
pub(super) fn run(plan: &Plan) -> ExitCode {
    match exec(plan) {
        Err(step) => refuse(&step),
    }
}

fn exec(plan: &Plan) -> Result<Infallible, String> {
    let home = canonical(&plan.profile.home, "home")?;
    let protected = plan
        .profile
        .protected
        .iter()
        .map(|path| canonical(path, "protected"))
        .collect::<Result<Vec<_>, _>>()?;
    // `parse` refused an empty target.
    let program = plan.target.first().map_or("", String::as_str);
    executable(SANDBOX_EXEC)?;
    executable(program)?;
    // Node is the target's own canonical file, never one the plan names
    // beside it: what is checked is what starts.
    let node = node_of(program);
    let trust = plan
        .profile
        .trust
        .as_deref()
        .map(|path| canonical(path, "trust"))
        .transpose()?;
    let inputs = ProfileInputs {
        home: &home,
        protected: &protected,
        reach: plan
            .profile
            .proxy
            .map_or(Reach::Nothing, |port| Reach::Proxy { port }),
        trust: trust.as_deref(),
        node: node.as_ref(),
    };
    let profile = profile::build(&inputs).map_err(|refusal| match refusal {
        Refusal::Step(step) => step,
        other => other.to_string(),
    })?;
    set_limits(plan)?;
    check_descriptors("/dev/fd", None)?;
    let started = match &node {
        Some(node) => {
            version(&profile.text, node, &home, &plan.mark)?;
            // Again, last before the exec: nothing is opened after it.
            check_descriptors("/dev/fd", None)?;
            node.binary.as_os_str()
        }
        None => std::ffi::OsStr::new(program),
    };
    let error = Command::new(SANDBOX_EXEC)
        .arg("-p")
        .arg(&profile.text)
        .arg("--")
        .arg(started)
        .args(plan.target.iter().skip(1))
        .env_clear()
        .envs(plan.env.iter().map(|(k, v)| (k, v)))
        .env(MARK, &plan.mark)
        .current_dir(&home)
        .exec();
    Err(format!("starting {SANDBOX_EXEC} ({error})"))
}

/// The canonical form of `path`, once the file system shows the given text
/// is already exactly that, byte for byte: Seatbelt matches the text, so a
/// symlinked spelling, a doubled or trailing `/` or a `/./` (which `Path`
/// equality ignores) would name a path the rule does not cover. The profile
/// is built from the returned canonical path, never from the input. `role`
/// names it in the refusal, never its bytes.
fn canonical(path: &str, role: &str) -> Result<PathBuf, String> {
    match fs::canonicalize(Path::new(path)) {
        Ok(real) if real.as_os_str() == std::ffi::OsStr::new(path) => Ok(real),
        Ok(_) => Err(format!("checking the {role} path (not canonical)")),
        Err(e) => Err(format!("checking the {role} path ({e})")),
    }
}

/// The target's node, when its canonical file is one of the node layouts
/// (the user's home from the crate's one lookup); `None` for anything else,
/// which then gets no node rule. Which commands may be previewed at all is
/// the describe-time check's; here only what to open.
fn node_of(program: &str) -> Option<Node> {
    let binary = fs::canonicalize(program).ok()?;
    let user_home = crate::home_dir::home_dir().and_then(|home| fs::canonicalize(home).ok())?;
    classify(&binary, &user_home).ok()
}

/// How long node's version call may take.
const VERSION_BOUND: Duration = Duration::from_secs(10);

/// `node --version` under the target's own profile and limits, with the
/// marker, before the target: it proves only that node starts there (its
/// allows and libraries load). A failure is the interpreter step's refusal,
/// and the target never runs.
fn version(profile: &str, node: &Node, home: &Path, mark: &str) -> Result<(), String> {
    let step = |why: String| format!("the interpreter (node --version under the profile: {why})");
    let mut child = Command::new(SANDBOX_EXEC)
        .arg("-p")
        .arg(profile)
        .arg("--")
        .arg(&node.binary)
        .arg("--version")
        .env_clear()
        .env("HOME", home)
        .env(MARK, mark)
        .current_dir(home)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| step(e.to_string()))?;
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return Ok(()),
            Ok(Some(status)) => return Err(step(status.to_string())),
            Ok(None) if started.elapsed() < VERSION_BOUND => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(step("no answer within 10 s".to_owned()));
            }
            Err(e) => return Err(step(e.to_string())),
        }
    }
}

/// `path` is an executable regular file: "not found" refuses here, by name,
/// rather than reaching the target as a launcher error.
fn executable(path: &str) -> Result<(), String> {
    let meta = fs::metadata(Path::new(path)).map_err(|e| format!("finding {path} ({e})"))?;
    if !meta.is_file() || meta.permissions().mode() & 0o111 == 0 {
        return Err(format!("finding {path} (not an executable file)"));
    }
    Ok(())
}

/// Every limit, hard equal to soft, so no process can raise its own. No
/// `RLIMIT_AS`: the kernel refuses it at 4 GiB.
fn set_limits(plan: &Plan) -> Result<(), String> {
    // `parse` refused the overflow.
    let processes = plan.processes.saturating_add(PROCESS_HEADROOM);
    for (resource, value, step) in [
        (Resource::Fsize, FILE_SIZE, "limiting file size"),
        (Resource::Nofile, OPEN_FILES, "limiting open files"),
        (Resource::Nproc, processes, "limiting processes"),
        (Resource::Cpu, plan.cpu, "limiting CPU time"),
    ] {
        let limit = Rlimit {
            current: Some(value),
            maximum: Some(value),
        };
        setrlimit(resource, limit).map_err(|e| format!("{step} ({e})"))?;
    }
    Ok(())
}
