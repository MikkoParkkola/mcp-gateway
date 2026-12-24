// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The macOS probe's one real run: the canary, the plan, the helper under
//! the run profile, and the answer handed to [`super::probe::judge`].

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use super::plan::{Plan, ProfilePlan};
use super::probe::{Answer, READER, judge, resolve_protected};
use crate::preview_sandbox::helper_args::{PROCESS_HEADROOM, SANDBOX};
use crate::preview_sandbox::own_paths::gateway_own_paths;
use crate::preview_sandbox::{PROBE_DEADLINE, Refusal, probe_unanswered, read_capped_into};

/// Shell text that starts the helper with descriptors 0 to 2 alone: the
/// helper refuses any other it finds, and a gateway started from make, a
/// service manager or a terminal multiplexer can hold some. The two patterns
/// name every descriptor from 3 up, one digit or more; a pattern that matched
/// nothing stays literal and is skipped. Then the shell becomes the helper.
pub const HELPER_START: &str = concat!(
    "for open in /dev/fd/[3-9] /dev/fd/[1-9][0-9]*; do ",
    "case $open in *\\[*) continue ;; esac; ",
    "eval \"exec ${open#/dev/fd/}<&-\"; ",
    "done; exec \"$0\" \"$@\""
);

/// Where the probe's canary lies. Production uses `DataDir`; `ProbeHome`
/// puts it where the profile lets the target read, so a row can see the
/// judge refuse a sandbox that does not confine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanaryPlace {
    /// A fresh folder in the gateway's data folder, which the product's
    /// own protected list covers.
    DataDir,
    /// A folder inside the probe's own home (test builds only use this).
    ProbeHome,
}

/// Folders the probe made, removed on every path out.
struct Made(Vec<PathBuf>);

impl Drop for Made {
    fn drop(&mut self) {
        for folder in &self.0 {
            let _ = fs::remove_dir_all(folder);
        }
    }
}

/// `path` made if missing, then resolved: the profile matches resolved text.
fn resolved_folder(path: &Path) -> Result<PathBuf, Refusal> {
    let failed = |e: std::io::Error| Refusal::Step(format!("the probe (making its folders: {e})"));
    fs::create_dir_all(path).map_err(failed)?;
    fs::canonicalize(path).map_err(failed)
}

/// UTF-8 text of `path`, as the plan carries it.
fn text(path: &Path) -> Result<String, Refusal> {
    path.to_str()
        .map(ToOwned::to_owned)
        .ok_or_else(|| Refusal::Step("the probe (a path that is not UTF-8)".into()))
}

/// The probe with the launcher's path and the canary's place given: the
/// real `sandbox-exec` and `DataDir` in production, seams in rows.
///
/// # Errors
///
/// The refusal every command preview answers.
pub(crate) async fn probe_with(
    gateway: &Path,
    sandbox_exec: &Path,
    place: CanaryPlace,
) -> Result<(), Refusal> {
    if !sandbox_exec.is_file() {
        return Err(Refusal::MissingTool("/usr/bin/sandbox-exec"));
    }
    // One name per run: rows run probes side by side in one process.
    static RUNS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let run = RUNS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let id = format!("{}-{run}", std::process::id());
    let data = resolved_folder(&crate::config_persistence::gateway_data_dir())?;
    let home = resolved_folder(&std::env::temp_dir().join(format!("mcp-gateway-probe-{id}")))?;
    let canary_folder = match place {
        CanaryPlace::DataDir => resolved_folder(&data.join(format!("preview-probe-{id}")))?,
        CanaryPlace::ProbeHome => resolved_folder(&home.join("canary"))?,
    };
    let _made = Made(vec![home.clone(), canary_folder.clone()]);
    let canary = canary_folder.join("canary");
    fs::write(&canary, b"probe canary\n")
        .map_err(|e| Refusal::Step(format!("the probe (writing its canary: {e})")))?;
    let canary = text(&canary)?;
    // The product's own list, resolved (see `resolve_protected`).
    let protected = resolve_protected(&gateway_own_paths(&[]))?;
    let home = text(&home)?;
    // The plan's count plus the shared headroom equals the gateway's own
    // process limit, so the probe gets exactly what the gateway has.
    let limit = rustix::process::getrlimit(rustix::process::Resource::Nproc).current;
    let processes = limit
        .unwrap_or(1024)
        .saturating_sub(PROCESS_HEADROOM)
        .clamp(1, 1_000_000);
    let plan = Plan {
        target: ["/bin/sh", "-c", READER, "sh", canary.as_str()]
            .map(ToOwned::to_owned)
            .into(),
        env: vec![
            ("PATH".into(), "/usr/bin:/bin".into()),
            ("HOME".into(), home.clone()),
            // The words the judge matches, untranslated.
            ("LC_ALL".into(), "C".into()),
        ],
        mark: format!("probe-{id}"),
        profile: ProfilePlan { home, protected },
        cpu: 10,
        processes,
    };
    let plan = serde_json::to_string(&plan)
        .map_err(|e| Refusal::Step(format!("the probe (writing its plan: {e})")))?;
    // ponytail: a plain spawn; it moves to transport::spawn_alone once that
    // lands, so a concurrent spawn's pipe cannot reach the helper (that race
    // only makes the probe refuse, never pass).
    // The gateway's own inherited descriptors never reach the helper (see
    // `HELPER_START`); std cannot close them without `unsafe`.
    let mut child = tokio::process::Command::new("/bin/sh")
        .arg("-c")
        .arg(HELPER_START)
        .arg(gateway)
        .arg(SANDBOX)
        .arg(plan)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| Refusal::Step(format!("the probe (starting the helper: {e})")))?;
    let (out, err) = (child.stdout.take(), child.stderr.take());
    let (mut stdout, mut stderr) = (String::new(), String::new());
    let run = async {
        tokio::join!(
            read_capped_into(out, &mut stdout),
            read_capped_into(err, &mut stderr)
        );
        child.wait().await.ok().and_then(|s| s.code())
    };
    let waited = tokio::time::timeout(PROBE_DEADLINE, run).await;
    let Ok(status) = waited else {
        let _ = child.kill().await;
        return Err(probe_unanswered());
    };
    judge(
        &Answer {
            status,
            stdout,
            stderr,
        },
        &canary,
    )
}
