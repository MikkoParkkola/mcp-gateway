// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The macOS probe's one real run: the canary, the plan, the helper under
//! the run profile, and the answer handed to [`super::probe::judge`].

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use super::plan::{NodePlan, Plan, ProfilePlan};
use super::probe::{Answer, READER, judge, plan_processes, resolve_protected};
use crate::preview_sandbox::helper_args::SANDBOX;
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

/// Whether the probe finds the launcher. Production uses `AtItsPath`;
/// `Missing` lets a row see the probe name the missing tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Launcher {
    /// `/usr/bin/sandbox-exec`, looked up where macOS puts it.
    AtItsPath,
    /// As if it were not installed.
    Missing,
}

/// The launcher the helper runs, by absolute path.
const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";

/// Folders this run made, and only those, removed on every path out.
pub(super) struct Made(pub(super) Vec<PathBuf>);

impl Drop for Made {
    fn drop(&mut self) {
        for folder in &self.0 {
            let _ = fs::remove_dir_all(folder);
        }
    }
}

/// How many fresh names the probe tries for one folder before it refuses.
const TRIES: usize = 3;

/// A folder made fresh in `parent`, owner-only, and resolved, its name
/// `<base>-<suffix()>`: an entry already there (left by a crash, or planted)
/// is never written into or removed; the next try takes a new suffix, and
/// only `TRIES` names all taken refuse. Production's suffix is a random UUID.
pub(super) fn fresh_folder(
    parent: &Path,
    base: &str,
    mut suffix: impl FnMut() -> String,
    made: &mut Made,
) -> Result<PathBuf, Refusal> {
    use std::os::unix::fs::DirBuilderExt as _;
    let failed = |e: std::io::Error| Refusal::Step(format!("the probe (making its folders: {e})"));
    for _ in 0..TRIES {
        let path = parent.join(format!("{base}-{}", suffix()));
        match fs::DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => {
                made.0.push(path.clone());
                return fs::canonicalize(&path).map_err(failed);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(failed(e)),
        }
    }
    Err(Refusal::Step(format!(
        "the probe (making its folders: {TRIES} fresh names in a row were taken)"
    )))
}

/// A random suffix for one folder name: a temp name, not a secret.
fn random() -> String {
    crate::ids::new_v4().simple().to_string()
}

/// UTF-8 text of `path`, as the plan carries it.
fn text(path: &Path) -> Result<String, Refusal> {
    path.to_str()
        .map(ToOwned::to_owned)
        .ok_or_else(|| Refusal::Step("the probe (a path that is not UTF-8)".into()))
}

/// The protected list a macOS preview gets, from the same inputs the launch
/// takes: the gateway's own paths and the route's `extra` (the loaded config
/// file's folder), resolved (see `resolve_protected`).
///
/// # Errors
///
/// A path that exists but cannot be resolved.
pub(crate) fn protected_list(extra: &[PathBuf]) -> Result<Vec<String>, Refusal> {
    resolve_protected(&gateway_own_paths(extra))
}

/// The probe with the launcher and the canary's place given (`AtItsPath`
/// and `DataDir` in production, seams in rows) and the route's `extra`
/// protected paths, the same input the launch takes.
///
/// # Errors
///
/// The refusal every command preview answers.
pub(crate) async fn probe_with(
    gateway: &Path,
    launcher: Launcher,
    place: CanaryPlace,
    extra: &[PathBuf],
) -> Result<(), Refusal> {
    if launcher == Launcher::Missing || !Path::new(SANDBOX_EXEC).is_file() {
        return Err(Refusal::MissingTool(SANDBOX_EXEC));
    }
    let id = random();
    let failed = |e: std::io::Error| Refusal::Step(format!("the probe (making its folders: {e})"));
    // The gateway's own data folder: made if missing, never owned or removed.
    let data = crate::config_persistence::gateway_data_dir();
    fs::create_dir_all(&data).map_err(failed)?;
    let data = fs::canonicalize(&data).map_err(failed)?;
    let temp = fs::canonicalize(std::env::temp_dir()).map_err(failed)?;
    let mut made = Made(Vec::new());
    let home = fresh_folder(&temp, "mcp-gateway-probe", random, &mut made)?;
    let canary_folder = match place {
        CanaryPlace::DataDir => fresh_folder(&data, "preview-probe", random, &mut made)?,
        CanaryPlace::ProbeHome => fresh_folder(&home, "canary", random, &mut made)?,
    };
    let canary = canary_folder.join("canary");
    fs::write(&canary, b"probe canary\n")
        .map_err(|e| Refusal::Step(format!("the probe (writing its canary: {e})")))?;
    let canary = text(&canary)?;
    let protected = protected_list(extra)?;
    let home = text(&home)?;
    let limit = rustix::process::getrlimit(rustix::process::Resource::Nproc).current;
    let processes = plan_processes(limit)?;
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
        profile: ProfilePlan {
            home,
            protected,
            node: None,
        },
        cpu: 10,
        processes,
    };
    // Every leg shares the one deadline.
    let until = tokio::time::Instant::now() + PROBE_DEADLINE;
    let answer = run_plan(gateway, &plan, until).await?;
    judge(&answer, &canary)?;
    node_leg(gateway, &plan, until).await
}

/// One helper run with `plan`, read to its end or until `until`.
async fn run_plan(
    gateway: &Path,
    plan: &Plan,
    until: tokio::time::Instant,
) -> Result<Answer, Refusal> {
    let plan = serde_json::to_string(plan)
        .map_err(|e| Refusal::Step(format!("the probe (writing its plan: {e})")))?;
    // The gateway's own inherited descriptors never reach the helper (see
    // `HELPER_START`); std cannot close them without `unsafe`. The spawn
    // alone goes through `spawn_alone`, so another spawn's pipe ends cannot
    // slip into the helper in std's close-on-exec gap.
    let mut command = tokio::process::Command::new("/bin/sh");
    command
        .arg("-c")
        .arg(HELPER_START)
        .arg(gateway)
        .arg(SANDBOX)
        .arg(plan)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = crate::transport::spawn_alone(|| command.spawn())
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
    let waited = tokio::time::timeout_at(until, run).await;
    let Ok(status) = waited else {
        let _ = child.kill().await;
        return Err(probe_unanswered());
    };
    Ok(Answer {
        status,
        stdout,
        stderr,
    })
}

/// What the node leg runs: the modules servers commonly load and the host
/// name (so the profile's named reads are proven too), then one line.
const NODE_LEG: &str = "require('http');require('https');require('crypto');\
    require('os').hostname();console.log('node ' + process.version)";

/// The node leg: for the node on the gateway's `PATH`, when its layout is a
/// supported one, the helper's version call and [`NODE_LEG`] under the run
/// profile. A missing or unsupported node is no failure here: a preview
/// that needs it is refused when it is described.
async fn node_leg(
    gateway: &Path,
    canary: &Plan,
    until: tokio::time::Instant,
) -> Result<(), Refusal> {
    let found = std::env::var_os("PATH")
        .and_then(|path| crate::capability::resolve_command("node", Some(&path), None).ok());
    let binary = found.and_then(|found| fs::canonicalize(found).ok());
    let user_home = crate::home_dir::home_dir().and_then(|home| fs::canonicalize(home).ok());
    let (Some(binary), Some(user_home)) = (binary, user_home) else {
        return Ok(());
    };
    if !matches!(super::node::program(&binary, &user_home), Ok(Some(_))) {
        return Ok(());
    }
    let folder = text(binary.parent().unwrap_or(Path::new("/")))?;
    let (binary, user_home) = (text(&binary)?, text(&user_home)?);
    let mut plan = canary.clone();
    plan.target = vec![binary.clone(), "-e".to_owned(), NODE_LEG.to_owned()];
    plan.env = vec![
        ("PATH".into(), format!("{folder}:/usr/bin:/bin")),
        ("HOME".into(), plan.profile.home.clone()),
        ("LC_ALL".into(), "C".into()),
    ];
    plan.profile.node = Some(NodePlan { binary, user_home });
    let answer = run_plan(gateway, &plan, until).await?;
    if answer.status == Some(0) && answer.stdout.starts_with("node v") {
        Ok(())
    } else {
        Err(Refusal::Step(
            "the probe (node did not start under the run profile)".to_owned(),
        ))
    }
}
