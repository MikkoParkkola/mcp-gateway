// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The npm fetch through the real launcher, helper and proxy, against the
//! fake registry (L rows). The gateway binary the helper runs as is named by
//! `PREVIEW_SANDBOX_GATEWAY_BIN`; where `PREVIEW_SANDBOX_REQUIRED` is set, a
//! missing binary, npx or sandbox fails the row instead of skipping it.

use std::ffi::OsString;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::AsyncReadExt as _;

use super::Ambient;
use super::fetch_registry::{Package, Registry};
use crate::preview_sandbox::proxy::{Connect, Resolve};
use crate::preview_sandbox::{Refusal, Started, Target};

/// A start through the production path, the phase chosen from the command
/// plan as for every preview, with the proxy's resolver and dialer given.
async fn start_fetching_with(
    helper: &Path,
    target: &Target,
    protected: &[PathBuf],
    deadline: tokio::time::Instant,
    ambient: Ambient,
    resolve: Arc<dyn Resolve>,
    connect: Arc<dyn Connect>,
) -> Result<Started, Refusal> {
    let (helper, target, protected) = (helper.to_owned(), target.clone(), protected.to_vec());
    super::start_phased(
        helper, target, protected, deadline, ambient, resolve, connect,
    )
    .await
    .map_err(|failed| failed.refusal)
}

/// The address the rows' resolver gives every registry name: public in form,
/// so every production address check runs on it; never dialled for real.
const SYNTHETIC: IpAddr = IpAddr::V4(Ipv4Addr::new(104, 16, 0, 10));
/// Hang guard for one preview, fetch and run together.
pub(super) const GUARD: Duration = Duration::from_secs(120);

/// Answers the three registry names with [`SYNTHETIC`], anything else fails.
pub(super) struct TestResolve;

#[async_trait]
impl Resolve for TestResolve {
    async fn resolve(&self, host: &str) -> std::io::Result<Vec<IpAddr>> {
        match host {
            "registry.npmjs.org" | "pypi.org" | "files.pythonhosted.org" => Ok(vec![SYNTHETIC]),
            _ => Err(std::io::Error::other("not a registry")),
        }
    }
}

/// After every check passed, sends [`SYNTHETIC`]:443 to the fake registry.
pub(super) struct TestDialer(pub(super) u16);

#[async_trait]
impl Connect for TestDialer {
    async fn connect(&self, addr: SocketAddr) -> std::io::Result<tokio::net::TcpStream> {
        if addr != SocketAddr::new(SYNTHETIC, 443) {
            return Err(std::io::Error::other(
                "the rows dial only the fake registry",
            ));
        }
        tokio::net::TcpStream::connect(("127.0.0.1", self.0)).await
    }
}

fn required() -> bool {
    std::env::var_os("PREVIEW_SANDBOX_REQUIRED").is_some()
}

/// `None` (skip) where this host cannot run the rows and they are not required.
fn skip(why: &str) -> Option<std::convert::Infallible> {
    assert!(!required(), "the fetch rows are required here but {why}");
    eprintln!("skipped: {why}");
    None
}

/// The gateway binary the helper runs as, or `None` to skip.
pub(super) fn gateway_bin() -> Option<PathBuf> {
    match std::env::var_os("PREVIEW_SANDBOX_GATEWAY_BIN") {
        Some(path) if PathBuf::from(&path).is_file() => Some(path.into()),
        _ => skip("PREVIEW_SANDBOX_GATEWAY_BIN names no gateway binary").map(|n| match n {}),
    }
}

/// The `npx` on this host's PATH, or `None` to skip.
pub(super) fn host_npx() -> Option<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let found = std::env::split_paths(&path)
        .map(|d| d.join("npx"))
        .find(|p| p.is_file());
    found.or_else(|| skip("npx is not installed").map(|n| match n {}))
}

/// Whether this host runs the sandbox at all (the probe's `/bin/true`);
/// `false` (skip) where it refuses and the rows are not required.
pub(super) async fn sandbox_runs(gateway: &std::path::Path) -> bool {
    match super::probe(gateway).await {
        Ok(()) => true,
        Err(refusal) => skip(&format!("this host refuses the sandbox: {refusal}")).is_some(),
    }
}

/// A bin that reports what the run phase sees: the proxy socket, the marker
/// an install script would write, and its own arguments.
pub(super) const REPORT: &[u8] = b"#!/bin/sh\ntest -e /tmp/proxy.sock && echo sock-present\ntest -e /preview-home/script-marker && echo script-ran\necho bin-ran \"$@\"\n";

/// A package whose `bin` is `bins` (name to file), each file [`REPORT`].
pub(super) fn package(
    name: &'static str,
    bins: &[(&str, &'static str)],
    extra: serde_json::Value,
) -> Package {
    let mut manifest = extra;
    manifest["bin"] = bins
        .iter()
        .map(|(n, f)| ((*n).to_owned(), serde_json::Value::from(*f)))
        .collect::<serde_json::Map<_, _>>()
        .into();
    Package {
        name,
        version: "1.0.0",
        manifest,
        files: bins
            .iter()
            .map(|(_, f)| (*f, REPORT.to_vec(), 0o755))
            .collect(),
    }
}

/// Which CA the fetch's bundle holds.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Bundle {
    /// The registry's own CA: the fetch trusts it.
    Registry,
    /// An unrelated test CA: the registry's certificate is untrusted.
    Other,
}

/// `npx spec args` through the fetch step against `packages`: the refusal,
/// or the run's stdout; `None` where the host cannot run the rows.
async fn npx(
    spec: &str,
    args: &[&str],
    packages: Vec<Package>,
    bundle: Bundle,
) -> Option<Result<String, Refusal>> {
    let gateway = gateway_bin()?;
    host_npx()?;
    if !sandbox_runs(&gateway).await {
        return None;
    }
    let registry = Registry::start(packages, "fetch rows CA").await;
    let ca = match bundle {
        Bundle::Registry => registry.ca_pem.clone(),
        Bundle::Other => crate::test_fixture_host::test_pki("registry.npmjs.org", "unrelated CA")
            .ca
            .pem(),
    };
    let args = std::iter::once(spec).chain(args.iter().copied());
    let target = Target {
        program: PathBuf::from("npx"),
        args: args.map(OsString::from).collect(),
    };
    let path = std::env::var_os("PATH");
    Some(preview(&gateway, &target, &ca, registry.port, path, GUARD).await)
}

/// `target` through the fetch step with `ca` as the bundle, the dialer sending
/// the registry to `port` and `path` as the gateway's PATH, its deadline
/// `limit` away: the start's refusal, or the run's stdout. A helper refusing
/// after the start panics instead (NPM.8).
pub(super) async fn preview(
    gateway: &std::path::Path,
    target: &Target,
    ca: &str,
    port: u16,
    path: Option<OsString>,
    limit: Duration,
) -> Result<String, Refusal> {
    let dir = tempfile::tempdir().expect("dir");
    let bundle_path = dir.path().join("bundle.pem");
    std::fs::write(&bundle_path, ca).expect("bundle");
    let ambient = Ambient {
        ca_bundle: Some(bundle_path.into_os_string()),
        runtime_dir: None,
        path,
    };
    let deadline = tokio::time::Instant::now() + limit;
    let mut started = tokio::time::timeout(
        GUARD,
        start_fetching_with(
            gateway,
            target,
            &[],
            deadline,
            ambient,
            Arc::new(TestResolve),
            Arc::new(TestDialer(port)),
        ),
    )
    .await
    .expect("the fetch preview ended within the guard")?;
    drop(started.child.stdin.take());
    let mut out = String::new();
    let mut stdout = started.child.stdout.take().expect("stdout");
    tokio::time::timeout(GUARD, stdout.read_to_string(&mut out))
        .await
        .expect("the run ended within the guard")
        .expect("stdout");
    let mut err = String::new();
    let mut stderr = started.child.stderr.take().expect("stderr");
    tokio::time::timeout(GUARD, stderr.read_to_string(&mut err))
        .await
        .expect("the run's stderr ended within the guard")
        .expect("stderr");
    let status = started.child.wait().await.expect("the run's status");
    // A failed fetch is never a start (NPM.8): every row here expects either
    // the start's own refusal or a run, so a helper that refuses after the
    // start fails the row, naming the step it refused at.
    assert_ne!(
        status.code(),
        Some(i32::from(super::REFUSED)),
        "the preview started, then the helper refused: {}",
        super::classify(&err)
    );
    Ok(out)
}

/// Whether `refusal` is the fetch refused at `step`; the launcher appends how
/// long into the fetch step it came, which the rows do not pin.
pub(super) fn at_step(refusal: &Refusal, step: &str) -> bool {
    matches!(refusal, Refusal::Step(text) if text == step || text.starts_with(&format!("{step} (")))
}

pub(super) fn lines(out: &str) -> Vec<&str> {
    out.lines().map(str::trim_end).collect()
}

/// L7: a cold npx fetch from the fake registry installs the package and the
/// run is its own bin with the server's arguments; the run sees no proxy
/// socket (L-proxy: unmounted and removed before the run).
#[cfg(tp4)]
#[tokio::test]
async fn l7_a_cold_npx_fetch_runs_the_packages_bin() {
    let fake = package(
        "mcp-fake",
        &[("mcp-fake", "bin/cli.sh")],
        serde_json::json!({}),
    );
    let Some(ran) = npx("mcp-fake", &["--flag"], vec![fake], Bundle::Registry).await else {
        return;
    };
    let out = ran.expect("the fetch and the run succeeded");
    assert_eq!(lines(&out), ["bin-ran --flag"], "{out}");
}

/// L7s: a scoped, version-pinned spec installs and runs the bin named after
/// the package, of the two it ships.
#[cfg(tp4)]
#[tokio::test]
async fn l7s_a_scoped_pinned_spec_runs_the_bin_named_after_it() {
    let fake = package(
        "@s/pkg",
        &[("pkg", "bin/cli.sh"), ("other", "bin/o.sh")],
        serde_json::json!({}),
    );
    let Some(ran) = npx("@s/pkg@1.0.0", &[], vec![fake], Bundle::Registry).await else {
        return;
    };
    let out = ran.expect("the fetch and the run succeeded");
    assert_eq!(lines(&out), ["bin-ran"], "{out}");
}

/// L3: no install script runs: every lifecycle script would write the
/// marker the run phase looks for, and the run finds none.
#[cfg(tp4)]
#[tokio::test]
async fn l3_install_scripts_never_run() {
    let mark = "touch /preview-home/script-marker";
    let scripts = serde_json::json!({"scripts": {"preinstall": mark, "install": mark, "postinstall": mark, "prepare": mark}});
    let fake = package("mcp-scripted", &[("mcp-scripted", "bin/cli.sh")], scripts);
    let Some(ran) = npx("mcp-scripted", &[], vec![fake], Bundle::Registry).await else {
        return;
    };
    let out = ran.expect("the fetch and the run succeeded");
    assert_eq!(lines(&out), ["bin-ran"], "{out}");
}

/// L4a: a git dependency refuses the fetch: npm cannot run git
/// (`npm_config_git` names a path that does not exist), and the refusal is
/// npm's own line.
#[cfg(tp4)]
#[tokio::test]
async fn l4a_a_git_dependency_refuses_the_fetch() {
    let deps =
        serde_json::json!({"dependencies": {"from-git": "git+https://example.invalid/x.git"}});
    let fake = package("mcp-gitdep", &[("mcp-gitdep", "bin/cli.sh")], deps);
    let Some(ran) = npx("mcp-gitdep", &[], vec![fake], Bundle::Registry).await else {
        return;
    };
    let refusal = ran.expect_err("a git dependency was installed");
    // npm fails the git edge itself, or the lock check refuses it.
    assert!(
        at_step(&refusal, "the fetch's npm install") || at_step(&refusal, "the fetch's lock check"),
        "{refusal:?}"
    );
}

/// L-tls1: a registry certificate from a CA outside the fetch's bundle is
/// refused (npm's cafile replaces node's roots, strict TLS).
#[cfg(tp4)]
#[tokio::test]
async fn l_tls1_a_registry_outside_the_bundle_is_refused() {
    let fake = package(
        "mcp-fake",
        &[("mcp-fake", "bin/cli.sh")],
        serde_json::json!({}),
    );
    let Some(ran) = npx("mcp-fake", &[], vec![fake], Bundle::Other).await else {
        return;
    };
    ran.expect_err("an untrusted registry was used");
}

#[cfg(tp4)]
mod npm_tree_rows;

/// `ESRCH`: reading an exiting task's `/proc` file fails with this.
const ESRCH: i32 = 3;

/// True when a failed `/proc/<pid>/stat` read tells us nothing: any error but
/// a missing file or ESRCH, both of which mean the process is gone or going.
fn says_nothing(e: &std::io::Error) -> bool {
    e.kind() != std::io::ErrorKind::NotFound && e.raw_os_error() != Some(ESRCH)
}

/// True when a `/proc/<pid>/stat` state field means the process is dead:
/// zombie (`Z`) or dead (`X`, or `x` on older kernels).
fn dead_state(state: Option<&str>) -> bool {
    matches!(state, Some("Z" | "X" | "x"))
}

/// The scan's read rule as a table: out of descriptors keeps a process live,
/// a missing file or ESRCH counts it gone; each dead state counts it gone.
#[cfg(tp4)]
#[test]
fn a_failed_stat_read_keeps_a_process_live_unless_it_is_missing_or_exiting() {
    use std::io::{Error, ErrorKind};
    assert!(says_nothing(&Error::from_raw_os_error(24)), "EMFILE");
    assert!(says_nothing(&Error::from_raw_os_error(5)), "EIO");
    assert!(!says_nothing(&Error::from_raw_os_error(2)), "ENOENT");
    assert!(!says_nothing(&Error::from(ErrorKind::NotFound)), "NotFound");
    assert!(!says_nothing(&Error::from_raw_os_error(ESRCH)), "ESRCH");
    for state in ["Z", "X", "x"] {
        assert!(dead_state(Some(state)), "state {state} reads as dead");
    }
    for state in ["R", "S", "D"] {
        assert!(!dead_state(Some(state)), "state {state} reads as live");
    }
}

/// Every live process whose command line carries `marker` (the `unshare`, the
/// helper and a target all carry the target's arguments).
pub(super) fn marked(marker: &str) -> Vec<u32> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir("/proc").expect("/proc").flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let read = std::fs::read_to_string(format!("/proc/{pid}/stat"));
        // Only a missing file or ESRCH (an exiting task) means gone; a read
        // failing for another reason says nothing, so the process counts as
        // live, and the caller's wait goes on.
        let unread = read.as_ref().is_err_and(says_nothing);
        let stat = read.unwrap_or_default();
        let state = stat
            .rsplit_once(") ")
            .and_then(|(_, rest)| rest.split_whitespace().next());
        let cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
        let live = unread || (state.is_some() && !dead_state(state));
        if live && String::from_utf8_lossy(&cmdline).contains(marker) {
            found.push(pid);
        }
    }
    found
}

/// Why a start ended before its fetch reached the registry: its refusal, or
/// what the helper wrote to stderr once the started sandbox ended.
async fn why_ended(ended: Result<crate::preview_sandbox::Started, Refusal>) -> String {
    let mut started = match ended {
        Err(refusal) => return format!("{refusal:?}"),
        Ok(started) => started,
    };
    let mut err = String::new();
    if let Some(mut stderr) = started.child.stderr.take() {
        let _ = tokio::time::timeout(GUARD, stderr.read_to_string(&mut err)).await;
    }
    format!("started, then the helper wrote: {err}")
}

/// NPM.7 (the design's R6b, after the credential), kills "a start dropped
/// mid-fetch leaves the fetch running": the start is dropped once the fake
/// registry has read the fetch's first request (the credential was issued and
/// used). Every process carrying the target's marker ends within the guard,
/// the proxy that held the credential is gone with its directory, and no
/// connection to the registry stays open, so nothing of the fetch can reach it.
#[cfg(tp4)]
#[tokio::test]
async fn l6b_a_start_dropped_mid_fetch_leaves_nothing_running() {
    const MARKER: &str = "l6b-marker-5c1e";
    let Some(gateway) = gateway_bin() else {
        return;
    };
    if host_npx().is_none() || !sandbox_runs(&gateway).await {
        return;
    }
    let fake = package(
        "mcp-dropped",
        &[("mcp-dropped", "bin/cli.sh")],
        serde_json::json!({}),
    );
    let registry = Registry::start(vec![fake], "dropped start CA").await;
    let dir = tempfile::tempdir().expect("dir");
    let bundle = dir.path().join("bundle.pem");
    std::fs::write(&bundle, &registry.ca_pem).expect("bundle");
    let runtime = tempfile::tempdir().expect("runtime dir");
    let ambient = Ambient {
        ca_bundle: Some(bundle.into_os_string()),
        runtime_dir: Some(runtime.path().as_os_str().to_owned()),
        path: std::env::var_os("PATH"),
    };
    let target = Target {
        program: PathBuf::from("npx"),
        args: vec!["mcp-dropped".into(), MARKER.into()],
    };
    let mut start = Box::pin(start_fetching_with(
        &gateway,
        &target,
        &[],
        tokio::time::Instant::now() + GUARD,
        ambient,
        Arc::new(TestResolve),
        Arc::new(TestDialer(registry.port)),
    ));
    let ended = tokio::select! {
        ended = &mut start => Some(ended),
        () = registry.first_request() => None,
        () = tokio::time::sleep(GUARD) => panic!("the registry was not asked within the guard"),
    };
    if let Some(ended) = ended {
        panic!(
            "the start ended before the registry was asked: {}",
            why_ended(ended).await
        );
    }
    drop(start);
    let empty = std::fs::read_dir(runtime.path())
        .expect("runtime dir")
        .count();
    assert_eq!(empty, 0, "the proxy's directory outlived the dropped start");
    let ended = async {
        while !marked(MARKER).is_empty() || registry.open_connections() != 0 {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    tokio::time::timeout(GUARD, ended)
        .await
        .expect("the sandbox and every registry connection ended within the guard");
}

/// RF6 (NPM.8), kills "a failed npm install reports Started": the fake
/// registry lacks the package, so the start itself refuses at the npm
/// install, and nothing carrying the target's marker is left running.
#[cfg(tp4)]
#[tokio::test]
async fn rf6_a_failed_npm_install_never_reports_started() {
    const MARKER: &str = "rf6-marker-77aa";
    let Some(ran) = npx("mcp-missing", &[MARKER], Vec::new(), Bundle::Registry).await else {
        return;
    };
    let refusal = ran.expect_err("a missing package started");
    assert!(at_step(&refusal, "the fetch's npm install"), "{refusal:?}");
    let ended = async {
        while !marked(MARKER).is_empty() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    tokio::time::timeout(GUARD, ended)
        .await
        .expect("the sandbox ended within the guard");
}

/// A package whose one bin, named after it, is `script`.
pub(super) fn script_package(name: &'static str, script: &[u8]) -> Package {
    let mut bin = serde_json::Map::new();
    bin.insert(name.to_owned(), "bin/cli.sh".into());
    Package {
        name,
        version: "1.0.0",
        manifest: serde_json::json!({ "bin": bin }),
        files: vec![("bin/cli.sh", script.to_vec(), 0o755)],
    }
}

/// F2-T2 after a fetch, kills "the run child inherits or can reach the
/// control connection once a fetch ran": the fetched package's bin lists
/// its own descriptors completely, none a socket, and the helper's stay
/// closed ([`fd_scan_problems`]).
#[cfg(tp4)]
#[tokio::test]
async fn f2_t2_after_a_fetch_the_run_child_holds_no_control_connection() {
    use super::fd_scan::{FD_SCAN, fd_scan_problems};
    let script = format!("#!/bin/sh\n{FD_SCAN}\n");
    let fake = script_package("mcp-fds", script.as_bytes());
    let Some(ran) = npx("mcp-fds", &[], vec![fake], Bundle::Registry).await else {
        return;
    };
    let out = ran.expect("the fetch and the run succeeded");
    assert_eq!(fd_scan_problems(&out), Vec::<String>::new(), "{out}");
}

/// Kills "the descriptor rows pass when a listing never ran": a complete
/// scan passes; a partial one fails, though the rows' former check (an
/// arrow somewhere, no socket) passed it; so does a socket, an unresolved
/// link, a readable helper, a scan cut short, and a scan missing any one
/// marker or standard descriptor.
#[cfg(tp4)]
#[test]
fn the_fd_scan_refuses_a_partial_listing() {
    use super::fd_scan::fd_scan_problems;
    let good =
        "l 0 -> pipe:[1]\nl 1 -> pipe:[2]\nl 2 -> pipe:[3]\nself-listed\nhelper-closed\ndone\n";
    assert_eq!(fd_scan_problems(good), Vec::<String>::new());
    // The target's own listing failed; only another descriptor line shows.
    let partial = "l 4 -> /dev/null\nhelper-closed\ndone\n";
    assert!(partial.contains(" -> ") && !partial.contains("socket:"));
    assert!(!fd_scan_problems(partial).is_empty(), "{partial}");
    let unresolved = format!("{good}ls: cannot read symbolic link '/proc/self/fd/5'\n");
    for bad in [
        good.replace("pipe:[3]", "socket:[9]"),
        unresolved,
        good.replace("self-listed\n", ""),
        good.replace("helper-closed\n", ""),
        good.replace("done\n", ""),
        good.replace("l 0 -> pipe:[1]\n", ""),
        good.replace("l 1 -> pipe:[2]\n", ""),
        good.replace("l 2 -> pipe:[3]\n", ""),
    ] {
        assert_ne!(bad, good, "each case drops or changes one line");
        assert!(!fd_scan_problems(&bad).is_empty(), "{bad}");
    }
}

/// Kills "the scan replaces the descriptor it should list": a socket on the
/// target's stderr shows in its own listing, so the scan refuses it (a
/// redirect inside the probed process would swap descriptor 2 out first).
#[cfg(tp4)]
#[test]
fn the_fd_scan_lists_a_socket_on_stderr() {
    use super::fd_scan::{FD_SCAN, fd_scan_problems};
    let (socket, _peer) = std::os::unix::net::UnixStream::pair().expect("socket pair");
    let stderr = std::os::fd::OwnedFd::from(socket);
    let ran = std::process::Command::new("/bin/sh")
        .arg("-c")
        .arg(FD_SCAN)
        .stderr(std::process::Stdio::from(stderr))
        .output()
        .expect("/bin/sh ran");
    let out = String::from_utf8_lossy(&ran.stdout);
    assert!(
        out.lines().any(|line| line.contains(" 2 -> socket:")),
        "{out}"
    );
    assert!(
        fd_scan_problems(&out).contains(&"a socket is reachable".to_owned()),
        "{out}"
    );
}

/// The CA files' checks, run by the fetched package's bin in the run phase.
/// Every tool is absolute (after a fetch the run's PATH holds only node's
/// directory and the install's bin), `tools-present` shows each exists, a
/// create is a shell redirection, and `certs-empty` needs a listing that ran.
const CA_CHECKS: &[u8] = br#"#!/bin/sh
d="${CA_DIR:-/etc/mcp-gateway-preview}"
test -x /bin/ls && test -x /bin/rm && test -x /bin/mv && echo tools-present
test -f "$d/ca.pem" && echo ca-present
(echo x > "$d/ca.pem") 2>/dev/null && echo ca-writable
(/bin/mv "$d/ca.pem" "$d/moved") 2>/dev/null && echo ca-moved && /bin/mv "$d/moved" "$d/ca.pem"
[ -e "$d/ca.pem" ] && (/bin/rm "$d/ca.pem") 2>/dev/null && echo ca-unlinked
test -f "$d/ca.pem" && echo ca-kept
test -f "$d/empty-user.npmrc" && test -f "$d/empty-global.npmrc" && echo npmrc-present
test -s "$d/empty-user.npmrc" || test -s "$d/empty-global.npmrc" || echo npmrc-empty
test -d "$d/empty-certs" && certs=$(/bin/ls -Aq "$d/empty-certs") && [ -z "$certs" ] && echo certs-empty
(: > "$d/new") 2>/dev/null && echo dir-writable
true
"#;

/// 2b-1, kills "the CA files are missing or writable in the root": after an
/// npx fetch, the run child finds `ca.pem` there and cannot write, remove or
/// rename it, finds `empty-user.npmrc`, `empty-global.npmrc` and
/// `empty-certs` there and empty, and cannot add anything beside them.
#[cfg(tp4)]
#[tokio::test]
async fn ca_files_are_read_only_from_the_run_child() {
    let fake = script_package("mcp-ca-files", CA_CHECKS);
    let Some(ran) = npx("mcp-ca-files", &[], vec![fake], Bundle::Registry).await else {
        return;
    };
    let out = ran.expect("the fetch and the run succeeded");
    let seen = lines(&out);
    for forbidden in ["ca-writable", "ca-unlinked", "ca-moved", "dir-writable"] {
        assert!(!seen.contains(&forbidden), "{forbidden}: {out}");
    }
    assert_eq!(
        seen,
        [
            "tools-present",
            "ca-present",
            "ca-kept",
            "npmrc-present",
            "npmrc-empty",
            "certs-empty"
        ],
        "{out}"
    );
}

/// [`CA_CHECKS`] run by `/bin/sh` outside any sandbox, its directory `d`,
/// with a PATH that resolves nothing (an unset one gets the shell's default).
fn ca_checks_in(d: &Path) -> Vec<String> {
    let out = std::process::Command::new("/bin/sh")
        .arg("-c")
        .arg(std::str::from_utf8(CA_CHECKS).expect("utf-8"))
        .env_clear()
        .env("PATH", "/nonexistent")
        .env("CA_DIR", d)
        .output()
        .expect("/bin/sh ran");
    lines(&String::from_utf8_lossy(&out.stdout))
        .into_iter()
        .map(str::to_owned)
        .collect()
}

/// Kills "a write check passes when its tool is not on PATH": with no PATH
/// at all, as after a fetch, the script still sees every write a writable
/// directory allows.
#[cfg(tp4)]
#[test]
fn ca_checks_see_a_writable_directory_without_path() {
    let dir = tempfile::tempdir().expect("dir");
    std::fs::write(dir.path().join("ca.pem"), "ca").expect("ca.pem");
    let seen = ca_checks_in(dir.path());
    for write in [
        "tools-present",
        "ca-writable",
        "ca-moved",
        "ca-unlinked",
        "dir-writable",
    ] {
        assert!(seen.contains(&write.to_owned()), "{write}: {seen:?}");
    }
}

/// Kills "`certs-empty` passes when the listing fails": an `empty-certs` the
/// script cannot list prints no `certs-empty`; an empty readable one does.
/// Kills "the listing drops `-q`" too: a file named by a newline alone would
/// then read as an empty listing.
#[cfg(tp4)]
#[test]
fn certs_empty_needs_a_listing_that_ran() {
    use std::os::unix::fs::PermissionsExt as _;
    assert!(
        !rustix::process::geteuid().is_root(),
        "root lists any directory, so this row needs a non-root user"
    );
    let dir = tempfile::tempdir().expect("dir");
    let certs = dir.path().join("empty-certs");
    std::fs::create_dir(&certs).expect("certs dir");
    assert!(
        ca_checks_in(dir.path()).contains(&"certs-empty".to_owned()),
        "an empty readable directory is certs-empty"
    );
    let newline = certs.join("\n");
    std::fs::write(&newline, "").expect("newline-named file");
    let with_newline = ca_checks_in(dir.path());
    std::fs::remove_file(&newline).expect("remove the newline-named file");
    assert!(
        !with_newline.contains(&"certs-empty".to_owned()),
        "{with_newline:?}"
    );
    std::fs::set_permissions(&certs, std::fs::Permissions::from_mode(0o000)).expect("chmod");
    let unlistable = ca_checks_in(dir.path());
    // Readable again so the temp dir's cleanup can list it (it is empty);
    // no execute bit, which the stub-writer scan reserves for its helper.
    std::fs::set_permissions(&certs, std::fs::Permissions::from_mode(0o600)).expect("chmod back");
    assert!(
        !unlistable.contains(&"certs-empty".to_owned()),
        "{unlistable:?}"
    );
}

/// 2b-1: the CA snapshot of an npx fetch sits under host `/tmp` (no
/// `XDG_RUNTIME_DIR` here), which staging covers, so "bind by pathname after
/// staging" fails; this fails loudly if the temp dir is not `/tmp`.
#[cfg(tp4)]
#[tokio::test]
async fn the_ca_snapshot_sits_under_tmp_on_this_host() {
    let Some(gateway) = gateway_bin() else {
        return;
    };
    if host_npx().is_none() || !sandbox_runs(&gateway).await {
        return;
    }
    let fake = script_package("mcp-sleeper", b"#!/bin/sh\nexec sleep 30\n");
    let registry = Registry::start(vec![fake], "CA snapshot CA").await;
    let mut started = started_npx(&gateway, &registry, "mcp-sleeper").await;
    let unshare = started.child.id().expect("unshare is running");
    let cmdline = std::fs::read(format!("/proc/{unshare}/cmdline")).expect("cmdline");
    let text = String::from_utf8_lossy(&cmdline).into_owned();
    let _ = started.child.kill().await;
    assert!(text.contains("\"ca\":\"/tmp/"), "{text}");
}

/// `npx spec` started through the fetch step against `registry`, its CA as
/// the bundle, no `XDG_RUNTIME_DIR`: the started preview, or a panic.
pub(super) async fn started_npx(gateway: &Path, registry: &Registry, spec: &str) -> Started {
    let dir = tempfile::tempdir().expect("dir");
    let bundle = dir.path().join("bundle.pem");
    std::fs::write(&bundle, &registry.ca_pem).expect("bundle");
    let ambient = Ambient {
        ca_bundle: Some(bundle.into_os_string()),
        runtime_dir: None,
        path: std::env::var_os("PATH"),
    };
    let target = Target {
        program: PathBuf::from("npx"),
        args: vec![spec.into()],
    };
    let start = start_fetching_with(
        gateway,
        &target,
        &[],
        tokio::time::Instant::now() + GUARD,
        ambient,
        Arc::new(TestResolve),
        Arc::new(TestDialer(registry.port)),
    );
    tokio::time::timeout(GUARD, start)
        .await
        .expect("the fetch preview ended within the guard")
        .expect("the fetch and the start succeeded")
}

/// R14a (R15), kills m-fetch-left-none: a plain program started through
/// `start_preview_with_helper` gets a record naming no fetch, and an npx
/// target fetched from the fake registry one naming the proxy's allowlist.
#[cfg(tp4)]
#[tokio::test]
async fn r14a_the_record_names_the_fetch_exactly_when_one_ran() {
    use crate::preview_sandbox::start_preview_with_helper;
    let Some(gateway) = gateway_bin() else {
        return;
    };
    if host_npx().is_none() || !sandbox_runs(&gateway).await {
        return;
    }
    // Outside `/tmp`, where the plan refuses to bind a program.
    let scratch = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).expect("scratch");
    let plain = Target {
        program: super::elf_fixture::sh_elf(scratch.path(), "plain", "exec sleep 30"),
        args: Vec::new(),
    };
    let deadline = tokio::time::Instant::now() + GUARD;
    let started = start_preview_with_helper(&gateway, &plain, &[], deadline, None, None)
        .await
        .expect("the plain preview started");
    assert_eq!(started.isolation.network.fetch, None);
    drop(started);

    let fake = script_package("mcp-record", b"#!/bin/sh\nexec sleep 30\n");
    let registry = Registry::start(vec![fake], "record CA").await;
    let started = started_npx(&gateway, &registry, "mcp-record").await;
    assert_eq!(
        started.isolation.network.fetch.as_deref(),
        Some("registry.npmjs.org:443, pypi.org:443, files.pythonhosted.org:443")
    );
}
