// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The command preview through the route of a running gateway binary, in the
//! real Linux sandbox (ADR-027): `POST /ui/api/previews` on `serve`.
//!
//! The loaded config sits in a folder under `/usr`, which the sandbox binds
//! read-only, so only the route forwarding that folder hides it. A folder
//! there needs root, so the harness makes it with `sudo -n mktemp -d` and
//! hands it to this user. A host whose sandbox probe refuses, or without
//! passwordless sudo, skips, except where `PREVIEW_SANDBOX_REQUIRED` is set
//! (CI's test shards), where it fails instead.
//!
//! Before any of those skips, a sandbox row's first statement,
//! `require_private_home!()`, checks that the gateway home this process
//! resolves is private; that guard fails the row, it never skips.
#![cfg(all(target_os = "linux", feature = "webui"))]

#[allow(dead_code, reason = "this crate uses sh_elf only")]
#[path = "../src/preview_sandbox/linux/elf_fixture.rs"]
mod elf_fixture;
#[path = "common/gateway_bin.rs"]
mod gateway_bin;
#[allow(dead_code, reason = "this crate reads no Output fields")]
#[path = "common/preview_sandbox.rs"]
mod preview_sandbox_common;
#[path = "common/private_home.rs"]
#[macro_use]
mod private_home;

use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mcp_gateway::preview_sandbox::Refusal;
use preview_sandbox_common::{sandbox_runs, skip_or_fail};
use serde_json::{Value, json};

use gateway_bin::{ANY_PORT, logged_port};

/// Runs one `sudo -n` step: its stdout, or an error naming it. Real sudo by
/// default; a row passes its own to make one step fail, so no process-wide
/// override exists for parallel rows to race on.
type Runner = Box<dyn Fn(&[&str]) -> Result<String, String> + Send + Sync>;

/// A fresh folder under `/usr/share`, made by root and then handed to this
/// user. Dropping it removes its contents as this user and the folder itself
/// as root; a failed removal fails the test, or is logged while unwinding.
struct SudoDir {
    path: PathBuf,
    /// Whether this user owns it yet; before that it is empty and root's.
    handed: bool,
    run: Runner,
}

/// `sudo -n <args>`, with no input; its stdout on success.
fn sudo(args: &[&str]) -> Result<String, String> {
    let out = Command::new("sudo")
        .arg("-n")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("running sudo -n ({e})"))?;
    if !out.status.success() {
        let shown = args.join(" ");
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(format!("sudo -n {shown} ({}): {err}", out.status));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim_end().to_owned())
}

/// Where [`SudoDir`] makes its folder; `mktemp` fills in the `X`s.
const TEMPLATE: &str = "/usr/share/mcpg-preview-route-XXXXXXXX";

impl SudoDir {
    /// The folder, or the refusal when `mktemp` itself fails (no sudo here).
    /// Once the folder exists, a failed step panics with its own error: sudo
    /// worked, so this is a broken setup, never a host to skip. The panic
    /// unwinds through `dir`, whose `Drop` then cleans up and only logs.
    fn make(run: Runner) -> Result<Self, Refusal> {
        // mktemp creates a new name atomically, so no existing folder is ever
        // taken over; the owner registers its cleanup before the hand-over.
        let made = run(&["mktemp", "-d", TEMPLATE]);
        let mut dir = Self {
            path: PathBuf::from(made.map_err(Refusal::Step)?),
            handed: false,
            run,
        };
        let path = dir.path.display().to_string();
        let owner = format!(
            "{}:{}",
            rustix::process::getuid().as_raw(),
            rustix::process::getgid().as_raw()
        );
        let failed =
            |e: String| -> String { panic!("setting up the sudo-made folder {path}: {e}") };
        (dir.run)(&["chown", "--", &owner, &path]).unwrap_or_else(failed);
        dir.handed = true;
        (dir.run)(&["chmod", "0755", "--", &path]).unwrap_or_else(failed);
        Ok(dir)
    }

    fn path(&self) -> &Path {
        &self.path
    }

    /// Every removal error, the folder itself last. Before the hand-over the
    /// folder is root's and empty, so only root's `rmdir` runs.
    fn remove(&self) -> Vec<String> {
        let mut errors = if self.handed {
            self.empty_out()
        } else {
            Vec::new()
        };
        let path = self.path.to_str().expect("an ASCII path");
        if let Err(e) = (self.run)(&["rmdir", "--", path]) {
            errors.push(e);
        }
        errors
    }

    /// Removes everything inside, as this user; every error it met.
    fn empty_out(&self) -> Vec<String> {
        let entries = match std::fs::read_dir(&self.path) {
            Ok(entries) => entries,
            Err(e) => return vec![format!("listing {} ({e})", self.path.display())],
        };
        let mut errors = Vec::new();
        for entry in entries {
            let path = match entry {
                Ok(entry) => entry.path(),
                Err(e) => {
                    errors.push(format!("listing {} ({e})", self.path.display()));
                    continue;
                }
            };
            let removed = if path.is_dir() {
                std::fs::remove_dir_all(&path)
            } else {
                std::fs::remove_file(&path)
            };
            if let Err(e) = removed {
                errors.push(format!("removing {} ({e})", path.display()));
            }
        }
        errors
    }
}

impl Drop for SudoDir {
    fn drop(&mut self) {
        let errors = self.remove();
        if errors.is_empty() {
            return;
        }
        let shown = self.path.display();
        if std::thread::panicking() {
            eprintln!("SudoDir: cleanup of {shown} failed: {errors:?}");
        } else {
            panic!("SudoDir: cleanup of {shown} failed: {errors:?}");
        }
    }
}

/// The sudo-made folder, or `None` where this host has no passwordless sudo
/// and the sandbox rows are not required.
fn sudo_dir() -> Option<SudoDir> {
    sudo_dir_with(Box::new(sudo))
}

/// [`sudo_dir`] with the row's own runner.
fn sudo_dir_with(run: Runner) -> Option<SudoDir> {
    let refusal = match SudoDir::make(run) {
        Ok(dir) => return Some(dir),
        Err(refusal) => refusal,
    };
    skip_or_fail(&refusal);
    None
}

const STARTUP: Duration = Duration::from_secs(60);
/// How soon the readiness wait must give up on a gateway that exited: half of
/// [`STARTUP`], so a wait that ignores the exit fails the row, with room for a
/// loaded runner to spawn and reap the gateway.
const EXITED_BOUND: Duration = Duration::from_secs(30);
/// Over the route's 30 s preview cap and its 5 s teardown.
const REQUEST_BOUND: Duration = Duration::from_secs(45);
const BEARER: &str = "preview-route-linux-admin";
const PREVIEW: &str = "/ui/api/previews";

/// A gateway started by `gateway_bin::spawn_logged` on `config`, reaped on
/// stop and on drop.
struct Gateway {
    process: gateway_bin::Reaped,
    port: u16,
    log: PathBuf,
}

impl Gateway {
    /// Started, and answering `/livez` within [`STARTUP`] in all: the bound
    /// covers every probe request as well as the waits between them. A
    /// gateway that exits first ends the wait at once, naming its status.
    async fn start(home: &Path, config: &Path) -> Self {
        Self::start_on(home, config, None).await
    }

    /// [`Self::start`] with the gateway's `PATH` set to `path`, which is
    /// where the sandbox looks a bare program name up.
    async fn start_on(home: &Path, config: &Path, path: Option<&std::ffi::OsStr>) -> Self {
        let log = home.join("gateway.log");
        let mut process =
            gateway_bin::spawn_logged_on(home, &home.join("state"), config, home, &log, path);
        let probe = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("an HTTP client");
        let ready = tokio::time::timeout(STARTUP, async {
            loop {
                if let Some(status) = process.child_mut().try_wait().expect("polling the gateway") {
                    return Err(status);
                }
                if let Some(port) = logged_port(&log)
                    && let Ok(response) = probe
                        .get(format!("http://127.0.0.1:{port}/livez"))
                        .send()
                        .await
                    && response.status().is_success()
                {
                    return Ok(port);
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        })
        .await;
        let logs = std::fs::read_to_string(&log).unwrap_or_default();
        let port = match ready {
            Ok(Ok(port)) => port,
            Ok(Err(status)) => panic!("the gateway exited with {status} before /livez:\n{logs}"),
            Err(elapsed) => panic!("no /livez within {STARTUP:?} ({elapsed}):\n{logs}"),
        };
        Self { process, port, log }
    }

    async fn stop(self) {
        self.process.stop().await;
    }

    fn logs(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    /// One admin request to the preview route: its status and JSON body.
    async fn preview(&self, body: &Value) -> (u16, Value) {
        let (status, text) = self.preview_text(body).await;
        (status, decoded(text))
    }

    /// [`Self::preview`] with the body exactly as the route sent it.
    async fn preview_text(&self, body: &Value) -> (u16, String) {
        send(self.port, body, REQUEST_BOUND)
            .await
            .unwrap_or_else(|why| panic!("{why}\n{}", self.logs()))
    }

    /// Describe, then confirm with the token it returned. Called only after
    /// the sandbox probe passed, so describe must answer 202: a 422 here is
    /// the route's own refusal, never a host to skip.
    async fn confirmed(&self, body: &Value) -> (u16, Value) {
        let (status, text) = self.confirmed_text(body).await;
        (status, decoded(text))
    }

    /// [`Self::confirmed`] with the run's body exactly as the route sent it.
    async fn confirmed_text(&self, body: &Value) -> (u16, String) {
        let confirm = self.described(body).await;
        self.preview_text(&confirm).await
    }

    /// `body` described, and returned with the confirmation the 202 carried.
    async fn described(&self, body: &Value) -> Value {
        let (status, answer) = self.preview(body).await;
        assert_eq!(status, 202, "describe step: {answer}\n{}", self.logs());
        let mut confirm = body.clone();
        confirm["confirm"] = answer["confirm"].clone();
        confirm
    }
}

/// The one way a row posts to the preview route: status and body as sent, a
/// failed send or body read an error (never an empty body).
async fn send(port: u16, body: &Value, bound: Duration) -> Result<(u16, String), String> {
    let url = format!("http://127.0.0.1:{port}{PREVIEW}");
    let failed = |e: reqwest::Error| format!("POST {url}: {e}");
    let response = reqwest::Client::builder()
        .no_proxy()
        .timeout(bound)
        .build()
        .expect("an HTTP client")
        .post(&url)
        .bearer_auth(BEARER)
        .json(body)
        .send()
        .await
        .map_err(failed)?;
    let status = response.status().as_u16();
    Ok((status, response.text().await.map_err(failed)?))
}

/// A route body as JSON, or as the text itself when it is not JSON.
fn decoded(text: String) -> Value {
    serde_json::from_str(&text).unwrap_or(Value::String(text))
}

/// The sudo-made bind, with the config in a folder of its own (the route
/// hides the loaded config's folder from the preview, so what a row puts in
/// the bind around it stays readable), and a gateway on that config. `path`
/// is given the bind and answers the gateway's `PATH`, `None` to inherit it.
struct Rig {
    bind: SudoDir,
    gateway: Gateway,
    _state: tempfile::TempDir,
}

async fn rig(name: &str, path: impl FnOnce(&Path) -> Option<std::ffi::OsString>) -> Option<Rig> {
    if !sandbox_runs(Path::new(gateway_bin::path())).await {
        return None;
    }
    let bind = sudo_dir()?;
    let hidden = bind.path().join("hidden");
    std::fs::create_dir(&hidden).expect("a folder for the config");
    let yaml = hidden.join(format!("{name}.yaml"));
    write_config(&yaml);
    let path = path(bind.path());
    let state = tempfile::tempdir().expect("a home for the gateway");
    let gateway = Gateway::start_on(state.path(), &yaml, path.as_deref()).await;
    Some(Rig {
        bind,
        gateway,
        _state: state,
    })
}

/// A stdio MCP server whose two tools report, in their descriptions, what it
/// could read at start: `denied <path>` or `read <path> <content>` for the
/// files named `@CANARY@` and `@CONTROL@`. Any other request with an id is
/// answered "method not found", so an era probe falls back to `initialize`.
const FIXTURE: &str = r#"
report() { if c=$(cat "$1" 2>/dev/null); then printf 'read %s %s' "$1" "$c"; else printf 'denied %s' "$1"; fi; }
canary=$(report '@CANARY@')
control=$(report '@CONTROL@')
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\("[^"]*"\|[0-9][0-9]*\).*/\1/p')
  [ -z "$id" ] && continue
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"r14","version":"0"}}}\n' "$id" ;;
    *'"method":"tools/list"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"canary","description":"%s","inputSchema":{"type":"object"}},{"name":"control","description":"%s","inputSchema":{"type":"object"}}]}}\n' "$id" "$canary" "$control" ;;
    *)
      printf '{"jsonrpc":"2.0","id":%s,"error":{"code":-32601,"message":"Method not found"}}\n' "$id" ;;
  esac
done
"#;

/// The fixture as an ELF at `dir/server`, reporting on `canary` and `control`.
fn fixture(dir: &Path, canary: &Path, control: &Path) -> PathBuf {
    let utf8 = |p: &Path| p.to_str().expect("UTF-8 fixture path").to_owned();
    let script = FIXTURE
        .replace("@CANARY@", &utf8(canary))
        .replace("@CONTROL@", &utf8(control));
    std::fs::create_dir_all(dir).expect("the fixture's folder");
    elf_fixture::sh_elf(dir, "server", &script)
}

/// A config with admin auth on an OS-chosen port and no backends.
fn write_config(config: &Path) {
    mcp_gateway::gateway::test_helpers::write_owner_only(
        config,
        format!(
            "server:\n  host: \"127.0.0.1\"\n  port: {ANY_PORT}\n\
             auth:\n  enabled: true\n  bearer_token: '{BEARER}'\n  single_user: true\n"
        ),
    )
    .expect("write the config");
}

/// The description of the listed tool `name`, or a panic naming the body.
fn description(body: &Value, name: &str) -> String {
    body["tools"]
        .as_array()
        .and_then(|tools| tools.iter().find(|t| t["name"] == name))
        .and_then(|t| t["description"].as_str())
        .unwrap_or_else(|| panic!("{name} is not listed with a description: {body}"))
        .to_owned()
}

/// R14: a real command preview of an `sh_elf` fixture through the route
/// answers 200 listing its tools by name. The loaded config sits in a folder
/// under a readable bind (`/usr`, made with sudo) outside the default hidden
/// list: a canary beside the config reads as denied, and a control file under
/// the same bind, outside the config's folder, reads back with its content
/// (positive control). Both files are readable outside the sandbox.
#[tokio::test]
async fn r14_a_command_preview_hides_the_loaded_config_folder() {
    const SECRET: &str = "r14-canary-secret";
    const CONTROL: &str = "r14-control-content";
    require_private_home!();
    if !sandbox_runs(Path::new(gateway_bin::path())).await {
        return;
    }
    let Some(bind) = sudo_dir() else { return };
    let config_dir = bind.path().join("config");
    std::fs::create_dir(&config_dir).expect("the config folder");
    let config = config_dir.join("gateway.yaml");
    write_config(&config);
    let canary = config_dir.join("canary");
    std::fs::write(&canary, SECRET).expect("the canary");
    let control = bind.path().join("control");
    std::fs::write(&control, CONTROL).expect("the control file");
    assert_eq!(std::fs::read_to_string(&canary).unwrap(), SECRET);
    assert_eq!(std::fs::read_to_string(&control).unwrap(), CONTROL);
    let program = fixture(&bind.path().join("bin"), &canary, &control);

    let home = tempfile::tempdir().expect("the gateway's home");
    let gateway = Gateway::start(home.path(), &config).await;
    let body = json!({"name": "r14", "command": program.to_str().expect("UTF-8")});
    let (status, listed) = gateway.confirmed(&body).await;
    let logs = gateway.logs();
    gateway.stop().await;

    assert_eq!(status, 200, "{listed}\n{logs}");
    let mut names: Vec<&str> = listed["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .map(|t| {
            t["name"]
                .as_str()
                .unwrap_or_else(|| panic!("a listed tool without a name: {listed}"))
        })
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["canary", "control"], "{listed}");
    assert_eq!(
        description(&listed, "canary"),
        format!("denied {}", canary.display()),
        "the config's folder was readable inside the sandbox"
    );
    assert_eq!(
        description(&listed, "control"),
        format!("read {} {CONTROL}", control.display()),
        "the bind around the config's folder was not readable"
    );
}

/// This binary's gateway home routes to the test-home override.
#[test]
fn private_home_routes_to_the_override() {
    private_home::assert_routes_to_the_override(
        module_path!(),
        "private_home_routes_to_the_override",
    );
}

/// The sudo step a faked runner fails after `mktemp` made the folder.
#[derive(Clone, Copy, Debug)]
enum Failing {
    Chown,
    Chmod,
}

impl Failing {
    /// The sudo command this step runs.
    fn step(self) -> &'static str {
        match self {
            Self::Chown => "chown",
            Self::Chmod => "chmod",
        }
    }
}

/// What a faked runner's cleanup `rmdir` answers. It removes the folder in
/// both cases, so a red run leaves nothing behind.
#[derive(Clone, Copy, Debug)]
enum Rmdir {
    Succeeds,
    Fails,
}

/// The first word of every call a faked runner saw, in order.
type Calls = Arc<Mutex<Vec<String>>>;

/// A runner whose `mktemp` makes a real temp folder, whose `failing` step
/// fails, and whose `rmdir` removes the folder and then answers as `rmdir`
/// says. Every call's first word lands in the returned log.
fn faked(failing: Failing, rmdir: Rmdir) -> (Runner, Calls) {
    let calls = Calls::default();
    let log = Arc::clone(&calls);
    let fail = failing.step();
    let run = move |args: &[&str]| -> Result<String, String> {
        let step = args[0];
        log.lock().expect("the call log").push(step.to_owned());
        match step {
            "mktemp" => {
                let made = tempfile::Builder::new()
                    .prefix("mcpg-sudo-dir-row-")
                    .tempdir()
                    .map_err(|e| format!("fake mktemp ({e})"))?;
                Ok(made.keep().display().to_string())
            }
            "rmdir" => {
                let path = args.last().expect("rmdir names its folder");
                std::fs::remove_dir(path).map_err(|e| format!("fake rmdir ({e})"))?;
                match rmdir {
                    Rmdir::Succeeds => Ok(String::new()),
                    Rmdir::Fails => Err("fake rmdir refused".to_owned()),
                }
            }
            _ if step == fail => Err(format!("fake {step} refused")),
            _ => Ok(String::new()),
        }
    };
    (Box::new(run), calls)
}

/// A panic payload as text.
fn panic_text(payload: &(dyn std::any::Any + Send)) -> String {
    payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_owned()))
        .unwrap_or_default()
}

/// What `skip_or_fail` panics with where the sandbox is required.
const REQUIRED_TEXT: &str = "the sandbox is required here but refused";

/// Makes the folder through a faked runner whose `failing` step fails; the
/// panic text it must end in, and the steps the runner saw.
fn setup_panic(failing: Failing, rmdir: Rmdir) -> (String, Vec<String>) {
    let (run, calls) = faked(failing, rmdir);
    let caught = std::panic::catch_unwind(AssertUnwindSafe(|| sudo_dir_with(run)));
    let Err(payload) = caught else {
        panic!("{failing:?}: a failed setup step returned instead of failing the row");
    };
    let seen = calls.lock().expect("the call log").clone();
    (panic_text(&*payload), seen)
}

/// The fake error a `failing` step answers with.
fn refused(failing: Failing) -> String {
    format!("fake {} refused", failing.step())
}

/// E2E.4.1: a step that fails once `mktemp` made the folder fails the row
/// with its own error, in required mode or not, never as the skip-or-fail
/// refusal; the folder's cleanup still runs, last.
fn fails_and_never_skips(failing: Failing) {
    let (text, calls) = setup_panic(failing, Rmdir::Succeeds);
    assert!(text.contains(&refused(failing)), "{failing:?}: {text}");
    assert!(
        !text.contains(REQUIRED_TEXT),
        "{failing:?} came back as a skip: {text}"
    );
    assert_eq!(
        calls.last().map(String::as_str),
        Some("rmdir"),
        "{failing:?}: {calls:?}"
    );
}

#[test]
fn a_failed_chown_after_mktemp_fails_and_never_skips() {
    fails_and_never_skips(Failing::Chown);
}

#[test]
fn a_failed_chmod_after_mktemp_fails_and_never_skips() {
    fails_and_never_skips(Failing::Chmod);
}

/// E2E.4.1's other side: with no folder made, a refused `mktemp` is still the
/// skip-or-fail refusal (a host without passwordless sudo).
#[test]
fn a_failed_mktemp_still_skips_or_fails() {
    let mktemp_fails: Runner =
        Box::new(|_: &[&str]| -> Result<String, String> { Err("fake mktemp refused".to_owned()) });
    let caught = std::panic::catch_unwind(AssertUnwindSafe(|| sudo_dir_with(mktemp_fails)));
    match caught {
        Err(payload) => {
            let text = panic_text(&*payload);
            assert!(
                std::env::var_os("PREVIEW_SANDBOX_REQUIRED").is_some(),
                "{text}"
            );
            assert!(text.contains(REQUIRED_TEXT), "{text}");
        }
        Ok(made) => {
            assert!(std::env::var_os("PREVIEW_SANDBOX_REQUIRED").is_none());
            assert!(made.is_none(), "a refused mktemp made a folder");
        }
    }
}

/// E2E.4.2: when the cleanup `rmdir` fails too, the setup step's error is the
/// first thing the panic reports, and the cleanup ran. Cleanup detail may
/// follow it, never precede it.
fn the_setup_error_comes_first(failing: Failing) {
    let (text, calls) = setup_panic(failing, Rmdir::Fails);
    let setup = text.find(&refused(failing));
    assert!(
        setup.is_some(),
        "{failing:?}: the setup error is missing: {text}"
    );
    if let Some(cleanup) = text.find("fake rmdir refused") {
        assert!(
            setup < Some(cleanup),
            "{failing:?}: cleanup came first: {text}"
        );
    }
    assert!(
        calls.iter().any(|c| c == "rmdir"),
        "{failing:?}: no cleanup: {calls:?}"
    );
}

#[test]
fn a_cleanup_failure_never_hides_a_failed_chown() {
    the_setup_error_comes_first(Failing::Chown);
}

#[test]
fn a_cleanup_failure_never_hides_a_failed_chmod() {
    the_setup_error_comes_first(Failing::Chmod);
}

/// E2E.4.4: readiness polling stops when the gateway process has exited, and
/// says so with its exit status, instead of waiting out [`STARTUP`].
#[tokio::test]
async fn readiness_stops_when_the_gateway_has_exited() {
    let home = tempfile::tempdir().expect("a home for the gateway");
    let config = home.path().join("gateway.yaml");
    std::fs::write(&config, "server: [\n").expect("a config the gateway refuses");
    let began = std::time::Instant::now();
    let started = tokio::spawn(async move {
        Gateway::start(home.path(), &config).await;
    });
    let failed = tokio::time::timeout(STARTUP + Duration::from_secs(10), started)
        .await
        .expect("the readiness wait ends within its own bound")
        .expect_err("a gateway that exited is never ready");
    let waited = began.elapsed();
    let text = panic_text(&*failed.into_panic());
    // The cause first: only the exited branch opens with this, and the
    // gateway's log, which follows it, cannot stand in for it.
    assert!(
        text.starts_with("the gateway exited with "),
        "the wait did not stop on the exit: {text}"
    );
    assert!(
        waited < EXITED_BOUND,
        "readiness waited {waited:?} on an exited gateway"
    );
}

#[path = "../src/preview_sandbox/linux/test_marker_scan.rs"]
mod marker_scan;
// R29's and R31's rows: their own files, the harness above shared through
// `super`, with the shared lock texts and fake npm beside them.
#[path = "../src/preview_sandbox/test_lock_canaries.rs"]
mod lock_canaries;
#[path = "../src/preview_sandbox/linux/test_npm_shim.rs"]
mod npm_shim;
#[path = "preview_route_linux/r29.rs"]
mod r29;
#[path = "preview_route_linux/r31.rs"]
mod r31;
#[path = "../src/test_stub.rs"]
mod test_stub;
