// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The command preview through the route of a running gateway binary, in the
//! real Linux sandbox (ADR-027): `POST /ui/api/previews` on `serve`.
//!
//! The loaded config sits in a folder under `/usr`, which the sandbox binds
//! read-only, so only the route forwarding that folder hides it. A folder
//! there needs root, so the harness makes it with `sudo -n` and hands it to
//! this user. A host without passwordless sudo or without the sandbox skips,
//! except where `PREVIEW_SANDBOX_REQUIRED` is set (CI's test shards), where it
//! fails instead.
#![cfg(all(target_os = "linux", feature = "webui"))]

#[allow(dead_code, reason = "this crate uses sh_elf only")]
#[path = "../src/preview_sandbox/linux/elf_fixture.rs"]
mod elf_fixture;
#[path = "common/gateway_bin.rs"]
mod gateway_bin;
#[allow(dead_code, reason = "this crate uses skip_or_fail only")]
#[path = "common/preview_sandbox.rs"]
mod preview_sandbox_common;

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use mcp_gateway::preview_sandbox::Refusal;
use preview_sandbox_common::skip_or_fail;
use serde_json::{Value, json};

use gateway_bin::{ANY_PORT, reported_port};

/// A folder under `/usr/share`, made by root for this process and owned by
/// this user. Dropping it removes its contents as this user and the folder
/// itself as root.
struct SudoDir(PathBuf);

impl SudoDir {
    fn make() -> Result<Self, Refusal> {
        let name = format!("mcpg-preview-route-{}", std::process::id());
        let path = Path::new("/usr/share").join(name);
        let uid = rustix::process::getuid().as_raw().to_string();
        let gid = rustix::process::getgid().as_raw().to_string();
        let made = Command::new("sudo")
            .args(["-n", "install", "-d", "-m", "0755"])
            .args(["-o", &uid, "-g", &gid, "--"])
            .arg(&path)
            .stdin(Stdio::null())
            .status();
        match made {
            Ok(status) if status.success() => Ok(Self(path)),
            Ok(status) => Err(Refusal::Step(format!(
                "making {} with sudo -n ({status})",
                path.display()
            ))),
            Err(e) => Err(Refusal::Step(format!("running sudo -n ({e})"))),
        }
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for SudoDir {
    fn drop(&mut self) {
        if let Ok(entries) = std::fs::read_dir(&self.0) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    let _ = std::fs::remove_dir_all(&path);
                } else {
                    let _ = std::fs::remove_file(&path);
                }
            }
        }
        let _ = Command::new("sudo")
            .args(["-n", "rmdir", "--"])
            .arg(&self.0)
            .stdin(Stdio::null())
            .status();
    }
}

/// The sudo-made folder, or `None` where this host has no passwordless sudo
/// and the sandbox rows are not required.
fn sudo_dir() -> Option<SudoDir> {
    let refusal = match SudoDir::make() {
        Ok(dir) => return Some(dir),
        Err(refusal) => refusal,
    };
    skip_or_fail(&refusal);
    None
}

const STARTUP: Duration = Duration::from_secs(60);
/// Over the route's 30 s preview cap and its 5 s teardown.
const REQUEST_BOUND: Duration = Duration::from_secs(45);
const BEARER: &str = "preview-route-linux-admin";
const PREVIEW: &str = "/ui/api/previews";

/// A `serve` of the built binary on `config`, reaped on stop and on drop.
struct Gateway {
    process: gateway_bin::Reaped,
    port: u16,
    log: PathBuf,
}

impl Gateway {
    async fn start(home: &Path, config: &Path) -> Self {
        let log = home.join("gateway.log");
        let out = std::fs::File::create(&log).expect("log file");
        let err = out.try_clone().expect("log handle");
        let process = gateway_bin::Reaped::new(
            tokio::process::Command::from(gateway_bin::command(
                home,
                gateway_bin::Inherit::Environment,
            ))
            .current_dir(home)
            .env("MCP_GATEWAY_CONFIG_DIR", home.join("state"))
            .env("RUST_LOG", "info")
            .kill_on_drop(true)
            .arg("serve")
            .arg("--config")
            .arg(config)
            .stdin(Stdio::null())
            .stdout(Stdio::from(out))
            .stderr(Stdio::from(err))
            .spawn()
            .expect("the built mcp-gateway binary spawns"),
        );
        let mut gateway = Self {
            process,
            port: ANY_PORT,
            log,
        };
        let deadline = Instant::now() + STARTUP;
        let probe = reqwest::Client::new();
        loop {
            if gateway.port == ANY_PORT {
                gateway.port = reported_port(&gateway.logs()).unwrap_or(ANY_PORT);
            }
            if gateway.port != ANY_PORT
                && let Ok(response) = probe
                    .get(format!("http://127.0.0.1:{}/livez", gateway.port))
                    .send()
                    .await
                && response.status().is_success()
            {
                return gateway;
            }
            assert!(Instant::now() < deadline, "no /livez:\n{}", gateway.logs());
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    async fn stop(self) {
        self.process.stop().await;
    }

    fn logs(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    /// One admin request to the preview route: its status and JSON body.
    async fn preview(&self, body: &Value) -> (u16, Value) {
        let response = reqwest::Client::builder()
            .timeout(REQUEST_BOUND)
            .no_proxy()
            .build()
            .expect("an HTTP client")
            .post(format!("http://127.0.0.1:{}{PREVIEW}", self.port))
            .bearer_auth(BEARER)
            .json(body)
            .send()
            .await
            .unwrap_or_else(|e| panic!("POST {PREVIEW} failed: {e}\n{}", self.logs()));
        let status = response.status().as_u16();
        let text = response.text().await.expect("the route's body");
        let value = serde_json::from_str(&text).unwrap_or(Value::String(text));
        (status, value)
    }

    /// Describe, then confirm with the token it returned. A describe refused
    /// with 422 is the host refusing the sandbox: `Err` with its text.
    async fn confirmed(&self, body: &Value) -> Result<(u16, Value), Refusal> {
        let (status, described) = self.preview(body).await;
        if status == 422 {
            let said = described["error"].as_str().unwrap_or_default();
            return Err(Refusal::Step(format!("describe refused: {said}")));
        }
        assert_eq!(status, 202, "describe step: {described}\n{}", self.logs());
        let mut confirm = body.clone();
        confirm["confirm"] = described["confirm"].clone();
        Ok(self.preview(&confirm).await)
    }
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
    let answer = gateway.confirmed(&body).await;
    let logs = gateway.logs();
    gateway.stop().await;
    let (status, listed) = match answer {
        Ok(answer) => answer,
        Err(refusal) => {
            skip_or_fail(&refusal);
            return;
        }
    };

    assert_eq!(status, 200, "{listed}\n{logs}");
    let names: Vec<&str> = listed["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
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
