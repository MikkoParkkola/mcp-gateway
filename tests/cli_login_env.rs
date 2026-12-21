// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `login --with-token` never lets `MCP_GATEWAY_TOKEN` decide the login: through the built binary, with the
//! variable set to another key and then blank, the one probe carries exactly the key read from standard input and
//! the login succeeds. Linux only: there the saved login goes to owner-only files in the throwaway home, where
//! another platform's keychain would hold a real item.
#![cfg(all(target_os = "linux", feature = "webui"))]

use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

#[path = "common/gateway_bin.rs"]
mod gateway_bin;

const KEY: &str = "stdin-key-4d8e21a7c0b93f56";
const SIGNED_IN: &str = r#"{"auth":{"enabled":true,"signed_in":true}}"#;

/// A gateway on loopback that answers every request signed-in and records each request's authorization header.
fn gateway() -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let base = format!("http://{}", listener.local_addr().expect("addr"));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    std::thread::spawn(move || {
        while let Ok((mut socket, _)) = listener.accept() {
            let mut head = Vec::new();
            let mut buf = [0_u8; 4096];
            // Read to the blank line that ends the headers: one read may hold only part of them.
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = socket.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    break;
                }
                head.extend_from_slice(&buf[..n]);
            }
            let head = String::from_utf8_lossy(&head).into_owned();
            let auth = head
                .lines()
                .find_map(|l| {
                    l.to_ascii_lowercase()
                        .starts_with("authorization:")
                        .then(|| l[14..].trim().to_owned())
                })
                .unwrap_or_default();
            log.lock().expect("lock").push(auth);
            let reply = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{SIGNED_IN}",
                SIGNED_IN.len()
            );
            let _ = socket.write_all(reply.as_bytes());
        }
    });
    (base, seen)
}

/// The login through the binary with `env` as `MCP_GATEWAY_TOKEN`, the key on standard input, and `extra` as the
/// arguments after `login --with-token`; exit status and stderr. `config` is written as the config file and passed
/// as `--config` when given.
fn run_login(extra: &[&str], env: &str, config: Option<&str>) -> (Option<i32>, String) {
    // The key store refuses a home under a folder others can write and that is not sticky, which a build host's
    // temporary folder can be; `/tmp` is sticky, and the home itself is owner-only.
    use std::os::unix::fs::PermissionsExt as _;
    let home = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .expect("home");
    // The key is read from a redirected file, as a user would redirect it: `output()` then runs the binary to its
    // end with no child handle to manage.
    let key_file = home.path().join("key.txt");
    std::fs::write(&key_file, format!("{KEY}\n")).expect("write key");
    let mut command = gateway_bin::command(home.path(), gateway_bin::Inherit::Nothing);
    command
        .envs(gateway_bin::checked_env([("MCP_GATEWAY_TOKEN", env)]))
        .env("MCP_GATEWAY_CONFIG_DIR", home.path())
        .args(["--log-level", "off"]);
    if let Some(text) = config {
        let path = home.path().join("gateway.yaml");
        std::fs::write(&path, text).expect("write config");
        command.arg("--config").arg(&path);
    }
    command
        .args(["login", "--with-token"])
        .args(extra)
        .stdin(std::fs::File::open(&key_file).expect("open key"));
    let out = command.output().expect("run mcp-gateway");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn the_environment_token_never_decides_the_login() {
    for env in ["env-key-not-the-stdin-key", "", "   "] {
        let (base, seen) = gateway();
        let (code, stderr) = run_login(&["--url", &base], env, None);
        assert_eq!(code, Some(0), "env {env:?}: {stderr}");
        let want = vec![format!("Bearer {KEY}")];
        assert_eq!(
            *seen.lock().expect("lock"),
            want,
            "env {env:?}: the one probe"
        );
    }
}

/// With neither `--gateway` nor `MCP_GATEWAY_URL`, login refuses (2) and sends nothing, even when the config names
/// an address that a gateway answers at: a guessed address never receives a key.
#[test]
fn login_never_uses_the_configs_address() {
    let (base, seen) = gateway();
    let port = base.rsplit(':').next().expect("port");
    let config = format!("server:\n  host: 127.0.0.1\n  port: {port}\n");
    let (code, stderr) = run_login(&[], "", Some(&config));
    assert_eq!(code, Some(2), "{stderr}");
    assert!(
        seen.lock().expect("lock").is_empty(),
        "a request reached the config's address"
    );
    // Both sides: the same config and a named gateway log in.
    let (code, stderr) = run_login(&["--gateway", &base], "", Some(&config));
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(seen.lock().expect("lock").len(), 1, "the named gateway");
}
