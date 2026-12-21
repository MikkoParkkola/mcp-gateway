// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Shared harness for the saved-login destination rows: the built binary run
//! with a saved login in a throwaway home, against mock gateways on loopback
//! that record every request. A test file declares `gateway_bin` and this
//! module (as `dest`) side by side.
#![allow(dead_code, reason = "each test crate uses part of this helper")]

use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use crate::gateway_bin;
/// The key a row saves with `login`.
pub const KEY: &str = "saved-key-7b2e91c4d05a38f6";
/// What a gateway answers every request with unless a row says otherwise.
pub const SIGNED_IN: &str = r#"{"auth":{"enabled":true,"signed_in":true}}"#;

/// One request a mock gateway received.
#[derive(Clone, Debug)]
pub struct Seen {
    pub method: String,
    pub path: String,
    pub auth: String,
    pub body: String,
}

/// How a mock gateway answers one request.
pub enum Reply {
    Json(String),
    /// A JSON body with a status code.
    Status(u16, String),
    /// Close the connection after reading the request, sending nothing.
    Drop,
    /// 307 to `location`.
    Redirect(String),
}

/// A gateway on loopback that logs each request.
pub struct Gw {
    pub base: String,
    addr: std::net::SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
    /// Connections accepted, counted before any HTTP is parsed, so a TLS
    /// attempt against this plaintext mock is seen too.
    conns: Arc<AtomicUsize>,
    /// Probe connections served: see [`Gw::connections`].
    probed: Arc<AtomicUsize>,
}

impl Gw {
    /// A gateway answering with `reply` for each request.
    pub fn start(reply: impl Fn(&Seen) -> Reply + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let base = format!("http://{addr}");
        let seen: Arc<Mutex<Vec<Seen>>> = Arc::default();
        let log = seen.clone();
        let reply = Arc::new(reply);
        let conns: Arc<AtomicUsize> = Arc::default();
        let probed: Arc<AtomicUsize> = Arc::default();
        let (accepted, probe_total) = (conns.clone(), probed.clone());
        std::thread::spawn(move || {
            while let Ok((mut socket, _)) = listener.accept() {
                accepted.fetch_add(1, Ordering::SeqCst);
                let (log, reply) = (log.clone(), reply.clone());
                let (tally, probe_tally) = (accepted.clone(), probe_total.clone());
                // One thread per connection and a bounded read: a client that
                // stops mid-request cannot stall the next one.
                std::thread::spawn(move || {
                    let _ = socket.set_read_timeout(Some(std::time::Duration::from_secs(30)));
                    let Some(request) = read_request(&mut socket) else {
                        return;
                    };
                    if request.method == "PROBE" {
                        tally.fetch_sub(1, Ordering::SeqCst);
                        probe_tally.fetch_add(1, Ordering::SeqCst);
                        return;
                    }
                    log.lock().expect("lock").push(request.clone());
                    let text = match reply(&request) {
                        Reply::Json(body) => format!(
                            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                            body.len()
                        ),
                        Reply::Status(code, body) => format!(
                            "HTTP/1.1 {code} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                            body.len()
                        ),
                        Reply::Redirect(to) => format!(
                            "HTTP/1.1 307 Temporary Redirect\r\nlocation: {to}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                        ),
                        Reply::Drop => return,
                    };
                    let _ = socket.write_all(text.as_bytes());
                });
            }
        });
        Self {
            base,
            addr,
            seen,
            conns,
            probed,
        }
    }

    /// Connections accepted since the last [`Gw::clear`]. The accept loop
    /// takes connections in order, so a probe sent now is counted after every
    /// connection a client opened before this call: wait on the probe, not on
    /// a clock, then read the count.
    pub fn connections(&self) -> usize {
        let want = self.probed.load(Ordering::SeqCst) + 1;
        let mut probe = std::net::TcpStream::connect(self.addr).expect("probe connects");
        probe
            .write_all(b"PROBE / HTTP/1.1\r\n\r\n")
            .expect("probe is sent");
        let started = std::time::Instant::now();
        while self.probed.load(Ordering::SeqCst) < want {
            assert!(
                started.elapsed() < std::time::Duration::from_secs(30),
                "the mock gateway never served its probe"
            );
            std::thread::yield_now();
        }
        self.conns.load(Ordering::SeqCst)
    }

    /// A gateway answering every request signed-in.
    pub fn ok() -> Self {
        Self::start(|_| Reply::Json(SIGNED_IN.to_owned()))
    }

    pub fn requests(&self) -> Vec<Seen> {
        self.seen.lock().expect("lock").clone()
    }

    pub fn clear(&self) {
        self.seen.lock().expect("lock").clear();
        self.conns.store(0, Ordering::SeqCst);
    }

    /// The port of the gateway, as text.
    pub fn port(&self) -> &str {
        self.base.rsplit(':').next().expect("port")
    }
}

fn read_request(socket: &mut std::net::TcpStream) -> Option<Seen> {
    let mut data = Vec::new();
    let mut buf = [0_u8; 4096];
    let (head_end, length) = loop {
        let n = socket.read(&mut buf).ok()?;
        if n == 0 {
            return None;
        }
        data.extend_from_slice(&buf[..n]);
        if let Some(at) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&data[..at]).to_ascii_lowercase();
            let length = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .and_then(|v| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
            break (at + 4, length);
        }
    };
    while data.len() < head_end + length {
        let n = socket.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        data.extend_from_slice(&buf[..n]);
    }
    let head = String::from_utf8_lossy(&data[..head_end]).into_owned();
    let mut first = head.lines().next()?.split(' ');
    let (method, path) = (first.next()?.to_owned(), first.next()?.to_owned());
    let auth = head
        .lines()
        .find_map(|l| {
            l.to_ascii_lowercase()
                .starts_with("authorization:")
                .then(|| l[14..].trim().to_owned())
        })
        .unwrap_or_default();
    Some(Seen {
        method,
        path,
        auth,
        body: String::from_utf8_lossy(&data[head_end..]).into_owned(),
    })
}

/// What one run of the binary printed.
pub struct Out {
    pub code: Option<i32>,
    pub stdout: String,
    /// Standard output as written, for byte-for-byte comparisons.
    pub stdout_raw: Vec<u8>,
    pub stderr: String,
}

impl Out {
    fn of(out: &std::process::Output) -> Self {
        Self {
            code: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stdout_raw: out.stdout.clone(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }
}

/// A throwaway home with a config whose listener is `listener`.
pub struct Home {
    dir: tempfile::TempDir,
    config: PathBuf,
}

impl Home {
    /// The key store refuses a home under a folder others can write and that
    /// is not sticky; `/tmp` is sticky and the home itself is owner-only.
    pub fn new(listener: &Gw) -> Self {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in("/tmp")
            .expect("home");
        let config = dir.path().join("gateway.yaml");
        let text = format!("server:\n  host: 127.0.0.1\n  port: {}\n", listener.port());
        std::fs::write(&config, text).expect("config");
        // The CLI refuses a config other users can read (it may hold credentials).
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600))
            .expect("config mode");
        Self { dir, config }
    }

    /// Save the login for `gw` (profile `default`), then forget the probe.
    pub fn login(&self, gw: &Gw) {
        let key = self.dir.path().join("key.txt");
        std::fs::write(&key, format!("{KEY}\n")).expect("key file");
        let mut command = self.command(&["login", "--with-token", "--url", &gw.base], &[]);
        command.stdin(std::fs::File::open(&key).expect("open key"));
        let out = command.output().expect("run login");
        assert_eq!(out.status.code(), Some(0), "login: {out:?}");
        gw.clear();
    }

    pub fn command(&self, args: &[&str], env: &[(&str, &str)]) -> std::process::Command {
        let mut command = gateway_bin::command(self.dir.path(), gateway_bin::Inherit::Nothing);
        command
            .envs(gateway_bin::checked_env(env.iter().copied()))
            .env("MCP_GATEWAY_CONFIG_DIR", self.dir.path())
            .args(["--log-level", "off", "--config"])
            .arg(&self.config)
            .args(args);
        command
    }

    /// Write `text` as `name` in the home; its path.
    pub fn write(&self, name: &str, text: &str) -> String {
        let path = self.dir.path().join(name);
        std::fs::write(&path, text).expect("write file");
        path.to_string_lossy().into_owned()
    }

    /// Make the saved profile unreadable: overwrite its `default.json`.
    pub fn corrupt_profile(&self) {
        fn walk(dir: &std::path::Path, hits: &mut Vec<PathBuf>) {
            for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    walk(&path, hits);
                } else if path.file_name().is_some_and(|n| n == "default.json") {
                    hits.push(path);
                }
            }
        }
        let mut hits = Vec::new();
        walk(&self.dir.path().join(".config"), &mut hits);
        assert_eq!(hits.len(), 1, "one saved profile file: {hits:?}");
        std::fs::write(&hits[0], "{ not json").expect("corrupt profile");
    }

    /// [`Home::run`] with one environment variable holding raw bytes.
    #[cfg(unix)]
    pub fn run_raw_env(&self, args: &[&str], name: &str, value: &[u8]) -> Out {
        use std::os::unix::ffi::OsStrExt as _;
        let mut command = self.command(args, &[]);
        command.env(name, std::ffi::OsStr::from_bytes(value));
        let out = command
            .stdin(Stdio::null())
            .output()
            .expect("run mcp-gateway");
        Out::of(&out)
    }

    /// Run `args` with `env` and no terminal on standard input.
    pub fn run(&self, args: &[&str], env: &[(&str, &str)]) -> Out {
        let out = self
            .command(args, env)
            .stdin(Stdio::null())
            .output()
            .expect("run mcp-gateway");
        Out::of(&out)
    }
}

/// A gateway whose preview describe step answers as a gateway does (a
/// confirmation and a description), and everything else signed-in.
pub fn previewing() -> Gw {
    Gw::start(|r| {
        if r.path.starts_with("/ui/api/previews") {
            Reply::Json(r#"{"confirm":"c1","preview":"would run tavily"}"#.to_owned())
        } else {
            Reply::Json(SIGNED_IN.to_owned())
        }
    })
}

/// Whether `seen` is a valid preview: two POSTs to the preview endpoint, the
/// second body the first plus the `confirm` the describe step returned.
pub fn preview_sequence(seen: &[Seen]) -> Result<(), String> {
    if seen.len() != 2 {
        return Err(format!("{} requests, wanted 2", seen.len()));
    }
    for r in seen {
        if r.method != "POST" || r.path.split('?').next() != Some("/ui/api/previews") {
            return Err(format!("not a preview POST: {} {}", r.method, r.path));
        }
    }
    let parse = |r: &Seen| serde_json::from_str::<serde_json::Value>(&r.body);
    let first = parse(&seen[0]).map_err(|e| format!("first body: {e}"))?;
    let second = parse(&seen[1]).map_err(|e| format!("second body: {e}"))?;
    // The describe step names the backend and carries no confirmation yet.
    if first["name"] != "tavily" || first.get("confirm").is_some() {
        return Err(format!(
            "the describe body is not tavily without confirm: {first}"
        ));
    }
    let mut want = first.clone();
    want["confirm"] = serde_json::Value::from("c1");
    if second == want {
        Ok(())
    } else {
        Err(format!("second body {second} is not {first} plus confirm"))
    }
}

/// Whether `seen` holds a `method` request for exactly `path` (query ignored).
pub fn sent(seen: &[Seen], method: &str, path: &str) -> bool {
    seen.iter()
        .any(|r| r.method == method && r.path.split('?').next() == Some(path))
}

/// Whether `seen` holds a request (of `method`, or of any when it is empty)
/// whose path starts with `path`.
pub fn reached(seen: &[Seen], method: &str, path: &str) -> bool {
    seen.iter()
        .any(|r| (method.is_empty() || r.method == method) && r.path.starts_with(path))
}

/// Whether one stderr line is a JSON object holding every one of `words`.
pub fn json_diagnostic_names(stderr: &str, words: &[&str]) -> bool {
    stderr
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(serde_json::Value::is_object)
        .any(|value| {
            let text = value.to_string();
            words.iter().all(|word| text.contains(word))
        })
}

/// The bearer a saved login sends.
pub fn bearer() -> String {
    format!("Bearer {KEY}")
}
