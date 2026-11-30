// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What the remote-config rows share: a home folder that is also the working
//! directory (so `./gateway.yaml` is its file), seeded or empty; the runner,
//! which always sends a placeholder token; the refusal sentences the rows hold
//! the CLI to; and the checks every row makes on what reached the stand-in.
#![allow(dead_code, reason = "each test crate uses part of this helper")]

use std::path::{Path, PathBuf};
use std::process::Output;

use crate::gateway_bin;
use crate::stand_in::{Request, Seen};

/// A config with one local backend.
pub const SEED: &str = "backends:\n  b1:\n    command: probe-server\n";
/// A config that does not parse, so any read of it shows as a parse error.
pub const SEED_BAD: &str = "backends:\n  b1:\n    command: \"unterminated\n";

// The refusals this slice adds, each by its distinctive part (the cause or
// the remedy): enough that a changed or missing refusal fails the row. None
// can come from clap.
pub const FORCE_REMOTE: &str = "--force and --keep-as-text only shape a local write";
pub const PAIR_REMOTE: &str = "use --command or --url, not both";
pub const CONFIG_REMOTE: &str = "takes no local --config or MCP_GATEWAY_CONFIG";
pub const READ_LOCAL: &str = "add --local, or run mcp-gateway api GET /ui/api/config";
pub const LOCAL_GATEWAY: &str = "--local and --gateway cannot be used together";
pub const STDIN_TWICE: &str = "--env-file and --allowed-tools-file can read standard input";
pub const NOTHING_TO_CHANGE: &str = "give at least one field to update";
// What api already says about a destination it cannot use (shared validation).
pub const PATH_DESTINATION: &str = "Gateway URL must have no path, query or fragment.";
pub const BAD_DESTINATION: &str = "Gateway URL must use HTTPS or loopback HTTP.";
// The credential detector's phrase, shared with local add and the UI.
pub const CREDENTIAL_IN_ARGV: &str = "would write a credential into gateway.yaml as text";

/// Where a row's destination comes from.
#[derive(Clone, Copy, Debug)]
pub enum Dest {
    /// `--gateway URL` on the command line.
    Flag,
    /// Only `MCP_GATEWAY_URL`.
    Variable,
}

pub const DESTS: [Dest; 2] = [Dest::Flag, Dest::Variable];

pub struct Home {
    dir: tempfile::TempDir,
    seed: Option<String>,
}

impl Home {
    /// A home whose `gateway.yaml` holds `seed`.
    pub fn seeded(seed: &str) -> Self {
        let dir = tempfile::tempdir().expect("a home folder");
        // Owner-only, as the gateway refuses to load a config others can read.
        mcp_gateway::gateway::test_helpers::write_owner_only(
            &dir.path().join("gateway.yaml"),
            seed.to_owned(),
        )
        .expect("seed the config");
        Self {
            dir,
            seed: Some(seed.to_owned()),
        }
    }

    /// A home with no file in it.
    pub fn empty() -> Self {
        Self {
            dir: tempfile::tempdir().expect("a home folder"),
            seed: None,
        }
    }

    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    /// The local commands' default file in this home.
    pub fn config(&self) -> PathBuf {
        self.dir.path().join("gateway.yaml")
    }

    pub fn config_text(&self) -> String {
        std::fs::read_to_string(self.config()).unwrap_or_default()
    }

    /// Runs the CLI here with the placeholder token, `API_TOKEN=tok-1` for the
    /// `-e API_TOKEN` rows, and `env` on top.
    pub fn run(&self, args: &[&str], env: &[(&str, &str)], stdin: Option<&[u8]>) -> Output {
        let mut all = vec![("MCP_GATEWAY_TOKEN", "placeholder"), ("API_TOKEN", "tok-1")];
        all.extend_from_slice(env);
        gateway_bin::run_cli_in(self.path(), args, &all, stdin)
    }

    /// Runs `args` with the destination `url` given the `dest` way.
    pub fn remote(&self, args: &[&str], dest: Dest, url: &str, stdin: Option<&[u8]>) -> Output {
        match dest {
            Dest::Flag => {
                let mut with = args.to_vec();
                with.extend(["--gateway", url]);
                self.run(&with, &[], stdin)
            }
            Dest::Variable => self.run(args, &[("MCP_GATEWAY_URL", url)], stdin),
        }
    }

    /// The home holds its seeded file with its seeded bytes and nothing else:
    /// no backup, cache, lock or temp file.
    pub fn assert_untouched(&self, why: &str) {
        let names: Vec<String> = std::fs::read_dir(self.path())
            .expect("list the home")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        match &self.seed {
            Some(seed) => {
                assert_eq!(
                    names,
                    ["gateway.yaml"],
                    "{why}: the home gained or lost a file"
                );
                assert_eq!(
                    &self.config_text(),
                    seed,
                    "{why}: the seeded config changed"
                );
            }
            None => assert!(names.is_empty(), "{why}: the empty home gained {names:?}"),
        }
    }
}

pub fn code(out: &Output) -> Option<i32> {
    out.status.code()
}

pub fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

pub fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Whether stdout is the JSON value `expected`: api prints JSON in its own
/// layout, so the value is compared, not the text.
pub fn stdout_is_json(out: &Output, expected: &str) -> bool {
    let want: serde_json::Value = serde_json::from_str(expected).expect("the expected JSON");
    serde_json::from_slice::<serde_json::Value>(&out.stdout).is_ok_and(|got| got == want)
}

/// Exactly one request arrived, with this method and target, carrying the
/// placeholder token; it is returned for the body check.
pub fn one_request<'a>(seen: &'a Seen, method: &str, target: &str, why: &str) -> &'a Request {
    assert_eq!(
        seen.requests.len(),
        1,
        "{why}: requests {:?}",
        seen.requests
    );
    let request = &seen.requests[0];
    assert_eq!(
        (request.method.as_str(), request.target.as_str()),
        (method, target),
        "{why}"
    );
    assert_eq!(
        request.header("authorization"),
        Some("Bearer placeholder"),
        "{why}: the token"
    );
    request
}

/// The request's body, as JSON, equals `expected` exactly.
pub fn body_is(request: &Request, expected: &str, why: &str) {
    let got: serde_json::Value = serde_json::from_slice(&request.body)
        .unwrap_or_else(|e| panic!("{why}: the body is not JSON ({e}): {}", request.body_text()));
    let want: serde_json::Value = serde_json::from_str(expected).expect("the expected body");
    assert_eq!(got, want, "{why}: the body");
}

/// Nothing reached the stand-in, not even a connection.
pub fn nothing_sent(seen: &Seen, why: &str) {
    assert_eq!(
        seen.connections, 0,
        "{why}: connections {:?}",
        seen.requests
    );
}
