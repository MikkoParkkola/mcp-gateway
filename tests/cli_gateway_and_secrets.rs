// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Where the remote commands send their request, and what `cap import
//! --auth-key` accepts. The destination resolves in a fixed order: the
//! `--gateway` flag, then `MCP_GATEWAY_URL`, then the default (the `--config`
//! file's server address). Each order row runs the real binary against
//! listeners that count connections, so a request reaching the wrong place is
//! seen, not inferred.

#[path = "common/gateway_bin.rs"]
mod gateway_bin;

use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::JoinHandle;

/// A loopback listener that only counts the connections it accepts; each is
/// dropped at once, so the client fails fast after reaching it.
struct Counting {
    url: String,
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Counting {
    fn start() -> Self {
        let socket = TcpListener::bind("127.0.0.1:0").expect("bind a loopback port");
        let addr = socket.local_addr().expect("local address");
        let hits = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let (counter, stopping) = (Arc::clone(&hits), Arc::clone(&stop));
        let thread = std::thread::spawn(move || {
            while let Ok((conn, _)) = socket.accept() {
                if stopping.load(Ordering::SeqCst) {
                    break;
                }
                counter.fetch_add(1, Ordering::SeqCst);
                drop(conn);
            }
        });
        Self {
            url: format!("http://{addr}"),
            addr,
            hits,
            stop,
            thread: Some(thread),
        }
    }

    fn port(&self) -> u16 {
        self.addr.port()
    }

    /// Stops the listener and returns how many connections it took.
    fn finish(mut self) -> usize {
        self.stop.store(true, Ordering::SeqCst);
        let _wake = TcpStream::connect(self.addr);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        self.hits.load(Ordering::SeqCst)
    }
}

/// A gateway config whose server address is `port` on loopback.
fn config_pointing_at(dir: &Path, port: u16) -> PathBuf {
    let path = dir.join("gateway.yaml");
    let yaml = format!("server:\n  host: 127.0.0.1\n  port: {port}\n");
    mcp_gateway::gateway::test_helpers::write_owner_only(&path, yaml).expect("write the config");
    path
}

/// Runs one command through the shared runner, with a placeholder token and,
/// when given, `MCP_GATEWAY_URL`.
fn invoke(args: &[&str], gateway_env: Option<&str>, stdin: &str) -> Output {
    let mut env = vec![("MCP_GATEWAY_TOKEN", "placeholder")];
    env.extend(gateway_env.map(|url| ("MCP_GATEWAY_URL", url)));
    let input = (!stdin.is_empty()).then_some(stdin.as_bytes());
    gateway_bin::run_cli(args, &env, input)
}

/// All five commands that reach a gateway, each with what it reads from
/// stdin (only the email lookup reads anything).
const ALL: &[(&[&str], &str)] = &[
    (&["stats"], ""),
    (&["dashboard-link"], ""),
    (&["api", "GET", "/ui/api/status"], ""),
    (&["events", "dead-letters", "list"], ""),
    (
        &["audit", "lookup-email", "--email-stdin"],
        "someone@example.test\n",
    ),
];

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn the_flag_beats_the_environment() {
    for (command, stdin) in ALL {
        let (flag, env) = (Counting::start(), Counting::start());
        let mut args = command.to_vec();
        args.extend(["--gateway", flag.url.as_str()]);
        let out = invoke(&args, Some(env.url.as_str()), stdin);
        let (flag_hits, env_hits) = (flag.finish(), env.finish());
        assert!(
            flag_hits >= 1,
            "{command:?}: the flag's listener saw nothing: {}",
            stderr(&out)
        );
        assert_eq!(
            env_hits, 0,
            "{command:?}: MCP_GATEWAY_URL won over the flag"
        );
    }
}

#[test]
fn the_environment_beats_the_default() {
    for (command, stdin) in ALL {
        let (env, default) = (Counting::start(), Counting::start());
        let dir = tempfile::tempdir().expect("config dir");
        let config = config_pointing_at(dir.path(), default.port());
        let mut args = command.to_vec();
        args.extend(["--config", config.to_str().expect("utf-8 path")]);
        let out = invoke(&args, Some(env.url.as_str()), stdin);
        let (env_hits, default_hits) = (env.finish(), default.finish());
        assert!(
            env_hits >= 1,
            "{command:?}: the variable's listener saw nothing: {}",
            stderr(&out)
        );
        assert_eq!(
            default_hits, 0,
            "{command:?}: the config's address won over the variable"
        );
    }
}

/// Green at the tip on purpose: it guards the default against the rename,
/// and it proves the config fixture is read (else the rows above would be
/// failing for a broken fixture, not for the rule).
#[test]
fn without_flag_or_variable_the_config_address_is_used() {
    for (command, stdin) in ALL {
        let default = Counting::start();
        let dir = tempfile::tempdir().expect("config dir");
        let config = config_pointing_at(dir.path(), default.port());
        let mut args = command.to_vec();
        args.extend(["--config", config.to_str().expect("utf-8 path")]);
        let out = invoke(&args, None, stdin);
        assert!(
            default.finish() >= 1,
            "{command:?}: the config's address saw nothing: {}",
            stderr(&out)
        );
    }
}

/// One operation, enough for the importer to write a capability.
const SPEC: &str = "openapi: 3.0.0\nservers:\n  - url: https://api.example.com\ninfo:\n  title: probe\n  version: \"1\"\npaths:\n  /ping:\n    get:\n      operationId: ping\n      responses:\n        \"200\":\n          description: ok\n";

/// Imports `SPEC` with `auth_key`; returns the run and the text of every file
/// it wrote.
fn import_with_auth_key(auth_key: &str) -> (Output, Vec<String>) {
    let work = tempfile::tempdir().expect("work dir");
    let spec = work.path().join("spec.yaml");
    std::fs::write(&spec, SPEC).expect("write spec");
    let caps = work.path().join("caps");
    let spec_arg = spec.to_str().expect("utf-8 path");
    let caps_arg = caps.to_str().expect("utf-8 path");
    let out = invoke(
        &[
            "cap",
            "import",
            spec_arg,
            "--output",
            caps_arg,
            "--auth-key",
            auth_key,
        ],
        None,
        "",
    );
    let mut written = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&caps) {
        for entry in entries.flatten() {
            if let Ok(text) = std::fs::read_to_string(entry.path()) {
                written.push(text);
            }
        }
    }
    (out, written)
}

#[test]
fn auth_key_takes_each_reference_form() {
    // The six forms the credential resolver reads, the last two included.
    for reference in [
        "env:API_TOKEN",
        "keychain:probe",
        "oauth:github",
        "file:/run/probe.key",
        "{env.API_TOKEN}",
        "API_TOKEN",
    ] {
        let (out, written) = import_with_auth_key(reference);
        assert_eq!(out.status.code(), Some(0), "{reference}: {}", stderr(&out));
        assert!(
            written.iter().any(|text| text.contains(reference)),
            "{reference} is not in what was written: {written:?}"
        );
    }
}

#[test]
fn auth_key_refuses_a_value_that_is_not_a_reference() {
    // A plain value, an unrecognised scheme, a recognised scheme that is not
    // at the start, and nothing at all.
    for value in [
        "plain-text-not-a-reference",
        "vault:probe",
        "x-env:NAME",
        "",
    ] {
        let (out, written) = import_with_auth_key(value);
        assert_eq!(out.status.code(), Some(2), "{value:?} was accepted");
        let said = stderr(&out);
        assert!(
            said.contains(AUTH_KEY_REFUSAL),
            "not the one refusal sentence: {said}"
        );
        // The value, and the 20-character prefix a format error would quote.
        let prefix: String = value.chars().take(20).collect();
        for (stream, text) in [("stderr", &said), ("stdout", &stdout(&out))] {
            for shown in [value, prefix.as_str()] {
                assert!(
                    shown.is_empty() || !text.contains(shown),
                    "the refusal repeats {shown:?} on {stream}: {text}"
                );
            }
        }
        assert!(
            written.is_empty(),
            "{value:?}: files were written: {written:?}"
        );
    }
}

/// What --auth-key says when given anything but a reference: every form the
/// resolver reads, and never the value.
const AUTH_KEY_REFUSAL: &str = "--auth-key takes a credential reference: env:NAME, keychain:NAME, \
oauth:PROVIDER, file:PATH, {env.NAME} or a variable NAME";

/// When no destination is given and the config cannot be read, the remedy
/// names the one destination flag, not the old spelling.
#[test]
fn the_config_refusal_names_the_destination_flag() {
    let dir = tempfile::tempdir().expect("config dir");
    let broken = dir.path().join("gateway.yaml");
    mcp_gateway::gateway::test_helpers::write_owner_only(&broken, "server: [not, valid\n")
        .expect("write the config");
    let broken = broken.to_str().expect("utf-8 path");
    let out = invoke(&["dashboard-link", "--config", broken], None, "");
    let said = stderr(&out);
    assert_eq!(out.status.code(), Some(2), "{said}");
    assert!(
        said.contains("--gateway"),
        "the remedy does not name --gateway: {said}"
    );
    assert!(
        !said.contains("--url"),
        "the remedy still names --url: {said}"
    );
}

/// The usual way to meet the local cap commands' refusal is the variable, not
/// a typed flag: with it set, `cap list` and `cap validate` refuse before any
/// read or request, and say how to run them locally.
#[test]
fn the_local_cap_commands_refuse_the_environment_gateway() {
    let work = tempfile::tempdir().expect("work dir");
    let spec = work.path().join("probe.yaml");
    std::fs::write(&spec, "name: probe\ndescription: d\n").expect("write a capability");
    let (dir, spec) = (
        work.path().to_str().expect("utf-8 path"),
        spec.to_str().expect("utf-8 path"),
    );
    for args in [["cap", "list", dir], ["cap", "validate", spec]] {
        let gateway = Counting::start();
        let out = invoke(&args, Some(gateway.url.as_str()), "");
        let hits = gateway.finish();
        let said = stderr(&out);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {said}");
        assert!(
            said.contains("--local") && said.contains("MCP_GATEWAY_URL"),
            "{args:?}: the refusal does not say why or how to run locally: {said}"
        );
        assert!(
            stdout(&out).is_empty(),
            "{args:?}: it read local files: {}",
            stdout(&out)
        );
        assert_eq!(hits, 0, "{args:?}: a request reached the gateway");
    }
}

/// An empty `MCP_GATEWAY_URL` counts as set, as it does for `cap import`'s
/// `--gateway` (clap keeps an empty environment value): the local cap commands
/// refuse it too, one rule for every command.
#[test]
fn the_local_cap_commands_refuse_an_empty_environment_gateway() {
    let work = tempfile::tempdir().expect("work dir");
    let dir = work.path().to_str().expect("utf-8 path");
    let out = invoke(&["cap", "list", dir], Some(""), "");
    let said = stderr(&out);
    assert_eq!(out.status.code(), Some(2), "{said}");
    assert!(said.contains("--local"), "{said}");
}

/// With `--local` the same commands run on local files, variable set or not.
#[test]
fn the_local_cap_commands_run_with_local_despite_the_variable() {
    let work = tempfile::tempdir().expect("work dir");
    let dir = work.path().to_str().expect("utf-8 path");
    let gateway = Counting::start();
    let out = invoke(
        &["cap", "list", dir, "--local"],
        Some(gateway.url.as_str()),
        "",
    );
    assert_eq!(gateway.finish(), 0, "a request reached the gateway");
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
}

/// Imports a document with one GET for each of `operations` (its name and its
/// `security`); returns the exit code, what was said, the folder, and the files.
fn import_signed(
    schemes: &serde_json::Value,
    operations: &[(&str, Option<serde_json::Value>)],
    auth_key: Option<&str>,
) -> (Option<i32>, String, String, Vec<String>) {
    let mut paths = serde_json::Map::new();
    for (name, security) in operations {
        let mut operation = serde_json::json!({ "operationId": name, "responses": {} });
        if let Some(security) = security {
            operation["security"] = security.clone();
        }
        paths.insert(format!("/{name}"), serde_json::json!({ "get": operation }));
    }
    let document = serde_json::json!({
        "openapi": "3.0.0",
        "info": { "title": "probe", "version": "1" },
        "servers": [{ "url": "https://api.example.com" }],
        "components": { "securitySchemes": schemes },
        "paths": paths,
    });
    let work = tempfile::tempdir().expect("work dir");
    let spec = work.path().join("spec.json");
    std::fs::write(&spec, document.to_string()).expect("write spec");
    let caps = work.path().join("caps");
    let caps_arg = caps.to_str().expect("utf-8 path").to_string();
    let mut args = vec!["cap", "import", spec.to_str().expect("utf-8 path")];
    args.extend(["--output", &caps_arg]);
    if let Some(key) = auth_key {
        args.extend(["--auth-key", key]);
    }
    let out = invoke(&args, None, "");
    let files = operations
        .iter()
        .filter_map(|(name, _)| std::fs::read_to_string(caps.join(format!("{name}.yaml"))).ok())
        .collect();
    let said = format!("{}{}", stdout(&out), stderr(&out));
    (out.status.code(), said, caps_arg, files)
}

fn key_in_header() -> serde_json::Value {
    serde_json::json!({ "type": "apiKey", "in": "header", "name": "X-Key" })
}

/// The file is there and was read, so a guess about it would send the user the
/// wrong way.
#[test]
fn an_import_with_a_known_fault_does_not_ask_whether_the_file_exists() {
    let work = tempfile::tempdir().expect("work dir");
    let spec = work.path().join("spec.json");
    let caps = work.path().join("caps");
    let run = |text: &str| {
        std::fs::write(&spec, text).expect("write spec");
        let spec = spec.to_str().expect("utf-8 path");
        let caps = caps.to_str().expect("utf-8 path");
        let out = invoke(&["cap", "import", spec, "--output", caps], None, "");
        assert_ne!(out.status.code(), Some(0));
        stderr(&out)
    };
    let known = serde_json::json!({
        "openapi": "3.0.0",
        "info": { "title": "probe", "version": "1" },
        "servers": [{ "url": "/api/v1" }],
        "paths": { "/a": { "get": { "operationId": "a" } } },
    });
    let said = run(&known.to_string());
    assert!(said.contains("write the whole address"), "{said}");
    assert!(!said.contains("Check that"), "{said}");

    let said = run("[");
    assert!(said.contains("is an OpenAPI document"), "{said}");
}

/// The document names a sign-in and never says where it is used: the tools get
/// it, and one line says why a call without the key will not work.
#[test]
fn an_import_says_once_that_the_use_of_a_sign_in_is_not_stated() {
    let schemes = serde_json::json!({ "auth": key_in_header() });
    let (code, said, _, files) =
        import_signed(&schemes, &[("a", None), ("b", None), ("c", None)], None);
    assert_eq!(code, Some(0), "{said}");
    assert_eq!(files.len(), 3);
    assert_eq!(said.matches("never says").count(), 1, "{said}");
    assert!(said.contains("API_EXAMPLE_COM__AUTH_TOKEN"), "{said}");
}

/// The document never says that a call needs it, so the tools are written
/// without a key, and the one warning names the sign-in.
#[test]
fn an_import_names_a_sign_in_it_cannot_do_and_keeps_the_tools() {
    let schemes = serde_json::json!({ "odd": { "type": "http", "scheme": "digest" } });
    let (code, said, _, files) = import_signed(&schemes, &[("a", None), ("b", None)], None);
    assert_eq!(code, Some(0), "{said}");
    assert_eq!(files.len(), 2, "{said}");
    assert!(
        files.iter().all(|text| !text.contains("  key:")),
        "{files:?}"
    );
    let lines: Vec<_> = said
        .lines()
        .filter(|line| line.contains("never says"))
        .collect();
    assert_eq!(lines.len(), 1, "{said}");
    assert!(
        lines[0].contains("odd") && lines[0].contains("not supported"),
        "{lines:?}"
    );

    let operations = [("a", None), ("b", None)];
    let (_, said, _, files) = import_signed(&schemes, &operations, Some("env:MY_KEY"));
    assert!(said.contains("2 tools stay without a key"), "{said}");
    assert!(
        files.iter().all(|text| !text.contains("MY_KEY")),
        "{files:?}"
    );
}

/// An optional sign-in is left out, and the way to add it must work for a
/// second import too: an import never replaces a file.
#[test]
fn an_import_says_how_to_add_an_optional_sign_in() {
    let schemes = serde_json::json!({ "auth": key_in_header() });
    let needed = serde_json::json!([{ "auth": [] }]);
    let optional = serde_json::json!([{ "auth": [] }, {}]);
    let operations = [
        ("alpha", Some(optional.clone())),
        ("beta", Some(needed)),
        ("gamma", Some(optional)),
    ];
    let (code, said, folder, files) = import_signed(&schemes, &operations, None);
    assert_eq!(code, Some(0), "{said}");
    assert!(
        said.contains("2 tools can be used with or without a sign-in"),
        "{said}"
    );
    let advice = said
        .lines()
        .find(|line| line.contains("with or without"))
        .expect("the line");
    for part in [
        "alpha",
        "gamma",
        folder.as_str(),
        "never replaces",
        "--auth-key env:",
    ] {
        assert!(advice.contains(part), "{part} is not in: {advice}");
    }
    assert!(!advice.contains("beta"), "{advice}");
    assert!(!files[0].contains("  key:"), "{}", files[0]);

    let (code, said, _, files) = import_signed(&schemes, &operations, Some("env:MY_KEY"));
    assert_eq!(code, Some(0), "{said}");
    assert!(!said.contains("with or without"), "{said}");
    assert!(
        files.iter().all(|text| text.contains("env:MY_KEY")),
        "{files:?}"
    );
}

/// Where the document offers several ways, the import says which one it took.
/// The name is the document's text, so it cannot steer the terminal.
#[test]
fn an_import_names_the_sign_in_it_chose() {
    let schemes = serde_json::json!({
        "ke\u{1b}y": key_in_header(),
        "plain": { "type": "http", "scheme": "basic" },
    });
    let ways = serde_json::json!([{ "plain": [] }, { "ke\u{1b}y": [] }]);
    let (code, said, _, _) = import_signed(&schemes, &[("a", Some(ways))], None);
    assert_eq!(code, Some(0), "{said}");
    assert!(said.contains(r#"Sign-in: "ke\u{1b}y""#), "{said}");
    // Not any escape: the log lines have colours of their own.
    assert!(!said.contains("ke\u{1b}y"), "{said:?}");

    let one = serde_json::json!([{ "plain": [] }]);
    let (code, said, _, _) = import_signed(&schemes, &[("a", Some(one))], None);
    assert_eq!(code, Some(0), "{said}");
    assert!(said.contains(r#"Sign-in: "plain"; set "#), "{said}");
    assert!(!said.contains("offers several"), "{said}");
}

/// A given key stays out of a tool the document wants without one, and the
/// import says how many those are. A tool that needs two keys together keeps
/// its own two names, and the import says which.
#[test]
fn an_import_with_a_given_key_counts_the_tools_that_stay_without_it() {
    let schemes = serde_json::json!({
        "auth": key_in_header(),
        "other": { "type": "apiKey", "in": "query", "name": "key" },
    });
    let needed = serde_json::json!([{ "auth": [] }]);
    let together = serde_json::json!([{ "auth": [], "other": [] }]);
    let operations = [
        ("alpha", Some(needed)),
        ("beta", Some(serde_json::json!([]))),
        ("gamma", Some(serde_json::json!([]))),
        ("delta", Some(together)),
    ];
    let (code, said, _, files) = import_signed(&schemes, &operations, Some("env:MY_KEY"));
    assert_eq!(code, Some(0), "{said}");
    assert!(files[0].contains("env:MY_KEY"), "{}", files[0]);
    assert!(!files[1].contains("env:MY_KEY"), "{}", files[1]);
    let line = said
        .lines()
        .find(|line| line.contains("2 tools stay without a key"))
        .unwrap_or_else(|| panic!("no such line: {said}"));
    assert!(line.contains("beta") && line.contains("gamma"), "{line}");
    assert!(!files[3].contains("env:MY_KEY"), "{}", files[3]);
    let line = said
        .lines()
        .find(|line| line.contains("needs several keys"))
        .unwrap_or_else(|| panic!("no such line: {said}"));
    for part in [
        "delta",
        "API_EXAMPLE_COM__AUTH_TOKEN",
        "API_EXAMPLE_COM__OTHER_TOKEN",
    ] {
        assert!(line.contains(part), "{part} is not in: {line}");
    }

    let (_, said, _, _) = import_signed(&schemes, &operations, None);
    assert!(!said.contains("stay without a key"), "{said}");
    assert!(!said.contains("needs several keys"), "{said}");
}
