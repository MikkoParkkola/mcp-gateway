// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `--dry-run`'s promise kept at the edges, through the real binary: no flag combination writes, no source URL or
//! stored value is printed, nothing is created, the secret store is never opened, and the preview reports what the
//! real run would do (docs/design/dry-run-flags.md).
#![cfg(all(feature = "webui", feature = "config-export"))]

#[path = "common/dry_run.rs"]
mod dry_run;
#[path = "common/gateway_bin.rs"]
mod gateway_bin;

use dry_run::{
    CANARY, STORE_OPENED, assert_no_canary, assert_refused_alike, assert_shared_format,
    assert_store_unopened, config, cursor_clients, run, snapshot, text, write_owner_only,
};

/// `add` and `remove` with a gateway destination and `--dry-run`: a usage error before anything is sent, since the
/// gateway cannot preview and sending would make the change. The destination is a closed local port, so a request
/// would fail with a network exit, not 2.
#[test]
fn dry_run_with_a_gateway_destination_is_refused_unsent() {
    let home = tempfile::tempdir().expect("home");
    let home = home.path();
    let path = config(home, "backends:\n  srv:\n    command: echo srv\n");
    let path = path.to_str().expect("utf-8").to_owned();
    let gateway = "http://127.0.0.1:9";
    for args in [
        vec![
            "-c",
            path.as_str(),
            "add",
            "zq-new",
            "--command",
            "node server.js",
        ],
        vec!["-c", path.as_str(), "remove", "srv", "--yes"],
    ] {
        let mut args = args;
        args.extend(["--dry-run", "--gateway", gateway]);
        let before = snapshot(home);
        let out = run(home, &args, None);
        assert_eq!(
            out.status.code(),
            Some(2),
            "{args:?}: {}",
            text(&out.stderr)
        );
        assert!(
            text(&out.stderr).contains("takes no --dry-run"),
            "{args:?}: {}",
            text(&out.stderr)
        );
        assert_eq!(snapshot(home), before, "{args:?}: nothing written");
        // `--gateway X --local --dry-run`: the local preview, exit 0, nothing written.
        args.push("--local");
        let local = run(home, &args, None);
        assert!(local.status.success(), "{args:?}: {}", text(&local.stderr));
        assert_shared_format(&text(&local.stdout));
        assert_eq!(snapshot(home), before, "{args:?}: nothing written");
    }
    // The same destination from the environment: the same refusal, nothing sent.
    for base in [
        vec![
            "-c",
            path.as_str(),
            "add",
            "zq-new",
            "--command",
            "node server.js",
        ],
        vec!["-c", path.as_str(), "remove", "srv", "--yes"],
    ] {
        let mut args = base.clone();
        args.push("--dry-run");
        let before = snapshot(home);
        let out = dry_run::run_env(home, &args, &[("MCP_GATEWAY_URL", gateway)]);
        assert_eq!(
            out.status.code(),
            Some(2),
            "{args:?}: {}",
            text(&out.stderr)
        );
        assert!(
            text(&out.stderr).contains("takes no --dry-run"),
            "{args:?}: {}",
            text(&out.stderr)
        );
        assert_eq!(snapshot(home), before, "{args:?}: nothing written");
        // The refusal's own advice: --local previews the local config, exits 0 and writes nothing.
        args.push("--local");
        let local = dry_run::run_env(home, &args, &[("MCP_GATEWAY_URL", gateway)]);
        assert!(local.status.success(), "{args:?}: {}", text(&local.stderr));
        assert_shared_format(&text(&local.stdout));
        assert_eq!(snapshot(home), before, "{args:?}: nothing written");
    }
}

/// `setup export --dry-run --rollback` is a usage error, and the client config keeps its bytes: a dry run never
/// restores a backup.
#[test]
fn export_dry_run_refuses_rollback() {
    let home = tempfile::tempdir().expect("home");
    let home = home.path();
    let path = config(home, "");
    cursor_clients(home, &serde_json::json!({"current": {"command": "npx"}}));
    let backup = home.join(".cursor/mcp.json.mcp-gateway.bak.1");
    write_owner_only(&backup, r#"{"mcpServers":{"old":{"command":"npx"}}}"#);
    let before = snapshot(home);
    let out = run(
        home,
        &[
            "setup",
            "export",
            "--dry-run",
            "--rollback",
            backup.to_str().expect("utf-8"),
            "--config",
            path.to_str().expect("utf-8"),
        ],
        None,
    );
    assert_eq!(out.status.code(), Some(2), "{}", text(&out.stderr));
    assert_eq!(snapshot(home), before, "the backup was restored");
}

/// `setup export --dry-run --watch` is a usage error: a watcher would write the client configs on the next change.
#[test]
fn export_dry_run_refuses_watch() {
    let home = tempfile::tempdir().expect("home");
    let home = home.path();
    let path = config(home, "");
    let before = snapshot(home);
    let out = run(
        home,
        &[
            "setup",
            "export",
            "--dry-run",
            "--watch",
            "--config",
            path.to_str().expect("utf-8"),
        ],
        None,
    );
    assert_eq!(out.status.code(), Some(2), "{}", text(&out.stderr));
    assert_eq!(snapshot(home), before);
}

/// `cap import-url --dry-run` prints nothing derived from the URL, on either stream, logs included: not its
/// credential (userinfo, a token query) and not a host name that is itself the token. Refused at the address check,
/// and for a name that does not resolve.
///
/// This holds for a run that fails. Once the document was read, the plan shows which server the tools would call,
/// so that whoever approves it sees where a key goes; user name and password stay hidden there too.
#[test]
fn import_url_dry_run_never_prints_url_credentials() {
    for url in [
        format!("http://zquser:{CANARY}@127.0.0.1/api?token={CANARY}"),
        format!("http://zquser:{CANARY}@zq-dry-run.invalid/api?token={CANARY}"),
        format!("http://{CANARY}.invalid/api"),
    ] {
        let home = tempfile::tempdir().expect("home");
        let home = home.path();
        let before = snapshot(home);
        let out = run(home, &["cap", "import-url", &url, "--dry-run"], None);
        assert!(!out.status.success(), "{url}: {}", text(&out.stdout));
        assert_no_canary(&out);
        assert_eq!(snapshot(home), before, "{url}: a dry run writes nothing");
    }
}

/// `upgrade --dry-run` leaves a data folder that does not exist absent.
#[test]
fn upgrade_dry_run_creates_no_data_dir() {
    let home = tempfile::tempdir().expect("home");
    let home = home.path();
    let data = home.join("zq-absent-data");
    let out = run(
        home,
        &[
            "upgrade",
            "--dry-run",
            "--data-dir",
            data.to_str().expect("utf-8"),
        ],
        None,
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(!data.exists(), "the dry run created {}", data.display());
}

/// `upgrade --dry-run` with a data folder that is a link to nothing is refused as the real run refuses it, not read
/// as a fresh install.
#[cfg(unix)]
#[test]
fn upgrade_dry_run_refuses_a_dangling_data_dir() {
    let home = tempfile::tempdir().expect("home");
    let home = home.path();
    let data = home.join("zq-dangling-data");
    std::os::unix::fs::symlink(home.join("zq-nowhere"), &data).expect("link");
    let data = data.to_str().expect("utf-8").to_owned();
    assert_refused_alike(home, &["upgrade", "--data-dir", &data]);
}

/// The same with the data folder below the dangling link: the real run cannot create it, so the dry run refuses too.
#[cfg(unix)]
#[test]
fn upgrade_dry_run_refuses_a_data_dir_below_a_dangling_link() {
    let home = tempfile::tempdir().expect("home");
    let home = home.path();
    let link = home.join("zq-dangling-data");
    std::os::unix::fs::symlink(home.join("zq-nowhere"), &link).expect("link");
    let data = link.join("sub");
    let data = data.to_str().expect("utf-8").to_owned();
    assert_refused_alike(home, &["upgrade", "--data-dir", &data]);
}

/// A first-run wizard whose output path climbs through a missing folder (`zq-scratch/../.cursor`): the preview counts
/// Cursor as the real run, which creates `.cursor`, does.
#[test]
fn wizard_first_run_dry_run_counts_a_folder_named_through_dot_dot() {
    let home = tempfile::tempdir().expect("home");
    let home = home.path();
    let target = home
        .join("zq-scratch")
        .join("..")
        .join(".cursor")
        .join("gateway.yaml");
    let target = target.to_str().expect("utf-8").to_owned();
    let args = [
        "setup",
        "wizard",
        "--yes",
        "--configure-client",
        "--dry-run",
        "--output",
        &target,
    ];
    let preview = run(home, &args, None);
    let stdout = text(&preview.stdout);
    assert!(
        preview.status.success(),
        "{stdout}\n{}",
        text(&preview.stderr)
    );
    assert!(
        stdout
            .lines()
            .any(|l| l.trim_start().starts_with("Cursor") && l.contains("Created")),
        "{stdout}"
    );
}

/// A first-run wizard beside a pending replace journal: `init` refuses it under the lock, so the dry run gives the
/// same refusal and exit code, and creates nothing.
#[test]
fn wizard_first_run_dry_run_refuses_a_pending_journal() {
    let home = tempfile::tempdir().expect("home");
    let home = home.path();
    cursor_clients(home, &serde_json::json!({"zq-first": {"command": "npx"}}));
    write_owner_only(&home.join(".gateway.yaml.replace-journal"), "{}\n");
    let target = home.join("gateway.yaml");
    let target = target.to_str().expect("utf-8").to_owned();
    let args = ["setup", "wizard", "--yes", "--output", &target];
    // The refusal by name; then, beside the real run, the same stderr and exit code.
    let mut dry = args.to_vec();
    dry.push("--dry-run");
    let preview = dry_run::run_logging(home, &dry, None, "off");
    assert!(!preview.status.success(), "{}", text(&preview.stdout));
    assert!(
        text(&preview.stderr).contains("has a write the gateway left pending"),
        "{}",
        text(&preview.stderr)
    );
    assert_refused_alike(home, &args);
}

/// A client config the export cannot merge (not JSON, or a server map that is not an object): the dry run reports
/// it FAILED and exits as the real run does, and the real run leaves no backup behind for a write it refused.
#[test]
fn export_dry_run_reports_an_unmergeable_client_config() {
    for body in ["{not json", r#"{"mcpServers": []}"#] {
        let home = tempfile::tempdir().expect("home");
        let home = home.path();
        let path = config(home, "");
        let path = path.to_str().expect("utf-8").to_owned();
        write_owner_only(&home.join(".cline/mcp_servers.json"), body);
        let args = ["setup", "export", "--target", "cline", "--config", &path];
        let before = snapshot(home);
        let mut dry = args.to_vec();
        dry.push("--dry-run");
        let preview = run(home, &dry, None);
        assert_eq!(snapshot(home), before, "{body}: a dry run writes nothing");
        assert!(
            text(&preview.stdout).contains("FAILED"),
            "{body}: {}",
            text(&preview.stdout)
        );
        let real = run(home, &args, None);
        assert!(
            !real.status.success(),
            "{body}: the fixture must be refused"
        );
        assert_eq!(preview.status.code(), real.status.code(), "{body}");
        assert_eq!(
            snapshot(home),
            before,
            "{body}: a refused merge leaves no backup"
        );
    }
}

/// A first-run wizard whose config goes into `.cursor`, which `init` creates: the preview counts Cursor as a client
/// it would export to, as the real run does once that folder exists.
#[test]
fn wizard_first_run_dry_run_counts_a_folder_init_creates() {
    let home = tempfile::tempdir().expect("home");
    let home = home.path();
    let target = home.join(".cursor").join("gateway.yaml");
    let target = target.to_str().expect("utf-8").to_owned();
    let args = [
        "setup",
        "wizard",
        "--yes",
        "--configure-client",
        "--output",
        &target,
    ];
    let mut dry = args.to_vec();
    dry.push("--dry-run");
    let preview = run(home, &dry, None);
    let stdout = text(&preview.stdout);
    assert!(
        preview.status.success(),
        "{stdout}\n{}",
        text(&preview.stderr)
    );
    assert!(
        !home.join(".cursor").exists(),
        "the dry run created .cursor"
    );
    assert!(
        stdout
            .lines()
            .any(|l| l.trim_start().starts_with("Cursor") && l.contains("Created")),
        "{stdout}"
    );
    let real = run(home, &args, None);
    assert!(real.status.success(), "{}", text(&real.stderr));
    assert!(home.join(".cursor/mcp.json").exists());
}

/// The same, with the output path spelled through a symlink (as macOS's `/tmp` is): the preview still names Cursor,
/// which the real run exports to.
#[cfg(unix)]
#[test]
fn wizard_first_run_dry_run_counts_a_folder_named_through_a_link() {
    let home = tempfile::tempdir().expect("home");
    let home = home.path();
    std::os::unix::fs::symlink(home, home.join("zq-link")).expect("link");
    let target = home.join("zq-link").join(".cursor").join("gateway.yaml");
    let target = target.to_str().expect("utf-8").to_owned();
    let args = [
        "setup",
        "wizard",
        "--yes",
        "--configure-client",
        "--output",
        &target,
    ];
    let mut dry = args.to_vec();
    dry.push("--dry-run");
    let preview = run(home, &dry, None);
    let stdout = text(&preview.stdout);
    assert!(
        preview.status.success(),
        "{stdout}\n{}",
        text(&preview.stderr)
    );
    assert!(
        stdout
            .lines()
            .any(|l| l.trim_start().starts_with("Cursor") && l.contains("Created")),
        "{stdout}"
    );
    let real = run(home, &args, None);
    assert!(real.status.success(), "{}", text(&real.stderr));
    assert!(home.join(".cursor/mcp.json").exists());
}

/// `cap discover --write-config --dry-run`: a candidate with nothing bound for the store is a plain add, a candidate
/// named like a configured backend says it replaces it, and the size caveat goes only with stored values.
#[test]
fn discover_dry_run_names_replacements_and_size_only_with_stored_values() {
    let home = tempfile::tempdir().expect("home");
    let home = home.path();
    let path = config(
        home,
        "backends:\n  zq-same:\n    command: echo old\n  zq-sec:\n    command: echo old\n",
    );
    cursor_clients(
        home,
        &serde_json::json!({
            "zq-plain": {"command": "npx"},
            "zq-same": {"command": "npx"},
            "zq-sec": {"command": "npx", "env": {"API_KEY": CANARY}},
        }),
    );
    let before = snapshot(home);
    let out = run(
        home,
        &[
            "cap",
            "discover",
            "--write-config",
            "--dry-run",
            "--config-path",
            path.to_str().expect("utf-8"),
        ],
        None,
    );
    let stdout = text(&out.stdout);
    assert!(out.status.success(), "{stdout}\n{}", text(&out.stderr));
    assert_eq!(snapshot(home), before, "a dry run writes nothing");
    assert!(stdout.contains("\n  add backend 'zq-plain'\n"), "{stdout}");
    assert!(
        stdout.contains("\n  replace backend 'zq-same'\n"),
        "{stdout}"
    );
    assert!(
        stdout.contains("\n  would replace 'zq-sec'; may be skipped when written: size\n"),
        "{stdout}"
    );
    for name in ["zq-plain", "zq-same"] {
        assert!(
            !stdout.contains(&format!("'{name}'; may be skipped")),
            "{stdout}"
        );
    }
    assert_no_canary(&out);
}

/// `skills generate --dry-run` opens with the shared header: its announcement belongs to the real run.
#[test]
fn skills_generate_dry_run_starts_with_the_header() {
    let home = tempfile::tempdir().expect("home");
    let home = home.path();
    let caps = home.join("caps");
    let sample = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("capabilities/knowledge/weather_current.yaml");
    write_owner_only(
        &caps.join("weather_current.yaml"),
        &std::fs::read_to_string(sample).expect("the sample capability"),
    );
    let out_dir = home.join("skills-out");
    let out = run(
        home,
        &[
            "skills",
            "generate",
            "--dry-run",
            "-C",
            caps.to_str().expect("utf-8"),
            "--out-dir",
            out_dir.to_str().expect("utf-8"),
        ],
        None,
    );
    let stdout = text(&out.stdout);
    assert!(out.status.success(), "{stdout}\n{}", text(&out.stderr));
    assert_shared_format(&stdout);
    assert!(!out_dir.exists());

    // With --install the preview names each link the install makes, and makes none.
    let before = snapshot(home);
    let install = run(
        home,
        &[
            "skills",
            "generate",
            "--dry-run",
            "--install",
            "-C",
            caps.to_str().expect("utf-8"),
            "--out-dir",
            out_dir.to_str().expect("utf-8"),
        ],
        None,
    );
    let stdout = text(&install.stdout);
    assert!(
        install.status.success(),
        "{stdout}\n{}",
        text(&install.stderr)
    );
    assert!(
        stdout
            .lines()
            .any(|l| l.trim_start().starts_with("linked: ")),
        "{stdout}"
    );
    assert_eq!(snapshot(home), before, "a dry run makes no link");
}

/// The store probe: a dry run that plans a stored value never opens the secret store, while the real run on the same
/// input does (the probe's positive control).
#[test]
fn dry_run_never_opens_the_secret_store() {
    let home = tempfile::tempdir().expect("home");
    let home = home.path();
    let path = config(home, "");
    let path = path.to_str().expect("utf-8").to_owned();
    let body = format!(r#"{{"API_KEY":"{CANARY}"}}"#);
    let args = [
        "-c",
        &path,
        "add",
        "srv",
        "--command",
        "node server.js",
        "--env-file",
        "-",
    ];
    let mut dry = args.to_vec();
    dry.push("--dry-run");
    let preview = run(home, &dry, Some(body.as_bytes()));
    assert!(preview.status.success(), "{}", text(&preview.stderr));
    assert_store_unopened(&preview);
    assert_no_canary(&preview);
    let real = run(home, &args, Some(body.as_bytes()));
    assert!(real.status.success(), "{}", text(&real.stderr));
    let logged = text(&real.stderr);
    assert!(
        STORE_OPENED.iter().any(|line| logged.contains(line)),
        "the probe's control: the real run logs the store it opens: {logged}"
    );
}
