// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! add, remove and list --available with a gateway destination send the
//! request the web UI sends, once, and write nothing on this machine; without
//! a destination they stay local. Every row runs the real binary against a
//! loopback stand-in that records what arrived.

#[path = "common/gateway_bin.rs"]
mod gateway_bin;
#[path = "common/remote_cli.rs"]
mod remote_cli;
#[path = "common/stand_in.rs"]
mod stand_in;

use remote_cli::{
    BAD_DESTINATION, CONFIG_REMOTE, CREDENTIAL_IN_ARGV, DESTS, Dest, FORCE_REMOTE, Home,
    LOCAL_GATEWAY, PAIR_REMOTE, PATH_DESTINATION, READ_LOCAL, SEED, SEED_BAD, body_is, code,
    nothing_sent, one_request, stderr, stdout,
};
use stand_in::StandIn;

/// The gateway's registry as the stand-in serves it: one entry the bundled
/// registry does not have.
const GATEWAY_REGISTRY: &str = r#"{"entries":[{"name":"only-on-gateway","description":"Known to the gateway only","command":"only-on-gateway-mcp","required_env":[],"optional_env":[],"transport":"stdio","category":"test","homepage":"https://example.test","login":"none","needs_login":false,"default_enabled":false,"reach_reason":null,"setup":null}],"total":1}"#;

/// One remote add with `--gateway`, answered 201; returns the body check's input.
fn add_once(args: &[&str], stdin: Option<&[u8]>, expected: &str, why: &str) {
    let home = Home::seeded(SEED);
    let stand = StandIn::answering(201, "{}");
    let out = home.remote(args, Dest::Flag, &stand.url(), stdin);
    let seen = stand.finish();
    body_is(
        one_request(&seen, "POST", "/ui/api/backends", why),
        expected,
        why,
    );
    assert_eq!(code(&out), Some(0), "{why}: {}", stderr(&out));
    home.assert_untouched(why);
}

#[test]
fn remote_add_sends_the_ui_request_once_and_writes_nothing() {
    add_once(
        &["add", "b1", "--command", "probe-server", "-e", "API_TOKEN"],
        None,
        r#"{"name":"b1","command":"probe-server","env":{"API_TOKEN":"tok-1"}}"#,
        "R1",
    );
}

#[test]
fn remote_add_sends_the_url_shape() {
    add_once(
        &[
            "add",
            "b1",
            "--url",
            "http://127.0.0.1:9",
            "--description",
            "d",
        ],
        None,
        r#"{"name":"b1","url":"http://127.0.0.1:9","description":"d"}"#,
        "R1b",
    );
}

#[test]
fn remote_add_takes_env_from_a_file() {
    add_once(
        &["add", "b1", "--command", "probe-server", "--env-file", "-"],
        Some(br#"{"API_TOKEN":"tok-2"}"#),
        r#"{"name":"b1","command":"probe-server","env":{"API_TOKEN":"tok-2"}}"#,
        "R1c",
    );
}

#[test]
fn remote_add_without_command_or_url_sends_the_registry_shape() {
    add_once(
        &["add", "tavily"],
        None,
        r#"{"name":"tavily","registry":"tavily"}"#,
        "R2",
    );
}

#[test]
fn remote_registry_add_keeps_its_env() {
    add_once(
        &["add", "tavily", "-e", "API_TOKEN", "--description", "d"],
        None,
        r#"{"name":"tavily","registry":"tavily","env":{"API_TOKEN":"tok-1"},"description":"d"}"#,
        "R2b",
    );
}

/// A refused remote command: exit 2, nothing sent, the home untouched, and
/// stderr holding `must` and never `never`.
fn refused(args: &[&str], dest: Dest, must: &str, never: Option<&str>, why: &str) {
    let home = Home::seeded(SEED);
    let stand = StandIn::answering(201, "{}");
    let out = home.remote(args, dest, &stand.url(), None);
    let seen = stand.finish();
    let why = format!("{why} {args:?} {dest:?}");
    nothing_sent(&seen, &why);
    assert_eq!(code(&out), Some(2), "{why}: {}", stderr(&out));
    assert!(
        stderr(&out).contains(must),
        "{why}: stderr lacks {must:?}: {}",
        stderr(&out)
    );
    if let Some(never) = never {
        assert!(
            !stderr(&out).contains(never),
            "{why}: stderr shows {never:?}"
        );
    }
    home.assert_untouched(&why);
}

#[test]
fn remote_add_refuses_a_value_on_the_command_line_before_any_request() {
    for dest in DESTS {
        let args = [
            "add",
            "b2",
            "--command",
            "probe-server",
            "-e",
            "API_TOKEN=secret-value",
        ];
        refused(&args, dest, "API_TOKEN", Some("secret-value"), "R4");
    }
}

#[test]
fn remote_add_refuses_a_credential_in_the_url() {
    for dest in DESTS {
        let args = [
            "add",
            "b2",
            "--url",
            "https://user:hunter2@host.example/mcp",
        ];
        refused(&args, dest, CREDENTIAL_IN_ARGV, Some("hunter2"), "R4b");
    }
}

#[test]
fn remote_add_refuses_a_credential_in_the_command() {
    for dest in DESTS {
        let args = ["add", "b2", "--command", "npx tool --api-key=hunter2"];
        refused(&args, dest, CREDENTIAL_IN_ARGV, Some("hunter2"), "R4c");
    }
}

#[test]
fn remote_add_refuses_local_writer_flags() {
    let cases: [(&[&str], &str); 4] = [
        (
            &["add", "b1", "--command", "probe-server", "--force"],
            FORCE_REMOTE,
        ),
        (
            &[
                "add",
                "b1",
                "--command",
                "probe-server",
                "--keep-as-text",
                "KEY",
            ],
            FORCE_REMOTE,
        ),
        (&["remove", "b1", "--force"], FORCE_REMOTE),
        (
            &[
                "add",
                "b1",
                "--command",
                "probe-server",
                "--url",
                "http://127.0.0.1:9",
            ],
            PAIR_REMOTE,
        ),
    ];
    for (args, sentence) in cases {
        for dest in DESTS {
            refused(args, dest, sentence, None, "R5");
        }
    }
}

#[test]
fn remote_remove_sends_delete_once() {
    let note = "Comments inside the removed entry went with it: line 4";
    for (status, body) in [
        (204, String::new()),
        (200, format!(r#"{{"note":"{note}"}}"#)),
    ] {
        let home = Home::seeded(SEED);
        let stand = StandIn::answering(status, &body);
        let out = home.remote(&["remove", "b1"], Dest::Flag, &stand.url(), None);
        let seen = stand.finish();
        let why = format!("R6 answered {status}");
        one_request(&seen, "DELETE", "/ui/api/backends/b1", &why);
        assert_eq!(code(&out), Some(0), "{why}: {}", stderr(&out));
        if status == 200 {
            assert!(
                stdout(&out).contains(note),
                "{why}: the note was not printed: {}",
                stdout(&out)
            );
        }
        home.assert_untouched(&why);
    }
}

#[test]
fn remote_list_available_reads_the_gateways_registry() {
    let home = Home::seeded(SEED);
    let stand = StandIn::answering(200, GATEWAY_REGISTRY);
    let out = home.remote(&["list", "--available"], Dest::Flag, &stand.url(), None);
    let seen = stand.finish();
    one_request(&seen, "GET", "/ui/api/registry", "R7");
    assert_eq!(code(&out), Some(0), "R7: {}", stderr(&out));
    assert!(
        stdout(&out).contains("only-on-gateway"),
        "R7: the gateway's entry is missing"
    );
    assert!(
        !stdout(&out).contains("tavily"),
        "R7: the bundled registry was printed"
    );
    home.assert_untouched("R7");
}

#[test]
fn a_lost_reply_is_uncertain_and_not_retried() {
    for args in [
        &["add", "b2", "--command", "probe-server"][..],
        &["remove", "b1"][..],
    ] {
        let home = Home::seeded(SEED);
        let stand = StandIn::hanging_up();
        let out = home.remote(args, Dest::Flag, &stand.url(), None);
        let seen = stand.finish();
        let why = format!("R8 {args:?}");
        assert_eq!(seen.requests.len(), 1, "{why}: a retry or no send");
        assert_eq!(code(&out), Some(8), "{why}: {}", stderr(&out));
        home.assert_untouched(&why);
    }
}

#[test]
fn a_lost_registry_read_is_a_network_error() {
    let home = Home::seeded(SEED);
    let stand = StandIn::hanging_up();
    let out = home.remote(&["list", "--available"], Dest::Flag, &stand.url(), None);
    let seen = stand.finish();
    assert_eq!(seen.requests.len(), 1, "R8b: a retry or no send");
    assert_eq!(code(&out), Some(5), "R8b: {}", stderr(&out));
}

#[test]
fn a_refusal_is_shown_verbatim() {
    let sentence = "refused-by-the-stand-in-7f3a: this key may not change servers";
    let home = Home::seeded(SEED);
    let stand = StandIn::answering(
        403,
        &format!(r#"{{"error":"forbidden","message":"{sentence}"}}"#),
    );
    let out = home.remote(
        &["add", "b2", "--command", "probe-server"],
        Dest::Flag,
        &stand.url(),
        None,
    );
    let seen = stand.finish();
    one_request(&seen, "POST", "/ui/api/backends", "R9");
    assert_eq!(code(&out), Some(3), "R9: {}", stderr(&out));
    assert!(
        stderr(&out).contains(sentence),
        "R9: the refusal was not shown whole: {}",
        stderr(&out)
    );
    home.assert_untouched("R9");
}

/// `list` and `get` with a destination refuse before reading any config: the
/// seed does not parse, so a read would surface as an error about that file.
fn read_local_refusal(home: &Home, args: &[&str], dest: Dest, env: &[(&str, &str)], why: &str) {
    let stand = StandIn::answering(200, "{}");
    let url = stand.url();
    let out = match dest {
        Dest::Flag => {
            let mut with = args.to_vec();
            with.extend(["--gateway", url.as_str()]);
            home.run(&with, env, None)
        }
        Dest::Variable => {
            let mut all = env.to_vec();
            all.push(("MCP_GATEWAY_URL", url.as_str()));
            home.run(args, &all, None)
        }
    };
    let seen = stand.finish();
    let why = format!("{why} {args:?} {dest:?}");
    nothing_sent(&seen, &why);
    assert_eq!(code(&out), Some(2), "{why}: {}", stderr(&out));
    assert!(stderr(&out).contains(READ_LOCAL), "{why}: {}", stderr(&out));
    assert!(
        !stderr(&out).contains("gateway.yaml"),
        "{why}: the config was read first: {}",
        stderr(&out)
    );
}

#[test]
fn root_list_and_get_refuse_a_destination_before_any_read() {
    for args in [&["list"][..], &["get", "b1"][..]] {
        for dest in DESTS {
            let home = Home::seeded(SEED_BAD);
            read_local_refusal(&home, args, dest, &[], "R10 default config");
            home.assert_untouched("R10 default config");
            // An explicit config that does not parse: still refused first.
            let other = Home::seeded(SEED_BAD);
            let path = other.config();
            let path = path.to_str().expect("utf-8 path");
            let mut with = vec!["--config", path];
            with.extend_from_slice(args);
            read_local_refusal(&home, &with, dest, &[], "R10 --config");
            read_local_refusal(
                &home,
                args,
                dest,
                &[("MCP_GATEWAY_CONFIG", path)],
                "R10 MCP_GATEWAY_CONFIG",
            );
            assert_eq!(
                other.config_text(),
                SEED_BAD,
                "R10: the explicit config changed"
            );
        }
    }
}

/// The three remote commands, what each must send and what the stand-in answers.
const REMOTE: [(&[&str], &str, &str, Option<&str>, u16, &str); 3] = [
    (
        &["add", "b2", "--command", "probe-server"],
        "POST",
        "/ui/api/backends",
        Some(r#"{"name":"b2","command":"probe-server"}"#),
        201,
        "{}",
    ),
    (
        &["remove", "b1"],
        "DELETE",
        "/ui/api/backends/b1",
        None,
        204,
        "",
    ),
    (
        &["list", "--available"],
        "GET",
        "/ui/api/registry",
        None,
        200,
        GATEWAY_REGISTRY,
    ),
];

#[test]
fn remote_mode_sends_one_request_and_touches_nothing_local() {
    for (args, method, target, body, status, answer) in REMOTE {
        for dest in DESTS {
            for seed in [SEED, SEED_BAD] {
                let home = Home::seeded(seed);
                let stand = StandIn::answering(status, answer);
                let out = home.remote(args, dest, &stand.url(), None);
                let seen = stand.finish();
                let why = format!("X1 {args:?} {dest:?} bad seed {}", seed == SEED_BAD);
                let request = one_request(&seen, method, target, &why);
                if let Some(body) = body {
                    body_is(request, body, &why);
                }
                assert_eq!(code(&out), Some(0), "{why}: {}", stderr(&out));
                if args == ["list", "--available"] {
                    assert!(
                        stdout(&out).contains("only-on-gateway"),
                        "{why}: no gateway entry"
                    );
                    assert!(
                        !stdout(&out).contains("tavily"),
                        "{why}: the bundled registry"
                    );
                }
                home.assert_untouched(&why);
            }
        }
    }
}

/// The five commands a destination changes, for the mode rows.
const FIVE: [&[&str]; 5] = [
    &["add", "b2", "--command", "probe-server"],
    &["remove", "b1"],
    &["list", "--available"],
    &["list"],
    &["get", "b1"],
];

#[test]
fn an_invalid_destination_never_falls_back_to_local() {
    for args in FIVE {
        let reads_local = args == ["list"] || args == ["get", "b1"];
        for dest in DESTS {
            let stand = StandIn::answering(200, "{}");
            let with_path = format!("{}/x", stand.url());
            for value in ["not-a-url", with_path.as_str()] {
                let home = Home::seeded(SEED);
                let out = home.remote(args, dest, value, None);
                let why = format!("X2 {args:?} {dest:?} {value}");
                let sentence = match (reads_local, value == "not-a-url") {
                    (true, _) => READ_LOCAL,
                    (false, true) => BAD_DESTINATION,
                    (false, false) => PATH_DESTINATION,
                };
                assert_eq!(code(&out), Some(2), "{why}: {}", stderr(&out));
                assert_eq!(stdout(&out), "", "{why}: a local answer was printed");
                assert!(stderr(&out).contains(sentence), "{why}: {}", stderr(&out));
                home.assert_untouched(&why);
            }
            nothing_sent(&stand.finish(), &format!("X2 {args:?} {dest:?}"));
        }
    }
}

#[test]
fn local_flag_always_takes_the_local_path() {
    for args in FIVE {
        let stand = StandIn::answering(200, "{}");
        let invalid = format!("{}/x", stand.url());
        for variable in [stand.url(), invalid] {
            let home = Home::seeded(SEED);
            let mut with = args.to_vec();
            with.push("--local");
            let out = home.run(&with, &[("MCP_GATEWAY_URL", variable.as_str())], None);
            let why = format!("X3 {args:?} MCP_GATEWAY_URL={variable}");
            assert_eq!(code(&out), Some(0), "{why}: {}", stderr(&out));
            local_effect(&home, args, &out, &why);
        }
        nothing_sent(&stand.finish(), &format!("X3 {args:?}"));
    }
}

/// What each of the five does to, or reads from, the seeded home when it runs
/// locally.
fn local_effect(home: &Home, args: &[&str], out: &std::process::Output, why: &str) {
    match args[0] {
        "add" => {
            let config = mcp_gateway::config::Config::load(Some(&home.config()))
                .unwrap_or_else(|e| panic!("{why}: the written config does not load: {e}"));
            let mut names: Vec<&String> = config.backends.keys().collect();
            names.sort();
            assert_eq!(names, ["b1", "b2"], "{why}");
            assert_eq!(
                home.config_text().matches("probe-server").count(),
                2,
                "{why}: commands"
            );
        }
        "remove" => assert!(
            !home.config_text().contains("b1"),
            "{why}: b1 is still there"
        ),
        "get" => assert!(
            stdout(out).contains("probe-server"),
            "{why}: {}",
            stdout(out)
        ),
        _ if args.contains(&"--available") => {
            assert!(
                stdout(out).contains("tavily"),
                "{why}: not the bundled registry"
            )
        }
        _ => assert!(stdout(out).contains("b1"), "{why}: {}", stdout(out)),
    }
}

#[test]
fn selection_is_on_the_flags_presence_not_on_the_resolver() {
    for args in FIVE {
        // The config names a live server address: a command that asked the
        // shared resolver with no destination would be sent there.
        let stand = StandIn::answering(200, "{}");
        let seed = format!(
            "server:\n  host: 127.0.0.1\n  port: {}\n{SEED}",
            stand.port()
        );
        let home = Home::seeded(&seed);
        let out = home.run(args, &[], None);
        let why = format!("X4 {args:?}");
        assert_eq!(code(&out), Some(0), "{why}: {}", stderr(&out));
        local_effect(&home, args, &out, &why);
        nothing_sent(&stand.finish(), &why);
    }
}

#[test]
fn without_a_destination_each_command_stays_local() {
    let elsewhere = tempfile::tempdir().expect("a config folder");
    let path = elsewhere.path().join("named.yaml");
    let named = path.to_str().expect("utf-8 path");
    // (pass, extra arguments, extra environment, the file the pass writes)
    let passes: [(&str, Vec<&str>, Vec<(&str, &str)>, bool); 3] = [
        ("--config", vec!["--config", named], vec![], true),
        ("default file", vec![], vec![], false),
        (
            "MCP_GATEWAY_CONFIG",
            vec![],
            vec![("MCP_GATEWAY_CONFIG", named)],
            true,
        ),
    ];
    for (pass, extra, env, uses_named) in passes {
        let home = Home::empty();
        let file = if uses_named {
            path.clone()
        } else {
            home.config()
        };
        let run = |args: &[&str]| {
            let mut with = extra.clone();
            with.extend_from_slice(args);
            home.run(&with, &env, None)
        };
        let why = format!("R13 {pass}");
        let out = run(&["add", "b1", "--command", "probe-server"]);
        assert_eq!(code(&out), Some(0), "{why} add: {}", stderr(&out));
        let text = std::fs::read_to_string(&file).unwrap_or_default();
        assert!(
            text.contains("b1") && text.contains("probe-server"),
            "{why}: add wrote {text:?}"
        );
        assert!(stdout(&run(&["list"])).contains("b1"), "{why}: list");
        assert!(
            stdout(&run(&["get", "b1"])).contains("probe-server"),
            "{why}: get"
        );
        let out = run(&["remove", "b1"]);
        assert_eq!(code(&out), Some(0), "{why} remove: {}", stderr(&out));
        assert!(
            !std::fs::read_to_string(&file)
                .unwrap_or_default()
                .contains("b1"),
            "{why}: remove"
        );
        assert!(
            stdout(&run(&["list", "--available"])).contains("tavily"),
            "{why}: list --available"
        );
        let _ = std::fs::remove_file(&path);
    }
}

#[test]
fn an_explicit_config_with_a_destination_is_refused() {
    for (args, ..) in REMOTE {
        for dest in DESTS {
            let other = Home::seeded(SEED);
            let named = other.config();
            let named = named.to_str().expect("utf-8 path");
            let home = Home::seeded(SEED);
            let own = home.config();
            let own = own.to_str().expect("utf-8 path");
            // --config named, then the variable named, then --config naming the
            // home's own default file: an explicit source, whatever it names.
            let cases: [(Vec<&str>, Vec<(&str, &str)>); 3] = [
                (vec!["--config", named], vec![]),
                (vec![], vec![("MCP_GATEWAY_CONFIG", named)]),
                (vec!["--config", own], vec![]),
            ];
            for (prefix, env) in cases {
                let stand = StandIn::answering(201, "{}");
                let mut with = prefix.clone();
                with.extend_from_slice(args);
                let url = stand.url();
                let mut all = env.clone();
                if matches!(dest, Dest::Flag) {
                    with.extend(["--gateway", url.as_str()]);
                } else {
                    all.push(("MCP_GATEWAY_URL", url.as_str()));
                }
                let out = home.run(&with, &all, None);
                let why = format!("R14 {with:?} {all:?}");
                nothing_sent(&stand.finish(), &why);
                assert_eq!(code(&out), Some(2), "{why}: {}", stderr(&out));
                assert!(
                    stderr(&out).contains(CONFIG_REMOTE),
                    "{why}: {}",
                    stderr(&out)
                );
                home.assert_untouched(&why);
                other.assert_untouched(&why);
            }
        }
    }
}

#[test]
fn local_and_the_flag_refuse_together() {
    for args in FIVE {
        let stand = StandIn::answering(200, "{}");
        let url = stand.url();
        let home = Home::seeded(SEED);
        let mut with = args.to_vec();
        with.extend(["--local", "--gateway", url.as_str()]);
        let out = home.run(&with, &[], None);
        let why = format!("L2 {with:?}");
        assert_eq!(code(&out), Some(2), "{why}: {}", stderr(&out));
        assert!(
            stderr(&out).contains(LOCAL_GATEWAY),
            "{why}: {}",
            stderr(&out)
        );
        home.assert_untouched(&why);
        // --local with only the variable: a local run, the variable ignored.
        let home = Home::seeded(SEED);
        let mut with = args.to_vec();
        with.push("--local");
        let out = home.run(&with, &[("MCP_GATEWAY_URL", url.as_str())], None);
        let why = format!("L2 {with:?} with MCP_GATEWAY_URL");
        assert_eq!(code(&out), Some(0), "{why}: {}", stderr(&out));
        local_effect(&home, args, &out, &why);
        nothing_sent(&stand.finish(), &format!("L2 {args:?}"));
    }
}

#[test]
fn the_flag_beats_the_variable_for_config_commands() {
    for (args, method, target, _, status, answer) in REMOTE {
        let (flag, variable) = (
            StandIn::answering(status, answer),
            StandIn::answering(status, answer),
        );
        let home = Home::seeded(SEED);
        let flag_url = flag.url();
        let mut with = args.to_vec();
        with.extend(["--gateway", flag_url.as_str()]);
        let out = home.run(&with, &[("MCP_GATEWAY_URL", variable.url().as_str())], None);
        let why = format!("R15 {args:?}");
        one_request(&flag.finish(), method, target, &why);
        nothing_sent(&variable.finish(), &why);
        assert_eq!(code(&out), Some(0), "{why}: {}", stderr(&out));
    }
}

#[test]
fn the_stable_routes_list_names_the_remote_config_routes() {
    let doc = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/api/stable-ui-routes.md"),
    )
    .expect("read the stable routes list");
    for route in [
        "POST /ui/api/backends ",
        "DELETE /ui/api/backends/{name} ",
        "GET /ui/api/registry ",
        "PATCH /ui/api/backends/{name} ",
        "POST /ui/api/discovery/adopt ",
    ] {
        assert!(
            doc.lines().any(|line| line.starts_with(route)),
            "S1: {route:?} is not listed"
        );
    }
}
