// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Docker MCP Gateway's files, case by case.

mod common;
use common::{Setup, move_it, try_move};
use gateway_migrate::model::Product::Docker;

const TOKEN: &str = "docker-long-enough-token-01";
const CATALOG: &str = r"
registry:
  github:
    title: GitHub
    type: server
    image: ghcr.io/github/github-mcp-server@sha256:aaaa
    secrets:
    - name: github.personal_access_token
      env: GITHUB_PERSONAL_ACCESS_TOKEN
    tools:
    - name: get_me
    - name: list_issues
  time:
    type: server
    image: mcp/time
    tools:
    - name: get_current_time
  unused:
    type: server
    image: mcp/unused
";

fn files(compose: &str) -> Vec<(&'static str, String)> {
    vec![
        ("catalogs/docker-mcp.yaml", CATALOG.to_owned()),
        (
            "registry.yaml",
            "registry:\n  github: {ref: ''}\n  time: {ref: ''}\n".to_owned(),
        ),
        ("docker-compose.yaml", compose.to_owned()),
    ]
}

const COMPOSE: &str = r#"
services:
  gateway:
    image: docker/mcp-gateway
    ports: ["8811:8811"]
    command: ["--transport=streaming", "--port=8811"]
    environment:
      MCP_GATEWAY_AUTH_TOKEN: docker-long-enough-token-01
"#;

fn run(files: &[(&'static str, String)]) -> common::Move {
    let f: Vec<(&str, &str)> = files.iter().map(|(n, t)| (*n, t.as_str())).collect();
    move_it(Docker, &f, &[])
}

#[test]
fn servers_that_were_on_come_over_and_the_token_still_works() {
    let m = run(&files(COMPOSE));
    assert_eq!(m.plan.gained, Vec::<String>::new());
    let mut names: Vec<_> = m.old.servers.iter().map(|s| s.name.as_str()).collect();
    names.sort_unstable();
    assert_eq!(names, ["github", "time"]);
    let key = m
        .key(&common::digest(TOKEN))
        .unwrap_or_else(|| panic!("{}", m.everything()));
    assert!(m.may(key, "github", "get_me") && m.may(key, "time", "a_later_tool"));
    let command = m.backend("time")["command"].as_str().unwrap();
    assert!(
        command.starts_with("docker run") && command.contains("mcp/time"),
        "{command}"
    );
    // Its secret is named, and the server waits for it.
    assert!(m.off("github") && !m.off("time"));
    assert!(!m.plan.to_set.is_empty());
}

#[test]
fn chosen_tools_are_the_only_tools_and_none_means_none() {
    let mut f = files(COMPOSE);
    f.push(("tools.yaml", "github: [get_me]\ntime: []\n".to_owned()));
    let m = run(&f);
    assert_eq!(m.plan.gained, Vec::<String>::new());
    let key = m.key(&common::digest(TOKEN)).unwrap();
    assert!(m.may(key, "github", "get_me"));
    assert!(!m.may(key, "github", "list_issues") && !m.may(key, "github", "later"));
    assert!(!m.may(key, "time", "get_current_time"));
}

#[test]
fn tool_flags_take_the_place_of_the_file() {
    let mut f = files(&COMPOSE.replace("\"--port=8811\"", "\"--tools=time:*,get_me\""));
    f.push(("tools.yaml", "time: []\n".to_owned()));
    let m = run(&f);
    assert_eq!(m.plan.gained, Vec::<String>::new());
    let key = m.key(&common::digest(TOKEN)).unwrap();
    assert!(
        m.may(key, "time", "later")
            && m.may(key, "github", "get_me")
            && !m.may(key, "github", "list_issues")
    );
}

#[test]
fn over_stdio_whoever_starts_it_may_call_everything() {
    let f = files("services: {}\n");
    let m = try_move(
        Docker,
        &f[..2]
            .iter()
            .map(|(n, t)| (*n, t.as_str()))
            .collect::<Vec<_>>(),
        &Setup::default(),
    )
    .unwrap();
    assert_eq!(m.plan.gained, Vec::<String>::new());
    assert_eq!(m.plan.names.len(), 2);
}

#[test]
fn a_catalogue_alone_does_not_switch_its_servers_on() {
    let only = [("docker-mcp.yaml", CATALOG)];
    let why = try_move(Docker, &only, &Setup::default()).err().unwrap();
    assert!(why.contains("registry.yaml"), "{why}");
    let all = COMPOSE.replace(
        "\"--port=8811\"",
        "\"--port=8811\", \"--enable-all-servers\", \"--novelty=1\"",
    );
    let m = move_it(Docker, &[only[0], ("compose.yaml", &all)], &[]);
    assert_eq!(m.old.servers.len(), 3);
    assert!(m.noted("--novelty") && m.off("time"));
}
