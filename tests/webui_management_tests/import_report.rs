// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! An import says which operations gave no tool, and why, in the command line
//! and in the web editor alike.

use std::path::Path;
use std::process::Output;

use super::import_access::text;
use super::openapi_import::names_in;
use super::*;

/// One good operation, seven whose parameters are no list, and one with a
/// parameter that is no object. One path holds a terminal escape.
fn faulty_document() -> Value {
    let mut paths = json!({
        "/good": { "get": { "operationId": "good" } },
        "/x\n\u{1b}[31m": { "post": { "parameters": ["q"] } },
    });
    for n in 1..=7 {
        paths[format!("/n{n}")] = json!({ "get": { "parameters": { "name": "q" } } });
    }
    json!({ "openapi": "3.0.0", "info": { "title": "t", "version": "1" }, "servers": [{ "url": "https://api.example.com" }], "paths": paths })
}

/// What both web answers say about [`faulty_document`]: at most five
/// operations by name for one reason, and always the full count.
fn expected_report() -> Value {
    json!({
        "total": 8,
        "reasons": [
            {
                "reason": "its `parameters` are not a list",
                "count": 7,
                "operations": ["GET /n1", "GET /n2", "GET /n3", "GET /n4", "GET /n5"],
            },
            {
                "reason": "one of its parameters cannot be read",
                "count": 1,
                "operations": ["POST /x\\n\\u{1b}[31m"],
            },
        ],
    })
}

async fn post(router: &Router, path: &str, document: &Value) -> Value {
    let body = json!({ "spec": document.to_string() });
    let (status, body) = send_json(router, Method::POST, path, Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body
}

/// A document without a fault answers as before: `impow3` holds that.
#[tokio::test]
async fn the_web_preview_and_import_name_what_gave_no_tool() {
    let dir = TempDir::new().unwrap();
    let (state, _store) = make_app_state(dir.path().to_str(), None).await;
    let router = create_router(state);
    let document = faulty_document();

    let preview = post(&router, "/ui/api/import/openapi/preview", &document).await;
    assert_eq!(preview["tools"].as_array().map(Vec::len), Some(1));
    assert_eq!(preview["not_imported"], expected_report());

    let import = post(&router, "/ui/api/import/openapi", &document).await;
    assert_eq!(import["imported"], json!(["good.yaml"]));
    assert_eq!(import["not_imported"], expected_report());
}

fn cap_import(document: &Value, work: &Path) -> Output {
    let spec = work.join("api.json");
    std::fs::write(&spec, document.to_string()).unwrap();
    let out = work.join("out");
    std::fs::create_dir_all(&out).unwrap();
    let paths = [&spec, &out].map(|path| path.to_str().expect("utf-8 path"));
    crate::gateway_bin::run_cli(
        &["cap", "import", paths[0], "--output", paths[1]],
        &[],
        None,
    )
}

#[test]
fn cap_import_names_what_gave_no_tool() {
    let work = TempDir::new().unwrap();
    let out = cap_import(&faulty_document(), work.path());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "one tool is a success");
    for line in [
        "Imported 1 tool from",
        "Skipped 8 operations:",
        "  7: its `parameters` are not a list (GET /n1, GET /n2, GET /n3, GET /n4, GET /n5 and 2 more)",
        "  1: one of its parameters cannot be read (POST /x\\n\\u{1b}[31m)",
    ] {
        assert!(stdout.contains(line), "{line:?} is not in\n{stdout}");
    }
    assert!(
        !stdout.contains('\u{1b}'),
        "a document colours the terminal"
    );
}

/// A script must not read an import that gave nothing as done.
#[test]
fn cap_import_that_gives_no_tool_exits_1() {
    let work = TempDir::new().unwrap();
    let mut document = faulty_document();
    document["paths"].as_object_mut().unwrap().remove("/good");
    let out = cap_import(&document, work.path());
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Skipped 8 operations:"), "{stdout}");
}

#[test]
fn cap_import_without_a_fault_says_nothing_of_skipping() {
    let work = TempDir::new().unwrap();
    let mut document = faulty_document();
    let paths = document["paths"].as_object_mut().unwrap();
    paths.retain(|path, _| path == "/good");
    let out = cap_import(&document, work.path());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0));
    assert!(stdout.contains("Imported 1 tool "), "{stdout}");
    assert!(!stdout.contains("Skipped"), "{stdout}");
}

/// Six operations, written out in the tests below, and one path that leads
/// nowhere: nobody can see what that one holds, so it is told on its own.
fn mixed_document() -> Value {
    let named = |id: &str| json!({ "get": { "operationId": id } });
    let paths = json!({
        "/fault": { "get": { "parameters": { "name": "q" } } },
        "/gone": { "$ref": "#/nowhere" },
        "/good": named("good"),
        "/kept": named("kept"),
        "/left": named("left"),
        "/twin1": named("twin"),
        "/twin2": named("twin"),
    });
    json!({ "openapi": "3.0.0", "info": { "title": "t", "version": "1" }, "servers": [{ "url": "https://api.example.com" }], "paths": paths })
}

/// The two operations that want one name. Each gets a mark made from its method
/// and path, so it is the same in every import.
const TWINS: [(&str, &str); 2] = [("twin_4ebfc3a1", "/twin1"), ("twin_fb03ee0b", "/twin2")];

fn assert_written_from(dir: &Path, name: &str, path: &str) {
    let yaml = std::fs::read_to_string(dir.join(format!("{name}.yaml"))).unwrap();
    assert!(
        yaml.contains(&format!("path: {path}\n")) || yaml.contains(&format!("path: \"{path}\"")),
        "{yaml}"
    );
}

/// GET /good and both twins are written; /kept has an error; /left was not
/// selected; /fault was not imported.
#[tokio::test]
async fn a_web_import_accounts_for_every_operation_once() {
    let dir = TempDir::new().unwrap();
    std::fs::write(dir.path().join("kept.yaml"), "name: kept\n").unwrap();
    let (state, _store) = make_app_state(dir.path().to_str(), None).await;
    let body = json!({
        "spec": mixed_document().to_string(),
        "selected_tools": ["good", TWINS[0].0, TWINS[1].0, "kept"],
    });
    let path = "/ui/api/import/openapi";
    let (status, answer) = send_json(&create_router(state), Method::POST, path, Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(
        answer["imported"],
        json!(["good.yaml", "twin_4ebfc3a1.yaml", "twin_fb03ee0b.yaml"])
    );
    for (name, path) in [("good", "/good"), TWINS[0], TWINS[1]] {
        assert_written_from(dir.path(), name, path);
    }
    let errors = answer["errors"].as_array().expect("a list");
    assert_eq!(errors.len(), 1, "{answer}");
    assert!(
        errors[0].as_str().unwrap().starts_with("kept: "),
        "{answer}"
    );
    assert_eq!(answer["skipped"], json!(["left"]));
    let report = json!({
        "total": 1,
        "reasons": [{
            "reason": "its `parameters` are not a list", "count": 1, "operations": ["GET /fault"],
        }],
        "unread_paths": { "count": 1, "paths": ["/gone"] },
    });
    assert_eq!(answer["not_imported"], report);
}

/// The same document, where nothing can be left out: /left is written too.
#[test]
fn cap_import_accounts_for_every_operation_once() {
    let work = TempDir::new().unwrap();
    let out = work.path().join("out");
    std::fs::create_dir(&out).unwrap();
    std::fs::write(out.join("kept.yaml"), "name: kept\n").unwrap();
    let ran = cap_import(&mixed_document(), work.path());
    let stdout = String::from_utf8_lossy(&ran.stdout);
    let stderr = String::from_utf8_lossy(&ran.stderr);
    assert_eq!(
        ran.status.code(),
        Some(1),
        "a file not written is a failure"
    );
    for (name, path) in [("good", "/good"), ("left", "/left"), TWINS[0], TWINS[1]] {
        assert_written_from(&out, name, path);
    }
    assert!(
        !out.join("twin.yaml").exists(),
        "neither has the plain name"
    );
    for line in [
        "Imported 4 tools",
        "Skipped 1 operation:",
        "  1: its `parameters` are not a list (GET /fault)",
        "Could not read 1 path: /gone",
    ] {
        assert!(stdout.contains(line), "{line:?} is not in\n{stdout}");
    }
    for line in ["write kept:", "1 tool could not be written"] {
        assert!(stderr.contains(line), "{line:?} is not in\n{stderr}");
    }
}

/// Nothing was asked of the server that it could not do: 200, with the reasons.
#[tokio::test]
async fn a_web_import_that_gives_no_tool_says_why() {
    let dir = TempDir::new().unwrap();
    let (state, _store) = make_app_state(dir.path().to_str(), None).await;
    let mut document = faulty_document();
    document["paths"].as_object_mut().unwrap().remove("/good");
    let answer = post(&create_router(state), "/ui/api/import/openapi", &document).await;
    assert_eq!(answer["imported"], json!([]));
    assert_eq!(answer["not_imported"], expected_report());
}

/// A document without operations, and one refused as a whole, end as before.
#[tokio::test]
async fn an_empty_and_a_refused_document_have_no_report() {
    let dir = TempDir::new().unwrap();
    let (state, _store) = make_app_state(dir.path().to_str(), None).await;
    let router = create_router(state);
    let mut empty = faulty_document();
    empty["paths"] = json!({});
    let mut refused = faulty_document();
    refused["servers"] = json!([{ "address": "https://api.test" }]);
    for (document, code, wanted) in [
        (&empty, 0, StatusCode::OK),
        (&refused, 1, StatusCode::UNPROCESSABLE_ENTITY),
    ] {
        let work = TempDir::new().unwrap();
        let ran = cap_import(document, work.path());
        let stdout = String::from_utf8_lossy(&ran.stdout);
        let stderr = String::from_utf8_lossy(&ran.stderr);
        assert_eq!(ran.status.code(), Some(code), "{stderr}");
        assert!(!stdout.contains("Skipped"), "{stdout}");
        assert_eq!(
            stderr.contains("`servers` cannot be read"),
            code == 1,
            "{stderr}"
        );
        assert!(names_in(&work.path().join("out")).is_empty(), "{stdout}");

        let body = json!({ "spec": document.to_string() });
        let (status, answer) =
            send_json(&router, Method::POST, "/ui/api/import/openapi", Some(body)).await;
        assert_eq!(status, wanted, "{answer}");
        assert!(answer.get("not_imported").is_none(), "{answer}");
        assert_eq!(
            answer.to_string().contains("`servers` cannot be read"),
            code == 1,
            "{answer}"
        );
    }
    assert!(names_in(dir.path()).is_empty());
}

/// Nobody can see what such a path holds, so this is no success either.
#[test]
fn cap_import_of_only_unread_paths_exits_1() {
    let work = TempDir::new().unwrap();
    let mut document = mixed_document();
    let paths = document["paths"].as_object_mut().unwrap();
    paths.retain(|path, _| path == "/gone");
    let ran = cap_import(&document, work.path());
    let stdout = String::from_utf8_lossy(&ran.stdout);
    assert_eq!(ran.status.code(), Some(1));
    assert!(stdout.contains("Could not read 1 path: /gone"), "{stdout}");
    assert!(!stdout.contains("Skipped"), "{stdout}");
}

/// The web editor says about a sign-in what the command line says, and nothing
/// when there is nothing to say.
#[tokio::test]
async fn the_web_preview_and_import_say_what_to_know_about_the_sign_in() {
    let dir = TempDir::new().unwrap();
    let (state, _store) = make_app_state(dir.path().to_str(), None).await;
    let router = create_router(state);
    let mut document = faulty_document();
    let plain = post(&router, "/ui/api/import/openapi/preview", &document).await;
    assert!(plain.get("sign_in").is_none(), "{plain}");

    document["components"] = json!({ "securitySchemes": {
        "auth": { "type": "apiKey", "in": "header", "name": "X-Key" },
    }});
    for path in ["/ui/api/import/openapi/preview", "/ui/api/import/openapi"] {
        let answer = post(&router, path, &document).await;
        let lines = answer["sign_in"].as_array().expect("a list of lines");
        assert_eq!(lines.len(), 1, "{path}: {lines:?}");
        let line = lines[0].as_str().expect("text");
        assert!(line.contains("never says"), "{path}: {line}");
        assert!(
            line.contains("API_EXAMPLE_COM__AUTH_TOKEN"),
            "{path}: {line}"
        );
    }
}

/// A good operation, and one whose answer has a list where its fields belong:
/// its file would not load.
fn document_with_a_file_that_would_not_load() -> Value {
    let answer = json!({ "application/json": { "schema": { "properties": [] } } });
    json!({
        "openapi": "3.0.0",
        "info": { "title": "t", "version": "1" },
        "servers": [{ "url": "https://api.example.com" }],
        "paths": {
            "/good": { "get": { "operationId": "good" } },
            "/bad": { "get": {
                "operationId": "bad",
                "responses": { "200": { "description": "ok", "content": answer } },
            } },
        },
    })
}

fn import_apply(document: &Value, work: &Path) -> Output {
    let spec = work.join("api.json");
    std::fs::write(&spec, document.to_string()).unwrap();
    let paths = [spec, work.join("drafts")];
    let [spec, drafts] = paths
        .each_ref()
        .map(|path| path.to_str().expect("utf-8 path"));
    let args = [
        "import", "apply", "--kind", "openapi", spec, "--output", drafts,
    ];
    // The log has colours of its own; without them, one that is left is the document's.
    crate::gateway_bin::run_cli(&args, &[("NO_COLOR", "1")], None)
}

/// Everything a run said, and the files in `folder`, sorted.
fn said_and_wrote(out: &Output, folder: &Path) -> (String, Vec<String>) {
    let said = [&out.stdout, &out.stderr].map(|text| String::from_utf8_lossy(text));
    let files = std::fs::read_dir(folder).into_iter().flatten();
    let names = files.map(|file| file.unwrap().file_name().to_string_lossy().into_owned());
    let mut names: Vec<_> = names.collect();
    names.sort();
    (said.concat(), names)
}

fn manifest(folder: &Path, names: &[String]) -> Value {
    let name = names.iter().find(|name| name.ends_with(".manifest.json"));
    let path = folder.join(name.expect("a manifest"));
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

/// Whoever approves an import sees where its tools call, and with which key.
#[test]
fn an_import_plan_names_the_server_and_the_sign_in() {
    let document = json!({
        "openapi": "3.0.0",
        "info": { "title": "t", "version": "1" },
        "servers": [{
            "url": "https://{region}.own.test",
            "variables": { "region": { "default": "eu" } },
        }],
        "components": { "securitySchemes": {
            "one": { "type": "http", "scheme": "bearer" },
        } },
        "paths": { "/good": { "get": { "operationId": "good" } } },
    });
    let work = TempDir::new().unwrap();
    let out = import_apply(&document, work.path());
    let (said, names) = said_and_wrote(&out, &work.path().join("drafts"));
    assert_eq!(out.status.code(), Some(0), "{said}");
    let spec = work.path().join("api.json");
    let args = ["import", "preview", "--kind", "openapi", text(&spec)];
    let preview = |more: &[&str]| {
        let args = [&args[..], more].concat();
        let out = crate::gateway_bin::run_cli(&args, &[("NO_COLOR", "1")], None);
        String::from_utf8(out.stdout).unwrap()
    };
    for said in [said, preview(&["--format", "table"])] {
        for line in [
            "Server: https://eu.own.test (region = \"eu\")\n",
            "The document never says which calls need its sign-in \"one\", ",
        ] {
            assert!(said.contains(line), "{line:?} is not in\n{said}");
        }
    }
    let plan: Value = serde_json::from_str(&preview(&["--format", "json"])).unwrap();
    let manifest = manifest(&work.path().join("drafts"), &names);
    for answer in [plan, manifest] {
        let server = &answer["servers"][0];
        assert_eq!(server, "https://eu.own.test (region = \"eu\")", "{answer}");
        assert!(answer["sign_in"][0].is_string(), "{answer}");
    }
}

/// Also when the document left nothing to choose: one server, one key.
#[tokio::test]
async fn a_plain_server_and_its_only_sign_in_are_shown_on_every_route() {
    const SERVER: &str = "https://plain.test/v1";
    const SIGN_IN: &str = "Sign-in: \"pass\"; set PLAIN_TEST__PASS_TOKEN";
    let asking = json!({
        "openapi": "3.0.0",
        "info": { "title": "plain", "version": "1" },
        "servers": [{ "url": SERVER }],
        "security": [{ "pass": [] }],
        "components": { "securitySchemes": { "pass": { "type": "http", "scheme": "bearer" } } },
        "paths": { "/pets": { "get": { "operationId": "pets" } } },
    });
    let work = TempDir::new().unwrap();
    let written = cap_import(&asking, work.path()).stdout;
    let api = work.path().join("api.json");
    let plan = ["import", "preview", "--kind", "openapi", text(&api)];
    let plan = crate::gateway_bin::run_cli(&plan, &[("NO_COLOR", "1")], None).stdout;
    for (route, said) in [("cap import", written), ("import preview", plan)] {
        let said = String::from_utf8(said).unwrap();
        let server = format!("Server: {SERVER}");
        for line in [server.as_str(), SIGN_IN] {
            assert!(said.lines().any(|shown| shown == line), "{route}: {said}");
        }
    }

    let folder = TempDir::new().unwrap();
    let (state, _store) = make_app_state(folder.path().to_str(), None).await;
    let router = create_router(state);
    for route in ["/ui/api/import/openapi/preview", "/ui/api/import/openapi"] {
        let answer = post(&router, route, &asking).await;
        let shown = [&answer["servers"], &answer["sign_in"]];
        assert_eq!(shown, [&json!([SERVER]), &json!([SIGN_IN])], "{route}");
    }
}

#[test]
fn import_apply_names_what_gave_no_tool() {
    let work = TempDir::new().unwrap();
    let out = import_apply(&faulty_document(), work.path());
    let folder = work.path().join("drafts");
    let (said, names) = said_and_wrote(&out, &folder);
    assert_eq!(out.status.code(), Some(0), "{said}");
    assert_eq!(names.len(), 2, "{names:?}");
    for line in [
        "Skipped 8 operations:",
        "  7: its `parameters` are not a list (GET /n1, GET /n2, GET /n3, GET /n4, GET /n5 and 2 more)",
        "  1: one of its parameters cannot be read (POST /x\\n\\u{1b}[31m)",
    ] {
        assert!(said.contains(line), "{line:?} is not in\n{said}");
    }
    assert!(!said.contains('\u{1b}'), "a document colours the terminal");
    assert_eq!(manifest(&folder, &names)["not_imported"], expected_report());
}

/// The same exit code as `cap import`, and the reasons.
#[test]
fn import_apply_that_gives_no_tool_exits_1() {
    let work = TempDir::new().unwrap();
    let mut document = faulty_document();
    document["paths"].as_object_mut().unwrap().remove("/good");
    let out = import_apply(&document, work.path());
    let (said, names) = said_and_wrote(&out, &work.path().join("drafts"));
    assert_eq!(out.status.code(), Some(1), "{said}");
    assert!(said.contains("Skipped 8 operations:"), "{said}");
    assert!(names.is_empty(), "{names:?}");
}

#[tokio::test]
async fn no_route_writes_a_file_that_would_not_load() {
    let document = document_with_a_file_that_would_not_load();
    let work = TempDir::new().unwrap();
    let mut wrong = Vec::new();
    let mut check = |route: &str, said: &str, names: &[String]| {
        let named = ["GET /bad", "CAP-004"]
            .iter()
            .all(|part| said.contains(part));
        let good = names.iter().any(|name| name == "good.yaml");
        if !named || !good || names.iter().any(|name| name == "bad.yaml") {
            wrong.push(format!("{route}: {names:?}\n{said}"));
        }
    };

    let out = cap_import(&document, work.path());
    let (said, names) = said_and_wrote(&out, &work.path().join("out"));
    check("cap import", &said, &names);

    let out = import_apply(&document, work.path());
    let (said, names) = said_and_wrote(&out, &work.path().join("drafts"));
    check("import apply", &said, &names);

    let dir = TempDir::new().unwrap();
    let (state, _store) = make_app_state(dir.path().to_str(), None).await;
    let router = create_router(state);
    let answer = post(&router, "/ui/api/import/openapi", &document).await;
    let (_, names) = said_and_wrote(&out, dir.path());
    check("the web page", &answer.to_string(), &names);

    let preview = post(&router, "/ui/api/import/openapi/preview", &document).await;
    assert_eq!(preview["tools"].as_array().map(Vec::len), Some(1));
    assert_eq!(preview["not_imported"], answer["not_imported"]);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Guard: `import apply` puts its remarks on top; what follows is the file
/// that the other routes write.
#[tokio::test]
async fn every_route_writes_the_same_file() {
    let document = faulty_document();
    let work = TempDir::new().unwrap();
    cap_import(&document, work.path());
    import_apply(&document, work.path());
    let dir = TempDir::new().unwrap();
    let (state, _store) = make_app_state(dir.path().to_str(), None).await;
    post(&create_router(state), "/ui/api/import/openapi", &document).await;

    let read = |folder: &Path| std::fs::read_to_string(folder.join("good.yaml")).unwrap();
    let file = read(&work.path().join("out"));
    assert!(file.contains("name: good"), "{file}");
    assert_eq!(read(dir.path()), file);
    let draft = read(&work.path().join("drafts"));
    let (remarks, draft) = draft.split_once("\n\n").expect("remarks, then the file");
    assert!(remarks.lines().all(|line| line.starts_with('#')));
    assert_eq!(draft, file);
}
