// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! An imported API is read only unless the user says otherwise: a tool that can
//! change data is saved with a name no gateway loads, by every route alike.

use std::path::Path;
use std::process::Output;

use super::*;

pub(super) const ADDRESS: &str = "https://api.petstore.example/v2";
pub(super) const ON: &str = "delete_it.yaml";
pub(super) const OFF: &str = "delete_it.yaml.off";
const ROUTES: [&str; 3] = ["cap import", "import apply", "the web page"];

/// An API with one operation for each of `ops`: its method and its name.
pub(super) fn api(title: &str, address: &str, ops: &[(&str, &str)]) -> Value {
    let mut paths = json!({});
    for (method, name) in ops {
        paths[format!("/{name}")] = json!({ *method: { "operationId": name } });
    }
    json!({
        "openapi": "3.0.0",
        "info": { "title": title, "version": "1" },
        "servers": [{ "url": address }],
        "paths": paths,
    })
}

/// One tool that only reads and one that can change data.
pub(super) fn pet_store() -> Value {
    api(
        "Pet Store",
        ADDRESS,
        &[("get", "good"), ("delete", "delete_it")],
    )
}

pub(super) fn run(args: &[&str]) -> Output {
    crate::gateway_bin::run_cli(args, &[("NO_COLOR", "1")], None)
}

pub(super) fn said(out: &Output) -> String {
    [&out.stdout, &out.stderr]
        .map(|text| String::from_utf8_lossy(text))
        .concat()
}

pub(super) fn text(path: &Path) -> &str {
    path.to_str().expect("utf-8 path")
}

/// Imports `document` into `folder` by one of [`ROUTES`] and gives what it said.
pub(super) async fn import(route: &str, document: &Value, folder: &Path, more: &[&str]) -> String {
    let work = TempDir::new().unwrap();
    if route == "the web page" {
        let (state, _store) = make_app_state(folder.to_str(), None).await;
        let mut body = json!({ "spec": document.to_string() });
        if let ["--access", value] = more {
            body["access"] = json!(value);
        }
        let router = create_router(state);
        let (status, answer) =
            send_json(&router, Method::POST, "/ui/api/imports", Some(body)).await;
        return format!("{status} {answer}");
    }
    let spec = work.path().join("api.json");
    std::fs::write(&spec, document.to_string()).unwrap();
    let mut args: Vec<&str> = match route {
        "cap import" => vec!["cap", "import"],
        _ => vec!["import", "apply", "--kind", "openapi"],
    };
    args.extend([text(&spec), "--output", text(folder)]);
    args.extend(more);
    said(&run(&args))
}

/// `cap access` with `words` for the tools in `folder`.
pub(super) fn access(folder: &Path, words: &[&str]) -> (Option<i32>, String) {
    let mut args = vec!["cap", "access"];
    args.extend(words);
    args.extend(["--directory", text(folder)]);
    let out = run(&args);
    (out.status.code(), said(&out))
}

/// The tool files in `folder`, on and off, sorted.
pub(super) fn tools(folder: &Path) -> Vec<String> {
    let files = std::fs::read_dir(folder).unwrap();
    let names = files.map(|file| file.unwrap().file_name().to_string_lossy().into_owned());
    let mut names: Vec<_> = names.filter(|name| name.contains(".yaml")).collect();
    names.sort();
    names
}

/// The `import:` entry of one tool file: its name and its address.
pub(super) fn entry(file: &Path) -> (String, String) {
    let tool: Value = crate::yaml::from_str(&std::fs::read_to_string(file).unwrap()).unwrap();
    let field = |name: &str| {
        let value = tool["metadata"]["import"][name].as_str();
        value.unwrap_or_default().to_string()
    };
    (field("name"), field("address"))
}

/// Rows 1 and 3: what is written, and what the user reads.
#[tokio::test]
async fn an_import_is_read_only_unless_the_user_says_otherwise_by_every_route() {
    let mut wrong = Vec::new();
    for route in ROUTES {
        for (more, file, words, web, next) in [
            (
                &[][..],
                OFF,
                "1 tool can change data and is off: delete_it",
                r#""access":"read-only""#,
                "mcp-gateway cap access pet_store read-write",
            ),
            (
                &["--access", "read-write"],
                ON,
                "1 tool can change data and is on: delete_it",
                r#""access":"read-write""#,
                "mcp-gateway cap access pet_store read-only",
            ),
        ] {
            let folder = TempDir::new().unwrap();
            let said = import(route, &pet_store(), folder.path(), more).await;
            let told = if route == "the web page" {
                let off = said.contains(r#""off":["delete_it"]"#);
                said.contains(web) && off == (file == OFF)
            } else {
                said.contains(words) && said.contains(next)
            };
            let names = tools(folder.path());
            if !told || names != [file, "good.yaml"] {
                wrong.push(format!("{route} {more:?}: {names:?}\n{said}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Row 4. A switch changes a file's name and nothing in it.
#[tokio::test]
async fn an_import_is_switched_on_and_off_again_by_every_route() {
    let mut wrong = Vec::new();
    for route in ROUTES {
        let folder = TempDir::new().unwrap();
        let folder = folder.path();
        import(route, &pet_store(), folder, &[]).await;
        let before = std::fs::read(folder.join(OFF)).ok();
        for (value, file, words) in [
            ("read-write", ON, "\"pet_store\" is now read and write"),
            ("read-only", OFF, "\"pet_store\" is now read only"),
        ] {
            let (code, said) = access(folder, &["pet_store", value]);
            let same = before.is_some() && std::fs::read(folder.join(file)).ok() == before;
            let names = tools(folder);
            if code != Some(0) || !same || names != [file, "good.yaml"] || !said.contains(words) {
                wrong.push(format!("{route}, {value}: {code:?} {names:?}\n{said}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Row 6. A file edited while it was off is checked before it is on.
#[tokio::test]
async fn a_tool_that_would_not_load_stays_off_and_is_named() {
    let folder = TempDir::new().unwrap();
    let folder = folder.path();
    let document = api(
        "Pet Store",
        ADDRESS,
        &[("delete", "delete_it"), ("post", "add_it")],
    );
    import("cap import", &document, folder, &[]).await;
    let edited = std::fs::read_to_string(folder.join(OFF)).expect("a tool that is off");
    let broken = edited.replacen("name: delete_it", "name: Delete It", 1);
    assert_ne!(broken, edited);
    std::fs::write(folder.join(OFF), broken).unwrap();

    let (code, said) = access(folder, &["pet_store", "read-write"]);

    assert_eq!(code, Some(1), "{said}");
    assert!(said.contains(OFF), "{said}");
    assert_eq!(tools(folder), ["add_it.yaml", OFF]);
}

/// Row 7. Nothing is replaced, and a tool that stays on is no success.
#[tokio::test]
async fn a_switch_leaves_both_files_alone_when_the_other_name_is_taken() {
    let mut wrong = Vec::new();
    for value in ["read-write", "read-only"] {
        let folder = TempDir::new().unwrap();
        let folder = folder.path();
        import("cap import", &pet_store(), folder, &[]).await;
        let off = std::fs::read_to_string(folder.join(OFF)).expect("a tool that is off");
        let on = format!("{off}# mine\n");
        std::fs::write(folder.join(ON), &on).unwrap();

        let (code, said) = access(folder, &["pet_store", value]);

        let read = |name: &str| std::fs::read_to_string(folder.join(name)).unwrap_or_default();
        let kept = read(ON) == on && read(OFF) == off;
        if code != Some(1) || !kept || !said.contains("delete_it") || said.contains("is now") {
            wrong.push(format!("{value}: {code:?}, kept: {kept}\n{said}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Row 10.
#[cfg(unix)]
#[tokio::test]
async fn a_switch_in_a_folder_that_cannot_be_written_changes_nothing() {
    use std::os::unix::fs::PermissionsExt as _;
    let folder = TempDir::new().unwrap();
    let folder = folder.path();
    import("cap import", &pet_store(), folder, &[]).await;
    let mode = |mode| std::fs::set_permissions(folder, std::fs::Permissions::from_mode(mode));
    mode(0o555).unwrap();
    let (code, said) = access(folder, &["pet_store", "read-write"]);
    mode(0o755).unwrap();

    assert_eq!(code, Some(1), "{said}");
    assert!(said.contains(OFF), "{said}");
    assert!(!said.contains("is now"), "{said}");
    assert_eq!(tools(folder), [OFF, "good.yaml"]);
}

/// Row 11. A tool that is off keeps its name, for the web editor too.
#[tokio::test]
async fn the_name_of_a_tool_that_is_off_is_taken() {
    let mut wrong = Vec::new();
    for route in ROUTES {
        let folder = TempDir::new().unwrap();
        let folder = folder.path();
        for name in ["good.yaml.off", OFF] {
            std::fs::write(folder.join(name), "mine").unwrap();
        }
        let said = import(route, &pet_store(), folder, &["--access", "read-write"]).await;
        let names = tools(folder);
        // One route in full: the taken names are named as not written.
        let told = route != "cap import"
            || said.contains("2 tools could not be written") && said.contains("delete_it");
        if names != [OFF, "good.yaml.off"] || !said.contains("good") || !told {
            wrong.push(format!("{route}: {names:?}\n{said}"));
        }
    }
    let folder = TempDir::new().unwrap();
    std::fs::write(folder.path().join("test_cap.yaml.off"), "mine").unwrap();
    let (state, _store) = make_app_state(folder.path().to_str(), None).await;
    let body = json!({ "yaml": VALID_YAML, "name": "test_cap" });
    let router = create_router(state);
    let (status, _) = send_json(&router, Method::POST, "/ui/api/capabilities", Some(body)).await;
    if status != StatusCode::CONFLICT || tools(folder.path()) != ["test_cap.yaml.off"] {
        wrong.push(format!("the web editor: {status}"));
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Row 13. The setting of an import is for the tools it writes.
#[tokio::test]
async fn importing_again_switches_no_older_tool_and_says_so() {
    let more = api("Pet Store", ADDRESS, &[("delete", "delete_two")]);
    let mut wrong = Vec::new();
    for (first, second, files, words) in [
        (
            "read-write",
            "read-only",
            [ON, "delete_two.yaml.off"],
            "1 tool imported earlier can change data and stays on",
        ),
        (
            "read-only",
            "read-write",
            [OFF, "delete_two.yaml"],
            "1 tool imported earlier stays off",
        ),
    ] {
        let folder = TempDir::new().unwrap();
        let folder = folder.path();
        import("cap import", &pet_store(), folder, &["--access", first]).await;
        let said = import("cap import", &more, folder, &["--access", second]).await;
        let mut names = tools(folder);
        names.retain(|name| name != "good.yaml");
        let next = format!("mcp-gateway cap access pet_store {second}");
        if names != files || !said.contains(words) || !said.contains(&next) {
            wrong.push(format!("{first}, then {second}: {names:?}\n{said}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Row 15.
#[tokio::test]
async fn an_import_is_named_after_the_prefix_the_title_or_the_host() {
    let mut wrong = Vec::new();
    for (route, title, more, wanted) in [
        ("cap import", "Pet Store", &[][..], "pet_store"),
        ("cap import", "Pet Store", &["--prefix", "shop"], "shop"),
        ("cap import", "a\nimport: b", &[], "a_import_b"),
        ("cap import", "", &[], "api_petstore_example"),
        ("import apply", "Pet Store", &[], "pet_store"),
        (
            "import apply",
            "Pet Store",
            &["--source-name", "mine"],
            "mine",
        ),
        ("the web page", "Pet Store", &[], "pet_store"),
    ] {
        let folder = TempDir::new().unwrap();
        let folder = folder.path();
        let said = import(
            route,
            &api(title, ADDRESS, &[("get", "good")]),
            folder,
            more,
        )
        .await;
        let files = tools(folder);
        let entries: Vec<_> = files.iter().map(|name| entry(&folder.join(name))).collect();
        if entries != [(wanted.to_string(), ADDRESS.to_string())] {
            wrong.push(format!("{route} {title:?} {more:?}: {entries:?}\n{said}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Row 16. One name can stand for one address only, the document's own.
#[tokio::test]
async fn another_address_is_another_import() {
    let folder = TempDir::new().unwrap();
    let folder = folder.path();
    let other = "https://api.petstore.example/v3";
    let mut stranger = api("Pet Store", "https://pets.example", &[("get", "d")]);
    stranger["paths"]["/d"]["servers"] = json!([{ "url": ADDRESS }]);
    for document in [
        api("Pet Store", ADDRESS, &[("get", "a")]),
        api("Pet Store", other, &[("get", "b")]),
        api("Pet Store", other, &[("get", "c")]),
        stranger,
        api("Pet Store", ADDRESS, &[("get", "e")]),
    ] {
        import("cap import", &document, folder, &[]).await;
    }
    let [plain, marked, marked_again, third, newer] =
        ["a", "b", "c", "d", "e"].map(|n| entry(&folder.join(format!("{n}.yaml"))));
    assert_eq!(plain, ("pet_store".to_string(), ADDRESS.to_string()));
    assert_eq!(plain, newer, "a newer document at one address");
    assert_eq!(marked, marked_again, "the same for a name with a mark");
    assert!(marked.0.starts_with("pet_store_"), "{marked:?}");
    assert_eq!(marked.1, other);
    let own_mark = third.0.starts_with("pet_store_") && third.0 != marked.0;
    assert!(own_mark, "{third:?}");
    assert_eq!(third.1, "https://pets.example");
}

/// Row 18. The list says what is on, not what was once asked for.
#[tokio::test]
async fn the_list_shows_what_is_on_and_what_it_does_not_know() {
    let folder = TempDir::new().unwrap();
    let folder = folder.path();
    import("cap import", &pet_store(), folder, &[]).await;
    // As an import wrote it before files named their import.
    let old = VALID_YAML
        .replace("test_cap", "old")
        .replace("tags: []", "tags: [openapi, generated]")
        .replace("read_only: true", "read_only: false");
    std::fs::write(folder.join("old.yaml"), old).unwrap();
    let unknown = "1 generated file names no import; 1 of them can change data and is on";

    let (code, list) = access(folder, &[]);
    assert_eq!(code, Some(0), "{list}");
    let row = list.lines().find(|line| line.starts_with("pet_store "));
    let row = row.unwrap_or_else(|| panic!("no row: {list}"));
    for part in [ADDRESS, "read only", "1 on, 1 off"] {
        assert!(row.contains(part), "{part}: {row}");
    }
    assert!(list.contains(unknown), "{list}");

    // One tool is switched on by hand: the import is no longer read only.
    std::fs::rename(folder.join(OFF), folder.join(ON)).unwrap();
    let (_, list) = access(folder, &[]);
    assert!(list.contains("read and write"), "{list}");
    assert!(list.contains("2 on, 0 off"), "{list}");

    let (_, switched) = access(folder, &["pet_store", "read-only"]);
    assert!(switched.contains(unknown), "{switched}");

    let (code, refused) = access(folder, &["petstore", "read-only"]);
    assert_eq!(code, Some(1), "{refused}");
    assert!(refused.contains("pet_store"), "{refused}");
}

/// Row 19. The mark and the cache are two questions: an answer to OPTIONS
/// changes nothing, and it is not kept either.
#[tokio::test]
async fn the_method_decides_what_can_change_data() {
    let methods = [
        ("get", true, true),
        ("head", true, true),
        ("options", true, false),
        ("post", false, false),
        ("put", false, false),
        ("patch", false, false),
        ("delete", false, false),
        ("trace", false, false),
    ];
    let folder = TempDir::new().unwrap();
    let folder = folder.path();
    let ops: Vec<_> = methods
        .iter()
        .map(|(method, ..)| (*method, *method))
        .collect();
    import("cap import", &api("T", ADDRESS, &ops), folder, &[]).await;
    let mut wrong = Vec::new();
    for (method, reads, cached) in methods {
        let end = if reads { "" } else { ".off" };
        let file = std::fs::read_to_string(folder.join(format!("{method}.yaml{end}")));
        let has_cache = file.as_ref().map(|text| text.contains("\ncache:\n"));
        if has_cache.as_ref().ok() != Some(&cached) {
            wrong.push(format!("{method}: {has_cache:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}\n{:?}", tools(folder));
}
