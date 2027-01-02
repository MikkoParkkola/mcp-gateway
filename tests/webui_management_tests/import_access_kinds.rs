// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The setting of an imported API where the routes differ: `import apply` with
//! its three kinds of document, `--force` and undo, and the web addresses.

use std::path::Path;

use super::import_access::{ADDRESS, OFF, ON, access, api, entry, import, pet_store, run, said};
use super::import_access::{text, tools};
use super::*;

/// A tool counts as there under either name, and only `--force` removes one.
#[tokio::test]
async fn an_import_without_force_leaves_the_other_name_alone() {
    let folder = TempDir::new().unwrap();
    let folder = folder.path();
    std::fs::write(folder.join(ON), "name: delete_it\n").unwrap();
    let (code, said) = apply("openapi", &pet_store(), folder, &[]);
    assert_ne!(code, Some(0), "{said}");
    assert_eq!(tools(folder), [ON], "{said}");
    let mine = std::fs::read_to_string(folder.join(ON)).unwrap();
    assert_eq!(mine, "name: delete_it\n");
    let (code, said) = apply("openapi", &pet_store(), folder, &["--force"]);
    assert_eq!(code, Some(0), "{said}");
    assert_eq!(tools(folder), [OFF, "good.yaml"], "{said}");
}

/// The undo is for the files of one import, as it wrote them.
#[cfg(unix)]
#[tokio::test]
async fn an_undo_leaves_what_is_not_from_this_import() {
    let folder = TempDir::new().unwrap();
    let folder = folder.path();
    let (code, said) = apply("openapi", &pet_store(), folder, &[]);
    assert_eq!(code, Some(0), "{said}");
    // A later import put its own tool there, and one file was edited.
    std::fs::write(folder.join(ON), "name: later\n").unwrap();
    std::fs::write(folder.join("good.yaml"), "name: mine\n").unwrap();
    let undo = said.split_once("ROLLBACK: ").expect("a command").1;
    let undo = undo.lines().next().unwrap();
    let ran = std::process::Command::new("sh").args(["-c", undo]).output();
    let ran = ran.unwrap();
    assert!(ran.status.success(), "{undo}");
    assert_eq!(tools(folder), [ON, "good.yaml"], "{undo}");
    let told = String::from_utf8(ran.stdout).unwrap();
    // The tool may have been switched since, so both of its names are tried.
    let kept: Vec<_> = told.lines().collect();
    assert_eq!(kept.len(), 2, "{told}");
    for name in [ON, "good.yaml"] {
        let line = format!("{name}: it changed after this import");
        assert!(told.contains(&line), "{told}");
    }
}

/// Without a program for the check nothing says whose the files are.
#[cfg(unix)]
#[tokio::test]
async fn an_undo_that_cannot_check_keeps_the_files_and_says_so() {
    let folder = TempDir::new().unwrap();
    let folder = folder.path();
    let (code, said) = apply("openapi", &pet_store(), folder, &[]);
    assert_eq!(code, Some(0), "{said}");
    let undo = said.split_once("ROLLBACK: ").expect("a command").1;
    let undo = undo.lines().next().unwrap();
    // Programs the command needs besides, and no other.
    let few = TempDir::new().unwrap();
    for name in ["cut", "rm"] {
        let there = [Path::new("/bin"), Path::new("/usr/bin")].map(|dir| dir.join(name));
        let there = there.iter().find(|path| path.exists()).unwrap();
        std::os::unix::fs::symlink(there, few.path().join(name)).unwrap();
    }
    let ran = std::process::Command::new("/bin/sh")
        .args(["-c", undo])
        .env("PATH", few.path())
        .output()
        .unwrap();
    let told = String::from_utf8(ran.stdout).unwrap();
    assert_eq!(tools(folder), [OFF, "good.yaml"], "{told}");
    assert_eq!(told.matches("sha256sum and shasum").count(), 2, "{told}");
}

/// The file that an import locks stays in the folder, and is no tool.
#[test]
fn nobody_is_shown_the_lock_of_an_import() {
    let folder = TempDir::new().unwrap();
    let folder = folder.path();
    let (code, mut shown) = apply("openapi", &pet_store(), folder, &[]);
    assert_eq!(code, Some(0), "{shown}");
    assert!(folder.join(".import.lock").exists());
    for (words, tool) in [
        (&["cap", "list", text(folder)][..], "good"),
        (&["cap", "access", "--directory", text(folder)], "pet_store"),
        // It names a tool only when something is wrong with it.
        (&["validate", text(folder)], ""),
    ] {
        let told = said(&run(words));
        assert!(told.contains(tool), "{words:?}: {told}");
        shown.push_str(&told);
    }
    assert!(!shown.contains("import.lock"), "{shown}");
}

/// `import apply` of `document`, one of `kind`, into `folder`.
fn apply(kind: &str, document: &Value, folder: &Path, more: &[&str]) -> (Option<i32>, String) {
    let work = TempDir::new().unwrap();
    let file = work.path().join("document.json");
    std::fs::write(&file, document.to_string()).unwrap();
    let mut args = vec!["import", "apply", "--kind", kind, text(&file)];
    args.extend(["--output", text(folder)]);
    args.extend(more);
    let out = run(&args);
    (out.status.code(), said(&out))
}

/// Row 12. A forced write follows the setting of its own run, and one tool never
/// ends with both names. It also replaces a file that was edited while it was off.
#[test]
fn a_forced_write_never_leaves_a_writing_tool_on_unasked() {
    let one = |method: &str| api("T", ADDRESS, &[(method, "a")]);
    let write = ["--force", "--access", "read-write"];
    let mut wrong = Vec::new();
    for (row, first, second, more, wanted) in [
        (
            "a DELETE for a GET",
            "get",
            "delete",
            &write[..1],
            "a.yaml.off",
        ),
        ("a GET for a DELETE", "delete", "get", &write[..1], "a.yaml"),
        ("asked for", "get", "delete", &write[..], "a.yaml"),
        (
            "an edited file",
            "delete",
            "delete",
            &write[..1],
            "a.yaml.off",
        ),
        ("both names", "both", "delete", &write[..1], "a.yaml.off"),
    ] {
        let folder = TempDir::new().unwrap();
        let folder = folder.path();
        apply(
            "openapi",
            &one(if first == "both" { "get" } else { first }),
            folder,
            &[],
        );
        let edited = [
            ("an edited file", "a.yaml.off"),
            ("both names", "a.yaml.off"),
        ];
        if let Some((_, name)) = edited.iter().find(|(of, _)| *of == row) {
            std::fs::write(folder.join(name), "# mine\n").unwrap();
        }
        let (code, said) = apply("openapi", &one(second), folder, more);
        let names = tools(folder);
        let file = std::fs::read_to_string(folder.join(wanted)).unwrap_or_default();
        let method = format!("method: {}", second.to_uppercase());
        if code != Some(0) || names != [wanted] || !file.contains(&method) {
            wrong.push(format!("{row}: {code:?} {names:?}\n{said}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Row 12b. A tool file may end in `.yml` as well, and then the gateway would
/// load the old tool beside the new one.
#[test]
fn a_forced_write_replaces_a_yml_file_too() {
    let mut wrong = Vec::new();
    for old in ["a.yml", "a.yml.off"] {
        for (method, wanted) in [("delete", "a.yaml.off"), ("get", "a.yaml")] {
            let folder = TempDir::new().unwrap();
            let folder = folder.path();
            std::fs::write(folder.join(old), "name: a\n").unwrap();
            let document = api("T", ADDRESS, &[(method, "a")]);
            let (code, said) = apply("openapi", &document, folder, &["--force"]);
            let left = [old, wanted].map(|name| folder.join(name).exists());
            if code != Some(0) || left != [false, true] {
                wrong.push(format!("{old}, then {method}: {code:?} {left:?}\n{said}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// What `folder` holds: each name, and the text of a file. Without the lock.
fn held(folder: &Path) -> Vec<(String, Option<String>)> {
    let entries = std::fs::read_dir(folder).unwrap().map(|entry| {
        let entry = entry.unwrap();
        let name = entry.file_name().to_string_lossy().into_owned();
        (name, std::fs::read_to_string(entry.path()).ok())
    });
    let mut held: Vec<_> = entries.filter(|(name, _)| name != ".import.lock").collect();
    held.sort();
    held
}

/// A file can have a tool's name and hold something else. Only its owner can
/// say whether it may go, so nothing at all is written or removed.
#[test]
fn a_forced_write_refuses_a_file_that_is_not_that_tool() {
    let mut wrong = Vec::new();
    // Without a text it is a folder.
    for (name, text) in [
        ("a.yml", Some("name: my_own\n")),
        ("a.yml", None),
        ("a.yaml.off", Some("# no name\n")),
        ("a.yml.off", Some("name: [a\n")),
        // The tool before it has no conflict.
        ("b.yml", Some("name: my_own\n")),
    ] {
        let folder = TempDir::new().unwrap();
        let folder = folder.path();
        std::fs::write(folder.join("a.yaml"), "name: a\n").unwrap();
        match text {
            Some(text) => std::fs::write(folder.join(name), text).unwrap(),
            None => std::fs::create_dir(folder.join(name)).unwrap(),
        }
        let before = held(folder);
        let document = api("T", ADDRESS, &[("get", "a"), ("get", "b")]);
        let (code, said) = apply("openapi", &document, folder, &["--force"]);
        let after = held(folder);
        let told = said.contains(name) && said.contains("move or rename");
        if code == Some(0) || after != before || !told {
            wrong.push(format!("{name}, {text:?}: {code:?} {after:?}\n{said}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn a_forced_write_replaces_every_other_file_of_its_tool() {
    let folder = TempDir::new().unwrap();
    let folder = folder.path();
    for name in ["a.yml", "a.yaml.off", "a.yml.off"] {
        std::fs::write(folder.join(name), "name: a\n").unwrap();
    }
    let document = api("T", ADDRESS, &[("get", "a")]);
    let (code, said) = apply("openapi", &document, folder, &["--force"]);
    assert_eq!(code, Some(0), "{said}");
    let mut names: Vec<_> = held(folder).into_iter().map(|(name, _)| name).collect();
    names.retain(|name| !name.ends_with(".manifest.json"));
    assert_eq!(names, ["a.yaml"], "{said}");
}

/// Row 14. The printed command works before a switch and after it.
#[cfg(unix)]
#[test]
fn the_undo_command_removes_a_tool_under_either_name() {
    let mut wrong = Vec::new();
    for switched in [false, true] {
        let folder = TempDir::new().unwrap();
        let folder = folder.path();
        let (_, applied) = apply("openapi", &pet_store(), folder, &[]);
        if switched {
            let (code, said) = access(folder, &["pet_store", "read-write"]);
            if code != Some(0) || tools(folder) != [ON, "good.yaml"] {
                wrong.push(format!("the switch: {code:?} {said}"));
            }
        } else if tools(folder) != [OFF, "good.yaml"] {
            wrong.push(format!("the import: {:?}\n{applied}", tools(folder)));
        }
        let files = std::fs::read_dir(folder).unwrap();
        let mut paths = files.map(|file| file.unwrap().path());
        let manifest = paths.find(|path| text(path).ends_with(".manifest.json"));
        let manifest = std::fs::read_to_string(manifest.expect("a manifest")).unwrap();
        let manifest: Value = serde_json::from_str(&manifest).unwrap();
        let command = manifest["rollback"]["command"].as_str().expect("a command");
        let ran = std::process::Command::new("sh")
            .args(["-c", command])
            .output();
        let ran = ran.expect("sh starts");
        if !ran.status.success() || !tools(folder).is_empty() {
            wrong.push(format!(
                "switched: {switched}: {command}\n{:?}",
                tools(folder)
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A document of GraphQL calls: each its name, its declared type and its text.
fn graphql(endpoint: &str, calls: &[(&str, &str, &str)]) -> Value {
    let calls = calls.iter().map(|(name, declared, query)| {
        json!({ "name": name, "operation_type": declared, "query": query })
    });
    json!({ "endpoint": endpoint, "operations": calls.collect::<Vec<_>>() })
}

fn postman(raw: &str, method: &str) -> Value {
    json!({
        "info": { "name": "Items", "_postman_id": "1" },
        "item": [{ "name": "Items", "request": { "method": method, "url": { "raw": raw } } }],
    })
}

/// Row 16 for the other two kinds. A key can stand in an address, so what the
/// entry keeps ends before the query.
#[test]
fn the_other_kinds_name_their_address_without_its_query() {
    let call = [("Viewer", "query", "query Viewer { viewer { login } }")];
    let mut wrong = Vec::new();
    for (kind, document, wanted) in [
        (
            "graphql",
            graphql("https://api.example.test/graphql?key=SECRET", &call),
            "https://api.example.test/graphql",
        ),
        (
            "postman",
            postman("https://api.example.test/items?key=SECRET", "GET"),
            "https://api.example.test/items",
        ),
    ] {
        let folder = TempDir::new().unwrap();
        let (code, said) = apply(kind, &document, folder.path(), &[]);
        let names = tools(folder.path());
        let entries: Vec<_> = names
            .iter()
            .map(|name| entry(&folder.path().join(name)))
            .collect();
        let good = matches!(entries.as_slice(), [(name, address)] if !name.is_empty() && address == wanted);
        if !good {
            wrong.push(format!("{kind}: {code:?} {names:?} {entries:?}\n{said}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Row 20. What a document declares does not count when the text says more.
#[test]
fn a_graphql_call_only_reads_when_its_text_says_so_too() {
    let calls = [
        ("plain", "query", "query A { viewer { login } }"),
        ("declared", "mutation", "mutation B { drop }"),
        ("disguised", "query", "mutation C { drop }"),
        ("in_capitals", "query", "MUTATION D { drop }"),
        ("listens", "query", "subscription E { news }"),
    ];
    let folder = TempDir::new().unwrap();
    let document = graphql("https://api.example.test/graphql", &calls);
    let (_, said) = apply("graphql", &document, folder.path(), &[]);
    let mut on = tools(folder.path());
    on.retain(|name| !name.contains(".off"));
    assert_eq!(on, ["plain.yaml"], "{said}");
    assert_eq!(tools(folder.path()).len(), calls.len(), "{said}");
}

/// Row 21. The loader's checks come before the writing for these kinds as well.
#[test]
fn a_graphql_tool_that_would_not_load_gets_no_file() {
    let query = "query A { viewer { login } }";
    let calls = [("good", "query", query), ("bad", "query", query)];
    let mut document = graphql("https://api.example.test/graphql", &calls);
    document["operations"][1]["variables_schema"] = json!("text");
    let folder = TempDir::new().unwrap();
    let (_, said) = apply("graphql", &document, folder.path(), &[]);
    assert_eq!(tools(folder.path()), ["good.yaml"], "{said}");
    assert!(said.contains("bad") && said.contains("CAP-003"), "{said}");
}

/// Row 17. Only what the YAML reader finds in the right place counts.
#[tokio::test]
async fn text_in_a_description_joins_no_import_and_a_broken_file_is_named() {
    let folder = TempDir::new().unwrap();
    let folder = folder.path();
    import("cap import", &pet_store(), folder, &[]).await;
    let claims = format!("import: {{ name: pet_store, address: \"{ADDRESS}\" }}");
    let stranger = VALID_YAML
        .replace("read_only: true", "read_only: false")
        .replace(
            "Test capability for integration tests",
            &format!("'{claims}'"),
        );
    let twice = std::fs::read_to_string(folder.join(OFF)).expect("a tool that is off");
    let twice = format!("{twice}\nmetadata:\n  read_only: true\n");
    std::fs::write(folder.join("test_cap.yaml.off"), &stranger).unwrap();
    std::fs::write(folder.join("twice.yaml.off"), &twice).unwrap();

    let (_, said) = access(folder, &["pet_store", "read-write"]);

    let wanted = [ON, "good.yaml", "test_cap.yaml.off", "twice.yaml.off"];
    assert_eq!(tools(folder), wanted, "{said}");
    assert!(said.contains("twice.yaml.off"), "{said}");
}

/// Row 8. The page changes the setting of a whole import, both ways.
#[tokio::test]
async fn the_web_page_lists_the_imports_and_switches_one() {
    let folder = TempDir::new().unwrap();
    let folder = folder.path();
    import("cap import", &pet_store(), folder, &[]).await;
    let (state, _store) = make_app_state(folder.to_str(), None).await;
    let router = create_router(state);
    let (status, list) = send_json(&router, Method::GET, "/ui/api/imports", None).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    let shown = list.to_string();
    for part in ["pet_store", ADDRESS, "read-only"] {
        assert!(shown.contains(part), "{part}: {list}");
    }
    let path = "/ui/api/imports/pet_store/access";
    for (value, file) in [("read-write", ON), ("read-only", OFF)] {
        let body = Some(json!({ "access": value }));
        let (status, answer) = send_json(&router, Method::POST, path, body).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        assert_eq!(tools(folder), [file, "good.yaml"], "{answer}");
    }
    let body = Some(json!({ "access": "read-write" }));
    let unknown = "/ui/api/imports/petstore/access";
    let (status, answer) = send_json(&router, Method::POST, unknown, body).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{answer}");
}

/// Row 23. An older command still uses the old address and cannot ask.
#[tokio::test]
async fn the_old_address_imports_read_only_and_both_pages_use_the_new_one() {
    let folder = TempDir::new().unwrap();
    let (state, _store) = make_app_state(folder.path().to_str(), None).await;
    let body = json!({ "spec": pet_store().to_string() });
    let old = "/ui/api/import/openapi";
    let (status, answer) = send_json(&create_router(state), Method::POST, old, Some(body)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(tools(folder.path()), [OFF, "good.yaml"], "{answer}");
    for (page, source) in [
        ("classic", include_str!("../../src/gateway/ui/index.html")),
        (
            "new",
            include_str!("../../src/gateway/ui/shell/overview.js"),
        ),
    ] {
        assert!(source.contains("/ui/api/imports"), "the {page} page");
    }
}
