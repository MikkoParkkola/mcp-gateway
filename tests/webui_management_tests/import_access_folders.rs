// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A switch says "is now" only if it saw every folder the gateway loads, and
//! it never touches an import the user did not mean.

use super::import_access::{ADDRESS, OFF, ON, access, api, import, pet_store, text, tools};
use super::*;

const SWITCH: &str = "/ui/api/imports/pet_store/access";

/// Imports the pet shop into `folder`, which is made first.
async fn shop_in(folder: &std::path::Path) {
    std::fs::create_dir_all(folder).unwrap();
    import("cap import", &pet_store(), folder, &[]).await;
    assert_eq!(tools(folder), [OFF, "good.yaml"]);
}

#[tokio::test]
async fn a_name_that_stands_for_two_addresses_switches_neither() {
    let root = TempDir::new().unwrap();
    shop_in(root.path()).await;
    let below = root.path().join("below");
    std::fs::create_dir(&below).unwrap();
    let elsewhere = "https://api.other.example/v1";
    let other = api("Pet Store", elsewhere, &[("delete", "drop_it")]);
    import("cap import", &other, &below, &[]).await;

    let (code, said) = access(root.path(), &["pet_store", "read-write"]);
    assert_eq!(code, Some(1), "{said}");
    let (state, _store) = make_app_state(root.path().to_str(), None).await;
    let body = json!({ "access": "read-write" });
    let router = create_router(state);
    let (status, answer) = send_json(&router, Method::POST, SWITCH, Some(body)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{answer}");
    for said in [said, answer.to_string()] {
        for part in [ADDRESS, elsewhere, "--directory"] {
            assert!(said.contains(part), "{part}: {said}");
        }
    }
    assert_eq!(tools(root.path()), [OFF, "good.yaml"]);
    assert_eq!(tools(&below), ["drop_it.yaml.off"]);

    // The advice works: that folder holds only one of them.
    let (code, said) = access(&below, &["pet_store", "read-write"]);
    assert_eq!(code, Some(0), "{said}");
    assert_eq!(tools(&below), ["drop_it.yaml"]);
    assert_eq!(tools(root.path()), [OFF, "good.yaml"]);
}

/// The gateway reads `.yml` too. Two files with one tool would be on.
#[tokio::test]
async fn a_tool_that_another_file_has_is_not_switched_on() {
    for other in ["delete_it.yml", "my_own.yaml"] {
        let root = TempDir::new().unwrap();
        shop_in(root.path()).await;
        let off = root.path().join("delete_it.yaml.off");
        std::fs::copy(&off, root.path().join(other)).unwrap();
        let (code, said) = access(root.path(), &["pet_store", "read-write"]);
        assert_eq!(code, Some(1), "{other}: {said}");
        assert!(off.exists() && said.contains(other), "{said}");
    }
}

/// Nobody can say which import such a file belongs to.
#[tokio::test]
async fn a_switch_beside_a_file_nobody_can_read_is_not_called_complete() {
    for value in ["read-only", "read-write"] {
        let root = TempDir::new().unwrap();
        shop_in(root.path()).await;
        std::fs::write(root.path().join("broken.yaml"), "a: [").unwrap();
        let (code, said) = access(root.path(), &["pet_store", value]);
        assert_eq!(code, Some(1), "{value}: {said}");
        assert!(said.contains("broken.yaml"), "{value}: {said}");
        assert!(!said.contains("is now"), "{value}: {said}");
    }
}

#[tokio::test]
async fn a_tool_nine_folders_down_is_switched() {
    let root = TempDir::new().unwrap();
    let deep = root.path().join("a/b/c/d/e/f/g/h/i");
    shop_in(&deep).await;
    let (code, said) = access(root.path(), &["pet_store", "read-write"]);
    assert_eq!(code, Some(0), "{said}");
    assert_eq!(tools(&deep), [ON, "good.yaml"]);
}

/// The gateway loads nothing from there, so there is nothing to say.
#[cfg(unix)]
#[tokio::test]
async fn a_link_out_of_the_folder_does_not_count() {
    let root = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();
    shop_in(root.path()).await;
    shop_in(outside.path()).await;
    std::os::unix::fs::symlink(outside.path(), root.path().join("linked")).unwrap();
    for (value, files) in [
        ("read-write", [ON, "good.yaml"]),
        ("read-only", [OFF, "good.yaml"]),
    ] {
        let (code, said) = access(root.path(), &["pet_store", value]);
        assert_eq!(code, Some(0), "{said}");
        assert!(
            said.contains("is now") && !said.contains("linked"),
            "{said}"
        );
        assert_eq!(tools(root.path()), files);
        assert_eq!(tools(outside.path()), [OFF, "good.yaml"]);
    }
}

/// The gateway loads the tool in it through the link, and it may be on.
#[cfg(unix)]
#[tokio::test]
async fn a_link_to_a_hidden_folder_is_named_and_read_only_is_not_called_complete() {
    let root = TempDir::new().unwrap();
    shop_in(root.path()).await;
    shop_in(&root.path().join(".hidden")).await;
    std::os::unix::fs::symlink(".hidden", root.path().join("linked")).unwrap();

    let (code, said) = access(root.path(), &["pet_store", "read-write"]);
    assert_eq!(code, Some(0), "{said}");
    assert!(said.contains("linked") && said.contains("is now"), "{said}");
    assert_eq!(tools(root.path()), [ON, "good.yaml"]);

    let (state, _store) = make_app_state(root.path().to_str(), None).await;
    let router = create_router(state);
    let (_, list) = send_json(&router, Method::GET, "/ui/api/imports", None).await;
    assert!(list["notes"].to_string().contains("linked"), "{list}");
    for (value, wanted) in [
        ("read-only", StatusCode::CONFLICT),
        ("read-write", StatusCode::OK),
    ] {
        let body = Some(json!({ "access": value }));
        let (status, answer) = send_json(&router, Method::POST, SWITCH, body).await;
        assert_eq!(status, wanted, "{answer}");
        assert!(
            answer["not_seen"].to_string().contains("linked"),
            "{answer}"
        );
    }

    let (code, said) = access(root.path(), &["pet_store", "read-only"]);
    assert_eq!(code, Some(1), "{said}");
    assert!(
        said.contains("linked") && !said.contains("is now"),
        "{said}"
    );
    assert_eq!(tools(root.path()), [OFF, "good.yaml"]);
}

#[cfg(unix)]
#[tokio::test]
async fn a_pipe_with_the_name_of_a_tool_is_named_and_never_opened() {
    let root = TempDir::new().unwrap();
    shop_in(root.path()).await;
    let pipe = root.path().join("pipe.yaml");
    let made = std::process::Command::new("mkfifo").arg(&pipe).status();
    assert!(made.unwrap().success());
    let (code, said) = access(root.path(), &[]);
    assert_eq!(code, Some(0), "{said}");
    assert!(
        said.contains("pipe.yaml") && said.contains("pet_store"),
        "{said}"
    );
}

#[tokio::test]
async fn an_apply_names_the_file_that_is_there() {
    let root = TempDir::new().unwrap();
    shop_in(root.path()).await;
    let said = import("import apply", &pet_store(), root.path(), &[]).await;
    let there = root.path().join(OFF);
    assert!(said.contains(text(&there)), "{said}");
}
