// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The built program's `doctor` shows the saved sign-ins and only looks: it
//! encrypts nothing, makes no key and no folder.

#[path = "common/gateway_bin.rs"]
mod gateway_bin;

use std::path::Path;

use base64::Engine as _;
use mcp_gateway::gateway::test_helpers::write_owner_only;

const SIGN_IN: &str = r#"{"access_token":"token-marker"}"#;

/// The `saved-sign-ins` row of `doctor` in `home` with `config`.
fn row(home: &Path, config: &str) -> serde_json::Value {
    let path = home.join("gateway.yaml");
    write_owner_only(&path, config).expect("a config");
    let output = gateway_bin::command(home, gateway_bin::Inherit::Nothing)
        .args(["doctor", "--format", "json", "--config"])
        .arg(&path)
        .output()
        .expect("it runs");
    let shown = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(!shown.contains("token-marker"), "a token is printed");
    let report: serde_json::Value = serde_json::from_str(&shown).expect("JSON");
    let rows = report["checks"].as_array().expect("rows");
    let row = rows.iter().find(|row| row["label"] == "saved-sign-ins");
    row.expect("no saved-sign-ins row").clone()
}

#[test]
fn doctor_names_an_unencrypted_sign_in_and_leaves_it() {
    let home = tempfile::tempdir().expect("a home");
    let folder = home.path().join(".mcp-gateway").join("oauth");
    std::fs::create_dir_all(&folder).expect("the sign-in folder");
    let plain = folder.join("0123456789abcdef_tokens.json");
    write_owner_only(&plain, SIGN_IN).expect("a sign-in");
    let key = home.path().join("key");
    let text = base64::engine::general_purpose::STANDARD.encode([9; 32]);
    write_owner_only(&key, &text).expect("a key");

    // `files`, so that the `secret-store` row asks no password store either.
    let config = format!(
        "secrets:\n  store: files\n  sign_in_key: 'file:{}'\n",
        key.display()
    );
    let row = row(home.path(), &config);

    let detail = row["detail"].as_str().expect("text");
    assert!(detail.contains("0123456789abcdef_tokens.json"), "{detail}");
    assert!(detail.contains("encrypted=0"), "{detail}");
    assert!(!row.to_string().contains(&text), "the key is printed");
    let kept = std::fs::read_to_string(&plain).expect("the file is there");
    assert_eq!(kept, SIGN_IN);
    let files = std::fs::read_dir(&folder).expect("the folder").count();
    assert_eq!(files, 1, "doctor made a file");
}

/// A file lies where the folder should be, so nobody can list it.
#[test]
fn doctor_never_counts_zero_where_it_could_not_look() {
    let home = tempfile::tempdir().expect("a home");
    let gateway = home.path().join(".mcp-gateway");
    std::fs::create_dir(&gateway).expect("the gateway's folder");
    std::fs::write(gateway.join("oauth"), "no folder").expect("a file");
    let row = row(home.path(), "secrets:\n  store: files\n");
    let detail = row["detail"].as_str().expect("text");
    assert!(detail.contains("cannot be read"), "{detail}");
    assert!(!detail.contains("encrypted="), "{detail}");
    let hint = row["hint"].as_str().expect("a hint");
    assert!(hint.contains("run doctor as the user"), "{hint}");
    // What Windows finds wrong with the place itself comes first.
    #[cfg(windows)]
    assert!(hint.starts_with("lock directory "), "{hint}");
}

/// Only Windows judges the folder. Its repair comes before the missing key:
/// with a key alone there is still no sign-in.
#[cfg(windows)]
#[test]
fn doctor_warns_about_a_sign_in_folder_that_everyone_may_change() {
    let home = tempfile::tempdir().expect("a home");
    let folder = home.path().join(".mcp-gateway").join("oauth");
    std::fs::create_dir_all(&folder).expect("the sign-in folder");
    let granted = std::process::Command::new("icacls")
        .arg(&folder)
        .args(["/grant", "*S-1-1-0:(OI)(CI)M"])
        .output()
        .expect("icacls runs");
    assert!(granted.status.success(), "premise: the rights are set");

    let row = row(home.path(), "secrets:\n  store: files\n");

    let hint = row["hint"].as_str().expect("a hint");
    let at = |part: &str| {
        let found = hint.find(part);
        found.unwrap_or_else(|| panic!("{part:?} is not in: {hint}"))
    };
    let named = at(&folder.display().to_string());
    assert!(named < at("secrets.sign_in_key"), "{hint}");
}

#[test]
fn doctor_on_a_new_machine_makes_no_key_and_no_folder() {
    let home = tempfile::tempdir().expect("a home");
    let row = row(home.path(), "secrets:\n  store: files\n");
    let detail = row["detail"].as_str().expect("text");
    assert!(detail.contains("secrets.store"), "{detail}");
    let folder = home.path().join(".mcp-gateway").join("oauth");
    assert!(!folder.exists(), "doctor made the sign-in folder");
}
