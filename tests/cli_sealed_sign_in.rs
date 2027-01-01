// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `cap test` and `tool invoke` use the key that the config names for saved
//! sign-ins. The sign-in here is past its end and cannot be renewed, so each
//! call stops before it reaches the network.

#[path = "common/gateway_bin.rs"]
mod gateway_bin;

use std::path::{Path, PathBuf};
use std::process::Stdio;

use base64::Engine as _;
use mcp_gateway::gateway::test_helpers::write_owner_only;
use sha2::{Digest as _, Sha256};

const PROVIDER: &str = "cliprobe";

const CAPABILITY: &str = "name: sealed_probe
description: probe
schema:
  input:
    type: object
    properties: {}
auth:
  required: true
  type: bearer
  key: oauth:cliprobe
providers:
  primary:
    service: rest
    config:
      base_url: https://capability.invalid
      path: /items
      method: GET
";

struct Home {
    dir: tempfile::TempDir,
    config: PathBuf,
    capability: PathBuf,
    plain: PathBuf,
    sealed: PathBuf,
}

impl Home {
    /// A home with an unencrypted sign-in and a config that names a key.
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("a home");
        let root = dir.path();
        let folder = root.join(".mcp-gateway").join("oauth");
        std::fs::create_dir_all(&folder).expect("the sign-in folder");
        let hash = Sha256::digest(format!("{PROVIDER}:{PROVIDER}"));
        let name = hex::encode(&hash[..8]);
        let plain = folder.join(format!("{name}_tokens.json"));
        write_owner_only(&plain, r#"{"access_token":"a","expires_at":1}"#).expect("a sign-in");
        let key = root.join("key");
        let text = base64::engine::general_purpose::STANDARD.encode([9; 32]);
        write_owner_only(&key, text).expect("a key");
        let config = root.join("gateway.yaml");
        let text = format!("secrets:\n  sign_in_key: 'file:{}'\n", key.display());
        write_owner_only(&config, text).expect("a config");
        let caps = root.join("caps");
        std::fs::create_dir(&caps).expect("a folder");
        let capability = caps.join("sealed_probe.yaml");
        std::fs::write(&capability, CAPABILITY).expect("a capability");
        Self {
            sealed: folder.join(format!("{name}_sign_in.sealed.json")),
            dir,
            config,
            capability,
            plain,
        }
    }

    /// `cap test` or `tool invoke` with `config`; what it prints.
    fn call(&self, command: &str, config: &Path) -> String {
        let file = self.capability.to_str().expect("utf-8");
        let caps = self.capability.parent().unwrap().to_str().expect("utf-8");
        let args = match command {
            "cap test" => vec!["cap", "test", file, "--args", "{}"],
            _ => vec!["tool", "invoke", "sealed_probe", "-C", caps],
        };
        let out = gateway_bin::command(self.dir.path(), gateway_bin::Inherit::Environment)
            .stdin(Stdio::null())
            .arg("--config")
            .arg(config)
            .args(args)
            .output()
            .expect("it runs");
        assert!(!out.status.success(), "{command} succeeded");
        String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned()
    }
}

/// The first call encrypts the sign-in, the second opens the encrypted one.
#[test]
fn both_commands_open_an_encrypted_sign_in() {
    for command in ["cap test", "tool invoke"] {
        let home = Home::new();
        home.call(command, &home.config);
        assert!(home.sealed.exists(), "{command}: not encrypted");
        assert!(!home.plain.exists(), "{command}: the old file stayed");
        let said = home.call(command, &home.config);
        assert!(said.contains("is expired"), "{command}: it was not opened");
    }
}

#[test]
fn both_commands_name_a_config_that_cannot_be_loaded() {
    for command in ["cap test", "tool invoke"] {
        let home = Home::new();
        let broken = home.dir.path().join("broken.yaml");
        write_owner_only(&broken, "server: [not: valid\n").expect("a config");
        let said = home.call(command, &broken);
        assert!(said.contains("broken.yaml"), "{command}: no file is named");
        assert!(!said.contains("is expired"), "{command}: it went on");
    }
}
