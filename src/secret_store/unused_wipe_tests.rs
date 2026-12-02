// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Row W11: the unused-secret scan zeroes what it read. Each source file
//! leaves two owners of its length (the bytes read and their lower-cased
//! copy), and every owner the scan made is zeroed by the time it returns.

use std::path::{Path, PathBuf};

use super::{Naming, NamingSources, naming};
use crate::wiped_bytes::{probe_allocations, probe_any_holds, probe_reset, probe_wipe_at};

/// Writes `text` to `dir/name`, readable by its owner only on every platform.
fn private(dir: &Path, name: &str, text: &str) -> PathBuf {
    let path = dir.join(name);
    crate::gateway::test_helpers::write_owner_only(&path, text).expect("write owner-only");
    path
}

/// The scan's sources: one config, one env file, nothing else.
fn sources(dir: &Path, config: PathBuf, env: PathBuf) -> NamingSources {
    NamingSources {
        config,
        env_files: vec![env],
        env_values: Vec::new(),
        process_env: Vec::new(),
        capability_dirs: Vec::new(),
        entries_dir: dir.join("entries"),
    }
}

/// How many owners made since the reset were zeroed at `len` bytes; panics
/// when an owner was never zeroed, or kept data. Counted per address, so an
/// address the allocator reused needs one zeroed wipe for each owner it held:
/// one wipe never stands in for two owners.
fn zeroed_owners_of(len: usize) -> usize {
    let wipes = crate::wiped_bytes::probe_wipes();
    let mut owners = std::collections::BTreeMap::<usize, usize>::new();
    for (addr, _) in probe_allocations() {
        *owners.entry(addr).or_default() += 1;
    }
    let mut count = 0;
    for (addr, held) in owners {
        let here: Vec<_> = wipes.iter().filter(|w| w.addr == addr).collect();
        assert!(
            here.len() >= held,
            "{held} owner(s) at {addr:#x}, {} zeroed",
            here.len()
        );
        assert!(
            here.iter().all(|w| w.bytes.iter().all(|b| *b == 0)),
            "an owner at {addr:#x} kept data"
        );
        count += here.iter().filter(|w| w.bytes.len() == len).count();
    }
    count
}

const SUFFIX: &str = "0123456789abcdef";

/// W11 (i): a full scan. The env file names the entry, so the answer is
/// `Named` as before; both files leave two zeroed owners and no marker.
#[test]
fn w11_i_a_scan_zeroes_both_files_and_their_lowered_copies() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config_text = "server:\n  name: W11-CONFIG-MARKER\n";
    let env_text = format!("W11_ENV=W11-ENV-MARKER mcp-gateway.w11.1.{SUFFIX} padding\n");
    assert_ne!(
        config_text.len(),
        env_text.len(),
        "the lengths tell the files apart"
    );
    let config = private(dir.path(), "gateway.yaml", config_text);
    let env = private(dir.path(), "a.env", &env_text);

    probe_reset();
    let answer = naming(
        &sources(dir.path(), config, env),
        &format!("mcp-gateway.w11.2.{SUFFIX}"),
    );
    assert_eq!(answer, Ok(Naming::Named), "the scan's answer is unchanged");
    assert_eq!(
        zeroed_owners_of(config_text.len()),
        2,
        "the config: read and lowered"
    );
    assert_eq!(
        zeroed_owners_of(env_text.len()),
        2,
        "the env file: read and lowered"
    );
    for marker in [
        "W11-CONFIG-MARKER",
        "w11-config-marker",
        "W11-ENV-MARKER",
        "w11-env-marker",
    ] {
        assert!(
            !probe_any_holds(marker.as_bytes()),
            "no record shows {marker}"
        );
    }
}

/// W11 (ii): the config does not parse, so the scan stops early; what it
/// had read by then is zeroed all the same.
#[test]
fn w11_ii_an_early_return_zeroes_what_was_read() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config_text = "server: [W11-EARLY-MARKER, {unclosed\n";
    let config = private(dir.path(), "gateway.yaml", config_text);
    let env = private(dir.path(), "a.env", "W11_UNREAD=1\n");

    probe_reset();
    let answer = naming(
        &sources(dir.path(), config, env),
        &format!("mcp-gateway.w11.2.{SUFFIX}"),
    );
    assert!(answer.is_err(), "a config that does not parse refuses");
    assert_eq!(
        zeroed_owners_of(config_text.len()),
        2,
        "the config: read and lowered"
    );
    assert!(!probe_any_holds(b"W11-EARLY-MARKER"));
    assert!(!probe_any_holds(b"w11-early-marker"));
}

/// Every string's buffer address in `value`, keys included, at any depth.
fn string_addresses(value: &serde_json::Value, out: &mut Vec<usize>) {
    match value {
        serde_json::Value::String(text) => out.push(text.as_ptr() as usize),
        serde_json::Value::Array(items) => {
            for item in items {
                string_addresses(item, out);
            }
        }
        serde_json::Value::Object(map) => {
            for (key, item) in map {
                out.push(key.as_ptr() as usize);
                string_addresses(item, out);
            }
        }
        _ => {}
    }
}

/// W11 (iii): the helper consumes the tree. Markers sit as values and as
/// keys, at the top and nested in an array and an inner object; once the
/// helper has the tree and its scalar list is gone, each original string's
/// own buffer is zeroed. A tree the test built: the YAML seam's copies are
/// out of this row's reach.
#[test]
fn w11_iii_take_strings_zeroes_the_trees_own_strings() {
    let tree = serde_json::json!({
        "W11-TOP-KEY": "W11-TOP-VALUE",
        "list": ["W11-IN-ARRAY", {"W11-DEEP-KEY": "W11-DEEP-VALUE"}],
    });
    let mut addresses = Vec::new();
    string_addresses(&tree, &mut addresses);
    probe_reset();
    let mut scalars = Vec::new();
    super::take_strings(tree, &mut scalars);
    drop(scalars);
    for addr in addresses {
        let wipe = probe_wipe_at(addr).unwrap_or_else(|| panic!("string at {addr:#x} not zeroed"));
        assert!(
            wipe.bytes.iter().all(|b| *b == 0),
            "string at {addr:#x} kept data"
        );
    }
}
