// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! R3: the characters display cleaning drops, checked against the one table
//! the web UI's environment field also cleans by
//! (ui-tests/fixtures/hidden-chars.json). A change to `is_hidden_char` fails
//! here until the table moves with it, and the table's own spec row then
//! fails until the browser cleaner follows.

use super::is_hidden_char;

/// Maximal runs of code points for which `is_hidden_char` holds, in order.
fn hidden_runs() -> Vec<(u32, u32)> {
    let mut runs: Vec<(u32, u32)> = Vec::new();
    for c in (0..=0x0010_FFFF_u32).filter_map(char::from_u32) {
        if !is_hidden_char(c) {
            continue;
        }
        let point = u32::from(c);
        match runs.last_mut() {
            Some(run) if run.1 + 1 == point => run.1 = point,
            _ => runs.push((point, point)),
        }
    }
    runs
}

/// The table's runs, as written.
fn table_runs() -> Vec<(u32, u32)> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/ui-tests/fixtures/hidden-chars.json"
    );
    let text = std::fs::read_to_string(path).expect("the hidden-character table");
    let doc: serde_json::Value = serde_json::from_str(&text).expect("the table is JSON");
    doc["ranges"]
        .as_array()
        .expect("a ranges list")
        .iter()
        .map(|pair| {
            let bound = |i: usize| {
                pair[i]
                    .as_u64()
                    .and_then(|n| u32::try_from(n).ok())
                    .expect("a code point")
            };
            (bound(0), bound(1))
        })
        .collect()
}

#[test]
fn r3_the_hidden_character_table_matches_the_rust_rule() {
    assert_eq!(table_runs(), hidden_runs());
}
