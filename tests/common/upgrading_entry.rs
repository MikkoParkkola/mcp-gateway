// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! An upgrade entry's text wherever it lives: its pending `upgrading.d/`
//! fragment, or the numbered guide once release preparation has folded the
//! fragments in and deleted them. A row that pins an entry's words reads it
//! here, so the fold cannot turn it red.
#![allow(dead_code, reason = "each test crate uses part of this helper")]

use std::path::Path;

fn read(path: &Path) -> String {
    std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
        .replace("\r\n", "\n")
}

/// The guide the rows judge: with `UPGRADING_DOC` set (CI's dry run of the
/// fold), that guide alone, since it already numbers every fragment.
fn sources() -> (String, Vec<String>) {
    match std::env::var_os("UPGRADING_DOC").filter(|p| !p.is_empty()) {
        Some(folded) => (read(Path::new(&folded)), Vec::new()),
        None => committed(),
    }
}

/// The committed guide and the pending fragments, CRLF normalised. No fragment
/// after the fold; the published crate then has no `upgrading.d` folder at all.
pub fn committed() -> (String, Vec<String>) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut paths: Vec<_> = std::fs::read_dir(root.join("upgrading.d"))
        .into_iter()
        .flatten()
        .map(|entry| entry.expect("upgrading.d entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "md"))
        .collect();
    paths.sort();
    let fragments = paths.iter().map(|path| read(path)).collect();
    (read(&root.join("docs/UPGRADING-4.0.md")), fragments)
}

/// Everything the upgrade guide says or will say.
pub fn everything() -> String {
    let (guide, fragments) = sources();
    std::iter::once(guide)
        .chain(fragments)
        .collect::<Vec<_>>()
        .join("\n")
}

/// The entry titled `title`: its summary cells and its section.
pub fn entry(title: &str) -> String {
    let (guide, fragments) = sources();
    find(&guide, &fragments, title)
        .unwrap_or_else(|| panic!("no upgrade entry titled {title:?}, pending or numbered"))
}

/// `entry` over given texts. A pending fragment is the whole file; a numbered
/// entry is its summary row and its section.
pub fn find(guide: &str, fragments: &[String], title: &str) -> Option<String> {
    let heading = format!("## {title}");
    if let Some(text) = fragments.iter().find(|t| t.lines().any(|l| l == heading)) {
        return Some(text.clone());
    }
    let lines: Vec<&str> = guide.lines().collect();
    let (start, number) = lines.iter().enumerate().find_map(|(at, line)| {
        let (number, rest) = line.strip_prefix("## ")?.split_once(". ")?;
        (rest == title && number.bytes().all(|b| b.is_ascii_digit())).then_some((at, number))
    })?;
    let end = lines[start + 1..]
        .iter()
        .position(|l| l.starts_with("## "))
        .map_or(lines.len(), |n| start + 1 + n);
    let row = lines
        .iter()
        .find(|l| l.starts_with(&format!("| {number} |")))?;
    Some(format!("{row}\n\n{}\n", lines[start..end].join("\n")))
}
