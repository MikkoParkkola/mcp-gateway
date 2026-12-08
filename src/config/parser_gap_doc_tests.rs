// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Row W12: the security posture doc names the two parser gaps the wiping
//! owners cannot close, each by its own anchor, so one sentence can go
//! when its gap is closed without touching the other.

/// The paragraph that follows the anchor `<a id="{id}"></a>` in the posture
/// doc; the row fails when the anchor is missing.
fn anchored(id: &str) -> String {
    let path =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("docs/SECURITY_POSTURE.md");
    let doc = std::fs::read_to_string(&path).expect("the posture doc reads");
    // A CRLF checkout would otherwise have no LF-only blank line, and the
    // "paragraph" would run to the end of the doc.
    let doc = doc.replace("\r\n", "\n");
    let marker = format!("<a id=\"{id}\"></a>");
    let at = doc
        .find(&marker)
        .unwrap_or_else(|| panic!("the anchor {id} is missing"));
    doc[at + marker.len()..]
        .split("\n\n")
        .map(str::trim)
        .find(|paragraph| !paragraph.is_empty())
        .unwrap_or_default()
        .to_owned()
}

/// Class (i): the gateway overwrites its own env-file buffers, and the env
/// parser library's internal copies are not overwritten.
#[test]
fn w12_i_the_env_parser_gap_is_named() {
    let sentence = anchored("env-parser-buffers");
    assert!(
        sentence.contains("overwrites"),
        "says what the gateway wipes: {sentence}"
    );
    assert!(
        sentence.contains("dotenvy"),
        "names the library: {sentence}"
    );
    assert!(
        sentence.contains("not overwritten"),
        "states the gap: {sentence}"
    );
}

/// Class (ii): the gateway overwrites its whole-file buffers of gateway.yaml
/// and the grants file, and the copies the YAML parse makes of single values
/// are not overwritten.
#[test]
fn w12_ii_the_yaml_parse_copies_are_named() {
    let sentence = anchored("yaml-parse-copies");
    assert!(
        sentence.contains("gateway.yaml") && sentence.contains("grants"),
        "names the two files: {sentence}"
    );
    assert!(sentence.contains("pars"), "names the parse: {sentence}");
    assert!(
        sentence.contains("not overwritten"),
        "states the gap: {sentence}"
    );
}
