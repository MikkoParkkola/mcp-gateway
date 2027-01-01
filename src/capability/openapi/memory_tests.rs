// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What the conversion of a large document costs in memory, measured.
//!
//! No such document is in the repository. Put one file into `import-document/`
//! and run this test alone: the peak of a process never falls, so each document
//! needs a process of its own.

use serde_json::Value;

use super::OpenApiConverter;

/// What a conversion may cost.
const LIMIT_KIB: u64 = 640 * 1024;

/// A value of `/proc/self/status`, in KiB.
fn status(name: &str) -> u64 {
    let text = std::fs::read_to_string("/proc/self/status").expect("Linux");
    let line = text.lines().find_map(|line| line.strip_prefix(name));
    let number = line.and_then(|rest| rest.split_whitespace().nth(1));
    number.expect("the line").parse().expect("a number")
}

/// Methods under paths, counted without the document reader.
fn operations(content: &str) -> usize {
    const METHODS: [&str; 8] = [
        "get", "post", "put", "patch", "delete", "head", "options", "trace",
    ];
    let document: Value = serde_json::from_str(content)
        .unwrap_or_else(|_| crate::yaml::from_str(content).expect("JSON or YAML"));
    let paths = document["paths"].as_object().expect("paths");
    let items = paths.iter().filter(|(path, _)| !path.starts_with("x-"));
    items
        .map(|(path, item)| {
            assert!(
                item.get("$ref").is_none(),
                "{path}: not counted by reference"
            );
            let item = item.as_object().expect("a path item");
            let known = |key: &&String| METHODS.contains(&key.to_ascii_lowercase().as_str());
            item.keys().filter(known).count()
        })
        .sum()
}

#[test]
#[ignore = "measures the one document put into import-document/ by hand"]
fn a_large_document_costs_at_most_640_mib() {
    let mut files = std::fs::read_dir("import-document").expect("the folder");
    let file = files.next().expect("one document").expect("readable");
    assert!(files.next().is_none(), "one document for each process");
    let content = std::fs::read_to_string(file.path()).expect("text");
    let digest = crate::hashing::sha256_hex(content.as_bytes());

    let before = status("VmRSS");
    let start = std::time::Instant::now();
    let converted = OpenApiConverter::new().report_string(&content);
    let took = start.elapsed();
    let peak = status("VmHWM");
    let cost = peak.saturating_sub(before);
    println!(
        "sha256 {digest}, {} bytes, debug build {}: {before} KiB before, peak {peak}, cost {cost}, \
         {took:?}",
        content.len(),
        cfg!(debug_assertions)
    );

    match converted {
        Ok(converted) => {
            let report = serde_json::to_value(&converted.not_imported).expect("JSON");
            let skipped = usize::try_from(report["total"].as_u64().expect("a number")).unwrap();
            println!(
                "{} tools\n{}",
                converted.tools.len(),
                converted.not_imported
            );
            assert_eq!(converted.tools.len() + skipped, operations(&content));
        }
        Err(error) => {
            let error = error.to_string();
            println!("refused: {error}");
            assert!(error.contains("640 MiB"), "{error}");
        }
    }
    assert!(cost <= LIMIT_KIB, "{cost} KiB");
}
