// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Every capability in the catalogue has a label, and the label of one that
//! sends accounts for every argument it takes.

use std::collections::BTreeSet;
use std::path::Path;

use data_exits::{Reach, shipped, shipped_tools};

/// `(name, input arguments)` of every definition under `dir`. The files share
/// one layout, so the names are read by their indentation.
fn catalogue(dir: &Path, out: &mut Vec<(String, Vec<String>)>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            catalogue(&path, out);
        } else if path.extension().is_some_and(|e| e == "yaml") {
            let text = std::fs::read_to_string(&path).unwrap();
            let name = text.lines().find_map(|l| l.strip_prefix("name:")).unwrap();
            let arguments = text
                .lines()
                .skip_while(|l| *l != "  input:")
                .skip_while(|l| *l != "    properties:")
                .skip(1)
                .take_while(|l| l.is_empty() || l.starts_with("     ") || l.starts_with("    #"))
                .filter_map(|l| l.strip_prefix("      "))
                .filter(|l| !l.starts_with([' ', '#']))
                .filter_map(|l| l.split_once(':'))
                .map(|(key, _)| key.trim_matches('"').to_owned())
                .collect();
            out.push((name.trim().trim_matches('"').to_owned(), arguments));
        }
    }
}

#[test]
fn every_capability_is_labelled_in_full() {
    let mut found = Vec::new();
    catalogue(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("../../capabilities"),
        &mut found,
    );
    assert!(found.len() > 100, "the catalogue was not found");
    let mut problems = Vec::new();
    for (name, arguments) in &found {
        let Some(label) = shipped(name) else {
            problems.push(format!("{name}: no label"));
            continue;
        };
        if label.to.is_empty() && label.reach() == Reach::Service {
            continue;
        }
        for argument in arguments {
            let listed = label
                .to
                .keys()
                .chain(&label.text)
                .chain(&label.other)
                .any(|path| path.split('.').next() == Some(argument));
            if !listed {
                problems.push(format!("{name}: argument {argument} is in no list"));
            }
        }
        for path in label.to.keys().chain(&label.text).chain(&label.other) {
            let top = path.split('.').next().unwrap().to_owned();
            if !arguments.contains(&top) {
                problems.push(format!("{name}: no argument {top}"));
            }
        }
    }
    assert!(problems.is_empty(), "{problems:#?}");
    let names: BTreeSet<_> = found.iter().map(|(name, _)| name.as_str()).collect();
    let stale: Vec<_> = shipped_tools()
        .into_iter()
        .filter(|t| !names.contains(t))
        .collect();
    assert!(
        stale.is_empty(),
        "labels for capabilities that are gone: {stale:?}"
    );
}
