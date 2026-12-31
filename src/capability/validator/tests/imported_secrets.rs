// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! CAP-015: an old imported file that reads a gateway secret is pointed out.

use super::*;

/// The CAP-015 issues of a file with one header `template` and `tags`.
fn cap015(template: &str, tags: &str) -> Vec<Issue> {
    let yaml = format!(
        "name: imported\ndescription: Reads one endpoint.\nproviders:\n  primary:\n    config:\n      base_url: https://api.example.com\n      path: /v1\n      headers:\n        x-a: \"{template}\"\nmetadata:\n  tags: [{tags}]\n"
    );
    let cap: CapabilityDefinition = crate::yaml::from_str(&yaml).expect("parses");
    validate_capability_definition(&cap, None)
        .into_iter()
        .filter(|issue| issue.code == "CAP-015")
        .collect()
}

#[test]
fn an_imported_file_that_reads_a_secret_is_warned_about() {
    for template in ["{env.OTHER_TOKEN}", "Bearer {keychain.other}"] {
        let issues = cap015(template, "openapi, generated");
        assert_eq!(issues.len(), 1, "{template}: {issues:?}");
        assert_eq!(issues[0].severity, IssueSeverity::Warning, "{issues:?}");
        let message = &issues[0].message;
        assert!(
            message.contains("providers.primary.config.headers.x-a"),
            "{message}"
        );
    }
}

/// Guard: a secret in a hand-written file is ordinary, and so is an imported
/// file that reads none.
#[test]
fn other_files_are_not_warned_about() {
    assert!(cap015("{env.OTHER_TOKEN}", "search").is_empty());
    assert!(cap015("{x-a}", "openapi, generated").is_empty());
}
