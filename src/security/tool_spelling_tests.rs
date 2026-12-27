// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Which names a deny pattern holds for in another spelling.

use super::respelled;
use crate::security::policy::{PolicyAction, ToolPolicy, ToolPolicyConfig};

#[test]
fn a_pattern_holds_for_other_spellings_at_word_starts() {
    for (pattern, name, holds) in [
        ("write_file", "WriteFile", true),
        ("write_file", "write.file-", true),
        ("write_file", "writeFiles", false),
        ("write_file", "overwrite_file", false),
        ("db_*", "dbRun", true),
        ("db_*", "DB_", true),
        ("db_*", "dbt_run", false),
        ("db_*", "db", false),
        ("db_*", "DBQUERY", false),
        ("db_*", "DBQuery", true),
        ("*_admin", "SQLAdmin", true),
        ("*_admin", "SQLADMIN", false),
        ("execute_*", "executeCommand", true),
        ("execute_*", "executed_queries", false),
        ("*_admin", "userAdmin", true),
        ("*_admin", "sysadmin", false),
        ("*_admin", "admin", false),
        ("list_s3_*", "listS3Buckets", true),
        ("list_s3_*", "listS3buckets", false),
        ("write*", "Writer", true),
        ("get_*_file", "getLogFile", true),
        ("get_*_file", "get_log_file", true),
        ("get_*_file", "getLogFiles", false),
        ("get_*_file", "get_file", false),
        ("get_*_file", "getFile", false),
        ("get_*", "get_file", true),
        // The first place the text fits is inside a word, the next is not.
        ("*_secret_*", "secretary_readSecretValue", true),
        ("*_secret_*", "readsecretvalue", false),
        ("srv:run", "SRV:Run", true),
        ("srv:run", "srvRun", false),
        // Non-ASCII text is compared as written.
        ("é_run", "éRun", true),
        ("é_run", "ÉRun", false),
    ] {
        assert_eq!(respelled(pattern, name), holds, "{pattern} {name}");
    }
}

#[test]
fn a_pattern_of_separators_or_a_lone_star_has_no_other_spelling() {
    for pattern in ["", "*", "**", "_*", "-", "*_*"] {
        for name in ["", "_", "read", "readFile", "a_b"] {
            assert!(!respelled(pattern, name), "{pattern} {name}");
        }
    }
}

/// Whether a word break shows between `before` and `word` when nothing
/// separates them: `dbQuery` and `DBQuery` show it, `DBQUERY` does not.
fn break_shows(before: &str, word: &str) -> bool {
    word.starts_with(char::is_uppercase)
        && (!before.ends_with(char::is_uppercase) || word[1..].starts_with(char::is_lowercase))
}

/// Every spelling of `words`: each word small, in capitals and capitalised,
/// each pair joined by every separator and by none. Beside each name, whether
/// each of its word breaks shows.
fn spellings(words: &[&str]) -> Vec<(String, Vec<bool>)> {
    let mut names = vec![(String::new(), Vec::new())];
    for (i, word) in words.iter().enumerate() {
        let joints: &[&str] = if i == 0 {
            &[""]
        } else {
            &[".", "_", "-", "/", ""]
        };
        let capitals = word.to_uppercase();
        let capitalised = format!("{}{}", &capitals[..1], &word[1..]);
        let mut longer = Vec::new();
        for (name, breaks) in &names {
            for joint in joints {
                for cased in [*word, &capitals, &capitalised] {
                    let mut breaks = breaks.clone();
                    if i > 0 {
                        breaks.push(!joint.is_empty() || break_shows(name, cased));
                    }
                    longer.push((format!("{name}{joint}{cased}"), breaks));
                }
            }
        }
        names = longer;
    }
    names
}

/// The helper and the real policy check agree with `holds` for `tool`.
fn assert_deny(deny: &str, policy: &ToolPolicy, tool: &str, holds: bool) {
    assert_eq!(respelled(deny, tool), holds, "{deny} {tool}");
    let refused = policy.check("srv", tool).is_err();
    assert_eq!(refused, holds, "policy: {deny} {tool}");
}

/// An exact deny holds for every spelling of its name. A pattern holds for
/// those that show the word break it is written with, and for no other.
#[test]
fn a_deny_holds_for_every_generated_spelling() {
    let denying = |deny: &str| {
        ToolPolicy::from_config(&ToolPolicyConfig {
            default_action: PolicyAction::Allow,
            deny: vec![deny.to_string()],
            use_default_deny: false,
            log_denied: false,
            ..ToolPolicyConfig::default()
        })
    };
    let mut generated = 0;
    for words in [
        &["search"][..],
        &["write", "file"],
        &["db", "query"],
        &["list", "s3", "buckets"],
        &["get", "log", "file"],
    ] {
        let names = spellings(words);
        generated += names.len();
        let exact = words.join("_");
        let policy = denying(&exact);
        for (name, _) in &names {
            assert_deny(&exact, &policy, name, true);
        }
        for cut in 1..words.len() {
            let pattern = format!("{}_*", words[..cut].join("_"));
            let policy = denying(&pattern);
            for (name, breaks) in &names {
                assert_deny(&pattern, &policy, name, breaks[cut - 1]);
            }
        }
    }
    // 3 + 2 * 45 + 2 * 675: a generator that made nothing would pass above.
    assert_eq!(generated, 1443);
}
