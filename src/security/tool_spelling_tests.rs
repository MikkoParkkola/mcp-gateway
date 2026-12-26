// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Which names a deny pattern holds for in another spelling.

use super::respelled;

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
