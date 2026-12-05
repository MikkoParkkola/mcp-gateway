// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Env-file substitution scanning; most rows are measured against dotenvy.

use super::*;

/// ENVFILE.12: a substitution naming a key the env files themselves define is
/// a reload hazard, because `dotenvy` expands it against the process
/// environment and nothing writes that environment any more. The scanner has
/// to tell a live substitution from a token the parser would never expand.
#[test]
fn a_substitution_naming_a_defined_key_is_detected_and_a_quoted_one_is_not() {
    use std::collections::BTreeSet;
    let defined: BTreeSet<String> = ["BASE".to_string()].into_iter().collect();
    let dir = tempfile::tempdir().unwrap();

    let cases = [
        ("URL=${BASE}/v1\n", Some("BASE"), "a braced substitution"),
        ("URL=$BASE/v1\n", Some("BASE"), "an unbraced substitution"),
        ("URL=x${BASE}y\n", Some("BASE"), "a substitution mid-value"),
        ("# URL=${BASE}\n", None, "a whole-line comment"),
        ("URL='${BASE}'\n", None, "a single-quoted value"),
        ("URL=\\${BASE}\n", None, "an escaped substitution"),
        ("URL=${OTHER}\n", None, "a key the files do not define"),
        ("URL=plain\n", None, "no substitution at all"),
        ("URL=plain # ${BASE}\n", None, "a trailing comment"),
        (
            "URL='prefix'$BASE\n",
            Some("BASE"),
            "a substitution after a closing single quote",
        ),
        (
            "URL=\"${BASE}\" # ${BASE}\n",
            Some("BASE"),
            "a substitution inside double quotes",
        ),
    ];

    for (index, (body, expected, what)) in cases.iter().enumerate() {
        let path = dir.path().join(format!("case{index}.env"));
        write_owner_only(&path, body).unwrap();
        assert_eq!(
            super::env_overlay::substitution_naming_defined_key(
                &std::fs::read_to_string(&path).unwrap(),
                &defined,
            )
            .as_deref(),
            *expected,
            "{what} was classified wrongly"
        );
    }
}

/// ENVFILE.13: `dotenvy` separates the optional `export` prefix from the key
/// with ANY whitespace — `parse_line` reads the key, then `skip_whitespace`,
/// before looking for the `=` (`dotenvy-0.15.7/src/parse.rs:48-58`). So
/// `export\tKEY=v` is valid and defines `KEY`. Stripping only the literal
/// `"export "` recorded the key as `export\tKEY`, left `KEY` looking
/// undefined, and refused a later `${KEY}` the same file does define — the
/// gateway would not start on a file dotenvy reads without complaint.
#[test]
fn an_export_prefix_is_stripped_whatever_whitespace_follows_it() {
    use std::collections::BTreeSet;
    let defined: BTreeSet<String> = ["KEY".to_string(), "export".to_string()]
        .into_iter()
        .collect();

    // Each case carries the key `dotenvy` actually takes from its first line.
    // Without that column the cases only prove the scanner agrees with itself,
    // and the whole point of the prefix rule is that it agrees with the parser
    // that will later read the same file.
    let cases = [
        (
            "export\tKEY=v\nURL=${KEY}\n",
            "KEY",
            None,
            "a tab after export",
        ),
        (
            "export   KEY=v\nURL=${KEY}\n",
            "KEY",
            None,
            "several spaces after export",
        ),
        (
            "export KEY=v\nURL=${KEY}\n",
            "KEY",
            None,
            "one space after export",
        ),
        (
            "export KEY=v\r\nURL=${KEY}\r\n",
            "KEY",
            None,
            "CRLF line endings",
        ),
        // `export` is a legal key in its own right; treating it as a prefix
        // here would define nothing and let the substitution through.
        (
            "export=v\nURL=${export}\n",
            "export",
            None,
            "export as the key itself",
        ),
        // No whitespace follows, so this is not the prefix and the key is
        // `exportKEY` -- `KEY` really is undefined here.
        (
            "exportKEY=v\nURL=${KEY}\n",
            "exportKEY",
            Some("KEY"),
            "no whitespace after export",
        ),
    ];

    for (body, parsed_key, expected, what) in cases {
        let parsed: Vec<String> = dotenvy::from_read_iter(std::io::Cursor::new(body.as_bytes()))
            .collect::<std::result::Result<Vec<_>, _>>()
            .unwrap_or_else(|e| panic!("dotenvy must parse the {what} fixture: {e}"))
            .into_iter()
            .map(|(k, _)| k)
            .collect();
        assert_eq!(
            parsed.first().map(String::as_str),
            Some(parsed_key),
            "dotenvy takes a different key from {what}, so this case proves nothing"
        );

        assert_eq!(
            super::env_overlay::substitution_naming_defined_key(body, &defined).as_deref(),
            expected,
            "{what} was classified wrongly"
        );
    }
}

/// dotenvy substitutes from the process environment before the buffer it is
/// reading (dotenvy 0.15.7 `parse.rs:265`), so a fixture whose referenced key
/// the test runner happens to export would expand to the runner's value. Fail
/// with that cause named rather than with a confusing expansion mismatch.
fn assert_not_in_process_env(key: &str) {
    assert!(
        std::env::var_os(key).is_none(),
        "{key} is set in the process environment, which dotenvy reads before the file"
    );
}

/// Measured against `dotenvy` rather than assumed: a substitution it expands
/// but the scanner cannot see is a reload that silently changes meaning, which
/// is the whole thing the refusal exists to prevent.
///
/// Two shapes the scanner used to miss. A braced name runs to the closing
/// brace, and `dotenvy` accepts a `.` in a key, so `${BASE.URL}` is one dotted
/// name rather than `BASE` followed by junk. And an unbalanced quote joins the
/// physical lines that follow into one value, so a reference on a continuation
/// line is expanded like any other.
#[test]
fn the_scanner_sees_every_substitution_dotenvy_expands() {
    let cases = [
        (
            "BASE.URL",
            "BASE.URL=upstream\nURL=${BASE.URL}/v1\n",
            "URL",
            "upstream/v1",
            "REF=${BASE.URL}/v1\n",
        ),
        (
            "OTHER",
            "OTHER=middle\nK=\"first\n${OTHER}\nlast\"\n",
            "K",
            "first\nmiddle\nlast",
            "REF=\"first\n${OTHER}\nlast\"\n",
        ),
        ("A", "A=x\nK=$A_B\n", "K", "x_B", "REF=$A_B\n"),
        // A `'` inside double quotes is a literal apostrophe, not a
        // single-quoted region, so the reference after it still expands; on
        // the same line, and on a later line of the same quoted value. Braced:
        // dotenvy refuses an unbraced name right before the closing quote.
        (
            "OTHER",
            "OTHER=mid\nK=\"it's ${OTHER}\"\n",
            "K",
            "it's mid",
            "REF=\"it's ${OTHER}\"\n",
        ),
        (
            "OTHER",
            "OTHER=mid\nK=\"it's\n${OTHER}\"\n",
            "K",
            "it's\nmid",
            "REF=\"it's\n${OTHER}\"\n",
        ),
    ];

    for (key, same_file, expanded_key, expanded_value, other_file) in cases {
        assert_not_in_process_env(key);
        let parsed: std::collections::HashMap<String, String> =
            dotenvy::from_read_iter(std::io::Cursor::new(same_file.as_bytes()))
                .collect::<std::result::Result<Vec<_>, _>>()
                .unwrap_or_else(|e| panic!("dotenvy must parse the {key} fixture: {e}"))
                .into_iter()
                .collect();
        assert_eq!(
            parsed.get(expanded_key).map(String::as_str),
            Some(expanded_value),
            "dotenvy must expand the {key} reference, or this case proves nothing"
        );

        let defined = [key.to_string()].into_iter().collect();
        assert_eq!(
            super::env_overlay::substitution_naming_defined_key(other_file, &defined).as_deref(),
            Some(key),
            "the scanner must name the {key} reference dotenvy just expanded"
        );
    }
}

/// The other half of the scanner's contract with `dotenvy`: a reference it
/// would not expand must not refuse a reload. An over-report costs an operator
/// a working reload and is invisible until they try one.
///
/// Every case is measured the same way as its positive sibling — the fixture
/// is parsed first, and the assertion is that `dotenvy` left the reference
/// alone.
#[test]
fn the_scanner_ignores_what_dotenvy_leaves_alone() {
    let cases = [
        // An unbraced name is alphanumeric, so this expands the undefined `A`
        // and leaves `_B` literal: `A_B` is never read.
        ("A_B", "A_B=x\nK=$A_B\n", "K", "_B"),
        // A trailing comment begins after a tab as readily as after a space.
        ("A", "A=x\nK=v\t# $A\n", "K", "v"),
        // A single-quoted region is inert.
        ("A", "A=x\nK='${A}'\n", "K", "${A}"),
        // The mirror of the apostrophe case: a `"` inside single quotes opens
        // nothing, so the reference stays inert. The file never assigns `A`,
        // so only the quote state keeps the scanner quiet.
        ("A", "K='it\"s $A'\n", "K", "it\"s $A"),
    ];

    // The first case expands `A`, which the file never assigns, so an `A` in
    // the process environment would fill it. No case reads another name: an
    // exported `A_B` is never read and must not fail the test.
    assert_not_in_process_env("A");
    for (key, file, unexpanded_key, unexpanded_value) in cases {
        let parsed: std::collections::HashMap<String, String> =
            dotenvy::from_read_iter(std::io::Cursor::new(file.as_bytes()))
                .collect::<std::result::Result<Vec<_>, _>>()
                .unwrap_or_else(|e| panic!("dotenvy must parse the {key} fixture: {e}"))
                .into_iter()
                .collect();
        assert_eq!(
            parsed.get(unexpanded_key).map(String::as_str),
            Some(unexpanded_value),
            "dotenvy must leave the {key} reference unexpanded, or this case proves nothing"
        );

        let defined = [key.to_string()].into_iter().collect();
        assert_eq!(
            super::env_overlay::substitution_naming_defined_key(file, &defined),
            None,
            "the scanner must not refuse a reload over a reference dotenvy ignores: {file:?}"
        );
    }
}

/// A file that supplies a key and then substitutes it resolves within its own
/// buffer, so the startup guard must let it through.
///
/// The guard compares against the keys *every* env file owns. Before this, a
/// file's own earlier assignment made its later reference look like the silent
/// cross-file read the guard exists to refuse, and a configuration that loads
/// exactly as written could not start the gateway.
#[test]
fn a_file_substituting_a_key_it_defined_itself_is_not_refused() {
    // dotenvy substitutes from the process environment before the buffer
    // (dotenvy 0.15.7 `parse.rs:265`), so a common name such as `BASE`
    // exported by whatever runs the tests replaces the file's own value and
    // fails the precondition below. Namespaced keys keep the fixture hermetic,
    // and the check names the cause if one is ever set anyway.
    const BASE: &str = "MCP_GW_TEST_SAME_FILE_BASE";
    const ENDPOINT: &str = "MCP_GW_TEST_SAME_FILE_ENDPOINT";
    assert_not_in_process_env(BASE);
    let file = format!("{BASE}=https://api.invalid-test\n{ENDPOINT}=${{{BASE}}}/v1\n");

    let parsed: std::collections::HashMap<String, String> =
        dotenvy::from_read_iter(std::io::Cursor::new(file.as_bytes()))
            .collect::<std::result::Result<Vec<_>, _>>()
            .expect("dotenvy must parse the fixture")
            .into_iter()
            .collect();
    assert_eq!(
        parsed.get(ENDPOINT).map(String::as_str),
        Some("https://api.invalid-test/v1"),
        "dotenvy must expand the same-file reference, or this case proves nothing"
    );

    let defined = [BASE.to_string(), ENDPOINT.to_string()]
        .into_iter()
        .collect();
    assert_eq!(
        super::env_overlay::substitution_naming_defined_key(&file, &defined),
        None,
        "a reference the same file already supplied is not a cross-file read"
    );
}

/// The other half: a reference to a key this file never assigns is still
/// refused, so the fix above did not simply switch the guard off.
#[test]
fn a_reference_to_a_key_another_file_owns_is_still_refused() {
    let file = "ENDPOINT=${BASE}/v1\n";
    let defined = ["BASE".to_string(), "ENDPOINT".to_string()]
        .into_iter()
        .collect();
    assert_eq!(
        super::env_overlay::substitution_naming_defined_key(file, &defined).as_deref(),
        Some("BASE"),
        "a key supplied only by another env file does not resolve here"
    );
}

/// What `dotenvy` itself makes of `file`, so a row measures the parser rather
/// than assuming it.
fn dotenvy_pairs(file: &str) -> std::collections::HashMap<String, String> {
    dotenvy::from_read_iter(std::io::Cursor::new(file.as_bytes()))
        .collect::<std::result::Result<Vec<_>, _>>()
        .unwrap_or_else(|e| panic!("dotenvy must parse {file:?}: {e}"))
        .into_iter()
        .collect()
}

/// MIK-10927.CMT.1: an apostrophe in a trailing comment is ordinary text. The
/// scanner once trimmed the space before the `#`, so the comment went unseen,
/// the apostrophe opened a quote, and the next line's cross-file reference was
/// read as quoted text. A reload then expanded it to nothing.
#[test]
fn an_apostrophe_in_a_trailing_comment_does_not_hide_a_cross_file_reference() {
    const B: &str = "MCP_GW_TEST_CMT1_B";
    const OTHER: &str = "MCP_GW_TEST_CMT1_OTHER";
    assert_not_in_process_env(OTHER);
    let commented = format!("MCP_GW_TEST_CMT1_A= # don't change\n{B}=${{{OTHER}}}\n");
    assert_eq!(
        dotenvy_pairs(&commented).get(B).map(String::as_str),
        Some(""),
        "dotenvy must read line 2 as its own assignment and expand the reference to \
         nothing, or this row proves nothing"
    );

    let dir = tempfile::tempdir().expect("tempdir");
    let first = dir.path().join("first.env");
    let second = dir.path().join("second.env");
    write_owner_only(&first, &commented).expect("write first env file");
    write_owner_only(&second, format!("{OTHER}=v\n")).expect("write second env file");
    let config_path = dir.path().join("config.yaml");
    write_owner_only(
        &config_path,
        format!(
            "env_files:\n  - '{}'\n  - '{}'\n",
            first.display(),
            second.display()
        ),
    )
    .expect("write config");

    let recorded = ResolvedEnvFiles::new(vec![first, second], false);
    let Err(error) = Config::load_with_overlay(Some(&config_path), &recorded) else {
        panic!("a reload over a cross-file reference must be refused");
    };
    assert!(
        error.to_string().contains(OTHER),
        "the refusal must name {OTHER}: {error}"
    );
}

/// MIK-10927.CMT.1, the scanner half: every way `dotenvy` splits a line
/// around a `#` after `=`. Its line reader ends a line at a `#` only right
/// after the first whitespace (any Unicode whitespace), so with two spaces the
/// apostrophe still opens a quote that swallows the next line. In each case
/// the last line's reference is expanded, and the scanner must refuse it.
#[test]
fn the_scanner_follows_dotenvys_line_ends_around_a_comment() {
    const B: &str = "MCP_GW_TEST_CMT1T_B";
    const OTHER: &str = "MCP_GW_TEST_CMT1T_OTHER";
    assert_not_in_process_env(OTHER);
    let defined = [OTHER.to_string()].into_iter().collect();
    let last = format!("{B}=${{{OTHER}}}\n");
    let cases = [
        // A tab ends the line as a space does, and a reference inside the
        // comment itself is inert.
        format!("MCP_GW_TEST_CMT1T_A=\t# don't ${{{OTHER}}}\n{last}"),
        // A no-break space is whitespace to the line reader too.
        format!("MCP_GW_TEST_CMT1T_A=\u{a0}# don't\n{last}"),
        // Two spaces: the reader does not see a comment, the quote runs on
        // and swallows the assignment of OTHER, so OTHER stays undefined here.
        format!("MCP_GW_TEST_CMT1T_A=  # don't\n{OTHER}=shadow\n'\n{last}"),
    ];
    for file in cases {
        let parsed = dotenvy_pairs(&file);
        assert!(
            !parsed.contains_key(OTHER),
            "dotenvy must not assign {OTHER} here, or this case proves nothing: {file:?}"
        );
        assert_eq!(
            parsed.get(B).map(String::as_str),
            Some(""),
            "dotenvy must expand the last line's reference, or this case proves nothing: {file:?}"
        );
        assert_eq!(
            super::env_overlay::substitution_naming_defined_key(&file, &defined).as_deref(),
            Some(OTHER),
            "a reference dotenvy expands must be refused: {file:?}"
        );
    }

    // The reference inside the comment, alone, is inert: not refused.
    let comment_only = format!("MCP_GW_TEST_CMT1T_A=\t# don't ${{{OTHER}}}\n");
    assert_eq!(
        dotenvy_pairs(&comment_only)
            .get("MCP_GW_TEST_CMT1T_A")
            .map(String::as_str),
        Some(""),
        "dotenvy must drop the comment, or this case proves nothing"
    );
    assert_eq!(
        super::env_overlay::substitution_naming_defined_key(&comment_only, &defined),
        None,
        "a reference inside a comment must not be refused: {comment_only:?}"
    );

    // An unbraced name ends by taking the next character as plain text, so a
    // backslash there escapes nothing and the braced reference expands.
    let after_name = format!("{B}=$MCPGWTESTCMT1TX\\${{{OTHER}}}\n");
    assert!(
        dotenvy_pairs(&after_name)
            .get(B)
            .is_some_and(|value| value.ends_with('\\')),
        "dotenvy must keep the backslash literal and expand the reference to nothing, \
         or this case proves nothing: {after_name:?}"
    );
    assert_eq!(
        super::env_overlay::substitution_naming_defined_key(&after_name, &defined).as_deref(),
        Some(OTHER),
        "a reference dotenvy expands after an unbraced name must be refused: {after_name:?}"
    );
}

/// MIK-10927.CMT.2: the control. With no whitespace before it, a `#` does not
/// end `dotenvy`'s physical-line read, so a quote after it still runs on; only
/// then does the assignment parser drop a value that begins with `#`. The
/// scanner's verdicts here do not move. Both are measured against `dotenvy`.
#[test]
fn a_hash_with_no_whitespace_before_it_keeps_its_verdict() {
    const B: &str = "MCP_GW_TEST_CMT2_B";
    const OTHER: &str = "MCP_GW_TEST_CMT2_OTHER";
    assert_not_in_process_env(OTHER);
    let defined = [OTHER.to_string()].into_iter().collect();

    // Line 1 holds no quote, so line 2 stands alone and expands: refused.
    let plain = format!("MCP_GW_TEST_CMT2_A=#x\n{B}=${{{OTHER}}}\n");
    let parsed = dotenvy_pairs(&plain);
    assert_eq!(
        parsed.get("MCP_GW_TEST_CMT2_A").map(String::as_str),
        Some(""),
        "dotenvy must drop a value that begins with `#`, or this case proves nothing"
    );
    assert_eq!(
        parsed.get(B).map(String::as_str),
        Some(""),
        "dotenvy must expand line 2's reference, or this case proves nothing"
    );
    assert_eq!(
        super::env_overlay::substitution_naming_defined_key(&plain, &defined).as_deref(),
        Some(OTHER),
        "a reference dotenvy expands must still be refused: {plain:?}"
    );

    // Here the apostrophe opens a quote that runs over line 2 and closes on
    // line 3, so `dotenvy` never assigns B and nothing expands: not refused.
    let quoted = format!("MCP_GW_TEST_CMT2_A=#don't\n{B}=${{{OTHER}}}\n'\n");
    assert!(
        !dotenvy_pairs(&quoted).contains_key(B),
        "dotenvy must swallow line 2 into the open quote, or this case proves nothing"
    );
    assert_eq!(
        super::env_overlay::substitution_naming_defined_key(&quoted, &defined),
        None,
        "a reference inside a quote dotenvy leaves open must not be refused: {quoted:?}"
    );
}

/// The two line readers agree on the same bytes: the load's (which names a
/// reserved assignment's line) and the substitution scan's. A multi-line
/// value closes before a trailing comment holding an apostrophe; dotenvy ends
/// the entry at the comment, so line 3 is its own assignment. The scan must
/// find line 3's reference and the reserved-name refusal must name line 3.
#[test]
fn both_line_readers_end_a_multi_line_value_at_its_trailing_comment() {
    const RESERVED: &str = "MCPGW_PENDING_SLOT_1";
    const OTHER: &str = "MCP_GW_TEST_READERS_OTHER";
    assert_not_in_process_env(OTHER);
    let file = format!("MCP_GW_TEST_READERS_A=\"one\ntwo\" # don't\n{RESERVED}=${{{OTHER}}}\n");
    let parsed = dotenvy_pairs(&file);
    assert_eq!(
        parsed.get("MCP_GW_TEST_READERS_A").map(String::as_str),
        Some("one\ntwo"),
        "dotenvy must close the value on line 2 and drop the comment, or this row proves nothing"
    );
    assert_eq!(
        parsed.get(RESERVED).map(String::as_str),
        Some(""),
        "dotenvy must read line 3 as its own assignment, or this row proves nothing"
    );

    let defined = [OTHER.to_string()].into_iter().collect();
    assert_eq!(
        super::env_overlay::substitution_naming_defined_key(&file, &defined).as_deref(),
        Some(OTHER),
        "the scan must find the reference dotenvy expands on line 3: {file:?}"
    );

    let dir = tempfile::tempdir().expect("tempdir");
    let env_path = dir.path().join("readers.env");
    write_owner_only(&env_path, &file).expect("write env file");
    let config_path = dir.path().join("config.yaml");
    write_owner_only(&config_path, format!("env_files:\n  - '{}'\n", env_path.display()))
        .expect("write config");
    let Err(error) = Config::load(Some(&config_path)) else {
        panic!("a config whose env file assigns {RESERVED} must be refused");
    };
    assert!(
        error.to_string().contains(&format!("line 3 assigns {RESERVED}")),
        "the refusal must name line 3: {error}"
    );
}
