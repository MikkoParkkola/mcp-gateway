// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! An early exit's stderr tail as `doctor --start-stdio --show-stderr` shows
//! it (MIK-7978). Read only through
//! [`StdioTransport::last_failure_stderr`](super::StdioTransport::last_failure_stderr);
//! the gateway log and MCP errors never carry it.
//!
//! Masking is best effort, so the doctor prints the lines under a banner
//! saying they may still hold a secret: no pattern list is complete.

use std::collections::VecDeque;
use std::sync::LazyLock;

use regex::Regex;

/// Lines shown, the last ones.
const SHOWN_LINES: usize = 20;
/// Characters shown of one line, counted after masking so a cut never splits
/// a secret out of its pattern's reach.
const SHOWN_CHARS: usize = 240;
const MASK: &str = "[masked]";

/// Everything between a URL scheme and the last `@` of the word: userinfo,
/// however its slashes are spelled (`https:tok@`, `https:///tok@`).
static URL_USERINFO: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b([a-z][a-z0-9+.-]*:)\S*@").expect("valid"));
/// The word after `Bearer` or `Basic`.
static AUTH_SCHEME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)\b(bearer|basic)\s+[^\s"',;]+"#).expect("valid"));
/// A secret-named key's value, in env (`K=v`), YAML (`k: v`) and JSON
/// (`"k": "v"`, `{'k': 'v'}`) forms. A quoted value runs to its unescaped
/// closing quote. Two words are left out on purpose. `private`: `key` already
/// covers `PRIVATE_KEY`, so it would mostly hide lines like `private: true`.
/// `cert`: a certificate is public, and it would hide why one was refused.
static SECRET_VALUE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)([a-z0-9_.-]*(?:key|secret|token|passw(?:or)?d|passphrase|pwd|credential|auth|seed|salt)[a-z0-9_.-]*)(["']?\s*[:=]\s*)("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[^\s,;}&]+)"#,
    )
    .expect("valid")
});
/// A long run of token characters: most generated credentials, in every
/// build. Only a run holding both a letter and a digit is masked, so words
/// and plain numbers stay readable, as do [`starts_with_file_name`]'s two.
static LONG_TOKEN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[A-Za-z0-9_-]{24,}").expect("valid"));
/// A long base64 run that `+` and `/` would otherwise cut into pieces
/// shorter than [`LONG_TOKEN`]'s floor. Masked only when it holds a `+` or
/// ends in `=` padding and mixes letters with digits, so a slash-separated
/// path stays readable; a key body line without a cue is masked at capture
/// by [`captured_line`].
static BASE64_RUN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[A-Za-z0-9+/]{40,}={0,2}").expect("valid"));
/// A padded run in either base64 alphabet, which needs no digit:
/// [`mask_padded`] decides. The alphabets stay apart, so a URL's slashes never
/// join a URL-safe key. Without padding a digit stays required, since a long
/// class name looks the same.
static PADDED_RUN: LazyLock<Regex> = LazyLock::new(|| {
    // invariant: a constant pattern of plain character classes always compiles.
    Regex::new(r"[A-Za-z0-9+/]{38,}={1,2}|[A-Za-z0-9_-]{38,}={1,2}").expect("valid")
});
#[cfg(feature = "firewall")]
static REDACTOR: LazyLock<crate::security::firewall::redactor::Redactor> =
    LazyLock::new(crate::security::firewall::redactor::Redactor::new);

/// What the capture keeps of one raw stderr line: a line inside a
/// `-----BEGIN`/`-----END` block becomes the mask before the tail can evict
/// the `-----BEGIN` that marks it. A block left open masks the rest.
pub(super) fn captured_line(in_block: &mut bool, line: &[u8]) -> Vec<u8> {
    let body = *in_block && last(line, END).is_none();
    track_block(in_block, line);
    if body { MASK.as_bytes() } else { line }.to_vec()
}

const BEGIN: &[u8] = b"-----BEGIN";
const END: &[u8] = b"-----END";
/// Bytes a reader carries from one chunk into the next, so a marker cut by
/// the chunk boundary is still found. Too short to repeat a `-----BEGIN`; an
/// `-----END` it repeats was the chunk's last marker, so the state holds.
pub(super) const MARKER_CARRY: usize = BEGIN.len() - 1;

/// Update the block state from one chunk of a line: the last marker in it
/// decides. Also run over the unstored rest of an overlong line.
pub(super) fn track_block(in_block: &mut bool, chunk: &[u8]) {
    match (last(chunk, BEGIN), last(chunk, END)) {
        (Some(begin), end) if end.is_none_or(|end| end < begin) => *in_block = true,
        (_, Some(_)) => *in_block = false,
        _ => {}
    }
}

fn last(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).rposition(|w| w == needle)
}

/// The tail as shown: UTF-8 lines only, control characters as spaces,
/// credentials masked, each line and the line count capped.
pub(super) fn sanitize(tail: &VecDeque<Vec<u8>>) -> Vec<String> {
    let lines: Vec<String> = tail
        .iter()
        .filter_map(|raw| std::str::from_utf8(raw).ok())
        .map(|line| line.trim_end_matches(['\r', '\n']))
        .filter(|line| !line.trim().is_empty())
        .map(|line| mask(line).chars().take(SHOWN_CHARS).collect())
        .collect();
    let skip = lines.len().saturating_sub(SHOWN_LINES);
    lines.into_iter().skip(skip).collect()
}

/// One line with control characters as spaces and every known credential
/// shape masked. Spaces first, so a tab still separates `Bearer` from its value.
fn mask(line: &str) -> String {
    let line: String = line
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    #[cfg(feature = "firewall")]
    let line = mask_spans(&line, &REDACTOR.credential_spans(&line));
    let line = URL_USERINFO.replace_all(&line, format!("${{1}}{MASK}@"));
    let line = AUTH_SCHEME.replace_all(&line, format!("${{1}} {MASK}"));
    let line = SECRET_VALUE.replace_all(&line, format!("${{1}}${{2}}{MASK}"));
    let line = PADDED_RUN.replace_all(&line, |run: &regex::Captures<'_>| {
        run.get(0).map_or_else(String::new, |run| {
            mask_padded(run.as_str(), &line[run.end()..])
        })
    });
    let line = BASE64_RUN.replace_all(&line, |run: &regex::Captures<'_>| {
        let run = &run[0];
        let cue = run.contains('+') || run.ends_with('=');
        if cue {
            mask_mixed(run)
        } else {
            run.to_string()
        }
    });
    LONG_TOKEN
        .replace_all(&line, |run: &regex::Captures<'_>| {
            run.get(0).map_or_else(String::new, |run| {
                let (before, text) = line.split_at(run.start());
                if before.ends_with('/') && starts_with_file_name(text) {
                    run.as_str().to_string()
                } else {
                    mask_mixed(run.as_str())
                }
            })
        })
        .into_owned()
}

/// `run` with its padded key masked, `rest` being the line after it. A `/`
/// belongs to standard base64 and to a URL path alike, so the key is the
/// longest part from the start or after a slash that has a key's length.
fn mask_padded(run: &str, rest: &str) -> String {
    let key = std::iter::once(0)
        .chain(run.match_indices('/').map(|(slash, _)| slash + 1))
        .find(|&start| is_padded_key(&run[start..]));
    match key {
        Some(start) if token_ends(rest) => format!("{}{MASK}", &run[..start]),
        _ => run.to_string(),
    }
}

/// Whether a token is over where `rest` begins, past any quote or sentence
/// mark. If not, the `=` before `rest` led to a value and is no padding. A `/`
/// ends no token: `NAME=/path` is a name and its value.
fn token_ends(rest: &str) -> bool {
    rest.trim_start_matches(['"', '\'', '`', '\\', '.', ':'])
        .chars()
        .next()
        .is_none_or(|c| c.is_whitespace() || ",;)]}<>&|?#".contains(c))
}

/// Whether a padded run is whole base64 of 40 characters or more. Both cases
/// are asked for, so a long variable name before its `=` stays readable.
fn is_padded_key(run: &str) -> bool {
    run.len() >= 40
        && run.len().is_multiple_of(4)
        && run.bytes().any(|b| b.is_ascii_uppercase())
        && run.bytes().any(|b| b.is_ascii_lowercase())
}

/// Only a run holding both a letter and a digit is masked.
fn mask_mixed(run: &str) -> String {
    let mixed =
        run.bytes().any(|b| b.is_ascii_alphabetic()) && run.bytes().any(|b| b.is_ascii_digit());
    if mixed { MASK } else { run }.to_string()
}

/// Whether `text`, from the start of a [`LONG_TOKEN`] run, opens with one of
/// two file names npm prints in its errors: its dated debug log, or a package
/// file with its version (`some-long-name-1.1.0.tgz`). An operator needs both
/// to find the fault. The `.` ends the run, so the name is always the whole
/// run and a token joined to it stays masked. The ending is asked for, since a
/// passphrase can look like the rest (`correct-horse-battery-staple-7.1`), and
/// [`token_ends`] must hold after it: `.tgz.more` and `.tgz-more` are no
/// ending. Asked only after a `/`, where npm prints both; elsewhere the run is
/// masked.
fn starts_with_file_name(text: &str) -> bool {
    static FILE_NAME: LazyLock<Regex> = LazyLock::new(|| {
        // invariant: a constant pattern of plain character classes always compiles.
        Regex::new(
            r"^(?:[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}(?:_[0-9]{2}){2}_[0-9]{3}Z-debug(?:-[0-9]{1,2})?\.log|[a-z]+(?:-[a-z]+)+-[0-9]{1,3}(?:\.[0-9]+){1,3}\.tgz)",
        )
        .expect("valid")
    });
    FILE_NAME
        .find(text)
        .is_some_and(|name| token_ends(&text[name.end()..]))
}

#[cfg(feature = "firewall")]
fn mask_spans(text: &str, spans: &[(usize, usize)]) -> String {
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0;
    for &(start, end) in spans {
        out.push_str(&text[cursor..start]);
        out.push_str(MASK);
        cursor = end;
    }
    out.push_str(&text[cursor..]);
    out
}

#[cfg(tp5)]
#[cfg(test)]
mod tests {
    use super::*;

    fn shown(lines: &[&[u8]]) -> Vec<String> {
        sanitize(&lines.iter().copied().map(<[u8]>::to_vec).collect())
    }

    fn one(line: &str) -> String {
        let out = shown(&[line.as_bytes()]);
        assert_eq!(out.len(), 1, "{out:?}");
        out[0].clone()
    }

    #[test]
    fn a_plain_line_is_shown_and_a_non_utf8_one_dropped() {
        let out = shown(&[b"Error: Cannot find module x\n", b"bad \xff\xfe byte\n"]);
        assert_eq!(out, vec!["Error: Cannot find module x".to_string()]);
    }

    #[test]
    fn control_characters_become_spaces() {
        let line = one("\x1b[31mred\x1b[0m\tBearer\tsecret-7978\r\n");
        assert!(!line.chars().any(char::is_control), "{line:?}");
        assert!(line.contains("red"), "{line:?}");
        // A tab is a separator: the bearer mask still sees its value.
        assert!(!line.contains("secret-7978"), "{line:?}");
    }

    #[test]
    fn bearer_and_basic_values_are_masked() {
        for (line, secret) in [
            ("Authorization: Bearer abc.def-7978", "abc.def-7978"),
            ("auth failed: basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
        ] {
            let out = one(line);
            assert!(!out.contains(secret), "{out}");
            assert!(out.contains("[masked]"), "{out}");
        }
    }

    #[test]
    fn key_value_secrets_are_masked_in_env_and_json_forms() {
        for (line, secret) in [
            ("API_KEY=k-7978-one", "k-7978-one"),
            ("password = hunter7978", "hunter7978"),
            (r#"{"api_key": "k-7978-two", "port": 3}"#, "k-7978-two"),
            ("client_secret: 'k-7978-three'", "k-7978-three"),
            (r#"{"password":"alpha\"rest-7978"}"#, "rest-7978"),
            (r"TOKEN='a\'rest-7979'", "rest-7979"),
            ("{'api_key': 'k-7978-four', 'port': 3}", "k-7978-four"),
            ("ssh passphrase: k-7978-five", "k-7978-five"),
        ] {
            let out = one(line);
            assert!(!out.contains(secret), "{out}");
            assert!(out.contains("[masked]"), "{out}");
        }
        assert!(one(r#"{"port": 3}"#).contains("\"port\": 3"));
    }

    #[test]
    fn seed_named_values_are_masked() {
        for (line, secret, key) in [
            (
                "GATEWAY_PROVENANCE_SIGNING_SEED=BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=",
                "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=",
                "GATEWAY_PROVENANCE_SIGNING_SEED",
            ),
            (
                "random_seed: k7-short-20-chars-xx",
                "k7-short-20-chars-xx",
                "random_seed",
            ),
        ] {
            let out = one(line);
            assert!(!out.contains(secret), "{out}");
            assert!(out.contains("[masked]"), "{out}");
            assert!(out.contains(key), "{out}");
        }
    }

    #[test]
    fn url_credentials_are_removed() {
        for (line, secret) in [
            (
                "connect postgres://user:pw-7978@db:5432/x failed",
                "pw-7978",
            ),
            ("dial https://tok-7978@api.example.invalid/v1", "tok-7978"),
            ("dial https:tok-7978@host", "tok-7978"),
            ("dial https:///tok-7978@host", "tok-7978"),
            ("dial https:\\\\tok-7978@host", "tok-7978"),
            (r#"url="https://u:pw-7978@host/a","#, "pw-7978"),
        ] {
            let out = one(line);
            assert!(!out.contains(secret), "{line} -> {out}");
        }
        assert_eq!(
            one("fetch https://example.invalid/x failed"),
            "fetch https://example.invalid/x failed"
        );
    }

    // Every build, firewall feature or not.
    #[test]
    fn a_long_generated_token_is_masked() {
        let token = format!("ghp_{}", "a1".repeat(18));
        for line in [
            format!("using {token} to clone"),
            "key sk-live-0123456789abcdefghijklmn rejected".to_string(),
        ] {
            let out = one(&line);
            assert!(out.contains(MASK), "{line} -> {out}");
            assert!(!out.contains("0123456789abc"), "{out}");
            assert!(!out.contains(&token), "{out}");
        }
        let words =
            "node_modules/@modelcontextprotocol/server-filesystem abcdefghijklmnopqrstuvwxyz";
        assert_eq!(one(words), words);
        // The threshold: 23 token characters stay, 24 are masked.
        assert_eq!(
            one("id x1234567890abcdefghijkl."),
            "id x1234567890abcdefghijkl."
        );
        assert_eq!(one("id x1234567890abcdefghijklm."), "id [masked].");
    }

    #[test]
    fn a_base64_key_body_is_masked_whole() {
        // Letters and digits left once the masks are taken out.
        let residue = |s: &str| {
            s.replace(MASK, "")
                .chars()
                .filter(char::is_ascii_alphanumeric)
                .count()
        };
        let body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw+ggSjAgEAAoIB/AQC7k9x2Q==";
        for line in [body.to_string(), format!("stderr: {body} end")] {
            let out = one(&line);
            assert!(out.contains(MASK), "{line} -> {out}");
            assert_eq!(residue(&out), residue(&line.replace(body, "")), "{out}");
        }
        for path in [
            "/usr/lib/node/modules/server/filesystem/dist/index",
            "/usr/lib/python3/dist/packages/mcp/server/filesystem.py",
            "/usr/lib/python3/dist/packages/mcp/server/filesystem",
        ] {
            assert_eq!(one(path), path, "a path stays readable");
        }
    }

    /// An encoded key can come out without a digit; its padding and its mixed
    /// case still give it away under a name no list holds.
    #[test]
    fn a_padded_key_without_a_digit_is_masked() {
        for key in [
            "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=",
            "Bw-HBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBw_=",
        ] {
            assert_eq!(
                one(&format!("UNLISTED_NAME={key}")),
                "UNLISTED_NAME=[masked]"
            );
        }
    }

    #[test]
    fn a_padded_key_in_a_url_or_before_a_closing_mark_is_masked() {
        for key in [
            "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=",
            "Bw-HBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBw_=",
        ] {
            for line in [
                "post https://example.invalid/hooks/KEY failed",
                "post https://example.invalid/hooks/KEY",
                "post https://example.invalid/hooks/KEY?x=1",
                "post https://example.invalid/hooks/KEY#part",
                r#"{"unlisted": "KEY", "port": 3}"#,
                "got 'KEY'.",
                "bad value KEY: refused",
            ] {
                assert_eq!(one(&line.replace("KEY", key)), line.replace("KEY", MASK));
            }
        }
    }

    /// What the padded rule leaves readable under a name no list holds. A digit
    /// would hide each of these; without one they look like a long name.
    #[test]
    fn a_digit_free_key_outside_the_padded_rule_is_still_shown() {
        for key in [
            // Unpadded, short, in one case, behind a prefix.
            "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc",
            "BwcHBwcHBwcHBwcHBwcHBwc=",
            "bwchbwchbwchbwchbwchbwchbwchbwchbwchbwchbwc=",
            "prefix_BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=",
        ] {
            let line = format!("UNLISTED_NAME={key}");
            assert_eq!(one(&line), line);
        }
    }

    /// Small-letter words, a number and a version, but no package file's ending.
    #[test]
    fn a_passphrase_shaped_like_a_package_name_is_masked() {
        for (line, expected) in [
            (
                "UNLISTED_NAME=correct-horse-battery-staple-7.1",
                "UNLISTED_NAME=[masked].1",
            ),
            ("hooks/correct-horse-battery-staple-7.1", "hooks/[masked].1"),
        ] {
            assert_eq!(one(line), expected);
        }
    }

    #[test]
    fn a_file_name_without_a_slash_before_it_is_masked() {
        for before in ["got ", "UNLISTED_NAME=", "name:", "\"", "'"] {
            for (name, expected) in [
                ("2022-03-31T11_49_10_091Z-debug-0.log", "[masked].log"),
                ("remove-trailing-separator-1.1.0.tgz", "[masked].1.0.tgz"),
            ] {
                assert_eq!(
                    one(&format!("{before}{name}")),
                    format!("{before}{expected}")
                );
            }
        }
    }

    #[test]
    fn file_names_with_a_date_or_a_version_stay_readable() {
        for line in [
            "npm ERR!     /root/.npm/_logs/2022-03-31T11_49_10_091Z-debug-0.log",
            "npm ERR!     /root/.npm/_logs/2022-03-31T11_49_10_091Z-debug.log",
            "get https://registry.npmjs.org/remove-trailing-separator/-/remove-trailing-separator-1.1.0.tgz failed",
            // The slash is found by its byte, also after letters of two bytes.
            "/home/käyttäjä/.npm/_logs/2022-03-31T11_49_10_091Z-debug-0.log",
            // What may follow the ending.
            r#"open("/root/.npm/_logs/2022-03-31T11_49_10_091Z-debug-0.log")"#,
            "(see /root/.npm/_logs/2022-03-31T11_49_10_091Z-debug-0.log)",
            "/-/remove-trailing-separator-1.1.0.tgz: not found",
        ] {
            assert_eq!(one(line), line);
        }
    }

    #[test]
    fn a_file_name_with_more_after_its_ending_is_masked() {
        for (line, expected) in [
            (
                "pkg/remove-trailing-separator-1.1.0.tgz.more",
                "pkg/[masked].1.0.tgz.more",
            ),
            (
                "logs/2022-03-31T11_49_10_091Z-debug-0.log.more",
                "logs/[masked].log.more",
            ),
        ] {
            assert_eq!(one(line), expected);
        }
    }

    /// Start-up errors copied from public issues, each block under its source.
    #[test]
    fn recorded_stderr_lines_do_not_change() {
        let corpus = include_str!("../../tests/fixtures/stderr-corpus.txt");
        let lines: Vec<&str> = corpus
            .lines()
            .filter(|line| !line.trim().is_empty() && !line.starts_with("## https://"))
            .collect();
        assert!(lines.len() > 100, "only {} lines", lines.len());
        // A longer line would be cut for display and seem changed by a mask.
        let too_long = lines.iter().find(|l| l.chars().count() > SHOWN_CHARS);
        assert_eq!(too_long, None, "over the display cap");
        let changed: Vec<(&str, String)> = lines
            .into_iter()
            .map(|line| (line, one(line)))
            .filter(|(line, shown)| *shown != line.replace('\t', " "))
            .collect();
        assert!(changed.is_empty(), "{changed:#?}");
    }

    #[test]
    fn a_token_joined_to_a_readable_file_name_is_masked() {
        let token = "a1".repeat(12);
        for (line, expected) in [
            (
                "logs/2022-03-31T11_49_10_091Z-debug-0-KEY.log",
                "logs/[masked].log",
            ),
            (
                "logs/KEY-2022-03-31T11_49_10_091Z-debug-0.log",
                "logs/[masked].log",
            ),
            (
                "pkg/remove-trailing-separator-KEY.1.0.tgz",
                "pkg/[masked].1.0.tgz",
            ),
            (
                "pkg/KEY-remove-trailing-separator-1.1.0.tgz",
                "pkg/[masked].1.0.tgz",
            ),
            // Joined to the ending.
            (
                "pkg/remove-trailing-separator-1.1.0.tgzKEY",
                "pkg/[masked].1.0.[masked]",
            ),
            (
                "pkg/remove-trailing-separator-1.1.0.tgz-KEY",
                "pkg/[masked].1.0.[masked]",
            ),
            // No `.log` and no version after it.
            (
                "logs/2022-03-31T11_49_10_091Z-debug-0 end",
                "logs/[masked] end",
            ),
            ("pkg/remove-trailing-separator-1 end", "pkg/[masked] end"),
        ] {
            assert_eq!(one(&line.replace("KEY", &token)), expected, "{line}");
        }
    }

    /// The masks that go by a value's place never ask what it looks like.
    #[test]
    fn a_secret_shaped_like_a_file_name_is_masked_by_its_place() {
        for (line, expected) in [
            (
                "token=/remove-trailing-separator-1.1.0.tgz",
                "token=[masked]",
            ),
            (
                "get https://remove-trailing-separator-1.1.0.tgz@host/x",
                "get https:[masked]@host/x",
            ),
        ] {
            assert_eq!(one(line), expected);
        }
    }

    /// The `=` after a long name is not padding, even where the name is as
    /// long as a key; a name whose value was masked stays too.
    #[test]
    fn a_long_name_before_its_value_stays_readable() {
        for line in [
            "Some_Long_Variable_Name_For_The_Listeners_A=on",
            "Some_Long_Variable_Name_For_The_Listeners_A=\"on\"",
            "Some_Long_Variable_Name_For_The_Listeners_A=/path",
            "Some_Long_Variable_Name_For_The_Listeners_A==",
            "Some_Long_Variable_Names_For_The_Listeners==on",
            // Nothing after the `=`: only the missing second case tells these
            // from a key.
            "SOME_LONG_VARIABLE_NAME_FOR_THE_LISTENERS_A=",
            "some_long_variable_name_for_the_listeners_a=",
        ] {
            assert_eq!(one(line), line);
        }
        assert_eq!(
            one("Some_Long_Variable_Database_Password_Name_A=pinch"),
            "Some_Long_Variable_Database_Password_Name_A=[masked]"
        );
    }

    #[test]
    fn salt_named_values_are_masked() {
        for (line, expected) in [
            ("SALT=pinch", "SALT=[masked]"),
            ("password_salt: pinch", "password_salt: [masked]"),
            ("HASH_SALT=pinch", "HASH_SALT=[masked]"),
        ] {
            assert_eq!(one(line), expected);
        }
    }

    #[test]
    fn lines_that_only_look_like_secrets_stay_readable() {
        for line in [
            "certificate: unable to get local issuer",
            "private: true",
            "Error: connect ECONNREFUSED 127.0.0.1:5432",
            "SOME_LONG_VARIABLE_NAME_FOR_THE_LISTENERS_A=on",
            "/Users/Example/Projects/SomeServer/build/output/main",
            "at web.AbstractAnnotationConfigDispatcherServletInitializer.onStartup(Main.java:142)",
        ] {
            assert_eq!(one(line), line);
        }
    }

    #[test]
    fn the_capture_masks_a_block_body_whatever_its_shape() {
        let lines: [&[u8]; 6] = [
            b"-----BEGIN EXAMPLE BLOCK-----\n",
            b"MIIEvQIBADANBg/kqhkiG9w0BAQEFAASCBKcwggSjAgEA/AoIBAQC7k9x2Q\n",
            b"AQIDBAUGBwgJCgsMDQ4PEBE=\n",
            b"-----END EXAMPLE BLOCK-----\n",
            b"after the block\n",
            b"one line -----BEGIN X----- abc -----END X----- done\n",
        ];
        let mut open = false;
        let kept: Vec<Vec<u8>> = lines
            .iter()
            .map(|line| captured_line(&mut open, line))
            .collect();
        assert_eq!(kept[0], lines[0]);
        assert_eq!(kept[1], MASK.as_bytes(), "a cue-less body line");
        assert_eq!(kept[2], MASK.as_bytes(), "a short final body line");
        assert_eq!(kept[3..], lines[3..], "the block closed at END");
        assert!(!open, "a block opened and closed on one line stays closed");
        // A block never closed masks to the end.
        let mut open = false;
        let _ = captured_line(&mut open, b"-----BEGIN EXAMPLE BLOCK-----");
        assert_eq!(captured_line(&mut open, b"plain text"), MASK.as_bytes());
    }

    #[test]
    fn the_last_marker_on_a_line_decides_the_block() {
        let mut open = false;
        let _ = captured_line(&mut open, b"-----END A----- then -----BEGIN B-----");
        assert!(open, "a BEGIN after an END opens the block");
        let _ = captured_line(&mut open, b"-----BEGIN B----- x -----END B-----");
        assert!(!open, "an END after a BEGIN closes it");
    }

    #[test]
    fn lines_and_line_length_are_capped() {
        let many: Vec<Vec<u8>> = (0..30).map(|i| format!("line-{i}").into_bytes()).collect();
        let out = sanitize(&many.into_iter().collect());
        assert_eq!(out.len(), 20, "{out:?}");
        assert_eq!(out.last().map(String::as_str), Some("line-29"));
        let long = one(&"é".repeat(1000));
        assert_eq!(long.chars().count(), 240, "capped by characters");
    }

    /// A key ID inside a presigned link is exempt from the delivered-answer
    /// firewall, but stderr masking is the raw matcher: the ID stays masked.
    #[cfg(feature = "firewall")]
    #[test]
    fn a_key_id_inside_a_presigned_link_is_still_masked_on_stderr() {
        for kind in ["AKIA", "ASIA"] {
            let (a, b) = kind.split_at(2);
            let id = [a, b, "ABCDEFGH12345678"].concat();
            let line = format!("fetch failed: ?X-Amz-Credential={id}%2F20261215%2Feu-west-1");
            let out = one(&line);
            assert!(!out.contains(&id), "{kind}: the id was shown: {out}");
            assert!(out.contains("[masked]"), "{kind}: no mask: {out}");
        }
    }
}
