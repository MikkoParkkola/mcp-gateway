// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What happens to a labelled secret once somebody has logged it: the log line
//! sits in a JSON string, so its quotes, slashes and line breaks are escaped.
//! The rows also cover a label that is itself in quotes. In each one the secret
//! goes and its surroundings come through untouched.

use serde_json::{Value, json};

use super::awssk_fixtures::{RULE, scan};
use super::{API_KEY_DESCRIPTION, B2_MAX_LEAF_BYTES, REDACTED, Redactor};

/// How the finding of a label in quotes ends.
const QUOTED: &str = "quoted name";
/// How the finding of a document's own member ends.
const MEMBER: &str = "(object member)";

/// Twenty-five characters the generic rule takes, two of them often escaped.
fn generic() -> String {
    "Ab3+/".repeat(5)
}

/// Forty characters the AWS rule takes, two of them often escaped.
fn aws() -> String {
    "Qw7+/".repeat(8)
}

/// One more layer of JSON escaping around `text`, outer quotes dropped.
fn raw(text: &str) -> String {
    let quoted = json!(text).to_string();
    quoted[1..quoted.len() - 1].to_owned()
}

/// Two objects with the members `body`: a small one, and one padded until the
/// streaming walk has to take it.
fn documents(body: &str) -> [String; 2] {
    let pad = "x".repeat(B2_MAX_LEAF_BYTES);
    [
        format!("{{{body}}}"),
        format!("{{{body},\"pad\":\"{pad}\"}}"),
    ]
}

/// Redacts `sent` twice. Pass one must give `want` and one finding per entry
/// of `endings`, in order; pass two must have nothing left to do. A failure
/// names the caller's line, `row` and numbers, never the text or a finding.
#[track_caller]
fn assert_delivers(sent: &str, want: &str, endings: &[&str], row: &str) {
    let (found, once) = scan(&json!(sent));
    let got = once.as_str().unwrap_or_default();
    let pairs = got.bytes().zip(want.bytes());
    let same = pairs.take_while(|(a, b)| a == b).count();
    let (is, wanted) = (got.len(), want.len());
    assert!(
        once == json!(want),
        "{row}: {is} bytes, wanted {wanted}, first {same} alike"
    );
    assert_eq!(found.len(), endings.len(), "{row}: number of findings");
    for (index, (finding, ending)) in found.iter().zip(endings).enumerate() {
        assert!(finding.ends_with(ending), "{row}: finding {index}");
    }
    let (more, twice) = scan(&once);
    assert_eq!(more.len(), 0, "{row}: pass two reports findings");
    assert!(twice == once, "{row}: pass two rewrote the text");
}

/// The same check with `sent` and `want` as the escaped content of a `log`
/// member, in both sizes of document.
#[track_caller]
fn assert_literal(sent: &str, want: &str, endings: &[&str]) {
    let row = format!("a literal of {} bytes", sent.len());
    let holding = |content: &str| documents(&format!(r#""log":"{content}","n":1"#));
    for (before, after) in holding(sent).iter().zip(&holding(want)) {
        for text in [before, after] {
            let read: Result<Value, _> = serde_json::from_str(text);
            assert!(read.is_ok(), "{row}: not valid JSON on both sides");
        }
        assert_delivers(before, after, endings, &row);
    }
}

#[test]
fn a_quoted_assignment_in_a_literal_is_redacted() {
    assert_literal(
        &format!(r#"failed: api_key=\"{}\" retry"#, generic()),
        &format!("failed: {REDACTED} retry"),
        &[API_KEY_DESCRIPTION],
    );
    assert_literal(
        &format!(r#"failed: aws_secret_access_key=\"{}\" retry"#, aws()),
        &format!(r#"failed: aws_secret_access_key=\"{REDACTED}\" retry"#),
        &[RULE],
    );
}

/// Without quotes only the AWS rule applies, just as outside JSON.
#[test]
fn an_unquoted_assignment_matches_as_in_plain_text() {
    let bare = format!(r"line one\napi_key={} end", generic());
    assert_literal(&bare, &bare, &[]);
    assert_literal(
        &format!(r"line one\naws_secret_access_key={} end", aws()),
        &format!(r"line one\naws_secret_access_key={REDACTED} end"),
        &[RULE],
    );
}

/// Both rules on a quoted value respelled by `escape`, then the AWS rule on
/// the same value bare.
#[track_caller]
fn assert_escaped_values(escape: impl Fn(&str) -> String) {
    assert_literal(
        &format!(r#"api_key: \"{}\"."#, escape(&generic())),
        &format!("{REDACTED}."),
        &[API_KEY_DESCRIPTION],
    );
    assert_literal(
        &format!(r#"aws_secret_access_key: \"{}\"."#, escape(&aws())),
        &format!(r#"aws_secret_access_key: \"{REDACTED}\"."#),
        &[RULE],
    );
    assert_literal(
        &format!("aws_secret_access_key={} end", escape(&aws())),
        &format!("aws_secret_access_key={REDACTED} end"),
        &[RULE],
    );
}

#[test]
fn an_escaped_slash_in_the_value_is_redacted_whole() {
    assert_escaped_values(|value| value.replace('/', r"\/"));
}

#[test]
fn unicode_escaped_plus_and_slash_are_redacted_whole() {
    assert_escaped_values(|value| value.replace('+', r"\u002b").replace('/', r"\u002F"));
}

#[test]
fn an_escaped_line_break_before_the_value_is_redacted() {
    assert_literal(
        &format!(r#"api_key =\n\"{}\"\n"#, generic()),
        &format!(r"{REDACTED}\n"),
        &[API_KEY_DESCRIPTION],
    );
    assert_literal(
        &format!(r"<SecretAccessKey>\n  {}\n</SecretAccessKey>", aws()),
        &format!(r"<SecretAccessKey>\n  {REDACTED}\n</SecretAccessKey>"),
        &[RULE],
    );
}

/// A known limit: the generic rule wants `:` or `=` and a quoted value, and an
/// XML element has neither. It is left as sent in a literal because it is in
/// plain text; only the AWS rule has an XML form.
#[test]
fn a_generic_name_as_an_xml_element_is_left_as_sent() {
    let plain = format!("<api_key>\n  {}\n</api_key>", generic());
    assert_delivers(&plain, &plain, &[], "plain text");
    assert_literal(&raw(&plain), &raw(&plain), &[]);
}

#[test]
fn two_layers_of_serialization_are_redacted() {
    let nested = |note: String| raw(&json!({ "note": note, "n": 1 }).to_string());
    assert_literal(
        &nested(format!("api_key=\"{}\" end", generic())),
        &nested(format!("{REDACTED} end")),
        &[API_KEY_DESCRIPTION],
    );
    assert_literal(
        &nested(format!("aws_secret_access_key=\"{}\" end", aws())),
        &nested(format!("aws_secret_access_key=\"{REDACTED}\" end")),
        &[RULE],
    );
}

#[test]
fn text_around_the_secret_keeps_its_escapes() {
    let around = |secret: &str| {
        format!(r"C:\\new\\u00zz \u00e9 \ud83d\ude00 \\q {secret} \u0041\/ \\\\host")
    };
    assert_literal(
        &around(&format!(r#"api_key=\"{}\""#, generic())),
        &around(REDACTED),
        &[API_KEY_DESCRIPTION],
    );
}

/// Nothing happens to a `log` member the caller exempts.
#[track_caller]
fn assert_exempt_kept(log: &str) {
    for text in documents(&format!(r#""log":"{}","n":1"#, raw(log))) {
        let mut leaf = json!(text);
        let found = Redactor::new().scan_and_redact_unless(&mut leaf, &|s| s == log);
        assert_eq!(found.len(), 0, "an exempt value was reported");
        assert!(leaf == json!(text), "the exemption was ignored");
    }
}

#[test]
fn an_exempt_value_with_a_quoted_secret_keeps_every_byte() {
    assert_exempt_kept(&format!("api_key=\"{}\"", generic()));
}

#[test]
fn a_quoted_secret_in_a_key_renames_the_key() {
    let sent = documents(&format!(r#""{REDACTED}":0,"api_key=\"{}\"":1"#, generic()));
    let want = documents(&format!(r#""{REDACTED}":0,"{REDACTED}#2":1"#));
    for (before, after) in sent.iter().zip(&want) {
        assert_delivers(before, after, &[API_KEY_DESCRIPTION], "a key");
    }
}

#[test]
fn a_rule_hit_raw_and_quoted_reports_once() {
    let value = generic();
    let sent = documents(&format!(
        r#""a":"api_key='{value}'","b":"api_key=\"{value}\"""#
    ));
    let want = documents(&format!(r#""a":"{REDACTED}","b":"{REDACTED}""#));
    for (before, after) in sent.iter().zip(&want) {
        assert_delivers(before, after, &[API_KEY_DESCRIPTION], "raw and quoted");
    }
}

/// `line` around `sent`, then around `want`, as an encoder that also escapes
/// `/` writes it: in plain text, in a document's string and one level deeper.
#[track_caller]
fn assert_escaped_slashes(sent: &str, want: &str, endings: &[&str]) {
    let encoded = |text: &str| raw(text).replace('/', r"\/");
    let once = |secret: &str| encoded(&format!("sent {secret} end"));
    let twice = |secret: &str| encoded(&format!(r#"{{"note":"{}","n":1}}"#, once(secret)));
    let row = format!("plain text around {} bytes", sent.len());
    assert_delivers(&once(sent), &once(want), endings, &row);
    assert_literal(&once(sent), &once(want), endings);
    assert_literal(&twice(sent), &twice(want), endings);
}

#[test]
fn a_bearer_token_with_escaped_slashes_is_redacted_whole() {
    for before in [8, 30] {
        let token = format!("{}/{}", "a".repeat(before), "b".repeat(40));
        assert_escaped_slashes(&format!("Bearer {token}"), REDACTED, &["Bearer Token"]);
    }
}

#[test]
fn a_connection_string_with_escaped_slashes_is_redacted_whole() {
    for scheme in ["postgres", "mysql", "mongodb", "redis"] {
        let sent = format!("{scheme}://user:word@host.invalid/base");
        assert_escaped_slashes(&sent, REDACTED, &["Database Connection String"]);
    }
}

#[test]
fn a_web_address_with_escaped_slashes_is_left_as_sent() {
    let address = "https://example.invalid/docs/a/long/enough/path";
    assert_escaped_slashes(address, address, &[]);
}

/// Where decoding stops: the third layer is read, the fourth is not.
#[test]
fn text_nested_past_the_depth_is_left_as_sent() {
    let layers = |text: &str, n: usize| (0..n).fold(text.to_owned(), |t, _| raw(&t));
    let secret = format!("say \"api_key=\"{}\"\"", generic());
    let hidden = format!("say \"{REDACTED}\"");
    assert_literal(
        &layers(&secret, 3),
        &layers(&hidden, 3),
        &[API_KEY_DESCRIPTION],
    );
    assert_literal(&layers(&secret, 4), &layers(&secret, 4), &[]);
}

#[test]
fn the_generic_rule_is_where_its_index_says() {
    let (_, description) = super::CREDENTIAL_PATTERNS[super::API_KEY_RULE];
    assert_eq!(description, API_KEY_DESCRIPTION);
}

/// The bytes decoded and the bytes given to the rules have a bound each, and
/// both double at most when the text does. One text is all escaped quotes, the
/// other a run of backslashes, which halves with every layer. Each stands
/// between `before` and `after`.
fn assert_linear(before: &str, after: &str) {
    let depth = 3;
    let work = |unit: &str, bytes: usize| {
        let text = format!("{before}{}{after}", unit.repeat(bytes / unit.len()));
        let mut leaf = json!(text);
        let redactor = Redactor::new();
        let done = super::quoted::work::counted(|| {
            redactor.scan_and_redact(&mut leaf);
        });
        assert!(done.0 <= depth * text.len(), "{unit}: {done:?}");
        let rules = super::quoted::RULES.len();
        assert!(done.1 <= rules * depth * text.len(), "{unit}: {done:?}");
        done
    };
    for unit in [r#"\"a"#, r"\\"] {
        let (small, large) = (work(unit, 1 << 20), work(unit, 2 << 20));
        assert!(small.0 > 0 && small.1 > 0, "{unit}: the pass did not run");
        // A few bytes of slack for the document around the literal.
        assert!(large.0 <= 2 * small.0 + 64, "{unit}: {small:?} {large:?}");
        assert!(large.1 <= 2 * small.1 + 64, "{unit}: {small:?} {large:?}");
    }
}

#[test]
fn decoding_and_scanning_stay_linear() {
    assert_linear(r#"{"log":""#, r#""}"#);
}

#[test]
fn decoding_and_scanning_plain_text_stay_linear() {
    assert_linear("log: ", "");
}

/// A string with no backslash can hold a quoted name in single quotes only, so
/// strings with neither are not read again, however many there are.
#[test]
fn strings_with_no_backslash_or_single_quote_cost_no_scan() {
    let words = vec![r#""short words""#; 1000].join(",");
    let scanned = |text: String| {
        let mut leaf = json!(text);
        super::quoted::work::counted(|| {
            Redactor::new().scan_and_redact(&mut leaf);
        })
    };
    assert_eq!(scanned(format!("[{words}]")), (0, 0));
    // One string that needs the read does not bring the others in.
    assert_eq!(scanned(format!(r#"[{words},"it's"]"#)), (0, "it's".len()));
}

/// A log line that is no JSON document, holding a string printed with its
/// escapes, and a document cut off before its end.
#[test]
fn an_escaped_assignment_in_plain_text_is_redacted() {
    let cut = |log: &str| format!(r#"{{"log":"{log}","n":"#);
    let line = |log: &str| format!(r"C:\new\u00zz {log} \q");
    let forms: [&dyn Fn(&str) -> String; 2] = [&cut, &line];
    for (index, form) in forms.iter().enumerate() {
        let row = format!("form {index}");
        let sent = form(&format!(r#"api_key=\"{}\" end"#, generic()));
        let want = form(&format!("{REDACTED} end"));
        assert_delivers(&sent, &want, &[API_KEY_DESCRIPTION], &row);
        let label = |value: &str| form(&format!(r#"aws_secret_access_key=\"{value}\" end"#));
        assert_delivers(&label(&aws()), &label(REDACTED), &[RULE], &row);
        let name = |value: &str| form(&format!(r#"\"api_key\": \"{value}\" end"#));
        assert_delivers(&name(&generic()), &name(REDACTED), &[QUOTED], &row);
    }
}

/// The second secret is found twice, as it is and decoded, and the first only
/// decoded: the spans overlap and come out of text order.
#[test]
fn a_secret_found_raw_and_decoded_in_plain_text_is_replaced_once() {
    let value = generic();
    let sent = format!(r#"api_key=\"{value}\" then api_key='{value}' end"#);
    let want = format!("{REDACTED} then {REDACTED} end");
    assert_delivers(&sent, &want, &[API_KEY_DESCRIPTION], "both");
    let second = sent.rfind("api_key").expect("just written");
    let end = sent.len() - " end".len();
    let first = sent.find(" then").expect("just written");
    let spans = Redactor::new().credential_spans(&sent);
    assert_eq!(spans, [(0, first), (second, end)]);
}

/// A connection string found as it is ends inside a label found decoded: two
/// rules, two depths, one marker, and every other byte as sent.
#[test]
fn two_rules_that_overlap_raw_and_decoded_leave_one_marker() {
    let line = |secret: &str| format!(r"C:\new\u00zz \\host {secret} end \q");
    let (scheme, value) = ("postgres", generic());
    let sent = line(&format!(r#"{scheme}://user@host/api_key = \"{value}\""#));
    let endings = ["Database Connection String", API_KEY_DESCRIPTION];
    assert_delivers(&sent, &line(REDACTED), &endings, "two rules");
}

/// The same line as an object's key, and as the text the masks cut at spans.
#[test]
fn an_escaped_assignment_is_found_on_every_plain_text_route() {
    let secret = format!(r#"api_key=\"{}\""#, generic());
    let (found, out) = scan(&json!({ format!("at {secret} end"): 1 }));
    let want = json!({ format!("at {REDACTED} end"): 1 });
    assert!(out == want, "the key is not as wanted");
    assert_eq!(found.len(), 1);
    let spans = Redactor::new().credential_spans(&format!("at {secret} end"));
    assert_eq!(spans, [(3, 3 + secret.len())]);
}

#[test]
fn plain_text_with_backslashes_and_no_secret_is_left_as_sent() {
    for text in [
        r"C:\new\table\users api_key",
        r#"grep \"api_key\" \\host\share"#,
        r#"api_key=\"${API_KEY}\" \x \u12"#,
    ] {
        let row = format!("a text of {} bytes", text.len());
        assert_delivers(text, text, &[], &row);
        let key = json!({ text: 1 });
        assert!(scan(&key) == (Vec::new(), key.clone()), "{row}, as a key");
    }
}

#[test]
fn a_quoted_name_in_plain_text_is_redacted() {
    for quote in ['"', '\''] {
        for sign in [":", ": ", "=", " = "] {
            let names = ["api_key", "X-Api-Key", "secretKey"];
            for (index, name) in names.iter().enumerate() {
                let line = |value: &str| {
                    format!("sent {{{quote}{name}{quote}{sign}{quote}{value}{quote}}} ok")
                };
                let row = format!("quote {quote}, sign {sign:?}, name {index}");
                assert_delivers(&line(&generic()), &line(REDACTED), &[QUOTED], &row);
            }
        }
    }
}

#[test]
fn a_quoted_name_in_a_literal_is_redacted() {
    let double = |value: &str| format!(r#"{{"api_key":"{value}","n":1}}"#);
    let single = |value: &str| format!("{{'api_key': '{value}', 'n': 1}}");
    let nested = |value: &str| json!({ "body": double(value) }).to_string();
    let forms: [&dyn Fn(&str) -> String; 3] = [&double, &single, &nested];
    for form in forms {
        assert_literal(&raw(&form(&generic())), &raw(&form(REDACTED)), &[QUOTED]);
    }
}

#[test]
fn a_single_quoted_value_with_an_escaped_slash_is_redacted() {
    let value = generic().replace('/', r"\/");
    assert_literal(
        &format!("'api_key': '{value}'"),
        &format!("'api_key': '{REDACTED}'"),
        &[QUOTED],
    );
    assert_literal(
        &format!("api_key='{value}'"),
        REDACTED,
        &[API_KEY_DESCRIPTION],
    );
}

/// Both rules know `aws_secret_key`; the AWS rule alone reports it.
#[test]
fn an_aws_name_in_quotes_reports_once() {
    let line = |value: &str| format!("got 'aws_secret_key': '{value}' ok");
    assert_delivers(&line(&aws()), &line(REDACTED), &[RULE], "plain text");
    assert_literal(&line(&aws()), &line(REDACTED), &[RULE]);
}

/// The document's own `api_key` member is no quoted name to this rule, or its
/// key would be renamed.
#[test]
fn ordinary_json_members_keep_their_keys_and_findings() {
    let body = |value: &str| documents(&format!(r#""api_key":"{value}","n":1"#));
    for (before, after) in body(&generic()).iter().zip(&body(REDACTED)) {
        assert_delivers(before, after, &[MEMBER], "a member");
    }
}

#[test]
fn ordinary_json_and_prose_do_not_match() {
    let value = generic();
    for text in [
        format!(r#""api_key":"{}""#, &value[..19]),
        r#""api_key":null,"secret_key":true"#.to_owned(),
        r#""api_key":{"type":"string"}"#.to_owned(),
        format!(r#""api_key_id":"{value}""#),
        format!(r#""name":"api_key","value":"{value}""#),
        format!(r#""required":["api_key"],"digest":"{value}""#),
        format!(r#"Set "api_key" as the guide at {value} says"#),
    ] {
        let line = format!("see {{{text}}} there");
        let row = format!("a text of {} bytes", text.len());
        assert_delivers(&line, &line, &[], &row);
        assert_literal(&raw(&line), &raw(&line), &[]);
    }
}

/// An accepted false hit: forty hex digits after such a label could be a
/// commit, and nothing in them tells.
#[test]
fn a_commit_id_after_a_quoted_name_is_redacted_as_a_known_limit() {
    let id = "0123456789abcdef".repeat(3)[..40].to_owned();
    let line = |value: &str| format!(r#"bump "secret_key": "{value}" today"#);
    assert_delivers(&line(&id), &line(REDACTED), &[QUOTED], "a commit id");
}

#[test]
fn an_exempt_value_with_no_backslash_keeps_every_byte() {
    assert_exempt_kept(&format!("'api_key': '{}'", generic()));
}

#[test]
fn a_quoted_name_in_a_key_with_no_backslash_renames_the_key() {
    let body = |value: &str| documents(&format!(r#""'api_key':'{value}'":1"#));
    for (before, after) in body(&generic()).iter().zip(&body(REDACTED)) {
        assert_delivers(before, after, &[QUOTED], "a key");
    }
}

/// The stderr mask, the answer scrubber and the command-line excerpt all cut
/// at these spans. They must hold the value and nothing else; the scrubber is
/// then run to show the captured object can still be read.
#[test]
fn plain_text_routes_get_the_value_alone() {
    // Letters in order, so ten of them occur in one place only.
    let value: String = ('a'..='x').collect();
    let text = format!(r#"{{"api_key":"{value}","n":1}}"#);
    let start = text.find(&value).expect("just written");
    let spans = [(start, start + value.len())];
    assert_eq!(Redactor::new().credential_spans(&text), spans);
    assert_eq!(
        crate::security::secret_redaction::credential_spans(&text),
        spans
    );
    let needle = [value[..10].to_owned()];
    let out = crate::security::secret_redaction::redact_untruncated(&text, &needle, &[]);
    assert!(!out.contains(&value[10..]), "the rest was left");
    let read: Value = serde_json::from_str(&out).expect("readable JSON");
    assert_eq!(read["n"], 1);
    assert!(read["api_key"].is_string(), "the member is no string");
}
