// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! More save rows: the receipt for a caller who may not see a save, the live
//! stream, restarts from a token the reader cannot follow, and counts across
//! passes and caps. Built on the parent's fixtures.

use serde_json::Value;

use super::super::access::Access;
use super::super::forward::{Log, Mark, Search, StreamKind, rows_after};
use super::super::reader::{Cursor, Limits, LogPos};
use super::super::{ListQuery, Logs, list_page};
use super::{T1, T2, T3, for_save, intent, json_of, outcome, pages, rows_of, saves_log, secs};

/// A record's place, as the stream names it, from its hash and counter.
fn mark(hash: &str, counter: u64) -> Mark {
    let hex = hash.strip_prefix("sha256:").expect("a sha256 hash");
    Mark {
        counter,
        hash16: hex[..16].to_owned(),
    }
}

/// The open saves a page's token holds, through the module's own decoder.
fn open_in(page: &Value) -> Vec<String> {
    let token = page["next_cursor"].as_str().expect("a next page");
    super::super::cursor::decode(token)
        .expect("a token this process sealed")
        .open
}

const ISSUER: &str = "https://issuer.example";

/// The token rows' log, oldest first: a call, a save's intent, a call, the
/// save's outcome. Each call is owned by the restricted callers below and on
/// their backend, so a page of one row ends with the outcome read above the
/// edge and the intent below it. Returns the log and each record's hash.
fn token_log(dir: &tempfile::TempDir) -> (Logs, Vec<String>) {
    let owned = || {
        let mut c = super::super::decision_fixtures::call("srv", "tool", None);
        c["who"] = serde_json::json!({"account": "acct", "authority": ISSUER, "subject": "acct"});
        c
    };
    let records = vec![owned(), intent(T1), owned(), outcome("applied", T2)];
    saves_log(dir, records, &[(3, 1)])
}

/// The three callers who may not see a save row.
fn restricted() -> [Access; 3] {
    [
        Access::Own {
            issuer: ISSUER.into(),
            subject: "acct".into(),
        },
        Access::Scoped {
            owner: Some((ISSUER.into(), "acct".into())),
            backends: vec!["srv".into()],
        },
        Access::Scoped {
            owner: None,
            backends: vec!["srv".into()],
        },
    ]
}

/// A one-row page's query, continuing from `token` when there is one.
fn one_row(token: Option<&str>) -> ListQuery {
    ListQuery {
        limit: Some("1".into()),
        cursor: token.map(str::to_owned),
        ..ListQuery::default()
    }
}

/// A page's next token's body as text: the base64url JSON before the dot.
fn body_text(page: &Value) -> String {
    use base64::Engine as _;
    let token = page["next_cursor"].as_str().expect("a next page");
    let (body, _) = token.split_once('.').expect("a sealed token");
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(body)
        .expect("base64url");
    String::from_utf8(bytes).expect("a JSON body")
}

/// The page `access` gets for `token`, and every page after it, in order.
async fn read_from(logs: &Logs, access: &Access, token: Option<&str>) -> Vec<Value> {
    let mut read = vec![json_of(list_page(logs, access, &one_row(token))).await];
    while let Some(next) = read.last().and_then(|p| p["next_cursor"].as_str()) {
        let next = next.to_owned();
        read.push(json_of(list_page(logs, access, &one_row(Some(&next)))).await);
        assert!(read.len() < 20, "the read never ended");
    }
    read
}

/// Record `i`'s row id, as the list writes it.
fn row_id(hashes: &[String], i: usize) -> String {
    let hex = hashes[i].strip_prefix("sha256:").expect("a sha256 hash");
    format!("{}-{}", i + 1, &hex[..16])
}

/// The ids of every row over `read`, in order.
fn ids_over(read: &[Value]) -> Vec<String> {
    rows_of(read)
        .iter()
        .map(|r| r["id"].as_str().unwrap_or_default().to_owned())
        .collect()
}

/// Leg 1: a caller who may not see save rows, whose first page ends with a
/// save's outcome passed above the edge and its intent below, is handed a
/// token that holds no open save and names the intent nowhere.
#[tokio::test]
async fn r10_a_restricted_callers_token_holds_no_save() {
    let dir = tempfile::tempdir().expect("a dir");
    let (logs, hashes) = token_log(&dir);
    for access in restricted() {
        let first = json_of(list_page(&logs, &access, &one_row(None))).await;
        assert_eq!(
            ids_over(&[first.clone()]),
            [row_id(&hashes, 2)],
            "premise: {first}"
        );
        assert!(
            first["next_cursor"].is_string(),
            "premise: a next page: {first}"
        );
        assert!(open_in(&first).is_empty(), "{access:?}: {first}");
        assert!(
            !body_text(&first).contains(&hashes[1]),
            "{access:?}: {first}"
        );
    }
}

/// Leg 2: an admin's first page is the save's admin action; its token holds
/// exactly that save's intent id and no withheld flag; the next page is no
/// restart; and over the whole read the save is one row and its intent none.
#[tokio::test]
async fn r10_an_admins_token_holds_the_open_save() {
    let dir = tempfile::tempdir().expect("a dir");
    let (logs, hashes) = token_log(&dir);
    let read = read_from(&logs, &Access::All, None).await;
    assert_eq!(ids_over(&read[..1]), [row_id(&hashes, 3)], "{read:?}");
    assert_eq!(open_in(&read[0]), [hashes[1].clone()], "{}", read[0]);
    assert!(
        !body_text(&read[0]).contains("open_withheld"),
        "{}",
        read[0]
    );
    assert_eq!(read[1]["cursor_reset"], false, "{}", read[1]);
    let rows = rows_of(&read);
    let save = for_save(&rows, &hashes[1]);
    assert_eq!(save.len(), 1, "{rows:?}");
    assert_eq!(save[0]["kind"], "admin_action", "{}", save[0]);
}

/// Leg 3: a restricted caller reads exactly its two calls, newest first,
/// each once, and no save row.
#[tokio::test]
async fn r10_a_restricted_read_lists_exactly_its_calls() {
    let dir = tempfile::tempdir().expect("a dir");
    let (logs, hashes) = token_log(&dir);
    for access in restricted() {
        let read = read_from(&logs, &access, None).await;
        let expected = [row_id(&hashes, 2), row_id(&hashes, 0)];
        assert_eq!(ids_over(&read), expected, "{access:?}: {read:?}");
    }
}

/// Leg 4: a restricted caller's token says the set was withheld; presented
/// by an admin it restarts the read at the newest row, which then holds the
/// save once, as its admin action, and never as an unfinished save.
#[tokio::test]
async fn r10_a_withheld_token_restarts_an_admins_read() {
    let dir = tempfile::tempdir().expect("a dir");
    let (logs, hashes) = token_log(&dir);
    for access in restricted() {
        let first = json_of(list_page(&logs, &access, &one_row(None))).await;
        let body: Value = serde_json::from_str(&body_text(&first)).expect("JSON");
        assert_eq!(body["open_withheld"], true, "{access:?}: {body}");
        let token = first["next_cursor"].as_str().expect("a next page");
        let read = read_from(&logs, &Access::All, Some(token)).await;
        assert_eq!(read[0]["cursor_reset"], true, "{access:?}: {}", read[0]);
        assert_eq!(ids_over(&read[..1]), [row_id(&hashes, 3)], "{access:?}");
        let rows = rows_of(&read);
        let save = for_save(&rows, &hashes[1]);
        assert_eq!(save.len(), 1, "{access:?}: {rows:?}");
        assert_eq!(save[0]["kind"], "admin_action", "{access:?}: {}", save[0]);
    }
}

/// Leg 5: an admin's token presented by a restricted caller is no restart;
/// the read from there is exactly the two calls, and the token it hands on
/// holds no open save and names the intent nowhere.
#[tokio::test]
async fn r10_an_admins_token_replayed_restricted_hands_on_no_save() {
    let dir = tempfile::tempdir().expect("a dir");
    let (logs, hashes) = token_log(&dir);
    let admin = json_of(list_page(&logs, &Access::All, &one_row(None))).await;
    let token = admin["next_cursor"].as_str().expect("a next page");
    for access in restricted() {
        let read = read_from(&logs, &access, Some(token)).await;
        assert_eq!(read[0]["cursor_reset"], false, "{access:?}: {}", read[0]);
        let expected = [row_id(&hashes, 2), row_id(&hashes, 0)];
        assert_eq!(ids_over(&read), expected, "{access:?}: {read:?}");
        assert!(open_in(&read[0]).is_empty(), "{access:?}: {}", read[0]);
        assert!(
            !body_text(&read[0]).contains(&hashes[1]),
            "{access:?}: {}",
            read[0]
        );
    }
}

/// A caller who may not see a save asks for its records by id: each answers
/// as a missing one does, the intent of a finished save, the intent of an
/// unfinished one, and the admin action. An admin reads all three.
/// Mutant killed: the receipt skipping its access check for a save intent.
#[test]
fn r5e_a_non_admin_gets_no_receipt_for_a_save() {
    let dir = tempfile::tempdir().expect("a dir");
    let entries = vec![intent(T1), intent(T2), outcome("applied", T3)];
    let (logs, ids) = saves_log(&dir, entries, &[(2, 0)]);
    let check = logs.check();
    let own = Access::Own {
        issuer: "https://issuer.example".into(),
        subject: "acct".into(),
    };
    let ask = |counter: u64, hash: &str, access: &Access| {
        let hex = hash.strip_prefix("sha256:").expect("a sha256 hash");
        let id =
            super::super::receipt::parse_id(&format!("{counter}-{}", &hex[..16])).expect("an id");
        super::super::receipt::receipt(&logs.invocation, &id, access, &check)
            .expect("the log reads")
    };
    for (counter, hash) in [(1, &ids[0]), (2, &ids[1]), (3, &ids[2])] {
        assert!(
            ask(counter, hash, &Access::All).is_some(),
            "premise: an admin reads record {counter}"
        );
        assert_eq!(ask(counter, hash, &own), None, "record {counter}");
    }
}

/// The live stream never serves a save's intent. Read while the save runs,
/// the list shows it once, in progress; once its outcome lands, the stream
/// serves that admin action under the intent's id, the whole log streamed
/// holds no intent row, and a fresh list read shows the save once, as its
/// admin action. Mutant killed: the activity stream keeping save intents.
#[tokio::test]
async fn r11_the_stream_serves_the_outcome_never_the_intent() {
    let dir = tempfile::tempdir().expect("a dir");
    let (logs, ids) = saves_log(&dir, vec![intent(T1)], &[]);
    let running = {
        let _clock = crate::clock::test_clock::at_secs(secs(T1) + 1);
        rows_of(&pages(&logs, ListQuery::default(), 50).await)
    };
    let save = for_save(&running, &ids[0]);
    assert_eq!(save.len(), 1, "{running:?}");
    assert_eq!(save[0]["save_outcome"], "in_progress", "{}", save[0]);
    let mut entries = vec![intent(T1), outcome("applied", T2)];
    entries[1]["intent_id"] = ids[0].clone().into();
    super::super::decision_fixtures::write_chained(&logs.invocation, &mut entries);
    assert_eq!(
        entries[0]["entry_hash"],
        ids[0].as_str(),
        "premise: same intent"
    );
    let log = Log {
        path: &logs.invocation,
        kind: StreamKind::Activity,
        generation: 0,
        secret: None,
    };
    let wide = Limits {
        matches: 200,
        bytes: 8 << 20,
    };
    let stop = mark(entries[1]["entry_hash"].as_str().expect("a hash"), 2);
    let stream = |from: Option<&Mark>| {
        let page = rows_after(
            &log,
            from,
            Some(&stop),
            &Access::All,
            wide,
            &mut Search::default(),
        )
        .expect("the stream reads");
        page.rows.into_iter().map(|r| r.row).collect::<Vec<Value>>()
    };
    let next = stream(Some(&mark(&ids[0], 1)));
    assert_eq!(next.len(), 1, "{next:?}");
    assert_eq!(next[0]["kind"], "admin_action", "{}", next[0]);
    assert_eq!(next[0]["intent_id"], ids[0].as_str(), "{}", next[0]);
    assert_eq!(next[0]["save_outcome"], "applied", "{}", next[0]);
    let whole = stream(None);
    assert_eq!(whole.len(), 1, "the intent is never streamed: {whole:?}");
    assert_eq!(whole[0]["kind"], "admin_action", "{}", whole[0]);
    let fresh = rows_of(&pages(&logs, ListQuery::default(), 50).await);
    let once = for_save(&fresh, &ids[0]);
    assert_eq!(once.len(), 1, "{fresh:?}");
    assert_eq!(once[0]["kind"], "admin_action", "{}", once[0]);
}

/// A token for the restart rows: it claims the unfinished save (`open`) has
/// its outcome above, and that the read began when that save was young.
fn token_cursor(inv: LogPos, open: &str) -> Cursor {
    let young = chrono::DateTime::from_timestamp(i64::try_from(secs(T1) + 1).expect("in range"), 0)
        .expect("a time");
    Cursor {
        inv: Some(inv),
        gov: None,
        gov_bound: None,
        open: vec![open.to_owned()],
        as_of: Some(young.to_rfc3339()),
        open_withheld: false,
    }
}

/// `cursor` sealed as the page token is, under a key this process never held.
fn sealed_elsewhere(cursor: &Cursor) -> String {
    use base64::Engine as _;
    use hmac::{KeyInit, Mac};
    let mut wire = serde_json::to_value(cursor).expect("a cursor serialises");
    wire["v"] = 1.into();
    let body = serde_json::to_vec(&wire).expect("the token body serialises");
    let mut tag = <hmac::Hmac<sha2::Sha256> as KeyInit>::new_from_slice(&[7; 32])
        .expect("HMAC takes any key length");
    tag.update(&body);
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    format!(
        "{}.{}",
        b64.encode(&body),
        b64.encode(tag.finalize().into_bytes())
    )
}

/// The page `token` asks for, read with the clock at `now`.
async fn page_from(logs: &Logs, token: String, now: u64) -> Value {
    let query = ListQuery {
        cursor: Some(token),
        ..ListQuery::default()
    };
    let _clock = crate::clock::test_clock::at_secs(now);
    json_of(list_page(logs, &Access::All, &query)).await
}

/// A restart: the page says so, states its own start, and pairs from
/// nothing open: the finished save is its admin action, and the unfinished
/// one, judged at the restart's start, where it is old, reads `unknown`.
fn assert_restarted(page: &Value, ids: &[String], now: u64) {
    assert_eq!(page["cursor_reset"], true, "{page}");
    let as_of = page["as_of"]
        .as_str()
        .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
        .expect("an as_of");
    assert_eq!(
        as_of.timestamp(),
        i64::try_from(now).expect("in range"),
        "{page}"
    );
    let rows = page["rows"].as_array().cloned().unwrap_or_default();
    let unfinished = for_save(&rows, &ids[0]);
    assert_eq!(unfinished.len(), 1, "{rows:?}");
    assert_eq!(unfinished[0]["kind"], "config_save", "{}", unfinished[0]);
    assert_eq!(
        unfinished[0]["save_outcome"], "unknown",
        "{}",
        unfinished[0]
    );
    let finished = for_save(&rows, &ids[1]);
    assert_eq!(finished.len(), 1, "{rows:?}");
    assert_eq!(finished[0]["kind"], "admin_action", "{}", finished[0]);
    assert_eq!(rows.len(), 2, "{rows:?}");
}

/// An unfinished save below a finished one.
fn restart_log(dir: &tempfile::TempDir) -> (Logs, Vec<String>) {
    let entries = vec![intent(T1), intent(T2), outcome("applied", T3)];
    saves_log(dir, entries, &[(2, 1)])
}

/// A token this process sealed, for a segment the log no longer keeps,
/// restarts at the head. Mutants killed: pairing the restarted page against
/// the abandoned read's open saves (the unfinished one is never listed);
/// keeping the abandoned read's start (the save reads `in_progress`).
#[tokio::test]
async fn r9_a_token_for_a_segment_no_longer_kept_restarts_and_pairs_exactly() {
    let dir = tempfile::tempdir().expect("a dir");
    let (logs, ids) = restart_log(&dir);
    let gone = LogPos {
        segment: 7,
        offset: 1,
    };
    let token = super::super::cursor::encode(&token_cursor(gone, &ids[0]));
    let now = secs(T1) + 10 * super::super::read_state::IN_PROGRESS.as_secs();
    assert_restarted(&page_from(&logs, token, now).await, &ids, now);
}

/// A token sealed under another key, for a position the log still holds,
/// is not followed: the read restarts at the head as for any token it
/// cannot open. Mutant killed: a token accepted without its seal (the read
/// continues with the token's open save and start).
#[tokio::test]
async fn r9_a_token_sealed_under_another_key_restarts_and_pairs_exactly() {
    let dir = tempfile::tempdir().expect("a dir");
    let (logs, ids) = restart_log(&dir);
    let len = std::fs::metadata(&logs.invocation).expect("the log").len();
    let kept = LogPos {
        segment: 0,
        offset: len,
    };
    let token = sealed_elsewhere(&token_cursor(kept, &ids[0]));
    let now = secs(T1) + 10 * super::super::read_state::IN_PROGRESS.as_secs();
    assert_restarted(&page_from(&logs, token, now).await, &ids, now);
}
