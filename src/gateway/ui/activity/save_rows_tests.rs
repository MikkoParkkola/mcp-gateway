// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A settings save is one Activity row everywhere it is read: its outcome
//! record, or its intent while no outcome in the read names it. Every row
//! asserts on what the list, export, counts or receipt actually answer, over
//! a log the test writes; page boundaries come from page sizes, never time.

use axum::response::Response;
use serde_json::{Value, json};

use super::access::Access;
use super::decision_fixtures::write_chained;
use super::export::{CAPS, collect, csv, ndjson_size};
use super::rows::Filter;
use super::{ListQuery, Logs, cursor, list_page};

/// A save's intent, stamped `at`, naming `account` as its caller. Its
/// recovery id is set and is not its own id, so a join on the wrong member
/// pairs nothing.
fn intent(at: &str) -> Value {
    json!({
        "event": "config_save_intent", "fields": ["gateway.name"],
        "base_revision": "rev-1", "outside_change": false,
        "recovery_intent_id": "sha256:not-this-save", "timestamp": at,
        "who": {"account": "acct", "principal": "SENTINEL-principal"},
    })
}

/// A save's outcome: its request's `admin_action`, ended `word`. The intent
/// id is filled in by [`saves_log`] from the intent it pairs with.
fn outcome(word: &str, at: &str) -> Value {
    json!({
        "event": "admin_action", "surface": "ui", "route": "/ui/api/settings",
        "method": "PUT", "http_status": 200, "who": {"account": "acct"},
        "save_outcome": word, "timestamp": at,
    })
}

/// Write `entries` oldest first, chained and hashed in one pass; each
/// `(outcome, intent)` pair of indexes gives the outcome its intent's own
/// entry hash as `intent_id`, as the writer does. The intent is older, so its
/// hash is final when its outcome is written, whatever lies between them.
/// Returns the log and every entry's hash.
fn saves_log(
    dir: &tempfile::TempDir,
    mut entries: Vec<Value>,
    pairs: &[(usize, usize)],
) -> (Logs, Vec<String>) {
    let path = dir.path().join("inv.jsonl");
    let mut prev = "genesis".to_owned();
    let mut text = String::new();
    let mut hashes: Vec<String> = Vec::new();
    for (i, entry) in entries.iter_mut().enumerate() {
        if let Some(&(_, intent)) = pairs.iter().find(|(outcome, _)| *outcome == i) {
            entry["intent_id"] = hashes[intent].clone().into();
        }
        entry["counter"] = (i + 1).into();
        entry["prev_entry_hash"] = prev.clone().into();
        let hash = crate::security::transparency_log::recompute_entry_hash(entry).expect("a hash");
        entry["entry_hash"] = hash.clone().into();
        text.push_str(&(entry.to_string() + "\n"));
        hashes.push(hash.clone());
        prev = hash;
    }
    std::fs::write(&path, text).expect("the log");
    let logs = Logs {
        invocation: path,
        governance: None,
        secret: None,
    };
    (logs, hashes)
}

/// One finished save in `dir`: its intent at `T1`, applied at `done`.
/// Returns the log and both records' hashes (the intent's first).
fn finished_save(dir: &tempfile::TempDir, done: &str) -> (Logs, Vec<String>) {
    saves_log(dir, vec![intent(T1), outcome("applied", done)], &[(1, 0)])
}

async fn json_of(response: Response) -> Value {
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("a body");
    serde_json::from_slice(&bytes).expect("JSON")
}

/// Every page of the list for `query` at `limit` rows a page, as an admin:
/// the pages' answers, in order.
async fn pages(logs: &Logs, mut query: ListQuery, limit: usize) -> Vec<Value> {
    query.limit = Some(limit.to_string());
    let mut out = Vec::new();
    loop {
        let page = json_of(list_page(logs, &Access::All, &query)).await;
        let next = page["next_cursor"].as_str().map(str::to_owned);
        out.push(page);
        match next {
            Some(token) => query.cursor = Some(token),
            None => return out,
        }
    }
}

/// The rows of every page, in order.
fn rows_of(pages: &[Value]) -> Vec<Value> {
    pages
        .iter()
        .flat_map(|p| p["rows"].as_array().cloned().unwrap_or_default())
        .collect()
}

/// The rows that carry `id` as their `intent_id`.
fn for_save<'a>(rows: &'a [Value], id: &str) -> Vec<&'a Value> {
    rows.iter().filter(|r| r["intent_id"] == id).collect()
}

/// The export's rows, as an admin with no filter.
fn exported(logs: &Logs) -> super::export::Collected {
    let check = logs.check();
    collect(
        &logs.invocation,
        None,
        &Filter::default(),
        &Access::All,
        &check,
        CAPS,
        ndjson_size,
    )
    .expect("the export reads")
}

const T1: &str = "2026-11-20T10:00:00+00:00";
const T2: &str = "2026-11-20T10:00:01+00:00";
const T3: &str = "2026-11-20T10:00:02+00:00";
const T4: &str = "2026-11-20T10:00:03+00:00";

/// R1, same page: a finished save is one row, its `admin_action`, carrying
/// the intent's own id and the outcome the writer recorded. Its intent is
/// not a second row. Red before: the row names neither member.
#[tokio::test]
async fn r1_a_finished_save_on_one_page_is_its_outcome_row() {
    let dir = tempfile::tempdir().expect("a dir");
    let (logs, ids) = finished_save(&dir, T2);
    let rows = rows_of(&pages(&logs, ListQuery::default(), 50).await);
    let save = for_save(&rows, &ids[0]);
    assert_eq!(save.len(), 1, "one row for the save: {rows:?}");
    assert_eq!(save[0]["kind"], "admin_action", "{}", save[0]);
    assert_eq!(save[0]["save_outcome"], "applied", "{}", save[0]);
    assert_eq!(rows.len(), 1, "the paired intent is not a row: {rows:?}");
}

/// R1, two pages: the outcome on page 1, its intent on page 2. The page
/// token carries the open id across, so page 2 lists nothing for it.
/// Mutant killed: the set dropped at the page boundary (page 2 then lists
/// the intent as a second row).
#[tokio::test]
async fn r1_a_save_split_across_two_pages_is_one_row() {
    let dir = tempfile::tempdir().expect("a dir");
    let (logs, ids) = finished_save(&dir, T2);
    let pages = pages(&logs, ListQuery::default(), 1).await;
    assert!(
        pages.len() >= 2,
        "premise: the save spans two pages: {pages:?}"
    );
    let rows = rows_of(&pages);
    assert_eq!(for_save(&rows, &ids[0]).len(), 1, "{rows:?}");
    assert_eq!(rows.len(), 1, "{rows:?}");
}

/// R1, interleaved: intent A, intent B, then A's outcome, with B unfinished.
/// The answer holds A's outcome row and B's `config_save` row, each by its
/// own id. Mutant killed: pairing by nearest position (it pairs A's outcome
/// with B's intent and lists A's).
#[tokio::test]
async fn r1_interleaved_saves_pair_by_id_not_position() {
    let dir = tempfile::tempdir().expect("a dir");
    let entries = vec![intent(T1), intent(T2), outcome("applied", T3)];
    let (logs, ids) = saves_log(&dir, entries, &[(2, 0)]);
    let rows = rows_of(&pages(&logs, ListQuery::default(), 50).await);
    let a = for_save(&rows, &ids[0]);
    let b = for_save(&rows, &ids[1]);
    assert_eq!(a.len(), 1, "{rows:?}");
    assert_eq!(a[0]["kind"], "admin_action", "{}", a[0]);
    assert_eq!(b.len(), 1, "{rows:?}");
    assert_eq!(b[0]["kind"], "config_save", "{}", b[0]);
    assert_eq!(rows.len(), 2, "{rows:?}");
}

/// R1, time window: a `to` bound between the intent and its outcome. That
/// window holds no row for the save (the outcome is outside it, and the
/// paired intent is never listed); the window that holds the outcome holds
/// the one row. Mutant killed: the set updated after the filter.
#[tokio::test]
async fn r1_a_window_holding_only_the_intent_lists_no_row_for_the_save() {
    let dir = tempfile::tempdir().expect("a dir");
    let (logs, ids) = finished_save(&dir, T3);
    let before = ListQuery {
        to: Some(T2.to_owned()),
        ..ListQuery::default()
    };
    let early = rows_of(&pages(&logs, before, 50).await);
    assert!(early.is_empty(), "the window before the outcome: {early:?}");
    let after = ListQuery {
        from: Some(T2.to_owned()),
        ..ListQuery::default()
    };
    let late = rows_of(&pages(&logs, after, 50).await);
    assert_eq!(for_save(&late, &ids[0]).len(), 1, "{late:?}");
}

/// R2: with an intent, each outcome is served as the writer wrote it, on
/// one row with the intent's id. Without one (refused or stale before any
/// intent), the row has no `intent_id` and opens nothing.
#[tokio::test]
async fn r2_each_outcome_is_served_as_written() {
    for word in ["applied", "unchanged", "rolled_back", "refused"] {
        let dir = tempfile::tempdir().expect("a dir");
        let (logs, ids) = saves_log(&dir, vec![intent(T1), outcome(word, T2)], &[(1, 0)]);
        let rows = rows_of(&pages(&logs, ListQuery::default(), 50).await);
        let save = for_save(&rows, &ids[0]);
        assert_eq!(save.len(), 1, "{word}: {rows:?}");
        assert_eq!(save[0]["save_outcome"], word, "{word}: {}", save[0]);
    }
    for word in ["refused", "stale"] {
        let dir = tempfile::tempdir().expect("a dir");
        let (logs, _) = saves_log(&dir, vec![outcome(word, T1)], &[]);
        let rows = rows_of(&pages(&logs, ListQuery::default(), 50).await);
        assert_eq!(rows.len(), 1, "{word}: {rows:?}");
        assert_eq!(rows[0]["save_outcome"], word, "{word}: {}", rows[0]);
        assert!(rows[0].get("intent_id").is_none(), "{word}: {}", rows[0]);
    }
}

/// R4: an `indeterminate` save is served as `unknown`, never as applied or
/// rolled back. Mutant killed: serving the word as written.
#[tokio::test]
async fn r4_an_indeterminate_save_reads_unknown() {
    let dir = tempfile::tempdir().expect("a dir");
    let entries = vec![intent(T1), outcome("indeterminate", T2)];
    let (logs, ids) = saves_log(&dir, entries, &[(1, 0)]);
    let rows = rows_of(&pages(&logs, ListQuery::default(), 50).await);
    let save = for_save(&rows, &ids[0]);
    assert_eq!(save.len(), 1, "{rows:?}");
    assert_eq!(save[0]["save_outcome"], "unknown", "{}", save[0]);
}

/// R6: an `admin_action` of another route has neither save member, and
/// every other intent the config writer appends is still not a row. Each
/// event is named: a match on the `config_` prefix would list them.
#[tokio::test]
async fn r6_other_records_are_unchanged() {
    let dir = tempfile::tempdir().expect("a dir");
    let mut other = outcome("applied", T1);
    let fields = other.as_object_mut().expect("a record");
    fields.remove("save_outcome");
    fields.insert("route".into(), "/ui/api/backends".into());
    let mut entries = vec![other];
    for event in [
        "config_recovery_intent",
        "config_adopt_intent",
        "config_restore_intent",
        "config_key_create_intent",
        "config_key_revoke_intent",
        "config_backend_intent",
    ] {
        let mut e = intent(T2);
        e["event"] = event.into();
        entries.push(e);
    }
    let (logs, _) = saves_log(&dir, entries, &[]);
    let rows = rows_of(&pages(&logs, ListQuery::default(), 50).await);
    assert_eq!(
        rows.len(),
        1,
        "only the other route's admin action: {rows:?}"
    );
    assert!(rows[0].get("save_outcome").is_none(), "{}", rows[0]);
    assert!(rows[0].get("intent_id").is_none(), "{}", rows[0]);
}

/// R9b: an unfinished save's row passes the caller filter on its account
/// and is absent under an outcome or server filter, as an `admin_action`
/// row is; a text query matches neither, since a save names no tool.
#[tokio::test]
async fn r9b_filters_treat_both_save_rows_alike() {
    let dir = tempfile::tempdir().expect("a dir");
    let entries = vec![intent(T1), intent(T2), outcome("applied", T3)];
    let (logs, ids) = saves_log(&dir, entries, &[(2, 1)]);
    let with = |set: fn(&mut ListQuery)| {
        let mut q = ListQuery::default();
        set(&mut q);
        q
    };
    let by_caller = rows_of(&pages(&logs, with(|q| q.caller = Some("acct".into())), 50).await);
    assert_eq!(
        for_save(&by_caller, &ids[0]).len(),
        1,
        "unfinished: {by_caller:?}"
    );
    assert_eq!(
        for_save(&by_caller, &ids[1]).len(),
        1,
        "finished: {by_caller:?}"
    );
    for (name, query) in [
        ("outcome", with(|q| q.outcome = Some("ok".into()))),
        ("server", with(|q| q.server = Some("srv".into()))),
        ("text", with(|q| q.q = Some("gateway".into()))),
        ("another caller", with(|q| q.caller = Some("other".into()))),
    ] {
        let rows = rows_of(&pages(&logs, query, 50).await);
        assert!(rows.is_empty(), "{name}: {rows:?}");
    }
}

/// R10: a scope that is not the admin's sees no `config_save` row, as it
/// sees no `admin_action` row.
#[tokio::test]
async fn r10_a_non_admin_scope_sees_no_save_row() {
    let dir = tempfile::tempdir().expect("a dir");
    let (logs, _) = saves_log(&dir, vec![intent(T1)], &[]);
    let own = Access::Own {
        issuer: "https://issuer.example".into(),
        subject: "acct".into(),
    };
    let query = ListQuery::default();
    let page = json_of(list_page(&logs, &own, &query)).await;
    assert_eq!(page["rows"], json!([]), "{page}");
    let admin = rows_of(&pages(&logs, ListQuery::default(), 50).await);
    assert_eq!(admin.len(), 1, "premise: an admin sees it: {admin:?}");
}

/// R5: the export holds the list's rows by the same rule (a finished save's
/// outcome row, an unfinished save's `config_save` row), the CSV carries the
/// two columns, and every row is counted once.
#[tokio::test]
async fn r5_the_export_lists_each_save_once() {
    let dir = tempfile::tempdir().expect("a dir");
    let entries = vec![intent(T1), intent(T2), outcome("applied", T3)];
    let (logs, ids) = saves_log(&dir, entries, &[(2, 0)]);
    let collected = exported(&logs);
    assert_eq!(collected.rows.len(), 2, "{:?}", collected.rows);
    let finished = for_save(&collected.rows, &ids[0]);
    let unfinished = for_save(&collected.rows, &ids[1]);
    assert_eq!(finished.len(), 1, "{:?}", collected.rows);
    assert_eq!(finished[0]["kind"], "admin_action");
    assert_eq!(unfinished.len(), 1, "{:?}", collected.rows);
    assert_eq!(unfinished[0]["kind"], "config_save");
    assert!(
        collected.as_of.is_some(),
        "the export states when its read began"
    );
    let text = csv(&collected);
    let header = text.lines().next().expect("a header");
    for column in ["save_outcome", "intent_id"] {
        assert!(header.split(',').any(|c| c == column), "{column}: {header}");
    }
    assert!(
        text.contains(&ids[1]),
        "the unfinished save's id in the CSV"
    );
}

/// R7: 65 finished saves whose outcomes all lie on page 1 and whose intents
/// all lie on page 2, and below them one unfinished intent: 66 rows over the
/// read, one per save by id, the 65 their `admin_action`s. Pins that 65 pair
/// across one boundary (r1 broke at 65); it does not prove no larger cap.
#[tokio::test]
async fn r7_sixty_five_saves_across_one_boundary_pair() {
    const SAVES: usize = 65;
    let dir = tempfile::tempdir().expect("a dir");
    let stamp = |i: usize| format!("2026-11-20T10:{:02}:{:02}+00:00", i / 60, i % 60);
    let mut entries = vec![intent(&stamp(0))];
    entries.extend((1..=SAVES).map(|i| intent(&stamp(i))));
    entries.extend((1..=SAVES).map(|i| outcome("applied", &stamp(SAVES + i))));
    let pairs: Vec<(usize, usize)> = (1..=SAVES).map(|i| (SAVES + i, i)).collect();
    let (logs, ids) = saves_log(&dir, entries, &pairs);
    let pages = pages(&logs, ListQuery::default(), SAVES).await;
    assert!(pages.len() >= 2, "premise: the intents lie past page 1");
    let rows = rows_of(&pages);
    assert_eq!(rows.len(), SAVES + 1, "{} rows", rows.len());
    for id in &ids[1..=SAVES] {
        let save = for_save(&rows, id);
        assert_eq!(save.len(), 1, "{id}");
        assert_eq!(save[0]["kind"], "admin_action", "{id}");
    }
    let unfinished = for_save(&rows, &ids[0]);
    assert_eq!(unfinished.len(), 1);
    assert_eq!(unfinished[0]["kind"], "config_save");
}

/// R7b: saves wholly on page 1, and page 2 continuing inside the window the
/// reader re-reads above its cursor. The token after page 2 carries no open
/// save. Mutant killed: the set fed from that window (read forward, it meets
/// each intent before its outcome and leaves the outcome's id open).
#[tokio::test]
async fn r7b_the_window_above_the_cursor_does_not_feed_the_set() {
    let dir = tempfile::tempdir().expect("a dir");
    // Saves refused before any intent, below: page 2 ends among them, so it
    // hands out a token.
    let mut entries: Vec<Value> = (0..4).map(|_| outcome("refused", T1)).collect();
    for at in [T2, T3] {
        entries.push(intent(at));
        entries.push(outcome("applied", at));
    }
    let pairs = [(5, 4), (7, 6)];
    let (logs, _) = saves_log(&dir, entries, &pairs);
    let pages = pages(&logs, ListQuery::default(), 2).await;
    let token = pages
        .get(1)
        .and_then(|page| page["next_cursor"].as_str())
        .expect("premise: page 2 continues inside the window above it");
    let open = cursor::decode(token).expect("this process's token").open;
    assert!(open.is_empty(), "page 2's token left saves open: {open:?}");
}

/// R9: an altered token restarts at the head with `cursor_reset`, and that
/// page pairs exactly: the pair on it is one row, the unfinished intent one
/// `config_save` row.
#[tokio::test]
async fn r9_an_altered_token_restarts_and_pairs_exactly() {
    let dir = tempfile::tempdir().expect("a dir");
    let entries = vec![intent(T1), intent(T2), outcome("applied", T3)];
    let (logs, ids) = saves_log(&dir, entries, &[(2, 0)]);
    let query = ListQuery {
        cursor: Some("not-a-token.of-this-process".into()),
        ..ListQuery::default()
    };
    let page = json_of(list_page(&logs, &Access::All, &query)).await;
    assert_eq!(page["cursor_reset"], true, "{page}");
    let rows = page["rows"].as_array().cloned().unwrap_or_default();
    assert_eq!(for_save(&rows, &ids[0]).len(), 1, "{rows:?}");
    assert_eq!(for_save(&rows, &ids[1]).len(), 1, "{rows:?}");
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert!(
        page["as_of"].is_string(),
        "a restart states its own start: {page}"
    );
}

/// D4: every page of one read carries the same `as_of`.
#[tokio::test]
async fn every_page_of_one_read_carries_its_start() {
    let dir = tempfile::tempdir().expect("a dir");
    let entries = vec![intent(T1), intent(T2), outcome("applied", T3), intent(T4)];
    let (logs, _) = saves_log(&dir, entries, &[(2, 0)]);
    let pages = pages(&logs, ListQuery::default(), 1).await;
    assert!(pages.len() >= 2, "premise: more than one page");
    let first = pages[0]["as_of"].clone();
    assert!(first.is_string(), "{}", pages[0]);
    for page in &pages {
        assert_eq!(page["as_of"], first, "{page}");
    }
}

/// The counts answer for a window that reaches the log's oldest line.
async fn counted(logs: &Logs) -> Value {
    let query: super::counts::CountsQuery = serde_urlencoded::from_str(
        "from=2026-11-20T09%3A00%3A00%2B00%3A00&to=2026-11-20T11%3A00%3A00%2B00%3A00",
    )
    .expect("a counts query");
    let response = super::counts::count_page(
        logs,
        &Access::All,
        &query,
        super::counts::COUNT_SCAN_BYTES,
        |_| std::ops::ControlFlow::Continue(()),
    );
    json_of(response).await
}

/// R5c: counts count a save once. Over a paired save, an unfinished one and
/// a refused one, the window's total equals the rows the list shows for the
/// same window, read to its end, and the scan says it reached the end. Red
/// before the set: the paired intent is counted too.
#[tokio::test]
async fn r5c_counts_count_each_save_once() {
    let dir = tempfile::tempdir().expect("a dir");
    let entries = vec![
        intent(T1),
        intent(T2),
        outcome("applied", T3),
        outcome("refused", T4),
    ];
    let (logs, _) = saves_log(&dir, entries, &[(2, 0)]);
    let answer = counted(&logs).await;
    assert_eq!(
        answer["stopped"], "end",
        "premise: the window reaches the end: {answer}"
    );
    let window = ListQuery {
        from: Some("2026-11-20T09:00:00+00:00".into()),
        to: Some("2026-11-20T11:00:00+00:00".into()),
        ..ListQuery::default()
    };
    let listed = rows_of(&pages(&logs, window, 50).await).len();
    assert_eq!(listed, 3, "premise: three saves, three rows");
    assert_eq!(answer["counts"]["all"], listed, "{answer}");
}

/// R5e: a receipt for a save intent's id answers that line's own members and
/// no `save_outcome`, for a finished and an unfinished save alike; the
/// finished save's `admin_action` receipt carries its own `save_outcome`.
/// Red before: both intent ids answer as missing. Mutant killed: the receipt
/// judging the intent by its age (it would say `unknown` for a finished save).
#[tokio::test]
async fn r5e_a_receipt_names_no_outcome_for_an_intent() {
    let dir = tempfile::tempdir().expect("a dir");
    let entries = vec![intent(T1), intent(T2), outcome("applied", T3)];
    let (logs, ids) = saves_log(&dir, entries, &[(2, 0)]);
    let check = logs.check();
    let receipt_of = |counter: u64, hash: &str| {
        let hex = hash.strip_prefix("sha256:").expect("a sha256 hash");
        let id = super::receipt::parse_id(&format!("{counter}-{}", &hex[..16])).expect("an id");
        super::receipt::receipt(&logs.invocation, &id, &Access::All, &check).expect("the log reads")
    };
    for (counter, hash) in [(1, &ids[0]), (2, &ids[1])] {
        let body = receipt_of(counter, hash).expect("an intent's receipt");
        assert_eq!(body["kind"], "config_save", "{body}");
        assert_eq!(body["intent_id"], hash.as_str(), "{body}");
        assert!(body.get("save_outcome").is_none(), "{body}");
        assert!(!body.to_string().contains("SENTINEL"), "{body}");
    }
    let outcome = receipt_of(3, &ids[2]).expect("the outcome's receipt");
    assert_eq!(outcome["save_outcome"], "applied", "{outcome}");
}

/// Seconds since the epoch of an RFC 3339 time.
fn secs(at: &str) -> u64 {
    let t = chrono::DateTime::parse_from_rfc3339(at).expect("a time");
    u64::try_from(t.timestamp()).expect("after 1970")
}

/// The one unfinished save's `save_outcome` on a fresh read whose clock
/// reads `now` (seconds since the epoch).
async fn unfinished_at(logs: &Logs, now: u64) -> Value {
    let _clock = crate::clock::test_clock::at_secs(now);
    let rows = rows_of(&pages(logs, ListQuery::default(), 50).await);
    assert_eq!(rows.len(), 1, "{rows:?}");
    rows[0]["save_outcome"].clone()
}

/// R3: the age bound is strict, and it is the reader's own constant.
/// Mutants killed: a bound of one lock wait; `<=` in place of `<`.
#[tokio::test]
async fn r3_an_unfinished_save_reads_in_progress_only_below_the_bound() {
    let bound = super::read_state::IN_PROGRESS;
    assert_eq!(bound, crate::config_reload::RELOAD_LOCK_WAIT * 2);
    let bound = bound.as_secs();
    let dir = tempfile::tempdir().expect("a dir");
    let (logs, _) = saves_log(&dir, vec![intent(T1)], &[]);
    let written = secs(T1);
    assert_eq!(
        unfinished_at(&logs, written + bound - 1).await,
        "in_progress"
    );
    assert_eq!(unfinished_at(&logs, written + bound).await, "unknown");
    assert_eq!(unfinished_at(&logs, written + bound + 1).await, "unknown");
}

/// R7c: the age is judged at the read's start, not at the page's.
/// Mutant killed: judging against the page's own time.
#[tokio::test]
async fn r7c_a_read_judges_an_unfinished_save_as_of_its_start() {
    let bound = super::read_state::IN_PROGRESS.as_secs();
    for (start, word) in [(secs(T2) + 1, "in_progress"), (secs(T2) + bound, "unknown")] {
        let dir = tempfile::tempdir().expect("a dir");
        // The intent, below one finished save that fills page 1.
        let mut entries = vec![intent(T2), intent(T1), outcome("applied", T1)];
        let (logs, ids) = saves_log(&dir, entries.clone(), &[(2, 1)]);
        let mut query = ListQuery {
            limit: Some("1".into()),
            ..ListQuery::default()
        };
        let first = {
            let _clock = crate::clock::test_clock::at_secs(start);
            json_of(list_page(&logs, &Access::All, &query)).await
        };
        query.cursor = Some(first["next_cursor"].as_str().expect("page 2").to_owned());
        // The save's outcome lands above the read's head.
        let mut late = outcome("applied", T4);
        late["intent_id"] = ids[0].clone().into();
        entries[2]["intent_id"] = ids[1].clone().into();
        entries.push(late);
        write_chained(&logs.invocation, &mut entries);
        let rest = {
            let _clock = crate::clock::test_clock::at_secs(start + 10 * bound);
            let mut out = vec![json_of(list_page(&logs, &Access::All, &query)).await];
            while let Some(token) = out.last().and_then(|p| p["next_cursor"].as_str()) {
                query.cursor = Some(token.to_owned());
                out.push(json_of(list_page(&logs, &Access::All, &query)).await);
            }
            out
        };
        let read = rows_of(&rest);
        let save = for_save(&read, &ids[0]);
        assert_eq!(save.len(), 1, "{word}: {read:?}");
        assert_eq!(save[0]["kind"], "config_save", "{word}: {}", save[0]);
        assert_eq!(save[0]["save_outcome"], word, "{word}: {}", save[0]);
        for page in &rest {
            assert_eq!(page["as_of"], first["as_of"], "{word}: one start per read");
        }
        let fresh = rows_of(&pages(&logs, ListQuery::default(), 50).await);
        let once = for_save(&fresh, &ids[0]);
        assert_eq!(once.len(), 1, "{word}: {fresh:?}");
        assert_eq!(once[0]["kind"], "admin_action", "{word}: {}", once[0]);
    }
}

/// A log in `dir` holding one settings save's intent, appended by the
/// gateway's own writer with the clock at `at`, and nothing after it: a save
/// still running. Returns the log and the intent's id.
fn written_intent(dir: &std::sync::Arc<tempfile::TempDir>, at: u64) -> (Logs, String) {
    use crate::config_reload::{
        Audit, AuditPosture, FileRevision, GatewayAuth, Intent, IntentKind,
    };
    let log = std::sync::Arc::new(
        crate::security::TransparencyLogger::open(std::sync::Arc::new(
            crate::security::transparency_log::TransparencyLogConfig {
                enabled: true,
                path: dir.path().join("inv.jsonl").to_string_lossy().into_owned(),
                key_id: "unfinished-save".to_string(),
                ..Default::default()
            },
        ))
        .expect("open the log"),
    );
    log.keep_test_dir(std::sync::Arc::clone(dir));
    let audit = AuditPosture::of(Some(std::sync::Arc::clone(&log)), GatewayAuth::Off)
        .save_write(
            IntentKind::Save {
                fields: vec!["gateway.name".into()],
            },
            crate::security::audit::AuditWho::from_actor_id("acct"),
        )
        .expect("a posture with a log audits");
    let Audit::Required {
        mut sink,
        kind,
        writer,
    } = audit
    else {
        panic!("a posture with a log requires its audit");
    };
    let intent = Intent {
        kind,
        base: FileRevision::of(b"before"),
        outside_change: false,
        recovery_intent_id: None,
        writer,
    };
    let id = {
        let _clock = crate::clock::test_clock::at_secs(at);
        sink.append(&intent).expect("the intent is appended").0
    };
    let logs = Logs {
        invocation: log.path(),
        governance: None,
        secret: None,
    };
    (logs, id)
}

/// A save the writer has just started is in progress on a read a second
/// later, not unknown: the reader judges its age by the time the writer put
/// on it. Red before: the writer puts none, so the save reads `unknown`.
#[tokio::test]
async fn a_save_the_writer_just_started_reads_in_progress() {
    let dir = crate::test_dir_keep::kept_tempdir();
    let at = secs(T1);
    let (logs, id) = written_intent(&dir, at);
    let rows = {
        let _clock = crate::clock::test_clock::at_secs(at + 1);
        rows_of(&pages(&logs, ListQuery::default(), 50).await)
    };
    let save = for_save(&rows, &id);
    assert_eq!(save.len(), 1, "{rows:?}");
    assert_eq!(save[0]["save_outcome"], "in_progress", "{}", save[0]);
}

/// A time range around the moment a save started lists that save. Red
/// before: an intent with no time is outside every range, so the save is on
/// no page of the read.
#[tokio::test]
async fn a_time_range_holding_a_started_save_lists_it() {
    let dir = crate::test_dir_keep::kept_tempdir();
    let at = secs(T2);
    let (logs, id) = written_intent(&dir, at);
    let around = ListQuery {
        from: Some(T1.to_owned()),
        to: Some(T3.to_owned()),
        ..ListQuery::default()
    };
    let rows = {
        let _clock = crate::clock::test_clock::at_secs(at + 1);
        rows_of(&pages(&logs, around, 50).await)
    };
    assert_eq!(for_save(&rows, &id).len(), 1, "{rows:?}");
}

#[path = "save_cover_tests.rs"]
mod cover;
