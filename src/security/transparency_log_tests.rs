// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Unit tests for the transparency log (moved out for the file-size ceiling).

use std::sync::Arc;

use crate::security::transparency_log::temp::TempLog;

use super::*;

// ── Helpers ───────────────────────────────────────────────────────────────

fn cfg_no_sig(path: &Path) -> Arc<TransparencyLogConfig> {
    Arc::new(TransparencyLogConfig {
        enabled: true,
        path: path.to_string_lossy().to_string(),
        key_id: "test".to_string(),
        ..TransparencyLogConfig::default()
    })
}

fn cfg_with_sig(path: &Path) -> Arc<TransparencyLogConfig> {
    Arc::new(TransparencyLogConfig {
        enabled: true,
        path: path.to_string_lossy().to_string(),
        key_id: "test-key".to_string(),
        shared_secret: "a-test-secret-that-is-at-least-32-bytes!!".to_string(),
        ..TransparencyLogConfig::default()
    })
}

fn write_entry(logger: &TransparencyLogger, session: &str, counter_hint: &str) {
    logger
        .log_invocation(
            session,
            "caller",
            "srv",
            &format!("tool_{counter_hint}"),
            "sha256:aaaa",
            "sha256:bbbb",
        )
        .expect("log_invocation must succeed");
}

fn read_entries(path: &Path) -> Vec<serde_json::Value> {
    let content = std::fs::read_to_string(path).unwrap();
    content
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

// ── Test 1: basic write + verify passes ───────────────────────────────────

#[test]
fn basic_write_and_verify_passes() {
    // GIVEN: a fresh transparency log
    let tmp = TempLog::new();
    let logger = TransparencyLogger::open(cfg_no_sig(tmp.path())).unwrap();

    // WHEN: several entries are written
    write_entry(&logger, "sess-1", "1");
    write_entry(&logger, "sess-1", "2");
    write_entry(&logger, "sess-1", "3");

    // THEN: verify passes with correct count
    let result = verify_log(tmp.path()).unwrap();
    assert!(result.ok, "verify must pass: {:?}", result.error_message);
    assert_eq!(result.entries_checked, 5);
}

// ── Test 2: modifying response_hash breaks verification ───────────────────

#[test]
fn tampered_response_hash_breaks_verification() {
    // GIVEN: a log with two entries
    let tmp = TempLog::new();
    let logger = TransparencyLogger::open(cfg_no_sig(tmp.path())).unwrap();
    write_entry(&logger, "sess-2", "a");
    write_entry(&logger, "sess-2", "b");

    // WHEN: the first entry's response_hash is mutated on disk
    let content = std::fs::read_to_string(tmp.path()).unwrap();
    let tampered = content.replacen("sha256:bbbb", "sha256:TAMPERED", 1);
    std::fs::write(tmp.path(), &tampered).unwrap();

    // THEN: verify detects the tampering
    let result = verify_log(tmp.path()).unwrap();
    assert!(!result.ok, "tampered entry must fail verification");
    assert!(result.error_at_counter.is_some());
}

// ── Test 3: deleting a middle entry breaks verification ───────────────────

#[test]
fn deleted_middle_entry_breaks_verification() {
    // GIVEN: a log with three entries
    let tmp = TempLog::new();
    let logger = TransparencyLogger::open(cfg_no_sig(tmp.path())).unwrap();
    write_entry(&logger, "sess-3", "x");
    write_entry(&logger, "sess-3", "y");
    write_entry(&logger, "sess-3", "z");

    // WHEN: the second (middle) line is deleted
    let content = std::fs::read_to_string(tmp.path()).unwrap();
    let lines: Vec<&str> = content.lines().collect();
    assert_eq!(lines.len(), 5, "open and identified records plus 3 entries");
    // Skip "y" and keep the tail, so the gap is mid-chain, not tail loss.
    let kept = format!("{}\n{}\n{}\n{}\n", lines[0], lines[1], lines[2], lines[4]);
    std::fs::write(tmp.path(), &kept).unwrap();

    // THEN: verify detects the gap
    let result = verify_log(tmp.path()).unwrap();
    assert!(!result.ok, "missing entry must fail verification");
}

// ── Test 4: show --session filters correctly ──────────────────────────────

#[test]
fn show_session_filters_correctly() {
    // GIVEN: a log with entries for two different sessions
    let tmp = TempLog::new();
    let logger = TransparencyLogger::open(cfg_no_sig(tmp.path())).unwrap();
    logger
        .log_invocation("alpha", "c", "s", "t", "sha256:rr", "sha256:pp")
        .unwrap();
    logger
        .log_invocation("beta", "c", "s", "t", "sha256:rr", "sha256:pp")
        .unwrap();
    logger
        .log_invocation("alpha", "c", "s", "t2", "sha256:rr", "sha256:pp")
        .unwrap();

    // WHEN: show is called for session "alpha"
    let entries = show_session_entries(tmp.path(), "alpha").unwrap();

    // THEN: only "alpha" entries are returned, stored as its fingerprint
    assert_eq!(entries.len(), 2);
    let fp = crate::gateway::session_id::session_fp("alpha");
    assert!(entries.iter().all(|e| e["session_id"] == fp));
}

// ── Test 5: crash recovery restores counter and chain ────────────────────

#[test]
fn recovery_continues_chain_correctly() {
    // GIVEN: a log with two entries written by a first logger instance
    let tmp = TempLog::new();
    {
        let logger = TransparencyLogger::open(cfg_no_sig(tmp.path())).unwrap();
        write_entry(&logger, "sess-r", "1");
        write_entry(&logger, "sess-r", "2");
    }
    // The first logger is dropped here (simulating a gateway restart).

    // WHEN: a second logger opens the same file
    let logger2 = TransparencyLogger::open(cfg_no_sig(tmp.path())).unwrap();
    write_entry(&logger2, "sess-r", "3");

    // THEN: the chain is intact and counters are sequential
    let entries = read_entries(tmp.path());
    assert_eq!(entries.len(), 5);
    // Counter 1 is the genesis open record (#2275), counter 2 the log's id.
    for (i, entry) in entries.iter().enumerate() {
        assert_eq!(entry["counter"], i as u64 + 1);
    }

    let result = verify_log(tmp.path()).unwrap();
    assert!(result.ok, "recovered chain must pass verification");
    assert_eq!(result.entries_checked, 5);
}

// ── Test 6: HMAC signature is present when secret is configured ───────────

#[test]
fn hmac_signature_present_when_secret_configured() {
    // GIVEN: a logger with a shared_secret
    let tmp = TempLog::new();
    let logger = TransparencyLogger::open(cfg_with_sig(tmp.path())).unwrap();
    write_entry(&logger, "sess-sig", "1");

    // WHEN: reading the written entry
    let entries = read_entries(tmp.path());
    assert_eq!(entries.len(), 3, "open, identified and the caller record");

    // THEN: sig and key_id are present and correctly formatted on both
    for entry in &entries {
        let sig = entry["sig"].as_str().expect("sig must be a string");
        assert!(
            sig.starts_with("hmac-sha256:"),
            "sig must have hmac-sha256 prefix"
        );
        assert_eq!(sig.len(), "hmac-sha256:".len() + 64); // 64 hex chars = 32 bytes
        assert_eq!(entry["key_id"], "test-key");
    }
}

// ── Test 7: no sig or key_id when secret is empty ────────────────────────

#[test]
fn no_sig_when_secret_empty() {
    // GIVEN: a logger without a shared_secret
    let tmp = TempLog::new();
    let logger = TransparencyLogger::open(cfg_no_sig(tmp.path())).unwrap();
    write_entry(&logger, "sess-nosig", "1");

    // WHEN: reading the entry
    let entries = read_entries(tmp.path());
    assert_eq!(entries.len(), 3, "open, identified and the caller record");

    // THEN: sig and key_id are absent on both
    for entry in &entries {
        assert!(entry.get("sig").is_none(), "sig must be absent");
        assert!(entry.get("key_id").is_none(), "key_id must be absent");
    }
}

// ── Test 8: first entry's prev_entry_hash is "genesis" ───────────────────

#[test]
fn first_entry_prev_hash_is_genesis() {
    let tmp = TempLog::new();
    let logger = TransparencyLogger::open(cfg_no_sig(tmp.path())).unwrap();
    write_entry(&logger, "sess-g", "1");

    let entries = read_entries(tmp.path());
    assert_eq!(entries[0]["prev_entry_hash"], "genesis");
    // The first caller record chains to the open record, not to genesis.
    assert_eq!(entries[1]["prev_entry_hash"], entries[0]["entry_hash"]);
}

// ── Test 9: verify on empty file succeeds ────────────────────────────────

#[test]
fn verify_empty_file_passes() {
    let tmp = TempLog::new();
    // File is empty; nothing to verify.
    let result = verify_log(tmp.path()).unwrap();
    assert!(result.ok);
    assert_eq!(result.entries_checked, 0);
}

// ── Test 10: verify + show integration ───────────────────────────────────

#[test]
fn verify_and_show_after_mixed_sessions() {
    let tmp = TempLog::new();
    let logger = TransparencyLogger::open(cfg_with_sig(tmp.path())).unwrap();

    for i in 0..5u64 {
        let session = if i % 2 == 0 { "even" } else { "odd" };
        logger
            .log_invocation(
                session,
                "api-key-1",
                "github",
                "list_issues",
                "sha256:req",
                "sha256:res",
            )
            .unwrap();
    }

    // Chain must verify
    let verify = verify_log(tmp.path()).unwrap();
    assert!(verify.ok);
    assert_eq!(verify.entries_checked, 7);

    // Show must filter correctly
    let even = show_session_entries(tmp.path(), "even").unwrap();
    assert_eq!(even.len(), 3);
    let odd = show_session_entries(tmp.path(), "odd").unwrap();
    assert_eq!(odd.len(), 2);
}

// ── MIK-6700: per-entry HMAC verification ─────────────────────────────────

// HMAC.1 (fail-fast): a re-chained edit that recomputes entry_hash but
// leaves a STALE sig passes the hash-only verify_log (the gap this ticket
// closes) yet FAILS verify_log_signed.
#[test]
fn rechained_forgery_with_stale_sig_fails_signed_verify() {
    let tmp = TempLog::new();
    let cfg = cfg_with_sig(tmp.path());
    let logger = TransparencyLogger::open(cfg.clone()).unwrap();
    write_entry(&logger, "sess", "1");
    write_entry(&logger, "sess", "2");
    write_entry(&logger, "sess", "3");
    drop(logger);

    // Forge the LAST entry: change a payload field, recompute ITS entry_hash
    // (no downstream entries need re-chaining), but leave the sig stale.
    let mut entries = read_entries(tmp.path());
    let last = entries.last_mut().unwrap();
    let forged_counter = last
        .get("counter")
        .and_then(serde_json::Value::as_u64)
        .unwrap();
    last["tool_id"] = serde_json::Value::String("forged_tool".to_string());
    let new_hash = recompute_entry_hash(last).unwrap();
    // Sanity: the edit actually changed the hash.
    assert_ne!(last["entry_hash"].as_str().unwrap(), new_hash);
    last["entry_hash"] = serde_json::Value::String(new_hash);
    // sig is intentionally left as the pre-edit value (the attacker cannot
    // recompute it without... the secret — but here we prove the check).
    let rewritten = entries
        .iter()
        .map(|e| serde_json::to_string(e).unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    std::fs::write(tmp.path(), format!("{rewritten}\n")).unwrap();

    // The chain is internally consistent, but the edited record is the one
    // `.hwm` names, so hash-only verify now catches it by the hash at the
    // mark (MIK-7712); the signature catches it independently of that.
    let plain = verify_log(tmp.path()).unwrap();
    assert!(!plain.ok, "the record at the mark was replaced");
    let msg = plain.error_message.unwrap_or_default();
    assert!(msg.contains("high-water mark hash mismatch"), "{msg}");

    // Signed verify FAILS at the forged entry — the stale sig is caught.
    let signed = verify_log_signed(tmp.path(), &cfg).unwrap();
    assert!(!signed.ok, "signed verify must reject a stale-sig forgery");
    assert_eq!(signed.error_at_counter, Some(forged_counter));
    // The signature, not only the mark, is what refuses it here.
    let msg = signed.error_message.unwrap_or_default();
    assert!(msg.contains("HMAC sig mismatch"), "{msg}");
}

// HMAC.1: an intact signed log passes verify_log_signed.
#[test]
fn intact_signed_log_passes_signed_verify() {
    let tmp = TempLog::new();
    let cfg = cfg_with_sig(tmp.path());
    let logger = TransparencyLogger::open(cfg.clone()).unwrap();
    write_entry(&logger, "sess", "1");
    write_entry(&logger, "sess", "2");
    drop(logger);

    let result = verify_log_signed(tmp.path(), &cfg).unwrap();
    assert!(
        result.ok,
        "intact signed log must verify: {:?}",
        result.error_message
    );
    assert_eq!(result.entries_checked, 4);
}

/// Rewrite the log from `entries`; tamper tests edit `entries[1]`, the
/// identified record after the open record, so the tail and `.hwm` still agree.
fn write_entries(path: &Path, entries: &[serde_json::Value]) {
    let body: String = entries
        .iter()
        .map(|e| serde_json::to_string(e).unwrap() + "\n")
        .collect();
    std::fs::write(path, body).unwrap();
}

// HMAC.1: stripping the sig cannot bypass the check under a configured secret.
#[test]
fn stripped_sig_fails_signed_verify() {
    let tmp = TempLog::new();
    let cfg = cfg_with_sig(tmp.path());
    let logger = TransparencyLogger::open(cfg.clone()).unwrap();
    write_entry(&logger, "sess", "1");
    drop(logger);

    let mut entries = read_entries(tmp.path());
    entries[1].as_object_mut().unwrap().remove("sig");
    write_entries(tmp.path(), &entries);

    // Hash chain still fine (recompute strips sig anyway), but signed fails.
    assert!(verify_log(tmp.path()).unwrap().ok);
    assert!(!verify_log_signed(tmp.path(), &cfg).unwrap().ok);
}

// MIK-6700 review #1: key_id is bound into the sig, so altering it fails
// signed verify even though the hash chain (which strips key_id) still holds.
#[test]
fn altered_key_id_fails_signed_verify() {
    let tmp = TempLog::new();
    let cfg = cfg_with_sig(tmp.path());
    let logger = TransparencyLogger::open(cfg.clone()).unwrap();
    write_entry(&logger, "sess", "1");
    drop(logger);

    let mut entries = read_entries(tmp.path());
    entries[1]["key_id"] = serde_json::Value::String("attacker-key".to_string());
    write_entries(tmp.path(), &entries);

    // Hash-only verify passes (key_id is not in entry_hash); signed fails.
    assert!(verify_log(tmp.path()).unwrap().ok);
    assert!(
        !verify_log_signed(tmp.path(), &cfg).unwrap().ok,
        "altered key_id must fail signed verify"
    );
}

// MIK-6700 review #1: stripping key_id (leaving a valid-looking sig) fails
// signed verify — a signed entry must carry a key_id.
#[test]
fn stripped_key_id_fails_signed_verify() {
    let tmp = TempLog::new();
    let cfg = cfg_with_sig(tmp.path());
    let logger = TransparencyLogger::open(cfg.clone()).unwrap();
    write_entry(&logger, "sess", "1");
    drop(logger);

    let mut entries = read_entries(tmp.path());
    entries[1].as_object_mut().unwrap().remove("key_id");
    write_entries(tmp.path(), &entries);

    assert!(verify_log(tmp.path()).unwrap().ok);
    assert!(
        !verify_log_signed(tmp.path(), &cfg).unwrap().ok,
        "stripped key_id must fail signed verify"
    );
}

// MIK-6700 review #2 (residual): detect a signed log so `audit verify`
// refuses to hash-only-verify it without a secret.
#[test]
fn log_contains_signed_entry_detects_signed_and_unsigned() {
    // Signed log.
    let tmp_s = TempLog::new();
    let logger = TransparencyLogger::open(cfg_with_sig(tmp_s.path())).unwrap();
    write_entry(&logger, "sess", "1");
    drop(logger);
    assert!(
        log_contains_signed_entry(tmp_s.path()).unwrap(),
        "a signed log must be detected as signed"
    );

    // Unsigned log.
    let tmp_u = TempLog::new();
    let logger = TransparencyLogger::open(cfg_no_sig(tmp_u.path())).unwrap();
    write_entry(&logger, "sess", "1");
    drop(logger);
    assert!(
        !log_contains_signed_entry(tmp_u.path()).unwrap(),
        "an unsigned log must not be detected as signed"
    );
}

// HMAC.2 (backward compat): an unsigned log verifies identically whether
// checked via verify_log or verify_log_signed with an empty secret.
#[test]
fn unsigned_log_backward_compatible() {
    let tmp = TempLog::new();
    let cfg = cfg_no_sig(tmp.path());
    let logger = TransparencyLogger::open(cfg.clone()).unwrap();
    write_entry(&logger, "sess", "1");
    write_entry(&logger, "sess", "2");
    drop(logger);

    let plain = verify_log(tmp.path()).unwrap();
    let signed = verify_log_signed(tmp.path(), &cfg).unwrap();
    assert!(plain.ok && signed.ok);
    assert_eq!(plain.entries_checked, signed.entries_checked);
}

// ── MIK-6710: bounded reads against a memory-DoS audit log ────────────────

#[test]
fn recover_chain_state_finds_last_entry_without_reading_oversized_log() {
    // GIVEN: a log whose leading content alone exceeds the tail-scan
    // window (MAX_TAIL_SCAN_BYTES), followed by one well-formed entry as
    // the final line.
    let tmp = TempLog::new();
    let padding_line = "x".repeat(1024);
    let mut content = String::new();
    for _ in 0..(5 * 1024) {
        content.push_str(&padding_line);
        content.push('\n');
    }
    let last_entry = serde_json::json!({
        "counter": 42u64,
        "entry_hash": "sha256:deadbeef",
    });
    content.push_str(&last_entry.to_string());
    content.push('\n');
    assert!(
        content.len() as u64 > MAX_TAIL_SCAN_BYTES,
        "test setup must exceed the tail-scan window to exercise the bounded path"
    );
    std::fs::write(tmp.path(), &content).unwrap();

    // WHEN: chain state is recovered
    // (D6 recovery reads the tail through the same bounded helper.)
    let tail: serde_json::Value =
        serde_json::from_str(&read_last_nonempty_line(tmp.path()).unwrap().unwrap()).unwrap();
    let (counter, entry_hash) = (
        tail["counter"].as_u64().unwrap(),
        tail["entry_hash"].as_str().unwrap(),
    );

    // THEN: the correct last entry is found via the bounded tail scan
    // alone — a whole-file read would also pass this assertion, but the
    // bounded scan (proven by MAX_TAIL_SCAN_BYTES-sized reads in
    // `read_last_nonempty_line`) never touches the multi-megabyte prefix.
    assert_eq!(counter, 42);
    assert_eq!(entry_hash, "sha256:deadbeef");
}

#[test]
fn bounded_read_to_string_rejects_oversized_file_without_loading_it() {
    // GIVEN: a file larger than an artificially small read bound
    let tmp = TempLog::new();
    std::fs::write(tmp.path(), "x".repeat(100)).unwrap();

    // WHEN: the bound is smaller than the file
    let err = bounded_read_to_string(tmp.path(), 50).unwrap_err();

    // THEN: the read is refused (fail-closed) before any content is
    // loaded — the size check is a single `metadata()` call, and the
    // same file under a sufficient bound still reads correctly.
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    let ok = bounded_read_to_string(tmp.path(), 200).unwrap();
    assert_eq!(ok.len(), 100);
}

// ── MIK-8664: a missing home warns once, and the writer matches the exporter ──

static HOME_TEST_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// `<pid>-<n>`, unique across parallel tests and runs.
fn home_test_tag() -> String {
    let n = HOME_TEST_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    format!("{}-{n}", std::process::id())
}

#[test]
fn without_a_home_a_tilde_log_matches_the_exporter_and_warns_once() {
    let tag = home_test_tag();
    let configured = format!("~/target/transparency-home-test-{tag}/log.jsonl");
    let cfg = Arc::new(TransparencyLogConfig {
        enabled: true,
        path: configured.clone(),
        ..TransparencyLogConfig::default()
    });
    let mut got = None;
    let records = crate::test_log_capture::records(|| {
        let logger =
            TransparencyLogger::open_resolving(cfg, std::time::Duration::from_secs(0), None)
                .unwrap();
        got = Some(logger.path());
    });
    let got = got.unwrap();
    let expected = resolved_path(&configured, None);
    assert_eq!(
        got, expected,
        "the writer must open what the exporter reads"
    );
    let warns =
        crate::test_log_capture::count(&records, "WARN", "no home directory could be determined");
    assert_eq!(warns, 1);
    let want = std::path::absolute(&expected)
        .unwrap()
        .display()
        .to_string();
    assert!(
        records
            .iter()
            .any(|r| r["fields"]["resolved"].as_str() == Some(want.as_str())),
        "the WARN must carry {want}"
    );
    let _ = std::fs::remove_dir_all(format!("target/transparency-home-test-{tag}"));
}

#[test]
fn with_a_home_a_tilde_log_warns_nothing() {
    let home = crate::test_dir_keep::kept_tempdir();
    let cfg = Arc::new(TransparencyLogConfig {
        enabled: true,
        path: "~/transparency-home-test/log.jsonl".to_string(),
        ..TransparencyLogConfig::default()
    });
    let records = crate::test_log_capture::records(|| {
        let _logger = TransparencyLogger::open_resolving(
            cfg,
            std::time::Duration::from_secs(0),
            Some(home.path()),
        )
        .unwrap();
    });
    let warns =
        crate::test_log_capture::count(&records, "WARN", "no home directory could be determined");
    assert_eq!(warns, 0);
}

#[test]
fn without_a_tilde_a_missing_home_warns_nothing() {
    let dir = crate::test_dir_keep::kept_tempdir();
    let cfg = Arc::new(TransparencyLogConfig {
        enabled: true,
        path: dir.path().join("log.jsonl").to_string_lossy().to_string(),
        ..TransparencyLogConfig::default()
    });
    let records = crate::test_log_capture::records(|| {
        let _logger =
            TransparencyLogger::open_resolving(cfg, std::time::Duration::from_secs(0), None)
                .unwrap();
    });
    let warns =
        crate::test_log_capture::count(&records, "WARN", "no home directory could be determined");
    assert_eq!(warns, 0);
}

/// MIK-8668 X-SHA golden, computed independently (Python hashlib): the hash
/// leaves out `entry_hash`, `sig` and `key_id` and covers the compact sorted
/// JSON of the rest.
#[test]
fn a_recomputed_entry_hash_is_sha256_tagged_hex_of_the_core() {
    let entry = serde_json::json!({"a": 1, "entry_hash": "x", "sig": "y", "key_id": "k"});
    assert_eq!(
        recompute_entry_hash(&entry).expect("an object"),
        "sha256:015abd7f5cc57a2dd94b7590f04ad8084273905ee33ec5cebeae62276a97f862"
    );
}

/// A signed log holding one record made with a key's old secret (the flag
/// set in its `who`); gives the log and its config.
fn flagged_log() -> (TempLog, Arc<TransparencyLogConfig>) {
    let tmp = TempLog::new();
    let cfg = cfg_with_sig(tmp.path());
    let logger = TransparencyLogger::open(cfg.clone()).unwrap();
    // The shape production signs: an API-key who whose request matched the
    // key's previous secret.
    let who = crate::security::audit::AuditWho::from_parts(
        crate::security::audit::CredentialKind::ApiKey,
        crate::gateway::record_principal::RecordPrincipal::none(),
        Some("ops"),
        None,
        true,
    );
    let mut fields = serde_json::Map::new();
    fields.insert("event".into(), serde_json::json!("w4"));
    logger
        .append_event(fields, &crate::security::audit::AuditEnvelope::ok(who))
        .unwrap();
    drop(logger);
    (tmp, cfg)
}

/// W1 (ROTATE.2), the golden half of the plan's w1 row: a whole signed log
/// written by the code from before the old-secret flag existed still passes
/// the signed verify. The three files in `tests/fixtures/old_secret_flag` were written
/// by the release line's own logger under this file's test key
/// (`cfg_with_sig`) and checked in unchanged. The `who` half of w1 is in
/// `security/audit_tests.rs`; a new flagged log verifying is w4's control.
#[test]
fn w1_a_signed_log_written_before_the_flag_still_verifies() {
    let tmp = TempLog::new();
    let path = tmp.path();
    let beside = |suffix: &str| {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        std::path::PathBuf::from(name)
    };
    let fixtures: [(std::path::PathBuf, &[u8]); 3] = [
        (
            path.to_path_buf(),
            include_bytes!("../../tests/fixtures/old_secret_flag/pre-flag-signed.jsonl"),
        ),
        (
            beside(".hwm"),
            include_bytes!("../../tests/fixtures/old_secret_flag/pre-flag-signed.jsonl.hwm"),
        ),
        (
            beside(".sigstart"),
            include_bytes!("../../tests/fixtures/old_secret_flag/pre-flag-signed.jsonl.sigstart"),
        ),
    ];
    for (file, bytes) in fixtures {
        std::fs::write(&file, bytes).expect("the fixture is written");
    }
    let entries = read_entries(path);
    assert!(
        !entries.is_empty()
            && entries
                .iter()
                .all(|e| !e.to_string().contains("previous_secret")),
        "premise: a signed log from before the flag"
    );
    let verdict = verify_log_signed(path, &cfg_with_sig(path)).unwrap();
    assert!(
        verdict.ok,
        "a log written before the flag no longer verifies: {:?}",
        verdict.error_message
    );
}

/// One way to edit a flagged record's `who`, as a tamper row applies it.
type Tamper = fn(&mut serde_json::Value);

/// W4 (ROTATE.2), a guard row: the old-secret flag is covered by the record's
/// hash and signature. Turning it off, dropping it, or dropping it and
/// recomputing the hash without the signing key each fails the signed
/// verify; the untouched log passes. Its red is the mutant M17 (the entry
/// hash not covering the flag), which the third tamper kills.
#[test]
fn w4_the_old_secret_flag_cannot_be_edited_out() {
    let (tmp, cfg) = flagged_log();
    assert!(
        verify_log_signed(tmp.path(), &cfg).unwrap().ok,
        "control: the intact log verifies"
    );
    {
        // Control for the rewrite the tampers use: read and written back
        // untouched, the log still verifies, so a failure below is the tamper's.
        let (tmp, cfg) = flagged_log();
        let entries = read_entries(tmp.path());
        write_entries(tmp.path(), &entries);
        assert!(
            verify_log_signed(tmp.path(), &cfg).unwrap().ok,
            "control: an untouched rewrite verifies"
        );
    }
    let tampers: [(&str, Tamper); 3] = [
        ("turned off", |who| who["previous_secret"] = false.into()),
        ("dropped", |who| {
            who.as_object_mut().unwrap().remove("previous_secret");
        }),
        ("dropped, hash recomputed", |who| {
            who.as_object_mut().unwrap().remove("previous_secret");
        }),
    ];
    for (label, tamper) in tampers {
        let (tmp, cfg) = flagged_log();
        let mut entries = read_entries(tmp.path());
        let last = entries.last_mut().unwrap();
        assert_eq!(
            last["who"]["previous_secret"], true,
            "premise: the record is flagged"
        );
        tamper(&mut last["who"]);
        let recomputed = label.ends_with("recomputed");
        if recomputed {
            last["entry_hash"] = recompute_entry_hash(last).unwrap().into();
        }
        let counter = last["counter"].as_u64();
        write_entries(tmp.path(), &entries);
        let verdict = verify_log_signed(tmp.path(), &cfg).unwrap();
        assert!(!verdict.ok, "{label}: the tamper verified");
        if recomputed {
            // The hash now matches the edited record, so only the signature
            // can refuse it: the refusal is the signature's, at that record.
            assert_eq!(
                verdict.error_at_counter, counter,
                "{label}: refused elsewhere"
            );
            let msg = verdict.error_message.unwrap_or_default();
            assert!(msg.contains("HMAC sig mismatch"), "{label}: {msg}");
        }
    }
}
