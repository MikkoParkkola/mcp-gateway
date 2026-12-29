// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Tamper-evident append-only transparency log for tool invocations (issue #133, D3).
//!
//! Every completed tool invocation is committed to a hash-chain NDJSON log so
//! that any post-hoc modification (tampering, deletion, reordering) is
//! detectable by `mcp-gateway audit verify`.
//!
//! # Entry schema (one line per invocation)
//!
//! ```json
//! {
//!   "counter": 42,
//!   "timestamp": "2026-04-27T00:00:00Z",
//!   "session_id": "sess-123",
//!   "caller": "api-key-prod",
//!   "server": "github",
//!   "tool": "create_issue",
//!   "request_hash": "sha256:...",
//!   "response_hash": "sha256:...",
//!   "prev_entry_hash": "sha256:...",
//!   "entry_hash": "sha256:...",
//!   "sig": "hmac-sha256:...",   // omitted when shared_secret is empty
//!   "key_id": "v1"              // omitted when shared_secret is empty
//! }
//! ```
//!
//! # Hash chain rule
//!
//! 1. Build the entry **without** `entry_hash`, `sig`, and `key_id`.
//! 2. `entry_hash = sha256(serde_json::to_string(&entry_without_those_fields))`
//! 3. `sig = hmac_sha256(shared_secret, raw_entry_hash_bytes || key_id_bytes)`
//!    — `key_id` is bound into the signed message so it cannot be altered.
//!
//! Because `serde_json::Map` is a `BTreeMap` (keys sorted alphabetically, no
//! `preserve_order` feature), serialisation is deterministic and the hash
//! computed on write is exactly reproducible on read.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::hashing::HmacSha256;

// ── Read bounds (MIK-6710 memory-DoS mitigation) ───────────────────────────────

/// Maximum bytes a full-log reader (`verify_log`, `verify_log_signed`,
/// `log_contains_signed_entry`, `show_session_entries`) will load into memory.
///
/// An attacker (or a runaway caller) who grows the audit log without bound
/// must not be able to force the gateway to materialise an arbitrarily large
/// `String` on every `audit verify` / `audit show` call. 256 MiB comfortably
/// covers any transparency log an operator hasn't already rotated; beyond
/// that we fail closed rather than allocate unbounded memory (MIK-6710).
const MAX_AUDIT_READ_BYTES: u64 = 256 * 1024 * 1024;

/// Maximum bytes scanned backward from EOF when recovering the last
/// (possibly still-being-written) line for chain-state recovery.
///
/// Crash recovery on [`TransparencyLogger::open`] and the resync path in
/// [`TransparencyLogger::append_core`] must find the tail entry without ever
/// reading the whole audit log — only the last few KB matter. 4 MiB is far
/// larger than any legitimate single NDJSON entry, so the true last line is
/// always fully contained in the scanned window (MIK-6710).
const MAX_TAIL_SCAN_BYTES: u64 = 4 * 1024 * 1024;

// D1-f failure policy and degraded state, split out for the file-size ceiling.
#[path = "transparency_log_degraded.rs"]
mod degraded;
#[path = "transparency_log_lease.rs"]
mod lease;
#[cfg(test)]
pub(crate) use degraded::until_recovered;
pub(crate) use lease::is_lease_held;
// D6 segment files, rotation and recovery, multi-segment verify.
#[path = "transparency_log_append.rs"]
mod append;
// F20: the bounded async append.
#[path = "transparency_log_bounded.rs"]
mod bounded;
// The key server's issuance row, with the raw dispatch outcome.
#[path = "transparency_log_hwm_scan.rs"]
mod hwm_scan;
#[path = "transparency_log_identity.rs"]
pub(crate) mod identity;
#[path = "transparency_log_issuance.rs"]
pub(crate) mod issuance;
#[cfg(test)]
#[path = "transparency_log_kill.rs"]
mod kill;
#[path = "transparency_log_rotation.rs"]
pub(crate) mod rotation;
#[path = "transparency_log_settle.rs"]
pub(crate) mod settle;
/// Test seam for the write-fault injector, for tests outside this module.
#[cfg(test)]
pub(crate) mod rotation_fault {
    pub(crate) use super::rotation::WriteFault;
}
#[path = "transparency_log_pager.rs"]
pub(crate) mod pager;
#[path = "transparency_log_segments.rs"]
pub(crate) mod segments;
#[path = "transparency_log_sigstart.rs"]
pub(crate) mod sigstart;
#[cfg(test)]
#[path = "transparency_log_sigstart_fixture.rs"]
pub(crate) mod sigstart_fixture;
#[cfg(test)]
#[path = "transparency_log_temp.rs"]
pub(crate) mod temp;
// Read only by the web UI's Activity view.
#[cfg(any(test, feature = "webui"))]
#[path = "transparency_log_signature.rs"]
pub(crate) mod signature;
#[path = "transparency_log_verify.rs"]
mod verify;
// MIK-7713: verify against an off-host copy of `.hwm`.
#[path = "transparency_log_anchor.rs"]
mod anchor;
// MIK-7116.MIN.1: invocation records carrying tenant attribution.
#[path = "transparency_log_attributed.rs"]
mod attributed;
#[path = "transparency_log_entry_hash.rs"]
mod entry_hash;
#[path = "transparency_log_event.rs"]
mod event;
#[path = "transparency_log_config.rs"]
mod log_config;
#[path = "transparency_log_open.rs"]
mod open;
pub use anchor::verify_audit_log;
pub(crate) use attributed::TaskSettlementRoute;
use entry_hash::{chain_line, sha256_raw, sig_message};
pub use entry_hash::{recompute_entry_hash, verify_entry_sig};
pub use log_config::TransparencyLogConfig;
pub(crate) use verify::is_signed_entry;
#[cfg(test)]
pub(crate) use verify::verify_segments;
pub use verify::{
    FailedCheck, VerifyMode, VerifyResult, log_contains_signed_entry, show_session_entries,
    verify_log, verify_log_signed,
};
pub(crate) use verify::{Malformed, log_contains_entry};

use crate::security::audit::AuditEnvelope;
pub use crate::security::audit_rotation_config::{OnDiskFull, RotationConfig};

// ── Configuration ─────────────────────────────────────────────────────────────

/// How long open waits for the writer lease: long enough for a supervisor
/// restart to let the old process exit. Not configurable in 4.0.
pub(crate) const DEFAULT_LEASE_WAIT_SECS: u64 = 10;

// ── Internal mutable state ────────────────────────────────────────────────────

/// All mutable state guarded by a single `Mutex` for atomic chain updates.
struct Inner {
    /// The active segment, written one whole line per `write_all`.
    file: File,
    counter: u64,
    last_entry_hash: String,
    /// Which segment `file` is, and the inode it was opened on (D6).
    seg: rotation::SegState,
    /// The identity of the log `file` extends. Under the same lock as the
    /// tail, so a rebuild that finds another log adopts its id before any
    /// record (a rotation's open record included) is written.
    log_id: identity::LogId,
}

// ── TransparencyLogger ────────────────────────────────────────────────────────

/// Append-only, tamper-evident hash-chain logger for tool invocations.
///
/// Thread-safe: wrap in `Arc` for shared ownership across async tasks.
///
/// # Crash recovery
///
/// On [`TransparencyLogger::open`] the last non-empty line of the existing log
/// file is read to recover `counter` and `last_entry_hash`.  New entries
/// continue the chain seamlessly after a gateway restart.
pub struct TransparencyLogger {
    inner: Mutex<Inner>,
    config: Arc<TransparencyLogConfig>,
    /// The path resolved at open.
    path: PathBuf,
    /// The writer lease on `<path>.lock`, held for the logger's lifetime.
    lease: crate::fs_lock::ExclusiveFileLock,
    /// The record key a `caller_key` field is keyed with at append (MIK-8697
    /// §16.12): every `tenant_read` writer funnels through this logger.
    record_key: Option<std::sync::Arc<crate::gateway::record_principal::RecordPrincipalKey>>,
    #[cfg(test)]
    fail_next_append: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    append_attempts: std::sync::atomic::AtomicUsize,
    /// Persistent I/O fault: every append fails while set (D1-T17).
    #[cfg(test)]
    fail_appends: std::sync::atomic::AtomicBool,
    /// D6 test seams: write faults, clock offset, rotation-window probe.
    #[cfg(test)]
    hooks: rotation::TestHooks,
    failure_policy: crate::security::audit::AuditFailurePolicy,
    /// Set by a failed append under `FailClosed`, cleared by a successful one.
    degraded: std::sync::atomic::AtomicBool,
    /// Every failed append, whatever the policy.
    append_failures: std::sync::atomic::AtomicU64,
    /// Index of the last failure's cause (`usize::MAX` before any failure).
    last_failure_cause: std::sync::atomic::AtomicUsize,
    /// F20: the append permit and stall state.
    bound: bounded::Bound,
    /// Readers told of each appended record of their kind.
    subscribers: append::Subscribers,
    /// Test-only: a share of the temporary directory this log lives in, so
    /// the directory is removed only after the log's last handle drops. A
    /// late append (a worker the test left running) then lands before the
    /// directory goes, never mid-removal. Declared last, so the log's files
    /// and lease close first.
    #[cfg(test)]
    test_dir: crate::test_dir_keep::TestDirKeep,
    /// Test-only: every registered temp dir containing this log, taken at
    /// open before any file is touched (`crate::test_dir_keep`). Declared
    /// last, so the log's files and lease close before these shares drop.
    #[cfg(test)]
    _kept_dirs: Vec<Arc<tempfile::TempDir>>,
}

/// Which rung of the correlation chain supplied an invocation entry's
/// `session_id` field.
///
/// Recorded alongside the key because the key alone is opaque: an operator
/// reading two entries with different keys cannot otherwise tell whether the
/// caller changed or the gateway merely fell to a different rung. A key with
/// no source names an invocation nobody can place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CorrelationSource {
    /// A W3C trace id the caller carried in `_meta`; spans the whole call.
    OtelTraceId,
    /// The connection's session id — a legacy caller that sent no trace.
    SessionId,
    /// The trace id the gateway minted for this invocation. Always available,
    /// which is what makes the chain total.
    TraceId,
}

/// A correlation key together with the rung that supplied it. They travel as
/// one value because a key without its provenance is what CONTROL.3a set out
/// to remove.
#[derive(Debug, Clone, Copy)]
pub struct CorrelationKey<'a> {
    /// The key written to the entry's `session_id` field.
    pub id: &'a str,
    /// Which rung of the chain produced `id`.
    pub source: CorrelationSource,
}

impl CorrelationSource {
    #[must_use]
    const fn as_str(self) -> &'static str {
        match self {
            Self::OtelTraceId => "otel_trace_id",
            Self::SessionId => "session_id",
            Self::TraceId => "trace_id",
        }
    }
}

impl TransparencyLogger {
    /// Test-only: hold a share of the temporary directory this log lives in
    /// until the log's last handle drops (see the `test_dir` field). The log
    /// must live inside `dir`, and a second call must name the same one.
    #[cfg(test)]
    pub(crate) fn keep_test_dir(&self, dir: Arc<tempfile::TempDir>) {
        self.test_dir.keep(dir, &self.path);
    }

    /// Instance-local one-shot I/O fault, consumed by the real append path.
    #[cfg(test)]
    pub(crate) fn fail_next_append_for_test(&self) {
        self.fail_next_append
            .store(true, std::sync::atomic::Ordering::Release);
    }

    // Read by the firewall-gated streaming rows only.
    #[cfg(all(test, feature = "firewall"))]
    pub(crate) fn append_attempts_for_test(&self) -> usize {
        self.append_attempts
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// The log's identity: reused from the log's own records on open, minted
    /// (and recorded once) only when it has none.
    #[must_use]
    pub(crate) fn log_id(&self) -> identity::LogId {
        // A poisoned lock still holds the last id a rebuild adopted.
        let inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        inner.log_id.clone()
    }

    /// Path the log writes to, with any leading `~/` expanded. Lets callers
    /// (e.g. the control-plane audit view) read the governance log back.
    #[must_use]
    pub fn path(&self) -> PathBuf {
        self.path.clone()
    }

    /// Install the record key (MIK-8697 §16.12), as `build_meta_mcp` does.
    #[must_use]
    pub(crate) fn with_record_key(
        mut self,
        key: std::sync::Arc<crate::gateway::record_principal::RecordPrincipalKey>,
    ) -> Self {
        self.record_key = Some(key);
        self
    }
}

// Chain verification lives in `transparency_log_verify.rs` (D6: it spans segments).

// ── Private helpers ───────────────────────────────────────────────────────────

/// `configured` with `~` resolved against `home`: the one resolution the
/// writer and the exporter share.
pub(crate) fn resolved_path(configured: &str, home: Option<PathBuf>) -> PathBuf {
    crate::home_dir::expand_or_cwd_with(configured, home)
}

/// Read `path` into a `String`, failing closed rather than allocating an
/// unbounded buffer when the file exceeds `max_bytes`.
///
/// The size check is a single `metadata()` call — an oversized file is never
/// opened for a full read, so the memory-DoS surface is closed at the check
/// itself, not after a partial read (MIK-6710).
///
/// # Errors
///
/// Returns `io::ErrorKind::InvalidData` when `path` exceeds `max_bytes`, or
/// any `io::Error` the underlying `metadata`/`read_to_string` calls produce.
fn bounded_read_to_string(path: &Path, max_bytes: u64) -> io::Result<String> {
    let len = std::fs::metadata(path)?.len();
    if len > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "transparency log at {} is {len} bytes, exceeding the {max_bytes}-byte read \
                 bound (MIK-6710); rotate the log before retrying this operation",
                path.display()
            ),
        ));
    }
    std::fs::read_to_string(path)
}

/// Read the last non-empty line of `path` without loading the whole file.
///
/// Seeks to the last `MAX_TAIL_SCAN_BYTES` bytes of the file (or the whole
/// file when it is smaller) and scans backward from there for a complete
/// line. Any single NDJSON entry is expected to be a small fraction of that
/// window, so the true last line is always fully contained in it; a
/// pathologically oversized final line simply fails downstream JSON parsing
/// rather than being silently truncated (safe failure, not a memory blowout).
///
/// # Errors
///
/// Returns `io::Error` if the file cannot be opened, seeked, or read.
fn read_last_nonempty_line(path: &Path) -> io::Result<Option<String>> {
    read_last_nonempty_line_raw(path).map_err(segments::ctx("read", path))
}

fn read_last_nonempty_line_raw(path: &Path) -> io::Result<Option<String>> {
    let mut file = File::open(path)?;
    let file_len = file.metadata()?.len();
    if file_len == 0 {
        return Ok(None);
    }

    let scan_len = file_len.min(MAX_TAIL_SCAN_BYTES);
    let offset =
        i64::try_from(scan_len).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    file.seek(SeekFrom::End(-offset))?;

    let buf_len =
        usize::try_from(scan_len).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let mut buf = vec![0u8; buf_len];
    file.read_exact(&mut buf)?;

    let text = String::from_utf8_lossy(&buf);
    Ok(text
        .lines()
        .rfind(|l| !l.trim().is_empty())
        .map(str::to_string))
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(tp4)]
#[cfg(test)]
#[path = "transparency_log_anchor_tests.rs"]
mod anchor_tests;
#[cfg(tp4)]
#[cfg(test)]
#[path = "transparency_log_attributed_tests.rs"]
mod attributed_tests;
#[cfg(tp4)]
#[cfg(test)]
#[path = "transparency_log_bounded_tests.rs"]
mod bounded_tests;
#[cfg(tp4)]
#[cfg(test)]
#[path = "transparency_log_errors_tests.rs"]
mod errors_tests;
#[cfg(tp4)]
#[cfg(test)]
#[path = "transparency_log_hwm_contradiction_tests.rs"]
mod hwm_contradiction_tests;
#[cfg(tp4)]
#[cfg(test)]
#[path = "transparency_log_hwm_missing_tests.rs"]
mod hwm_missing_tests;
#[cfg(test)]
#[path = "transparency_log_identity_tests.rs"]
mod identity_tests;
#[cfg(tp4)]
#[cfg(test)]
#[path = "transparency_log_issuance_tests.rs"]
mod issuance_tests;
#[cfg(tp4)]
#[cfg(test)]
#[path = "transparency_log_keep_dir_tests.rs"]
mod keep_dir_tests;
#[cfg(tp4)]
#[cfg(test)]
#[path = "transparency_log_keep_scan_tests.rs"]
mod keep_scan_tests;
#[cfg(tp4)]
#[cfg(test)]
#[path = "transparency_log_kept_dir_tests.rs"]
mod kept_dir_tests;
#[cfg(tp4)]
#[cfg(test)]
#[path = "transparency_log_kill_tests.rs"]
mod kill_tests;
#[cfg(tp4)]
#[cfg(test)]
#[path = "transparency_log_lease_tests.rs"]
mod lease_tests;
#[cfg(tp4)]
#[cfg(test)]
#[path = "transparency_log_lossy_tests.rs"]
mod lossy_tests;
#[cfg(tp4)]
#[cfg(test)]
#[path = "transparency_log_overflow_tests.rs"]
mod overflow_tests;
#[cfg(tp4)]
#[cfg(test)]
#[path = "transparency_log_predecessor_tests.rs"]
mod predecessor_tests;
#[cfg(tp4)]
#[cfg(test)]
#[path = "transparency_log_reader_tests.rs"]
mod reader_tests;
#[cfg(tp4)]
#[cfg(test)]
#[path = "transparency_log_recovery_tests.rs"]
mod recovery_tests;
#[cfg(test)]
#[path = "transparency_log_rotation_tests.rs"]
mod rotation_tests;
#[cfg(tp4)]
#[cfg(test)]
#[path = "transparency_log_sigstart_tests.rs"]
mod sigstart_tests;
#[cfg(tp4)]
#[cfg(test)]
#[path = "transparency_log_tests.rs"]
mod tests;
#[cfg(tp4)]
#[cfg(test)]
#[path = "transparency_log_writer_tests.rs"]
mod writer_tests;

#[cfg(tp4)]
#[cfg(test)]
#[path = "transparency_log_bounded_clock_compile_red_tests.rs"]
mod bounded_clock_compile_red_tests;

#[cfg(test)]
#[path = "transparency_log_settle_tests.rs"]
mod settle_tests;

#[cfg(tp4)]
#[cfg(test)]
#[path = "transparency_log_settle_bound_tests.rs"]
mod settle_bound_tests;

#[cfg(tp4)]
#[cfg(test)]
#[path = "transparency_log_settle_kind_tests.rs"]
mod settle_kind_tests;

#[cfg(test)]
#[path = "transparency_log_pairing_tests.rs"]
mod pairing_tests;

#[cfg(test)]
#[path = "transparency_log_pairing_field_tests.rs"]
mod pairing_field_tests;

/// Test support: `records` without the logger's `audit_log_identified`
/// record, which every new log writes after its open record. For a row that
/// counts the records of its own kind; it skips that one event and nothing
/// else, so a duplicate or missing record of any other kind still shows.
#[cfg(test)]
pub(crate) fn without_log_identified(
    records: impl IntoIterator<Item = serde_json::Value>,
) -> Vec<serde_json::Value> {
    records
        .into_iter()
        .filter(|r| {
            r.get("event").and_then(serde_json::Value::as_str) != Some(identity::EV_IDENTIFIED)
        })
        .collect()
}

/// Test support: how many times a log was opened, or an open was tried, at each resolved path,
/// counted before any filesystem call so a failed open counts too. A row asserts the serving
/// path opens its log once, whatever the outcome.
#[cfg(test)]
pub(crate) mod open_attempts {
    use std::collections::HashMap;
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, PoisonError};

    static ATTEMPTS: Mutex<Option<HashMap<PathBuf, usize>>> = Mutex::new(None);

    pub(super) fn note(path: &Path) {
        let mut attempts = ATTEMPTS.lock().unwrap_or_else(PoisonError::into_inner);
        *attempts
            .get_or_insert_with(HashMap::new)
            .entry(path.to_path_buf())
            .or_default() += 1;
    }

    /// Opens tried at `path` so far in this process.
    pub(crate) fn at(path: &Path) -> usize {
        ATTEMPTS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .and_then(|attempts| attempts.get(path).copied())
            .unwrap_or(0)
    }
}
