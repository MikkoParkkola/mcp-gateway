// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Which errors are a busy lock, what each lock failure says, and the short wait.

use super::*;

/// No OAuth text is a busy lock, whatever server-chosen value it carries.
#[test]
fn oauth_text_holding_the_busy_marker_is_never_busy() {
    for s in [
        "authorization response came from issuer 'credential lock busy: x', not the recorded 'https://as.example'; the code was not redeemed",
        "OAuth metadata issuer mismatch: discovered at https://as.example, metadata claims credential lock busy: x",
        "Backend unavailable: credential lock busy: x",
    ] {
        assert!(
            !is_credential_lock_busy(&Error::OAuth(s.to_string())),
            "{s}"
        );
    }
}

/// Only the folder that Everyone may change has a text of its own, and no
/// text shows a caller where the sign-ins are. The log names the lock file
/// where no one else logs it: the folder's text is logged by the lock.
#[test]
fn each_lock_failure_is_busy_and_says_which() {
    use crate::fs_lock::OpenToEveryone;
    use std::io::{Error as IoError, ErrorKind};
    let lock_path = Path::new("/secret/sign-in.refresh.lock");
    let open = OpenToEveryone("lock directory /secret/path".to_owned());
    for (error, says, logs_the_file) in [
        (
            IoError::new(ErrorKind::PermissionDenied, open),
            "the gateway cannot use the folder of its saved sign-ins; its log says why",
            false,
        ),
        (
            IoError::new(ErrorKind::PermissionDenied, "/secret/path is not readable"),
            "could not take the refresh lock; the gateway's log says why",
            true,
        ),
        (
            IoError::from(ErrorKind::TimedOut),
            "the refresh lock stayed held past the contention budget",
            false,
        ),
    ] {
        let whole = format!("Backend unavailable: {CREDENTIAL_LOCK_BUSY}: {says}");
        let (told, log) =
            crate::test_log_capture::capture_warnings(|| not_taken(lock_path, &error).to_string());
        assert!(!told.contains("/secret"), "{told}");
        assert_eq!(told, whole);
        assert_eq!(
            log.contains("lock_path=/secret/sign-in.refresh.lock"),
            logs_the_file,
            "{says}: {log}"
        );
    }
}

/// The short wait answers before the probe's own timeout fires, so a busy
/// probe returns the marked error instead of timing out and rebuilding.
/// A test, not a const assertion: the probe timeout lives in config.
#[test]
fn the_short_wait_is_strictly_below_the_probe_timeout() {
    let probe = crate::config::HealthCheckConfig::default().timeout;
    assert!(
        SHORT_CONTENTION_WAIT < probe,
        "the short wait ({SHORT_CONTENTION_WAIT:?}) must answer before the probe timeout ({probe:?})"
    );
}
