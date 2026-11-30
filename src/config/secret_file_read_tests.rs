// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Rows W10 and W4d: the guarded read keeps a secret in a wiping
//! owner from its first byte, so no buffer it outgrows or refuses is freed
//! holding the secret. Seen through the owners' test probe.

use std::io::Read;

use crate::wiped_bytes::{ReadFault, WipedBytes};

/// The read under test: the owners' one read loop.
fn read_wiping(
    source: impl Read,
    reported: Option<u64>,
    limit: Option<u64>,
) -> Result<WipedBytes, ReadFault> {
    WipedBytes::read(source, reported, limit)
}
use crate::wiped_bytes::{
    probe_allocations, probe_any_holds, probe_reset, probe_wipe_at, probe_wipes,
};

/// The class limit the rows use: the `file:` reference's, 64 KiB.
const LIMIT: u64 = 64 * 1024;
/// The first allocation's ceiling for a class with no limit.
const CEILING: usize = 64 * 1024;

/// The bytes a read returned, whatever owner holds them.
fn bytes_of(read: &WipedBytes) -> &[u8] {
    read.expose_bytes()
}

/// `len` bytes that hold `marker` at the start and are otherwise `b'x'`.
fn content(marker: &[u8], len: usize) -> Vec<u8> {
    let mut bytes = vec![b'x'; len];
    bytes[..marker.len()].copy_from_slice(marker);
    bytes
}

/// A handle that yields `bytes` at most `per_call` at a time, can return
/// `Interrupted` once at offset `interrupt_at`, fails at `fail_at`, and
/// panics at `panic_at`.
struct StandIn {
    bytes: Vec<u8>,
    at: usize,
    per_call: usize,
    interrupt_at: Option<usize>,
    fail_at: Option<usize>,
    panic_at: Option<usize>,
}

impl StandIn {
    fn new(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            at: 0,
            per_call: usize::MAX,
            interrupt_at: None,
            fail_at: None,
            panic_at: None,
        }
    }
}

impl Read for StandIn {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.interrupt_at == Some(self.at) {
            self.interrupt_at = None;
            return Err(std::io::ErrorKind::Interrupted.into());
        }
        if self.fail_at.is_some_and(|at| self.at >= at) {
            return Err(std::io::Error::other("the stand-in fails here"));
        }
        assert!(
            self.panic_at.is_none_or(|at| self.at < at),
            "the stand-in panics here"
        );
        let left = self.bytes.len() - self.at;
        let n = buf.len().min(self.per_call).min(left);
        buf[..n].copy_from_slice(&self.bytes[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

/// Whether the wipe at `addr` ran and was handed only zeros.
fn wiped_to_zero(addr: usize) -> bool {
    probe_wipe_at(addr).is_some_and(|w| !w.bytes.is_empty() && w.bytes.iter().all(|b| *b == 0))
}

/// Every allocation the probe saw, but the one at `kept`, has an all-zero wipe.
fn every_other_allocation_wiped(kept: Option<usize>) -> bool {
    probe_allocations()
        .iter()
        .filter(|(addr, _)| Some(*addr) != kept)
        .all(|(addr, _)| wiped_to_zero(*addr))
}

/// W10 (i): a file as long as its metadata says is read into one owner
/// allocation, taken before the first read and never outgrown.
#[test]
fn w10_i_a_file_of_its_reported_length_is_read_into_one_allocation() {
    let marker = b"W10-i-marker";
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("secret");
    let bytes = content(marker, 3000);
    std::fs::write(&path, &bytes).expect("write");
    let file = std::fs::File::open(&path).expect("open");
    let reported = file.metadata().expect("metadata").len();
    probe_reset();
    let got = read_wiping(file, Some(reported), None).expect("reads");
    assert_eq!(bytes_of(&got), &bytes[..]);
    let made = probe_allocations();
    assert_eq!(made.len(), 1, "one owner allocation: {made:?}");
    assert_eq!(
        made[0].0,
        bytes_of(&got).as_ptr() as usize,
        "the bytes stay in the allocation taken before the first read"
    );
    assert!(probe_wipes().is_empty(), "nothing was outgrown");
}

/// W10 (ii): a file longer than its handle reported (it grew) is read whole,
/// and every allocation the read outgrew was wiped before it was released.
#[test]
fn w10_ii_an_outgrown_allocation_is_wiped() {
    let marker = b"W10-ii-marker";
    let bytes = content(marker, 3000);
    probe_reset();
    let got = read_wiping(StandIn::new(bytes.clone()), Some(1500), None).expect("reads");
    assert_eq!(bytes_of(&got), &bytes[..]);
    let kept = bytes_of(&got).as_ptr() as usize;
    assert!(
        probe_allocations().len() >= 2,
        "the read outgrew its first owner allocation: {:?}",
        probe_allocations()
    );
    assert!(
        every_other_allocation_wiped(Some(kept)),
        "each outgrown allocation has an all-zero wipe"
    );
    assert!(!probe_any_holds(marker), "no wipe saw the secret");
}

/// W10 (iii): a read that fails part-way, and one past its class's limit,
/// leave their partly filled buffer wiped.
#[test]
fn w10_iii_a_failed_or_oversized_read_is_wiped() {
    let marker = b"W10-iii-marker";
    let mut failing = StandIn::new(content(marker, 3000));
    failing.per_call = 500;
    failing.fail_at = Some(2000);
    probe_reset();
    assert!(matches!(
        read_wiping(failing, Some(3000), None),
        Err(ReadFault::Io(_))
    ));
    assert!(!probe_allocations().is_empty(), "the read used an owner");
    assert!(
        every_other_allocation_wiped(None),
        "the partial read is wiped"
    );
    assert!(!probe_any_holds(marker));

    let over = usize::try_from(LIMIT).expect("fits") + 1;
    probe_reset();
    assert!(matches!(
        read_wiping(
            StandIn::new(content(marker, over)),
            Some(LIMIT + 1),
            Some(LIMIT)
        ),
        Err(ReadFault::OverLimit(LIMIT))
    ));
    assert!(!probe_allocations().is_empty(), "the read used an owner");
    assert!(
        every_other_allocation_wiped(None),
        "the over-limit buffer is wiped before the refusal returns"
    );
    assert!(!probe_any_holds(marker));
}

/// W10 (iv): in a class with a limit, metadata that lies either way never
/// makes the read allocate past limit + 1, the edges keep today's answers,
/// and a refused read's buffer is wiped before the refusal returns.
#[test]
fn w10_iv_lying_metadata_cannot_grow_a_limited_read() {
    let marker = b"W10-iv-marker";
    let limit = usize::try_from(LIMIT).expect("fits");
    // (file length, reported length, accepted)
    let cases = [
        (limit + 1, LIMIT + 1, false),
        (limit, LIMIT / 2, true),
        (limit, LIMIT * 8, true),
        (limit * 8, LIMIT / 2, false),
    ];
    for (len, reported, accepted) in cases {
        let bytes = content(marker, len);
        probe_reset();
        let read = read_wiping(StandIn::new(bytes.clone()), Some(reported), Some(LIMIT));
        let case = format!("file {len} B, reported {reported} B");
        let made = probe_allocations();
        assert!(!made.is_empty(), "{case}: the read used an owner");
        assert!(
            made.iter().all(|(_, capacity)| *capacity <= limit + 1),
            "{case}: no allocation past limit + 1: {made:?}"
        );
        if accepted {
            let got = read.expect("within the limit");
            assert_eq!(bytes_of(&got), &bytes[..], "{case}");
        } else {
            assert!(
                matches!(read, Err(ReadFault::OverLimit(LIMIT))),
                "{case}: refused"
            );
            assert!(every_other_allocation_wiped(None), "{case}: wiped");
            assert!(!probe_any_holds(marker), "{case}");
        }
    }
}

/// W10 (v): in a class with no limit, a handle that reports an enormous
/// length can force a first allocation no larger than the ceiling.
#[test]
fn w10_v_an_enormous_reported_length_is_capped() {
    let bytes = content(b"W10-v-marker", 100);
    probe_reset();
    let got = read_wiping(StandIn::new(bytes.clone()), Some(u64::MAX / 2), None).expect("reads");
    assert_eq!(bytes_of(&got), &bytes[..]);
    let made = probe_allocations();
    assert!(
        made.first()
            .is_some_and(|(_, capacity)| *capacity <= CEILING),
        "the first owner allocation is at most {CEILING} B: {made:?}"
    );
}

/// W10 (vi): short reads continue and an interrupted read is retried, as
/// `read_to_end` does.
#[test]
fn w10_vi_short_and_interrupted_reads_are_handled() {
    let bytes = content(b"W10-vi-marker", 200);
    let mut slow = StandIn::new(bytes.clone());
    slow.per_call = 1;
    slow.interrupt_at = Some(100);
    let got = read_wiping(slow, Some(200), None).expect("reads");
    assert_eq!(bytes_of(&got), &bytes[..]);
}

/// W10 (vii): a handle that under-reports by far makes the read grow again
/// and again; every allocation it left behind, not only the first, is wiped.
#[test]
fn w10_vii_each_of_several_growths_is_wiped() {
    let marker = b"W10-vii-marker";
    let bytes = content(marker, 40_000);
    let mut source = StandIn::new(bytes.clone());
    source.per_call = 700;
    probe_reset();
    let got = read_wiping(source, Some(16), None).expect("reads");
    assert_eq!(bytes_of(&got), &bytes[..]);
    let made = probe_allocations();
    assert!(made.len() >= 3, "the read grew more than once: {made:?}");
    assert!(
        every_other_allocation_wiped(Some(bytes_of(&got).as_ptr() as usize)),
        "every outgrown allocation has an all-zero wipe: {made:?}"
    );
    assert!(!probe_any_holds(marker), "no wipe saw the secret");
}

/// W10 (viii): a handle that panics part-way, after the read has grown,
/// unwinds through the owner: what it held is wiped on the way out.
#[test]
fn w10_viii_a_read_that_panics_is_wiped() {
    let marker = b"W10-viii-marker";
    let mut source = StandIn::new(content(marker, 6000));
    source.per_call = 500;
    source.panic_at = Some(4000);
    probe_reset();
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        read_wiping(source, Some(1000), None)
    }));
    assert!(unwound.is_err(), "the stand-in panicked");
    let made = probe_allocations();
    assert!(made.len() >= 2, "the read grew before the panic: {made:?}");
    assert!(
        every_other_allocation_wiped(None),
        "every allocation is wiped after the unwind: {made:?}"
    );
    assert!(!probe_any_holds(marker), "no wipe saw the secret");
}

/// Whether the read used an owner, and every allocation it made has an
/// all-zero wipe at its own address.
#[cfg(unix)]
fn all_allocations_wiped() -> bool {
    !probe_allocations().is_empty() && every_other_allocation_wiped(None)
}

/// A 0600 file at `name` in `dir` holding `bytes`.
#[cfg(unix)]
fn private_file(dir: &std::path::Path, name: &str, bytes: &[u8]) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    let path = dir.join(name);
    std::fs::write(&path, bytes).expect("write");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    path
}

/// W4d (i): a file that is not UTF-8 is refused with today's message, and
/// the bytes read were wiped.
#[cfg(unix)]
#[test]
fn w4d_i_a_read_that_is_not_utf8_is_wiped() {
    use super::{GuardedRead, SecretFile, read_guarded_file};

    let marker = b"W4d-marker";
    let dir = tempfile::tempdir().expect("tempdir");

    let mut not_text = marker.to_vec();
    not_text.extend_from_slice(&[0xFF, 0xFE, 0xFD]);
    let path = private_file(dir.path(), "gateway.yaml", &not_text);
    probe_reset();
    match read_guarded_file(&path, SecretFile::Config) {
        Err(GuardedRead::Refused(text)) => {
            assert_eq!(text, super::not_utf8_message(SecretFile::Config, &path));
        }
        other => panic!("not UTF-8 must be refused, got {other:?}"),
    }
    assert!(all_allocations_wiped(), "the refused bytes were wiped");
    assert!(!probe_any_holds(marker));
}

/// W4d (ii): a file over its class's size limit is refused with today's
/// message, and the bytes read were wiped.
#[cfg(unix)]
#[test]
fn w4d_ii_an_oversized_read_is_wiped() {
    use super::{GuardedRead, SecretFile, read_guarded_file};

    let marker = b"W4d-ii-marker";
    let dir = tempfile::tempdir().expect("tempdir");
    let over = usize::try_from(LIMIT).expect("fits") + 1;
    let path = private_file(dir.path(), "secret", &content(marker, over));
    probe_reset();
    match read_guarded_file(&path, SecretFile::Reference) {
        Err(GuardedRead::Refused(text)) => assert_eq!(
            text,
            format!(
                "Refusing to load secret file {}: it is larger than 64 KiB, the limit for one secret.",
                path.display()
            )
        ),
        other => panic!("an oversized secret must be refused, got {other:?}"),
    }
    assert!(all_allocations_wiped(), "the over-limit bytes were wiped");
    assert!(!probe_any_holds(marker));
}
