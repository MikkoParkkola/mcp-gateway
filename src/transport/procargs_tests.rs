// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The `KERN_PROCARGS2` decoder over built records: the marker is found only
//! as a whole environment entry, never in the arguments or as a prefix, and
//! every record it cannot read unambiguously answers `Unreadable`. A seeded
//! run over arbitrary bytes shows it never panics and always ends.

use super::{Mark, decode};

const MARK: &[u8] = b"MCP_PREVIEW_MARK=p1";

/// A record: `count` (the record's argc), the path, `pad` NULs after the
/// path's own, the `words` (arguments) and the environment, each
/// NUL-terminated, then `tail`.
fn record(count: i32, pad: usize, words: &[&[u8]], env: &[&[u8]], tail: &[u8]) -> Vec<u8> {
    let mut out = count.to_ne_bytes().to_vec();
    out.extend_from_slice(b"/bin/sleep\0");
    out.extend(std::iter::repeat_n(0, pad));
    for s in words.iter().chain(env) {
        out.extend_from_slice(s);
        out.push(0);
    }
    out.extend_from_slice(tail);
    out
}

#[test]
fn the_exact_entry_in_the_environment_is_present() {
    for pad in [0, 1, 3, 7] {
        let env: &[&[u8]] = &[b"HOME=/h", MARK, b"Z=1"];
        let r = record(2, pad, &[b"sleep", b"60"], env, b"\0");
        assert_eq!(decode(&r, MARK), Mark::Present, "pad {pad}");
    }
    let last = record(1, 2, &[b"sleep"], &[b"A=1", MARK], b"\0");
    assert_eq!(decode(&last, MARK), Mark::Present, "the last entry");
}

#[test]
fn no_marker_is_absent() {
    let r = record(1, 3, &[b"sleep"], &[b"HOME=/h"], b"\0");
    assert_eq!(decode(&r, MARK), Mark::Absent);
    let empty = record(1, 3, &[b"sleep"], &[], b"\0");
    assert_eq!(decode(&empty, MARK), Mark::Absent, "an empty environment");
    let end = record(1, 3, &[b"sleep"], &[b"A=1"], b"");
    assert_eq!(decode(&end, MARK), Mark::Absent, "ends after an entry");
}

#[test]
fn a_prefix_either_way_is_not_the_marker() {
    let longer = record(1, 1, &[b"sleep"], &[b"MCP_PREVIEW_MARK=p12"], b"\0");
    assert_eq!(decode(&longer, MARK), Mark::Absent, "value as a prefix");
    let name = record(1, 1, &[b"sleep"], &[b"MCP_PREVIEW_MARK_X=p1"], b"\0");
    assert_eq!(decode(&name, MARK), Mark::Absent, "name as a prefix");
    let shorter = record(1, 1, &[b"sleep"], &[b"MCP_PREVIEW_MARK=p"], b"\0");
    assert_eq!(decode(&shorter, MARK), Mark::Absent, "entry shorter");
}

#[test]
fn the_marker_only_in_the_arguments_is_not_present() {
    let r = record(2, 3, &[b"sleep", MARK], &[b"A=1"], b"\0");
    assert_ne!(decode(&r, MARK), Mark::Present, "an argument only");
    let first = record(2, 0, &[MARK, b"x"], &[b"A=1"], b"\0");
    assert_eq!(decode(&first, MARK), Mark::Absent, "first, no padding");
}

#[test]
fn an_empty_first_argument_never_swallows_the_marker() {
    // Read as padding, the empty argument would shift the window by one, and
    // the marker would be read as the second argument: the two readings
    // disagree, so the answer is Unreadable, never Absent.
    let r = record(2, 2, &[b"", b"x"], &[MARK], b"\0");
    assert_eq!(decode(&r, MARK), Mark::Unreadable);
}

#[test]
fn a_record_cut_short_is_unreadable() {
    assert_eq!(decode(b"", MARK), Mark::Unreadable, "nothing");
    assert_eq!(decode(&[1, 0, 0], MARK), Mark::Unreadable, "argc truncated");
    let mut no_path_nul = 1i32.to_ne_bytes().to_vec();
    no_path_nul.extend_from_slice(b"/bin/sleep");
    assert_eq!(decode(&no_path_nul, MARK), Mark::Unreadable, "path NUL");
    let mut no_arg_nul = 1i32.to_ne_bytes().to_vec();
    no_arg_nul.extend_from_slice(b"/bin/sleep\0\0sleep");
    assert_eq!(decode(&no_arg_nul, MARK), Mark::Unreadable, "arg NUL");
    let past = record(5, 1, &[b"sleep"], &[], b"");
    assert_eq!(decode(&past, MARK), Mark::Unreadable, "argc past");
    let mut cut = record(1, 1, &[b"sleep"], &[b"A=1"], b"");
    cut.extend_from_slice(MARK);
    assert_eq!(decode(&cut, MARK), Mark::Unreadable, "last entry cut");
}

#[test]
fn the_marker_after_an_empty_entry_is_unreadable_not_absent() {
    // An empty entry ends the environment; a marker in the data after it
    // may still be the process's own, so the answer is not absent.
    let r = record(1, 2, &[b"sleep"], &[b"A=1", b"", MARK], b"\0");
    assert_eq!(decode(&r, MARK), Mark::Unreadable);
    let quiet = record(1, 2, &[b"sleep"], &[b"A=1", b"", b"B=2"], b"\0");
    assert_eq!(decode(&quiet, MARK), Mark::Absent, "no marker after it");
}

#[test]
fn a_negative_argc_is_unreadable() {
    let r = record(-1, 1, &[b"sleep"], &[MARK], b"\0");
    assert_eq!(decode(&r, MARK), Mark::Unreadable);
}

#[test]
fn too_many_possible_empty_arguments_is_unreadable() {
    let args: Vec<&[u8]> = vec![b""; 100];
    let r = record(100, 0, &args, &[MARK], b"\0");
    assert_eq!(decode(&r, MARK), Mark::Unreadable);
}

/// A small xorshift, so the run is the same on every host and needs no crate.
fn next(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

#[test]
fn arbitrary_bytes_never_panic_and_always_end() {
    let mut state = 0x9E37_79B9_7F4A_7C15;
    let base = record(2, 3, &[b"sleep", b"60"], &[b"A=1", MARK], b"\0");
    for round in 0..20_000 {
        let r = next(&mut state);
        let mut bytes = if round % 2 == 0 {
            // Mutations of a real record: the bytes that matter most.
            let mut b = base.clone();
            for _ in 0..=(r % 4) {
                let at = usize::try_from(next(&mut state)).unwrap_or(0) % b.len();
                b[at] = u8::try_from(next(&mut state) % 4).unwrap_or(0) * 0x20;
            }
            b
        } else {
            let len = usize::try_from(r % 96).unwrap_or(0);
            (0..len)
                .map(|_| u8::try_from(next(&mut state) & 0xff).unwrap_or(0))
                .collect()
        };
        bytes.truncate(usize::try_from(next(&mut state)).unwrap_or(0) % (bytes.len() + 1));
        let _ = decode(&bytes, MARK);
    }
}
