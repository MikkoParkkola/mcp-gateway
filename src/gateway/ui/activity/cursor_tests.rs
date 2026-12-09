// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Rows for the Activity page token, in a test-named file so the code scan skips them.

use super::super::reader::LogPos;
use super::*;

fn cursor() -> Cursor {
    Cursor {
        inv: Some(LogPos {
            segment: 3,
            offset: 1234,
        }),
        gov: None,
        gov_bound: Some("2026-10-26T10:00:00+00:00".into()),
        open: vec!["sha256:00ab".into()],
        as_of: Some("2026-10-26T10:05:00+00:00".into()),
        open_withheld: false,
    }
}

#[test]
fn a_token_round_trips_under_its_key() {
    let key = [7u8; 32];
    assert_eq!(
        decode_with(&key, &encode_with(&key, &cursor(), None)),
        Some((cursor(), None))
    );
}

#[test]
fn a_flipped_byte_or_another_key_decodes_as_nothing() {
    let key = [7u8; 32];
    let token = encode_with(&key, &cursor(), None);
    assert_eq!(
        decode_with(&[8u8; 32], &token),
        None,
        "another process's key"
    );
    for i in 0..token.len() {
        let mut bytes = token.clone().into_bytes();
        bytes[i] = if bytes[i] == b'Q' { b'R' } else { b'Q' };
        let flipped = String::from_utf8(bytes).unwrap();
        if flipped != token {
            assert_eq!(decode_with(&key, &flipped), None, "byte {i} flipped");
        }
    }
}

#[test]
fn a_token_naming_a_chosen_offset_without_the_key_is_refused() {
    let body = URL_SAFE_NO_PAD.encode(br#"{"v":1,"inv":{"segment":0,"offset":5},"gov":null}"#);
    let forged = URL_SAFE_NO_PAD.encode([0u8; 32]);
    assert_eq!(decode(&format!("{body}.{forged}")), None);
}

/// A token made before the withheld flag existed, with today's members
/// and no such key, signed under a fixed key: decoded and sealed again it
/// is the same string, byte for byte. Mutants killed: a missing flag read
/// as set; the flag written while it is not set.
#[test]
fn a_token_without_the_withheld_key_reseals_byte_for_byte() {
    let key = [7u8; 32];
    let body = br#"{"v":1,"inv":{"segment":3,"offset":1234},"gov":null,"gov_bound":"2026-10-26T10:00:00+00:00","open":["sha256:00ab"],"as_of":"2026-10-26T10:05:00+00:00"}"#;
    let mut tag = mac(&key);
    tag.update(body);
    let token = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(body),
        URL_SAFE_NO_PAD.encode(tag.finalize().into_bytes())
    );
    let (cursor, bind) = decode_with(&key, &token).expect("a token sealed under the key");
    assert_eq!(bind, None);
    assert_eq!(encode_with(&key, &cursor, None), token);
}
