// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A corpus of SDK-shaped presigned links from a fixed seed: long-term links
//! and temporary-credential links whose percent-encoded session token is about
//! 270, 600 and 900 bytes, a few hundred of each. Every one must be delivered
//! with no finding in both detectors. This catches any later rule that starts
//! refusing real links.

use super::aws_link_fixtures::{Expect, Row, row, run};

/// A small deterministic generator (xorshift), so a failure names its seed.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
        items[usize::try_from(self.next() % items.len() as u64).expect("fits")]
    }

    fn chars(&mut self, alphabet: &str, len: usize) -> String {
        let bytes = alphabet.as_bytes();
        (0..len)
            .map(|_| {
                char::from(bytes[usize::try_from(self.next() % bytes.len() as u64).expect("fits")])
            })
            .collect()
    }
}

/// A session token of about `len` bytes after percent-encoding: base64
/// characters with `+`, `/` and `=` written as `%2B`, `%2F` and `%3D`.
fn encoded_token(rng: &mut Rng, len: usize) -> String {
    let raw = rng.chars(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
        len,
    );
    let encoded: String = raw
        .chars()
        .map(|c| match c {
            '+' => "%2B".to_owned(),
            '/' => "%2F".to_owned(),
            c => c.to_string(),
        })
        .collect();
    format!("{encoded}%3D")
}

/// One link: `kind` is the key prefix, `token_len` 0 for a long-term link.
fn corpus_link(rng: &mut Rng, kind: &str, token_len: usize) -> String {
    let (a, b) = kind.split_at(2);
    let id = [a, b, &rng.chars("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16)].concat();
    let region = rng.pick(&["eu-west-1", "us-east-1", "ap-southeast-2", "eu-central-1"]);
    let host = rng.pick(&[
        "bucket.s3.amazonaws.com",
        "files.s3.eu-west-1.amazonaws.com",
        "s3.us-east-1.amazonaws.com/bucket",
    ]);
    let date = format!(
        "{}{:02}{:02}",
        2024 + rng.next() % 3,
        1 + rng.next() % 12,
        1 + rng.next() % 28
    );
    let name = rng.chars(
        "abcdefghijklmnopqrstuvwxyz0123456789-_",
        6 + usize::try_from(rng.next() % 20).expect("fits"),
    );
    let mut url = format!(
        "https://{host}/uploads/{name}.png?X-Amz-Algorithm=AWS4-HMAC-SHA256\
         &X-Amz-Credential={id}%2F{date}%2F{region}%2Fs3%2Faws4_request\
         &X-Amz-Date={date}T101500Z&X-Amz-Expires=3600"
    );
    if token_len > 0 {
        url.push_str(&format!(
            "&X-Amz-Security-Token={}",
            encoded_token(rng, token_len)
        ));
    }
    url.push_str(&format!(
        "&X-Amz-SignedHeaders=host&X-Amz-Signature={}",
        rng.chars("0123456789abcdef", 64)
    ));
    url
}

fn corpus(seed: u64, kind: &str, token_len: usize, count: usize) -> Vec<Row> {
    let mut rng = Rng(seed);
    (0..count)
        .map(|n| {
            row(
                format!("corpus_{kind}_{token_len}_{n}_seed{seed}"),
                corpus_link(&mut rng, kind, token_len),
                Expect::Exempt,
            )
        })
        .collect()
}

#[test]
fn long_term_and_temporary_links_are_all_delivered() {
    let mut rows = corpus(0x5eed_0001, "AKIA", 0, 300);
    for (seed, len) in [(0x5eed_0270, 270), (0x5eed_0600, 600), (0x5eed_0900, 900)] {
        rows.extend(corpus(seed, "ASIA", len, 300));
        rows.extend(corpus(seed + 1, "AKIA", len, 100));
    }
    run(rows);
}
