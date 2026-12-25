// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The quick look at a key's last letters never hides a family: it says no
//! only where the full reading does.

use super::{Family, GLUED, SUFFIXES, family_by_words, family_of, may_name_family};

#[test]
fn every_listed_name_passes_the_quick_look() {
    let listed = SUFFIXES.iter().map(|(_, words)| words.join("_"));
    let glued = GLUED.iter().map(|(_, name)| (*name).to_owned());
    for name in listed
        .chain(glued)
        .chain(["apiKey".into(), "secretKey".into()])
    {
        for key in [
            name.clone(),
            name.to_uppercase(),
            format!("x-{name}"),
            format!("{name}__"),
            format!("é{name}é"),
        ] {
            assert!(may_name_family(&key), "{key}");
        }
    }
}

#[test]
fn the_quick_look_says_no_only_where_the_full_reading_does() {
    let parts = [
        "",
        "a",
        "api",
        "Api",
        "API",
        "key",
        "Key",
        "KEY",
        "keys",
        "monkey",
        "secret",
        "Secret",
        "client",
        "private",
        "signing",
        "access",
        "token",
        "Token",
        "tokens",
        "id",
        "next",
        "page",
        "cursor",
        "password",
        "passwd",
        "passphrase",
        // A long s or a Kelvin sign inside a word is no letter of any name.
        "pa\u{17f}\u{17f}word",
        "to\u{212a}en",
        "authorization",
        "2",
        "é",
        "text",
        "type",
    ];
    let joins = ["", "_", "-", ".", " ", "\u{212a}"];
    let mut named = 0;
    for first in parts {
        for join in joins {
            for second in parts {
                for tail in ["", "_", "1"] {
                    let key = format!("{first}{join}{second}{tail}");
                    let full = family_by_words(&key);
                    assert_eq!(family_of(&key), full, "{key}");
                    named += usize::from(full.is_some());
                }
            }
        }
    }
    assert!(
        named > 1000,
        "the keys tried must include credentials: {named}"
    );
    assert_eq!(family_of("sessionToken"), Some(Family::Token));
    assert_eq!(family_of("nextPageToken"), None);
}
