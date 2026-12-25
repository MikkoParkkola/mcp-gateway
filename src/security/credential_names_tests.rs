// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Which member names count as a credential's, as a fixed table: every name
//! in every way it is written, its near misses, and letters outside ASCII.
//! The answers are written out here, never read from the module's own lists.

use super::Family::{Authorization, Generic, Password, PrivateKey, Secret, Token};
use super::{Family, family_of, words};

/// Names that count at the end of a longer name too, words apart.
const NAMED: [(Family, &[&str]); 6] = [
    (Token, &["token"]),
    (Password, &["passphrase", "passwd", "password"]),
    (Authorization, &["authorization"]),
    (Generic, &["secret access key", "secret key", "api key"]),
    (PrivateKey, &["signing key", "private key"]),
    (
        Secret,
        &[
            "webhook secret",
            "shared secret",
            "session secret",
            "signing secret",
            "previous secret",
            "jwt secret",
            "hmac secret",
            "current secret",
            "consumer secret",
            "client secret",
            "app secret",
            "api secret",
        ],
    ),
];

/// Names that count when run together, and then only as the whole name.
const RUN_TOGETHER: [(Family, &[&str]); 3] = [
    (PrivateKey, &["privatekey"]),
    (Secret, &["apisecret", "clientsecret"]),
    (
        Token,
        &["authtoken", "idtoken", "refreshtoken", "accesstoken"],
    ),
];

/// The word before `token`, `tokens` or `cursor` that makes it a place in a
/// list or a call's tracking mark, no credential.
const PLACES: [&str; 15] = [
    "skip",
    "progress",
    "pagination",
    "marker",
    "before",
    "after",
    "start",
    "resume",
    "sync",
    "cursor",
    "continuation",
    "previous",
    "prev",
    "next",
    "page",
];

/// Names close to a rule that are none of its names.
const NEAR_MISSES: [&str; 39] = [
    "",
    "_",
    "--",
    "key",
    "keys",
    "api keys",
    "private keys",
    "public key",
    "session key",
    "access key",
    "secret access",
    "key secret id",
    "secrets",
    "user secret",
    "my secret",
    "secret name",
    "client secrets",
    "client secret id",
    "secretary",
    "tokens",
    "access tokens",
    "tokenizer",
    "token count",
    "token 1",
    "max token s",
    "passwords",
    "password hint",
    "pass word",
    "pass phrase",
    "authorized",
    "authorization url",
    "author ization",
    "cursor",
    "user cursor",
    "apikey",
    "secretkey",
    "mytoken",
    "myaccesstoken",
    "accesstokens",
];

fn capitalised(word: &str) -> String {
    let (first, rest) = word.split_at(word.len().min(1));
    first.to_ascii_uppercase() + rest
}

/// `name`, its words apart in every way the judge tells words apart.
fn spellings(name: &str) -> Vec<String> {
    let parts: Vec<&str> = name.split(' ').collect();
    let pascal: String = parts.iter().map(|word| capitalised(word)).collect();
    let camel = parts[0].to_owned() + &pascal[parts[0].len()..];
    let mut all: Vec<String> = ["_", "-", ".", "__", "/", ":", "é", "ж"]
        .iter()
        .flat_map(|mark| [parts.join(mark), parts.join(mark).to_ascii_uppercase()])
        .collect();
    all.extend([format!("${name}--"), format!("  {name}\n"), camel, pascal]);
    all
}

/// What each spelling of a name looks like behind another word.
fn behind_a_word(name: &str) -> Vec<String> {
    let pascal: String = name.split(' ').map(capitalised).collect();
    let mut all: Vec<String> = ["my", "x", "v2", "vendor service"]
        .iter()
        .flat_map(|front| spellings(&format!("{front} {name}")))
        .collect();
    all.extend([format!("HTTPS{pascal}"), format!("oauth2{pascal}")]);
    all
}

#[track_caller]
fn judged(key: &str, expected: Option<Family>) {
    assert_eq!(family_of(key), expected, "{key:?}");
}

#[test]
fn a_credentials_name_counts_in_every_spelling() {
    for (family, names) in NAMED {
        for name in names {
            for key in spellings(name).iter().chain(&behind_a_word(name)) {
                judged(key, Some(family));
            }
        }
    }
}

/// `secret` counts alone, in any case and between marks, and not behind a
/// word no rule pairs it with.
#[test]
fn secret_counts_only_alone_or_paired() {
    for key in [
        "secret",
        "SECRET",
        "Secret",
        "$secret",
        "_secret_",
        "éSECRETé",
    ] {
        judged(key, Some(Secret));
    }
    for key in behind_a_word("secret") {
        judged(&key, None);
    }
}

#[test]
fn a_name_run_together_counts_only_whole() {
    for (family, names) in RUN_TOGETHER {
        for &name in names {
            let marked = format!("{}-{}", &name[..2], &name[2..]);
            for key in [
                name,
                name.to_ascii_uppercase().as_str(),
                &capitalised(name),
                &marked,
            ] {
                judged(key, Some(family));
            }
            for key in [
                format!("my{name}"),
                format!("{name}s"),
                format!("{name}_id"),
            ] {
                judged(&key, None);
            }
        }
    }
}

#[test]
fn a_place_in_a_list_is_no_credential() {
    for place in PLACES {
        for end in ["token", "tokens", "cursor"] {
            let name = format!("{place} {end}");
            for key in spellings(&name).iter().chain(&behind_a_word(&name)) {
                judged(key, None);
            }
        }
    }
    // Only directly before: a word between makes it a token again.
    judged("next_access_token", Some(Token));
    judged("pageToken2Token", Some(Token));
}

#[test]
fn a_near_miss_is_no_credential() {
    for name in NEAR_MISSES {
        for key in spellings(name) {
            judged(&key, None);
        }
    }
    // A capital after a digit starts a word; a small letter there does not.
    judged("oauth2token", None);
    judged("OAUTH2TOKEN", Some(Token));
}

/// A letter outside ASCII ends a word like any mark; one that looks like an
/// ASCII letter never stands for it.
#[test]
fn a_letter_outside_ascii_only_separates() {
    for key in [
        "clé_token",
        "tokené",
        "İtoken",
        "accessétoken",
        "ключToken",
        "🔑token",
    ] {
        judged(key, Some(Token));
    }
    for key in [
        "tökën",
        "токен",
        "ｔｏｋｅｎ",
        "ſecret",
        "pаssword",
        "accésstoken",
        "é",
        "ключ",
    ] {
        judged(key, None);
    }
}

#[test]
fn a_name_splits_into_these_words() {
    for (key, expected) in [
        ("", vec![]),
        ("é_-", vec![]),
        ("HTTPSToken", vec!["https", "token"]),
        ("HTTPSTOKEN", vec!["httpstoken"]),
        ("openaiApiKey", vec!["openai", "api", "key"]),
        ("oauth2Token", vec!["oauth2", "token"]),
        ("2FAToken", vec!["2", "fa", "token"]),
        ("aBCd", vec!["a", "b", "cd"]),
        ("A", vec!["a"]),
        ("ABc1D_é_eF", vec!["a", "bc1", "d", "e", "f"]),
    ] {
        assert_eq!(words(key), expected, "{key:?}");
    }
}
