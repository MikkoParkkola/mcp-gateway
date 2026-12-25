// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Credential families by JSON member name (MIK-8757): which key names hold a
//! credential, and which values of that name count as one. Built in, not
//! configurable; the pagination allow-list keeps continuation tokens.

/// A family of credential-named JSON members.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Family {
    /// The generic API-key rule's own names (MIK-8756).
    Generic,
    PrivateKey,
    Authorization,
    Secret,
    Password,
    Token,
    /// The AWS secret access key, by the names the firewall's AWS rule lists
    /// (`firewall/redactor_awssk.rs`); never named by [`family_of`], so it
    /// exists only where the firewall does.
    #[cfg(feature = "firewall")]
    AwsSecret,
}

#[cfg(feature = "firewall")]
impl Family {
    /// The finding description for a member of this family.
    pub(super) fn description(self) -> &'static str {
        match self {
            // The text rule's own description, so a member in JSON text, where
            // both fire, reads as one finding in every carrier.
            Self::AwsSecret => "AWS Secret Access Key",
            Self::Generic => "Generic API Key in key=value (object member)",
            Self::PrivateKey => "Private Key (object member)",
            Self::Authorization => "Authorization header (object member)",
            Self::Secret => "Client or shared secret (object member)",
            Self::Password => "Password (object member)",
            Self::Token => "OAuth or session token (object member)",
        }
    }
}

/// `key` split into lowercase words: at every non-alphanumeric character, at
/// a lowercase or digit followed by an uppercase letter, and before the last
/// capital of an acronym run that a lowercase letter follows (`HTTPSToken`).
pub(crate) fn words(key: &str) -> Vec<String> {
    pieces(key).map(str::to_ascii_lowercase).collect()
}

/// The pieces of `key` that [`words`] lowercases, as written: every answer the
/// firewall screens has each of its member names judged, so judging one
/// allocates nothing.
fn pieces(key: &str) -> impl Iterator<Item = &str> {
    // Bytes will do: a letter outside ASCII has no byte that is alphanumeric
    // here, so it only separates, and no piece is cut inside one.
    let bytes = key.as_bytes();
    let mut at = 0;
    std::iter::from_fn(move || {
        at += (bytes[at..].iter()).position(u8::is_ascii_alphanumeric)?;
        let start = at;
        at += 1;
        while bytes.get(at).is_some_and(u8::is_ascii_alphanumeric) && !opens_word(bytes, at) {
            at += 1;
        }
        Some(&key[start..at])
    })
}

/// Whether the alphanumeric at `at`, right after another, opens a new word.
fn opens_word(bytes: &[u8], at: usize) -> bool {
    let after_capital = bytes[at - 1].is_ascii_uppercase();
    let small_follows = bytes.get(at + 1).is_some_and(u8::is_ascii_lowercase);
    bytes[at].is_ascii_uppercase() && (!after_capital || small_follows)
}

/// Whether `key` is `glued` in any case, whatever marks stand in it.
fn spells(key: &str, glued: &str) -> bool {
    let letters = key.bytes().filter(u8::is_ascii_alphanumeric);
    letters.map(|b| b.to_ascii_lowercase()).eq(glued.bytes())
}

/// Words that, directly before a final `token`/`tokens`/`cursor`, name a
/// pagination, continuation or correlation key (`next_page_token`,
/// `$skipToken`, and MCP's own `progressToken`, which the gateway mints as
/// `gw-<uuid>` for every forwarded call).
const PAGINATION: &[&str] = &[
    "page",
    "next",
    "prev",
    "previous",
    "continuation",
    "cursor",
    "sync",
    "resume",
    "start",
    "after",
    "before",
    "marker",
    "pagination",
    "skip",
    "progress",
];

/// `last` is a key's final word and `before` the one ahead of it, or empty.
fn is_pagination(before: &str, last: &str) -> bool {
    let is = |word: &str, one_of: &[&str]| one_of.iter().any(|w| w.eq_ignore_ascii_case(word));
    if before.is_empty() {
        return is(last, &["cursor"]);
    }
    is(last, &["token", "tokens", "cursor"]) && is(before, PAGINATION)
}

/// Words in the longest sequence of [`SUFFIXES`].
const LONGEST_SUFFIX: usize = {
    let (mut longest, mut at) = (0, 0);
    while at < SUFFIXES.len() {
        if SUFFIXES[at].1.len() > longest {
            longest = SUFFIXES[at].1.len();
        }
        at += 1;
    }
    longest
};

/// Word sequences a key may end with, per family, in the order they decide.
const SUFFIXES: &[(Family, &[&str])] = &[
    (Family::Generic, &["secret", "access", "key"]),
    (Family::PrivateKey, &["private", "key"]),
    (Family::PrivateKey, &["signing", "key"]),
    (Family::Authorization, &["authorization"]),
    (Family::Secret, &["client", "secret"]),
    (Family::Secret, &["api", "secret"]),
    (Family::Secret, &["shared", "secret"]),
    (Family::Secret, &["app", "secret"]),
    (Family::Secret, &["consumer", "secret"]),
    (Family::Secret, &["webhook", "secret"]),
    (Family::Secret, &["signing", "secret"]),
    (Family::Secret, &["hmac", "secret"]),
    (Family::Secret, &["jwt", "secret"]),
    (Family::Secret, &["session", "secret"]),
    (Family::Secret, &["previous", "secret"]),
    (Family::Secret, &["current", "secret"]),
    (Family::Password, &["password"]),
    (Family::Password, &["passwd"]),
    (Family::Password, &["passphrase"]),
    (Family::Token, &["token"]),
];

/// Whole-key glued spellings, compared by [`spells`].
const GLUED: &[(Family, &str)] = &[
    (Family::PrivateKey, "privatekey"),
    (Family::Secret, "clientsecret"),
    (Family::Secret, "apisecret"),
    (Family::Token, "accesstoken"),
    (Family::Token, "refreshtoken"),
    (Family::Token, "idtoken"),
    (Family::Token, "authtoken"),
];

/// The family a key names, if any (families 2-6 and family 1's new forms;
/// the caller keeps MIK-8756's own family-1 regex first).
pub(crate) fn family_of(key: &str) -> Option<Family> {
    // Only a key's last words decide; a missing one is empty.
    let mut tail = [""; LONGEST_SUFFIX];
    for piece in pieces(key) {
        tail.rotate_left(1);
        tail[LONGEST_SUFFIX - 1] = piece;
    }
    let [.., before, last] = tail;
    if is_pagination(before, last) {
        return None;
    }
    if before.is_empty() && last.eq_ignore_ascii_case("secret") {
        return Some(Family::Secret);
    }
    let ends = |seq: &[&str]| {
        let own = &tail[LONGEST_SUFFIX - seq.len()..];
        own.iter().zip(seq).all(|(a, b)| a.eq_ignore_ascii_case(b))
    };
    // Family 1 by word split: camelCase vendor keys (`openaiApiKey`).
    if ends(&["api", "key"]) || ends(&["secret", "key"]) {
        return Some(Family::Generic);
    }
    if let Some((f, _)) = SUFFIXES.iter().find(|(_, seq)| ends(seq)) {
        return Some(*f);
    }
    let glued = GLUED.iter().find(|(_, glued)| spells(key, glued));
    glued.map(|(family, _)| *family)
}

/// A whole-value placeholder: `${…}`, `{{…}}` or `%(…)s`.
#[cfg(feature = "firewall")]
fn placeholder(v: &str) -> bool {
    (v.starts_with("${") && v.ends_with('}') && v[2..v.len() - 1].find('}').is_none())
        || (v.starts_with("{{") && v.ends_with("}}") && v.len() >= 4)
        || (v.starts_with("%(") && v.ends_with(")s"))
}

/// A mask: only `*`, or only `•`.
#[cfg(feature = "firewall")]
fn mask(v: &str) -> bool {
    !v.is_empty() && (v.chars().all(|c| c == '*') || v.chars().all(|c| c == '•'))
}

#[cfg(feature = "firewall")]
const PLACEHOLDER_WORDS: &[&str] = &[
    "none", "null", "nil", "n/a", "unset", "empty", "redacted", "hidden", "masked",
];

/// Characters an opaque token may hold (Salesforce `!`, percent-encoding,
/// Telegram's `:` and `ghp_`-style `_` included).
#[cfg(feature = "firewall")]
fn token_class(v: &str) -> bool {
    v.chars().count() >= 16
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._~+/=!%:-_".contains(c))
}

/// Whether `value`, already known to sit under a key of `family`, is a
/// credential of that family. `marker` is the redaction marker, never one.
#[cfg(feature = "firewall")]
pub(super) fn value_matches(family: Family, value: &str, marker: &str) -> bool {
    let v = value.trim();
    if v == marker || placeholder(v) || mask(v) {
        return false;
    }
    match family {
        Family::Generic => {
            v.chars().count() >= 20
                && v.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "+/=_-".contains(c))
        }
        Family::PrivateKey => v.chars().count() >= 32,
        Family::Authorization => {
            let scheme = v.split_once(char::is_whitespace).filter(|(s, rest)| {
                ["basic", "bearer", "token", "negotiate", "apikey"]
                    .contains(&s.to_ascii_lowercase().as_str())
                    && rest.trim_start().chars().count() >= 8
                    && rest
                        .trim_start()
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || "._~+/=:!%-".contains(c))
            });
            scheme.is_some() || token_class(v)
        }
        Family::Secret => v.chars().count() >= 16 && !stripe_intent_secret(v),
        Family::Password => {
            v.chars().count() >= 4 && !PLACEHOLDER_WORDS.contains(&v.to_ascii_lowercase().as_str())
        }
        Family::Token => token_class(v),
        // Exactly 40 characters of letters, digits, plus and slash.
        Family::AwsSecret => {
            v.len() == 40
                && v.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/')
        }
    }
}

/// A Stripe PaymentIntent/SetupIntent client secret, designed for the browser
/// (lead ruling 2026-10-23): `^(pi|seti)_[A-Za-z0-9]+_secret_[A-Za-z0-9]+$`.
#[cfg(feature = "firewall")]
fn stripe_intent_secret(v: &str) -> bool {
    let Some(rest) = v.strip_prefix("pi_").or_else(|| v.strip_prefix("seti_")) else {
        return false;
    };
    let Some((id, tail)) = rest.split_once("_secret_") else {
        return false;
    };
    let alnum = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric());
    alnum(id) && alnum(tail)
}

#[cfg(tp4)]
#[cfg(test)]
#[path = "credential_names_tests.rs"]
mod tests;
