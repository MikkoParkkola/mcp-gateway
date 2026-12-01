// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! W3u's session half, the source pin (ROTATE.2, the flag-route delta :96 and
//! :101, a ruled deviation): every validated dashboard session is judged with
//! the one client `dashboard_client()` builds, which carries no old-secret
//! match (pinned in `gateway/auth_caller_agreement_tests.rs`). That holds only
//! while that function is the sole place production makes a dashboard-session
//! kind, and while the session paths take their client from it.
//!
//! The walk is the shared one: from every production root along `mod`
//! declarations, skipping test-only code by its cfg, never by file or folder
//! name. It pins by name, not by shape: every production line that names the
//! variant `DashboardSession`, the builder `dashboard_client`, or the
//! variant's serialised text `"dashboard_session"` is on a reviewed list with
//! its reason. Code cannot make the variant without naming it or its text, so
//! a rename, a const, a constructor argument or a changed fallback each puts a
//! new line on the list. The serde attributes of `CredentialKind` are pinned
//! too, so a rename or an alias cannot add a second text form unseen.
//!
//! The limit: a kind that arrives at runtime from data (config, a persisted
//! record, the wire) and is never named in source is carried by review and by
//! the deserialiser, which accepts only the pinned text forms.

use super::packaged::crate_root;
use super::scan::{Place, ROOTS, Sink, walk};
use crate::test_source_text::{production_text, sanitize};

/// The names a line is listed for, matched as whole identifiers in code.
const NAMES: [&str; 2] = ["DashboardSession", "dashboard_client"];

/// The variant's serialised text (`rename_all = "snake_case"`), matched as a
/// quoted string, escaped or not.
const TEXT_FORMS: [&str; 2] = ["\"dashboard_session\"", "\\\"dashboard_session\\\""];

/// Whether `code` names `word` as a whole identifier.
fn names(code: &str, word: &str) -> bool {
    let ident = |c: char| c.is_alphanumeric() || c == '_';
    code.match_indices(word).any(|(at, _)| {
        let before = code[..at].chars().next_back();
        let after = code[at + word.len()..].chars().next();
        !before.is_some_and(ident) && !after.is_some_and(ident)
    })
}

/// An attribute's text with whitespace dropped (`serde(rename_all="snake_case")`).
fn attr_text(attr: &syn::Attribute) -> String {
    let path = |p: &syn::Path| {
        p.segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect::<Vec<_>>()
            .join("::")
    };
    let text = match &attr.meta {
        syn::Meta::Path(p) => path(p),
        syn::Meta::List(l) => format!("{}({})", path(&l.path), l.tokens),
        // The value is not printable without `quote`; any such attribute is
        // new, so its path alone fails the pin.
        syn::Meta::NameValue(nv) => format!("{}=?", path(&nv.path)),
    };
    text.split_whitespace().collect()
}

#[derive(Default)]
struct Session {
    /// (file, trimmed line) of every production line naming one of `NAMES`
    /// in code, or holding one of `TEXT_FORMS`.
    mentions: Vec<(String, String)>,
    /// (file, fn) of each production call to `dashboard_client`.
    callers: Vec<(String, String)>,
    /// The non-doc attributes of `CredentialKind` and its variants, as
    /// (file, variant or "", attribute text).
    kind_attrs: Vec<(String, String, String)>,
}

impl Sink for Session {
    fn file(&mut self, at: &Place, _file: &syn::File) {
        let path = crate_root().join(&at.file);
        let text =
            std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        // Test items blanked; then comments and strings blanked for the
        // name match, the lines kept aligned.
        let production = production_text(&text);
        let code = sanitize(&production);
        for (line, code_line) in production.lines().zip(code.lines()) {
            let named = NAMES.iter().any(|w| names(code_line, w));
            let text_form = TEXT_FORMS.iter().any(|t| line.contains(t));
            if named || text_form {
                self.mentions
                    .push((at.file.clone(), line.trim().to_owned()));
            }
        }
    }

    fn item(&mut self, at: &Place, item: &syn::Item) {
        let syn::Item::Enum(kind) = item else { return };
        if kind.ident != "CredentialKind" {
            return;
        }
        let variants = kind
            .variants
            .iter()
            .flat_map(|v| v.attrs.iter().map(move |a| (v.ident.to_string(), a)));
        let attrs = kind
            .attrs
            .iter()
            .map(|a| (String::new(), a))
            .chain(variants);
        for (variant, attr) in attrs {
            if !attr.path().is_ident("doc") {
                self.kind_attrs
                    .push((at.file.clone(), variant, attr_text(attr)));
            }
        }
    }

    fn expr(&mut self, at: &Place, expr: &syn::Expr) {
        if let syn::Expr::Call(call) = expr
            && let syn::Expr::Path(callee) = call.func.as_ref()
            && callee
                .path
                .segments
                .last()
                .is_some_and(|s| s.ident == "dashboard_client")
        {
            let func = at.func.clone().unwrap_or_else(|| "<module>".to_owned());
            self.callers.push((at.file.clone(), func));
        }
    }
}

/// Every production line naming the variant, the builder or the variant's
/// text: (file, trimmed line, why it is not a second dashboard-session
/// source). The `auth_clients.rs` kind line IS the one builder.
const MENTIONS: &[(&str, &str, &str)] = &[
    (
        "src/config/features/auth.rs",
        r#".field("dashboard_session", &self.dashboard_session)"#,
        "the Debug label of the config section, not a credential kind",
    ),
    (
        "src/counters/mod.rs",
        r#"CredentialKind::DashboardSession => format!("session:{account}"),"#,
        "a match arm that reads the kind to name a counter",
    ),
    (
        "src/events/records.rs",
        "DashboardSession { session_sha256: String },",
        "the live-binding enum's own session variant, a different enum",
    ),
    (
        "src/events/records.rs",
        "Self::DashboardSession { .. } => Kind::DashboardSession,",
        "maps a session live binding back to its kind; the binding is made \
         only from a session caller (handlers/events.rs) or read from a record",
    ),
    (
        "src/events/records.rs",
        r#"Self::DashboardSession { .. } => "DashboardSession","#,
        "the live binding's Debug text, a match arm that reads",
    ),
    (
        "src/events/services.rs",
        "LiveBinding::DashboardSession { session_sha256 } => {",
        "a match arm that reads a session live binding to re-check it",
    ),
    (
        "src/gateway/auth.rs",
        "crate::security::audit::AuditWho::from_request(Some(&dashboard_client()), None, key)",
        "the session who: takes its client from the one builder",
    ),
    (
        "src/gateway/auth.rs",
        "dashboard_client, is_poll, is_ui_stream, presented_credential, public_client,",
        "imports the builder under its own name",
    ),
    (
        "src/gateway/auth.rs",
        "request.extensions_mut().insert(dashboard_client());",
        "the cookie attach: takes its client from the one builder",
    ),
    (
        "src/gateway/auth_clients.rs",
        "credential_kind: crate::security::audit::CredentialKind::DashboardSession,",
        "THE one dashboard-session builder",
    ),
    (
        "src/gateway/auth_clients.rs",
        "pub(super) fn dashboard_client() -> AuthenticatedClient {",
        "the builder's declaration",
    ),
    (
        "src/gateway/auth_live.rs",
        "AuthState, AuthenticatedClient, Now, SessionCheck, Touch, anonymous_client, dashboard_client,",
        "imports the builder under its own name",
    ),
    (
        "src/gateway/auth_live.rs",
        ".then(|| found(dashboard_client(), None));",
        "the live re-check: takes its client from the one builder",
    ),
    (
        "src/gateway/router/handlers/events.rs",
        "CredentialKind::DashboardSession => {",
        "a match arm that reads the kind to bound the subscription",
    ),
    (
        "src/gateway/router/handlers/events.rs",
        "CredentialKind::DashboardSession => self",
        "a match arm that reads the kind to pick the live binding",
    ),
    (
        "src/gateway/router/handlers/events.rs",
        ".map(|session_sha256| LiveBinding::DashboardSession { session_sha256 }),",
        "makes a session live binding, only inside that session arm",
    ),
    (
        "src/gateway/ui/principal.rs",
        "CredentialKind::DashboardSession => {",
        "a match arm that reads the kind to digest the cookie handle",
    ),
    (
        "src/security/audit.rs",
        "DashboardSession,",
        "the variant's declaration",
    ),
];

/// The production calls to `dashboard_client`: the session paths.
const CALLERS: [(&str, &str); 3] = [
    ("src/gateway/auth.rs", "auth_middleware"),
    ("src/gateway/auth.rs", "dashboard_session_who"),
    ("src/gateway/auth_live.rs", "current_caller"),
];

/// The serde attributes of `CredentialKind`: one text form per variant, the
/// snake-case name, and no rename or alias on any variant.
const KIND_ATTRS: [(&str, &str, &str); 2] = [
    (
        "src/security/audit.rs",
        "",
        "derive(Debug,Clone,Copy,PartialEq,Eq,Serialize,Deserialize)",
    ),
    (
        "src/security/audit.rs",
        "",
        r#"serde(rename_all="snake_case")"#,
    ),
];

fn sorted<T: Ord>(mut v: Vec<T>) -> Vec<T> {
    v.sort();
    v
}

/// W3u (the session source pin), by name: every production line that names
/// `DashboardSession`, `dashboard_client` or the text `"dashboard_session"` is
/// on the reviewed list, so a second builder, a renamed import, a const, a
/// constructor argument or a changed fallback fails until it is reviewed and
/// listed. The callers of `dashboard_client` are exactly the cookie attach,
/// the session `who` and the live re-check, and `CredentialKind` keeps its
/// one text form per variant.
#[test]
fn w3u_every_session_path_takes_the_one_session_client() {
    let mut session = Session::default();
    walk(crate_root(), &ROOTS, &mut session).expect("the walk reads every module");
    let own = |(a, b): (&str, &str)| (a.to_owned(), b.to_owned());
    let want = sorted(MENTIONS.iter().map(|(f, l, _)| own((f, l))).collect());
    assert_eq!(
        sorted(session.mentions),
        want,
        "a production line naming the session variant, its builder or its text changed: review it"
    );
    let want = sorted(CALLERS.iter().map(|&(f, func)| own((f, func))).collect());
    assert_eq!(
        sorted(session.callers),
        want,
        "the production callers of dashboard_client() changed"
    );
    let want: Vec<(String, String, String)> = KIND_ATTRS
        .iter()
        .map(|(f, v, a)| ((*f).to_owned(), (*v).to_owned(), (*a).to_owned()))
        .collect();
    assert_eq!(
        sorted(session.kind_attrs),
        sorted(want),
        "CredentialKind's serde attributes changed: a new text form makes the variant from data"
    );
}
