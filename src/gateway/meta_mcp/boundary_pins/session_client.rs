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
//! its reason. Each listed line is keyed by its innermost fn and the pattern
//! and guard of its innermost match arm too, so a listed line moved into
//! another fn, or an arm widened by `X |` on the line above, fails as well.
//! Code cannot make the variant without naming it or its text, so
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

/// Where each line of a file sits, from the parsed file's spans: its
/// innermost fn, and the pattern and guard of its innermost match arm. A
/// listed line keeps its key only while it stays in the same fn and arm, so
/// a listed line moved into another fn, or an arm widened by `X |` on the
/// line above, fails the pin.
struct Spans<'a> {
    /// The file's lines, to slice an arm's pattern out of.
    lines: Vec<&'a str>,
    /// (first line, last line, name) of every fn.
    fns: Vec<(usize, usize, String)>,
    /// (first line, last line, pattern and guard) of every match arm.
    arms: Vec<(usize, usize, String)>,
}

impl Spans<'_> {
    fn add_fn(&mut self, sig: &syn::Signature, block: &syn::Block) {
        let first = sig.fn_token.span.start().line;
        let last = block.brace_token.span.close().end().line;
        self.fns.push((first, last, sig.ident.to_string()));
    }

    /// The source from `from` up to (not including) `to`, whitespace collapsed.
    fn slice(&self, from: proc_macro2::LineColumn, to: proc_macro2::LineColumn) -> String {
        let mut out = Vec::new();
        for n in from.line..=to.line {
            let line: Vec<char> = self.lines.get(n - 1).unwrap_or(&"").chars().collect();
            let start = if n == from.line { from.column } else { 0 };
            let end = if n == to.line { to.column } else { line.len() };
            out.push(
                line[start.min(line.len())..end.min(line.len())]
                    .iter()
                    .collect::<String>(),
            );
        }
        out.join(" ")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// The (fn, arm) a line sits in; "" where there is none.
    fn place_of(&self, line: usize) -> (String, String) {
        let innermost = |spans: &[(usize, usize, String)]| {
            spans
                .iter()
                .filter(|(first, last, _)| (*first..=*last).contains(&line))
                .min_by_key(|(first, last, _)| last - first)
                .map(|(_, _, name)| name.clone())
                .unwrap_or_default()
        };
        (innermost(&self.fns), innermost(&self.arms))
    }
}

impl<'ast> syn::visit::Visit<'ast> for Spans<'_> {
    fn visit_item_fn(&mut self, func: &'ast syn::ItemFn) {
        self.add_fn(&func.sig, &func.block);
        syn::visit::visit_item_fn(self, func);
    }

    fn visit_impl_item_fn(&mut self, func: &'ast syn::ImplItemFn) {
        self.add_fn(&func.sig, &func.block);
        syn::visit::visit_impl_item_fn(self, func);
    }

    fn visit_arm(&mut self, arm: &'ast syn::Arm) {
        use syn::spanned::Spanned as _;
        let from = arm.pat.span().start();
        let arrow = arm.fat_arrow_token.spans[0].start();
        let last = arm.body.span().end().line.max(arrow.line);
        let pattern = self.slice(from, arrow);
        self.arms.push((from.line, last, pattern));
        syn::visit::visit_arm(self, arm);
    }
}

/// A production line naming one of `NAMES` in code, or holding one of
/// `TEXT_FORMS`: its file, innermost fn, innermost arm's pattern and guard
/// ("" where there is none), and its trimmed text.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Mention {
    file: String,
    func: String,
    arm: String,
    line: String,
}

#[derive(Default)]
struct Session {
    mentions: Vec<Mention>,
    /// (file, fn) of each production call to `dashboard_client`.
    callers: Vec<(String, String)>,
    /// The non-doc attributes of `CredentialKind`, of every enum with a
    /// `DashboardSession` variant, and of their variants, as (file, enum or
    /// `enum::variant`, attribute text).
    kind_attrs: Vec<(String, String, String)>,
}

impl Sink for Session {
    fn file(&mut self, at: &Place, file: &syn::File) {
        let path = crate_root().join(&at.file);
        let text =
            std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        // Test items blanked; then comments and strings blanked for the
        // name match, the lines kept aligned.
        let production = production_text(&text);
        let code = sanitize(&production);
        let mut spans = Spans {
            lines: text.lines().collect(),
            fns: Vec::new(),
            arms: Vec::new(),
        };
        syn::visit::Visit::visit_file(&mut spans, file);
        for (n, (line, code_line)) in production.lines().zip(code.lines()).enumerate() {
            let named = NAMES.iter().any(|w| names(code_line, w));
            let text_form = TEXT_FORMS.iter().any(|t| line.contains(t));
            if named || text_form {
                let (func, arm) = spans.place_of(n + 1);
                self.mentions.push(Mention {
                    file: at.file.clone(),
                    func,
                    arm,
                    line: line.trim().to_owned(),
                });
            }
        }
    }

    fn item(&mut self, at: &Place, item: &syn::Item) {
        let syn::Item::Enum(kind) = item else { return };
        // `CredentialKind`, and every enum with a session variant: one that
        // maps to the kind (`LiveBinding::kind`) adds a text form for it too.
        let session_variant = kind.variants.iter().any(|v| v.ident == "DashboardSession");
        if kind.ident != "CredentialKind" && !session_variant {
            return;
        }
        let name = kind.ident.to_string();
        let variants = kind.variants.iter().flat_map(|v| {
            let at = format!("{name}::{}", v.ident);
            v.attrs.iter().map(move |a| (at.clone(), a))
        });
        let attrs = kind.attrs.iter().map(|a| (name.clone(), a)).chain(variants);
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
/// text: (file, innermost fn, innermost match arm's pattern and guard, trimmed
/// line, why it is not a second dashboard-session source); "" where a line
/// sits in no fn or no arm. The `auth_clients.rs` kind line IS the one builder.
const MENTIONS: &[(&str, &str, &str, &str, &str)] = &[
    (
        "src/config/features/auth.rs",
        "fmt",
        "",
        r#".field("dashboard_session", &self.dashboard_session)"#,
        "the Debug label of the config section, not a credential kind",
    ),
    (
        "src/counters/mod.rs",
        "caller_label",
        "CredentialKind::DashboardSession",
        r#"CredentialKind::DashboardSession => format!("session:{account}"),"#,
        "a match arm that reads the kind to name a counter",
    ),
    (
        "src/events/records.rs",
        "",
        "",
        "DashboardSession { session_sha256: String },",
        "the live-binding enum's own session variant, a different enum",
    ),
    (
        "src/events/records.rs",
        "kind",
        "Self::DashboardSession { .. }",
        "Self::DashboardSession { .. } => Kind::DashboardSession,",
        "maps a session live binding back to its kind; the binding is made \
         only from a session caller (handlers/events.rs) or read from a record",
    ),
    (
        "src/events/records.rs",
        "fmt",
        "Self::DashboardSession { .. }",
        r#"Self::DashboardSession { .. } => "DashboardSession","#,
        "the live binding's Debug text, a match arm that reads",
    ),
    (
        "src/events/services.rs",
        "binding_live",
        "LiveBinding::DashboardSession { session_sha256 }",
        "LiveBinding::DashboardSession { session_sha256 } => {",
        "a match arm that reads a session live binding to re-check it",
    ),
    (
        "src/gateway/auth.rs",
        "dashboard_session_who",
        "",
        "crate::security::audit::AuditWho::from_request(Some(&dashboard_client()), None, key)",
        "the session who: takes its client from the one builder",
    ),
    (
        "src/gateway/auth.rs",
        "",
        "",
        "dashboard_client, is_poll, is_ui_stream, presented_credential, public_client,",
        "imports the builder under its own name",
    ),
    (
        "src/gateway/auth.rs",
        "auth_middleware",
        "SessionCheck::Valid if !has_authorization && !is_bootstrap",
        "request.extensions_mut().insert(dashboard_client());",
        "the cookie attach: takes its client from the one builder",
    ),
    (
        "src/gateway/auth_clients.rs",
        "dashboard_client",
        "",
        "credential_kind: crate::security::audit::CredentialKind::DashboardSession,",
        "THE one dashboard-session builder",
    ),
    (
        "src/gateway/auth_clients.rs",
        "dashboard_client",
        "",
        "pub(super) fn dashboard_client() -> AuthenticatedClient {",
        "the builder's declaration",
    ),
    (
        "src/gateway/auth_live.rs",
        "",
        "",
        "AuthState, AuthenticatedClient, Now, SessionCheck, Touch, anonymous_client, dashboard_client,",
        "imports the builder under its own name",
    ),
    (
        "src/gateway/auth_live.rs",
        "current_caller",
        "",
        ".then(|| found(dashboard_client(), None));",
        "the live re-check: takes its client from the one builder",
    ),
    (
        "src/gateway/router/handlers/events.rs",
        "credential",
        "CredentialKind::DashboardSession",
        "CredentialKind::DashboardSession => {",
        "a match arm that reads the kind to bound the subscription",
    ),
    (
        "src/gateway/router/handlers/events.rs",
        "credential",
        "CredentialKind::DashboardSession",
        "CredentialKind::DashboardSession => self",
        "a match arm that reads the kind to pick the live binding",
    ),
    (
        "src/gateway/router/handlers/events.rs",
        "credential",
        "CredentialKind::DashboardSession",
        ".map(|session_sha256| LiveBinding::DashboardSession { session_sha256 }),",
        "makes a session live binding, only inside that session arm",
    ),
    (
        "src/gateway/ui/principal.rs",
        "cursor_principal",
        "CredentialKind::DashboardSession",
        "CredentialKind::DashboardSession => {",
        "a match arm that reads the kind to digest the cookie handle",
    ),
    (
        "src/security/audit.rs",
        "",
        "",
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

/// The serde attributes of `CredentialKind` and of `LiveBinding` (the one
/// other enum with a session variant, mapped to the kind by its `kind()`):
/// one text form per variant, and no rename or alias on any variant.
const KIND_ATTRS: [(&str, &str, &str); 4] = [
    (
        "src/events/records.rs",
        "LiveBinding",
        "derive(Clone,PartialEq,Eq,Serialize,Deserialize)",
    ),
    (
        "src/events/records.rs",
        "LiveBinding",
        r#"serde(tag="kind",rename_all="snake_case")"#,
    ),
    (
        "src/security/audit.rs",
        "CredentialKind",
        "derive(Debug,Clone,Copy,PartialEq,Eq,Serialize,Deserialize)",
    ),
    (
        "src/security/audit.rs",
        "CredentialKind",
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
    let want = sorted(
        MENTIONS
            .iter()
            .map(|&(file, func, arm, line, _)| Mention {
                file: file.to_owned(),
                func: func.to_owned(),
                arm: arm.to_owned(),
                line: line.to_owned(),
            })
            .collect(),
    );
    let found = sorted(session.mentions);
    // Paste-ready, so a reviewed change is listed as the walk sees it.
    let listing = found.iter().fold(String::new(), |mut out, m| {
        use std::fmt::Write as _;
        let _ = writeln!(
            out,
            "({:?}, {:?}, {:?}, {:?}),",
            m.file, m.func, m.arm, m.line
        );
        out
    });
    assert_eq!(
        found, want,
        "a production line naming the session variant, its builder or its text changed, \
         or moved to another fn or arm: review it. Found:\n{listing}"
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
