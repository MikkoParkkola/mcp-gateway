// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! W3u's session half, the source pin (ROTATE.2, the flag-route delta :96 and
//! :101, a ruled deviation): every validated dashboard session is judged with
//! the one client `dashboard_client()` builds, which carries no old-secret
//! match (pinned in `gateway/auth_caller_agreement_tests.rs`). That holds only
//! while that function is the sole place production builds a dashboard-session
//! client, and while the session paths take their client from it.
//!
//! The walk is the shared one: from every production root along `mod`
//! declarations, skipping test-only code by its cfg, never by file or folder
//! name. It fails closed: every struct literal that sets `credential_kind`,
//! whatever the struct is called, is listed unless its value visibly ends in a
//! named non-session variant; a value it cannot resolve (a renamed import, a
//! const, a variable, a call) counts, so each such site is reviewed and listed
//! with its reason. A call is a path call whose last segment is
//! `dashboard_client`, pinned by file and function.

use super::packaged::crate_root;
use super::scan::{Place, ROOTS, Sink, walk};

/// The last two names of a path, outermost first (`a::b::C::D` -> `C`, `D`).
fn last_two(path: &syn::Path) -> (Option<String>, Option<String>) {
    let names: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
    let n = names.len();
    (
        n.checked_sub(2).map(|i| names[i].clone()),
        names.last().cloned(),
    )
}

/// The named variants that are not a dashboard session: a literal ending in
/// one of these builds some other kind.
const NOT_SESSION: [&str; 6] = [
    "None",
    "LocalTransport",
    "StaticBearer",
    "ApiKey",
    "KeyServerToken",
    "OidcBearer",
];

/// The shape of a `credential_kind` value: a path's last name, a field's
/// name, a call's callee and first argument, a method and its receiver.
fn shape(expr: &syn::Expr) -> String {
    match expr {
        syn::Expr::Path(p) => format!("path:{}", last_two(&p.path).1.unwrap_or_default()),
        syn::Expr::Field(f) => match &f.member {
            syn::Member::Named(name) => format!("field:{name}"),
            syn::Member::Unnamed(i) => format!("field:{}", i.index),
        },
        syn::Expr::Call(c) => {
            let callee = match c.func.as_ref() {
                syn::Expr::Path(p) => last_two(&p.path).1.unwrap_or_default(),
                _ => "?".to_owned(),
            };
            let arg = c.args.first().map(shape).unwrap_or_default();
            format!("call:{callee}({arg})")
        }
        syn::Expr::MethodCall(m) => format!("method:{}({})", m.method, shape(&m.receiver)),
        syn::Expr::Paren(p) => shape(&p.expr),
        _ => "other".to_owned(),
    }
}

#[derive(Default)]
struct Session {
    /// (file, fn, value shape) of every struct literal that sets
    /// `credential_kind` to anything but a named non-session variant.
    kinds: Vec<(String, String, String)>,
    /// (file, fn) of each production call to `dashboard_client`.
    callers: Vec<(String, String)>,
}

impl Sink for Session {
    fn expr(&mut self, at: &Place, expr: &syn::Expr) {
        let func = at.func.clone().unwrap_or_else(|| "<module>".to_owned());
        match expr {
            syn::Expr::Struct(literal) => {
                for field in &literal.fields {
                    let named_kind = matches!(&field.member,
                        syn::Member::Named(name) if name == "credential_kind");
                    let value = shape(&field.expr);
                    // Fail closed: only a value that visibly ends in a named
                    // non-session variant is left out.
                    let other_kind = NOT_SESSION.iter().any(|v| value == format!("path:{v}"));
                    if named_kind && !other_kind {
                        self.kinds.push((at.file.clone(), func.clone(), value));
                    }
                }
            }
            syn::Expr::Call(call) => {
                if let syn::Expr::Path(callee) = call.func.as_ref()
                    && last_two(&callee.path).1.as_deref() == Some("dashboard_client")
                {
                    self.callers.push((at.file.clone(), func));
                }
            }
            _ => {}
        }
    }
}

/// Every production struct literal that sets `credential_kind` to anything
/// but a named non-session variant: (file, fn, value shape, why it is not a
/// second dashboard-session builder). The `dashboard_client` row IS the
/// builder; every other row copies a kind made elsewhere.
const KINDS: &[(&str, &str, &str, &str)] = &[
    (
        "src/events/rpc/subscribe.rs",
        "subscribe",
        "call:Some(field:kind)",
        "copies the caller's credential kind into the stored subscription",
    ),
    (
        "src/events/rpc_held.rs",
        "refresh_held",
        "call:Some(field:kind)",
        "copies the caller's credential kind into the refreshed subscription",
    ),
    (
        "src/events/worker.rs",
        "attempt",
        "method:unwrap_or(field:credential_kind)",
        "copies the stored subscription's kind, None when absent",
    ),
    (
        "src/gateway/auth_clients.rs",
        "dashboard_client",
        "path:DashboardSession",
        "THE one dashboard-session builder",
    ),
    (
        "src/gateway/meta_mcp/caller_context.rs",
        "with_retry",
        "field:credential_kind",
        "copies the caller context's own kind",
    ),
    (
        "src/gateway/meta_mcp/invoke/audit_record.rs",
        "audit_invocation",
        "field:credential_kind",
        "copies the caller context's kind into the record",
    ),
    (
        "src/gateway/router/handlers/dispatch_tools_call/route_stage.rs",
        "caller_context",
        "call:of(method:as_ref(path:client))",
        "derives the kind from the request's client",
    ),
    (
        "src/gateway/router/handlers/tasks.rs",
        "frame",
        "field:kind",
        "copies the delivery credential's kind",
    ),
    (
        "src/gateway/router/handlers/tasks.rs",
        "policy_context",
        "call:of(field:client)",
        "derives the kind from the request's client",
    ),
    (
        "src/gateway/task_service/execution/context.rs",
        "dispatch_context_retrying",
        "field:credential_kind",
        "copies the owned context's kind into the worker's caller",
    ),
    (
        "src/gateway/task_service/execution/context.rs",
        "new",
        "path:credential_kind",
        "stores the kind its caller passed in",
    ),
    (
        "src/security/audit.rs",
        "from_parts",
        "call:Some(path:credential_kind)",
        "stores the kind its caller passed in",
    ),
    (
        "src/security/audit.rs",
        "from_persisted",
        "field:credential_kind",
        "reads the kind back from a persisted record",
    ),
];

/// The production calls to `dashboard_client`: the session paths.
const CALLERS: [(&str, &str); 3] = [
    ("src/gateway/auth.rs", "auth_middleware"),
    ("src/gateway/auth.rs", "dashboard_session_who"),
    ("src/gateway/auth_live.rs", "current_caller"),
];

/// W3u (the session source pin), failing closed: every production struct
/// literal that sets `credential_kind` to anything other than a named
/// non-session variant is listed, by file, function and value shape, with the
/// one builder among them; a new one (a second builder, a renamed import, a
/// kind passed through a const or a variable) fails until it is reviewed and
/// listed. And the session paths that call `dashboard_client` are exactly the
/// cookie attach, the session `who` and the live re-check.
#[test]
fn w3u_every_session_path_takes_the_one_session_client() {
    let mut session = Session::default();
    walk(crate_root(), &ROOTS, &mut session).expect("the walk reads every module");
    session.kinds.sort();
    let want: Vec<(String, String, String)> = KINDS
        .iter()
        .map(|(f, func, s, _)| ((*f).to_owned(), (*func).to_owned(), (*s).to_owned()))
        .collect();
    assert_eq!(
        session.kinds, want,
        "a credential_kind literal that is not a named non-session variant changed: review it"
    );
    session.callers.sort();
    let want: Vec<(String, String)> = CALLERS
        .iter()
        .map(|(f, func)| ((*f).to_owned(), (*func).to_owned()))
        .collect();
    assert_eq!(
        session.callers, want,
        "the production callers of dashboard_client() changed"
    );
}
