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
//! name. A builder is any struct literal whose `credential_kind` field is
//! `CredentialKind::DashboardSession`, whatever the struct is called; a call
//! is a path call whose last segment is `dashboard_client`. A builder reached
//! through an alias or a helper that takes the kind as an argument is missed,
//! as in the other pins.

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

#[derive(Default)]
struct Session {
    /// (file, fn) of each struct literal building a dashboard-session kind.
    builders: Vec<(String, String)>,
    /// The file of each production call to `dashboard_client`.
    callers: Vec<String>,
}

impl Sink for Session {
    fn expr(&mut self, at: &Place, expr: &syn::Expr) {
        let func = at.func.clone().unwrap_or_else(|| "<module>".to_owned());
        match expr {
            syn::Expr::Struct(literal) => {
                let sets_session_kind = literal.fields.iter().any(|field| {
                    matches!(&field.member, syn::Member::Named(name) if name == "credential_kind")
                        && matches!(&field.expr, syn::Expr::Path(value)
                            if last_two(&value.path)
                                == (Some("CredentialKind".to_owned()), Some("DashboardSession".to_owned())))
                });
                if sets_session_kind {
                    self.builders.push((at.file.clone(), func));
                }
            }
            syn::Expr::Call(call) => {
                if let syn::Expr::Path(callee) = call.func.as_ref()
                    && last_two(&callee.path).1.as_deref() == Some("dashboard_client")
                {
                    self.callers.push(at.file.clone());
                }
            }
            _ => {}
        }
    }
}

/// W3u (the session source pin): one production builder of a
/// dashboard-session client, `dashboard_client` itself; and the session
/// paths that call it are exactly the cookie attach and the session `who`
/// (`gateway/auth.rs`) and the live re-check (`gateway/auth_live.rs`). A second
/// builder, or a session path that stops naming it, fails here.
#[test]
fn w3u_every_session_path_takes_the_one_session_client() {
    let mut session = Session::default();
    walk(crate_root(), &ROOTS, &mut session).expect("the walk reads every module");
    session.builders.sort();
    assert_eq!(
        session.builders,
        [(
            "src/gateway/auth_clients.rs".to_owned(),
            "dashboard_client".to_owned()
        )],
        "a dashboard-session client is built outside dashboard_client()"
    );
    session.callers.sort();
    assert_eq!(
        session.callers,
        [
            "src/gateway/auth.rs",
            "src/gateway/auth.rs",
            "src/gateway/auth_live.rs"
        ],
        "the production callers of dashboard_client() changed"
    );
}
