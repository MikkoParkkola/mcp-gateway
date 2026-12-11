// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What `GET /ui/api/status` answers a correct, a wrong and no bearer, with
//! and without a client certificate, on a gateway with the status route public
//! and on one without: the facts `auth status` reads its verdict from.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, header};
use serde_json::Value;

use super::{BEARER, Gateway, create_router, fixture, send};
use crate::gateway::routes;
use crate::mtls::CertIdentity;

/// The identity a verified client certificate with a common name carries, as
/// the TLS listener inserts it beside the request.
fn client_certificate() -> CertIdentity {
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("params");
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "p0-client");
    #[allow(
        clippy::disallowed_methods,
        reason = "test code: a throwaway key, never shipped"
    )]
    let key = rcgen::KeyPair::generate().expect("key");
    let der = params.self_signed(&key).expect("certificate").der().clone();
    CertIdentity::from_der(der.as_ref())
        .expect("parses")
        .expect("names a subject")
}

/// One answer: the status code and, when the body has an `auth` object, its
/// `[admin, enabled, signed_in]`.
type Answer = (u16, Option<[bool; 3]>);

const SIGNED_IN_ADMIN: Option<[bool; 3]> = Some([true, true, true]);
const NOT_SIGNED_IN: Option<[bool; 3]> = Some([false, true, false]);

/// The gateway evaluates a presented bearer on both configs (a wrong key is
/// 401 even on the public status route), a client certificate never signs a
/// caller in, and `signed_in: false` with auth on comes only with no bearer.
#[tokio::test]
async fn status_route_answers_by_bearer_never_by_certificate() {
    let mut got: Vec<(String, Answer)> = Vec::new();
    for (name, gateway) in [
        ("on", Gateway::On),
        ("public-status", Gateway::OnPublicStatus),
    ] {
        let fx = fixture(gateway, false).await;
        let router = create_router(Arc::clone(&fx.state));
        for cert in [false, true] {
            for (label, bearer) in [
                ("correct", Some(BEARER)),
                ("wrong", Some("p0-wrong-bearer")),
                ("none", None),
            ] {
                let mut builder = Request::builder()
                    .method("GET")
                    .uri(routes::UI_STATUS)
                    .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 52_345))));
                if let Some(bearer) = bearer {
                    builder = builder.header(header::AUTHORIZATION, format!("Bearer {bearer}"));
                }
                if cert {
                    builder = builder.extension(client_certificate());
                }
                let (status, body) =
                    send(&router, builder.body(Body::empty()).expect("builds")).await;
                let auth = serde_json::from_slice::<Value>(&body)
                    .ok()
                    .and_then(|value| {
                        let auth = &value["auth"];
                        Some([
                            auth["admin"].as_bool()?,
                            auth["enabled"].as_bool()?,
                            auth["signed_in"].as_bool()?,
                        ])
                    });
                let with = if cert { " +cert" } else { "" };
                got.push((format!("{name} {label}{with}"), (status.as_u16(), auth)));
            }
        }
    }
    let want: Vec<(String, Answer)> = [
        ("on correct", (200, SIGNED_IN_ADMIN)),
        ("on wrong", (401, None)),
        ("on none", (401, None)),
        ("on correct +cert", (200, SIGNED_IN_ADMIN)),
        ("on wrong +cert", (401, None)),
        ("on none +cert", (401, None)),
        ("public-status correct", (200, SIGNED_IN_ADMIN)),
        ("public-status wrong", (401, None)),
        ("public-status none", (200, NOT_SIGNED_IN)),
        ("public-status correct +cert", (200, SIGNED_IN_ADMIN)),
        ("public-status wrong +cert", (401, None)),
        ("public-status none +cert", (200, NOT_SIGNED_IN)),
    ]
    .into_iter()
    .map(|(case, answer)| (case.to_owned(), answer))
    .collect();
    assert_eq!(got, want);
}
