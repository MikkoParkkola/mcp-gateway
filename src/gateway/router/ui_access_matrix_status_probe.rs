// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What `GET /ui/api/status` answers a correct, a wrong and no bearer, on a
//! gateway with the status route public and on one without: the facts
//! `auth status` reads its verdict from. A discovery run first (it panics with
//! the table); the table then becomes pinned rows.

use std::fmt::Write as _;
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

#[tokio::test]
async fn p0_status_route_answers_by_bearer() {
    let mut table = String::new();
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
                    .map(|value| value["auth"].clone());
                let with = if cert { " +cert" } else { "" };
                let _ = writeln!(table, "{name} {label}{with}: {status} auth={auth:?}");
            }
        }
    }
    panic!("P0 discovery:\n{table}");
}
