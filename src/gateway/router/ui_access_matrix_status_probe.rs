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

#[tokio::test]
async fn p0_status_route_answers_by_bearer() {
    let mut table = String::new();
    for (name, gateway) in [
        ("on", Gateway::On),
        ("public-status", Gateway::OnPublicStatus),
    ] {
        let fx = fixture(gateway, false).await;
        let router = create_router(Arc::clone(&fx.state));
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
            let (status, body) = send(&router, builder.body(Body::empty()).expect("builds")).await;
            let auth = serde_json::from_slice::<Value>(&body)
                .ok()
                .map(|value| value["auth"].clone());
            let _ = writeln!(table, "{name} {label}: {status} auth={auth:?}");
        }
    }
    panic!("P0 discovery:\n{table}");
}
