// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The second (ML-DSA-65) signature on the NDJSON export: what is signed, one
//! row per refusal, the size cap, and a signing failure.

use axum::http::StatusCode;
use serde_json::{Map, Value, json};

use super::tests::{all, log};
use super::{CAPS, Caps, MANIFEST_RESERVE, Truncated, manifest_reserve, ndjson, ndjson_size};
use crate::gateway::ui::activity::access::Access;
use crate::gateway::ui::activity::{ExportQuery, Logs, export_response};
use crate::trust::export_verify::verify_export;
use crate::trust::provenance_public::test_support::{
    ED_SEED, ML_DSA_SIGNING_FAILS, ML_SEED, SUITE, dual_signer, ed_sign, entry, flipped, ml_sign,
    resolve,
};
use crate::trust::provenance_public::{ACTIVITY_EXPORT_DOMAIN, ProvenancePublicSigner, TrustSet};

const ML_DOMAIN: &[u8] = b"mcp-gateway-activity-export-ml-dsa-65-v1\0";
const ML_RECEIPT_DOMAIN: &[u8] = b"mcp-gateway-provenance-ml-dsa-65-v1\0";
const ED: &str = "public_signature";
const ML: &str = "public_signature_ml_dsa_65";
const NEW: &str = "export-new";
const OLD: &str = "export-old";

fn logs(dir: &tempfile::TempDir, calls: usize) -> Logs {
    Logs {
        invocation: log(dir, calls),
        governance: None,
        secret: None,
    }
}

/// The export as the route answers it.
async fn exported(logs: &Logs, signer: &ProvenancePublicSigner) -> (StatusCode, Vec<u8>) {
    let query = ExportQuery::default();
    let response = export_response(logs, &Access::All, &query, Some(signer));
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, body.to_vec())
}

fn trust(entries: &[Value]) -> TrustSet {
    TrustSet::from_json(&json!({"keys": entries}).to_string()).expect("the trust file loads")
}

fn split(export: &[u8]) -> (String, Map<String, Value>) {
    let text = std::str::from_utf8(export).unwrap();
    let (rows, manifest) = text.trim_end().rsplit_once('\n').unwrap();
    (format!("{rows}\n"), serde_json::from_str(manifest).unwrap())
}

fn verdict(rows: &str, manifest: &Map<String, Value>, trust: &TrustSet) -> String {
    let file = format!("{rows}{}\n", Value::Object(manifest.clone()));
    match verify_export(file.as_bytes(), trust) {
        Ok(report) => format!("{report:?}"),
        Err(refusal) => format!("{refusal:?}"),
    }
}

fn canonical(manifest: &Map<String, Value>) -> Vec<u8> {
    serde_json_canonicalizer::to_vec(&Value::Object(manifest.clone())).unwrap()
}

/// `manifest` with `ml` as its second signature and a fresh, right first one.
fn with_ml(manifest: &Map<String, Value>, ml: Option<Value>) -> Map<String, Value> {
    let mut out = manifest.clone();
    out.remove(ED);
    out.remove(ML);
    if let Some(ml) = ml {
        out.insert(ML.into(), ml);
    }
    let sig = ed_sign(ACTIVITY_EXPORT_DOMAIN, &canonical(&out));
    out.insert(ED.into(), sig.into());
    out
}

fn unsigned(manifest: &Map<String, Value>) -> Map<String, Value> {
    let mut out = manifest.clone();
    out.remove(ED);
    out.remove(ML);
    out
}

/// The export rule of a verifier that knows Ed25519 only, kept as it was: one
/// member is taken out, everything left is what was signed.
fn verifier_before_ml_dsa(manifest: &Map<String, Value>) -> bool {
    let mut rest = manifest.clone();
    let sig = rest.remove(ED).unwrap();
    ed_sign(ACTIVITY_EXPORT_DOMAIN, &canonical(&rest)) == sig.as_str().unwrap()
}

#[tokio::test]
async fn both_signatures_verify_and_a_verifier_before_ml_dsa_still_accepts() {
    let dir = crate::test_dir_keep::kept_tempdir();
    let (status, file) = exported(&logs(&dir, 2), &dual_signer(NEW)).await;
    assert_eq!(status, StatusCode::OK);
    let (rows, manifest) = split(&file);
    assert_eq!(manifest["suite"], SUITE);
    assert!(verifier_before_ml_dsa(&manifest));
    let both = trust(&[entry(OLD, None), entry(NEW, Some(&ML_SEED))]);
    let accepted = verdict(&rows, &manifest, &both);
    assert!(
        accepted.contains("rows: 2") && accepted.contains(SUITE),
        "{accepted}"
    );

    let old = resolve(&ED_SEED, OLD).unwrap().unwrap();
    let (_, file) = exported(&logs(&dir, 0), &old).await;
    let (rows, manifest) = split(&file);
    assert!(manifest.get("suite").is_none() && manifest.get(ML).is_none());
    let accepted = verdict(&rows, &manifest, &both);
    assert!(
        accepted.contains("rows: ") && !accepted.contains(SUITE),
        "{accepted}"
    );
}

#[tokio::test]
async fn each_signature_missing_wrong_short_or_foreign_is_refused_by_name() {
    let dir = crate::test_dir_keep::kept_tempdir();
    let (_, file) = exported(&logs(&dir, 2), &dual_signer(NEW)).await;
    let (rows, manifest) = split(&file);
    let dual = trust(&[entry(NEW, Some(&ML_SEED))]);
    let ml = manifest[ML].as_str().unwrap();
    let message = canonical(&unsigned(&manifest));

    assert_eq!(
        verdict(&rows, &with_ml(&manifest, None), &dual),
        "MissingMlDsa65"
    );
    for bad in [
        flipped(&manifest[ML]),
        ml[..ml.len() - 4].into(),
        format!("{ml}=").into(),
        Value::Null,
        ml_sign(&ML_SEED, ML_DOMAIN, b"another export").into(),
        ml_sign(&[0x11; 32], ML_DOMAIN, &message).into(),
        ml_sign(&ML_SEED, ML_RECEIPT_DOMAIN, &message).into(),
    ] {
        let edited = with_ml(&manifest, Some(bad));
        assert_eq!(verdict(&rows, &edited, &dual), "BadMlDsa65Signature");
    }
    // The first signature covers the second: swapped after signing, it is the first that fails.
    let mut swapped = manifest.clone();
    swapped.insert(ML.into(), flipped(&manifest[ML]));
    assert_eq!(verdict(&rows, &swapped, &dual), "BadSignature");
    let mut wrong = manifest.clone();
    wrong.insert(ED.into(), flipped(&manifest[ED]));
    assert_eq!(verdict(&rows, &wrong, &dual), "BadSignature");
    wrong.remove(ED);
    assert_eq!(verdict(&rows, &wrong, &dual), "BadSignature");
}

#[tokio::test]
async fn a_suite_that_does_not_fit_the_entry_and_a_rewrite_are_refused() {
    let dir = crate::test_dir_keep::kept_tempdir();
    let (_, file) = exported(&logs(&dir, 2), &dual_signer(NEW)).await;
    let (rows, manifest) = split(&file);
    let dual = trust(&[entry(NEW, Some(&ML_SEED))]);
    let ed_only = trust(&[entry(NEW, None)]);
    for suite in [Some("ed25519+ml-dsa-65"), Some("Ed25519+ML-DSA-65 "), None] {
        let mut edited = unsigned(&manifest);
        match suite {
            Some(s) => edited.insert("suite".into(), s.into()),
            None => edited.remove("suite"),
        };
        let ml = ml_sign(&ML_SEED, ML_DOMAIN, &canonical(&edited));
        let edited = with_ml(&edited, Some(ml.into()));
        assert_eq!(verdict(&rows, &edited, &dual), "SuiteMismatch", "{suite:?}");
        assert_eq!(
            verdict(&rows, &edited, &ed_only),
            "SuiteMismatch",
            "{suite:?}"
        );
    }
    assert_eq!(verdict(&rows, &manifest, &ed_only), "SuiteMismatch");

    // Made to look like an old export; the old entry holds the same Ed25519 key.
    let mut old = manifest.clone();
    old.insert("kid".into(), OLD.into());
    old.remove("suite");
    old.remove(ML);
    assert_eq!(
        verdict(&rows, &old, &trust(&[entry(OLD, None)])),
        "BadSignature"
    );
}

/// An export cut by the byte cap stays within it, manifest included, with
/// both signatures; with one signature the room kept is what it was.
#[test]
fn a_full_export_with_both_signatures_stays_within_the_byte_cap() {
    let dir = crate::test_dir_keep::kept_tempdir();
    let path = log(&dir, 60);
    let dual = dual_signer(NEW);
    let old = resolve(&ED_SEED, OLD).unwrap().unwrap();
    assert_eq!(CAPS.bytes, 64 << 20);
    assert_eq!(MANIFEST_RESERVE, 4096);
    assert_eq!(manifest_reserve(Some(&old)), MANIFEST_RESERVE);
    let cap = 20_000;
    let caps = Caps {
        bytes: cap - manifest_reserve(Some(&dual)),
        ..CAPS
    };
    let collected = all(&path, caps, ndjson_size);
    assert!(matches!(collected.truncated, Truncated::Bytes));
    let file = ndjson(&collected, json!({}), &dual).unwrap();
    assert!(file.len() <= cap, "{} bytes", file.len());
    let (rows, _) = split(&file);
    let manifest = file.len() - rows.len();
    assert!(
        manifest > MANIFEST_RESERVE,
        "the old room is too small: {manifest}"
    );
    assert!(manifest <= manifest_reserve(Some(&dual)), "{manifest}");
}

#[tokio::test]
async fn a_failed_second_signature_is_an_error_and_no_file() {
    let dir = crate::test_dir_keep::kept_tempdir();
    let signer = dual_signer(NEW);
    ML_DSA_SIGNING_FAILS.set(true);
    let (status, body) = exported(&logs(&dir, 2), &signer).await;
    ML_DSA_SIGNING_FAILS.set(false);
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    let body = String::from_utf8(body).unwrap();
    assert!(body.contains("could not be signed"), "{body}");
    assert!(!body.contains("manifest"), "{body}");
}
