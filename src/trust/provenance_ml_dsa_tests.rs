// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The second (ML-DSA-65) signature on receipts: keys, trust entries, and one
//! row per refusal, each by its own reason.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use sha2::Digest as _;

use super::test_support::{
    ED_SEED, ML_DSA_SIGNING_FAILS, ML_SEED, SUITE, dual_signer, ed_sign, entry, flipped, ml_sign,
    resolve,
};
use super::*;
use crate::attestation::{BnautAttestationSigner, RESULT_PROVENANCE_DOMAIN_INFO};
use crate::trust::CacheOutcome;

const ED_DOMAIN: &[u8] = b"mcp-gateway-provenance-ed25519-v1\0";
const ML_DOMAIN: &[u8] = b"mcp-gateway-provenance-ml-dsa-65-v1\0";
const ML_EXPORT_DOMAIN: &[u8] = b"mcp-gateway-activity-export-ml-dsa-65-v1\0";
const NEW: &str = "prov-new";
const OLD: &str = "prov-old";

fn signed(tool: &str) -> SignedResultProvenance {
    let hmac = BnautAttestationSigner::new(b"hmac-test-key".to_vec(), "gateway")
        .derive_domain(RESULT_PROVENANCE_DOMAIN_INFO);
    RuntimeProvenanceReceipt::observed(
        "github",
        tool,
        "2026-07-13T10:15:30Z",
        CacheOutcome::Miss,
        true,
    )
    .sign(&hmac)
}

fn result() -> Value {
    json!({"content": [{"type": "text", "text": "ok"}]})
}

fn receipt(signer: &ProvenancePublicSigner, tool: &str) -> Value {
    provenance_value(&signed(tool), Some((signer, Some(&result()))))
}

fn trust(entries: &[Value]) -> TrustSet {
    TrustSet::from_json(&json!({"keys": entries}).to_string()).expect("the trust file loads")
}

fn payload_of(prov: &Value) -> Vec<u8> {
    URL_SAFE_NO_PAD
        .decode(prov["public_signature"]["payload"].as_str().unwrap())
        .unwrap()
}

/// The refusal's name, or the accepted suite and status.
fn verdict(prov: &Value, trust: &TrustSet) -> String {
    match verify_public(prov, trust, Some(&result())) {
        Ok(ok) => format!("{ok:?}"),
        Err(refusal) => format!("{refusal:?}"),
    }
}

/// A receipt whose payload members `edit` changed, signed by both test keys.
fn hand_signed(prov: &Value, edit: impl Fn(&mut Value)) -> Value {
    let mut payload: Value = serde_json::from_slice(&payload_of(prov)).unwrap();
    edit(&mut payload);
    let bytes = serde_json::to_vec(&payload).unwrap();
    let mut out = prov.clone();
    out["public_signature"] = json!({
        "payload": URL_SAFE_NO_PAD.encode(&bytes),
        "sig": ed_sign(ED_DOMAIN, &bytes),
        "sig_ml_dsa_65": ml_sign(&ML_SEED, ML_DOMAIN, &bytes),
    });
    out
}

/// The receipt rules of a verifier that knows Ed25519 only, kept as they were:
/// members read by name, unknown ones not looked at.
fn verifier_before_ml_dsa(prov: &Value, jwk: &Value) -> bool {
    let decode = |v: &Value| URL_SAFE_NO_PAD.decode(v.as_str().unwrap()).unwrap();
    let payload_bytes = decode(&prov["public_signature"]["payload"]);
    let payload: Value = serde_json::from_slice(&payload_bytes).unwrap();
    let message = [ED_DOMAIN, &payload_bytes].concat();
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, decode(&jwk["x"]))
        .verify(&message, &decode(&prov["public_signature"]["sig"]))
        .is_ok()
        && payload["kid"] == jwk["kid"]
        && payload["v"] == 1
        && payload["alg"] == "EdDSA"
        && payload["receipt"] == prov["receipt"]
}

/// Published key generation vectors (FIPS 204, ACVP `ML-DSA-65`): the seed and
/// the SHA-256 of the 1,952-byte public key.
#[test]
fn published_seeds_give_the_published_public_keys() {
    for (seed, digest) in [
        (
            "8ab6448bf58f897d528a8de9f8e59329ac929a9cde7edf3e27e01bc9ef128a67",
            "sMwdZGThUopHgQjUvpS-SspMeuadlZWx5rdScTRCAio",
        ),
        (
            "e67d4e94e36225f5e360dbe043099a96078174a054631bc673100d218a71c448",
            "JE5UBSsEcrfe4EnQmH91eOQJzGlioK-Kvllb2dJW_nU",
        ),
        (
            "6ebe80d1e750d3a0ba730686108d8f662c6b5050e5a7a01f3091cd33d6107d9e",
            "WbtYA0FhzlUYEZZoNf6Vt5KceYrk6ki21Dn2HjV3dak",
        ),
    ] {
        let both = [ED_SEED.to_vec(), hex::decode(seed).unwrap()].concat();
        let signer = resolve(&both, NEW)
            .expect("a 64-byte seed is accepted")
            .expect("a signer");
        let key = URL_SAFE_NO_PAD
            .decode(signer.public_jwk()["ml_dsa_65"].as_str().unwrap())
            .unwrap();
        assert_eq!(key.len(), 1952);
        assert_eq!(URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(key)), digest);
    }
}

/// Published signing vector (Wycheproof `mldsa_65_sign_seed_test`, case 1):
/// its signature verifies under the public key this gateway publishes.
#[test]
fn a_published_signature_verifies_under_the_published_key() {
    let sig: String = include_str!("../../tests/fixtures/ml_dsa_65/hello_world.sig")
        .split_whitespace()
        .collect();
    let sig = URL_SAFE_NO_PAD.decode(sig).unwrap();
    let key = URL_SAFE_NO_PAD
        .decode(dual_signer(NEW).public_jwk()["ml_dsa_65"].as_str().unwrap())
        .unwrap();
    let key = aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ML_DSA_65, key);
    assert!(key.verify(b"Hello world", &sig).is_ok());
    assert!(key.verify(b"Hello worle", &sig).is_err());
}

#[test]
fn a_seed_with_two_equal_halves_is_refused_with_the_way_out() {
    let error = resolve(&[0x5a; 64], NEW).expect_err("equal halves are refused");
    let text = error.to_string();
    assert!(text.contains("independent"), "says why: {text}");
    assert!(
        text.contains("openssl rand -base64 64"),
        "says how to make a new one: {text}"
    );
    super::tests::assert_value_free(&error, &[0x5a; 64]);
    super::tests::assert_value_free(&error, &[0x5a; 32]);
}

#[test]
fn both_signatures_verify_and_a_verifier_before_ml_dsa_still_accepts() {
    let prov = receipt(&dual_signer(NEW), "search_issues");
    let new = entry(NEW, Some(&ML_SEED));
    let payload: Value = serde_json::from_slice(&payload_of(&prov)).unwrap();
    assert_eq!(payload["suite"], SUITE);
    assert_eq!(payload["kid"], NEW);
    let accepted = verdict(&prov, &trust(std::slice::from_ref(&new)));
    assert!(accepted.contains("Bound"), "{accepted}");
    assert!(accepted.contains(SUITE), "{accepted}");
    assert!(verifier_before_ml_dsa(&prov, &new));
}

#[test]
fn one_trust_file_holds_old_and_new_entries() {
    let old = resolve(&ED_SEED, OLD).unwrap().unwrap();
    let both = trust(&[entry(OLD, None), entry(NEW, Some(&ML_SEED))]);
    let before = receipt(&old, "search_issues");
    assert!(before["public_signature"].get("sig_ml_dsa_65").is_none());
    let before = verdict(&before, &both);
    assert!(
        before.contains("Bound") && !before.contains(SUITE),
        "{before}"
    );
    let after = verdict(&receipt(&dual_signer(NEW), "search_issues"), &both);
    assert!(after.contains("Bound") && after.contains(SUITE), "{after}");
}

#[test]
fn each_signature_missing_wrong_short_or_foreign_is_refused_by_name() {
    let signer = dual_signer(NEW);
    let prov = receipt(&signer, "search_issues");
    let other = receipt(&signer, "other_tool");
    let trust = trust(&[entry(NEW, Some(&ML_SEED))]);
    let with = |member: &str, value: Option<Value>| {
        let mut p = prov.clone();
        let sigs = p["public_signature"].as_object_mut().unwrap();
        match value {
            Some(v) => sigs.insert(member.to_owned(), v),
            None => sigs.remove(member),
        };
        verdict(&p, &trust)
    };
    let sigs = &prov["public_signature"];
    let short = |v: &Value| Value::from(&v.as_str().unwrap()[..v.as_str().unwrap().len() - 4]);
    let padded = |v: &Value| Value::from(format!("{}=", v.as_str().unwrap()));

    let ml = "sig_ml_dsa_65";
    let payload = payload_of(&prov);
    assert_eq!(with(ml, None), "MissingMlDsa65");
    for bad in [
        flipped(&sigs[ml]),
        short(&sigs[ml]),
        padded(&sigs[ml]),
        Value::Null,
        other["public_signature"][ml].clone(),
        ml_sign(&[0x11; 32], ML_DOMAIN, &payload).into(),
        ml_sign(&ML_SEED, ML_EXPORT_DOMAIN, &payload).into(),
        ml_sign(&ML_SEED, ED_DOMAIN, &payload).into(),
    ] {
        assert_eq!(with(ml, Some(bad)), "BadMlDsa65Signature");
    }
    // The second signature is right in each of these: it never stands in for the first.
    assert_eq!(with("sig", None), "BadEncoding");
    assert_eq!(with("sig", Some(short(&sigs["sig"]))), "BadEncoding");
    assert_eq!(with("sig", Some(flipped(&sigs["sig"]))), "BadSignature");
    let foreign = other["public_signature"]["sig"].clone();
    assert_eq!(with("sig", Some(foreign)), "BadSignature");
}

/// Renamed to an old key id with everything new removed, a receipt looks like
/// an old one. The old entry holds the same Ed25519 key, so only the signed
/// key id and suite can refuse it.
#[test]
fn a_receipt_rewritten_to_look_old_is_refused() {
    let prov = receipt(&dual_signer(NEW), "search_issues");
    let mut payload: Value = serde_json::from_slice(&payload_of(&prov)).unwrap();
    payload["kid"] = OLD.into();
    payload.as_object_mut().unwrap().remove("suite");
    let mut old = prov.clone();
    old["public_signature"] = json!({
        "payload": URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap()),
        "sig": prov["public_signature"]["sig"],
    });
    assert_eq!(verdict(&old, &trust(&[entry(OLD, None)])), "BadSignature");
}

#[test]
fn a_suite_that_does_not_fit_the_entry_is_refused() {
    let prov = receipt(&dual_signer(NEW), "search_issues");
    let dual = trust(&[entry(NEW, Some(&ML_SEED))]);
    let ed_only = trust(&[entry(NEW, None)]);
    for suite in [
        "ed25519+ml-dsa-65",
        "Ed25519+ML-DSA-65 ",
        "Ed25519",
        "ML-DSA-65",
        "",
    ] {
        let edited = hand_signed(&prov, |p| p["suite"] = suite.into());
        assert_eq!(verdict(&edited, &dual), "SuiteMismatch", "{suite:?}");
        assert_eq!(verdict(&edited, &ed_only), "SuiteMismatch", "{suite:?}");
    }
    let unnamed = hand_signed(&prov, |p| {
        p.as_object_mut().unwrap().remove("suite");
    });
    assert_eq!(verdict(&unnamed, &dual), "SuiteMismatch");
    // An entry cut down to Ed25519 never reads as "old and fine".
    assert_eq!(verdict(&prov, &ed_only), "SuiteMismatch");
    assert_eq!(verdict(&unnamed, &ed_only), "SuiteMismatch");
}

#[test]
fn a_bad_ml_dsa_65_member_refuses_the_whole_trust_file() {
    let good = entry(NEW, Some(&ML_SEED));
    let text = good["ml_dsa_65"].as_str().unwrap();
    let key = URL_SAFE_NO_PAD.decode(text).unwrap();
    let long = [key.as_slice(), &[0]].concat();
    for bad in [
        Value::Null,
        "".into(),
        7.into(),
        json!([text]),
        format!("{text}=").into(),
        "*".repeat(text.len()).into(),
        URL_SAFE_NO_PAD.encode(&key[..1951]).into(),
        URL_SAFE_NO_PAD.encode(long).into(),
    ] {
        let mut item = good.clone();
        item["ml_dsa_65"] = bad.clone();
        let refusal = TrustSet::from_json(&json!({"keys": [entry(OLD, None), item]}).to_string())
            .err()
            .map(|r| format!("{r:?}"));
        assert_eq!(refusal.as_deref(), Some("BadMlDsa65"), "{bad}");
    }
}

/// Without the second signature nothing is published, never half.
#[test]
fn a_failed_second_signature_leaves_the_receipt_unsigned() {
    let signer = dual_signer(NEW);
    ML_DSA_SIGNING_FAILS.set(true);
    let prov = receipt(&signer, "search_issues");
    ML_DSA_SIGNING_FAILS.set(false);
    assert!(prov.get("receipt").is_some(), "{prov}");
    assert!(prov.get("public_signature").is_none(), "{prov}");
    assert_eq!(
        verdict(&prov, &trust(&[entry(NEW, Some(&ML_SEED))])),
        "NoPublicSignature"
    );
}
