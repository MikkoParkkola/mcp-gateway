// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Two-signature test helpers. They sign with the libraries directly, so a
//! row checks the gateway against the format, not against its own signer.
//! Every seed is one repeated byte: visibly no real key.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};

use super::{
    PROVENANCE_KEY_ID_ENV, PROVENANCE_SEED_ENV, ProvenancePublicSigner, resolve_public_signer,
};

pub(crate) const ED_SEED: [u8; 32] = [7; 32];
/// The seed of the published signing vector in `tests/fixtures/ml_dsa_65`.
pub(crate) const ML_SEED: [u8; 32] = [0x2a; 32];
pub(crate) const SUITE: &str = "Ed25519+ML-DSA-65";

thread_local! {
    /// While true, ML-DSA-65 signing on this thread reports a failure.
    pub(crate) static ML_DSA_SIGNING_FAILS: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

/// The signer the gateway builds at start from `seed`, through an env file.
pub(crate) fn resolve(seed: &[u8], kid: &str) -> crate::Result<Option<ProvenancePublicSigner>> {
    let dir = tempfile::tempdir().expect("temporary dir");
    let path = dir.path().join("prov.env");
    let text = format!(
        "{PROVENANCE_SEED_ENV}={}\n{PROVENANCE_KEY_ID_ENV}={kid}\n",
        STANDARD.encode(seed)
    );
    crate::gateway::test_helpers::write_owner_only(&path, text.as_bytes())
        .expect("file is owner-only");
    let env = crate::config::EnvOverlay::from_paths(&[path]);
    resolve_public_signer(&env, "gateway")
}

/// A signer with both keys, from the 64-byte seed.
pub(crate) fn dual_signer(kid: &str) -> ProvenancePublicSigner {
    resolve(&[ED_SEED, ML_SEED].concat(), kid)
        .expect("a 64-byte seed is accepted")
        .expect("a set seed yields a signer")
}

pub(crate) fn ed_sign(domain: &[u8], message: &[u8]) -> String {
    let key = ring::signature::Ed25519KeyPair::from_seed_unchecked(&ED_SEED).expect("seed");
    URL_SAFE_NO_PAD.encode(key.sign(&[domain, message].concat()).as_ref())
}

pub(crate) fn ml_sign(seed: &[u8; 32], domain: &[u8], message: &[u8]) -> String {
    use aws_lc_rs::signature::{ML_DSA_65_SIGNING, PqdsaKeyPair};
    let key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed).expect("seed");
    let mut sig = vec![0; ML_DSA_65_SIGNING.signature_len()];
    let written = key
        .sign(&[domain, message].concat(), &mut sig)
        .expect("signs");
    assert_eq!(written, 3309);
    URL_SAFE_NO_PAD.encode(sig)
}

/// The raw ML-DSA-65 public key of `seed`, from the library.
pub(crate) fn ml_public(seed: &[u8; 32]) -> Vec<u8> {
    use aws_lc_rs::signature::{KeyPair as _, ML_DSA_65_SIGNING, PqdsaKeyPair};
    let key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed).expect("seed");
    key.public_key().as_ref().to_vec()
}

/// A trust entry for `ED_SEED`, with the ML-DSA-65 key of `ml_seed` if given.
pub(crate) fn entry(kid: &str, ml_seed: Option<&[u8; 32]>) -> serde_json::Value {
    use ring::signature::KeyPair as _;
    let ed = ring::signature::Ed25519KeyPair::from_seed_unchecked(&ED_SEED).expect("seed");
    let mut jwk = serde_json::json!({
        "kty": "OKP", "crv": "Ed25519", "kid": kid,
        "x": URL_SAFE_NO_PAD.encode(ed.public_key().as_ref()),
    });
    if let Some(seed) = ml_seed {
        jwk["ml_dsa_65"] = URL_SAFE_NO_PAD.encode(ml_public(seed)).into();
    }
    jwk
}

/// `sig` with its first decoded byte changed.
pub(crate) fn flipped(sig: &serde_json::Value) -> serde_json::Value {
    let mut bytes = URL_SAFE_NO_PAD
        .decode(sig.as_str().expect("a signature"))
        .expect("base64url");
    bytes[0] ^= 1;
    URL_SAFE_NO_PAD.encode(bytes).into()
}
