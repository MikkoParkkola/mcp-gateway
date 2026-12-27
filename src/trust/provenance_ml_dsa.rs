// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! ML-DSA-65 (FIPS 204), the optional second signature beside Ed25519.
//!
//! The library signs in the hedged mode, so two signatures over the same
//! message differ. If the system's random source fails, the library ends the
//! process; [`SigningFailed`] covers every failure it returns.

use aws_lc_rs::signature::{
    KeyPair as _, ML_DSA_65, ML_DSA_65_SIGNING, ParsedPublicKey, PqdsaKeyPair, UnparsedPublicKey,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;

use super::VerifyRefusal;

/// The suite a document names inside its signed bytes when it carries both.
pub(crate) const SUITE_BOTH: &str = "Ed25519+ML-DSA-65";
/// How a verdict names a document signed with Ed25519 alone.
pub(crate) const SUITE_ED25519: &str = "Ed25519";

/// Domain tag of a receipt's second signature.
pub(super) const RECEIPT_DOMAIN: &[u8] = b"mcp-gateway-provenance-ml-dsa-65-v1\0";
/// Domain tag of an Activity export's second signature.
pub(crate) const EXPORT_DOMAIN: &[u8] = b"mcp-gateway-activity-export-ml-dsa-65-v1\0";

const PUBLIC_KEY_BYTES: usize = 1952;
const SIGNATURE_BYTES: usize = 3309;

/// What a verdict's text line adds after the key id: nothing for Ed25519
/// alone, so that line stays as scripts know it.
pub(crate) fn text_suffix(suite: &str) -> &'static str {
    if suite == SUITE_BOTH {
        " suite=Ed25519+ML-DSA-65"
    } else {
        ""
    }
}

/// The library could not make the second signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SigningFailed;

pub(super) struct MlDsaSigner(PqdsaKeyPair);

impl MlDsaSigner {
    pub(super) fn from_seed(seed: &[u8]) -> Option<Self> {
        PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed)
            .ok()
            .map(Self)
    }

    pub(super) fn public_key(&self) -> &[u8] {
        self.0.public_key().as_ref()
    }

    /// The signature over `domain || message`, as URL-safe-no-pad base64.
    pub(super) fn sign(&self, domain: &[u8], message: &[u8]) -> Result<String, SigningFailed> {
        #[cfg(test)]
        if super::test_support::ML_DSA_SIGNING_FAILS.get() {
            return Err(SigningFailed);
        }
        let mut sig = vec![0; SIGNATURE_BYTES];
        match self.0.sign(&[domain, message].concat(), &mut sig) {
            Ok(SIGNATURE_BYTES) => Ok(URL_SAFE_NO_PAD.encode(sig)),
            _ => Err(SigningFailed),
        }
    }
}

/// How a raw ML-DSA-65 public key is compared by hand: the thumbprint's
/// encoding, over the key's own bytes.
pub(super) fn fingerprint(public_key: &[u8]) -> String {
    use sha2::Digest as _;
    URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(public_key))
}

/// The trust entry's `ml_dsa_65` member to its raw key, or `None` when it is
/// anything but the unpadded base64url of one valid key.
pub(super) fn parse_public_key(member: &Value) -> Option<Vec<u8>> {
    let key = URL_SAFE_NO_PAD.decode(member.as_str()?).ok()?;
    // The library also takes other encodings, so the raw length comes first.
    let valid = key.len() == PUBLIC_KEY_BYTES && ParsedPublicKey::new(&ML_DSA_65, &key).is_ok();
    valid.then_some(key)
}

/// Check what stands beside an Ed25519 signature that already verified, and
/// return the suite. The trust entry decides whether a second signature is
/// due: `key` is its ML-DSA-65 key, `suite` and `sig` are the document's.
pub(super) fn check_second(
    key: Option<&[u8]>,
    suite: Option<&Value>,
    sig: Option<&Value>,
    domain: &[u8],
    message: &[u8],
) -> Result<&'static str, VerifyRefusal> {
    let Some(key) = key else {
        return if suite.is_none() && sig.is_none() {
            Ok(SUITE_ED25519)
        } else {
            Err(VerifyRefusal::SuiteMismatch)
        };
    };
    if suite.and_then(Value::as_str) != Some(SUITE_BOTH) {
        return Err(VerifyRefusal::SuiteMismatch);
    }
    let sig = sig
        .ok_or(VerifyRefusal::MissingMlDsa65)?
        .as_str()
        .and_then(|text| URL_SAFE_NO_PAD.decode(text).ok())
        .filter(|sig| sig.len() == SIGNATURE_BYTES)
        .ok_or(VerifyRefusal::BadMlDsa65Signature)?;
    UnparsedPublicKey::new(&ML_DSA_65, key)
        .verify(&[domain, message].concat(), &sig)
        .map_err(|_| VerifyRefusal::BadMlDsa65Signature)?;
    Ok(SUITE_BOTH)
}
