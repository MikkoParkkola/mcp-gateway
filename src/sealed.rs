// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Sealed values: AES-256-GCM in a versioned JSON envelope, for the files that
//! hold credentials. The caller keeps the key and names what the value is bound to.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::rand::{SecureRandom as _, SystemRandom};
use serde::{Deserialize, Serialize};

/// Why a value could not be sealed or opened. Carries no part of the value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SealedError {
    /// The sealing key or the size limit cannot be used.
    InvalidConfiguration,
    /// The system could not seal the value.
    Unavailable,
    /// The envelope is not one this key sealed for this purpose.
    NotAuthentic,
}

/// Versioned ciphertext envelope; no credential appears in outer JSON fields.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TokenEnvelope {
    pub(crate) schema_version: String,
    pub(crate) key_id: String,
    pub(crate) nonce: String,
    pub(crate) ciphertext: String,
}

/// Encrypt with a fresh nonce, bound to `aad`.
pub(crate) fn seal_bytes(
    schema: &str,
    key_id: &str,
    key: &[u8],
    aad: &[u8],
    mut plaintext: Vec<u8>,
) -> Result<TokenEnvelope, SealedError> {
    let key = UnboundKey::new(&AES_256_GCM, key).map_err(|_| SealedError::InvalidConfiguration)?;
    let key = LessSafeKey::new(key);
    let mut nonce = [0_u8; 12];
    #[allow(
        clippy::disallowed_methods,
        reason = "nonce: the AEAD nonce of one sealed value"
    )]
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| SealedError::Unavailable)?;
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(aad),
        &mut plaintext,
    )
    .map_err(|_| SealedError::Unavailable)?;
    Ok(TokenEnvelope {
        schema_version: schema.into(),
        key_id: key_id.into(),
        nonce: STANDARD.encode(nonce),
        ciphertext: STANDARD.encode(plaintext),
    })
}

/// Authenticate the envelope against `aad` and return at most `plaintext_limit` bytes.
pub(crate) fn open_bytes(
    schema: &str,
    key: &[u8],
    aad: &[u8],
    envelope: &TokenEnvelope,
    plaintext_limit: usize,
) -> Result<Vec<u8>, SealedError> {
    let ciphertext_limit = plaintext_limit
        .checked_add(16)
        .ok_or(SealedError::InvalidConfiguration)?;
    let encoded_limit = ciphertext_limit
        .checked_add(2)
        .and_then(|size| (size / 3).checked_mul(4))
        .ok_or(SealedError::InvalidConfiguration)?;
    if envelope.schema_version != schema
        || envelope.key_id.is_empty()
        || envelope.nonce.len() != 16
        || envelope.ciphertext.len() > encoded_limit
    {
        return Err(SealedError::NotAuthentic);
    }
    let nonce: [u8; 12] = STANDARD
        .decode(&envelope.nonce)
        .map_err(|_| SealedError::NotAuthentic)?
        .try_into()
        .map_err(|_| SealedError::NotAuthentic)?;
    let mut ciphertext = STANDARD
        .decode(&envelope.ciphertext)
        .map_err(|_| SealedError::NotAuthentic)?;
    if ciphertext.len() < 16 || ciphertext.len() > ciphertext_limit {
        return Err(SealedError::NotAuthentic);
    }
    let key = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, key).map_err(|_| SealedError::NotAuthentic)?,
    );
    let length = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad),
            &mut ciphertext,
        )
        .map_err(|_| SealedError::NotAuthentic)?
        .len();
    // Opened where it lay. A copy would leave this buffer readable in memory.
    ciphertext.truncate(length);
    Ok(ciphertext)
}
