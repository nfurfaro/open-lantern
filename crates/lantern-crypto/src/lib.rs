//! Minimal civic cryptographic core for Open Lantern (`D10`).
//!
//! Provides strictly:
//! - Ed25519 signing identity keys (`MaskKeypair`, `MaskPublicKey`, `MaskId`)
//! - Domain-separated BLAKE3 KDF (`derive_key`)
//! - Strict domain-separated Ed25519 signatures (`sign_domain_v2` / `verify_domain_v2`)
//! - Nonce-misuse-resistant `BLAKE3-SIV-ChaCha20` AEAD (`seal_siv_v2_in_place` / `open_siv_v2_in_place`)

#![forbid(unsafe_code)]

pub mod identity;
pub mod kdf;
pub mod v2;

use thiserror::Error;

/// Length of an AEAD authentication tag in bytes (128-bit SIV tag).
pub const AEAD_TAG_LEN: usize = 16;

/// Errors returned by `lantern-crypto` operations.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("signature verification failed")]
    InvalidSignature,
    #[error("AEAD decryption or authentication failed")]
    AeadFailure,
    #[error("invalid public key encoding")]
    InvalidPublicKey,
    #[error("invalid ciphertext encoding")]
    InvalidCiphertext,
}

pub use identity::{MaskId, MaskKeypair, MaskPublicKey};
pub use kdf::derive_key;
pub use v2::{
    DOMAIN_V1_LANTERN_PQ_BURN, DOMAIN_V1_PQ_CHANNEL_MAC_KEY, DOMAIN_V1_PQ_CHANNEL_MAC_MSG,
    compute_pq_channel_tag16, derive_pq_burn_commit, derive_pq_channel_mac_key,
    open_siv_v2_in_place, seal_siv_v2_in_place, sign_domain_v2, verify_domain_v2,
    verify_pq_burn_preimage, verify_pq_channel_tag16,
};
