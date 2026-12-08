//! Core cryptographic primitives for the Blackfeather trust & messaging protocol.
//!
//! Includes:
//! - Unified 32-byte Ed25519 ↔ X25519 Mask identity keys with KERI-style pre-rotation
//! - Domain-separated BLAKE3 KDFs, blinded 8-byte routing tags, PQ-PSK mixing, and WireGuard PSK derivation
//! - ChaCha20-Poly1305 and `BLAKE3-SIV-ChaCha20` (`v2`) AEAD framing helpers
//! - Cofactor-randomized, 256-bit uniform Curve25519 Elligator2 ephemeral keys
//! - GF(256) Shamir Secret Sharing and `84B` root-committed `GuardianShardV2`

#![forbid(unsafe_code)]

pub mod aead;
pub mod elligator2;
pub mod identity;
pub mod kdf;
pub mod shamir;
pub mod v2;

use thiserror::Error;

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
    #[error("low-order Diffie-Hellman shared secret rejected")]
    LowOrderPoint,
    #[error("unsupported cryptographic algorithm id 0x{0:02x}")]
    UnsupportedAlgorithm(u8),
    #[error("invalid Shamir parameters: {0}")]
    InvalidShamirParams(&'static str),
    #[error("invalid shard encoding or integrity check failed")]
    InvalidShard,
    #[error("interpolated Shamir secret failed root commitment check")]
    CorruptedOrMaliciousShard,
}

pub use aead::{AEAD_TAG_LEN, open_in_place, open_siv_in_place, seal_in_place, seal_siv_in_place};
pub use elligator2::{ElligatorKeypair, elligator2_decode};
pub use identity::{
    MaskId, MaskKeypair, MaskPublicKey, PqBurnCommitment, PqBurnSecret, PreRotationHash, RootSeed,
    SharedSecret,
};
pub use kdf::{
    combine_mutual_psks, derive_key, derive_signet_reply_tag, derive_tag8, derive_wireguard_pq_psk,
    kdf_chain_step, kdf_root_step,
};
pub use shamir::{GUARDIAN_SHARD_LEN, GuardianShard, ShamirShare, combine, split};
pub use v2::{
    ALG_ID_ED25519_X25519_BLAKE3, GUARDIAN_SHARD_V2_LEN, GUARDIAN_SHARD_V2_VERSION,
    GuardianShardV2, ShardSecretKindV2, derive_cold_steward_seed_v2, derive_key_id12_v2,
    derive_mask_id_v2, derive_mask_seed_v2, derive_persona_recovery_v2, derive_pq_burn_v2,
    derive_pre_rotation_v2, derive_shard_secret_commit_v2, is_guardian_shard_v2_hdr,
    open_siv_v2_in_place, seal_siv_v2_in_place, sign_domain_v2, validate_alg_id_v2,
    verify_domain_v2, verify_pq_burn_v2, verify_pre_rotation_v2,
};
