//! Blackfeather Protocol v2 cryptographic primitives and domain-separated helpers (`WIRE_SPEC_V2.md §1, §4.3`).
//!
//! Includes:
//! - Algorithm agility guard (`ALG_ID_ED25519_X25519_BLAKE3 = 0x01`; unknown IDs fail closed)
//! - `BLAKE3-SIV-ChaCha20` (`counter = 0`) nonce-misuse-resistant AEAD (`seal_siv_v2_in_place` / `open_siv_v2_in_place`)
//! - Strict domain-separated Ed25519 signatures (`sign_domain_v2` / `verify_domain_v2` via `verify_strict`)
//! - `32B` KERI pre-rotation commitments (`derive_pre_rotation_v2`) and `mask_pk`-bound `32B` PQ burns (`derive_pq_burn_v2`)
//! - `84B` Root-Committed Shamir `GuardianShardV2` (`BF-AUD-22`, `KAT-POS-04`, `KAT-NEG-07`)

use ed25519_dalek::{Signature, VerifyingKey};
use rand_core::{CryptoRng, RngCore};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::CryptoError;
use crate::aead::AEAD_TAG_LEN;
use crate::identity::{MaskId, MaskKeypair, MaskPublicKey};
use crate::kdf::derive_key;
use crate::shamir::{ShamirShare, combine, split};

/// Active v2.0 algorithm registry ID: Ed25519 / X25519 + BLAKE3-256 (`WIRE_SPEC_V2.md §1.1`).
pub const ALG_ID_ED25519_X25519_BLAKE3: u8 = 0x01;

/// Wire version bits (`bits[7..6] = 0b10`) in byte `0` of `GuardianShardV2` (`WIRE_SPEC_V2.md §4.3`).
pub const GUARDIAN_SHARD_V2_VERSION: u8 = 0b10;

/// Exact binary wire length of a v2 Root-Committed Shamir Guardian Shard (`84B`).
pub const GUARDIAN_SHARD_V2_LEN: usize = 84;

/// Return `true` if `hdr_byte` carries the `GuardianShardV2` version prefix (`bits[7..6] == 0b10`).
#[inline]
pub const fn is_guardian_shard_v2_hdr(hdr_byte: u8) -> bool {
    (hdr_byte >> 6) == GUARDIAN_SHARD_V2_VERSION
}

// Canonical v2 domain separation strings (`WIRE_SPEC_V2.md §1.3`)
pub const DOMAIN_V2_SIV_MAC: &str = "blackfeather-v2-siv-mac";
pub const DOMAIN_V2_SIV_ENC: &str = "blackfeather-v2-siv-enc";
pub const DOMAIN_V2_SIV_NONCE: &str = "blackfeather-v2-siv-nonce";
pub const DOMAIN_V2_PERSONA_RECOVERY: &str = "blackfeather-v2-persona-recovery";
pub const DOMAIN_V2_MASK_SEED: &str = "blackfeather-v2-mask-seed";
pub const DOMAIN_V2_COLD_STEWARD_SEED: &str = "blackfeather-v2-cold-steward-seed";
pub const DOMAIN_V2_MASK_ID: &str = "blackfeather-v2-mask-id";
pub const DOMAIN_V2_KEY_ID: &str = "blackfeather-v2-key-id";
pub const DOMAIN_V2_PRE_ROTATION: &str = "blackfeather-v2-pre-rotation";
pub const DOMAIN_V2_PQ_BURN: &str = "blackfeather-v2-pq-burn";
pub const DOMAIN_V2_SHARD_SECRET_COMMIT: &str = "blackfeather-v2-shard-secret-commit";
pub const DOMAIN_V2_SHARD_TAG: &str = "blackfeather-v2-shard-tag";

/// Validate that `alg_id` is an active v2.0 algorithm (`0x01`), failing closed otherwise.
#[inline]
pub fn validate_alg_id_v2(alg_id: u8) -> Result<(), CryptoError> {
    if alg_id == ALG_ID_ED25519_X25519_BLAKE3 {
        Ok(())
    } else {
        Err(CryptoError::UnsupportedAlgorithm(alg_id))
    }
}

// ============================================================================
// 1. BLAKE3-SIV-ChaCha20 v2 (`WIRE_SPEC_V2.md §1.2`)
// ============================================================================

/// Compute the 16-byte keyed BLAKE3 Synthetic IV per `WIRE_SPEC_V2.md §1.2`:
/// `BLAKE3_keyed(mac_key, LE32(len(nonce_12B)) || nonce_12B || LE32(len(aad)) || aad || plaintext)[0..16]`.
fn compute_siv_v2_tag(
    mac_key: &[u8; 32],
    nonce_12b: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<[u8; AEAD_TAG_LEN], CryptoError> {
    let aad_len = u32::try_from(aad.len()).map_err(|_| CryptoError::AeadFailure)?;
    let nonce_len = nonce_12b.len() as u32;

    let mut hasher = blake3::Hasher::new_keyed(mac_key);
    hasher.update(&nonce_len.to_le_bytes());
    hasher.update(nonce_12b);
    hasher.update(&aad_len.to_le_bytes());
    hasher.update(aad);
    hasher.update(plaintext);
    let digest = hasher.finalize();

    let mut siv = [0u8; AEAD_TAG_LEN];
    siv.copy_from_slice(&digest.as_bytes()[..AEAD_TAG_LEN]);
    Ok(siv)
}

#[inline]
fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(16);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(12);

    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(8);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(7);
}

/// Generate a single 64-byte RFC 8439 §2.3 ChaCha20 keystream block.
fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    const CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

    let mut initial = [0u32; 16];
    initial[0..4].copy_from_slice(&CONSTANTS);
    for i in 0..8 {
        let off = i * 4;
        initial[4 + i] = u32::from_le_bytes([key[off], key[off + 1], key[off + 2], key[off + 3]]);
    }
    initial[12] = counter;
    initial[13] = u32::from_le_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]);
    initial[14] = u32::from_le_bytes([nonce[4], nonce[5], nonce[6], nonce[7]]);
    initial[15] = u32::from_le_bytes([nonce[8], nonce[9], nonce[10], nonce[11]]);

    let mut working = initial;
    for _ in 0..10 {
        quarter_round(&mut working, 0, 4, 8, 12);
        quarter_round(&mut working, 1, 5, 9, 13);
        quarter_round(&mut working, 2, 6, 10, 14);
        quarter_round(&mut working, 3, 7, 11, 15);

        quarter_round(&mut working, 0, 5, 10, 15);
        quarter_round(&mut working, 1, 6, 11, 12);
        quarter_round(&mut working, 2, 7, 8, 13);
        quarter_round(&mut working, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for i in 0..16 {
        let word = working[i].wrapping_add(initial[i]).to_le_bytes();
        out[i * 4..(i + 1) * 4].copy_from_slice(&word);
    }
    working.zeroize();
    initial.zeroize();
    out
}

/// Apply RFC 8439 IETF ChaCha20 keystream starting at `initial_counter` in-place.
fn chacha20_xor_in_place(
    key: &[u8; 32],
    nonce: &[u8; 12],
    initial_counter: u32,
    buffer: &mut [u8],
) -> Result<(), CryptoError> {
    let blocks_needed = buffer.len().div_ceil(64);
    if blocks_needed > 0 {
        let last_offset = u32::try_from(blocks_needed - 1).map_err(|_| CryptoError::AeadFailure)?;
        initial_counter
            .checked_add(last_offset)
            .ok_or(CryptoError::AeadFailure)?;
    }

    for (block_idx, chunk) in buffer.chunks_mut(64).enumerate() {
        let ctr = initial_counter + (block_idx as u32);
        let mut keystream = chacha20_block(key, ctr, nonce);
        for (b, &k) in chunk.iter_mut().zip(keystream.iter()) {
            *b ^= k;
        }
        keystream.zeroize();
    }
    Ok(())
}

/// Nonce-misuse-resistant v2 `BLAKE3-SIV-ChaCha20` encryption (`WIRE_SPEC_V2.md §1.2`).
pub fn seal_siv_v2_in_place(
    msg_key: &[u8; 32],
    nonce_12b: &[u8; 12],
    aad: &[u8],
    buffer: &mut [u8],
) -> Result<[u8; AEAD_TAG_LEN], CryptoError> {
    let mut mac_key = derive_key(DOMAIN_V2_SIV_MAC, &[msg_key]);
    let mut enc_key = derive_key(DOMAIN_V2_SIV_ENC, &[msg_key]);

    let siv_res = compute_siv_v2_tag(&mac_key, nonce_12b, aad, buffer);
    mac_key.zeroize();
    let siv_16b = match siv_res {
        Ok(tag) => tag,
        Err(e) => {
            enc_key.zeroize();
            return Err(e);
        }
    };

    let mut stream_nonce_full = derive_key(DOMAIN_V2_SIV_NONCE, &[nonce_12b, &siv_16b]);
    let mut stream_nonce_12b = [0u8; 12];
    stream_nonce_12b.copy_from_slice(&stream_nonce_full[..12]);
    stream_nonce_full.zeroize();

    let res = chacha20_xor_in_place(&enc_key, &stream_nonce_12b, 0, buffer);
    enc_key.zeroize();
    stream_nonce_12b.zeroize();
    res?;

    Ok(siv_16b)
}

/// Authenticate and decrypt a v2 `BLAKE3-SIV-ChaCha20` ciphertext in-place (`WIRE_SPEC_V2.md §1.2`).
///
/// Verifies `siv_16b` in constant time and zeroizes `buffer` on authentication failure so
/// unauthenticated plaintext never escapes to callers.
pub fn open_siv_v2_in_place(
    msg_key: &[u8; 32],
    nonce_12b: &[u8; 12],
    aad: &[u8],
    buffer: &mut [u8],
    siv_16b: &[u8; AEAD_TAG_LEN],
) -> Result<(), CryptoError> {
    let mut mac_key = derive_key(DOMAIN_V2_SIV_MAC, &[msg_key]);
    let mut enc_key = derive_key(DOMAIN_V2_SIV_ENC, &[msg_key]);

    let mut stream_nonce_full = derive_key(DOMAIN_V2_SIV_NONCE, &[nonce_12b, siv_16b]);
    let mut stream_nonce_12b = [0u8; 12];
    stream_nonce_12b.copy_from_slice(&stream_nonce_full[..12]);
    stream_nonce_full.zeroize();

    let xor_res = chacha20_xor_in_place(&enc_key, &stream_nonce_12b, 0, buffer);
    enc_key.zeroize();
    stream_nonce_12b.zeroize();
    if xor_res.is_err() {
        mac_key.zeroize();
        buffer.zeroize();
        return Err(CryptoError::AeadFailure);
    }

    let expected_res = compute_siv_v2_tag(&mac_key, nonce_12b, aad, buffer);
    mac_key.zeroize();
    let expected = match expected_res {
        Ok(tag) => tag,
        Err(_) => {
            buffer.zeroize();
            return Err(CryptoError::AeadFailure);
        }
    };

    if !bool::from(expected.ct_eq(siv_16b)) {
        buffer.zeroize();
        return Err(CryptoError::AeadFailure);
    }
    Ok(())
}

// ============================================================================
// 2. Strict Domain-Separated Ed25519 Signatures & v2 Key/Commit KDFs (§1.2-1.3)
// ============================================================================

/// Produce a v2 domain-separated Ed25519 signature over `message` (`WIRE_SPEC_V2.md §1.2`).
pub fn sign_domain_v2(signer: &MaskKeypair, domain: &str, message: &[u8]) -> [u8; 64] {
    signer.sign_domain(domain, message)
}

/// Strictly verify a v2 domain-separated Ed25519 signature using `VerifyingKey::verify_strict`
/// (rejecting small-order points and non-canonical / malleable `(R, S)` encodings per `§1.2`).
pub fn verify_domain_v2(
    signer_pk: &MaskPublicKey,
    domain: &str,
    message: &[u8],
    sig_bytes: &[u8; 64],
) -> Result<(), CryptoError> {
    let vk = VerifyingKey::from_bytes(signer_pk.as_bytes())
        .map_err(|_| CryptoError::InvalidPublicKey)?;
    let digest = derive_key(domain, &[signer_pk.as_bytes(), message]);
    let sig = Signature::from_bytes(sig_bytes);
    vk.verify_strict(&digest, &sig)
        .map_err(|_| CryptoError::InvalidSignature)
}

/// Derive a 32-byte persona recovery secret from a Cold Root seed and persona domain (`§1.3`).
pub fn derive_persona_recovery_v2(cold_root_seed: &[u8; 32], persona_domain: &[u8]) -> [u8; 32] {
    derive_key(
        DOMAIN_V2_PERSONA_RECOVERY,
        &[cold_root_seed, persona_domain],
    )
}

/// Derive a 32-byte Hot Mask generation seed from a persona recovery secret and `generation` (`§1.3`).
pub fn derive_mask_seed_v2(persona_recovery_secret: &[u8; 32], generation: u32) -> [u8; 32] {
    derive_key(
        DOMAIN_V2_MASK_SEED,
        &[persona_recovery_secret, &generation.to_le_bytes()],
    )
}

/// Derive a dedicated Cold Steward key seed (`C2`, `WIRE_SPEC_V2.md §1.3`).
pub fn derive_cold_steward_seed_v2(
    cold_root_seed: &[u8; 32],
    persona_domain: &[u8],
    steward_gen: u32,
) -> [u8; 32] {
    derive_key(
        DOMAIN_V2_COLD_STEWARD_SEED,
        &[cold_root_seed, persona_domain, &steward_gen.to_le_bytes()],
    )
}

/// Derive the v2 `16B` `MaskId`: `derive_key("blackfeather-v2-mask-id", &[&[alg_id], pk])[0..16]`.
pub fn derive_mask_id_v2(alg_id: u8, pk: &[u8; 32]) -> Result<MaskId, CryptoError> {
    validate_alg_id_v2(alg_id)?;
    let full = derive_key(DOMAIN_V2_MASK_ID, &[&[alg_id], pk]);
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    Ok(MaskId(out))
}

/// Derive the v2 `12B` `KeyId` (used in `116B` `"BFLR"` broadcasts):
/// `derive_key("blackfeather-v2-key-id", &[&[alg_id], pk])[0..12]`.
pub fn derive_key_id12_v2(alg_id: u8, pk: &[u8; 32]) -> Result<[u8; 12], CryptoError> {
    validate_alg_id_v2(alg_id)?;
    let full = derive_key(DOMAIN_V2_KEY_ID, &[&[alg_id], pk]);
    let mut out = [0u8; 12];
    out.copy_from_slice(&full[..12]);
    Ok(out)
}

/// Derive the full `32B` (256-bit) KERI pre-rotation commitment (`D1`, `C4`, `WIRE_SPEC_V2.md §1.3`):
/// `derive_key("blackfeather-v2-pre-rotation", &[&[alg_id], pk])`.
///
/// Fails closed with [`CryptoError::UnsupportedAlgorithm`] if `alg_id != 0x01`.
pub fn derive_pre_rotation_v2(alg_id: u8, pk: &[u8; 32]) -> Result<[u8; 32], CryptoError> {
    validate_alg_id_v2(alg_id)?;
    Ok(derive_key(DOMAIN_V2_PRE_ROTATION, &[&[alg_id], pk]))
}

/// Constant-time check that `(alg_id, pk)` matches a committed `32B` v2 KERI pre-rotation digest.
pub fn verify_pre_rotation_v2(
    alg_id: u8,
    pk: &[u8; 32],
    expected_commit: &[u8; 32],
) -> Result<bool, CryptoError> {
    let actual = derive_pre_rotation_v2(alg_id, pk)?;
    Ok(bool::from(actual.ct_eq(expected_commit)))
}

/// Derive the `mask_pk`-bound `32B` post-quantum hash-preimage burn commitment (`D1`, `C4`, `§1.3`):
/// `derive_key("blackfeather-v2-pq-burn", &[mask_pk, preimage])`.
pub fn derive_pq_burn_v2(mask_pk: &[u8; 32], preimage: &[u8; 32]) -> [u8; 32] {
    derive_key(DOMAIN_V2_PQ_BURN, &[mask_pk, preimage])
}

/// Constant-time verification of a `mask_pk`-bound `32B` PQ burn preimage against `pq_burn_commit`.
pub fn verify_pq_burn_v2(
    mask_pk: &[u8; 32],
    preimage: &[u8; 32],
    pq_burn_commit: &[u8; 32],
) -> bool {
    let derived = derive_pq_burn_v2(mask_pk, preimage);
    bool::from(derived.ct_eq(pq_burn_commit))
}

// ============================================================================
// 3. Root-Committed 84B Shamir `GuardianShardV2` (`WIRE_SPEC_V2.md §4.3`, `BF-AUD-22`)
// ============================================================================

/// Secret category carried by a [`GuardianShardV2`] (`WIRE_SPEC_V2.md §4.3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum ShardSecretKindV2 {
    PersonaRecoverySecret = 0x01,
    ColdRootSeed = 0x02,
}

impl ShardSecretKindV2 {
    pub fn from_u8(byte: u8) -> Result<Self, CryptoError> {
        match byte {
            0x01 => Ok(Self::PersonaRecoverySecret),
            0x02 => Ok(Self::ColdRootSeed),
            _ => Err(CryptoError::InvalidShard),
        }
    }
}

/// Derive the `32B` root secret commitment for `GuardianShardV2`:
/// `derive_key("blackfeather-v2-shard-secret-commit", &[secret_32B])`.
pub fn derive_shard_secret_commit_v2(secret: &[u8; 32]) -> [u8; 32] {
    derive_key(DOMAIN_V2_SHARD_SECRET_COMMIT, &[secret])
}

/// Root-committed `84B` Shamir `GuardianShard` v2 (`D5`, `WIRE_SPEC_V2.md §4.3`, `BF-AUD-22`).
///
/// Exact `[0..84]` wire layout:
/// - `[0]` `hdr_byte`: `bits[7..6] = 0b10` (v2), `bits[5..4] = secret_kind` (`0b01` | `0b10`),
///   `bits[3..0] = threshold - 1` (`threshold` in `2..=16` -> `1..=15`; `0` invalid)
/// - `[1]` `share_index` (`1..=255`; `0` invalid)
/// - `[2..18]` `target_lineage_id` (`16B`)
/// - `[18..50]` `gf256_share_32B` (`32B`)
/// - `[50..82]` `secret_commitment_32B` (full `256-bit` `"blackfeather-v2-shard-secret-commit"`)
/// - `[82..84]` `shard_tag_2B` over `bytes[0..82]` (`"blackfeather-v2-shard-tag"`)
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct GuardianShardV2 {
    #[zeroize(skip)]
    pub threshold: u8,
    #[zeroize(skip)]
    pub share_index: u8,
    #[zeroize(skip)]
    pub secret_kind: ShardSecretKindV2,
    #[zeroize(skip)]
    pub target_lineage_id: [u8; 16],
    pub gf256_share: [u8; 32],
    #[zeroize(skip)]
    pub secret_commitment: [u8; 32],
}

impl core::fmt::Debug for GuardianShardV2 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GuardianShardV2")
            .field("threshold", &self.threshold)
            .field("share_index", &self.share_index)
            .field("secret_kind", &self.secret_kind)
            .field("target_lineage_id", &self.target_lineage_id)
            .finish_non_exhaustive()
    }
}

impl GuardianShardV2 {
    /// Serialize into `84` bytes (`[0..82]` body + `[82..84]` `shard_tag_2B`).
    pub fn to_bytes(&self) -> Result<[u8; GUARDIAN_SHARD_V2_LEN], CryptoError> {
        if !(2..=16).contains(&self.threshold) || self.share_index == 0 {
            return Err(CryptoError::InvalidShamirParams(
                "threshold must be in 2..=16 and share_index in 1..=255",
            ));
        }
        let hdr_byte = (GUARDIAN_SHARD_V2_VERSION << 6)
            | ((self.secret_kind as u8) << 4)
            | ((self.threshold - 1) & 0x0F);

        let mut out = [0u8; GUARDIAN_SHARD_V2_LEN];
        out[0] = hdr_byte;
        out[1] = self.share_index;
        out[2..18].copy_from_slice(&self.target_lineage_id);
        out[18..50].copy_from_slice(&self.gf256_share);
        out[50..82].copy_from_slice(&self.secret_commitment);
        let tag = derive_key(DOMAIN_V2_SHARD_TAG, &[&out[..82]]);
        out[82..84].copy_from_slice(&tag[..2]);
        Ok(out)
    }

    /// Parse and validate an `84B` `GuardianShardV2`, checking `hdr_byte`, bounds, and `shard_tag_2B`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != GUARDIAN_SHARD_V2_LEN {
            return Err(CryptoError::InvalidShard);
        }
        let expected_tag = derive_key(DOMAIN_V2_SHARD_TAG, &[&bytes[..82]]);
        if !bool::from(bytes[82..84].ct_eq(&expected_tag[..2])) {
            return Err(CryptoError::InvalidShard);
        }
        let hdr_byte = bytes[0];
        if !is_guardian_shard_v2_hdr(hdr_byte) {
            return Err(CryptoError::InvalidShard);
        }
        let secret_kind = ShardSecretKindV2::from_u8((hdr_byte >> 4) & 0x03)?;
        let thresh_nibble = hdr_byte & 0x0F;
        if thresh_nibble == 0 {
            return Err(CryptoError::InvalidShard);
        }
        let threshold = thresh_nibble + 1;
        let share_index = bytes[1];
        if !(2..=16).contains(&threshold) || share_index == 0 {
            return Err(CryptoError::InvalidShard);
        }

        let mut target_lineage_id = [0u8; 16];
        target_lineage_id.copy_from_slice(&bytes[2..18]);
        let mut gf256_share = [0u8; 32];
        gf256_share.copy_from_slice(&bytes[18..50]);
        let mut secret_commitment = [0u8; 32];
        secret_commitment.copy_from_slice(&bytes[50..82]);

        Ok(Self {
            threshold,
            share_index,
            secret_kind,
            target_lineage_id,
            gf256_share,
            secret_commitment,
        })
    }

    /// Split a 32-byte Cold secret into `total` root-committed `GuardianShardV2` shares (`2 <= threshold <= 16`).
    pub fn split_secret<R: RngCore + CryptoRng>(
        target_lineage_id: [u8; 16],
        secret_kind: ShardSecretKindV2,
        secret: &[u8; 32],
        threshold: u8,
        total: u8,
        rng: &mut R,
    ) -> Result<Vec<Self>, CryptoError> {
        if !(2..=16).contains(&threshold) {
            return Err(CryptoError::InvalidShamirParams(
                "GuardianShardV2 threshold must be in 2..=16",
            ));
        }
        if total < threshold {
            return Err(CryptoError::InvalidShamirParams(
                "total must be >= threshold",
            ));
        }
        let secret_commitment = derive_shard_secret_commit_v2(secret);
        let raw_shares = split(secret, threshold, total, rng)?;
        Ok(raw_shares
            .into_iter()
            .map(|s| {
                let mut gf256_share = [0u8; 32];
                gf256_share.copy_from_slice(&s.data);
                Self {
                    threshold,
                    share_index: s.index,
                    secret_kind,
                    target_lineage_id,
                    gf256_share,
                    secret_commitment,
                }
            })
            .collect())
    }

    /// Recover and verify the 32-byte secret from `>= threshold` `GuardianShardV2` shares (`BF-AUD-22`).
    ///
    /// Enforces:
    /// 1. All supplied shards agree on `threshold`, `secret_kind`, `target_lineage_id`, and full `32B` `secret_commitment`.
    /// 2. All supplied shards have unique non-zero `share_index` values.
    /// 3. Reconstructed `secret_32B` matches `derive_key("blackfeather-v2-shard-secret-commit", &[secret_32B])`
    ///    in constant time; any mismatch aborts with [`CryptoError::CorruptedOrMaliciousShard`].
    /// 4. If `shards.len() > threshold`, every extra shard is ALSO checked against the reconstructed secret
    ///    so extra corrupted shares are never silently ignored (`BF-AUD-22`).
    pub fn combine_shards(shards: &[Self]) -> Result<[u8; 32], CryptoError> {
        if shards.is_empty() {
            return Err(CryptoError::InvalidShamirParams("no shards provided"));
        }
        let threshold = shards[0].threshold;
        if !(2..=16).contains(&threshold) {
            return Err(CryptoError::InvalidShard);
        }
        if shards.len() < threshold as usize {
            return Err(CryptoError::InvalidShamirParams(
                "fewer shards than threshold",
            ));
        }

        let expected_kind = shards[0].secret_kind;
        let expected_lineage = shards[0].target_lineage_id;
        let expected_commit = shards[0].secret_commitment;

        for (i, s) in shards.iter().enumerate() {
            if s.share_index == 0
                || s.threshold != threshold
                || s.secret_kind != expected_kind
                || s.target_lineage_id != expected_lineage
            {
                return Err(CryptoError::InvalidShard);
            }
            if !bool::from(s.secret_commitment.ct_eq(&expected_commit)) {
                return Err(CryptoError::CorruptedOrMaliciousShard);
            }
            for other in &shards[i + 1..] {
                if other.share_index == s.share_index {
                    return Err(CryptoError::InvalidShamirParams("duplicate share index"));
                }
            }
        }

        let m = threshold as usize;
        let primary_raw: Vec<ShamirShare> = shards[..m]
            .iter()
            .map(|s| ShamirShare {
                index: s.share_index,
                data: s.gf256_share.to_vec(),
            })
            .collect();

        let mut recovered_vec = combine(&primary_raw)?;
        let mut secret = [0u8; 32];
        secret.copy_from_slice(&recovered_vec);
        recovered_vec.zeroize();

        let actual_commit = derive_shard_secret_commit_v2(&secret);
        if !bool::from(actual_commit.ct_eq(&expected_commit)) {
            secret.zeroize();
            return Err(CryptoError::CorruptedOrMaliciousShard);
        }

        // BF-AUD-22: Verify every extra shard beyond `threshold` interpolates to the exact same secret!
        for extra in &shards[m..] {
            let mut alt_raw: Vec<ShamirShare> = shards[1..m]
                .iter()
                .map(|s| ShamirShare {
                    index: s.share_index,
                    data: s.gf256_share.to_vec(),
                })
                .collect();
            alt_raw.push(ShamirShare {
                index: extra.share_index,
                data: extra.gf256_share.to_vec(),
            });
            let mut alt_vec = match combine(&alt_raw) {
                Ok(v) => v,
                Err(e) => {
                    secret.zeroize();
                    return Err(e);
                }
            };
            let matches_primary = bool::from(alt_vec.as_slice().ct_eq(&secret));
            alt_vec.zeroize();
            if !matches_primary {
                secret.zeroize();
                return Err(CryptoError::CorruptedOrMaliciousShard);
            }
        }

        Ok(secret)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chacha20poly1305::ChaCha20Poly1305;
    use chacha20poly1305::aead::{AeadInPlace, KeyInit};
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn rfc8439_chacha20_test_vector_and_counter1_equivalence() {
        // RFC 8439 §2.3.2 official ChaCha20 block test vector (counter = 1).
        let mut key = [0u8; 32];
        for (i, b) in key.iter_mut().enumerate() {
            *b = i as u8;
        }
        let nonce: [u8; 12] = [
            0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00,
        ];
        let block = chacha20_block(&key, 1, &nonce);
        let expected_prefix: [u8; 16] = [
            0x10, 0xf1, 0xe7, 0xe4, 0xd1, 0x3b, 0x59, 0x15, 0x50, 0x0f, 0xdd, 0x1f, 0xa3, 0x20,
            0x71, 0xc4,
        ];
        assert_eq!(&block[..16], &expected_prefix);

        // Cross-check multi-block encryption at counter=1 against `ChaCha20Poly1305` stream!
        let mut buf_ours = vec![0x5Au8; 200];
        let mut buf_ref = buf_ours.clone();
        chacha20_xor_in_place(&key, &nonce, 1, &mut buf_ours).unwrap();
        let cipher = ChaCha20Poly1305::new((&key).into());
        cipher
            .encrypt_in_place_detached((&nonce).into(), &[], &mut buf_ref)
            .unwrap();
        assert_eq!(buf_ours, buf_ref);
    }

    #[test]
    fn siv_v2_spec_construction_nonce_misuse_and_zeroize_on_tamper() {
        let msg_key = [0x42u8; 32];
        let nonce = [0x19u8; 12];
        let aad = b"tag8-header";
        let pt1 = b"v2 radio stealth message alpha";
        let pt2 = b"v2 radio stealth message bravo";

        let mut ct1 = pt1.to_vec();
        let mut ct2 = pt2.to_vec();
        let siv1 = seal_siv_v2_in_place(&msg_key, &nonce, aad, &mut ct1).unwrap();
        let siv2 = seal_siv_v2_in_place(&msg_key, &nonce, aad, &mut ct2).unwrap();

        // Exact manual check against WIRE_SPEC_V2.md §1.2 equations:
        let mac_key = derive_key("blackfeather-v2-siv-mac", &[&msg_key]);
        let enc_key = derive_key("blackfeather-v2-siv-enc", &[&msg_key]);
        let mut h = blake3::Hasher::new_keyed(&mac_key);
        h.update(&12u32.to_le_bytes());
        h.update(&nonce);
        h.update(&(aad.len() as u32).to_le_bytes());
        h.update(aad);
        h.update(pt1);
        assert_eq!(&siv1, &h.finalize().as_bytes()[..16]);

        let stream_nonce_full = derive_key("blackfeather-v2-siv-nonce", &[&nonce, &siv1]);
        let mut stream_nonce = [0u8; 12];
        stream_nonce.copy_from_slice(&stream_nonce_full[..12]);
        let ks0 = chacha20_block(&enc_key, 0, &stream_nonce);
        let expected_ct1: Vec<u8> = pt1.iter().zip(ks0.iter()).map(|(p, k)| p ^ k).collect();
        assert_eq!(ct1, expected_ct1);

        // Nonce-reuse resistance: distinct plaintexts under identical (key, nonce, aad) produce uncorrelated streams.
        assert_ne!(siv1, siv2);
        let ct_xor: Vec<u8> = ct1.iter().zip(&ct2).map(|(a, b)| a ^ b).collect();
        let pt_xor: Vec<u8> = pt1.iter().zip(pt2).map(|(a, b)| a ^ b).collect();
        assert_ne!(ct_xor, pt_xor);

        // Tamper fails closed and zeroizes buffer.
        let mut bad = ct1.clone();
        bad[0] ^= 0x01;
        assert_eq!(
            open_siv_v2_in_place(&msg_key, &nonce, aad, &mut bad, &siv1),
            Err(CryptoError::AeadFailure)
        );
        assert!(bad.iter().all(|&b| b == 0));

        // Authentic open recovers exact plaintext.
        open_siv_v2_in_place(&msg_key, &nonce, aad, &mut ct1, &siv1).unwrap();
        assert_eq!(&ct1[..], pt1);
    }

    #[test]
    fn pre_rotation_32b_pq_burn_mask_binding_and_alg_agility_fail_closed() {
        let mut rng = ChaCha20Rng::from_seed([0x71u8; 32]);
        let mask_a = MaskKeypair::generate(&mut rng);
        let mask_b = MaskKeypair::generate(&mut rng);
        let preimage = [0xCCu8; 32];

        // Unknown alg_id fails closed (`WIRE_SPEC_V2.md §1.1`).
        assert_eq!(
            derive_pre_rotation_v2(0x00, mask_a.public_key().as_bytes()),
            Err(CryptoError::UnsupportedAlgorithm(0x00))
        );
        assert_eq!(
            derive_pre_rotation_v2(0x02, mask_a.public_key().as_bytes()),
            Err(CryptoError::UnsupportedAlgorithm(0x02))
        );

        let commit = derive_pre_rotation_v2(0x01, mask_a.public_key().as_bytes()).unwrap();
        assert_eq!(commit.len(), 32);
        assert!(verify_pre_rotation_v2(0x01, mask_a.public_key().as_bytes(), &commit).unwrap());
        assert!(!verify_pre_rotation_v2(0x01, mask_b.public_key().as_bytes(), &commit).unwrap());

        // PQ burn is strictly bound to `mask_pk` (`WIRE_SPEC_V2.md §1.3`).
        let burn_a = derive_pq_burn_v2(mask_a.public_key().as_bytes(), &preimage);
        let burn_b = derive_pq_burn_v2(mask_b.public_key().as_bytes(), &preimage);
        assert_ne!(burn_a, burn_b);
        assert!(verify_pq_burn_v2(
            mask_a.public_key().as_bytes(),
            &preimage,
            &burn_a
        ));
        assert!(!verify_pq_burn_v2(
            mask_b.public_key().as_bytes(),
            &preimage,
            &burn_a
        ));
    }

    #[test]
    fn guardian_shard_v2_kat_pos04_and_kat_neg07_corrupted_share_aborts() {
        let mut rng = ChaCha20Rng::from_seed([0x22u8; 32]);
        let secret = [0x9Eu8; 32];
        let lineage = [0x11u8; 16];

        let shards = GuardianShardV2::split_secret(
            lineage,
            ShardSecretKindV2::ColdRootSeed,
            &secret,
            3,
            5,
            &mut rng,
        )
        .unwrap();
        assert_eq!(shards.len(), 5);

        let wire_shards: Vec<[u8; GUARDIAN_SHARD_V2_LEN]> =
            shards.iter().map(|s| s.to_bytes().unwrap()).collect();
        for w in &wire_shards {
            assert_eq!(w.len(), 84);
        }

        let decoded: Vec<GuardianShardV2> = wire_shards
            .iter()
            .map(|w| GuardianShardV2::from_bytes(w).unwrap())
            .collect();

        // KAT-POS-04: 3-of-5 recovery succeeds and verifies secret_commitment.
        let rec = GuardianShardV2::combine_shards(&[
            decoded[0].clone(),
            decoded[2].clone(),
            decoded[4].clone(),
        ])
        .unwrap();
        assert_eq!(rec, secret);

        // KAT-NEG-07: Malicious guardian modifies `gf256_share` and recomputes valid 2B `shard_tag`!
        let mut forged = decoded[1].clone();
        forged.gf256_share[0] ^= 0xFF;
        let forged_wire = forged.to_bytes().unwrap();
        let forged_parsed = GuardianShardV2::from_bytes(&forged_wire).unwrap();

        // Both within the first M shares AND as an extra (M+1)th share (`BF-AUD-22`), recovery MUST abort!
        assert_eq!(
            GuardianShardV2::combine_shards(&[
                decoded[0].clone(),
                forged_parsed.clone(),
                decoded[2].clone(),
            ]),
            Err(CryptoError::CorruptedOrMaliciousShard)
        );
        assert_eq!(
            GuardianShardV2::combine_shards(&[
                decoded[0].clone(),
                decoded[2].clone(),
                decoded[4].clone(),
                forged_parsed,
            ]),
            Err(CryptoError::CorruptedOrMaliciousShard)
        );
    }
}
