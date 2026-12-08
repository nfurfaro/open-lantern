//! GF(256) Shamir Secret Sharing for Black Feather social recovery and Guardian shards.
//!
//! Uses the Rijndael / AES irreducible polynomial `x^8 + x^4 + x^3 + x + 1` (`0x11B`)
//! with constant-time multiplication (no secret-indexed lookup tables).

use rand_core::{CryptoRng, RngCore};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::CryptoError;
use crate::identity::MaskId;
use crate::kdf::derive_key;

/// Compact binary wire size of a 32-byte Guardian Recovery Shard:
/// `1B threshold + 1B index + 16B target_mask_id + 32B share + 2B integrity_tag = 52 bytes`.
pub const GUARDIAN_SHARD_LEN: usize = 52;

/// A single Shamir share `(x, y)` where `x ∈ 1..=255`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ShamirShare {
    pub index: u8,
    pub data: Vec<u8>,
}

/// Compact 52-byte Guardian Shard for a 32-byte cold secret (e.g., pre-rotation seed or root seed).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct GuardianShard {
    pub threshold: u8,
    pub index: u8,
    #[zeroize(skip)]
    pub target_mask_id: MaskId,
    pub share: [u8; 32],
}

impl GuardianShard {
    /// Serialize into exactly 52 bytes with a 2-byte keyed BLAKE3 integrity tag.
    pub fn to_bytes(&self) -> [u8; GUARDIAN_SHARD_LEN] {
        let mut out = [0u8; GUARDIAN_SHARD_LEN];
        out[0] = self.threshold;
        out[1] = self.index;
        out[2..18].copy_from_slice(&self.target_mask_id.0);
        out[18..50].copy_from_slice(&self.share);
        let check = derive_key("blackfeather-v1-guardian-shard-tag", &[&out[..50]]);
        out[50..52].copy_from_slice(&check[..2]);
        out
    }

    /// Deserialize and verify the 2-byte integrity tag.
    pub fn from_bytes(bytes: &[u8; GUARDIAN_SHARD_LEN]) -> Result<Self, CryptoError> {
        let expected = derive_key("blackfeather-v1-guardian-shard-tag", &[&bytes[..50]]);
        if !bool::from(bytes[50..52].ct_eq(&expected[..2])) {
            return Err(CryptoError::InvalidShard);
        }
        let threshold = bytes[0];
        let index = bytes[1];
        if threshold < 2 || index == 0 {
            return Err(CryptoError::InvalidShard);
        }
        let mut mask_id = [0u8; 16];
        mask_id.copy_from_slice(&bytes[2..18]);
        let mut share = [0u8; 32];
        share.copy_from_slice(&bytes[18..50]);
        Ok(Self {
            threshold,
            index,
            target_mask_id: MaskId(mask_id),
            share,
        })
    }

    /// Split a 32-byte recovery secret into `total` compact 52-byte Guardian Shards requiring
    /// `threshold` shards to recover.
    pub fn split_secret<R: RngCore + CryptoRng>(
        target_mask_id: MaskId,
        secret: &[u8; 32],
        threshold: u8,
        total: u8,
        rng: &mut R,
    ) -> Result<Vec<Self>, CryptoError> {
        let raw = split(secret, threshold, total, rng)?;
        Ok(raw
            .into_iter()
            .map(|s| {
                let mut share = [0u8; 32];
                share.copy_from_slice(&s.data);
                Self {
                    threshold,
                    index: s.index,
                    target_mask_id,
                    share,
                }
            })
            .collect())
    }

    /// Recover the 32-byte secret from at least `threshold` compatible Guardian Shards.
    pub fn combine_shards(shards: &[Self]) -> Result<[u8; 32], CryptoError> {
        if shards.is_empty() {
            return Err(CryptoError::InvalidShamirParams("no shards provided"));
        }
        let threshold = shards[0].threshold;
        let target = shards[0].target_mask_id;
        if shards.len() < threshold as usize {
            return Err(CryptoError::InvalidShamirParams(
                "fewer shards than threshold",
            ));
        }
        for s in shards {
            if s.threshold != threshold || s.target_mask_id != target {
                return Err(CryptoError::InvalidShard);
            }
        }
        let raw: Vec<ShamirShare> = shards[..threshold as usize]
            .iter()
            .map(|s| ShamirShare {
                index: s.index,
                data: s.share.to_vec(),
            })
            .collect();
        let mut recovered = combine(&raw)?;
        let mut out = [0u8; 32];
        out.copy_from_slice(&recovered);
        recovered.zeroize();
        Ok(out)
    }
}

/// Split `secret` into `total` shares with reconstruction threshold `threshold` (`2 <= threshold <= total <= 255`).
pub fn split<R: RngCore + CryptoRng>(
    secret: &[u8],
    threshold: u8,
    total: u8,
    rng: &mut R,
) -> Result<Vec<ShamirShare>, CryptoError> {
    if secret.is_empty() {
        return Err(CryptoError::InvalidShamirParams("empty secret"));
    }
    if threshold < 2 {
        return Err(CryptoError::InvalidShamirParams("threshold must be >= 2"));
    }
    if total < threshold {
        return Err(CryptoError::InvalidShamirParams(
            "total must be >= threshold",
        ));
    }

    let mut shares: Vec<ShamirShare> = (1..=total)
        .map(|idx| ShamirShare {
            index: idx,
            data: vec![0u8; secret.len()],
        })
        .collect();

    let mut coeffs = vec![0u8; threshold as usize];
    for (byte_idx, &secret_byte) in secret.iter().enumerate() {
        coeffs[0] = secret_byte;
        rng.fill_bytes(&mut coeffs[1..]);

        for share in &mut shares {
            share.data[byte_idx] = eval_poly(&coeffs, share.index);
        }
    }
    coeffs.zeroize();
    Ok(shares)
}

/// Reconstruct the secret from `shares` via Lagrange interpolation at `x = 0` in GF(256).
pub fn combine(shares: &[ShamirShare]) -> Result<Vec<u8>, CryptoError> {
    if shares.len() < 2 {
        return Err(CryptoError::InvalidShamirParams("need at least 2 shares"));
    }
    let len = shares[0].data.len();
    if len == 0 {
        return Err(CryptoError::InvalidShamirParams("empty share data"));
    }

    // Validate unique non-zero x-coordinates and equal lengths.
    for (i, s) in shares.iter().enumerate() {
        if s.index == 0 || s.data.len() != len {
            return Err(CryptoError::InvalidShard);
        }
        for other in &shares[i + 1..] {
            if other.index == s.index {
                return Err(CryptoError::InvalidShamirParams("duplicate share index"));
            }
        }
    }

    // Precompute Lagrange basis coefficients L_i(0) = Π_{j != i} x_j / (x_j ^ x_i).
    let mut lambdas = Vec::with_capacity(shares.len());
    for (i, si) in shares.iter().enumerate() {
        let mut num = 1u8;
        let mut den = 1u8;
        for (j, sj) in shares.iter().enumerate() {
            if i != j {
                num = gf_mul(num, sj.index);
                den = gf_mul(den, sj.index ^ si.index);
            }
        }
        lambdas.push(gf_mul(num, gf_inv(den)));
    }

    let mut out = vec![0u8; len];
    for (byte_idx, slot) in out.iter_mut().enumerate() {
        let mut acc = 0u8;
        for (share, &lambda) in shares.iter().zip(lambdas.iter()) {
            acc ^= gf_mul(share.data[byte_idx], lambda);
        }
        *slot = acc;
    }
    Ok(out)
}

/// Evaluate polynomial `coeffs[0] + coeffs[1]*x + ...` via Horner's method in GF(256).
fn eval_poly(coeffs: &[u8], x: u8) -> u8 {
    let mut acc = 0u8;
    for &c in coeffs.iter().rev() {
        acc = gf_mul(acc, x) ^ c;
    }
    acc
}

/// Constant-time multiplication in GF(2^8) modulo `x^8 + x^4 + x^3 + x + 1` (`0x11B`).
#[inline]
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut res = 0u8;
    for _ in 0..8 {
        let mask = 0u8.wrapping_sub(b & 1);
        res ^= a & mask;
        let hi_mask = 0u8.wrapping_sub(a >> 7);
        a = (a << 1) ^ (0x1B & hi_mask);
        b >>= 1;
    }
    res
}

/// Constant-time multiplicative inverse in GF(2^8): `a^254` (returns 0 for 0).
#[inline]
fn gf_inv(a: u8) -> u8 {
    let mut acc = 1u8;
    let mut base = a;
    let mut exp = 254u8;
    for _ in 0..8 {
        let mask = 0u8.wrapping_sub(exp & 1);
        let prod = gf_mul(acc, base);
        acc = (acc & !mask) | (prod & mask);
        base = gf_mul(base, base);
        exp >>= 1;
    }
    acc
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn shamir_3_of_5_recovery_and_guardian_shard_serialization() {
        let mut rng = ChaCha20Rng::from_seed([55u8; 32]);
        let secret = [0xDEu8; 32];
        let mask_id = MaskId([0xABu8; 16]);

        let shards = GuardianShard::split_secret(mask_id, &secret, 3, 5, &mut rng).unwrap();
        assert_eq!(shards.len(), 5);

        // Round-trip wire serialization (exactly 52 bytes per shard).
        let decoded: Vec<GuardianShard> = shards
            .iter()
            .map(|s| GuardianShard::from_bytes(&s.to_bytes()).unwrap())
            .collect();

        // Any 3 shards recover exact secret.
        let r1 = GuardianShard::combine_shards(&[
            decoded[0].clone(),
            decoded[2].clone(),
            decoded[4].clone(),
        ])
        .unwrap();
        assert_eq!(r1, secret);

        let r2 = GuardianShard::combine_shards(&[
            decoded[1].clone(),
            decoded[3].clone(),
            decoded[4].clone(),
        ])
        .unwrap();
        assert_eq!(r2, secret);

        // 2 shards must be rejected as below threshold.
        assert!(GuardianShard::combine_shards(&decoded[..2]).is_err());

        // Tampering with 1 byte fails the 2-byte integrity check.
        let mut bad = shards[0].to_bytes();
        bad[25] ^= 0x01;
        assert_eq!(
            GuardianShard::from_bytes(&bad).err(),
            Some(CryptoError::InvalidShard)
        );
    }
}
