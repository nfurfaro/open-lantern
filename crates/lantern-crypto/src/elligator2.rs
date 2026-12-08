//! Constant-time Curve25519 Elligator2 encoding and decoding with 8-torsion blinding.
//!
//! Why 8-torsion blinding matters for Blackfeather's SIGINT threat model:
//! A plain prime-order X25519 public key (`sk * B`) always satisfies `l * P == Identity`.
//! Without adding a random low-order 8-torsion point `T_k ∈ E[8]` before mapping to a
//! representative, a passive SIGINT observer can decode the first 32 bytes of a Mode B
//! frame via Elligator2 and check `l * Q == Identity`, distinguishing Blackfeather frames from
//! uniform random noise with ~87.5% confidence per frame!
//!
//! Adding a random `T_k ∈ EIGHT_TORSION` before computing the representative makes the
//! decoded point uniformly distributed across all 8 cofactor cosets, while `T_k` vanishes
//! completely during clamped X25519 Diffie-Hellman (`8 * T_k == Identity`).
//! Filling the top 2 unused bits of byte 31 with fresh randomness makes all 256 wire bits
//! indistinguishable from uniform random bytes (to within `~2^-250`).

use curve25519_dalek::constants::EIGHT_TORSION;
use curve25519_dalek::edwards::EdwardsPoint;
use rand_core::{CryptoRng, RngCore};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::CryptoError;
use crate::identity::{MaskPublicKey, SharedSecret};

/// Curve25519 Montgomery parameter A = 486662.
const MONTGOMERY_A: u64 = 486_662;

/// An ephemeral Curve25519 keypair paired with its 32-byte uniform Elligator2 representative.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ElligatorKeypair {
    secret: [u8; 32],
    #[zeroize(skip)]
    representative: [u8; 32],
    #[zeroize(skip)]
    montgomery_u: [u8; 32],
}

impl ElligatorKeypair {
    /// Generate a fresh cofactor-randomized ephemeral keypair whose 32-byte wire representative
    /// is statistically indistinguishable from 256 uniform random bits.
    ///
    /// Expected iterations: ~2 (each curve point is Elligator2-representable with probability ~1/2).
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        loop {
            let mut sk = [0u8; 32];
            rng.fill_bytes(&mut sk);
            // Clamp per RFC 7748 so `sk` is a multiple of 8 (ensuring torsion vanishes on DH).
            sk[0] &= 248;
            sk[31] &= 127;
            sk[31] |= 64;

            let mut rand_byte = [0u8; 1];
            rng.fill_bytes(&mut rand_byte);
            let torsion_idx = (rand_byte[0] & 0x07) as usize;
            let branch = Choice::from((rand_byte[0] >> 3) & 1);
            let top_two_bits = rand_byte[0] & 0xC0;

            let ed_point = EdwardsPoint::mul_base_clamped(sk) + EIGHT_TORSION[torsion_idx];
            let u_bytes = ed_point.to_montgomery().to_bytes();

            if let Some(repr) = montgomery_u_to_representative(&u_bytes, branch, top_two_bits) {
                return Self {
                    secret: sk,
                    representative: repr,
                    montgomery_u: u_bytes,
                };
            }
            sk.zeroize();
        }
    }

    /// 32-byte uniform wire representative (safe to place directly at byte 0 of a Mode B frame).
    pub fn representative(&self) -> &[u8; 32] {
        &self.representative
    }

    /// Decoded Montgomery u-coordinate (matches `elligator2_decode(self.representative())`).
    pub fn montgomery_u(&self) -> &[u8; 32] {
        &self.montgomery_u
    }

    /// Perform X25519 Diffie-Hellman with a recipient's unified Mask public key.
    pub fn dh_with_mask(&self, peer: &MaskPublicKey) -> Result<SharedSecret, CryptoError> {
        let peer_u = peer.to_x25519_bytes()?;
        self.dh_with_montgomery(&peer_u)
    }

    /// Perform X25519 Diffie-Hellman with a raw Montgomery u-coordinate.
    pub fn dh_with_montgomery(&self, peer_u: &[u8; 32]) -> Result<SharedSecret, CryptoError> {
        let secret = X25519StaticSecret::from(self.secret);
        let shared = secret.diffie_hellman(&X25519PublicKey::from(*peer_u));
        let bytes = shared.to_bytes();
        if bool::from(bytes.ct_eq(&[0u8; 32])) {
            return Err(CryptoError::LowOrderPoint);
        }
        Ok(SharedSecret(bytes))
    }
}

/// Forward Elligator2 map: deterministically decode any 32-byte string into a valid
/// Curve25519 Montgomery u-coordinate in constant time.
pub fn elligator2_decode(representative: &[u8; 32]) -> [u8; 32] {
    let mut masked = *representative;
    // Top 2 bits are random wire padding; clear them to recover r ∈ [0, 2^254).
    masked[31] &= 0x3F;

    let r = Fe::from_bytes(&masked);
    let r2 = r.square();
    let two_r2 = r2.add(&r2);
    let denom = Fe::ONE.add(&two_r2); // 1 + 2*r^2 (never 0 in F_p since -1/2 is non-square)

    let a = Fe::from_u64(MONTGOMERY_A);
    let neg_a = a.neg();
    let d = neg_a.mul(&denom.invert()); // d = -A / (1 + 2*r^2)

    // g(d) = d^3 + A*d^2 + d = d * (d^2 + A*d + 1)
    let gd = d.mul(&d.square().add(&a.mul(&d)).add(&Fe::ONE));
    let (is_square, _) = gd.sqrt();

    let alt_u = d.neg().sub(&a); // -d - A = -2*A*r^2 / (1 + 2*r^2)
    let u = Fe::conditional_select(&alt_u, &d, is_square);
    u.to_bytes()
}

/// Inverse Elligator2 map: attempt to map a Montgomery u-coordinate to a uniform 32-byte
/// representative. Returns `None` if `u` is not in the image of Elligator2 (probability ~1/2).
fn montgomery_u_to_representative(
    u_bytes: &[u8; 32],
    branch: Choice,
    top_two_bits: u8,
) -> Option<[u8; 32]> {
    let u = Fe::from_bytes(u_bytes);
    let a = Fe::from_u64(MONTGOMERY_A);
    let u_plus_a = u.add(&a);

    // Exclude the two degenerate points u == 0 and u == -A (probability ~2^-254).
    if bool::from(u.ct_eq(&Fe::ZERO)) || bool::from(u_plus_a.ct_eq(&Fe::ZERO)) {
        return None;
    }

    let two = Fe::from_u64(2);
    // Branch 0 (g(d) square => u = d):      r^2 = -(u + A) / (2 * u)
    // Branch 1 (g(d) non-square => -d-A=u): r^2 = -u / (2 * (u + A))
    let num = Fe::conditional_select(&u_plus_a.neg(), &u.neg(), branch);
    let den = Fe::conditional_select(&two.mul(&u), &two.mul(&u_plus_a), branch);

    let r2 = num.mul(&den.invert());
    let (is_sq, root) = r2.sqrt();
    if !bool::from(is_sq) {
        return None;
    }

    // Canonicalize `root` into [0, (p - 1) / 2] so its top 2 bits of byte 31 are always 00.
    let canon = root.abs_half_range();
    let mut out = canon.to_bytes();
    debug_assert_eq!(out[31] & 0xC0, 0);
    out[31] |= top_two_bits & 0xC0;
    Some(out)
}

// -----------------------------------------------------------------------------
// Constant-time GF(2^255 - 19) field arithmetic (radix 2^51, 5 limbs)
// -----------------------------------------------------------------------------

const MASK51: u64 = (1u64 << 51) - 1;

/// Field element in GF(2^255 - 19) stored as five 51-bit limbs.
#[derive(Clone, Copy)]
struct Fe([u64; 5]);

impl Fe {
    const ZERO: Self = Self([0, 0, 0, 0, 0]);
    const ONE: Self = Self([1, 0, 0, 0, 0]);

    const fn from_u64(v: u64) -> Self {
        Self([v & MASK51, v >> 51, 0, 0, 0])
    }

    fn from_bytes(bytes: &[u8; 32]) -> Self {
        let load64 = |offset: usize| -> u64 {
            u64::from_le_bytes([
                bytes[offset],
                bytes[offset + 1],
                bytes[offset + 2],
                bytes[offset + 3],
                bytes[offset + 4],
                bytes[offset + 5],
                bytes[offset + 6],
                bytes[offset + 7],
            ])
        };

        let l0 = load64(0) & MASK51;
        let l1 = (load64(6) >> 3) & MASK51;
        let l2 = (load64(12) >> 6) & MASK51;
        let l3 = (load64(19) >> 1) & MASK51;
        let l4 = (load64(24) >> 12) & MASK51;
        Self([l0, l1, l2, l3, l4])
    }

    #[inline]
    fn reduce(mut l: [u64; 5]) -> Self {
        for _ in 0..2 {
            let c0 = l[0] >> 51;
            l[0] &= MASK51;
            l[1] += c0;
            let c1 = l[1] >> 51;
            l[1] &= MASK51;
            l[2] += c1;
            let c2 = l[2] >> 51;
            l[2] &= MASK51;
            l[3] += c2;
            let c3 = l[3] >> 51;
            l[3] &= MASK51;
            l[4] += c3;
            let c4 = l[4] >> 51;
            l[4] &= MASK51;
            l[0] += c4 * 19;
        }
        Self(l)
    }

    /// Canonical little-endian encoding modulo p = 2^255 - 19.
    fn to_bytes(self) -> [u8; 32] {
        let mut l = Self::reduce(self.0).0;

        // Compute q = 1 iff l >= p = 2^255 - 19, else 0.
        let mut q = (l[0] + 19) >> 51;
        q = (l[1] + q) >> 51;
        q = (l[2] + q) >> 51;
        q = (l[3] + q) >> 51;
        q = (l[4] + q) >> 51;

        // Add 19*q and propagate carries; subtracting 2^255 happens by masking l[4] to 51 bits.
        l[0] += 19 * q;
        let c0 = l[0] >> 51;
        l[0] &= MASK51;
        l[1] += c0;
        let c1 = l[1] >> 51;
        l[1] &= MASK51;
        l[2] += c1;
        let c2 = l[2] >> 51;
        l[2] &= MASK51;
        l[3] += c2;
        let c3 = l[3] >> 51;
        l[3] &= MASK51;
        l[4] += c3;
        l[4] &= MASK51;

        let mut out = [0u8; 32];
        // Pack 5×51 = 255 bits into 32 bytes little-endian.
        let w0 = l[0] | (l[1] << 51);
        let w1 = (l[1] >> 13) | (l[2] << 38);
        let w2 = (l[2] >> 26) | (l[3] << 25);
        let w3 = (l[3] >> 39) | (l[4] << 12);
        out[0..8].copy_from_slice(&w0.to_le_bytes());
        out[8..16].copy_from_slice(&w1.to_le_bytes());
        out[16..24].copy_from_slice(&w2.to_le_bytes());
        out[24..32].copy_from_slice(&w3.to_le_bytes());
        out
    }

    fn add(&self, rhs: &Self) -> Self {
        Self::reduce([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
        ])
    }

    fn sub(&self, rhs: &Self) -> Self {
        // Add 2*p to keep every limb strictly positive before reducing.
        const TWO_P0: u64 = 2 * ((1u64 << 51) - 19);
        const TWO_PI: u64 = 2 * ((1u64 << 51) - 1);
        Self::reduce([
            (self.0[0] + TWO_P0) - rhs.0[0],
            (self.0[1] + TWO_PI) - rhs.0[1],
            (self.0[2] + TWO_PI) - rhs.0[2],
            (self.0[3] + TWO_PI) - rhs.0[3],
            (self.0[4] + TWO_PI) - rhs.0[4],
        ])
    }

    fn neg(&self) -> Self {
        Self::ZERO.sub(self)
    }

    fn mul(&self, rhs: &Self) -> Self {
        let a = [
            self.0[0] as u128,
            self.0[1] as u128,
            self.0[2] as u128,
            self.0[3] as u128,
            self.0[4] as u128,
        ];
        let b = [
            rhs.0[0] as u128,
            rhs.0[1] as u128,
            rhs.0[2] as u128,
            rhs.0[3] as u128,
            rhs.0[4] as u128,
        ];
        let b1_19 = b[1] * 19;
        let b2_19 = b[2] * 19;
        let b3_19 = b[3] * 19;
        let b4_19 = b[4] * 19;

        let mut t0 = a[0] * b[0] + a[1] * b4_19 + a[2] * b3_19 + a[3] * b2_19 + a[4] * b1_19;
        let mut t1 = a[0] * b[1] + a[1] * b[0] + a[2] * b4_19 + a[3] * b3_19 + a[4] * b2_19;
        let mut t2 = a[0] * b[2] + a[1] * b[1] + a[2] * b[0] + a[3] * b4_19 + a[4] * b3_19;
        let mut t3 = a[0] * b[3] + a[1] * b[2] + a[2] * b[1] + a[3] * b[0] + a[4] * b4_19;
        let mut t4 = a[0] * b[4] + a[1] * b[3] + a[2] * b[2] + a[3] * b[1] + a[4] * b[0];

        let mask = MASK51 as u128;
        t1 += t0 >> 51;
        t0 &= mask;
        t2 += t1 >> 51;
        t1 &= mask;
        t3 += t2 >> 51;
        t2 &= mask;
        t4 += t3 >> 51;
        t3 &= mask;
        t0 += (t4 >> 51) * 19;
        t4 &= mask;
        t1 += t0 >> 51;
        t0 &= mask;

        Self([t0 as u64, t1 as u64, t2 as u64, t3 as u64, t4 as u64])
    }

    fn square(&self) -> Self {
        self.mul(self)
    }

    fn pow2k(&self, k: u32) -> Self {
        let mut acc = *self;
        for _ in 0..k {
            acc = acc.square();
        }
        acc
    }

    /// Compute `self^(2^250 - 1)` and `self^3` as building blocks for inversion and square roots.
    fn pow_2_250_minus_1(&self) -> (Self, Self) {
        let x2 = self.square().mul(self); // x^3
        let x3 = x2.square().mul(self); // x^7
        let x5 = x3.pow2k(2).mul(&x2); // x^(2^5 - 1)
        let x10 = x5.pow2k(5).mul(&x5); // x^(2^10 - 1)
        let x20 = x10.pow2k(10).mul(&x10); // x^(2^20 - 1)
        let x40 = x20.pow2k(20).mul(&x20); // x^(2^40 - 1)
        let x50 = x40.pow2k(10).mul(&x10); // x^(2^50 - 1)
        let x100 = x50.pow2k(50).mul(&x50); // x^(2^100 - 1)
        let x200 = x100.pow2k(100).mul(&x100); // x^(2^200 - 1)
        let x250 = x200.pow2k(50).mul(&x50); // x^(2^250 - 1)
        (x250, x2)
    }

    /// Multiplicative inverse `self^(p - 2) = self^(2^255 - 21)` (returns 0 for 0).
    fn invert(&self) -> Self {
        let (x250, x3) = self.pow_2_250_minus_1();
        let x11 = self.pow2k(3).mul(&x3); // x^8 * x^3 = x^11
        x250.pow2k(5).mul(&x11)
    }

    /// Principal square root of -1 in GF(2^255 - 19): `2^((p - 1)/4) = 2^(2^253 - 5)`.
    fn sqrt_minus_one() -> Self {
        let two = Self::from_u64(2);
        let (x250, x3) = two.pow_2_250_minus_1();
        // 8 * (2^250 - 1) + 3 = 2^253 - 5 = (p - 1) / 4
        x250.pow2k(3).mul(&x3)
    }

    /// Constant-time square root in GF(2^255 - 19).
    /// Returns `(Choice(1), sqrt)` if `self` is a square, else `(Choice(0), _)`.
    fn sqrt(&self) -> (Choice, Self) {
        let (x250, _) = self.pow_2_250_minus_1();
        // (p + 3) / 8 = 2^252 - 2 = 2 * (2 * (2^250 - 1) + 1)
        let r = x250.square().mul(self).square();
        let r2 = r.square();
        let exact = r2.ct_eq(self);
        let negated = r2.ct_eq(&self.neg());
        let root_alt = r.mul(&Self::sqrt_minus_one());
        let root = Self::conditional_select(&r, &root_alt, negated);
        (exact | negated, root)
    }

    /// Select between `self` and `-self` so the canonical integer value lies in `[0, (p - 1) / 2]`.
    fn abs_half_range(&self) -> Self {
        // (p - 1) / 2 = 2^254 - 10.
        // Compute `self > (p - 1) / 2` in constant time using canonical bytes.
        let b = self.to_bytes();
        // Half-p in little-endian: 2^254 - 10 = [0xF6, 0xFF, ..., 0xFF, 0x3F].
        let mut half_p = [0xFFu8; 32];
        half_p[0] = 0xF6;
        half_p[31] = 0x3F;

        // Constant-time unsigned greater-than check `b > half_p` (MSB to LSB).
        let mut gt: u8 = 0;
        let mut lt: u8 = 0;
        for i in (0..32).rev() {
            let bi = b[i] as i16;
            let hi = half_p[i] as i16;
            let is_gt = (((hi - bi) >> 15) & 1) as u8;
            let is_lt = (((bi - hi) >> 15) & 1) as u8;
            let undecided = 1 ^ (gt | lt);
            gt |= undecided & is_gt;
            lt |= undecided & is_lt;
        }
        Self::conditional_select(self, &self.neg(), Choice::from(gt))
    }
}

impl ConstantTimeEq for Fe {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.to_bytes().ct_eq(&other.to_bytes())
    }
}

impl ConditionallySelectable for Fe {
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        Self([
            u64::conditional_select(&a.0[0], &b.0[0], choice),
            u64::conditional_select(&a.0[1], &b.0[1], choice),
            u64::conditional_select(&a.0[2], &b.0[2], choice),
            u64::conditional_select(&a.0[3], &b.0[3], choice),
            u64::conditional_select(&a.0[4], &b.0[4], choice),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::MaskKeypair;
    use curve25519_dalek::montgomery::MontgomeryPoint;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn field_inversion_and_sqrt_minus_one_are_exact() {
        let i = Fe::sqrt_minus_one();
        assert!(bool::from(i.square().ct_eq(&Fe::ONE.neg())));

        let mut rng = ChaCha20Rng::from_seed([11u8; 32]);
        for _ in 0..200 {
            let mut b = [0u8; 32];
            rng.fill_bytes(&mut b);
            b[31] &= 0x7F;
            let x = Fe::from_bytes(&b);
            if !bool::from(x.ct_eq(&Fe::ZERO)) {
                assert!(bool::from(x.mul(&x.invert()).ct_eq(&Fe::ONE)));
            }
            let x2 = x.square();
            let (ok, root) = x2.sqrt();
            assert!(bool::from(ok));
            assert!(bool::from(root.square().ct_eq(&x2)));
        }
    }

    #[test]
    fn elligator2_round_trips_and_matches_x25519_dh() {
        let mut rng = ChaCha20Rng::from_seed([42u8; 32]);
        let bob = MaskKeypair::generate(&mut rng);

        for _ in 0..250 {
            let eph = ElligatorKeypair::generate(&mut rng);
            let decoded_u = elligator2_decode(eph.representative());
            assert_eq!(decoded_u, *eph.montgomery_u());

            let shared_sender = eph.dh_with_mask(&bob.public_key()).unwrap();
            let shared_receiver = bob.dh_with_montgomery(&decoded_u).unwrap();
            assert_eq!(shared_sender.as_bytes(), shared_receiver.as_bytes());
        }
    }

    #[test]
    fn elligator2_blinds_cofactor_against_subgroup_sigint_distinguisher() {
        // Verify that a passive SIGINT analyst testing whether decoded points lie in the
        // prime-order subgroup cannot distinguish Raven ephemeral keys from uniform random points!
        // Under uniform cofactor blinding, ~7/8 of points have non-trivial torsion (mul by l != 0).
        let mut rng = ChaCha20Rng::from_seed([77u8; 32]);
        let mut non_prime_order = 0usize;
        let trials = 400usize;

        for _ in 0..trials {
            let eph = ElligatorKeypair::generate(&mut rng);
            let u = MontgomeryPoint(elligator2_decode(eph.representative()));
            if let Some(ed) = u.to_edwards(0)
                && !ed.is_torsion_free()
            {
                non_prime_order += 1;
            }
        }

        // Expected ~350 / 400 (87.5%). Require comfortably inside [78%, 95%].
        assert!(
            non_prime_order > 310 && non_prime_order < 385,
            "unexpected torsion distribution: {non_prime_order}/{trials} (expected ~350)"
        );
    }

    #[test]
    fn elligator2_representatives_are_bit_uniform_across_all_256_bits() {
        let mut rng = ChaCha20Rng::from_seed([123u8; 32]);
        let samples = 1000usize;
        let mut bit_ones = [0usize; 256];

        for _ in 0..samples {
            let eph = ElligatorKeypair::generate(&mut rng);
            let repr = eph.representative();
            for byte_idx in 0..32 {
                for bit in 0..8 {
                    if (repr[byte_idx] >> bit) & 1 == 1 {
                        bit_ones[byte_idx * 8 + bit] += 1;
                    }
                }
            }
        }

        // For 1000 samples (mean=500, std≈15.8), 5 sigma is ±80 -> [420, 580].
        for (idx, &count) in bit_ones.iter().enumerate() {
            assert!(
                (420..=580).contains(&count),
                "bit {idx} looks biased: {count}/{samples}"
            );
        }
    }

    #[test]
    fn elligator2_decode_edge_cases_always_land_on_curve25519_and_ignore_top_2_bits() {
        let a = Fe::from_u64(MONTGOMERY_A);
        let mut rng = ChaCha20Rng::from_seed([0xE2u8; 32]);

        // Edge representatives: r = 0, r = 1, r = 2, r = (p - 1)/2, plus 200 arbitrary 32B inputs.
        let mut half_p = [0xFFu8; 32];
        half_p[0] = 0xF6;
        half_p[31] = 0x3F;
        let mut r1 = [0u8; 32];
        r1[0] = 1;
        let mut r2 = [0u8; 32];
        r2[0] = 2;

        let mut cases = vec![[0u8; 32], r1, r2, half_p];
        for _ in 0..200 {
            let mut rand_r = [0u8; 32];
            rng.fill_bytes(&mut rand_r);
            cases.push(rand_r);
        }

        for repr in cases {
            let u_bytes = elligator2_decode(&repr);
            // Changing the top 2 padding bits MUST produce the exact same Montgomery u-coordinate.
            for hi in [0x00u8, 0x40, 0x80, 0xC0] {
                let mut padded = repr;
                padded[31] = (padded[31] & 0x3F) | hi;
                assert_eq!(elligator2_decode(&padded), u_bytes);
            }
            // Verify u lies on Curve25519: g(u) = u^3 + A*u^2 + u MUST be a quadratic residue in GF(p)!
            let u = Fe::from_bytes(&u_bytes);
            let gu = u.mul(&u.square().add(&a.mul(&u)).add(&Fe::ONE));
            let (is_sq, root) = gu.sqrt();
            assert!(bool::from(is_sq), "decoded u not on Curve25519");
            assert!(bool::from(root.square().ct_eq(&gu)));
        }

        // Verify r = 0 specifically: d = -A, g(-A) = -A is non-square (since -A = -486662),
        // or if square u = -A; in Curve25519 g(-A) = -A*(A^2 - A^2 + 1) = -A -> check exact u = 0!
        // Specifically for r = 0: d = -A/(1+0) = -A, alt_u = -d - A = 0.
        // g(-A) = (-A)^3 + A*(-A)^2 - A = -A. Since -486662 is a non-square mod 2^255-19,
        // elligator2_decode(0) MUST return u = 0 (identity/order-2 point).
        assert_eq!(elligator2_decode(&[0u8; 32]), [0u8; 32]);
    }
}
