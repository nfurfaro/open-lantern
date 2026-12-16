//! Ed25519 signing identity keys (`MaskKeypair`, `MaskPublicKey`, `MaskId`) for Open Lantern.

use curve25519_dalek::MontgomeryPoint;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use rand_core::{CryptoRng, RngCore};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::CryptoError;
use crate::kdf::derive_key;

/// 16-byte compact Mask identifier: `BLAKE3_derive("blackfeather-v1-mask-id", mask_pk)[0..16]`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MaskId(pub [u8; 16]);

impl core::fmt::Debug for MaskId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "MaskId(")?;
        for b in &self.0[..4] {
            write!(f, "{b:02x}")?;
        }
        write!(f, "..)")
    }
}

/// 32-byte canonical Ed25519 public key.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct MaskPublicKey(pub [u8; 32]);

impl MaskPublicKey {
    /// Parse and validate a non-weak canonical Ed25519 public key from 32 bytes
    /// (rejecting off-curve encodings, the identity point, and small-order 8-torsion points).
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, CryptoError> {
        let vk = VerifyingKey::from_bytes(&bytes).map_err(|_| CryptoError::InvalidPublicKey)?;
        if vk.is_weak() {
            return Err(CryptoError::InvalidPublicKey);
        }
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Derive the 16-byte compact Mask identifier.
    pub fn mask_id(&self) -> MaskId {
        let h = derive_key("blackfeather-v1-mask-id", &[&self.0]);
        let mut id = [0u8; 16];
        id.copy_from_slice(&h[..16]);
        MaskId(id)
    }

    /// Birational Ed25519 -> Montgomery Curve25519 u-coordinate (for X25519 key agreement).
    pub fn to_montgomery_bytes(&self) -> Result<[u8; 32], CryptoError> {
        let vk = VerifyingKey::from_bytes(&self.0).map_err(|_| CryptoError::InvalidPublicKey)?;
        Ok(vk.to_montgomery().to_bytes())
    }
}

impl core::fmt::Debug for MaskPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "MaskPublicKey(")?;
        for b in &self.0[..4] {
            write!(f, "{b:02x}")?;
        }
        write!(f, "..)")
    }
}

/// 32-byte Ed25519 signing keypair.
pub struct MaskKeypair {
    signing: SigningKey,
}

impl MaskKeypair {
    /// Generate a fresh random keypair using an explicit CSPRNG.
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        let kp = Self::from_seed(seed);
        seed.zeroize();
        kp
    }

    /// Construct from a 32-byte Ed25519 secret seed.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            signing: SigningKey::from_bytes(&seed),
        }
    }

    /// Public 32-byte Ed25519 key.
    pub fn public_key(&self) -> MaskPublicKey {
        MaskPublicKey(self.signing.verifying_key().to_bytes())
    }

    /// 16-byte compact Mask identifier.
    pub fn mask_id(&self) -> MaskId {
        self.public_key().mask_id()
    }

    /// Clamped Ed25519 expanded scalar bytes (for birational X25519 key agreement).
    /// Callers MUST zeroize the returned buffer after use.
    pub fn to_ed25519_scalar_bytes(&self) -> [u8; 32] {
        self.signing.to_scalar_bytes()
    }

    /// Birational X25519 ECDH shared secret with a validated non-weak Ed25519 peer public key
    /// (`D13` `HubLinkGrantV1` key agreement). Rejects all-zero low-order shared secrets.
    pub fn x25519_ecdh(&self, peer: &MaskPublicKey) -> Result<[u8; 32], CryptoError> {
        let peer_mont = peer.to_montgomery_bytes()?;
        let mut scalar = self.to_ed25519_scalar_bytes();
        let shared = MontgomeryPoint(peer_mont).mul_clamped(scalar).to_bytes();
        scalar.zeroize();
        if bool::from(shared.ct_eq(&[0u8; 32])) {
            return Err(CryptoError::InvalidPublicKey);
        }
        Ok(shared)
    }

    /// Produce a domain-separated Ed25519 signature over `message`.
    pub fn sign_domain(&self, domain: &str, message: &[u8]) -> [u8; 64] {
        let pk = self.public_key();
        let digest = derive_key(domain, &[pk.as_bytes(), message]);
        self.signing.sign(&digest).to_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v2::{sign_domain_v2, verify_domain_v2};
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn ed25519_domain_signatures_and_weak_key_rejection() {
        let mut rng = ChaCha20Rng::from_seed([7u8; 32]);
        let alice = MaskKeypair::generate(&mut rng);
        let sig = sign_domain_v2(&alice, "lantern-test-domain", b"hello-lantern");
        verify_domain_v2(
            &alice.public_key(),
            "lantern-test-domain",
            b"hello-lantern",
            &sig,
        )
        .unwrap();
        assert_eq!(
            verify_domain_v2(&alice.public_key(), "wrong-domain", b"hello-lantern", &sig),
            Err(CryptoError::InvalidSignature)
        );

        let mut ed_identity = [0u8; 32];
        ed_identity[0] = 1;
        assert_eq!(
            MaskPublicKey::from_bytes(ed_identity),
            Err(CryptoError::InvalidPublicKey)
        );

        let bob = MaskKeypair::generate(&mut rng);
        let carol = MaskKeypair::generate(&mut rng);
        let s_ab = alice.x25519_ecdh(&bob.public_key()).unwrap();
        let s_ba = bob.x25519_ecdh(&alice.public_key()).unwrap();
        let s_ac = alice.x25519_ecdh(&carol.public_key()).unwrap();
        assert_eq!(s_ab, s_ba);
        assert_ne!(s_ab, [0u8; 32]);
        assert_ne!(s_ab, s_ac);
    }
}
