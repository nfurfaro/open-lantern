//! Sovereign Root Seed, compartmentalized Unified 32-byte Mask keys (Ed25519 ↔ X25519),
//! and KERI-style 16-byte pre-rotation commitments.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand_core::{CryptoRng, RngCore};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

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

/// 16-byte KERI-style pre-rotation commitment to the next offline Mask public key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PreRotationHash(pub [u8; 16]);

/// 32-byte post-quantum hash-preimage burn commitment:
/// `BLAKE3_derive("blackfeather-v1-pq-burn", &[secret.as_bytes()])`.
///
/// Anchored alongside a Mask so the Mask can be revoked with a single 53-byte hash preimage
/// (`PqBlackFeatherBurn`) requiring zero Ed25519 math.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PqBurnCommitment(pub [u8; 32]);

impl PqBurnCommitment {
    /// Construct a commitment from 32 raw bytes.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Access the raw 32-byte commitment digest.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Constant-time check that `secret` is the preimage of this burn commitment.
    pub fn matches_secret(&self, secret: &PqBurnSecret) -> bool {
        let derived = secret.commitment();
        bool::from(derived.0.ct_eq(&self.0))
    }
}

/// 32-byte cold secret preimage for a Post-Quantum Black Feather Burn Token (`blackfeather-v1-pq-burn`),
/// automatically zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PqBurnSecret([u8; 32]);

impl PqBurnSecret {
    /// Generate a fresh random 256-bit post-quantum burn secret using an explicit CSPRNG.
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let mut bytes = [0u8; 32];
        rng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    /// Reconstruct a burn secret from 32 raw bytes.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Access the raw 32-byte burn secret (e.g., for cold backup or revealing in a burn notice).
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Derive the public 32-byte post-quantum burn commitment for this secret.
    pub fn commitment(&self) -> PqBurnCommitment {
        PqBurnCommitment(derive_key("blackfeather-v1-pq-burn", &[self.as_bytes()]))
    }
}

/// 32-byte shared Diffie-Hellman secret, automatically zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SharedSecret(pub [u8; 32]);

impl SharedSecret {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// 32-byte master cold root seed from which unlinkable compartmentalized Masks are derived.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct RootSeed([u8; 32]);

impl RootSeed {
    /// Generate a fresh random 256-bit Root Seed.
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let mut bytes = [0u8; 32];
        rng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    /// Reconstruct a Root Seed from raw bytes (e.g., recovered from a cold Scroll or Shamir shards).
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Access raw root seed bytes (for cold backup / Shamir splitting).
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Derive a compartmentalized Mask keypair for `domain_salt` (e.g., `b"family"`, `b"local-mesh"`).
    /// Generation `0` is the initial active Mask; generation `1` is its KERI pre-rotation successor.
    pub fn derive_mask(&self, domain_salt: &[u8], generation: u32) -> MaskKeypair {
        let mut seed = derive_key(
            "blackfeather-v1-mask-seed",
            &[&self.0, domain_salt, &generation.to_le_bytes()],
        );
        let kp = MaskKeypair::from_seed(seed);
        seed.zeroize();
        kp
    }
}

/// 32-byte Unified Mask public key (canonical Ed25519 encoding, birationally convertible to X25519).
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

    /// Compute the 16-byte KERI pre-rotation hash commitment for this public key.
    pub fn pre_rotation_commitment(&self) -> PreRotationHash {
        let h = derive_key("blackfeather-v1-pre-rotation", &[&self.0]);
        let mut out = [0u8; 16];
        out.copy_from_slice(&h[..16]);
        PreRotationHash(out)
    }

    /// Verify that this public key satisfies a previously committed KERI pre-rotation hash.
    pub fn matches_pre_rotation(&self, commitment: &PreRotationHash) -> bool {
        self.pre_rotation_commitment()
            .0
            .ct_eq(&commitment.0)
            .into()
    }

    /// Convert this Ed25519 public key into its corresponding Montgomery X25519 u-coordinate.
    pub fn to_x25519_bytes(&self) -> Result<[u8; 32], CryptoError> {
        let vk = VerifyingKey::from_bytes(&self.0).map_err(|_| CryptoError::InvalidPublicKey)?;
        Ok(vk.to_montgomery().to_bytes())
    }

    /// Verify a domain-separated Ed25519 signature over `message`.
    pub fn verify_domain(
        &self,
        domain: &str,
        message: &[u8],
        sig_bytes: &[u8; 64],
    ) -> Result<(), CryptoError> {
        let vk = VerifyingKey::from_bytes(&self.0).map_err(|_| CryptoError::InvalidPublicKey)?;
        let digest = derive_key(domain, &[&self.0, message]);
        let sig = Signature::from_bytes(sig_bytes);
        vk.verify(&digest, &sig)
            .map_err(|_| CryptoError::InvalidSignature)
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

/// Unified 32-byte Mask keypair supporting both domain-separated Ed25519 signing and X25519 DH.
pub struct MaskKeypair {
    signing: SigningKey,
}

impl MaskKeypair {
    /// Generate a fresh random standalone Mask keypair.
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

    /// Public 32-byte unified Mask key.
    pub fn public_key(&self) -> MaskPublicKey {
        MaskPublicKey(self.signing.verifying_key().to_bytes())
    }

    /// 16-byte compact Mask identifier.
    pub fn mask_id(&self) -> MaskId {
        self.public_key().mask_id()
    }

    /// Produce a domain-separated Ed25519 signature over `message`.
    ///
    /// Signs `BLAKE3_derive(domain, [pk, message])` so signatures are strictly bound to both
    /// protocol context and signer identity, preventing cross-protocol signature misuse.
    pub fn sign_domain(&self, domain: &str, message: &[u8]) -> [u8; 64] {
        let pk = self.public_key();
        let digest = derive_key(domain, &[pk.as_bytes(), message]);
        self.signing.sign(&digest).to_bytes()
    }

    /// Perform X25519 Diffie-Hellman against another Mask's unified public key.
    pub fn dh(&self, peer: &MaskPublicKey) -> Result<SharedSecret, CryptoError> {
        let peer_x = peer.to_x25519_bytes()?;
        self.dh_with_montgomery(&peer_x)
    }

    /// Perform X25519 Diffie-Hellman against a raw Montgomery u-coordinate
    /// (e.g., an Elligator2-decoded ephemeral public key).
    pub fn dh_with_montgomery(&self, peer_u: &[u8; 32]) -> Result<SharedSecret, CryptoError> {
        let mut scalar = self.signing.to_scalar_bytes();
        let secret = X25519StaticSecret::from(scalar);
        scalar.zeroize();

        let shared = secret.diffie_hellman(&X25519PublicKey::from(*peer_u));
        let bytes = shared.to_bytes();
        let zero = [0u8; 32];
        if bool::from(bytes.ct_eq(&zero)) {
            return Err(CryptoError::LowOrderPoint);
        }
        Ok(SharedSecret(bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn unified_ed25519_x25519_dh_and_signatures_work() {
        let mut rng = ChaCha20Rng::from_seed([7u8; 32]);
        let alice = MaskKeypair::generate(&mut rng);
        let bob = MaskKeypair::generate(&mut rng);

        // DH symmetry via birational Ed25519 -> X25519 conversion.
        let s_ab = alice.dh(&bob.public_key()).unwrap();
        let s_ba = bob.dh(&alice.public_key()).unwrap();
        assert_eq!(s_ab.as_bytes(), s_ba.as_bytes());

        // Domain-separated signature verification.
        let sig = alice.sign_domain("blackfeather-v1-claim", b"wg-endpoint-claim");
        alice
            .public_key()
            .verify_domain("blackfeather-v1-claim", b"wg-endpoint-claim", &sig)
            .unwrap();

        // Wrong domain must fail.
        assert_eq!(
            alice
                .public_key()
                .verify_domain("blackfeather-v1-revoke", b"wg-endpoint-claim", &sig),
            Err(CryptoError::InvalidSignature)
        );
    }

    #[test]
    fn compartmentalized_masks_and_keri_pre_rotation() {
        let mut rng = ChaCha20Rng::from_seed([99u8; 32]);
        let root = RootSeed::generate(&mut rng);

        let family_0 = root.derive_mask(b"family", 0);
        let family_1 = root.derive_mask(b"family", 1);
        let mesh_0 = root.derive_mask(b"local-mesh", 0);

        // Personas across domains are distinct & unlinkable.
        assert_ne!(family_0.public_key(), mesh_0.public_key());
        assert_ne!(family_0.public_key(), family_1.public_key());

        // KERI pre-rotation commitment verifies exact next generation key.
        let commitment = family_1.public_key().pre_rotation_commitment();
        assert!(family_1.public_key().matches_pre_rotation(&commitment));
        assert!(!family_0.public_key().matches_pre_rotation(&commitment));
        assert!(!mesh_0.public_key().matches_pre_rotation(&commitment));
    }

    #[test]
    fn low_order_montgomery_point_is_rejected() {
        let mut rng = ChaCha20Rng::from_seed([3u8; 32]);
        let alice = MaskKeypair::generate(&mut rng);
        assert_eq!(
            alice.dh_with_montgomery(&[0u8; 32]).err(),
            Some(CryptoError::LowOrderPoint)
        );

        // Identity point `[1, 0, ..., 0]` and order-2 point `[0xEC, 0xFF, ..., 0x7F]` MUST be rejected by `MaskPublicKey::from_bytes`!
        let mut ed_identity = [0u8; 32];
        ed_identity[0] = 1;
        assert_eq!(
            MaskPublicKey::from_bytes(ed_identity),
            Err(CryptoError::InvalidPublicKey)
        );
        let mut order2 = [0xFFu8; 32];
        order2[0] = 0xEC;
        order2[31] = 0x7F;
        assert_eq!(
            MaskPublicKey::from_bytes(order2),
            Err(CryptoError::InvalidPublicKey)
        );
    }

    #[test]
    fn pq_burn_secret_and_commitment_verify_in_constant_time_and_zeroize() {
        let mut rng = ChaCha20Rng::from_seed([42u8; 32]);
        let mut secret = PqBurnSecret::generate(&mut rng);
        let commitment = secret.commitment();

        // Commitment matches exact domain-separated BLAKE3 derivation.
        let expected = derive_key("blackfeather-v1-pq-burn", &[secret.as_bytes()]);
        assert_eq!(commitment.as_bytes(), &expected);
        assert_eq!(PqBurnCommitment::from_bytes(expected), commitment);

        // Matching secret succeeds; reconstructed secret succeeds.
        assert!(commitment.matches_secret(&secret));
        let cloned = PqBurnSecret::from_bytes(*secret.as_bytes());
        assert!(commitment.matches_secret(&cloned));

        // 1-bit flip in secret must fail commitment check.
        let mut wrong_bytes = *secret.as_bytes();
        wrong_bytes[0] ^= 0x01;
        let wrong_secret = PqBurnSecret::from_bytes(wrong_bytes);
        assert!(!commitment.matches_secret(&wrong_secret));
        assert_ne!(wrong_secret.commitment(), commitment);

        // Explicit zeroize clears secret material.
        secret.zeroize();
        assert_eq!(secret.as_bytes(), &[0u8; 32]);
        assert!(!commitment.matches_secret(&secret));
    }
}
