//! ChaCha20-Poly1305 AEAD and BLAKE3-SIV nonce-misuse-resistant AEAD helpers for fixed-size
//! white-noise frames and rollback-resilient vault storage.

use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce, Tag};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::CryptoError;
use crate::kdf::derive_key;

/// Detached authentication tag / synthetic IV length in bytes.
pub const AEAD_TAG_LEN: usize = 16;

/// Encrypt `buffer` in-place under `key` and `nonce` with associated data `aad`,
/// returning the 16-byte Poly1305 tag.
pub fn seal_in_place(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    buffer: &mut [u8],
) -> Result<[u8; AEAD_TAG_LEN], CryptoError> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let tag = cipher
        .encrypt_in_place_detached(Nonce::from_slice(nonce), aad, buffer)
        .map_err(|_| CryptoError::AeadFailure)?;
    let mut out = [0u8; AEAD_TAG_LEN];
    out.copy_from_slice(tag.as_slice());
    Ok(out)
}

/// Authenticate and decrypt `buffer` in-place using `key`, `nonce`, `aad`, and detached `tag`.
pub fn open_in_place(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    buffer: &mut [u8],
    tag: &[u8; AEAD_TAG_LEN],
) -> Result<(), CryptoError> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    cipher
        .decrypt_in_place_detached(
            Nonce::from_slice(nonce),
            aad,
            buffer,
            Tag::from_slice(tag),
        )
        .map_err(|_| CryptoError::AeadFailure)
}

/// Compute the 16-byte keyed BLAKE3 Synthetic IV over length-delimited `(nonce_seed, aad, plaintext)`.
fn compute_siv_tag(
    siv_mac_key: &[u8; 32],
    nonce_seed: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> [u8; AEAD_TAG_LEN] {
    let mut hasher = blake3::Hasher::new_keyed(siv_mac_key);
    hasher.update(b"blackfeather-v1-siv-tag");
    hasher.update(nonce_seed);
    hasher.update(&(aad.len() as u64).to_le_bytes());
    hasher.update(aad);
    hasher.update(&(plaintext.len() as u64).to_le_bytes());
    hasher.update(plaintext);
    let digest = hasher.finalize();
    let mut tag = [0u8; AEAD_TAG_LEN];
    tag.copy_from_slice(&digest.as_bytes()[..AEAD_TAG_LEN]);
    tag
}

/// Apply RFC 8439 ChaCha20 keystream (counter = 1) derived from `(siv_enc_key, siv_tag)` in-place.
/// Because ChaCha20 XOR is involutive, the same operation encrypts and decrypts.
fn apply_siv_chacha20_stream(
    siv_enc_key: &[u8; 32],
    siv_tag: &[u8; AEAD_TAG_LEN],
    buffer: &mut [u8],
) -> Result<(), CryptoError> {
    let mut msg_key = derive_key("blackfeather-v1-siv-msg-key", &[siv_enc_key, siv_tag]);
    let mut msg_nonce_full = derive_key("blackfeather-v1-siv-msg-nonce", &[siv_enc_key, siv_tag]);
    let mut msg_nonce = [0u8; 12];
    msg_nonce.copy_from_slice(&msg_nonce_full[..12]);
    msg_nonce_full.zeroize();

    let cipher = ChaCha20Poly1305::new(Key::from_slice(&msg_key));
    let res = cipher
        .encrypt_in_place_detached(Nonce::from_slice(&msg_nonce), &[], buffer)
        .map(|_| ())
        .map_err(|_| CryptoError::AeadFailure);

    msg_key.zeroize();
    msg_nonce.zeroize();
    res
}

/// Nonce-misuse-resistant BLAKE3-SIV-ChaCha20 AEAD encryption (`16B` synthetic IV tag, zero extra
/// wire overhead).
///
/// Even if `(key, nonce_seed)` is ever reused after a vault-backup or VM snapshot rollback, any
/// distinct `(aad, plaintext)` produces an independent 128-bit synthetic IV and therefore an
/// independent ChaCha20 keystream—eliminating plaintext XOR leakage and Poly1305 key forgery.
pub fn seal_siv_in_place(
    key: &[u8; 32],
    nonce_seed: &[u8; 12],
    aad: &[u8],
    buffer: &mut [u8],
) -> Result<[u8; AEAD_TAG_LEN], CryptoError> {
    let mut siv_mac_key = derive_key("blackfeather-v1-siv-mac", &[key]);
    let mut siv_enc_key = derive_key("blackfeather-v1-siv-enc", &[key]);

    let siv_tag = compute_siv_tag(&siv_mac_key, nonce_seed, aad, buffer);
    let res = apply_siv_chacha20_stream(&siv_enc_key, &siv_tag, buffer);

    siv_mac_key.zeroize();
    siv_enc_key.zeroize();
    res?;
    Ok(siv_tag)
}

/// Authenticate and decrypt a BLAKE3-SIV-ChaCha20 ciphertext in-place.
///
/// Verifies the 16-byte synthetic IV in constant time and zeroizes `buffer` on authentication
/// failure so unauthenticated plaintext never leaks to callers.
pub fn open_siv_in_place(
    key: &[u8; 32],
    nonce_seed: &[u8; 12],
    aad: &[u8],
    buffer: &mut [u8],
    tag: &[u8; AEAD_TAG_LEN],
) -> Result<(), CryptoError> {
    let mut siv_mac_key = derive_key("blackfeather-v1-siv-mac", &[key]);
    let mut siv_enc_key = derive_key("blackfeather-v1-siv-enc", &[key]);

    let dec_res = apply_siv_chacha20_stream(&siv_enc_key, tag, buffer);
    if dec_res.is_err() {
        buffer.zeroize();
        siv_mac_key.zeroize();
        siv_enc_key.zeroize();
        return Err(CryptoError::AeadFailure);
    }

    let expected = compute_siv_tag(&siv_mac_key, nonce_seed, aad, buffer);
    siv_mac_key.zeroize();
    siv_enc_key.zeroize();

    if !bool::from(expected.ct_eq(tag)) {
        buffer.zeroize();
        return Err(CryptoError::AeadFailure);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_tamper_rejection() {
        let key = [0x5Au8; 32];
        let nonce = [0x12u8; 12];
        let aad = b"blinded-tag-8b";
        let plaintext = b"hello raven trust anchor";
        let mut buf = plaintext.to_vec();

        let tag = seal_in_place(&key, &nonce, aad, &mut buf).unwrap();
        assert_ne!(&buf[..], plaintext);

        // Wrong AAD must fail.
        let mut bad_aad_buf = buf.clone();
        assert_eq!(
            open_in_place(&key, &nonce, b"wrong-aad", &mut bad_aad_buf, &tag),
            Err(CryptoError::AeadFailure)
        );

        // Bit flip in ciphertext must fail.
        let mut flipped = buf.clone();
        flipped[0] ^= 0x01;
        assert_eq!(
            open_in_place(&key, &nonce, aad, &mut flipped, &tag),
            Err(CryptoError::AeadFailure)
        );

        // Valid open succeeds.
        open_in_place(&key, &nonce, aad, &mut buf, &tag).unwrap();
        assert_eq!(&buf[..], plaintext);
    }

    #[test]
    fn siv_round_trip_tamper_zeroize_and_nonce_reuse_resistance() {
        let key = [0xA7u8; 32];
        let reused_nonce = [0x33u8; 12];
        let aad = b"mode-a-rollback-aad";

        let pt1 = b"first message before backup rollback____";
        let pt2 = b"second message after backup rollback!!!!";
        let mut ct1 = pt1.to_vec();
        let mut ct2 = pt2.to_vec();

        // Encrypt TWO distinct messages under the EXACT SAME (key, nonce, aad):
        let tag1 = seal_siv_in_place(&key, &reused_nonce, aad, &mut ct1).unwrap();
        let tag2 = seal_siv_in_place(&key, &reused_nonce, aad, &mut ct2).unwrap();

        // SIV tags MUST differ, and ciphertext XOR MUST NOT equal plaintext XOR!
        assert_ne!(tag1, tag2);
        let ct_xor: Vec<u8> = ct1.iter().zip(&ct2).map(|(a, b)| a ^ b).collect();
        let pt_xor: Vec<u8> = pt1.iter().zip(pt2).map(|(a, b)| a ^ b).collect();
        assert_ne!(ct_xor, pt_xor);

        // Tamper rejection MUST zeroize buffer on failure.
        let mut tampered = ct1.clone();
        tampered[5] ^= 0x80;
        assert_eq!(
            open_siv_in_place(&key, &reused_nonce, aad, &mut tampered, &tag1),
            Err(CryptoError::AeadFailure)
        );
        assert!(tampered.iter().all(|&b| b == 0));

        // Wrong AAD & wrong nonce_seed MUST fail and zeroize.
        let mut bad_aad = ct1.clone();
        assert_eq!(
            open_siv_in_place(&key, &reused_nonce, b"other-aad", &mut bad_aad, &tag1),
            Err(CryptoError::AeadFailure)
        );
        assert!(bad_aad.iter().all(|&b| b == 0));

        let mut bad_nonce = ct1.clone();
        assert_eq!(
            open_siv_in_place(&key, &[0x34u8; 12], aad, &mut bad_nonce, &tag1),
            Err(CryptoError::AeadFailure)
        );
        assert!(bad_nonce.iter().all(|&b| b == 0));

        // Valid openings recover exact plaintexts.
        open_siv_in_place(&key, &reused_nonce, aad, &mut ct1, &tag1).unwrap();
        open_siv_in_place(&key, &reused_nonce, aad, &mut ct2, &tag2).unwrap();
        assert_eq!(&ct1[..], pt1);
        assert_eq!(&ct2[..], pt2);
    }
}
