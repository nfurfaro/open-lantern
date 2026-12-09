//! Protocol v2 AEAD (`BLAKE3-SIV-ChaCha20`) and strict domain-separated Ed25519 signatures.

use ed25519_dalek::{Signature, VerifyingKey};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::identity::{MaskKeypair, MaskPublicKey};
use crate::kdf::derive_key;
use crate::{AEAD_TAG_LEN, CryptoError};

pub const DOMAIN_V2_SIV_MAC: &str = "blackfeather-v2-siv-mac";
pub const DOMAIN_V2_SIV_ENC: &str = "blackfeather-v2-siv-enc";
pub const DOMAIN_V2_SIV_NONCE: &str = "blackfeather-v2-siv-nonce";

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

/// Nonce-misuse-resistant v2 `BLAKE3-SIV-ChaCha20` encryption.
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

/// Authenticate and decrypt a v2 `BLAKE3-SIV-ChaCha20` ciphertext in-place.
/// Zeroizes `buffer` on authentication failure.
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

/// Produce a v2 domain-separated Ed25519 signature over `message`.
pub fn sign_domain_v2(signer: &MaskKeypair, domain: &str, message: &[u8]) -> [u8; 64] {
    signer.sign_domain(domain, message)
}

/// Strictly verify a v2 domain-separated Ed25519 signature via `VerifyingKey::verify_strict`.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc8439_chacha20_block_and_siv_v2_roundtrip() {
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

        let pt = b"open-lantern civic vault payload";
        let mut buf = pt.to_vec();
        let tag = seal_siv_v2_in_place(&key, &nonce, b"aad", &mut buf).unwrap();
        let mut tampered = buf.clone();
        tampered[0] ^= 1;
        assert_eq!(
            open_siv_v2_in_place(&key, &nonce, b"aad", &mut tampered, &tag),
            Err(CryptoError::AeadFailure)
        );
        assert!(tampered.iter().all(|&b| b == 0));

        open_siv_v2_in_place(&key, &nonce, b"aad", &mut buf, &tag).unwrap();
        assert_eq!(&buf[..], pt);
    }
}
