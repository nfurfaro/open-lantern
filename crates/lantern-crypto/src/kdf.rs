//! Domain-separated BLAKE3 KDFs, rotating blinded routing tags, and PQ-PSK helpers.

use zeroize::Zeroize;

/// Derive a 32-byte key from a domain-separation context string and length-prefixed input slices.
///
/// Each input slice is prefixed with its 4-byte little-endian length so multi-part
/// inputs can never collide across boundaries.
pub fn derive_key(context: &str, parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(context);
    for part in parts {
        let len = (part.len() as u32).to_le_bytes();
        hasher.update(&len);
        hasher.update(part);
    }
    *hasher.finalize().as_bytes()
}

/// Derive a one-time 8-byte blinded routing tag from a secret tag key, domain label, and counter.
pub fn derive_tag8(tag_key: &[u8; 32], domain: &str, counter: u64) -> [u8; 8] {
    let mut hasher = blake3::Hasher::new_keyed(tag_key);
    let dlen = (domain.len() as u32).to_le_bytes();
    hasher.update(&dlen);
    hasher.update(domain.as_bytes());
    hasher.update(&counter.to_le_bytes());
    let hash = hasher.finalize();
    let mut out = [0u8; 8];
    out.copy_from_slice(&hash.as_bytes()[..8]);
    out
}

/// Derive the initial 8-byte Mode A reply routing tag for a 1-way Signet Scroll handshake.
///
/// The issuer pre-inserts this tag into their Mode A lookup table when printing/exporting a
/// Signet Scroll, allowing the recipient's very first reply to route in O(1) without ambiguity
/// and with full post-quantum PSK protection from packet #1.
pub fn derive_signet_reply_tag(signet_pq_psk: &[u8; 32]) -> [u8; 8] {
    derive_tag8(signet_pq_psk, "blackfeather-v1-signet-reply-tag", 0)
}

/// Combine two 256-bit Signet PSKs in a canonical, order-independent way for mutual in-person scans.
pub fn combine_mutual_psks(psk_a: &[u8; 32], psk_b: &[u8; 32]) -> [u8; 32] {
    let (first, second) = if psk_a <= psk_b {
        (psk_a, psk_b)
    } else {
        (psk_b, psk_a)
    };
    derive_key("blackfeather-v1-mutual-signet-psk", &[first, second])
}

/// Deterministically derive a rotating 256-bit WireGuard `PresharedKey` from the Raven PQ root
/// and an exported ratchet secret — zero extra wire bytes needed.
pub fn derive_wireguard_pq_psk(
    root_psk: &[u8; 32],
    ratchet_export: &[u8; 32],
    epoch: u32,
) -> [u8; 32] {
    derive_key(
        "blackfeather-v1-wireguard-pq-psk",
        &[root_psk, ratchet_export, &epoch.to_le_bytes()],
    )
}

/// Advance a Double Ratchet root key with a DH shared secret and optional post-quantum PSK.
///
/// Returns `(new_root_key, new_chain_key, new_header_key)`.
pub fn kdf_root_step(
    root_key: &[u8; 32],
    dh_shared: &[u8; 32],
    extra_psk: Option<&[u8; 32]>,
) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let mut hasher = blake3::Hasher::new_derive_key("blackfeather-v1-ratchet-root-step");
    hasher.update(root_key);
    hasher.update(dh_shared);
    if let Some(psk) = extra_psk {
        hasher.update(&[1u8]);
        hasher.update(psk);
    } else {
        hasher.update(&[0u8]);
    }
    let mut reader = hasher.finalize_xof();
    let mut out = [0u8; 96];
    reader.fill(&mut out);

    let mut new_root = [0u8; 32];
    let mut new_chain = [0u8; 32];
    let mut new_header = [0u8; 32];
    new_root.copy_from_slice(&out[0..32]);
    new_chain.copy_from_slice(&out[32..64]);
    new_header.copy_from_slice(&out[64..96]);
    out.zeroize();

    (new_root, new_chain, new_header)
}

/// Advance a symmetric sending/receiving chain by one step.
///
/// Returns `(next_chain_key, message_key, message_nonce)`.
pub fn kdf_chain_step(chain_key: &[u8; 32]) -> ([u8; 32], [u8; 32], [u8; 12]) {
    let mut hasher = blake3::Hasher::new_derive_key("blackfeather-v1-ratchet-chain-step");
    hasher.update(chain_key);
    let mut reader = hasher.finalize_xof();
    let mut out = [0u8; 76];
    reader.fill(&mut out);

    let mut next_chain = [0u8; 32];
    let mut msg_key = [0u8; 32];
    let mut nonce = [0u8; 12];
    next_chain.copy_from_slice(&out[0..32]);
    msg_key.copy_from_slice(&out[32..64]);
    nonce.copy_from_slice(&out[64..76]);
    out.zeroize();

    (next_chain, msg_key, nonce)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mutual_psk_is_order_independent() {
        let a = [0x11u8; 32];
        let b = [0x22u8; 32];
        assert_eq!(combine_mutual_psks(&a, &b), combine_mutual_psks(&b, &a));
        assert_ne!(combine_mutual_psks(&a, &b), a);
    }

    #[test]
    fn tags_are_unique_across_counters_and_domains() {
        let key = [0x42u8; 32];
        let t0 = derive_tag8(&key, "send", 0);
        let t1 = derive_tag8(&key, "send", 1);
        let t0_other = derive_tag8(&key, "recv", 0);
        assert_ne!(t0, t1);
        assert_ne!(t0, t0_other);
    }

    #[test]
    fn wireguard_psk_rotates_cleanly_per_epoch() {
        let root = [0xAAu8; 32];
        let ratchet = [0xBBu8; 32];
        let e0 = derive_wireguard_pq_psk(&root, &ratchet, 0);
        let e1 = derive_wireguard_pq_psk(&root, &ratchet, 1);
        assert_ne!(e0, e1);
    }
}
