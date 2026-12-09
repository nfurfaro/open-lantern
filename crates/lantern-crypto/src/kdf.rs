//! Domain-separated BLAKE3 KDF for Open Lantern.

/// Derive a 32-byte key from a domain-separation context string and length-prefixed input slices.
///
/// Each input slice is prefixed with its 4-byte little-endian length so multi-part inputs can
/// never collide across boundaries. Panics if any input slice exceeds `u32::MAX` bytes.
pub fn derive_key(context: &str, parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(context);
    for part in parts {
        let len = u32::try_from(part.len())
            .expect("KDF input part >= 4 GiB")
            .to_le_bytes();
        hasher.update(&len);
        hasher.update(part);
    }
    *hasher.finalize().as_bytes()
}
