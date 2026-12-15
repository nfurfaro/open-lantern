//! Pure deterministic Luby Transform (LT) XOR Fountain Carousel Codec for air-gapped QR transfer
//! of encrypted `.bfferry` / `.lantern-sync` bundles (`<= 256 B` binary droplets).
//!
//! Strictly pure and deterministic (`AGENTS.md`):
//! - `#![forbid(unsafe_code)]`
//! - Zero `HashMap`/`HashSet` (`BTreeMap`/`BTreeSet` only)
//! - Zero floating-point math, zero wall-clock calls, zero ambient RNG
//! - Incremental GF(2) Reduced Row-Echelon Form (RREF) peeling decoder bounded strictly to `<= K` pivot rows.

use std::collections::{BTreeMap, BTreeSet};

use lantern_crypto::derive_key;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Domain-separation context for `bundle_tag4` integrity tag.
pub const DOMAIN_V2_OPS_FOUNTAIN_TAG: &str = "lantern-v1-ops-fountain-tag";
/// Domain-separation context for BLAKE3-derived Robust Soliton droplet degree.
pub const DOMAIN_V2_OPS_FOUNTAIN_DEGREE: &str = "lantern-v1-ops-fountain-degree";
/// Domain-separation context for BLAKE3-derived sparse source-block indices.
pub const DOMAIN_V2_OPS_FOUNTAIN_INDEX: &str = "lantern-v1-ops-fountain-index";

/// Wire magic/version byte for [`FountainDropletV1`] (`0x46` = `'F'`).
pub const FOUNTAIN_DROPLET_TAG_V1: u8 = 0x46;
/// Fixed binary header size of [`FountainDropletV1`]:
/// `[tag (1B) | bundle_tag4 (4B) | total_len (4B LE) | chunk_size (2B LE) | seed (4B LE)] = 15B`.
pub const FOUNTAIN_DROPLET_HEADER_LEN: usize = 1 + 4 + 4 + 2 + 4;
/// Hard ceiling on encoded [`FountainDropletV1`] wire length for dense mobile QR / Aztec scanning (`256B`).
pub const MAX_FOUNTAIN_DROPLET_LEN: usize = 256;
/// Maximum `chunk_size` fitting inside [`MAX_FOUNTAIN_DROPLET_LEN`] (`256 - 15 = 241B`).
pub const MAX_FOUNTAIN_CHUNK_SIZE: u16 =
    (MAX_FOUNTAIN_DROPLET_LEN - FOUNTAIN_DROPLET_HEADER_LEN) as u16;
/// Default QR carousel chunk payload size (`224B` payload + `15B` header = `239B <= 256B`).
pub const DEFAULT_FOUNTAIN_CHUNK_SIZE: u16 = 224;
/// Hard ceiling on reconstructed bundle byte length (`4 MiB`, matching `MAX_FERRY_DECOMPRESSED_LEN`).
pub const MAX_FOUNTAIN_BUNDLE_LEN: usize = 4 * 1024 * 1024;

const _: () = assert!(
    FOUNTAIN_DROPLET_HEADER_LEN + (MAX_FOUNTAIN_CHUNK_SIZE as usize) <= MAX_FOUNTAIN_DROPLET_LEN,
    "max-chunk FountainDropletV1 must fit within 256B QR frame budget"
);
const _: () = assert!(
    FOUNTAIN_DROPLET_HEADER_LEN + (DEFAULT_FOUNTAIN_CHUNK_SIZE as usize)
        <= MAX_FOUNTAIN_DROPLET_LEN,
    "default FountainDropletV1 must fit within 256B QR frame budget"
);

/// Fountain encoder, wire framing, and peeling decoder errors.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum FountainError {
    #[error("fountain bundle must not be empty")]
    EmptyBundle,
    #[error("fountain bundle length {actual} exceeds {MAX_FOUNTAIN_BUNDLE_LEN} byte cap")]
    BundleTooLarge { actual: usize },
    #[error("invalid fountain chunk_size {0} (must be in 1..={MAX_FOUNTAIN_CHUNK_SIZE})")]
    InvalidChunkSize(u16),
    #[error("empty fountain droplet frame")]
    EmptyFrame,
    #[error("unsupported fountain droplet tag 0x{0:02x}")]
    UnsupportedTag(u8),
    #[error("fountain droplet frame exceeds {MAX_FOUNTAIN_DROPLET_LEN}B cap ({actual} bytes)")]
    DropletTooLarge { actual: usize },
    #[error("invalid fountain droplet length: expected {expected}, got {actual}")]
    InvalidLength { expected: usize, actual: usize },
    #[error("droplet metadata does not match active fountain decoding session")]
    MetadataMismatch,
    #[error("reconstructed bundle failed 4-byte BLAKE3 bundle_tag4 integrity check")]
    BundleTagMismatch,
}

/// Compute the 4-byte BLAKE3 integrity & session tag for a bundle.
pub fn fountain_bundle_tag4(bundle: &[u8]) -> [u8; 4] {
    let full = derive_key(DOMAIN_V2_OPS_FOUNTAIN_TAG, &[bundle]);
    [full[0], full[1], full[2], full[3]]
}

/// Number of fixed-size source blocks `K = ceil(total_len / chunk_size)`.
#[inline]
pub const fn fountain_chunk_count(total_len: u32, chunk_size: u16) -> usize {
    if total_len == 0 || chunk_size == 0 {
        return 0;
    }
    (total_len as usize).div_ceil(chunk_size as usize)
}

const fn isqrt_usize(n: usize) -> usize {
    if n < 2 {
        return n;
    }
    let mut x = n;
    let mut y = x.div_ceil(2);
    while y < x {
        x = y;
        y = (x + n / x) / 2;
    }
    x
}

fn validate_params(total_len: u32, chunk_size: u16) -> Result<(usize, usize), FountainError> {
    if total_len == 0 {
        return Err(FountainError::EmptyBundle);
    }
    let total = total_len as usize;
    if total > MAX_FOUNTAIN_BUNDLE_LEN {
        return Err(FountainError::BundleTooLarge { actual: total });
    }
    if chunk_size == 0 || chunk_size > MAX_FOUNTAIN_CHUNK_SIZE {
        return Err(FountainError::InvalidChunkSize(chunk_size));
    }
    let payload_len = usize::from(chunk_size).min(total);
    let k = fountain_chunk_count(total_len, chunk_size);
    Ok((k, payload_len))
}

/// Pure integer Robust-Soliton-inspired sparse degree selector (`1..=min(K, 32)`).
///
/// - For `seed < K`: systematic degree `1` (chunk `seed`) so 0%-loss scans finish in exact `K` frames.
/// - For `seed >= K`: ~15% degree-1 ripple seeds, ~10% `2 * floor(sqrt(K))` bridge spike, and ~75%
///   exact integer Ideal Soliton `P(d <= D) = 1 - 1/D` harmonic distribution.
pub fn derive_soliton_degree(
    bundle_tag4: [u8; 4],
    total_len: u32,
    chunk_size: u16,
    seed: u32,
) -> Result<usize, FountainError> {
    let (k, _) = validate_params(total_len, chunk_size)?;
    if k <= 1 || (seed as usize) < k {
        return Ok(1);
    }
    let max_deg = k.min(32);
    let h = derive_key(
        DOMAIN_V2_OPS_FOUNTAIN_DEGREE,
        &[
            &bundle_tag4,
            &total_len.to_le_bytes(),
            &chunk_size.to_le_bytes(),
            &seed.to_le_bytes(),
        ],
    );
    let u = u32::from_le_bytes([h[0], h[1], h[2], h[3]]);
    const DEG1_CUTOFF: u32 = 644_245_094; // ~15% of 2^32
    const SPIKE_CUTOFF: u32 = 1_073_741_824; // ~25% cumulative (10% spike)
    if u < DEG1_CUTOFF {
        Ok(1)
    } else if u < SPIKE_CUTOFF {
        let spike = isqrt_usize(k).saturating_mul(2).clamp(2, max_deg);
        Ok(spike)
    } else {
        let span = u64::from(u32::MAX - SPIKE_CUTOFF) + 1;
        let rem = u64::from(u - SPIKE_CUTOFF);
        let denom = (span - rem).max(1);
        let raw_d = span.div_ceil(denom) as usize;
        Ok(raw_d.clamp(2, max_deg))
    }
}

/// Deterministically derive the sorted, deduplicated set of source chunk indices (`0..K`)
/// XORed into a droplet for `(bundle_tag4, total_len, chunk_size, seed)`.
pub fn derive_soliton_indices(
    bundle_tag4: [u8; 4],
    total_len: u32,
    chunk_size: u16,
    seed: u32,
) -> Result<BTreeSet<usize>, FountainError> {
    let (k, _) = validate_params(total_len, chunk_size)?;
    let mut out = BTreeSet::new();
    if k == 1 {
        out.insert(0);
        return Ok(out);
    }
    if (seed as usize) < k {
        out.insert(seed as usize);
        return Ok(out);
    }
    let target_deg = derive_soliton_degree(bundle_tag4, total_len, chunk_size, seed)?;
    let mut block_ctr = 0u32;
    while out.len() < target_deg {
        let stream = derive_key(
            DOMAIN_V2_OPS_FOUNTAIN_INDEX,
            &[
                &bundle_tag4,
                &total_len.to_le_bytes(),
                &chunk_size.to_le_bytes(),
                &seed.to_le_bytes(),
                &block_ctr.to_le_bytes(),
            ],
        );
        block_ctr = block_ctr.wrapping_add(1);
        for &word in stream.as_chunks::<4>().0 {
            if out.len() >= target_deg {
                break;
            }
            let sample = u32::from_le_bytes(word);
            let idx = ((u64::from(sample) * (k as u64)) >> 32) as usize;
            if !out.insert(idx) {
                // Deterministic linear probe fallback guarantees termination even when `target_deg == k`.
                let mut probe = (idx + 1) % k;
                while !out.insert(probe) {
                    probe = (probe + 1) % k;
                }
            }
        }
    }
    Ok(out)
}

/// Single `<= 256 B` fountain-coded QR carousel frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FountainDropletV1 {
    pub bundle_tag4: [u8; 4],
    pub total_len: u32,
    pub chunk_size: u16,
    pub seed: u32,
    pub payload: Vec<u8>,
}

impl FountainDropletV1 {
    /// Expected payload byte length for `(total_len, chunk_size)`.
    pub fn expected_payload_len(total_len: u32, chunk_size: u16) -> Result<usize, FountainError> {
        validate_params(total_len, chunk_size).map(|(_, plen)| plen)
    }

    /// Derive the deterministic set of source block indices combined in this droplet.
    pub fn indices(&self) -> Result<BTreeSet<usize>, FountainError> {
        derive_soliton_indices(self.bundle_tag4, self.total_len, self.chunk_size, self.seed)
    }

    /// Derive the XOR degree (`1..=K`) of this droplet.
    pub fn degree(&self) -> Result<usize, FountainError> {
        self.indices().map(|s| s.len())
    }

    /// Encode into a compact binary QR frame (`15 + payload.len() <= 256` bytes).
    pub fn encode(&self) -> Result<Vec<u8>, FountainError> {
        let expected_payload = Self::expected_payload_len(self.total_len, self.chunk_size)?;
        if self.payload.len() != expected_payload {
            return Err(FountainError::InvalidLength {
                expected: FOUNTAIN_DROPLET_HEADER_LEN + expected_payload,
                actual: FOUNTAIN_DROPLET_HEADER_LEN + self.payload.len(),
            });
        }
        let total_wire = FOUNTAIN_DROPLET_HEADER_LEN + self.payload.len();
        if total_wire > MAX_FOUNTAIN_DROPLET_LEN {
            return Err(FountainError::DropletTooLarge { actual: total_wire });
        }
        let mut out = Vec::with_capacity(total_wire);
        out.push(FOUNTAIN_DROPLET_TAG_V1);
        out.extend_from_slice(&self.bundle_tag4);
        out.extend_from_slice(&self.total_len.to_le_bytes());
        out.extend_from_slice(&self.chunk_size.to_le_bytes());
        out.extend_from_slice(&self.seed.to_le_bytes());
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    /// Decode and validate a `<= 256 B` binary [`FountainDropletV1`] frame.
    pub fn decode(bytes: &[u8]) -> Result<Self, FountainError> {
        if bytes.is_empty() {
            return Err(FountainError::EmptyFrame);
        }
        if bytes.len() > MAX_FOUNTAIN_DROPLET_LEN {
            return Err(FountainError::DropletTooLarge {
                actual: bytes.len(),
            });
        }
        if bytes[0] != FOUNTAIN_DROPLET_TAG_V1 {
            return Err(FountainError::UnsupportedTag(bytes[0]));
        }
        if bytes.len() <= FOUNTAIN_DROPLET_HEADER_LEN {
            return Err(FountainError::InvalidLength {
                expected: FOUNTAIN_DROPLET_HEADER_LEN + 1,
                actual: bytes.len(),
            });
        }
        let mut bundle_tag4 = [0u8; 4];
        bundle_tag4.copy_from_slice(&bytes[1..5]);
        let total_len = u32::from_le_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]);
        let chunk_size = u16::from_le_bytes([bytes[9], bytes[10]]);
        let seed = u32::from_le_bytes([bytes[11], bytes[12], bytes[13], bytes[14]]);
        let expected_payload = Self::expected_payload_len(total_len, chunk_size)?;
        let expected_total = FOUNTAIN_DROPLET_HEADER_LEN + expected_payload;
        if bytes.len() != expected_total {
            return Err(FountainError::InvalidLength {
                expected: expected_total,
                actual: bytes.len(),
            });
        }
        Ok(Self {
            bundle_tag4,
            total_len,
            chunk_size,
            seed,
            payload: bytes[FOUNTAIN_DROPLET_HEADER_LEN..].to_vec(),
        })
    }
}

/// Rateless deterministic LT XOR Fountain encoder over a `.bfferry` byte slice.
#[derive(Debug, Clone)]
pub struct FountainEncoder {
    bundle_tag4: [u8; 4],
    total_len: u32,
    chunk_size: u16,
    payload_len: usize,
    chunks: Vec<Vec<u8>>,
    next_seed: u32,
}

impl FountainEncoder {
    /// Partition `bundle` into zero-padded source blocks of `min(chunk_size, bundle.len())` bytes.
    pub fn new(bundle: &[u8], chunk_size: u16) -> Result<Self, FountainError> {
        if bundle.is_empty() {
            return Err(FountainError::EmptyBundle);
        }
        if bundle.len() > MAX_FOUNTAIN_BUNDLE_LEN {
            return Err(FountainError::BundleTooLarge {
                actual: bundle.len(),
            });
        }
        let total_len = bundle.len() as u32;
        let (k, payload_len) = validate_params(total_len, chunk_size)?;
        let bundle_tag4 = fountain_bundle_tag4(bundle);

        let mut chunks = Vec::with_capacity(k);
        for raw_chunk in bundle.chunks(payload_len) {
            let mut block = vec![0u8; payload_len];
            block[..raw_chunk.len()].copy_from_slice(raw_chunk);
            chunks.push(block);
        }
        Ok(Self {
            bundle_tag4,
            total_len,
            chunk_size,
            payload_len,
            chunks,
            next_seed: 0,
        })
    }

    /// Construct using [`DEFAULT_FOUNTAIN_CHUNK_SIZE`] (`224 B` -> `239 B <= 256 B` droplets).
    pub fn with_default_chunk_size(bundle: &[u8]) -> Result<Self, FountainError> {
        Self::new(bundle, DEFAULT_FOUNTAIN_CHUNK_SIZE)
    }

    pub const fn bundle_tag4(&self) -> [u8; 4] {
        self.bundle_tag4
    }

    pub const fn total_len(&self) -> u32 {
        self.total_len
    }

    pub const fn chunk_size(&self) -> u16 {
        self.chunk_size
    }

    pub fn chunk_count(&self) -> usize {
        self.chunks.len()
    }

    /// Deterministically synthesize the droplet for an arbitrary `seed`.
    pub fn droplet_for_seed(&self, seed: u32) -> FountainDropletV1 {
        let indices =
            derive_soliton_indices(self.bundle_tag4, self.total_len, self.chunk_size, seed)
                .expect("encoder validated fountain parameters");
        let mut payload = vec![0u8; self.payload_len];
        for idx in indices {
            xor_in_place(&mut payload, &self.chunks[idx]);
        }
        FountainDropletV1 {
            bundle_tag4: self.bundle_tag4,
            total_len: self.total_len,
            chunk_size: self.chunk_size,
            seed,
            payload,
        }
    }

    /// Emit the next carousel droplet and advance the internal deterministic `seed`.
    pub fn next_droplet(&mut self) -> FountainDropletV1 {
        let seed = self.next_seed;
        self.next_seed = self.next_seed.wrapping_add(1);
        self.droplet_for_seed(seed)
    }
}

#[inline]
fn xor_in_place(dst: &mut [u8], src: &[u8]) {
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        *d ^= s;
    }
}

fn sym_diff_assign(target: &mut BTreeSet<usize>, other: &BTreeSet<usize>) {
    for &idx in other {
        if !target.remove(&idx) {
            target.insert(idx);
        }
    }
}

#[derive(Debug, Clone)]
struct SessionMeta {
    bundle_tag4: [u8; 4],
    total_len: u32,
    chunk_size: u16,
    chunk_count: usize,
    payload_len: usize,
}

/// Pure deterministic `BTreeMap` Reduced Row-Echelon Form (RREF) peeling decoder over GF(2).
///
/// Memory is strictly bounded to `<= K` pivot rows regardless of how many duplicate or linearly
/// dependent QR frames arrive, and recovery succeeds as soon as any `K` linearly independent
/// droplets are scanned (even under heavy random frame loss or mid-carousel late start).
#[derive(Debug, Clone, Default)]
pub struct FountainDecoder {
    meta: Option<SessionMeta>,
    pivots: BTreeMap<usize, (BTreeSet<usize>, Vec<u8>)>,
    completed: Option<Vec<u8>>,
}

impl FountainDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reset all state to start scanning a new bundle.
    pub fn reset(&mut self) {
        self.meta = None;
        self.pivots.clear();
        self.completed = None;
    }

    /// Current GF(2) rank (`0..=K`) of independent droplets collected so far.
    pub fn rank(&self) -> usize {
        self.pivots.len()
    }

    /// Total source chunks `K` once at least one valid droplet has been ingested.
    pub fn chunk_count(&self) -> Option<usize> {
        self.meta.as_ref().map(|m| m.chunk_count)
    }

    /// Number of source chunks reduced to singleton degree-1 rows so far.
    pub fn solved_count(&self) -> usize {
        self.pivots
            .values()
            .filter(|(cols, _)| cols.len() == 1)
            .count()
    }

    /// True once all `K` source blocks have been recovered and verified against `bundle_tag4`.
    pub fn is_complete(&self) -> bool {
        self.completed.is_some()
    }

    /// Ingest one [`FountainDropletV1`], returning `Ok(Some(bundle_bytes))` once all `K` blocks
    /// are solved and verified against `bundle_tag4`.
    pub fn push_droplet(
        &mut self,
        droplet: FountainDropletV1,
    ) -> Result<Option<Vec<u8>>, FountainError> {
        let (k, payload_len) = validate_params(droplet.total_len, droplet.chunk_size)?;
        if droplet.payload.len() != payload_len {
            return Err(FountainError::InvalidLength {
                expected: FOUNTAIN_DROPLET_HEADER_LEN + payload_len,
                actual: FOUNTAIN_DROPLET_HEADER_LEN + droplet.payload.len(),
            });
        }

        match &self.meta {
            Some(m) => {
                if m.bundle_tag4 != droplet.bundle_tag4
                    || m.total_len != droplet.total_len
                    || m.chunk_size != droplet.chunk_size
                {
                    return Err(FountainError::MetadataMismatch);
                }
            }
            None => {
                self.meta = Some(SessionMeta {
                    bundle_tag4: droplet.bundle_tag4,
                    total_len: droplet.total_len,
                    chunk_size: droplet.chunk_size,
                    chunk_count: k,
                    payload_len,
                });
            }
        }

        if let Some(done) = &self.completed {
            return Ok(Some(done.clone()));
        }

        let mut cols = droplet.indices()?;
        let mut row_payload = droplet.payload;

        // Forward peeling / Gaussian elimination against all existing RREF pivots:
        // Since `self.pivots` is in RREF, each `piv_cols` contains no other key of `self.pivots`,
        // so eliminating each matching `p` in one pass leaves `cols` disjoint from `self.pivots`!
        let existing_to_elim: Vec<usize> = cols
            .iter()
            .copied()
            .filter(|c| self.pivots.contains_key(c))
            .collect();
        for p in existing_to_elim {
            let (piv_cols, piv_payload) = &self.pivots[&p];
            sym_diff_assign(&mut cols, piv_cols);
            xor_in_place(&mut row_payload, piv_payload);
        }

        let Some(&new_lead) = cols.first() else {
            // Linearly dependent on already-collected droplets -> zero memory growth.
            return Ok(None);
        };

        // Backward peeling substitution so `pivots` stays in Reduced Row-Echelon Form (RREF):
        for (piv_cols, piv_payload) in self.pivots.values_mut() {
            if piv_cols.contains(&new_lead) {
                sym_diff_assign(piv_cols, &cols);
                xor_in_place(piv_payload, &row_payload);
            }
        }
        self.pivots.insert(new_lead, (cols, row_payload));

        let meta = self.meta.as_ref().expect("meta initialized");
        if self.pivots.len() == meta.chunk_count {
            let mut out = Vec::with_capacity(meta.chunk_count * meta.payload_len);
            for idx in 0..meta.chunk_count {
                let (pcols, pdata) = self
                    .pivots
                    .get(&idx)
                    .expect("full-rank RREF has every pivot 0..K");
                debug_assert_eq!(pcols.len(), 1);
                out.extend_from_slice(pdata);
            }
            out.truncate(meta.total_len as usize);
            if fountain_bundle_tag4(&out) != meta.bundle_tag4 {
                return Err(FountainError::BundleTagMismatch);
            }
            self.completed = Some(out.clone());
            return Ok(Some(out));
        }

        Ok(None)
    }
}
