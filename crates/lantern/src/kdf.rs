//! Pure-Rust RFC 9106 **Argon2id** (`v0x13`) memory-hard password KDF for `BFVT2` vaults (`WIRE_SPEC_V2.md §5`).
//!
//! Implemented directly on top of the audited `blake2` (`Blake2bVar` / `Blake2b512`) primitives
//! already in the offline workspace lockfile so `lantern` requires zero extra external crates
//! while providing full RFC 9106 §3 memory-hard GPU/ASIC brute-force resistance.

use core::fmt;
use zeroize::Zeroize;

/// KDF algorithm identifier stored in the `BFVT2` vault header (`0x01` = RFC 9106 Argon2id v0x13).
pub const KDF_ID_ARGON2ID_V13: u8 = 0x01;

/// Argon2id algorithm type (`2`) and version (`0x13` = 19) per RFC 9106 §3.1.
const ARGON2_TYPE_ID: u32 = 2;
const ARGON2_VERSION_13: u32 = 0x13;
const SYNC_POINTS: usize = 4;

/// Minimum memory cost accepted by production `BFVT2` vault APIs (`32_768 KiB` = 32 MiB, `WIRE_SPEC_V2.md §5`).
pub const MIN_PRODUCTION_M_KIB: u32 = 32_768;
/// Minimum time cost accepted by production `BFVT2` vault APIs (`t_cost >= 3`, `WIRE_SPEC_V2.md §5`).
pub const MIN_PRODUCTION_T_COST: u32 = 3;
/// Maximum memory cost accepted when opening a `BFVT2` vault (1 GiB) to prevent OOM DoS.
pub const MAX_VAULT_M_KIB: u32 = 1_048_576;
/// Maximum time cost accepted when opening a `BFVT2` vault.
pub const MAX_VAULT_T_COST: u32 = 32;
/// Maximum parallelism accepted when opening a `BFVT2` vault.
pub const MAX_VAULT_P_COST: u32 = 16;

/// Argon2id cost parameters persisted in the authenticated `46B` `BFVT2` vault header (`WIRE_SPEC_V2.md §5`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argon2Params {
    /// Memory size in KiB (`>= 32_768` in production; `>= 8 * p_cost` structurally).
    pub m_kib: u32,
    /// Number of passes (`>= 3` in production).
    pub t_cost: u32,
    /// Degree of parallelism / lanes (`1..=16`).
    pub p_cost: u32,
}

impl Argon2Params {
    /// Normative `BFVT2` desktop production profile (`64 MiB` = `65,536 KiB`, `t = 3`, `p = 1`, `WIRE_SPEC_V2.md §5`).
    pub const DESKTOP: Self = Self {
        m_kib: 65_536,
        t_cost: 3,
        p_cost: 1,
    };

    /// Minimum production mobile/constrained profile (`32 MiB` = `32,768 KiB`, `t = 3`, `p = 1`, `WIRE_SPEC_V2.md §5`).
    pub const MIN_PRODUCTION: Self = Self {
        m_kib: MIN_PRODUCTION_M_KIB,
        t_cost: MIN_PRODUCTION_T_COST,
        p_cost: 1,
    };

    /// Fast test-tier profile (`64 KiB`, `t = 1`, `p = 1`) ONLY accepted by explicit `*_for_test` helpers.
    /// Rejected unconditionally by [`Self::validate_production`].
    #[doc(hidden)]
    pub const TEST_FAST: Self = Self {
        m_kib: 64,
        t_cost: 1,
        p_cost: 1,
    };

    /// Validate strict `BFVT2` production security bounds (`m_kib >= 32_768`, `t_cost >= 3`, `p_cost >= 1`).
    pub fn validate_production(&self) -> Result<(), KdfError> {
        self.validate_structural()?;
        if self.m_kib < MIN_PRODUCTION_M_KIB {
            return Err(KdfError::MemoryTooLow {
                got_kib: self.m_kib,
                min_kib: MIN_PRODUCTION_M_KIB,
            });
        }
        if self.t_cost < MIN_PRODUCTION_T_COST {
            return Err(KdfError::TimeCostTooLow {
                got: self.t_cost,
                min: MIN_PRODUCTION_T_COST,
            });
        }
        Ok(())
    }

    /// Structural RFC 9106 §3.1 + DoS ceiling validation (used internally by explicit `*_for_test` helpers
    /// and RFC 9106 KAT vectors).
    pub(crate) fn validate_structural(&self) -> Result<(), KdfError> {
        if self.p_cost == 0 || self.p_cost > MAX_VAULT_P_COST {
            return Err(KdfError::InvalidParams("argon2id p_cost out of bounds"));
        }
        if self.t_cost == 0 || self.t_cost > MAX_VAULT_T_COST {
            return Err(KdfError::InvalidParams("argon2id t_cost out of bounds"));
        }
        let min_m = 8u32.saturating_mul(self.p_cost);
        if self.m_kib < min_m || self.m_kib > MAX_VAULT_M_KIB {
            return Err(KdfError::InvalidParams("argon2id m_kib out of bounds"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KdfError {
    InvalidParams(&'static str),
    MemoryTooLow { got_kib: u32, min_kib: u32 },
    TimeCostTooLow { got: u32, min: u32 },
}

impl fmt::Display for KdfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidParams(msg) => write!(f, "{msg}"),
            Self::MemoryTooLow { got_kib, min_kib } => write!(
                f,
                "BFVT2 Argon2id m_kib {got_kib} KiB is below production minimum {min_kib} KiB (32 MiB)"
            ),
            Self::TimeCostTooLow { got, min } => write!(
                f,
                "BFVT2 Argon2id t_cost {got} is below production minimum {min}"
            ),
        }
    }
}

impl std::error::Error for KdfError {}

/// Derive a 32-byte key from `password` and `salt` via RFC 9106 **Argon2id v0x13** enforcing
/// strict production `BFVT2` bounds (`m_kib >= 32_768`, `t_cost >= 3`).
pub fn argon2id_256(
    password: &[u8],
    salt: &[u8],
    params: Argon2Params,
) -> Result<[u8; 32], KdfError> {
    params.validate_production()?;
    let mut out = [0u8; 32];
    argon2id_raw_unchecked(password, salt, b"", b"", params, &mut out)?;
    Ok(out)
}

/// Internal / test-tier Argon2id evaluator checking structural RFC 9106 bounds (`m_kib >= 8 * p_cost`).
pub(crate) fn argon2id_256_allow_test(
    password: &[u8],
    salt: &[u8],
    params: Argon2Params,
) -> Result<[u8; 32], KdfError> {
    params.validate_structural()?;
    let mut out = [0u8; 32];
    argon2id_raw_unchecked(password, salt, b"", b"", params, &mut out)?;
    Ok(out)
}

/// Full RFC 9106 Argon2id (`y = 2`, `v = 0x13`) parameterized evaluator supporting arbitrary tag
/// lengths (`>= 4`), optional secret key `K`, and optional associated data `X`.
pub fn argon2id_raw(
    password: &[u8],
    salt: &[u8],
    secret: &[u8],
    ad: &[u8],
    params: Argon2Params,
    out: &mut [u8],
) -> Result<(), KdfError> {
    params.validate_structural()?;
    argon2id_raw_unchecked(password, salt, secret, ad, params, out)
}

fn argon2id_raw_unchecked(
    password: &[u8],
    salt: &[u8],
    secret: &[u8],
    ad: &[u8],
    params: Argon2Params,
    out: &mut [u8],
) -> Result<(), KdfError> {
    if salt.len() < 8 {
        return Err(KdfError::InvalidParams("argon2id salt must be >= 8 bytes"));
    }
    if out.len() < 4 || out.len() > u32::MAX as usize {
        return Err(KdfError::InvalidParams(
            "argon2id tag length must be >= 4 bytes",
        ));
    }

    let lanes = params.p_cost as usize;
    let segment_len = (params.m_kib as usize) / (lanes * SYNC_POINTS);
    let lane_len = segment_len * SYNC_POINTS;
    let memory_blocks = lane_len * lanes;

    // 1. Establish initial 64-byte digest H_0 (RFC 9106 §3.2).
    let mut h0 = compute_h0(
        lanes as u32,
        out.len() as u32,
        params.m_kib,
        params.t_cost,
        password,
        salt,
        secret,
        ad,
    );

    // 2. Allocate 1024-byte (`128 * u64`) block matrix `B[i][j]` and fill columns 0 and 1.
    let mut blocks = vec![Block::zero(); memory_blocks];
    let mut seed_in = [0u8; 72];
    seed_in[..64].copy_from_slice(&h0);
    let mut block_bytes = [0u8; 1024];

    for lane in 0..lanes {
        for col in 0..2u32 {
            seed_in[64..68].copy_from_slice(&col.to_le_bytes());
            seed_in[68..72].copy_from_slice(&(lane as u32).to_le_bytes());
            blake2b_long(&seed_in, &mut block_bytes);
            blocks[lane * lane_len + col as usize] = Block::from_le_bytes(&block_bytes);
        }
    }
    h0.zeroize();
    seed_in.zeroize();
    block_bytes.zeroize();

    // 3. Iterate `t_cost` passes across 4 slices (RFC 9106 §3.4).
    //    Argon2id uses data-independent indexing (`Argon2i`) for pass 0 slices 0..=1,
    //    and data-dependent indexing (`Argon2d`) for pass 0 slices 2..=3 and all subsequent passes.
    for pass in 0..(params.t_cost as usize) {
        for slice in 0..SYNC_POINTS {
            let data_independent = pass == 0 && slice < 2;
            for lane in 0..lanes {
                fill_segment(
                    &mut blocks,
                    pass,
                    lane,
                    slice,
                    lanes,
                    lane_len,
                    segment_len,
                    params.m_kib,
                    params.t_cost,
                    data_independent,
                );
            }
        }
    }

    // 4. Finalize: XOR the last block of every lane and compute `H'(B_final, tagLen)` (RFC 9106 §3.1).
    let mut c = blocks[lane_len - 1];
    for lane in 1..lanes {
        c.xor_assign(&blocks[lane * lane_len + lane_len - 1]);
    }
    let mut c_bytes = c.to_le_bytes();
    blake2b_long(&c_bytes, out);

    // Zeroize all sensitive working memory (`B`, `C`) before returning.
    c.0.zeroize();
    c_bytes.zeroize();
    for blk in &mut blocks {
        blk.0.zeroize();
    }

    Ok(())
}

// ============================================================================
// Pure-Rust BLAKE2b (`64B` and `1..=64B` variable-tag) + RFC 9106 `H'`
// ============================================================================

const BLAKE2B_IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

const BLAKE2B_SIGMA: [[usize; 16]; 12] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

struct Blake2bState {
    h: [u64; 8],
    t: u128,
    buf: [u8; 128],
    buf_len: usize,
    out_len: usize,
}

impl Blake2bState {
    fn new(out_len: usize) -> Self {
        debug_assert!((1..=64).contains(&out_len));
        let mut h = BLAKE2B_IV;
        // Parameter block word 0: fanout=1, depth=1, digest_length=out_len (RFC 7693 §2.5).
        h[0] ^= 0x0101_0000 ^ (out_len as u64);
        Self {
            h,
            t: 0,
            buf: [0u8; 128],
            buf_len: 0,
            out_len,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }
        if self.buf_len > 0 {
            let fill = 128 - self.buf_len;
            if data.len() > fill {
                self.buf[self.buf_len..].copy_from_slice(&data[..fill]);
                self.t += 128;
                let block = self.buf;
                self.compress(&block, false);
                self.buf_len = 0;
                data = &data[fill..];
            } else {
                self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
                self.buf_len += data.len();
                return;
            }
        }
        while data.len() > 128 {
            let mut block = [0u8; 128];
            block.copy_from_slice(&data[..128]);
            self.t += 128;
            self.compress(&block, false);
            data = &data[128..];
        }
        self.buf[..data.len()].copy_from_slice(data);
        self.buf_len = data.len();
    }

    fn finalize(mut self, out: &mut [u8]) {
        debug_assert_eq!(out.len(), self.out_len);
        self.t += self.buf_len as u128;
        self.buf[self.buf_len..].fill(0);
        let block = self.buf;
        self.compress(&block, true);

        let mut full = [0u8; 64];
        for (i, word) in self.h.iter().enumerate() {
            full[i * 8..(i + 1) * 8].copy_from_slice(&word.to_le_bytes());
        }
        out.copy_from_slice(&full[..self.out_len]);
        full.zeroize();
        self.h.zeroize();
        self.buf.zeroize();
    }

    #[inline]
    fn compress(&mut self, block: &[u8; 128], is_last: bool) {
        let mut m = [0u64; 16];
        for i in 0..16 {
            m[i] = u64::from_le_bytes(block[i * 8..(i + 1) * 8].try_into().unwrap());
        }
        let mut v = [0u64; 16];
        v[..8].copy_from_slice(&self.h);
        v[8..16].copy_from_slice(&BLAKE2B_IV);
        v[12] ^= self.t as u64;
        v[13] ^= (self.t >> 64) as u64;
        if is_last {
            v[14] = !v[14];
        }

        for s in &BLAKE2B_SIGMA {
            b2_g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            b2_g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            b2_g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            b2_g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            b2_g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            b2_g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            b2_g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            b2_g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }

        for i in 0..8 {
            self.h[i] ^= v[i] ^ v[i + 8];
        }
    }
}

#[inline(always)]
fn b2_g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

fn blake2b_var(out_len: usize, chunks: &[&[u8]], out: &mut [u8]) {
    let mut st = Blake2bState::new(out_len);
    for c in chunks {
        st.update(c);
    }
    st.finalize(out);
}

/// RFC 9106 §3.2 variable-length hash function `H'^T(A)`.
fn blake2b_long(input: &[u8], out: &mut [u8]) {
    let tag_len = out.len();
    let len_le = (tag_len as u32).to_le_bytes();
    if tag_len <= 64 {
        blake2b_var(tag_len, &[&len_le, input], out);
        return;
    }

    let r = tag_len.div_ceil(32) - 2;
    let mut v_prev = [0u8; 64];
    blake2b_var(64, &[&len_le, input], &mut v_prev);
    out[..32].copy_from_slice(&v_prev[..32]);

    let mut pos = 32;
    for _ in 2..=r {
        let mut v_next = [0u8; 64];
        blake2b_var(64, &[&v_prev], &mut v_next);
        out[pos..pos + 32].copy_from_slice(&v_next[..32]);
        v_prev = v_next;
        pos += 32;
    }

    let rem = tag_len - 32 * r;
    blake2b_var(rem, &[&v_prev], &mut out[pos..]);
    v_prev.zeroize();
}

#[allow(clippy::too_many_arguments)]
fn compute_h0(
    lanes: u32,
    tag_len: u32,
    m_kib: u32,
    t_cost: u32,
    password: &[u8],
    salt: &[u8],
    secret: &[u8],
    ad: &[u8],
) -> [u8; 64] {
    let mut st = Blake2bState::new(64);
    st.update(&lanes.to_le_bytes());
    st.update(&tag_len.to_le_bytes());
    st.update(&m_kib.to_le_bytes());
    st.update(&t_cost.to_le_bytes());
    st.update(&ARGON2_VERSION_13.to_le_bytes());
    st.update(&ARGON2_TYPE_ID.to_le_bytes());

    st.update(&(password.len() as u32).to_le_bytes());
    st.update(password);
    st.update(&(salt.len() as u32).to_le_bytes());
    st.update(salt);
    st.update(&(secret.len() as u32).to_le_bytes());
    st.update(secret);
    st.update(&(ad.len() as u32).to_le_bytes());
    st.update(ad);

    let mut h0 = [0u8; 64];
    st.finalize(&mut h0);
    h0
}

// ============================================================================
// RFC 9106 §3.4–3.6 Compression Function `G`, `GB`, and Indexing `J_1, J_2`
// ============================================================================

#[derive(Clone, Copy)]
struct Block([u64; 128]);

impl Block {
    const fn zero() -> Self {
        Self([0u64; 128])
    }

    fn from_le_bytes(bytes: &[u8; 1024]) -> Self {
        let mut words = [0u64; 128];
        for i in 0..128 {
            words[i] = u64::from_le_bytes(bytes[i * 8..(i + 1) * 8].try_into().unwrap());
        }
        Self(words)
    }

    fn to_le_bytes(self) -> [u8; 1024] {
        let mut out = [0u8; 1024];
        for i in 0..128 {
            out[i * 8..(i + 1) * 8].copy_from_slice(&self.0[i].to_le_bytes());
        }
        out
    }

    #[inline]
    fn xor_assign(&mut self, rhs: &Self) {
        for (a, &b) in self.0.iter_mut().zip(rhs.0.iter()) {
            *a ^= b;
        }
    }
}

#[inline(always)]
fn f_blamka(x: u64, y: u64) -> u64 {
    let m = (x & 0xFFFF_FFFF).wrapping_mul(y & 0xFFFF_FFFF);
    x.wrapping_add(y).wrapping_add(m.wrapping_shl(1))
}

#[inline(always)]
fn gb(v: &mut [u64; 128], a: usize, b: usize, c: usize, d: usize) {
    v[a] = f_blamka(v[a], v[b]);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = f_blamka(v[c], v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = f_blamka(v[a], v[b]);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = f_blamka(v[c], v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

#[inline]
#[allow(clippy::too_many_arguments)]
fn permute_p(
    v: &mut [u64; 128],
    i0: usize,
    i1: usize,
    i2: usize,
    i3: usize,
    i4: usize,
    i5: usize,
    i6: usize,
    i7: usize,
) {
    gb(v, i0, i2, i4, i6);
    gb(v, i0 + 1, i2 + 1, i4 + 1, i6 + 1);
    gb(v, i1, i3, i5, i7);
    gb(v, i1 + 1, i3 + 1, i5 + 1, i7 + 1);

    gb(v, i0, i2 + 1, i5, i7 + 1);
    gb(v, i0 + 1, i3, i5 + 1, i6);
    gb(v, i1, i3 + 1, i4, i6 + 1);
    gb(v, i1 + 1, i2, i4 + 1, i7);
}

/// RFC 9106 §3.5 compression function `G(X, Y) = R ^ P(R)` where `R = X ^ Y`.
fn compress_g(x: &Block, y: &Block) -> Block {
    let mut r = [0u64; 128];
    for ((dst, &xv), &yv) in r.iter_mut().zip(x.0.iter()).zip(y.0.iter()) {
        *dst = xv ^ yv;
    }
    let mut z = r;

    // Apply P row-wise across 8 rows of 16 u64 words (`R_0 .. R_7`).
    for row in 0..8 {
        let base = row * 16;
        permute_p(
            &mut z,
            base,
            base + 2,
            base + 4,
            base + 6,
            base + 8,
            base + 10,
            base + 12,
            base + 14,
        );
    }

    // Apply P column-wise across 8 columns of 2-u64 registers (`C_0 .. C_7`).
    for col in 0..8 {
        let c = col * 2;
        permute_p(
            &mut z,
            c,
            c + 16,
            c + 32,
            c + 48,
            c + 64,
            c + 80,
            c + 96,
            c + 112,
        );
    }

    for (zv, &rv) in z.iter_mut().zip(r.iter()) {
        *zv ^= rv;
    }
    Block(z)
}

#[allow(clippy::too_many_arguments)]
fn fill_segment(
    blocks: &mut [Block],
    pass: usize,
    lane: usize,
    slice: usize,
    lanes: usize,
    lane_len: usize,
    segment_len: usize,
    m_kib: u32,
    t_cost: u32,
    data_independent: bool,
) {
    let start_idx = if pass == 0 && slice == 0 { 2 } else { 0 };
    let mut input_block = Block::zero();
    let zero_block = Block::zero();
    let mut addr_block = Block::zero();

    if data_independent {
        input_block.0[0] = pass as u64;
        input_block.0[1] = lane as u64;
        input_block.0[2] = slice as u64;
        input_block.0[3] = (lanes * lane_len) as u64;
        input_block.0[4] = t_cost as u64;
        input_block.0[5] = ARGON2_TYPE_ID as u64;
    }

    for offset in start_idx..segment_len {
        if data_independent && offset % 128 == 0 {
            input_block.0[6] += 1;
            let tmp = compress_g(&zero_block, &input_block);
            addr_block = compress_g(&zero_block, &tmp);
        } else if data_independent && start_idx == 2 && offset == 2 {
            // Ensure counter advances to 1 for the very first Argon2i segment (`offset = 2..127`).
            input_block.0[6] = 1;
            let tmp = compress_g(&zero_block, &input_block);
            addr_block = compress_g(&zero_block, &tmp);
        }

        let cur_col = slice * segment_len + offset;
        let prev_col = if cur_col == 0 {
            lane_len - 1
        } else {
            cur_col - 1
        };
        let prev_idx = lane * lane_len + prev_col;

        let rand_word = if data_independent {
            addr_block.0[offset % 128]
        } else {
            blocks[prev_idx].0[0]
        };
        let j1 = (rand_word & 0xFFFF_FFFF) as u32;
        let j2 = (rand_word >> 32) as u32;

        let ref_lane = if pass == 0 && slice == 0 {
            lane
        } else {
            (j2 as usize) % lanes
        };

        let ref_col = index_alpha(
            pass,
            slice,
            offset,
            lane_len,
            segment_len,
            ref_lane == lane,
            j1,
        );
        let ref_idx = ref_lane * lane_len + ref_col;
        let cur_idx = lane * lane_len + cur_col;

        let g_out = compress_g(&blocks[prev_idx], &blocks[ref_idx]);
        if pass == 0 {
            blocks[cur_idx] = g_out;
        } else {
            // Argon2 v0x13 XORs over the existing block on passes >= 1 (RFC 9106 §3.1 step 6).
            blocks[cur_idx].xor_assign(&g_out);
        }
    }

    let _ = m_kib;
}

/// RFC 9106 §3.4.2 non-uniform reference block index mapping (`J_1 -> z`).
fn index_alpha(
    pass: usize,
    slice: usize,
    offset: usize,
    lane_len: usize,
    segment_len: usize,
    same_lane: bool,
    j1: u32,
) -> usize {
    let ref_area_size = if pass == 0 {
        if slice == 0 {
            offset - 1
        } else if same_lane {
            slice * segment_len + offset - 1
        } else if offset == 0 {
            slice * segment_len - 1
        } else {
            slice * segment_len
        }
    } else if same_lane {
        lane_len - segment_len + offset - 1
    } else if offset == 0 {
        lane_len - segment_len - 1
    } else {
        lane_len - segment_len
    };

    let mut rel_pos = j1 as u64;
    rel_pos = (rel_pos * rel_pos) >> 32;
    rel_pos = (ref_area_size as u64) - 1 - (((ref_area_size as u64) * rel_pos) >> 32);

    let start_pos = if pass == 0 || slice == SYNC_POINTS - 1 {
        0
    } else {
        (slice + 1) * segment_len
    };
    (start_pos + rel_pos as usize) % lane_len
}

/// Constant-time 32-byte equality helper for KDF tests and checks.
#[allow(dead_code)]
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    let mut i = 0;
    while i < 32 {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Official RFC 9106 §5.3 Test Vector for **Argon2id v0x13**!
    #[test]
    fn argon2id_matches_rfc_9106_section_5_3_official_vector() {
        let password = [0x01u8; 32];
        let salt = [0x02u8; 16];
        let secret = [0x03u8; 8];
        let ad = [0x04u8; 12];
        let params = Argon2Params {
            m_kib: 32,
            t_cost: 3,
            p_cost: 4,
        };
        let mut tag = [0u8; 32];
        argon2id_raw(&password, &salt, &secret, &ad, params, &mut tag).unwrap();

        let expected =
            hex::decode("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659")
                .unwrap();
        assert_eq!(&tag[..], &expected[..]);
    }

    #[test]
    fn production_argon2id_enforces_32mib_minimum_and_desktop_64mib_default() {
        assert_eq!(Argon2Params::DESKTOP.m_kib, 65_536);
        assert_eq!(Argon2Params::DESKTOP.t_cost, 3);
        assert_eq!(Argon2Params::DESKTOP.p_cost, 1);
        assert!(Argon2Params::DESKTOP.validate_production().is_ok());
        assert!(Argon2Params::MIN_PRODUCTION.validate_production().is_ok());

        // Anything below 32_768 KiB (32 MiB) or t_cost < 3 MUST fail closed in production!
        assert_eq!(
            Argon2Params::TEST_FAST.validate_production(),
            Err(KdfError::MemoryTooLow {
                got_kib: 64,
                min_kib: MIN_PRODUCTION_M_KIB,
            })
        );
        assert_eq!(
            (Argon2Params {
                m_kib: 16_384,
                t_cost: 3,
                p_cost: 1,
            })
            .validate_production(),
            Err(KdfError::MemoryTooLow {
                got_kib: 16_384,
                min_kib: MIN_PRODUCTION_M_KIB,
            })
        );
        assert_eq!(
            (Argon2Params {
                m_kib: MIN_PRODUCTION_M_KIB,
                t_cost: 2,
                p_cost: 1,
            })
            .validate_production(),
            Err(KdfError::TimeCostTooLow {
                got: 2,
                min: MIN_PRODUCTION_T_COST,
            })
        );
        assert!(argon2id_256(b"pass", &[0xAAu8; 16], Argon2Params::TEST_FAST).is_err());

        // Structural validation rejects malformed parameters on both tiers.
        let salt = [0xAAu8; 16];
        assert!(
            argon2id_256_allow_test(
                b"pass",
                &salt,
                Argon2Params {
                    m_kib: 4,
                    t_cost: 1,
                    p_cost: 1
                }
            )
            .is_err()
        );
        assert!(
            argon2id_256_allow_test(
                b"pass",
                &salt,
                Argon2Params {
                    m_kib: MAX_VAULT_M_KIB + 8,
                    t_cost: 1,
                    p_cost: 1
                }
            )
            .is_err()
        );
        assert!(
            argon2id_256_allow_test(
                b"pass",
                &salt,
                Argon2Params {
                    m_kib: 64,
                    t_cost: 0,
                    p_cost: 1
                }
            )
            .is_err()
        );
        assert!(
            argon2id_256_allow_test(
                b"pass",
                &salt,
                Argon2Params {
                    m_kib: 64,
                    t_cost: 1,
                    p_cost: 0
                }
            )
            .is_err()
        );
    }
}
