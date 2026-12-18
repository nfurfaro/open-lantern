//! Exact byte-level wire codecs for `lantern-ops` (`PayloadType::Ops = 0xB`)
//! and encrypted white-noise `.bfferry` bundles.
//!
//! All multi-byte integers are little-endian (`LE`).
//! - [`SyncDigestV1`] (`ver_kind = 0x20`): fixed `32B` (exact 1-frame fit in `128B` `ModeChannel`).
//! - [`SignedOpsTxV1`] (`ver_kind = 0x21`): `114 + M` bytes (`M <= 126B`, hard-capped `<= 240B`).
//! - `.bfferry` bundles: `16B random_salt || DEFLATE+SIV_ciphertext || 16B SIV` (zero cleartext, zero magic header).

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};

use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use lantern_crypto::{
    AEAD_TAG_LEN, MaskKeypair, compute_pq_channel_tag16, derive_key, open_siv_v2_in_place,
    seal_siv_v2_in_place, sign_domain_v2, verify_domain_v2, verify_pq_channel_tag16,
};
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;
use zeroize::Zeroize;

use crate::codebook::QCode;
use crate::types::{
    BlobHash, ChannelAuthMode, ClearQuarantineAction, DEFAULT_MAX_POST_SLOTS,
    DEFAULT_MAX_TEAMS_PER_HUB, DOMAIN_V2_OPS_FERRY_KEY, DOMAIN_V2_OPS_TX_SIG, FlockTag, GeoPoint,
    MAX_ASSIGNED_UNIT_LEN, MAX_BLOB_FILENAME_LEN, MAX_BULLETIN_LEN, MAX_GUEST_HANDLE_LEN,
    MAX_GUEST_NOTE_LEN, MAX_MEMBER_NOTE_LEN, MAX_POST_BODY_LEN, MAX_POST_CONTACT_LEN,
    MAX_POST_PLACE_LEN, MAX_TEAM_CALLSIGN_LEN, MAX_TEAM_SECTOR_LEN, MAX_TX_ATOMS,
    MAX_WIRE_GUEST_SLOT, OpHash, OpsAtom, PeerId, PostKind, TaskState, Urgency, WelfareStatus,
};

/// Highest board post slot index accepted on the wire (`C5`): `DEFAULT_MAX_POST_SLOTS - 1`.
///
/// `OpenPost` packs the slot into the low 7 bits of its `kind_slot` byte (`0..=127`);
/// `MarkAnswered` / `ClosePost` carry it as a full byte.
pub const MAX_WIRE_POST_SLOT: u8 = DEFAULT_MAX_POST_SLOTS - 1;
const _: () = assert!(
    MAX_WIRE_POST_SLOT <= 0x7F,
    "post slot must fit the 7-bit OpenPost field"
);

/// Wire `ver_kind` tag for `SyncDigestV1` (exact `32B`).
pub const OPS_TAG_SYNC_DIGEST_V1: u8 = 0x20;
/// Wire `ver_kind` tag for `SignedOpsTxV1` (`118..=240B`).
pub const OPS_TAG_SIGNED_TX_V1: u8 = 0x21;
/// Wire `ver_kind` tag for stateless 2-half `SignedOpsTxV1` split (`<= 130B` per half for `172B` MeshCore MTU).
pub const OPS_TAG_RAW_HALF_V1: u8 = 0x22;
/// Wire `ver_kind` tag for automatic nearby-Hub discovery beacon (`0x23`, `<= 127B <= 172B`, `D13`).
pub const OPS_TAG_HUB_BEACON_V1: u8 = 0x23;
/// Wire `ver_kind` tag for mutual 1-tap encrypted channel link grant (`0x24`, exact `153B <= 168B`, `D13`).
pub const OPS_TAG_HUB_LINK_GRANT_V1: u8 = 0x24;
/// Wire `ver_kind` tag for 32-byte hash-preimage PQ emergency revocation (`0x25`, exact `70B`, `D14`).
pub const OPS_TAG_PQ_BURN_V1: u8 = 0x25;
/// Wire `ver_kind` tag for 16-byte symmetric PQ-PSK channel MAC envelope (`0x26`, `17B` overhead, `D14`).
pub const OPS_TAG_PQ_AUTH_V1: u8 = 0x26;
/// Wire `ver_kind` tag for 64-sub-bucket anti-entropy drill-down digest (`0x27`, exact `138B` bare / `155B` PQ-wrapped).
pub const OPS_TAG_SYNC_SUB_DIGEST_V1: u8 = 0x27;
/// Wire `ver_kind` tag for coordinator transitive roster vouch (`0x28`, `110B` or `142B` bare / `127B` or `159B` PQ-wrapped).
pub const OPS_TAG_ROSTER_VOUCH_V1: u8 = 0x28;
/// Version byte for [`PqBurnRevocationV1`].
pub const PQ_BURN_V1_VERSION: u8 = 0x01;
/// Exact bare wire length of [`PqBurnRevocationV1`] (`1B tag + 1B ver + 4B flock_tag + 32B target + 32B preimage = 70B`).
pub const PQ_BURN_V1_LEN: usize = 1 + 1 + 4 + 32 + 32;
/// Exact bare wire length of [`SyncSubDigestV1`] (`1B tag + 4B flock_tag + 4B salt_nonce + 1B bucket_idx + 128B sub_digests = 138B`).
pub const SYNC_SUB_DIGEST_V1_LEN: usize = 1 + 4 + 4 + 1 + 64 * 2;
/// Minimum bare wire length of [`RosterVouchV1`] (`1B + 4B + 8B + 32B + 1B + 64B = 110B`).
pub const ROSTER_VOUCH_V1_MIN_LEN: usize = 1 + 4 + 8 + 32 + 1 + 64;
/// Maximum bare wire length of [`RosterVouchV1`] with 32-byte PQ burn commitment (`110B + 32B = 142B`).
pub const ROSTER_VOUCH_V1_MAX_LEN: usize = ROSTER_VOUCH_V1_MIN_LEN + 32;
/// Flag bit 0 on [`RosterVouchV1`]: carries 32-byte `pq_burn_commit`.
pub const ROSTER_VOUCH_FLAG_HAS_PQ_COMMIT: u8 = 0x01;
/// Flag bit 1 on [`RosterVouchV1`]: vouched principal is a Coordinator (`config.coordinators`).
pub const ROSTER_VOUCH_FLAG_IS_COORD: u8 = 0x02;
/// Flag bit 2 on [`RosterVouchV1`]: vouched principal is a Shelter Hub relay (`config.hub_relays`).
pub const ROSTER_VOUCH_FLAG_IS_HUB: u8 = 0x04;
/// Outer byte overhead of `0x26 PqChannelAuthV1` (`1B tag + 16B BLAKE3 keyed MAC = 17B`).
pub const PQ_AUTH_OVERHEAD_LEN: usize = 1 + AEAD_TAG_LEN;
/// Maximum number of PQ burn proofs carried in a `.lantern-sync` / `.bfferry` bundle trailer.
pub const MAX_FERRY_BURN_COUNT: usize = 1024;
/// Maximum UTF-8 byte length of a Hub petname advertised in [`HubBeaconV1`].
pub const MAX_HUB_PETNAME_LEN: usize = 20;
/// Exact wire byte length of [`HubLinkGrantV1`] (`1 + 8 + 8 + 8 + 48 + 16 + 64 = 153B <= 168B`).
pub const HUB_LINK_GRANT_V1_LEN: usize = 1 + 8 + 8 + 8 + 48 + 16 + 64;
/// Domain separation string for signing [`HubBeaconV1`].
pub const DOMAIN_V2_OPS_HUB_BEACON: &str = "lantern-v2-hub-beacon";
/// Domain separation string for ECDH-SIV encryption & signing of [`HubLinkGrantV1`].
pub const DOMAIN_V2_OPS_HUB_LINK_GRANT: &str = "lantern-v2-hub-link-grant";
/// Domain separation string for 2-word Short Authentication String (SAS) match words.
pub const DOMAIN_V2_OPS_HUB_SAS: &str = "lantern-v2-sas";
/// Domain separation string for signing [`RosterVouchV1`] bound to `channel_id` (`0x28`).
pub const DOMAIN_V2_OPS_ROSTER_VOUCH: &str = "lantern-v1-ops-roster-vouch";

const _: () = assert!(
    1 + 4 + 32 + 1 + 1 + MAX_HUB_PETNAME_LEN + 4 + 64 <= 172,
    "HubBeaconV1 must fit a single 172B MeshCore raw frame"
);
const _: () = assert!(
    HUB_LINK_GRANT_V1_LEN <= 168 && HUB_LINK_GRANT_V1_LEN <= 172,
    "HubLinkGrantV1 must fit a single 168B/172B LoRa frame"
);
const _: () = assert!(
    PQ_BURN_V1_LEN + PQ_AUTH_OVERHEAD_LEN <= 172,
    "0x26-wrapped PqBurnRevocationV1 must fit a single 172B LoRa frame"
);
const _: () = assert!(
    SYNC_DIGEST_V1_LEN + PQ_AUTH_OVERHEAD_LEN <= 172,
    "0x26-wrapped SyncDigestV1 must fit a single 172B LoRa frame"
);
const _: () = assert!(
    SYNC_SUB_DIGEST_V1_LEN + PQ_AUTH_OVERHEAD_LEN <= 172,
    "0x26-wrapped SyncSubDigestV1 (155B) must fit a single 172B LoRa frame"
);
const _: () = assert!(
    ROSTER_VOUCH_V1_MAX_LEN + PQ_AUTH_OVERHEAD_LEN <= 172,
    "0x26-wrapped RosterVouchV1 (159B) must fit a single 172B LoRa frame"
);
const _: () = assert!(
    RAW_HALF_HEADER_LEN + SIGNED_TX_MAX_LEN.div_ceil(2) + PQ_AUTH_OVERHEAD_LEN <= 172,
    "0x26-wrapped max-size 0x22 tx half must fit a single 172B LoRa frame"
);
const _: () = assert!(
    HUB_LINK_GRANT_V1_LEN + PQ_AUTH_OVERHEAD_LEN <= 172,
    "0x26-wrapped HubLinkGrantV1 must fit a single 172B LoRa frame"
);
/// Fixed header length of [`OpsTxHalfV1`] (`1B tag + 1B half_idx + 6B op_tag6 + 2B total_len = 10B`).
pub const RAW_HALF_HEADER_LEN: usize = 10;
/// Default bounded slot count for [`OpsHalfReassembler`].
pub const DEFAULT_MAX_HALF_SLOTS: usize = 128;
/// Maximum concurrent pending `0x22` half-assemblies held per `signer` (prevents one noisy or
/// compromised peer from evicting another Coordinator's emergency bulletin halves).
pub const MAX_HALF_SLOTS_PER_SIGNER: usize = 4;
/// Maximum unverified `half_idx == 1` orphan slots (never allowed to evict validated `half_0` slots).
pub const MAX_ORPHAN_H1_SLOTS: usize = 32;

/// Exact byte length of `SyncDigestV1` (1-frame fit in `128B` `ModeChannel`).
pub const SYNC_DIGEST_V1_LEN: usize = 32;
/// Fixed unsigned header length of `SignedOpsTxV1` before `atoms_bytes` (`50B`).
pub const SIGNED_TX_HEADER_LEN: usize = 50;
/// Ed25519 signature length appended to `SignedOpsTxV1` (`64B`).
pub const SIGNED_TX_SIG_LEN: usize = 64;
/// Maximum encoded `atoms_bytes` length (`126B`, keeping total `<= 240B`).
pub const SIGNED_TX_MAX_ATOMS_BYTES: usize = 126;
/// Hard ceiling on total `SignedOpsTxV1` wire length (`240B` = 8-chunk `FragmenterV2` cap).
pub const SIGNED_TX_MAX_LEN: usize =
    SIGNED_TX_HEADER_LEN + SIGNED_TX_MAX_ATOMS_BYTES + SIGNED_TX_SIG_LEN;

/// Wire atom tags (`0x01..=0x07`).
pub const ATOM_TAG_MEMBER_CHECKIN: u8 = 0x01;
pub const ATOM_TAG_GUEST_CHECKIN: u8 = 0x02;
pub const ATOM_TAG_OPEN_POST: u8 = 0x03;
pub const ATOM_TAG_MARK_ANSWERED: u8 = 0x04;
pub const ATOM_TAG_CLOSE_POST: u8 = 0x05;
pub const ATOM_TAG_PIN_BLOB: u8 = 0x06;
pub const ATOM_TAG_DISMISS_QUARANTINED: u8 = 0x07;
/// Atom tag for a coordinator `SetBulletin` (`C8`): `[0x08][lamport u32 LE][len u8][body]`.
pub const ATOM_TAG_SET_BULLETIN: u8 = 0x08;
/// Atom tag for `OpenPostV2` (`0x09`): urgency, confirmed flag, landmark, optional 8B geo pin.
pub const ATOM_TAG_OPEN_POST_V2: u8 = 0x09;
/// Atom tag for coordinator `AssignPost` (`0x0A`): task state, confirmed flag, assigned unit.
pub const ATOM_TAG_ASSIGN_POST: u8 = 0x0A;
/// Atom tag for `TeamCheckIn` (`0x0B`): field team accountability, headcount, interval, sector, geo.
pub const ATOM_TAG_TEAM_CHECKIN: u8 = 0x0B;
/// Atom tag for version-bound coordinator `SetGuestDisposition` (`0x0C`, fixed `24 B`).
pub const ATOM_TAG_GUEST_DISPOSITION_V2: u8 = 0x0C;
/// Exact encoded byte length of a `0x0C SetGuestDisposition` atom (`1 + 1 + 8 + 2 + 4 + 8 = 24 B`).
pub const GUEST_DISPOSITION_V2_ATOM_LEN: usize = 1 + 1 + 8 + 2 + 4 + 8;

/// Highest field-team slot index accepted on the wire (`DEFAULT_MAX_TEAMS_PER_HUB - 1`).
pub const MAX_WIRE_TEAM_SLOT: u8 = DEFAULT_MAX_TEAMS_PER_HUB - 1;

const _: () = assert!(
    SIGNED_TX_HEADER_LEN + GUEST_DISPOSITION_V2_ATOM_LEN + SIGNED_TX_SIG_LEN + PQ_AUTH_OVERHEAD_LEN
        <= 172,
    "0x26-wrapped single-atom SetGuestDisposition tx (155B) must fit one 172B LoRa frame"
);

const _: () = assert!(
    SIGNED_TX_HEADER_LEN
        + (1 + 2 + 1 + 1 + MAX_GUEST_HANDLE_LEN + 1 + MAX_GUEST_NOTE_LEN)
        + SIGNED_TX_SIG_LEN
        <= 172,
    "a max-length GuestCheckIn single-atom tx with u16 slot must fit one 172B MeshCore raw frame"
);
const _: () = assert!(
    1 + 4 + 1 + MAX_BULLETIN_LEN <= SIGNED_TX_MAX_ATOMS_BYTES,
    "a max-length SetBulletin atom must fit one SignedOpsTxV1"
);
const _: () = assert!(
    1 + 1
        + 4
        + 4
        + 1
        + 1
        + 8
        + 1
        + MAX_POST_PLACE_LEN
        + 1
        + MAX_POST_BODY_LEN
        + 1
        + MAX_POST_CONTACT_LEN
        <= SIGNED_TX_MAX_ATOMS_BYTES,
    "a max-length OpenPostV2 atom (with geo + contact) must fit one SignedOpsTxV1"
);
const _: () = assert!(
    SIGNED_TX_HEADER_LEN
        + (1 + 8 + 1 + 4 + 4 + 4 + 1 + 1 + MAX_ASSIGNED_UNIT_LEN)
        + SIGNED_TX_SIG_LEN
        <= 172,
    "a max-length AssignPost single-atom tx must fit one 172B MeshCore raw frame"
);
const _: () = assert!(
    SIGNED_TX_HEADER_LEN
        + (1 + 1 + 1 + 1 + 1 + 8 + 1 + MAX_TEAM_CALLSIGN_LEN + 1 + MAX_TEAM_SECTOR_LEN)
        + SIGNED_TX_SIG_LEN
        <= 172,
    "a max-length TeamCheckIn single-atom tx (with geo) must fit one 172B MeshCore raw frame"
);

/// Salt length prepended to encrypted `.bfferry` bundles (`16B`).
pub const FERRY_SALT_LEN: usize = 16;
/// SIV authentication tag length appended to encrypted `.bfferry` bundles (`16B`).
pub const FERRY_TAG_LEN: usize = 16;
/// Maximum number of transactions in a single `.lantern-sync` / `.bfferry` bundle (`u16::MAX`).
pub const MAX_FERRY_TX_COUNT: usize = 65_535;
/// Hard decompression ceiling (`4 MiB`) against zip-bomb ferry inputs.
pub const MAX_FERRY_DECOMPRESSED_LEN: usize = 4 * 1024 * 1024;

/// Wire encoding, decoding, signature, and `.bfferry` codec errors.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum WireError {
    #[error("empty ops wire frame")]
    EmptyFrame,
    #[error("unsupported ops wire version/kind tag 0x{0:02x}")]
    UnsupportedOpsVersion(u8),
    #[error("invalid ops frame length: expected {expected}, got {actual}")]
    InvalidLength { expected: usize, actual: usize },
    #[error("signed ops tx exceeds hard 240B cap ({actual} bytes)")]
    TxTooLarge { actual: usize },
    #[error("signed ops tx truncated ({actual} bytes)")]
    TxTruncated { actual: usize },
    #[error("invalid transaction incarnation or sequence (must be >= 1)")]
    InvalidSequence,
    #[error("invalid atom count {0} (must be in 1..={MAX_TX_ATOMS})")]
    InvalidAtomCount(u8),
    #[error("unknown ops atom tag 0x{0:02x}")]
    UnknownAtomTag(u8),
    #[error("invalid welfare status byte 0x{0:02x}")]
    InvalidWelfareStatus(u8),
    #[error("invalid clear quarantine action byte 0x{0:02x}")]
    InvalidClearAction(u8),
    #[error("slot index {slot} out of wire bounds (max {max})")]
    SlotOutOfBounds { slot: u16, max: u16 },
    #[error("invalid slot version (slot_inc and slot_seq must be >= 1)")]
    InvalidSlotVersion,
    #[error("invalid bulletin Lamport counter (must be >= 1)")]
    InvalidBulletinLamport,
    #[error("atoms that wait on different roles or peers cannot share a transaction")]
    MixedStanding,
    #[error("invalid urgency or task state bits 0x{0:02x}")]
    InvalidFlags(u8),
    #[error("invalid geo coordinate out of WGS84/NAD83 bounds")]
    InvalidGeoPoint,
    #[error("string field violates wire length constraint")]
    StringLengthInvalid,
    #[error("wire string field is not valid UTF-8")]
    InvalidUtf8,
    #[error("unexpected trailing bytes after decoding atoms")]
    TrailingBytes,
    #[error("invalid Ed25519 signer public key")]
    InvalidPublicKey,
    #[error("Ed25519 author signature verification failed")]
    InvalidSignature,
    #[error("ferry bundle truncated ({actual} bytes)")]
    FerryTruncated { actual: usize },
    #[error("ferry bundle authentication or decryption failed")]
    FerryAuthFailed,
    #[error("ferry bundle compression/decompression failed")]
    FerryCompressionFailed,
    #[error("ferry bundle exceeds maximum transaction or byte cap")]
    FerryTooLarge,
    #[error("invalid 0x22 tx half index {0} (must be 0 or 1)")]
    InvalidHalfIndex(u8),
    #[error("reassembled 0x22 tx halves failed 6-byte OpHash tag check")]
    HalfHashMismatch,
    #[error("0x22 half_0 header malformed or signer not authorized")]
    HalfHeaderInvalid,
    #[error("channel requires 0x26 PQ-PSK MAC authentication (bare frame rejected)")]
    PqChannelAuthRequired,
    #[error("0x26 PQ-PSK channel MAC verification failed or nested wrapper rejected")]
    PqChannelAuthFailed,
}

mod serde_sig64 {
    use super::*;

    fn nibble(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }

    pub fn serialize<S: Serializer>(sig: &[u8; 64], serializer: S) -> Result<S::Ok, S::Error> {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(128);
        for &b in sig {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        serializer.serialize_str(&out)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 64], D::Error> {
        let s = String::deserialize(deserializer)?;
        let bytes = s.as_bytes();
        if bytes.len() != 128 {
            return Err(serde::de::Error::custom("signature hex must be 128 chars"));
        }
        let mut out = [0u8; 64];
        for i in 0..64 {
            let hi = nibble(bytes[i * 2]).ok_or_else(|| serde::de::Error::custom("bad hex"))?;
            let lo = nibble(bytes[i * 2 + 1]).ok_or_else(|| serde::de::Error::custom("bad hex"))?;
            out[i] = (hi << 4) | lo;
        }
        Ok(out)
    }
}

/// Fixed `32B` single-frame anti-entropy sync digest (`ver_kind = 0x20`, `P7`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncDigestV1 {
    pub flock_tag: FlockTag,
    pub salt_nonce: u32,
    pub sender_inc: u32,
    pub sender_seq_lo24: u32,
    pub bucket_digests: [u16; 8],
}

impl SyncDigestV1 {
    /// Encode into exact 32-byte little-endian wire layout.
    pub fn encode(&self) -> [u8; SYNC_DIGEST_V1_LEN] {
        let mut buf = [0u8; SYNC_DIGEST_V1_LEN];
        buf[0] = OPS_TAG_SYNC_DIGEST_V1;
        buf[1..5].copy_from_slice(self.flock_tag.as_bytes());
        buf[5..9].copy_from_slice(&self.salt_nonce.to_le_bytes());
        buf[9..13].copy_from_slice(&self.sender_inc.to_le_bytes());
        let seq_le = (self.sender_seq_lo24 & 0x00FF_FFFF).to_le_bytes();
        buf[13..16].copy_from_slice(&seq_le[..3]);
        for (i, &b) in self.bucket_digests.iter().enumerate() {
            let off = 16 + i * 2;
            buf[off..off + 2].copy_from_slice(&b.to_le_bytes());
        }
        buf
    }

    /// Decode from an exact 32-byte slice.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.is_empty() {
            return Err(WireError::EmptyFrame);
        }
        if bytes[0] != OPS_TAG_SYNC_DIGEST_V1 {
            return Err(WireError::UnsupportedOpsVersion(bytes[0]));
        }
        if bytes.len() != SYNC_DIGEST_V1_LEN {
            return Err(WireError::InvalidLength {
                expected: SYNC_DIGEST_V1_LEN,
                actual: bytes.len(),
            });
        }
        let mut flock_tag = [0u8; 4];
        flock_tag.copy_from_slice(&bytes[1..5]);
        let salt_nonce = u32::from_le_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]);
        let sender_inc = u32::from_le_bytes([bytes[9], bytes[10], bytes[11], bytes[12]]);
        let sender_seq_lo24 = u32::from_le_bytes([bytes[13], bytes[14], bytes[15], 0]);
        let mut bucket_digests = [0u16; 8];
        for (i, slot) in bucket_digests.iter_mut().enumerate() {
            let off = 16 + i * 2;
            *slot = u16::from_le_bytes([bytes[off], bytes[off + 1]]);
        }
        Ok(Self {
            flock_tag: FlockTag::from_bytes(flock_tag),
            salt_nonce,
            sender_inc,
            sender_seq_lo24,
            bucket_digests,
        })
    }
}

mod serde_u16_64 {
    use super::*;

    pub fn serialize<S: Serializer>(arr: &[u16; 64], serializer: S) -> Result<S::Ok, S::Error> {
        arr.as_slice().serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u16; 64], D::Error> {
        let v = Vec::<u16>::deserialize(deserializer)?;
        if v.len() != 64 {
            return Err(serde::de::Error::custom(
                "sub_digests must have 64 u16 elements",
            ));
        }
        let mut out = [0u16; 64];
        out.copy_from_slice(&v);
        Ok(out)
    }
}

/// Fixed `138B` 64-sub-bucket drill-down anti-entropy sync digest (`ver_kind = 0x27`, `155B` inside `0x26 <= 172B`).
///
/// Layout:
/// `[0x27 (1B) | flock_tag (4B) | salt_nonce (4B LE) | bucket_idx (1B: 0..=7) | sub_digests ([u16; 64] = 128B LE)]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncSubDigestV1 {
    pub flock_tag: FlockTag,
    pub salt_nonce: u32,
    pub bucket_idx: u8,
    #[serde(with = "serde_u16_64")]
    pub sub_digests: [u16; 64],
}

impl SyncSubDigestV1 {
    /// Encode into exact `138`-byte little-endian wire layout.
    pub fn encode(&self) -> [u8; SYNC_SUB_DIGEST_V1_LEN] {
        let mut buf = [0u8; SYNC_SUB_DIGEST_V1_LEN];
        buf[0] = OPS_TAG_SYNC_SUB_DIGEST_V1;
        buf[1..5].copy_from_slice(self.flock_tag.as_bytes());
        buf[5..9].copy_from_slice(&self.salt_nonce.to_le_bytes());
        buf[9] = self.bucket_idx;
        for (i, &val) in self.sub_digests.iter().enumerate() {
            let off = 10 + i * 2;
            buf[off..off + 2].copy_from_slice(&val.to_le_bytes());
        }
        buf
    }

    /// Decode from an exact `138`-byte slice, validating `bucket_idx in 0..=7`.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.is_empty() {
            return Err(WireError::EmptyFrame);
        }
        if bytes[0] != OPS_TAG_SYNC_SUB_DIGEST_V1 {
            return Err(WireError::UnsupportedOpsVersion(bytes[0]));
        }
        if bytes.len() != SYNC_SUB_DIGEST_V1_LEN {
            return Err(WireError::InvalidLength {
                expected: SYNC_SUB_DIGEST_V1_LEN,
                actual: bytes.len(),
            });
        }
        let bucket_idx = bytes[9];
        if bucket_idx > 7 {
            return Err(WireError::SlotOutOfBounds {
                slot: u16::from(bucket_idx),
                max: 7,
            });
        }
        let mut flock_tag = [0u8; 4];
        flock_tag.copy_from_slice(&bytes[1..5]);
        let salt_nonce = u32::from_le_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]);
        let mut sub_digests = [0u16; 64];
        for (i, slot) in sub_digests.iter_mut().enumerate() {
            let off = 10 + i * 2;
            *slot = u16::from_le_bytes([bytes[off], bytes[off + 1]]);
        }
        Ok(Self {
            flock_tag: FlockTag::from_bytes(flock_tag),
            salt_nonce,
            bucket_idx,
            sub_digests,
        })
    }
}

/// Coordinator-signed transitive roster endorsement (`ver_kind = 0x28`, `110B` or `142B` bare,
/// `127B` or `159B` wrapped in `0x26 PqChannelAuthV1 <= 172B`, `F-04`).
///
/// Layout:
/// `[0x28 (1B) | flock_tag (4B) | voucher_prefix8 (8B) | peer_pk (32B) | flags (1B: bit0=has_pq_commit, bit1=is_coord, bit2=is_hub) | opt_pq_commit (0 or 32B) | Ed25519 sig (64B)]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RosterVouchV1 {
    pub flock_tag: FlockTag,
    pub voucher_prefix8: [u8; 8],
    pub peer_pk: PeerId,
    pub is_coord: bool,
    pub is_hub: bool,
    pub pq_burn_commit: Option<[u8; 32]>,
    #[serde(with = "serde_sig64")]
    pub sig: [u8; 64],
}

impl RosterVouchV1 {
    fn flags_byte(&self) -> u8 {
        let mut flags = 0u8;
        if self.pq_burn_commit.is_some() {
            flags |= ROSTER_VOUCH_FLAG_HAS_PQ_COMMIT;
        }
        if self.is_coord {
            flags |= ROSTER_VOUCH_FLAG_IS_COORD;
        }
        if self.is_hub {
            flags |= ROSTER_VOUCH_FLAG_IS_HUB;
        }
        flags
    }

    fn encode_unsigned(&self) -> Vec<u8> {
        let cap = if self.pq_burn_commit.is_some() {
            ROSTER_VOUCH_V1_MAX_LEN - SIGNED_TX_SIG_LEN
        } else {
            ROSTER_VOUCH_V1_MIN_LEN - SIGNED_TX_SIG_LEN
        };
        let mut out = Vec::with_capacity(cap);
        out.push(OPS_TAG_ROSTER_VOUCH_V1);
        out.extend_from_slice(self.flock_tag.as_bytes());
        out.extend_from_slice(&self.voucher_prefix8);
        out.extend_from_slice(self.peer_pk.as_bytes());
        out.push(self.flags_byte());
        if let Some(commit) = &self.pq_burn_commit {
            out.extend_from_slice(commit);
        }
        out
    }

    fn sig_message(channel_id: &[u8; 16], voucher_pk: PeerId, unsigned: &[u8]) -> Vec<u8> {
        let mut msg = Vec::with_capacity(16 + 32 + unsigned.len());
        msg.extend_from_slice(channel_id);
        msg.extend_from_slice(voucher_pk.as_bytes());
        msg.extend_from_slice(unsigned);
        msg
    }

    /// Sign a `0x28 RosterVouchV1` under [`DOMAIN_V2_OPS_ROSTER_VOUCH`] bound to `channel_id`.
    pub fn sign(
        voucher_kp: &MaskKeypair,
        channel_id: &[u8; 16],
        peer_pk: PeerId,
        is_coord: bool,
        is_hub: bool,
        pq_burn_commit: Option<[u8; 32]>,
    ) -> Result<Self, WireError> {
        peer_pk
            .to_mask_public_key()
            .map_err(|_| WireError::InvalidPublicKey)?;
        let voucher_pk = PeerId::from(voucher_kp.public_key());
        let mut vouch = Self {
            flock_tag: FlockTag::derive(channel_id),
            voucher_prefix8: voucher_pk.prefix8(),
            peer_pk,
            is_coord,
            is_hub,
            pq_burn_commit,
            sig: [0u8; 64],
        };
        let unsigned = vouch.encode_unsigned();
        let msg = Self::sig_message(channel_id, voucher_pk, &unsigned);
        vouch.sig = sign_domain_v2(voucher_kp, DOMAIN_V2_OPS_ROSTER_VOUCH, &msg);
        Ok(vouch)
    }

    /// Verify Ed25519 signature, channel binding, and canonical public keys against `voucher_pk`.
    pub fn verify(&self, channel_id: &[u8; 16], voucher_pk: PeerId) -> Result<(), WireError> {
        if self.flock_tag != FlockTag::derive(channel_id)
            || self.voucher_prefix8 != voucher_pk.prefix8()
        {
            return Err(WireError::InvalidSignature);
        }
        self.peer_pk
            .to_mask_public_key()
            .map_err(|_| WireError::InvalidPublicKey)?;
        let voucher_mpk = voucher_pk
            .to_mask_public_key()
            .map_err(|_| WireError::InvalidPublicKey)?;
        let unsigned = self.encode_unsigned();
        let msg = Self::sig_message(channel_id, voucher_pk, &unsigned);
        verify_domain_v2(&voucher_mpk, DOMAIN_V2_OPS_ROSTER_VOUCH, &msg, &self.sig)
            .map_err(|_| WireError::InvalidSignature)
    }

    /// Resolve `voucher_prefix8` against currently unblocked `coordinators` and verify the vouch,
    /// returning the authenticated coordinator [`PeerId`].
    pub fn verify_against_coordinators(
        &self,
        channel_id: &[u8; 16],
        coordinators: &BTreeSet<PeerId>,
        blocked: &BTreeSet<PeerId>,
    ) -> Result<PeerId, WireError> {
        for &coord in coordinators {
            if blocked.contains(&coord) || coord.prefix8() != self.voucher_prefix8 {
                continue;
            }
            if self.verify(channel_id, coord).is_ok() {
                return Ok(coord);
            }
        }
        Err(WireError::InvalidSignature)
    }

    /// Encode into `110` or `142` canonical wire bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.encode_unsigned();
        out.extend_from_slice(&self.sig);
        out
    }

    /// Decode a `0x28 RosterVouchV1` frame (call [`Self::verify`] or [`Self::verify_against_coordinators`] before trusting).
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.is_empty() {
            return Err(WireError::EmptyFrame);
        }
        if bytes[0] != OPS_TAG_ROSTER_VOUCH_V1 {
            return Err(WireError::UnsupportedOpsVersion(bytes[0]));
        }
        if bytes.len() < ROSTER_VOUCH_V1_MIN_LEN {
            return Err(WireError::TxTruncated {
                actual: bytes.len(),
            });
        }
        let flags = bytes[45];
        if flags & !0x07 != 0 {
            return Err(WireError::InvalidFlags(flags));
        }
        let has_pq_commit = (flags & ROSTER_VOUCH_FLAG_HAS_PQ_COMMIT) != 0;
        let expected_len = if has_pq_commit {
            ROSTER_VOUCH_V1_MAX_LEN
        } else {
            ROSTER_VOUCH_V1_MIN_LEN
        };
        if bytes.len() != expected_len {
            return Err(WireError::InvalidLength {
                expected: expected_len,
                actual: bytes.len(),
            });
        }
        let mut flock_tag = [0u8; 4];
        flock_tag.copy_from_slice(&bytes[1..5]);
        let mut voucher_prefix8 = [0u8; 8];
        voucher_prefix8.copy_from_slice(&bytes[5..13]);
        let mut peer_pk = [0u8; 32];
        peer_pk.copy_from_slice(&bytes[13..45]);
        let (pq_burn_commit, sig_off) = if has_pq_commit {
            let mut commit = [0u8; 32];
            commit.copy_from_slice(&bytes[46..78]);
            (Some(commit), 78usize)
        } else {
            (None, 46usize)
        };
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&bytes[sig_off..sig_off + 64]);
        Ok(Self {
            flock_tag: FlockTag::from_bytes(flock_tag),
            voucher_prefix8,
            peer_pk: PeerId::from_bytes(peer_pk),
            is_coord: (flags & ROSTER_VOUCH_FLAG_IS_COORD) != 0,
            is_hub: (flags & ROSTER_VOUCH_FLAG_IS_HUB) != 0,
            pq_burn_commit,
            sig,
        })
    }
}

/// Compact wire-level representation of an atomic operation (`0x01..=0x07`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum OpsAtomWire {
    MemberCheckIn {
        status: WelfareStatus,
        q_code: QCode,
        note: String,
    },
    GuestCheckIn {
        slot: u16,
        status: WelfareStatus,
        handle: String,
        note: String,
    },
    OpenPost {
        post_kind: PostKind,
        slot: u8,
        slot_inc: u32,
        slot_seq: u32,
        q_code: QCode,
        body: String,
    },
    MarkAnswered {
        target_author_prefix: [u8; 8],
        slot: u8,
        slot_inc: u32,
        slot_seq: u32,
    },
    ClosePost {
        target_author_prefix: [u8; 8],
        slot: u8,
        slot_inc: u32,
        slot_seq: u32,
    },
    PinBlob {
        blob_hash: BlobHash,
        size: u32,
        kind: u8,
        filename: String,
    },
    DismissQuarantined {
        hub_prefix: [u8; 8],
        slot: u16,
    },
    SetBulletin {
        lamport: u32,
        body: String,
    },
    OpenPostV2 {
        post_kind: PostKind,
        slot: u8,
        slot_inc: u32,
        slot_seq: u32,
        q_code: QCode,
        urgency: Urgency,
        confirmed: bool,
        geo: Option<GeoPoint>,
        place: String,
        body: String,
        #[serde(default)]
        contact: String,
    },
    AssignPost {
        target_author_prefix: [u8; 8],
        slot: u8,
        slot_inc: u32,
        slot_seq: u32,
        lamport: u32,
        state: TaskState,
        confirmed: bool,
        unit: String,
    },
    TeamCheckIn {
        slot: u8,
        status: WelfareStatus,
        active_in_field: bool,
        headcount: u8,
        interval_mins: u8,
        geo: Option<GeoPoint>,
        callsign: String,
        sector: String,
    },
    SetGuestDisposition {
        action: ClearQuarantineAction,
        hub_prefix: [u8; 8],
        slot: u16,
        target_inc: u32,
        target_seq: u64,
    },
}

impl From<&OpsAtom> for OpsAtomWire {
    fn from(atom: &OpsAtom) -> Self {
        match atom {
            OpsAtom::MemberCheckIn {
                status,
                q_code,
                note,
            } => Self::MemberCheckIn {
                status: *status,
                q_code: *q_code,
                note: note.clone(),
            },
            OpsAtom::GuestCheckIn {
                slot,
                status,
                handle,
                note,
            } => Self::GuestCheckIn {
                slot: *slot,
                status: *status,
                handle: handle.clone(),
                note: note.clone(),
            },
            OpsAtom::OpenPost {
                slot,
                slot_inc,
                slot_seq,
                post_kind,
                q_code,
                body,
            } => Self::OpenPost {
                post_kind: *post_kind,
                slot: *slot,
                slot_inc: *slot_inc,
                slot_seq: *slot_seq,
                q_code: *q_code,
                body: body.clone(),
            },
            OpsAtom::MarkAnswered {
                target_author,
                slot,
                slot_inc,
                slot_seq,
            } => Self::MarkAnswered {
                target_author_prefix: target_author.prefix8(),
                slot: *slot,
                slot_inc: *slot_inc,
                slot_seq: *slot_seq,
            },
            OpsAtom::ClosePost {
                target_author,
                slot,
                slot_inc,
                slot_seq,
            } => Self::ClosePost {
                target_author_prefix: target_author.prefix8(),
                slot: *slot,
                slot_inc: *slot_inc,
                slot_seq: *slot_seq,
            },
            OpsAtom::PinBlob {
                blob_hash,
                size,
                kind,
                filename,
            } => Self::PinBlob {
                blob_hash: *blob_hash,
                size: *size,
                kind: *kind,
                filename: filename.clone(),
            },
            OpsAtom::DismissQuarantined { hub, slot } => Self::DismissQuarantined {
                hub_prefix: hub.prefix8(),
                slot: *slot,
            },
            OpsAtom::SetBulletin { lamport, body } => Self::SetBulletin {
                lamport: *lamport,
                body: body.clone(),
            },
            OpsAtom::OpenPostV2 {
                slot,
                slot_inc,
                slot_seq,
                post_kind,
                q_code,
                urgency,
                confirmed,
                geo,
                place,
                body,
                contact,
            } => Self::OpenPostV2 {
                post_kind: *post_kind,
                slot: *slot,
                slot_inc: *slot_inc,
                slot_seq: *slot_seq,
                q_code: *q_code,
                urgency: *urgency,
                confirmed: *confirmed,
                geo: *geo,
                place: place.clone(),
                body: body.clone(),
                contact: contact.clone(),
            },
            OpsAtom::AssignPost {
                target_author,
                slot,
                slot_inc,
                slot_seq,
                lamport,
                state,
                confirmed,
                unit,
            } => Self::AssignPost {
                target_author_prefix: target_author.prefix8(),
                slot: *slot,
                slot_inc: *slot_inc,
                slot_seq: *slot_seq,
                lamport: *lamport,
                state: *state,
                confirmed: *confirmed,
                unit: unit.clone(),
            },
            OpsAtom::TeamCheckIn {
                slot,
                status,
                active_in_field,
                headcount,
                interval_mins,
                geo,
                callsign,
                sector,
            } => Self::TeamCheckIn {
                slot: *slot,
                status: *status,
                active_in_field: *active_in_field,
                headcount: *headcount,
                interval_mins: *interval_mins,
                geo: *geo,
                callsign: callsign.clone(),
                sector: sector.clone(),
            },
            OpsAtom::SetGuestDisposition {
                action,
                hub,
                slot,
                target_inc,
                target_seq,
            } => Self::SetGuestDisposition {
                action: *action,
                hub_prefix: hub.prefix8(),
                slot: *slot,
                target_inc: *target_inc,
                target_seq: *target_seq,
            },
        }
    }
}

impl OpsAtomWire {
    /// Append this atom's compact binary encoding into `out`.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), WireError> {
        match self {
            Self::MemberCheckIn {
                status,
                q_code,
                note,
            } => {
                let nb = note.as_bytes();
                if nb.len() > MAX_MEMBER_NOTE_LEN {
                    return Err(WireError::StringLengthInvalid);
                }
                out.push(ATOM_TAG_MEMBER_CHECKIN);
                out.push(status.to_byte());
                out.push(q_code.to_byte());
                out.push(nb.len() as u8);
                out.extend_from_slice(nb);
            }
            Self::GuestCheckIn {
                slot,
                status,
                handle,
                note,
            } => {
                if *slot > MAX_WIRE_GUEST_SLOT {
                    return Err(WireError::SlotOutOfBounds {
                        slot: *slot,
                        max: MAX_WIRE_GUEST_SLOT,
                    });
                }
                let hb = handle.as_bytes();
                if hb.is_empty() || hb.len() > MAX_GUEST_HANDLE_LEN {
                    return Err(WireError::StringLengthInvalid);
                }
                let nb = note.as_bytes();
                if nb.len() > MAX_GUEST_NOTE_LEN {
                    return Err(WireError::StringLengthInvalid);
                }
                out.push(ATOM_TAG_GUEST_CHECKIN);
                out.extend_from_slice(&slot.to_le_bytes());
                out.push(status.to_byte());
                out.push(hb.len() as u8);
                out.extend_from_slice(hb);
                out.push(nb.len() as u8);
                out.extend_from_slice(nb);
            }
            Self::OpenPost {
                post_kind,
                slot,
                slot_inc,
                slot_seq,
                q_code,
                body,
            } => {
                if *slot > MAX_WIRE_POST_SLOT {
                    return Err(WireError::SlotOutOfBounds {
                        slot: u16::from(*slot),
                        max: u16::from(MAX_WIRE_POST_SLOT),
                    });
                }
                if *slot_inc == 0 || *slot_seq == 0 {
                    return Err(WireError::InvalidSlotVersion);
                }
                let bb = body.as_bytes();
                if bb.len() > MAX_POST_BODY_LEN {
                    return Err(WireError::StringLengthInvalid);
                }
                out.push(ATOM_TAG_OPEN_POST);
                out.push((post_kind.to_bit() << 7) | (*slot & 0x7F));
                out.extend_from_slice(&slot_inc.to_le_bytes());
                out.extend_from_slice(&slot_seq.to_le_bytes());
                out.push(q_code.to_byte());
                out.push(bb.len() as u8);
                out.extend_from_slice(bb);
            }
            Self::MarkAnswered {
                target_author_prefix,
                slot,
                slot_inc,
                slot_seq,
            } => {
                if *slot > MAX_WIRE_POST_SLOT {
                    return Err(WireError::SlotOutOfBounds {
                        slot: u16::from(*slot),
                        max: u16::from(MAX_WIRE_POST_SLOT),
                    });
                }
                if *slot_inc == 0 || *slot_seq == 0 {
                    return Err(WireError::InvalidSlotVersion);
                }
                out.push(ATOM_TAG_MARK_ANSWERED);
                out.extend_from_slice(target_author_prefix);
                out.push(*slot);
                out.extend_from_slice(&slot_inc.to_le_bytes());
                out.extend_from_slice(&slot_seq.to_le_bytes());
            }
            Self::ClosePost {
                target_author_prefix,
                slot,
                slot_inc,
                slot_seq,
            } => {
                if *slot > MAX_WIRE_POST_SLOT {
                    return Err(WireError::SlotOutOfBounds {
                        slot: u16::from(*slot),
                        max: u16::from(MAX_WIRE_POST_SLOT),
                    });
                }
                if *slot_inc == 0 || *slot_seq == 0 {
                    return Err(WireError::InvalidSlotVersion);
                }
                out.push(ATOM_TAG_CLOSE_POST);
                out.extend_from_slice(target_author_prefix);
                out.push(*slot);
                out.extend_from_slice(&slot_inc.to_le_bytes());
                out.extend_from_slice(&slot_seq.to_le_bytes());
            }
            Self::PinBlob {
                blob_hash,
                size,
                kind,
                filename,
            } => {
                let fb = filename.as_bytes();
                if fb.is_empty() || fb.len() > MAX_BLOB_FILENAME_LEN {
                    return Err(WireError::StringLengthInvalid);
                }
                out.push(ATOM_TAG_PIN_BLOB);
                out.extend_from_slice(blob_hash.as_bytes());
                out.extend_from_slice(&size.to_le_bytes());
                out.push(*kind);
                out.push(fb.len() as u8);
                out.extend_from_slice(fb);
            }
            Self::DismissQuarantined { hub_prefix, slot } => {
                if *slot > MAX_WIRE_GUEST_SLOT {
                    return Err(WireError::SlotOutOfBounds {
                        slot: *slot,
                        max: MAX_WIRE_GUEST_SLOT,
                    });
                }
                out.push(ATOM_TAG_DISMISS_QUARANTINED);
                out.push(ClearQuarantineAction::Dismiss.to_byte());
                out.extend_from_slice(hub_prefix);
                out.extend_from_slice(&slot.to_le_bytes());
            }
            Self::SetBulletin { lamport, body } => {
                if *lamport == 0 {
                    return Err(WireError::InvalidBulletinLamport);
                }
                let bb = body.as_bytes();
                if bb.len() > MAX_BULLETIN_LEN {
                    return Err(WireError::StringLengthInvalid);
                }
                out.push(ATOM_TAG_SET_BULLETIN);
                out.extend_from_slice(&lamport.to_le_bytes());
                out.push(bb.len() as u8);
                out.extend_from_slice(bb);
            }
            Self::OpenPostV2 {
                post_kind,
                slot,
                slot_inc,
                slot_seq,
                q_code,
                urgency,
                confirmed,
                geo,
                place,
                body,
                contact,
            } => {
                if *slot > MAX_WIRE_POST_SLOT {
                    return Err(WireError::SlotOutOfBounds {
                        slot: u16::from(*slot),
                        max: u16::from(MAX_WIRE_POST_SLOT),
                    });
                }
                if *slot_inc == 0 || *slot_seq == 0 {
                    return Err(WireError::InvalidSlotVersion);
                }
                let pb = place.as_bytes();
                if pb.len() > MAX_POST_PLACE_LEN {
                    return Err(WireError::StringLengthInvalid);
                }
                let bb = body.as_bytes();
                if bb.len() > MAX_POST_BODY_LEN {
                    return Err(WireError::StringLengthInvalid);
                }
                let cb = contact.as_bytes();
                if cb.len() > MAX_POST_CONTACT_LEN {
                    return Err(WireError::StringLengthInvalid);
                }
                let mut flags = urgency.to_bits() & 0x03;
                if *confirmed {
                    flags |= 0x04;
                }
                if geo.is_some() {
                    flags |= 0x08;
                }
                if !cb.is_empty() {
                    flags |= 0x10;
                }
                out.push(ATOM_TAG_OPEN_POST_V2);
                out.push((post_kind.to_bit() << 7) | (*slot & 0x7F));
                out.extend_from_slice(&slot_inc.to_le_bytes());
                out.extend_from_slice(&slot_seq.to_le_bytes());
                out.push(q_code.to_byte());
                out.push(flags);
                if let Some(g) = geo {
                    if GeoPoint::new(g.lat_e5, g.lon_e5).is_none() {
                        return Err(WireError::InvalidGeoPoint);
                    }
                    out.extend_from_slice(&g.lat_e5.to_le_bytes());
                    out.extend_from_slice(&g.lon_e5.to_le_bytes());
                }
                out.push(pb.len() as u8);
                out.extend_from_slice(pb);
                out.push(bb.len() as u8);
                out.extend_from_slice(bb);
                if !cb.is_empty() {
                    out.push(cb.len() as u8);
                    out.extend_from_slice(cb);
                }
            }
            Self::AssignPost {
                target_author_prefix,
                slot,
                slot_inc,
                slot_seq,
                lamport,
                state,
                confirmed,
                unit,
            } => {
                if *slot > MAX_WIRE_POST_SLOT {
                    return Err(WireError::SlotOutOfBounds {
                        slot: u16::from(*slot),
                        max: u16::from(MAX_WIRE_POST_SLOT),
                    });
                }
                if *slot_inc == 0 || *slot_seq == 0 {
                    return Err(WireError::InvalidSlotVersion);
                }
                if *lamport == 0 {
                    return Err(WireError::InvalidBulletinLamport);
                }
                let ub = unit.as_bytes();
                if ub.len() > MAX_ASSIGNED_UNIT_LEN {
                    return Err(WireError::StringLengthInvalid);
                }
                let mut state_flags = state.to_bits() & 0x07;
                if *confirmed {
                    state_flags |= 0x08;
                }
                out.push(ATOM_TAG_ASSIGN_POST);
                out.extend_from_slice(target_author_prefix);
                out.push(*slot);
                out.extend_from_slice(&slot_inc.to_le_bytes());
                out.extend_from_slice(&slot_seq.to_le_bytes());
                out.extend_from_slice(&lamport.to_le_bytes());
                out.push(state_flags);
                out.push(ub.len() as u8);
                out.extend_from_slice(ub);
            }
            Self::TeamCheckIn {
                slot,
                status,
                active_in_field,
                headcount,
                interval_mins,
                geo,
                callsign,
                sector,
            } => {
                if *slot > MAX_WIRE_TEAM_SLOT {
                    return Err(WireError::SlotOutOfBounds {
                        slot: u16::from(*slot),
                        max: u16::from(MAX_WIRE_TEAM_SLOT),
                    });
                }
                let cb = callsign.as_bytes();
                if cb.is_empty() || cb.len() > MAX_TEAM_CALLSIGN_LEN {
                    return Err(WireError::StringLengthInvalid);
                }
                let sb = sector.as_bytes();
                if sb.len() > MAX_TEAM_SECTOR_LEN {
                    return Err(WireError::StringLengthInvalid);
                }
                let mut flags = status.to_byte() & 0x03;
                if geo.is_some() {
                    flags |= 0x04;
                }
                if *active_in_field {
                    flags |= 0x08;
                }
                out.push(ATOM_TAG_TEAM_CHECKIN);
                out.push(*slot);
                out.push(flags);
                out.push(*headcount);
                out.push(*interval_mins);
                if let Some(g) = geo {
                    if GeoPoint::new(g.lat_e5, g.lon_e5).is_none() {
                        return Err(WireError::InvalidGeoPoint);
                    }
                    out.extend_from_slice(&g.lat_e5.to_le_bytes());
                    out.extend_from_slice(&g.lon_e5.to_le_bytes());
                }
                out.push(cb.len() as u8);
                out.extend_from_slice(cb);
                out.push(sb.len() as u8);
                out.extend_from_slice(sb);
            }
            Self::SetGuestDisposition {
                action,
                hub_prefix,
                slot,
                target_inc,
                target_seq,
            } => {
                if *slot > MAX_WIRE_GUEST_SLOT {
                    return Err(WireError::SlotOutOfBounds {
                        slot: *slot,
                        max: MAX_WIRE_GUEST_SLOT,
                    });
                }
                if *target_inc == 0 || *target_seq == 0 {
                    return Err(WireError::InvalidSequence);
                }
                out.push(ATOM_TAG_GUEST_DISPOSITION_V2);
                out.push(action.to_byte());
                out.extend_from_slice(hub_prefix);
                out.extend_from_slice(&slot.to_le_bytes());
                out.extend_from_slice(&target_inc.to_le_bytes());
                out.extend_from_slice(&target_seq.to_le_bytes());
            }
        }
        Ok(())
    }

    /// Decode a single atom from `bytes[*cursor..]`, advancing `*cursor`.
    pub fn decode_from(bytes: &[u8], cursor: &mut usize) -> Result<Self, WireError> {
        let take = |n: usize, cur: &mut usize| -> Result<&[u8], WireError> {
            let end = cur.checked_add(n).ok_or(WireError::TxTruncated {
                actual: bytes.len(),
            })?;
            if end > bytes.len() {
                return Err(WireError::TxTruncated {
                    actual: bytes.len(),
                });
            }
            let slice = &bytes[*cur..end];
            *cur = end;
            Ok(slice)
        };

        let tag = take(1, cursor)?[0];
        match tag {
            ATOM_TAG_MEMBER_CHECKIN => {
                let hdr = take(3, cursor)?;
                let status = WelfareStatus::from_byte(hdr[0])
                    .ok_or(WireError::InvalidWelfareStatus(hdr[0]))?;
                let q_code = QCode::from_byte(hdr[1]);
                let nlen = hdr[2] as usize;
                if nlen > MAX_MEMBER_NOTE_LEN {
                    return Err(WireError::StringLengthInvalid);
                }
                let nb = take(nlen, cursor)?;
                let note = std::str::from_utf8(nb)
                    .map_err(|_| WireError::InvalidUtf8)?
                    .to_owned();
                Ok(Self::MemberCheckIn {
                    status,
                    q_code,
                    note,
                })
            }
            ATOM_TAG_GUEST_CHECKIN => {
                let hdr = take(4, cursor)?;
                let slot = u16::from_le_bytes([hdr[0], hdr[1]]);
                if slot > MAX_WIRE_GUEST_SLOT {
                    return Err(WireError::SlotOutOfBounds {
                        slot,
                        max: MAX_WIRE_GUEST_SLOT,
                    });
                }
                let status = WelfareStatus::from_byte(hdr[2])
                    .ok_or(WireError::InvalidWelfareStatus(hdr[2]))?;
                let hlen = hdr[3] as usize;
                if hlen == 0 || hlen > MAX_GUEST_HANDLE_LEN {
                    return Err(WireError::StringLengthInvalid);
                }
                let hb = take(hlen, cursor)?;
                let handle = std::str::from_utf8(hb)
                    .map_err(|_| WireError::InvalidUtf8)?
                    .to_owned();
                let mlen = take(1, cursor)?[0] as usize;
                if mlen > MAX_GUEST_NOTE_LEN {
                    return Err(WireError::StringLengthInvalid);
                }
                let mb = take(mlen, cursor)?;
                let note = std::str::from_utf8(mb)
                    .map_err(|_| WireError::InvalidUtf8)?
                    .to_owned();
                Ok(Self::GuestCheckIn {
                    slot,
                    status,
                    handle,
                    note,
                })
            }
            ATOM_TAG_OPEN_POST => {
                let hdr = take(11, cursor)?;
                let kind_slot = hdr[0];
                let post_kind = PostKind::from_bit(kind_slot >> 7);
                let slot = kind_slot & 0x7F;
                if slot > MAX_WIRE_POST_SLOT {
                    return Err(WireError::SlotOutOfBounds {
                        slot: u16::from(slot),
                        max: u16::from(MAX_WIRE_POST_SLOT),
                    });
                }
                let slot_inc = u32::from_le_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
                let slot_seq = u32::from_le_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]);
                if slot_inc == 0 || slot_seq == 0 {
                    return Err(WireError::InvalidSlotVersion);
                }
                let q_code = QCode::from_byte(hdr[9]);
                let blen = hdr[10] as usize;
                if blen > MAX_POST_BODY_LEN {
                    return Err(WireError::StringLengthInvalid);
                }
                let bb = take(blen, cursor)?;
                let body = std::str::from_utf8(bb)
                    .map_err(|_| WireError::InvalidUtf8)?
                    .to_owned();
                Ok(Self::OpenPost {
                    post_kind,
                    slot,
                    slot_inc,
                    slot_seq,
                    q_code,
                    body,
                })
            }
            ATOM_TAG_MARK_ANSWERED | ATOM_TAG_CLOSE_POST => {
                let b = take(17, cursor)?;
                let mut prefix = [0u8; 8];
                prefix.copy_from_slice(&b[0..8]);
                let slot = b[8];
                if slot > MAX_WIRE_POST_SLOT {
                    return Err(WireError::SlotOutOfBounds {
                        slot: u16::from(slot),
                        max: u16::from(MAX_WIRE_POST_SLOT),
                    });
                }
                let slot_inc = u32::from_le_bytes([b[9], b[10], b[11], b[12]]);
                let slot_seq = u32::from_le_bytes([b[13], b[14], b[15], b[16]]);
                if slot_inc == 0 || slot_seq == 0 {
                    return Err(WireError::InvalidSlotVersion);
                }
                if tag == ATOM_TAG_MARK_ANSWERED {
                    Ok(Self::MarkAnswered {
                        target_author_prefix: prefix,
                        slot,
                        slot_inc,
                        slot_seq,
                    })
                } else {
                    Ok(Self::ClosePost {
                        target_author_prefix: prefix,
                        slot,
                        slot_inc,
                        slot_seq,
                    })
                }
            }
            ATOM_TAG_PIN_BLOB => {
                let b = take(38, cursor)?;
                let mut hash = [0u8; 32];
                hash.copy_from_slice(&b[0..32]);
                let size = u32::from_le_bytes([b[32], b[33], b[34], b[35]]);
                let kind = b[36];
                let flen = b[37] as usize;
                if flen == 0 || flen > MAX_BLOB_FILENAME_LEN {
                    return Err(WireError::StringLengthInvalid);
                }
                let fb = take(flen, cursor)?;
                let filename = std::str::from_utf8(fb)
                    .map_err(|_| WireError::InvalidUtf8)?
                    .to_owned();
                Ok(Self::PinBlob {
                    blob_hash: BlobHash::from_bytes(hash),
                    size,
                    kind,
                    filename,
                })
            }
            ATOM_TAG_DISMISS_QUARANTINED => {
                let b = take(11, cursor)?;
                // C15: a slot-wide Keep names no row version, so it is not a valid atom.
                if b[0] != ClearQuarantineAction::Dismiss.to_byte() {
                    return Err(WireError::InvalidClearAction(b[0]));
                }
                let mut hub_prefix = [0u8; 8];
                hub_prefix.copy_from_slice(&b[1..9]);
                let slot = u16::from_le_bytes([b[9], b[10]]);
                if slot > MAX_WIRE_GUEST_SLOT {
                    return Err(WireError::SlotOutOfBounds {
                        slot,
                        max: MAX_WIRE_GUEST_SLOT,
                    });
                }
                Ok(Self::DismissQuarantined { hub_prefix, slot })
            }
            ATOM_TAG_SET_BULLETIN => {
                let hdr = take(5, cursor)?;
                let lamport = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
                if lamport == 0 {
                    return Err(WireError::InvalidBulletinLamport);
                }
                let blen = hdr[4] as usize;
                if blen > MAX_BULLETIN_LEN {
                    return Err(WireError::StringLengthInvalid);
                }
                let bb = take(blen, cursor)?;
                let body = std::str::from_utf8(bb)
                    .map_err(|_| WireError::InvalidUtf8)?
                    .to_owned();
                Ok(Self::SetBulletin { lamport, body })
            }
            ATOM_TAG_OPEN_POST_V2 => {
                let hdr = take(11, cursor)?;
                let kind_slot = hdr[0];
                let post_kind = PostKind::from_bit(kind_slot >> 7);
                let slot = kind_slot & 0x7F;
                if slot > MAX_WIRE_POST_SLOT {
                    return Err(WireError::SlotOutOfBounds {
                        slot: u16::from(slot),
                        max: u16::from(MAX_WIRE_POST_SLOT),
                    });
                }
                let slot_inc = u32::from_le_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
                let slot_seq = u32::from_le_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]);
                if slot_inc == 0 || slot_seq == 0 {
                    return Err(WireError::InvalidSlotVersion);
                }
                let q_code = QCode::from_byte(hdr[9]);
                let flags = hdr[10];
                if flags & !0x1F != 0 {
                    return Err(WireError::InvalidFlags(flags));
                }
                let urgency =
                    Urgency::from_bits(flags & 0x03).ok_or(WireError::InvalidFlags(flags))?;
                let confirmed = (flags & 0x04) != 0;
                let has_geo = (flags & 0x08) != 0;
                let has_contact = (flags & 0x10) != 0;
                let geo = if has_geo {
                    let gb = take(8, cursor)?;
                    let lat_e5 = i32::from_le_bytes([gb[0], gb[1], gb[2], gb[3]]);
                    let lon_e5 = i32::from_le_bytes([gb[4], gb[5], gb[6], gb[7]]);
                    Some(GeoPoint::new(lat_e5, lon_e5).ok_or(WireError::InvalidGeoPoint)?)
                } else {
                    None
                };
                let plen = take(1, cursor)?[0] as usize;
                if plen > MAX_POST_PLACE_LEN {
                    return Err(WireError::StringLengthInvalid);
                }
                let pb = take(plen, cursor)?;
                let place = std::str::from_utf8(pb)
                    .map_err(|_| WireError::InvalidUtf8)?
                    .to_owned();
                let blen = take(1, cursor)?[0] as usize;
                if blen > MAX_POST_BODY_LEN {
                    return Err(WireError::StringLengthInvalid);
                }
                let bb = take(blen, cursor)?;
                let body = std::str::from_utf8(bb)
                    .map_err(|_| WireError::InvalidUtf8)?
                    .to_owned();
                let contact = if has_contact {
                    let clen = take(1, cursor)?[0] as usize;
                    if clen == 0 || clen > MAX_POST_CONTACT_LEN {
                        return Err(WireError::StringLengthInvalid);
                    }
                    let cb = take(clen, cursor)?;
                    std::str::from_utf8(cb)
                        .map_err(|_| WireError::InvalidUtf8)?
                        .to_owned()
                } else {
                    String::new()
                };
                Ok(Self::OpenPostV2 {
                    post_kind,
                    slot,
                    slot_inc,
                    slot_seq,
                    q_code,
                    urgency,
                    confirmed,
                    geo,
                    place,
                    body,
                    contact,
                })
            }
            ATOM_TAG_ASSIGN_POST => {
                let b = take(23, cursor)?;
                let mut prefix = [0u8; 8];
                prefix.copy_from_slice(&b[0..8]);
                let slot = b[8];
                if slot > MAX_WIRE_POST_SLOT {
                    return Err(WireError::SlotOutOfBounds {
                        slot: u16::from(slot),
                        max: u16::from(MAX_WIRE_POST_SLOT),
                    });
                }
                let slot_inc = u32::from_le_bytes([b[9], b[10], b[11], b[12]]);
                let slot_seq = u32::from_le_bytes([b[13], b[14], b[15], b[16]]);
                if slot_inc == 0 || slot_seq == 0 {
                    return Err(WireError::InvalidSlotVersion);
                }
                let lamport = u32::from_le_bytes([b[17], b[18], b[19], b[20]]);
                if lamport == 0 {
                    return Err(WireError::InvalidBulletinLamport);
                }
                let state_flags = b[21];
                if state_flags & !0x0F != 0 {
                    return Err(WireError::InvalidFlags(state_flags));
                }
                let state = TaskState::from_bits(state_flags & 0x07)
                    .ok_or(WireError::InvalidFlags(state_flags))?;
                let confirmed = (state_flags & 0x08) != 0;
                let ulen = b[22] as usize;
                if ulen > MAX_ASSIGNED_UNIT_LEN {
                    return Err(WireError::StringLengthInvalid);
                }
                let ub = take(ulen, cursor)?;
                let unit = std::str::from_utf8(ub)
                    .map_err(|_| WireError::InvalidUtf8)?
                    .to_owned();
                Ok(Self::AssignPost {
                    target_author_prefix: prefix,
                    slot,
                    slot_inc,
                    slot_seq,
                    lamport,
                    state,
                    confirmed,
                    unit,
                })
            }
            ATOM_TAG_TEAM_CHECKIN => {
                let hdr = take(4, cursor)?;
                let slot = hdr[0];
                if slot > MAX_WIRE_TEAM_SLOT {
                    return Err(WireError::SlotOutOfBounds {
                        slot: u16::from(slot),
                        max: u16::from(MAX_WIRE_TEAM_SLOT),
                    });
                }
                let flags = hdr[1];
                if flags & !0x0F != 0 {
                    return Err(WireError::InvalidFlags(flags));
                }
                let status = WelfareStatus::from_byte(flags & 0x03)
                    .ok_or(WireError::InvalidWelfareStatus(flags & 0x03))?;
                let has_geo = (flags & 0x04) != 0;
                let active_in_field = (flags & 0x08) != 0;
                let headcount = hdr[2];
                let interval_mins = hdr[3];
                let geo = if has_geo {
                    let gb = take(8, cursor)?;
                    let lat_e5 = i32::from_le_bytes([gb[0], gb[1], gb[2], gb[3]]);
                    let lon_e5 = i32::from_le_bytes([gb[4], gb[5], gb[6], gb[7]]);
                    Some(GeoPoint::new(lat_e5, lon_e5).ok_or(WireError::InvalidGeoPoint)?)
                } else {
                    None
                };
                let clen = take(1, cursor)?[0] as usize;
                if clen == 0 || clen > MAX_TEAM_CALLSIGN_LEN {
                    return Err(WireError::StringLengthInvalid);
                }
                let cb = take(clen, cursor)?;
                let callsign = std::str::from_utf8(cb)
                    .map_err(|_| WireError::InvalidUtf8)?
                    .to_owned();
                let slen = take(1, cursor)?[0] as usize;
                if slen > MAX_TEAM_SECTOR_LEN {
                    return Err(WireError::StringLengthInvalid);
                }
                let sb = take(slen, cursor)?;
                let sector = std::str::from_utf8(sb)
                    .map_err(|_| WireError::InvalidUtf8)?
                    .to_owned();
                Ok(Self::TeamCheckIn {
                    slot,
                    status,
                    active_in_field,
                    headcount,
                    interval_mins,
                    geo,
                    callsign,
                    sector,
                })
            }
            ATOM_TAG_GUEST_DISPOSITION_V2 => {
                let b = take(23, cursor)?;
                let action = ClearQuarantineAction::from_byte(b[0])
                    .ok_or(WireError::InvalidClearAction(b[0]))?;
                let mut hub_prefix = [0u8; 8];
                hub_prefix.copy_from_slice(&b[1..9]);
                let slot = u16::from_le_bytes([b[9], b[10]]);
                if slot > MAX_WIRE_GUEST_SLOT {
                    return Err(WireError::SlotOutOfBounds {
                        slot,
                        max: MAX_WIRE_GUEST_SLOT,
                    });
                }
                let target_inc = u32::from_le_bytes([b[11], b[12], b[13], b[14]]);
                let target_seq =
                    u64::from_le_bytes([b[15], b[16], b[17], b[18], b[19], b[20], b[21], b[22]]);
                if target_inc == 0 || target_seq == 0 {
                    return Err(WireError::InvalidSequence);
                }
                Ok(Self::SetGuestDisposition {
                    action,
                    hub_prefix,
                    slot,
                    target_inc,
                    target_seq,
                })
            }
            other => Err(WireError::UnknownAtomTag(other)),
        }
    }
}

/// Self-authenticating v1 Ops transaction (`ver_kind = 0x21`, `<= 240B`, `P2`, `C3`, `P4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedOpsTxV1 {
    pub signer: PeerId,
    pub inc: u32,
    pub seq: u64,
    pub epoch_day: u32,
    pub atoms: Vec<OpsAtomWire>,
    #[serde(with = "serde_sig64")]
    pub author_sig: [u8; 64],
}

/// What an atom needs, beyond a live signer, in order to count (`C20`, `C21`). Decided from the
/// bytes alone, so every node agrees.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AtomStanding {
    /// Only a coordinator may sign it: every coordinator-only kind, and a close of someone
    /// else's post.
    pub needs_coordinator: bool,
    /// Only a Hub may sign it: a `GuestCheckIn`. A vouched Hub can lose the Hub role and stay a
    /// member, so this waits on its own standing.
    pub needs_hub: bool,
    /// Prefix of the other peer whose entry it marks, if any.
    pub marks_entry_of: Option<[u8; 8]>,
}

impl OpsAtomWire {
    /// See [`AtomStanding`].
    pub fn standing(&self, signer: &PeerId) -> AtomStanding {
        let other = |prefix: &[u8; 8]| (*prefix != signer.prefix8()).then_some(*prefix);
        match self {
            OpsAtomWire::MarkAnswered {
                target_author_prefix,
                ..
            } => AtomStanding {
                needs_coordinator: false,
                needs_hub: false,
                marks_entry_of: other(target_author_prefix),
            },
            OpsAtomWire::ClosePost {
                target_author_prefix,
                ..
            } => AtomStanding {
                needs_coordinator: other(target_author_prefix).is_some(),
                needs_hub: false,
                marks_entry_of: other(target_author_prefix),
            },
            OpsAtomWire::AssignPost {
                target_author_prefix,
                ..
            } => AtomStanding {
                needs_coordinator: true,
                needs_hub: false,
                marks_entry_of: other(target_author_prefix),
            },
            OpsAtomWire::DismissQuarantined { hub_prefix, .. }
            | OpsAtomWire::SetGuestDisposition { hub_prefix, .. } => AtomStanding {
                needs_coordinator: true,
                needs_hub: false,
                marks_entry_of: other(hub_prefix),
            },
            OpsAtomWire::SetBulletin { .. } => AtomStanding {
                needs_coordinator: true,
                needs_hub: false,
                marks_entry_of: None,
            },
            OpsAtomWire::GuestCheckIn { .. } => AtomStanding {
                needs_coordinator: false,
                needs_hub: true,
                marks_entry_of: None,
            },
            OpsAtomWire::MemberCheckIn { .. }
            | OpsAtomWire::OpenPost { .. }
            | OpsAtomWire::PinBlob { .. }
            | OpsAtomWire::OpenPostV2 { .. }
            | OpsAtomWire::TeamCheckIn { .. } => AtomStanding {
                needs_coordinator: false,
                needs_hub: false,
                marks_entry_of: None,
            },
        }
    }
}

impl SignedOpsTxV1 {
    /// True if this transaction acts as a coordinator (`C20`): it carries an atom only a
    /// coordinator may sign, and so counts only while its signer is a live coordinator.
    pub fn acts_as_coordinator(&self) -> bool {
        self.atoms
            .iter()
            .any(|a| a.standing(&self.signer).needs_coordinator)
    }

    /// True if this transaction acts as a Hub: it carries a `GuestCheckIn`, and so counts only
    /// while its signer is an effective Hub (`C2`, `D15`).
    pub fn acts_as_hub(&self) -> bool {
        self.atoms
            .iter()
            .any(|a| a.standing(&self.signer).needs_hub)
    }

    /// The standing every atom of this transaction shares, or `None` if they differ.
    ///
    /// One signature covers all atoms, and a node holds a transaction back whole while its
    /// signer lacks the coordinator or Hub role (`C20`) or the peer whose entry it marks has no
    /// lineage (`C19`). So all atoms must wait on the same things; otherwise part of a transaction
    /// would be visible on one node and never reach another (`C21`).
    pub fn standing(&self) -> Option<AtomStanding> {
        let mut atoms = self.atoms.iter().map(|a| a.standing(&self.signer));
        let first = atoms.next()?;
        atoms.all(|s| s == first).then_some(first)
    }

    /// Encode the unsigned `50 + M` header+atoms prefix (`bytes[0..50+M]`).
    fn encode_unsigned_body(
        signer: PeerId,
        inc: u32,
        seq: u64,
        epoch_day: u32,
        atoms: &[OpsAtomWire],
    ) -> Result<Vec<u8>, WireError> {
        if inc == 0 || inc == u32::MAX || seq == 0 {
            return Err(WireError::InvalidSequence);
        }
        if atoms.is_empty() || atoms.len() > MAX_TX_ATOMS {
            return Err(WireError::InvalidAtomCount(atoms.len() as u8));
        }
        let mut body = Vec::with_capacity(SIGNED_TX_HEADER_LEN + 64);
        body.push(OPS_TAG_SIGNED_TX_V1);
        body.extend_from_slice(signer.as_bytes());
        body.extend_from_slice(&inc.to_le_bytes());
        body.extend_from_slice(&seq.to_le_bytes());
        body.extend_from_slice(&epoch_day.to_le_bytes());
        body.push(atoms.len() as u8);
        for atom in atoms {
            atom.encode_into(&mut body)?;
        }
        let atoms_len = body.len() - SIGNED_TX_HEADER_LEN;
        if atoms_len > SIGNED_TX_MAX_ATOMS_BYTES {
            return Err(WireError::TxTooLarge {
                actual: body.len() + SIGNED_TX_SIG_LEN,
            });
        }
        Ok(body)
    }

    fn build_sig_message(channel_id: &[u8; 16], unsigned_body: &[u8]) -> Vec<u8> {
        let mut msg = Vec::with_capacity(16 + unsigned_body.len());
        msg.extend_from_slice(channel_id);
        msg.extend_from_slice(unsigned_body);
        msg
    }

    /// Construct and sign a canonical `SignedOpsTxV1` bound to `channel_id` (`C3`).
    pub fn sign(
        keypair: &MaskKeypair,
        channel_id: &[u8; 16],
        inc: u32,
        seq: u64,
        epoch_day: u32,
        atoms: Vec<OpsAtomWire>,
    ) -> Result<Self, WireError> {
        let signer = PeerId::from(keypair.public_key());
        let unsigned_body = Self::encode_unsigned_body(signer, inc, seq, epoch_day, &atoms)?;
        let sig_msg = Self::build_sig_message(channel_id, &unsigned_body);
        let author_sig = sign_domain_v2(keypair, DOMAIN_V2_OPS_TX_SIG, &sig_msg);
        Ok(Self {
            signer,
            inc,
            seq,
            epoch_day,
            atoms,
            author_sig,
        })
    }

    /// Verify the inner Ed25519 signature bound to `channel_id` (`C3`, strict Ed25519).
    pub fn verify(&self, channel_id: &[u8; 16]) -> Result<(), WireError> {
        let pk = self
            .signer
            .to_mask_public_key()
            .map_err(|_| WireError::InvalidPublicKey)?;
        let unsigned_body = Self::encode_unsigned_body(
            self.signer,
            self.inc,
            self.seq,
            self.epoch_day,
            &self.atoms,
        )?;
        let sig_msg = Self::build_sig_message(channel_id, &unsigned_body);
        verify_domain_v2(&pk, DOMAIN_V2_OPS_TX_SIG, &sig_msg, &self.author_sig)
            .map_err(|_| WireError::InvalidSignature)
    }

    /// Encode into canonical wire bytes (`114 + M <= 240` bytes).
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let mut out = Self::encode_unsigned_body(
            self.signer,
            self.inc,
            self.seq,
            self.epoch_day,
            &self.atoms,
        )?;
        out.extend_from_slice(&self.author_sig);
        Ok(out)
    }

    /// Compute content-addressed `OpHash = BLAKE3("blackfeather-v2-ops-tx-id", encoded_tx_bytes)`.
    pub fn op_hash(&self) -> Result<OpHash, WireError> {
        let raw = self.encode()?;
        Ok(OpHash::compute(&raw))
    }

    /// Decode a canonical `SignedOpsTxV1` from wire bytes (does NOT verify signature; call [`Self::verify`]).
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.is_empty() {
            return Err(WireError::EmptyFrame);
        }
        if bytes[0] != OPS_TAG_SIGNED_TX_V1 {
            return Err(WireError::UnsupportedOpsVersion(bytes[0]));
        }
        if bytes.len() > SIGNED_TX_MAX_LEN {
            return Err(WireError::TxTooLarge {
                actual: bytes.len(),
            });
        }
        if bytes.len() < SIGNED_TX_HEADER_LEN + 1 + SIGNED_TX_SIG_LEN {
            return Err(WireError::TxTruncated {
                actual: bytes.len(),
            });
        }

        let mut signer_bytes = [0u8; 32];
        signer_bytes.copy_from_slice(&bytes[1..33]);
        let signer = PeerId::from_bytes(signer_bytes);
        let inc = u32::from_le_bytes([bytes[33], bytes[34], bytes[35], bytes[36]]);
        let seq = u64::from_le_bytes([
            bytes[37], bytes[38], bytes[39], bytes[40], bytes[41], bytes[42], bytes[43], bytes[44],
        ]);
        if inc == 0 || inc == u32::MAX || seq == 0 {
            return Err(WireError::InvalidSequence);
        }
        let epoch_day = u32::from_le_bytes([bytes[45], bytes[46], bytes[47], bytes[48]]);
        let atom_count = bytes[49];
        if atom_count == 0 || usize::from(atom_count) > MAX_TX_ATOMS {
            return Err(WireError::InvalidAtomCount(atom_count));
        }

        let sig_offset = bytes.len() - SIGNED_TX_SIG_LEN;
        let atoms_slice = &bytes[SIGNED_TX_HEADER_LEN..sig_offset];
        let mut cursor = 0usize;
        let mut atoms = Vec::with_capacity(usize::from(atom_count));
        for _ in 0..atom_count {
            atoms.push(OpsAtomWire::decode_from(atoms_slice, &mut cursor)?);
        }
        if cursor != atoms_slice.len() {
            return Err(WireError::TrailingBytes);
        }

        let mut author_sig = [0u8; 64];
        author_sig.copy_from_slice(&bytes[sig_offset..]);

        Ok(Self {
            signer,
            inc,
            seq,
            epoch_day,
            atoms,
            author_sig,
        })
    }
}

/// Stateless half of an oversized `SignedOpsTxV1` (`ver_kind = 0x22`), allowing `173..=240B`
/// transactions (64B posts, 112B bulletins, multi-atom batches) to traverse `172B` MeshCore links
/// in two `<= 130B` frames with zero ACKs or retry timers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpsTxHalfV1 {
    pub half_idx: u8,
    pub op_tag6: [u8; 6],
    pub total_len: u16,
    pub data: Vec<u8>,
}

impl OpsTxHalfV1 {
    /// Expected byte length of `data` for `(total_len, half_idx)`.
    #[inline]
    pub const fn expected_half_len(total_len: usize, half_idx: u8) -> usize {
        let h0 = total_len.div_ceil(2);
        if half_idx == 0 { h0 } else { total_len - h0 }
    }

    /// Encode this half into `10 + data.len()` wire bytes (`<= 130B`).
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        if self.half_idx > 1 {
            return Err(WireError::InvalidHalfIndex(self.half_idx));
        }
        let total = usize::from(self.total_len);
        let min_tx_len = SIGNED_TX_HEADER_LEN + 2 + SIGNED_TX_SIG_LEN;
        if total < min_tx_len || total > SIGNED_TX_MAX_LEN {
            return Err(WireError::InvalidLength {
                expected: SIGNED_TX_MAX_LEN,
                actual: total,
            });
        }
        let expected = Self::expected_half_len(total, self.half_idx);
        if self.data.len() != expected {
            return Err(WireError::InvalidLength {
                expected,
                actual: self.data.len(),
            });
        }
        let mut out = Vec::with_capacity(RAW_HALF_HEADER_LEN + self.data.len());
        out.push(OPS_TAG_RAW_HALF_V1);
        out.push(self.half_idx);
        out.extend_from_slice(&self.op_tag6);
        out.extend_from_slice(&self.total_len.to_le_bytes());
        out.extend_from_slice(&self.data);
        Ok(out)
    }

    /// Parse and validate a `0x22` half frame strictly at the boundary.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.is_empty() {
            return Err(WireError::EmptyFrame);
        }
        if bytes[0] != OPS_TAG_RAW_HALF_V1 {
            return Err(WireError::UnsupportedOpsVersion(bytes[0]));
        }
        if bytes.len() <= RAW_HALF_HEADER_LEN {
            return Err(WireError::TxTruncated {
                actual: bytes.len(),
            });
        }
        let half_idx = bytes[1];
        if half_idx > 1 {
            return Err(WireError::InvalidHalfIndex(half_idx));
        }
        let mut op_tag6 = [0u8; 6];
        op_tag6.copy_from_slice(&bytes[2..8]);
        let total_len = u16::from_le_bytes([bytes[8], bytes[9]]);
        let total = usize::from(total_len);
        let min_tx_len = SIGNED_TX_HEADER_LEN + 2 + SIGNED_TX_SIG_LEN;
        if total < min_tx_len || total > SIGNED_TX_MAX_LEN {
            return Err(WireError::InvalidLength {
                expected: SIGNED_TX_MAX_LEN,
                actual: total,
            });
        }
        let data = &bytes[RAW_HALF_HEADER_LEN..];
        let expected = Self::expected_half_len(total, half_idx);
        if data.len() != expected {
            return Err(WireError::InvalidLength {
                expected,
                actual: data.len(),
            });
        }
        Ok(Self {
            half_idx,
            op_tag6,
            total_len,
            data: data.to_vec(),
        })
    }

    /// Inspect the `SignedOpsTxV1` header and complete/partial atom framing carried inside
    /// `half_idx == 0` BEFORE allocating a reassembly slot, returning `Some(signer)` iff the
    /// header tag, canonical signer key, `(inc < u32::MAX, seq)`, `atom_count`, and atom prefix
    /// inside `half_0` are wire-valid (`F-10`).
    pub fn peek_half0_signer(&self) -> Option<PeerId> {
        let total = usize::from(self.total_len);
        let min_tx_len = SIGNED_TX_HEADER_LEN + 2 + SIGNED_TX_SIG_LEN;
        if self.half_idx != 0
            || total < min_tx_len
            || total > SIGNED_TX_MAX_LEN
            || self.data.len() != Self::expected_half_len(total, 0)
            || self.data.len() < SIGNED_TX_HEADER_LEN
        {
            return None;
        }
        if self.data[0] != OPS_TAG_SIGNED_TX_V1 {
            return None;
        }
        let mut pk = [0u8; 32];
        pk.copy_from_slice(&self.data[1..33]);
        let signer = PeerId(pk);
        signer.to_mask_public_key().ok()?;
        let inc = u32::from_le_bytes([self.data[33], self.data[34], self.data[35], self.data[36]]);
        let seq = u64::from_le_bytes([
            self.data[37],
            self.data[38],
            self.data[39],
            self.data[40],
            self.data[41],
            self.data[42],
            self.data[43],
            self.data[44],
        ]);
        let atom_count = self.data[49];
        if inc == 0
            || inc == u32::MAX
            || seq == 0
            || atom_count == 0
            || usize::from(atom_count) > MAX_TX_ATOMS
        {
            return None;
        }

        let total_atoms_len = total - SIGNED_TX_HEADER_LEN - SIGNED_TX_SIG_LEN;
        let avail_atoms_end = self.data.len().min(SIGNED_TX_HEADER_LEN + total_atoms_len);
        let h0_atoms = &self.data[SIGNED_TX_HEADER_LEN..avail_atoms_end];
        let all_atoms_in_h0 = self.data.len() >= SIGNED_TX_HEADER_LEN + total_atoms_len;
        let total_atoms = usize::from(atom_count);

        let mut cursor = 0usize;
        for idx in 0..total_atoms {
            let start = cursor;
            match OpsAtomWire::decode_from(h0_atoms, &mut cursor) {
                Ok(_) => {
                    if idx + 1 == total_atoms {
                        if cursor != total_atoms_len {
                            return None;
                        }
                    } else if cursor >= total_atoms_len {
                        return None;
                    }
                }
                Err(WireError::TxTruncated { .. }) if !all_atoms_in_h0 => {
                    let rem = &h0_atoms[start..];
                    let budget = total_atoms_len.checked_sub(start)?;
                    let atoms_left = total_atoms - idx;
                    if !validate_partial_atom_prefix(rem, budget, atoms_left) {
                        return None;
                    }
                    break;
                }
                Err(_) => return None,
            }
        }
        Some(signer)
    }
}

fn validate_partial_atom_prefix(rem: &[u8], budget: usize, atoms_left: usize) -> bool {
    // Every valid atom is at least 4 bytes (`0x01 MemberCheckIn` with empty note).
    let Some(other_min) = atoms_left.checked_sub(1).and_then(|n| n.checked_mul(4)) else {
        return false;
    };
    if budget < other_min + 4 {
        return false;
    }
    let atom_budget = budget - other_min;
    if rem.is_empty() {
        return true;
    }
    let check_exact = |exact: usize| -> bool {
        if atoms_left == 1 {
            exact == atom_budget
        } else {
            exact <= atom_budget
        }
    };
    match rem[0] {
        ATOM_TAG_MEMBER_CHECKIN => {
            if rem.len() >= 2 && WelfareStatus::from_byte(rem[1]).is_none() {
                return false;
            }
            if rem.len() >= 4 {
                let nlen = usize::from(rem[3]);
                if nlen > MAX_MEMBER_NOTE_LEN || !check_exact(4 + nlen) {
                    return false;
                }
            }
            true
        }
        ATOM_TAG_GUEST_CHECKIN => {
            if atom_budget < 7 {
                return false;
            }
            if rem.len() >= 3 && u16::from_le_bytes([rem[1], rem[2]]) > MAX_WIRE_GUEST_SLOT {
                return false;
            }
            if rem.len() >= 4 && WelfareStatus::from_byte(rem[3]).is_none() {
                return false;
            }
            if rem.len() >= 5 {
                let hlen = usize::from(rem[4]);
                if hlen == 0 || hlen > MAX_GUEST_HANDLE_LEN || 6 + hlen > atom_budget {
                    return false;
                }
                if rem.len() >= 6 + hlen {
                    let mlen = usize::from(rem[5 + hlen]);
                    if mlen > MAX_GUEST_NOTE_LEN || !check_exact(6 + hlen + mlen) {
                        return false;
                    }
                }
            }
            true
        }
        ATOM_TAG_OPEN_POST => {
            if atom_budget < 12 {
                return false;
            }
            if rem.len() >= 6 && u32::from_le_bytes([rem[2], rem[3], rem[4], rem[5]]) == 0 {
                return false;
            }
            if rem.len() >= 10 && u32::from_le_bytes([rem[6], rem[7], rem[8], rem[9]]) == 0 {
                return false;
            }
            if rem.len() >= 12 {
                let blen = usize::from(rem[11]);
                if blen > MAX_POST_BODY_LEN || !check_exact(12 + blen) {
                    return false;
                }
            }
            true
        }
        ATOM_TAG_MARK_ANSWERED | ATOM_TAG_CLOSE_POST => {
            if !check_exact(18) {
                return false;
            }
            if rem.len() >= 10 && rem[9] > MAX_WIRE_POST_SLOT {
                return false;
            }
            if rem.len() >= 14 && u32::from_le_bytes([rem[10], rem[11], rem[12], rem[13]]) == 0 {
                return false;
            }
            true
        }
        ATOM_TAG_PIN_BLOB => {
            if atom_budget < 40 {
                return false;
            }
            if rem.len() >= 39 {
                let flen = usize::from(rem[38]);
                if flen == 0 || flen > MAX_BLOB_FILENAME_LEN || !check_exact(39 + flen) {
                    return false;
                }
            }
            true
        }
        ATOM_TAG_DISMISS_QUARANTINED => {
            if !check_exact(12) {
                return false;
            }
            if rem.len() >= 2 && rem[1] != ClearQuarantineAction::Dismiss.to_byte() {
                return false;
            }
            true
        }
        ATOM_TAG_SET_BULLETIN => {
            if atom_budget < 6 {
                return false;
            }
            if rem.len() >= 5 && u32::from_le_bytes([rem[1], rem[2], rem[3], rem[4]]) == 0 {
                return false;
            }
            if rem.len() >= 6 {
                let blen = usize::from(rem[5]);
                if blen > MAX_BULLETIN_LEN || !check_exact(6 + blen) {
                    return false;
                }
            }
            true
        }
        ATOM_TAG_OPEN_POST_V2 => {
            if atom_budget < 14 {
                return false;
            }
            if rem.len() >= 6 && u32::from_le_bytes([rem[2], rem[3], rem[4], rem[5]]) == 0 {
                return false;
            }
            if rem.len() >= 10 && u32::from_le_bytes([rem[6], rem[7], rem[8], rem[9]]) == 0 {
                return false;
            }
            if rem.len() >= 12 {
                let flags = rem[11];
                if flags & !0x1F != 0 || Urgency::from_bits(flags & 0x03).is_none() {
                    return false;
                }
                let min_v2 = 14
                    + if (flags & 0x08) != 0 { 8 } else { 0 }
                    + if (flags & 0x10) != 0 { 2 } else { 0 };
                if atom_budget < min_v2 {
                    return false;
                }
            }
            true
        }
        ATOM_TAG_ASSIGN_POST => {
            if atom_budget < 24 {
                return false;
            }
            if rem.len() >= 10 && rem[9] > MAX_WIRE_POST_SLOT {
                return false;
            }
            if rem.len() >= 14 && u32::from_le_bytes([rem[10], rem[11], rem[12], rem[13]]) == 0 {
                return false;
            }
            if rem.len() >= 18 && u32::from_le_bytes([rem[14], rem[15], rem[16], rem[17]]) == 0 {
                return false;
            }
            if rem.len() >= 22 && u32::from_le_bytes([rem[18], rem[19], rem[20], rem[21]]) == 0 {
                return false;
            }
            if rem.len() >= 23
                && ((rem[22] & !0x0F) != 0 || TaskState::from_bits(rem[22] & 0x07).is_none())
            {
                return false;
            }
            if rem.len() >= 24 {
                let ulen = usize::from(rem[23]);
                if ulen > MAX_ASSIGNED_UNIT_LEN || !check_exact(24 + ulen) {
                    return false;
                }
            }
            true
        }
        ATOM_TAG_TEAM_CHECKIN => {
            if atom_budget < 8 {
                return false;
            }
            if rem.len() >= 2 && rem[1] > MAX_WIRE_TEAM_SLOT {
                return false;
            }
            if rem.len() >= 3
                && ((rem[2] & !0x0F) != 0 || WelfareStatus::from_byte(rem[2] & 0x03).is_none())
            {
                return false;
            }
            true
        }
        ATOM_TAG_GUEST_DISPOSITION_V2 => {
            if !check_exact(24) {
                return false;
            }
            if rem.len() >= 2 && ClearQuarantineAction::from_byte(rem[1]).is_none() {
                return false;
            }
            if rem.len() >= 12 && u16::from_le_bytes([rem[10], rem[11]]) > MAX_WIRE_GUEST_SLOT {
                return false;
            }
            if rem.len() >= 16 && u32::from_le_bytes([rem[12], rem[13], rem[14], rem[15]]) == 0 {
                return false;
            }
            true
        }
        _ => false,
    }
}

/// Encode `tx` into `1` raw `0x21` frame when `<= max_mtu` bytes, or `2` stateless `0x22` halves
/// (`<= 130B` each) when `tx` exceeds `max_mtu` (e.g. `172B` MeshCore multi-hop cap).
pub fn encode_tx_for_mtu(tx: &SignedOpsTxV1, max_mtu: usize) -> Result<Vec<Vec<u8>>, WireError> {
    let raw = tx.encode()?;
    if raw.len() <= max_mtu {
        return Ok(vec![raw]);
    }
    let op_hash = OpHash::compute(&raw);
    let mut op_tag6 = [0u8; 6];
    op_tag6.copy_from_slice(&op_hash.0[..6]);
    let total_len = raw.len() as u16;
    let mid = raw.len().div_ceil(2);
    let h0 = OpsTxHalfV1 {
        half_idx: 0,
        op_tag6,
        total_len,
        data: raw[..mid].to_vec(),
    }
    .encode()?;
    let h1 = OpsTxHalfV1 {
        half_idx: 1,
        op_tag6,
        total_len,
        data: raw[mid..].to_vec(),
    }
    .encode()?;
    if h0.len() > max_mtu || h1.len() > max_mtu {
        return Err(WireError::TxTooLarge {
            actual: h0.len().max(h1.len()),
        });
    }
    Ok(vec![h0, h1])
}

#[derive(Debug, Clone)]
struct PendingHalfSlot {
    seq: u64,
    total_len: u16,
    signer: Option<PeerId>,
    h0: Option<Vec<u8>>,
    h1: Option<Vec<u8>>,
}

/// Bounded deterministic reassembler for `0x22` [`OpsTxHalfV1`] frames (`BTreeMap`, zero clocks).
#[derive(Debug, Clone)]
pub struct OpsHalfReassembler {
    max_slots: usize,
    next_seq: u64,
    slots: BTreeMap<[u8; 6], PendingHalfSlot>,
}

impl Default for OpsHalfReassembler {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_HALF_SLOTS)
    }
}

impl OpsHalfReassembler {
    pub fn new(max_slots: usize) -> Self {
        Self {
            max_slots: max_slots.max(1),
            next_seq: 1,
            slots: BTreeMap::new(),
        }
    }

    pub fn pending_len(&self) -> usize {
        self.slots.len()
    }

    /// Push one validated `OpsTxHalfV1` (accepting any syntactically valid `half_0` signer).
    pub fn push_half(&mut self, half: OpsTxHalfV1) -> Result<Option<SignedOpsTxV1>, WireError> {
        self.push_half_authorized(half, |_| true)
    }

    /// Push one `OpsTxHalfV1` enforcing pre-slot `half_0` header + roster authorization and
    /// per-signer / orphan-`half_1` slot isolation so RF half-floods cannot evict legitimate ops.
    pub fn push_half_authorized(
        &mut self,
        half: OpsTxHalfV1,
        is_authorized_signer: impl Fn(&PeerId) -> bool,
    ) -> Result<Option<SignedOpsTxV1>, WireError> {
        let h0_signer = if half.half_idx == 0 {
            let signer = half
                .peek_half0_signer()
                .ok_or(WireError::HalfHeaderInvalid)?;
            if !is_authorized_signer(&signer) {
                return Err(WireError::HalfHeaderInvalid);
            }
            Some(signer)
        } else {
            None
        };

        if !self.slots.contains_key(&half.op_tag6) {
            if let Some(signer) = h0_signer {
                // Per-signer cap: one noisy/compromised peer can never evict another signer's half_0!
                let signer_count = self
                    .slots
                    .values()
                    .filter(|s| s.signer == Some(signer))
                    .count();
                if signer_count >= MAX_HALF_SLOTS_PER_SIGNER
                    && let Some((&oldest_tag, _)) = self
                        .slots
                        .iter()
                        .filter(|(_, s)| s.signer == Some(signer))
                        .min_by_key(|(_, s)| s.seq)
                {
                    self.slots.remove(&oldest_tag);
                }
            } else {
                // Orphan half_1 cap: unverified half_1s only evict other unverified half_1s!
                let orphan_cap = MAX_ORPHAN_H1_SLOTS.min((self.max_slots / 2).max(1));
                let orphan_count = self.slots.values().filter(|s| s.h0.is_none()).count();
                if orphan_count >= orphan_cap
                    && let Some((&oldest_orphan, _)) = self
                        .slots
                        .iter()
                        .filter(|(_, s)| s.h0.is_none())
                        .min_by_key(|(_, s)| s.seq)
                {
                    self.slots.remove(&oldest_orphan);
                }
            }

            if self.slots.len() >= self.max_slots {
                // Always prefer evicting an unverified orphan half_1 before any validated half_0.
                let victim = self
                    .slots
                    .iter()
                    .filter(|(_, s)| s.h0.is_none())
                    .min_by_key(|(_, s)| s.seq)
                    .or_else(|| self.slots.iter().min_by_key(|(_, s)| s.seq))
                    .map(|(&tag, _)| tag);
                if let Some(tag) = victim {
                    self.slots.remove(&tag);
                }
            }
        }

        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);

        let slot = self
            .slots
            .entry(half.op_tag6)
            .or_insert_with(|| PendingHalfSlot {
                seq,
                total_len: half.total_len,
                signer: h0_signer,
                h0: None,
                h1: None,
            });
        if slot.total_len != half.total_len {
            // H-4: Never let an unauthenticated forged `half_1` with a wrong `total_len`
            // wipe a signer-authorized `half_0` already waiting for its real `half_1`.
            if half.half_idx == 1 && slot.h0.is_some() {
                return Err(WireError::HalfHeaderInvalid);
            }
            *slot = PendingHalfSlot {
                seq,
                total_len: half.total_len,
                signer: h0_signer,
                h0: None,
                h1: None,
            };
        }
        slot.seq = seq;
        if let Some(signer) = h0_signer {
            slot.signer = Some(signer);
        }
        if half.half_idx == 0 {
            slot.h0 = Some(half.data);
        } else {
            slot.h1 = Some(half.data);
        }

        if let (Some(h0), Some(h1)) = (slot.h0.as_ref(), slot.h1.as_ref()) {
            let mut full = Vec::with_capacity(usize::from(slot.total_len));
            full.extend_from_slice(h0);
            full.extend_from_slice(h1);

            let verify_res = if OpHash::compute(&full).0[..6] != half.op_tag6 {
                Err(WireError::HalfHashMismatch)
            } else {
                match SignedOpsTxV1::decode(&full) {
                    Ok(tx) if is_authorized_signer(&tx.signer) => Ok(tx),
                    Ok(_) => Err(WireError::HalfHeaderInvalid),
                    Err(e) => Err(e),
                }
            };

            match verify_res {
                Ok(tx) => {
                    self.slots.remove(&half.op_tag6);
                    return Ok(Some(tx));
                }
                Err(err) => {
                    // H-4 + F-10: Preserve validated `half_0` ONLY on `HalfHashMismatch` (when a
                    // garbage unauthenticated `half_1` fails the 48-bit `op_tag6` check). Once
                    // `OpHash(h0 || h1)[..6] == op_tag6` matches and `SignedOpsTxV1::decode` or
                    // signer authorization fails, `(h0, h1)` itself is malformed — evict the slot
                    // immediately instead of pinning a poisoned `h0` forever!
                    if err == WireError::HalfHashMismatch
                        && slot.signer.is_some()
                        && slot.h0.is_some()
                    {
                        slot.h1 = None;
                    } else {
                        self.slots.remove(&half.op_tag6);
                    }
                    return Err(err);
                }
            }
        }
        Ok(None)
    }
}

/// 256 clear, unambiguous civic English words for 2-word Hub link SAS verification (`D13`).
const HUB_SAS_WORDLIST: [&str; 256] = [
    "ACORN", "ALDER", "AMBER", "ANCHOR", "APPLE", "ARCH", "ASPEN", "ATLAS", "AUTUMN", "BADGER",
    "BAKER", "BAMBOO", "BANNER", "BARN", "BASALT", "BASIN", "BEACON", "BEAVER", "BEECH", "BELL",
    "BERRY", "BIRCH", "BLUFF", "BOAT", "BOULDER", "BRANCH", "BREEZE", "BRIDGE", "BROOK", "BRUSH",
    "CABIN", "CAIRN", "CANAL", "CANDLE", "CANOE", "CANYON", "CAPE", "CEDAR", "CHALK", "CHAPEL",
    "CHERRY", "CHIMNEY", "CIDER", "CLAY", "CLEAR", "CLIFF", "CLOCK", "CLOUD", "CLOVER", "COAST",
    "COBBLE", "COMPASS", "COPPER", "CORAL", "COVE", "CRANE", "CREEK", "CREST", "CROW", "CROWN",
    "CYPRESS", "DAISY", "DALE", "DAM", "DAWN", "DEER", "DELTA", "DEPOT", "DEW", "DOCK", "DOVE",
    "DRIFT", "DUNE", "EAGLE", "EAST", "ECHO", "ELDER", "ELK", "ELM", "EMBER", "FALCON", "FARM",
    "FERN", "FERRY", "FIELD", "FINCH", "FIR", "FLINT", "FLOCK", "FORD", "FOREST", "FORGE", "FOX",
    "FROST", "GALE", "GARDEN", "GATE", "GEYSER", "GLADE", "GLEN", "GOOSE", "GORGE", "GRAIN",
    "GRANITE", "GRAPE", "GROVE", "GULL", "HARBOR", "HARVEST", "HAWK", "HAZEL", "HEARTH", "HEATH",
    "HEMLOCK", "HERON", "HILL", "HOLLOW", "HOLLY", "HONEY", "HORIZON", "INLET", "IRIS", "IRON",
    "ISLAND", "IVY", "JADE", "JAY", "JUNIPER", "KAYAK", "KELP", "KETTLE", "KEY", "KILN", "KNOLL",
    "LAKE", "LAMP", "LARCH", "LARK", "LAUREL", "LEDGE", "LILAC", "LILY", "LIME", "LINDEN", "LODGE",
    "LOON", "MAPLE", "MARBLE", "MARSH", "MASON", "MEADOW", "MESA", "MILL", "MINT", "MIST", "MOOR",
    "MOOSE", "MORNING", "MOSS", "MOUNT", "MULBERRY", "NECTAR", "NEST", "NORTH", "NUTMEG", "OAK",
    "OAR", "OAT", "OCEAN", "OLIVE", "ORCHARD", "ORIOLE", "OSPREY", "OTTER", "OWL", "PADDLE",
    "PALM", "PARK", "PASS", "PASTURE", "PATH", "PEAK", "PEAR", "PEBBLE", "PINE", "PLAIN", "PLAZA",
    "PLUM", "POND", "POPLAR", "PORCH", "PORT", "PRAIRIE", "QUAIL", "QUARRY", "QUARTZ", "RAFT",
    "RAIN", "RANCH", "RAPID", "RAVEN", "REED", "REEF", "RIDGE", "RIVER", "ROBIN", "ROCK", "ROSE",
    "ROWAN", "RUSH", "SAGE", "SAIL", "SALMON", "SAND", "SEDGE", "SEED", "SHALE", "SHELTER",
    "SHORE", "SILVER", "SKY", "SLATE", "SNOW", "SOLAR", "SOUND", "SOUTH", "SPARK", "SPARROW",
    "SPRING", "SPRUCE", "STAR", "STEAM", "STONE", "STORK", "STORM", "STREAM", "SUMMIT", "SUN",
    "SWAN", "SYCAMORE", "TERRACE", "THISTLE", "THORN", "THRUSH", "TIDE", "TIMBER", "TOWER",
    "TRAIL", "TROUT", "TULIP", "VALE", "VALLEY", "WALNUT", "WATER", "WEST", "WILLOW",
];

/// Compute deterministic symmetric 2-word SAS match words for a pair of Hubs (`D13`).
/// Both Hubs compute the exact same two words regardless of argument order.
pub fn hub_sas_words(pk_a: PeerId, pk_b: PeerId) -> (&'static str, &'static str) {
    let (lo, hi) = if pk_a <= pk_b {
        (pk_a, pk_b)
    } else {
        (pk_b, pk_a)
    };
    let h = derive_key(DOMAIN_V2_OPS_HUB_SAS, &[lo.as_bytes(), hi.as_bytes()]);
    (
        HUB_SAS_WORDLIST[h[0] as usize],
        HUB_SAS_WORDLIST[h[1] as usize],
    )
}

/// Deterministic channel winner when two Hubs link (`D13`):
/// greatest `(peer_count, has_committed_ops, PeerId)` keeps its `channel_id`; the other runs
/// `Adopt & Merge`.
///
/// Prioritizing `peer_count` (already-paired peers on this Hub's channel, `0..=127`) guarantees
/// that a pre-configured multi-hall `--init-fleet` hub with `0` committed ops never abandons its
/// existing fleet to adopt a solo newcomer's channel (`FAQ-009`).
pub fn deterministic_link_winner_with_peers(
    a_peers: u8,
    a_has_ops: bool,
    a_pk: PeerId,
    b_peers: u8,
    b_has_ops: bool,
    b_pk: PeerId,
) -> PeerId {
    if (a_peers, a_has_ops, a_pk) >= (b_peers, b_has_ops, b_pk) {
        a_pk
    } else {
        b_pk
    }
}

/// Deterministic channel winner for two solo Hubs (`peer_count == 0`, `D13`):
/// greatest `(has_committed_ops, PeerId)` keeps its `channel_id`; the other runs `Adopt & Merge`.
pub fn deterministic_link_winner(
    a_has_ops: bool,
    a_pk: PeerId,
    b_has_ops: bool,
    b_pk: PeerId,
) -> PeerId {
    deterministic_link_winner_with_peers(0, a_has_ops, a_pk, 0, b_has_ops, b_pk)
}

/// Signed nearby-Hub discovery beacon (`0x23`, `<= 127B <= 172B`, `D13`).
///
/// Wire layout:
/// `[0x23 | flock_tag (4B) | hub_pk (32B) | flags (1B) | petname_len (1B) | petname (1..=20B) | nonce (4B LE) | sig (64B)]`
///
/// `flags` bit layout:
/// - bit `0` (`0x01`): `has_ops`
/// - bits `1..=7` (`flags >> 1`): `peer_count` (`0..=127`, number of other paired Hubs on this channel)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubBeaconV1 {
    pub flock_tag: FlockTag,
    pub hub_pk: PeerId,
    pub has_ops: bool,
    pub peer_count: u8,
    pub petname: String,
    pub nonce: u32,
    pub sig: [u8; 64],
}

impl HubBeaconV1 {
    fn encode_unsigned(&self) -> Result<Vec<u8>, WireError> {
        let pb = self.petname.as_bytes();
        if pb.is_empty() || pb.len() > MAX_HUB_PETNAME_LEN {
            return Err(WireError::StringLengthInvalid);
        }
        let mut out = Vec::with_capacity(1 + 4 + 32 + 1 + 1 + pb.len() + 4);
        out.push(OPS_TAG_HUB_BEACON_V1);
        out.extend_from_slice(self.flock_tag.as_bytes());
        out.extend_from_slice(self.hub_pk.as_bytes());
        let flags = (self.peer_count.min(127) << 1) | u8::from(self.has_ops);
        out.push(flags);
        out.push(pb.len() as u8);
        out.extend_from_slice(pb);
        out.extend_from_slice(&self.nonce.to_le_bytes());
        Ok(out)
    }

    /// Sign a fresh `HubBeaconV1` for a solo Hub (`peer_count = 0`) using `kp`.
    pub fn sign(
        kp: &MaskKeypair,
        flock_tag: FlockTag,
        has_ops: bool,
        petname: String,
        nonce: u32,
    ) -> Result<Self, WireError> {
        Self::sign_with_peers(kp, flock_tag, has_ops, 0, petname, nonce)
    }

    /// Sign a fresh `HubBeaconV1` advertising `peer_count` (`0..=127` other paired Hubs on this
    /// channel) using `kp`.
    pub fn sign_with_peers(
        kp: &MaskKeypair,
        flock_tag: FlockTag,
        has_ops: bool,
        peer_count: u8,
        petname: String,
        nonce: u32,
    ) -> Result<Self, WireError> {
        let mut b = Self {
            flock_tag,
            hub_pk: PeerId::from(kp.public_key()),
            has_ops,
            peer_count: peer_count.min(127),
            petname,
            nonce,
            sig: [0u8; 64],
        };
        let unsigned = b.encode_unsigned()?;
        b.sig = sign_domain_v2(kp, DOMAIN_V2_OPS_HUB_BEACON, &unsigned);
        Ok(b)
    }

    /// Encode into `<= 127` bytes.
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let mut out = self.encode_unsigned()?;
        out.extend_from_slice(&self.sig);
        Ok(out)
    }

    /// Decode a `0x23` `HubBeaconV1` frame (call [`Self::verify`] before trusting).
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.is_empty() {
            return Err(WireError::EmptyFrame);
        }
        if bytes[0] != OPS_TAG_HUB_BEACON_V1 {
            return Err(WireError::UnsupportedOpsVersion(bytes[0]));
        }
        // Min: 1 + 4 + 32 + 1 + 1 + 1 + 4 + 64 = 108B
        if bytes.len() < 108 {
            return Err(WireError::TxTruncated {
                actual: bytes.len(),
            });
        }
        let mut ft = [0u8; 4];
        ft.copy_from_slice(&bytes[1..5]);
        let mut pk = [0u8; 32];
        pk.copy_from_slice(&bytes[5..37]);
        let flags = bytes[37];
        let has_ops = (flags & 0x01) != 0;
        let peer_count = flags >> 1;
        let plen = bytes[38] as usize;
        if plen == 0 || plen > MAX_HUB_PETNAME_LEN {
            return Err(WireError::StringLengthInvalid);
        }
        let expected_len = 39 + plen + 4 + 64;
        if bytes.len() != expected_len {
            return Err(WireError::InvalidLength {
                expected: expected_len,
                actual: bytes.len(),
            });
        }
        let petname = std::str::from_utf8(&bytes[39..39 + plen])
            .map_err(|_| WireError::InvalidUtf8)?
            .to_owned();
        let noff = 39 + plen;
        let nonce = u32::from_le_bytes([
            bytes[noff],
            bytes[noff + 1],
            bytes[noff + 2],
            bytes[noff + 3],
        ]);
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&bytes[noff + 4..]);
        Ok(Self {
            flock_tag: FlockTag::from_bytes(ft),
            hub_pk: PeerId::from_bytes(pk),
            has_ops,
            peer_count,
            petname,
            nonce,
            sig,
        })
    }

    /// Verify canonical Ed25519 key and self-signature.
    pub fn verify(&self) -> Result<(), WireError> {
        let mpk = self
            .hub_pk
            .to_mask_public_key()
            .map_err(|_| WireError::InvalidPublicKey)?;
        let unsigned = self.encode_unsigned()?;
        verify_domain_v2(&mpk, DOMAIN_V2_OPS_HUB_BEACON, &unsigned, &self.sig)
            .map_err(|_| WireError::InvalidSignature)
    }
}

/// Mutual 1-tap encrypted channel grant (`0x24`, exact `153B <= 168B <= 172B`, `D13`).
///
/// Carries `(channel_id 16B || ferry_secret 32B)` SIV-encrypted under X25519 ECDH between the
/// winning Hub and the adopting Hub, signed over both full 32B Ed25519 public keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubLinkGrantV1 {
    pub sender_prefix8: [u8; 8],
    pub recipient_prefix8: [u8; 8],
    pub nonce: [u8; 8],
    pub ciphertext: [u8; 48],
    pub siv_tag: [u8; 16],
    pub sig: [u8; 64],
}

impl HubLinkGrantV1 {
    fn derive_grant_siv_key(
        shared: &[u8; 32],
        sender_pk: PeerId,
        recipient_pk: PeerId,
        nonce: &[u8; 8],
    ) -> [u8; 32] {
        derive_key(
            DOMAIN_V2_OPS_HUB_LINK_GRANT,
            &[shared, sender_pk.as_bytes(), recipient_pk.as_bytes(), nonce],
        )
    }

    fn sig_transcript(
        sender_pk: PeerId,
        recipient_pk: PeerId,
        nonce: &[u8; 8],
        ciphertext: &[u8; 48],
        siv_tag: &[u8; 16],
    ) -> Vec<u8> {
        let mut msg = Vec::with_capacity(1 + 32 + 32 + 8 + 48 + 16);
        msg.push(OPS_TAG_HUB_LINK_GRANT_V1);
        msg.extend_from_slice(sender_pk.as_bytes());
        msg.extend_from_slice(recipient_pk.as_bytes());
        msg.extend_from_slice(nonce);
        msg.extend_from_slice(ciphertext);
        msg.extend_from_slice(siv_tag);
        msg
    }

    /// Seal and sign a `HubLinkGrantV1` carrying `(channel_id, ferry_secret)` from `sender_kp`
    /// to `recipient_pk`.
    pub fn seal(
        sender_kp: &MaskKeypair,
        recipient_pk: PeerId,
        channel_id: [u8; 16],
        ferry_secret: [u8; 32],
        nonce: [u8; 8],
    ) -> Result<Self, WireError> {
        let sender_pk = PeerId::from(sender_kp.public_key());
        let recip_mpk = recipient_pk
            .to_mask_public_key()
            .map_err(|_| WireError::InvalidPublicKey)?;
        let mut shared = sender_kp
            .x25519_ecdh(&recip_mpk)
            .map_err(|_| WireError::InvalidPublicKey)?;
        let mut siv_key = Self::derive_grant_siv_key(&shared, sender_pk, recipient_pk, &nonce);
        shared.zeroize();

        let mut plain = [0u8; 48];
        plain[..16].copy_from_slice(&channel_id);
        plain[16..48].copy_from_slice(&ferry_secret);
        let mut nonce12 = [0u8; 12];
        nonce12[..8].copy_from_slice(&nonce);
        let mut ad = [0u8; 64];
        ad[..32].copy_from_slice(sender_pk.as_bytes());
        ad[32..64].copy_from_slice(recipient_pk.as_bytes());
        let siv_res = seal_siv_v2_in_place(&siv_key, &nonce12, &ad, &mut plain);
        siv_key.zeroize();
        let siv_tag = siv_res.map_err(|_| WireError::FerryAuthFailed)?;

        let transcript = Self::sig_transcript(sender_pk, recipient_pk, &nonce, &plain, &siv_tag);
        let sig = sign_domain_v2(sender_kp, DOMAIN_V2_OPS_HUB_LINK_GRANT, &transcript);
        Ok(Self {
            sender_prefix8: sender_pk.prefix8(),
            recipient_prefix8: recipient_pk.prefix8(),
            nonce,
            ciphertext: plain,
            siv_tag,
            sig,
        })
    }

    /// Verify Ed25519 signature from `sender_pk` and SIV-decrypt `(channel_id, ferry_secret)`
    /// for `recipient_kp`.
    pub fn open(
        &self,
        sender_pk: PeerId,
        recipient_kp: &MaskKeypair,
    ) -> Result<([u8; 16], [u8; 32]), WireError> {
        let recipient_pk = PeerId::from(recipient_kp.public_key());
        if self.sender_prefix8 != sender_pk.prefix8()
            || self.recipient_prefix8 != recipient_pk.prefix8()
        {
            return Err(WireError::InvalidSignature);
        }
        let sender_mpk = sender_pk
            .to_mask_public_key()
            .map_err(|_| WireError::InvalidPublicKey)?;
        let transcript = Self::sig_transcript(
            sender_pk,
            recipient_pk,
            &self.nonce,
            &self.ciphertext,
            &self.siv_tag,
        );
        verify_domain_v2(
            &sender_mpk,
            DOMAIN_V2_OPS_HUB_LINK_GRANT,
            &transcript,
            &self.sig,
        )
        .map_err(|_| WireError::InvalidSignature)?;

        let mut shared = recipient_kp
            .x25519_ecdh(&sender_mpk)
            .map_err(|_| WireError::InvalidPublicKey)?;
        let mut siv_key = Self::derive_grant_siv_key(&shared, sender_pk, recipient_pk, &self.nonce);
        shared.zeroize();

        let mut buf = self.ciphertext;
        let mut nonce12 = [0u8; 12];
        nonce12[..8].copy_from_slice(&self.nonce);
        let mut ad = [0u8; 64];
        ad[..32].copy_from_slice(sender_pk.as_bytes());
        ad[32..64].copy_from_slice(recipient_pk.as_bytes());
        let open_res = open_siv_v2_in_place(&siv_key, &nonce12, &ad, &mut buf, &self.siv_tag);
        siv_key.zeroize();
        open_res.map_err(|_| WireError::FerryAuthFailed)?;

        let mut channel_id = [0u8; 16];
        channel_id.copy_from_slice(&buf[..16]);
        let mut ferry_secret = [0u8; 32];
        ferry_secret.copy_from_slice(&buf[16..48]);
        buf.zeroize();
        Ok((channel_id, ferry_secret))
    }

    /// Encode into exact `153`-byte frame.
    pub fn encode(&self) -> [u8; HUB_LINK_GRANT_V1_LEN] {
        let mut out = [0u8; HUB_LINK_GRANT_V1_LEN];
        out[0] = OPS_TAG_HUB_LINK_GRANT_V1;
        out[1..9].copy_from_slice(&self.sender_prefix8);
        out[9..17].copy_from_slice(&self.recipient_prefix8);
        out[17..25].copy_from_slice(&self.nonce);
        out[25..73].copy_from_slice(&self.ciphertext);
        out[73..89].copy_from_slice(&self.siv_tag);
        out[89..153].copy_from_slice(&self.sig);
        out
    }

    /// Decode an exact `153`-byte `0x24` `HubLinkGrantV1` frame.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.is_empty() {
            return Err(WireError::EmptyFrame);
        }
        if bytes[0] != OPS_TAG_HUB_LINK_GRANT_V1 {
            return Err(WireError::UnsupportedOpsVersion(bytes[0]));
        }
        if bytes.len() != HUB_LINK_GRANT_V1_LEN {
            return Err(WireError::InvalidLength {
                expected: HUB_LINK_GRANT_V1_LEN,
                actual: bytes.len(),
            });
        }
        let mut sender_prefix8 = [0u8; 8];
        sender_prefix8.copy_from_slice(&bytes[1..9]);
        let mut recipient_prefix8 = [0u8; 8];
        recipient_prefix8.copy_from_slice(&bytes[9..17]);
        let mut nonce = [0u8; 8];
        nonce.copy_from_slice(&bytes[17..25]);
        let mut ciphertext = [0u8; 48];
        ciphertext.copy_from_slice(&bytes[25..73]);
        let mut siv_tag = [0u8; 16];
        siv_tag.copy_from_slice(&bytes[73..89]);
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&bytes[89..153]);
        Ok(Self {
            sender_prefix8,
            recipient_prefix8,
            nonce,
            ciphertext,
            siv_tag,
            sig,
        })
    }
}

/// 70-byte quantum-resistant emergency revocation frame (`0x25 PqBurnRevocationV1`, `D14`).
///
/// Layout (`70 B` bare, `87 B` wrapped in `0x26 PqChannelAuthV1 <= 172 B` LoRa MTU):
/// `[0x25][0x01][flock_tag 4B][target_pk 32B][burn_preimage 32B]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PqBurnRevocationV1 {
    pub flock_tag: FlockTag,
    pub target: PeerId,
    pub preimage: [u8; 32],
}

impl PqBurnRevocationV1 {
    /// Construct a `0x25 PqBurnRevocationV1` bound to `channel_id`.
    pub fn new(channel_id: &[u8; 16], target: PeerId, preimage: [u8; 32]) -> Self {
        Self {
            flock_tag: FlockTag::derive(channel_id),
            target,
            preimage,
        }
    }

    /// Encode into exact `70`-byte wire frame.
    pub fn encode(&self) -> [u8; PQ_BURN_V1_LEN] {
        let mut out = [0u8; PQ_BURN_V1_LEN];
        out[0] = OPS_TAG_PQ_BURN_V1;
        out[1] = PQ_BURN_V1_VERSION;
        out[2..6].copy_from_slice(self.flock_tag.as_bytes());
        out[6..38].copy_from_slice(self.target.as_bytes());
        out[38..70].copy_from_slice(&self.preimage);
        out
    }

    /// Decode an exact `70`-byte `0x25 PqBurnRevocationV1` frame.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.is_empty() {
            return Err(WireError::EmptyFrame);
        }
        if bytes[0] != OPS_TAG_PQ_BURN_V1 {
            return Err(WireError::UnsupportedOpsVersion(bytes[0]));
        }
        if bytes.len() != PQ_BURN_V1_LEN {
            return Err(WireError::InvalidLength {
                expected: PQ_BURN_V1_LEN,
                actual: bytes.len(),
            });
        }
        if bytes[1] != PQ_BURN_V1_VERSION {
            return Err(WireError::UnsupportedOpsVersion(bytes[1]));
        }
        let mut tag = [0u8; 4];
        tag.copy_from_slice(&bytes[2..6]);
        let mut target = [0u8; 32];
        target.copy_from_slice(&bytes[6..38]);
        let mut preimage = [0u8; 32];
        preimage.copy_from_slice(&bytes[38..70]);
        Ok(Self {
            flock_tag: FlockTag(tag),
            target: PeerId(target),
            preimage,
        })
    }
}

/// Wrap an inner ops wire frame (`0x20`/`0x21`/`0x22`/`0x25`) in a 17-byte `0x26 PqChannelAuthV1`
/// symmetric BLAKE3 keyed MAC envelope (`D14`). Refuses empty or already-wrapped `0x26` inputs.
pub fn seal_pq_auth_frame(mac_key: &[u8; 32], inner_frame: &[u8]) -> Result<Vec<u8>, WireError> {
    let &first = inner_frame.first().ok_or(WireError::EmptyFrame)?;
    if first == OPS_TAG_PQ_AUTH_V1 {
        return Err(WireError::PqChannelAuthFailed);
    }
    let tag16 = compute_pq_channel_tag16(mac_key, inner_frame);
    let mut out = Vec::with_capacity(inner_frame.len() + PQ_AUTH_OVERHEAD_LEN);
    out.push(OPS_TAG_PQ_AUTH_V1);
    out.extend_from_slice(inner_frame);
    out.extend_from_slice(&tag16);
    Ok(out)
}

/// Constant-time verify and unwrap a `0x26 PqChannelAuthV1` frame BEFORE inner decoding (`PQ-2`).
/// Refuses truncated frames, MAC mismatches, and nested `0x26` wrappers.
pub fn open_pq_auth_frame<'a>(mac_key: &[u8; 32], wire: &'a [u8]) -> Result<&'a [u8], WireError> {
    if wire.len() < PQ_AUTH_OVERHEAD_LEN + 1 {
        return Err(WireError::PqChannelAuthFailed);
    }
    if wire[0] != OPS_TAG_PQ_AUTH_V1 {
        return Err(WireError::UnsupportedOpsVersion(wire[0]));
    }
    let split = wire.len() - AEAD_TAG_LEN;
    let inner = &wire[1..split];
    if inner.first() == Some(&OPS_TAG_PQ_AUTH_V1) {
        return Err(WireError::PqChannelAuthFailed);
    }
    let mut rx_tag = [0u8; AEAD_TAG_LEN];
    rx_tag.copy_from_slice(&wire[split..]);
    if !verify_pq_channel_tag16(mac_key, inner, &rx_tag) {
        return Err(WireError::PqChannelAuthFailed);
    }
    Ok(inner)
}

/// Encode `SignedOpsTxV1` for a transport MTU, optionally wrapping each emitted frame in
/// `0x26 PqChannelAuthV1` (`D14`).
///
/// When `mac_key` is `Some`:
/// - `tx.len() + 17 <= max_payload_len`: emits 1 `0x26`-wrapped `0x21` frame.
/// - Otherwise: splits into 2 `0x22` halves (`<= 130B` each) and wraps each half individually in
///   `0x26` (`<= 147B <= 172B` LoRa MTU) so every half is PQ-authenticated before reassembly.
pub fn encode_tx_for_mtu_pq(
    tx: &SignedOpsTxV1,
    max_payload_len: usize,
    mac_key: Option<&[u8; 32]>,
) -> Result<Vec<Vec<u8>>, WireError> {
    let Some(key) = mac_key else {
        return encode_tx_for_mtu(tx, max_payload_len);
    };
    let inner_mtu =
        max_payload_len
            .checked_sub(PQ_AUTH_OVERHEAD_LEN)
            .ok_or(WireError::TxTooLarge {
                actual: PQ_AUTH_OVERHEAD_LEN,
            })?;
    let inner_frames = encode_tx_for_mtu(tx, inner_mtu)?;
    let mut out = Vec::with_capacity(inner_frames.len());
    for inner in inner_frames {
        out.push(seal_pq_auth_frame(key, &inner)?);
    }
    Ok(out)
}

/// Top-level decoded `PayloadType::Ops (0xB)` wire frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpsWireFrame {
    SyncDigest(SyncDigestV1),
    SignedTx(SignedOpsTxV1),
    TxHalf(OpsTxHalfV1),
    HubBeacon(HubBeaconV1),
    HubLinkGrant(HubLinkGrantV1),
    PqBurn(PqBurnRevocationV1),
    SyncSubDigest(SyncSubDigestV1),
    RosterVouch(RosterVouchV1),
}

impl OpsWireFrame {
    /// Decode any bare v1 ops wire frame (`0x20`..=`0x25`, `0x27`, or `0x28`).
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let &tag = bytes.first().ok_or(WireError::EmptyFrame)?;
        match tag {
            OPS_TAG_SYNC_DIGEST_V1 => Ok(Self::SyncDigest(SyncDigestV1::decode(bytes)?)),
            OPS_TAG_SIGNED_TX_V1 => Ok(Self::SignedTx(SignedOpsTxV1::decode(bytes)?)),
            OPS_TAG_RAW_HALF_V1 => Ok(Self::TxHalf(OpsTxHalfV1::decode(bytes)?)),
            OPS_TAG_HUB_BEACON_V1 => Ok(Self::HubBeacon(HubBeaconV1::decode(bytes)?)),
            OPS_TAG_HUB_LINK_GRANT_V1 => Ok(Self::HubLinkGrant(HubLinkGrantV1::decode(bytes)?)),
            OPS_TAG_PQ_BURN_V1 => Ok(Self::PqBurn(PqBurnRevocationV1::decode(bytes)?)),
            OPS_TAG_SYNC_SUB_DIGEST_V1 => Ok(Self::SyncSubDigest(SyncSubDigestV1::decode(bytes)?)),
            OPS_TAG_ROSTER_VOUCH_V1 => Ok(Self::RosterVouch(RosterVouchV1::decode(bytes)?)),
            other => Err(WireError::UnsupportedOpsVersion(other)),
        }
    }

    /// Encode this frame into its canonical bare wire byte representation.
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        match self {
            Self::SyncDigest(d) => Ok(d.encode().to_vec()),
            Self::SignedTx(tx) => tx.encode(),
            Self::TxHalf(h) => h.encode(),
            Self::HubBeacon(b) => b.encode(),
            Self::HubLinkGrant(g) => Ok(g.encode().to_vec()),
            Self::PqBurn(b) => Ok(b.encode().to_vec()),
            Self::SyncSubDigest(sd) => {
                if sd.bucket_idx > 7 {
                    return Err(WireError::SlotOutOfBounds {
                        slot: u16::from(sd.bucket_idx),
                        max: 7,
                    });
                }
                Ok(sd.encode().to_vec())
            }
            Self::RosterVouch(rv) => Ok(rv.encode()),
        }
    }
}

/// Decode an inbound ops wire frame enforcing `ChannelAuthMode` BEFORE inner decoding (`PQ-2`).
///
/// Returns `(decoded_frame, pq_authenticated)`:
/// - `0x26 PqChannelAuthV1` frames MUST verify against `mac_key` in constant time before decoding.
/// - Stranger-hub discovery frames (`0x23 HubBeaconV1`, `0x24 HubLinkGrantV1`) remain decodable
///   when bare so live 1-tap linking still works even on `StrictPqMac` hubs.
/// - Under [`ChannelAuthMode::StrictPqMac`], any bare `0x20`/`0x21`/`0x22`/`0x25` frame is
///   rejected unconditionally (`WireError::PqChannelAuthRequired`) — no downgrade is possible.
pub fn decode_wire_frame_with_auth(
    bytes: &[u8],
    auth_mode: ChannelAuthMode,
    mac_key: Option<&[u8; 32]>,
) -> Result<(OpsWireFrame, bool), WireError> {
    let &tag = bytes.first().ok_or(WireError::EmptyFrame)?;
    if tag == OPS_TAG_PQ_AUTH_V1 {
        let key = mac_key.ok_or(WireError::PqChannelAuthFailed)?;
        let inner = open_pq_auth_frame(key, bytes)?;
        let frame = OpsWireFrame::decode(inner)?;
        return Ok((frame, true));
    }
    let is_discovery = matches!(tag, OPS_TAG_HUB_BEACON_V1 | OPS_TAG_HUB_LINK_GRANT_V1);
    if auth_mode == ChannelAuthMode::StrictPqMac && !is_discovery {
        return Err(WireError::PqChannelAuthRequired);
    }
    Ok((OpsWireFrame::decode(bytes)?, false))
}

/// Seal a list of `SignedOpsTxV1` records into an encrypted white-noise `.bfferry` bundle
/// using an explicit CSPRNG (`16B salt || DEFLATE+SIV_ciphertext || 16B SIV`, zero magic header).
pub fn seal_ferry_bundle<R: RngCore + CryptoRng>(
    txs: &[SignedOpsTxV1],
    flock_channel_secret: &[u8; 32],
    rng: &mut R,
) -> Result<Vec<u8>, WireError> {
    let mut salt = [0u8; FERRY_SALT_LEN];
    rng.fill_bytes(&mut salt);
    seal_ferry_bundle_with_salt(txs, flock_channel_secret, salt)
}

/// Deterministically seal a `.bfferry` bundle with caller-supplied 16-byte `bundle_salt`.
///
/// Transactions are canonically deduplicated and sorted by [`OpHash`] before DEFLATE compression
/// and `BLAKE3-SIV-ChaCha20` sealing under `derive_key("blackfeather-v2-ops-ferry-key", flock_channel_secret, bundle_salt)`.
pub fn seal_ferry_bundle_with_salt(
    txs: &[SignedOpsTxV1],
    flock_channel_secret: &[u8; 32],
    bundle_salt: [u8; FERRY_SALT_LEN],
) -> Result<Vec<u8>, WireError> {
    seal_ferry_bundle_with_burns_and_salt(txs, &BTreeMap::new(), flock_channel_secret, bundle_salt)
}

/// Seal transactions plus verified `pq_burn_proofs` into an encrypted white-noise `.lantern-sync`
/// / `.bfferry` bundle using an explicit CSPRNG (`D14`).
pub fn seal_ferry_bundle_with_burns<R: RngCore + CryptoRng>(
    txs: &[SignedOpsTxV1],
    pq_burn_proofs: &BTreeMap<PeerId, [u8; 32]>,
    flock_channel_secret: &[u8; 32],
    rng: &mut R,
) -> Result<Vec<u8>, WireError> {
    let mut salt = [0u8; FERRY_SALT_LEN];
    rng.fill_bytes(&mut salt);
    seal_ferry_bundle_with_burns_and_salt(txs, pq_burn_proofs, flock_channel_secret, salt)
}

/// Deterministically seal transactions and optional `pq_burn_proofs` with a caller-supplied salt.
///
/// When `pq_burn_proofs` is empty, the plaintext layout is bit-for-bit identical to v1 `.bfferry`.
/// When non-empty, appends `[0x25][burn_count u16 LE]([target_pk 32B][preimage 32B])*`.
pub fn seal_ferry_bundle_with_burns_and_salt(
    txs: &[SignedOpsTxV1],
    pq_burn_proofs: &BTreeMap<PeerId, [u8; 32]>,
    flock_channel_secret: &[u8; 32],
    bundle_salt: [u8; FERRY_SALT_LEN],
) -> Result<Vec<u8>, WireError> {
    let mut canonical: BTreeMap<OpHash, Vec<u8>> = BTreeMap::new();
    for tx in txs {
        let encoded = tx.encode()?;
        let hash = OpHash::compute(&encoded);
        canonical.insert(hash, encoded);
    }
    if canonical.len() > MAX_FERRY_TX_COUNT || pq_burn_proofs.len() > MAX_FERRY_BURN_COUNT {
        return Err(WireError::FerryTooLarge);
    }

    let count = u16::try_from(canonical.len()).map_err(|_| WireError::FerryTooLarge)?;
    let extra = if pq_burn_proofs.is_empty() {
        0
    } else {
        3 + pq_burn_proofs.len() * 64
    };
    let mut plain = Vec::with_capacity(2 + canonical.len() * 140 + extra);
    plain.extend_from_slice(&count.to_le_bytes());
    for raw in canonical.values() {
        let len_u8 =
            u8::try_from(raw.len()).map_err(|_| WireError::TxTooLarge { actual: raw.len() })?;
        plain.push(len_u8);
        plain.extend_from_slice(raw);
    }
    if !pq_burn_proofs.is_empty() {
        let burn_count =
            u16::try_from(pq_burn_proofs.len()).map_err(|_| WireError::FerryTooLarge)?;
        plain.push(OPS_TAG_PQ_BURN_V1);
        plain.extend_from_slice(&burn_count.to_le_bytes());
        for (target, preimage) in pq_burn_proofs {
            plain.extend_from_slice(target.as_bytes());
            plain.extend_from_slice(preimage);
        }
    }

    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(&plain)
        .map_err(|_| WireError::FerryCompressionFailed)?;
    let mut buf = encoder
        .finish()
        .map_err(|_| WireError::FerryCompressionFailed)?;

    let mut key = derive_key(
        DOMAIN_V2_OPS_FERRY_KEY,
        &[flock_channel_secret, &bundle_salt],
    );
    let mut nonce_12b = [0u8; 12];
    nonce_12b.copy_from_slice(&bundle_salt[..12]);
    let siv_res = seal_siv_v2_in_place(&key, &nonce_12b, &bundle_salt, &mut buf);
    key.zeroize();
    let siv = siv_res.map_err(|_| WireError::FerryAuthFailed)?;

    let mut out = Vec::with_capacity(FERRY_SALT_LEN + buf.len() + FERRY_TAG_LEN);
    out.extend_from_slice(&bundle_salt);
    out.extend_from_slice(&buf);
    out.extend_from_slice(&siv);
    Ok(out)
}

/// Authenticate, decrypt, inflate, and decode a white-noise `.bfferry` bundle (transactions only).
pub fn open_ferry_bundle(
    bytes: &[u8],
    flock_channel_secret: &[u8; 32],
) -> Result<Vec<SignedOpsTxV1>, WireError> {
    open_ferry_bundle_with_burns(bytes, flock_channel_secret).map(|(txs, _)| txs)
}

/// Decoded contents of a `.lantern-sync` / `.bfferry` bundle: signed transactions plus any
/// verified `0x25` PQ burn preimage proofs (`D14`).
pub type FerryBundleContents = (Vec<SignedOpsTxV1>, BTreeMap<PeerId, [u8; 32]>);

/// Authenticate, decrypt, inflate, and decode both transactions and optional `pq_burn_proofs`
/// from a white-noise `.lantern-sync` / `.bfferry` bundle (`D14`).
pub fn open_ferry_bundle_with_burns(
    bytes: &[u8],
    flock_channel_secret: &[u8; 32],
) -> Result<FerryBundleContents, WireError> {
    if bytes.len() < FERRY_SALT_LEN + FERRY_TAG_LEN {
        return Err(WireError::FerryTruncated {
            actual: bytes.len(),
        });
    }
    let mut bundle_salt = [0u8; FERRY_SALT_LEN];
    bundle_salt.copy_from_slice(&bytes[..FERRY_SALT_LEN]);
    let ct_end = bytes.len() - FERRY_TAG_LEN;
    let mut siv = [0u8; FERRY_TAG_LEN];
    siv.copy_from_slice(&bytes[ct_end..]);
    let mut buf = bytes[FERRY_SALT_LEN..ct_end].to_vec();

    let mut key = derive_key(
        DOMAIN_V2_OPS_FERRY_KEY,
        &[flock_channel_secret, &bundle_salt],
    );
    let mut nonce_12b = [0u8; 12];
    nonce_12b.copy_from_slice(&bundle_salt[..12]);
    let open_res = open_siv_v2_in_place(&key, &nonce_12b, &bundle_salt, &mut buf, &siv);
    key.zeroize();
    open_res.map_err(|_| WireError::FerryAuthFailed)?;

    let mut decoder = DeflateDecoder::new(&buf[..]).take((MAX_FERRY_DECOMPRESSED_LEN + 1) as u64);
    let mut plain = Vec::new();
    decoder
        .read_to_end(&mut plain)
        .map_err(|_| WireError::FerryCompressionFailed)?;
    if plain.len() > MAX_FERRY_DECOMPRESSED_LEN {
        return Err(WireError::FerryTooLarge);
    }

    if plain.len() < 2 {
        return Err(WireError::FerryTruncated {
            actual: plain.len(),
        });
    }
    let count = u16::from_le_bytes([plain[0], plain[1]]) as usize;
    if count > MAX_FERRY_TX_COUNT {
        return Err(WireError::FerryTooLarge);
    }

    let mut cursor = 2usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        if cursor >= plain.len() {
            return Err(WireError::FerryTruncated {
                actual: plain.len(),
            });
        }
        let tx_len = plain[cursor] as usize;
        cursor += 1;
        let end = cursor
            .checked_add(tx_len)
            .ok_or(WireError::FerryTruncated {
                actual: plain.len(),
            })?;
        if end > plain.len() {
            return Err(WireError::FerryTruncated {
                actual: plain.len(),
            });
        }
        out.push(SignedOpsTxV1::decode(&plain[cursor..end])?);
        cursor = end;
    }

    let mut burns = BTreeMap::new();
    if cursor < plain.len() {
        if plain[cursor] != OPS_TAG_PQ_BURN_V1 || cursor + 3 > plain.len() {
            return Err(WireError::TrailingBytes);
        }
        let burn_count = u16::from_le_bytes([plain[cursor + 1], plain[cursor + 2]]) as usize;
        if burn_count == 0 || burn_count > MAX_FERRY_BURN_COUNT {
            return Err(WireError::FerryTooLarge);
        }
        cursor += 3;
        let needed = burn_count
            .checked_mul(64)
            .and_then(|n| cursor.checked_add(n))
            .ok_or(WireError::FerryTruncated {
                actual: plain.len(),
            })?;
        if needed != plain.len() {
            return Err(WireError::TrailingBytes);
        }
        for _ in 0..burn_count {
            let mut target = [0u8; 32];
            target.copy_from_slice(&plain[cursor..cursor + 32]);
            let mut preimage = [0u8; 32];
            preimage.copy_from_slice(&plain[cursor + 32..cursor + 64]);
            burns.insert(PeerId(target), preimage);
            cursor += 64;
        }
    }
    if cursor != plain.len() {
        return Err(WireError::TrailingBytes);
    }
    Ok((out, burns))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codebook::QCode;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn hub_beacon_and_link_grant_roundtrip_and_malformed_rejection() {
        let mut rng = ChaCha20Rng::from_seed([0x23; 32]);
        let hub_a = MaskKeypair::generate(&mut rng);
        let hub_b = MaskKeypair::generate(&mut rng);
        let hub_c = MaskKeypair::generate(&mut rng);
        let pk_a = PeerId::from(hub_a.public_key());
        let pk_b = PeerId::from(hub_b.public_key());
        let pk_c = PeerId::from(hub_c.public_key());
        let ft = FlockTag::derive(&[0x42; 16]);

        assert_eq!(
            HubBeaconV1::sign(&hub_a, ft, true, String::new(), 1),
            Err(WireError::StringLengthInvalid)
        );
        assert_eq!(
            HubBeaconV1::sign(&hub_a, ft, true, "x".repeat(MAX_HUB_PETNAME_LEN + 1), 1),
            Err(WireError::StringLengthInvalid)
        );

        let beacon =
            HubBeaconV1::sign_with_peers(&hub_a, ft, true, 5, "Pine Ridge".into(), 0x1234_5678)
                .unwrap();
        let raw = beacon.encode().unwrap();
        let decoded = match OpsWireFrame::decode(&raw).unwrap() {
            OpsWireFrame::HubBeacon(b) => b,
            other => panic!("unexpected frame: {other:?}"),
        };
        assert_eq!(decoded, beacon);
        assert!(decoded.has_ops);
        assert_eq!(decoded.peer_count, 5);
        decoded.verify().unwrap();

        assert_eq!(HubBeaconV1::decode(&[]), Err(WireError::EmptyFrame));
        assert_eq!(
            HubBeaconV1::decode(&[0x99; 110]),
            Err(WireError::UnsupportedOpsVersion(0x99))
        );
        assert!(matches!(
            HubBeaconV1::decode(&raw[..107]),
            Err(WireError::TxTruncated { .. })
        ));
        let mut bad_plen0 = raw.clone();
        bad_plen0[38] = 0;
        assert_eq!(
            HubBeaconV1::decode(&bad_plen0),
            Err(WireError::StringLengthInvalid)
        );
        let mut bad_plen_big = raw.clone();
        bad_plen_big[38] = (MAX_HUB_PETNAME_LEN + 1) as u8;
        assert_eq!(
            HubBeaconV1::decode(&bad_plen_big),
            Err(WireError::StringLengthInvalid)
        );
        let mut trailing = raw.clone();
        trailing.push(0);
        assert!(matches!(
            HubBeaconV1::decode(&trailing),
            Err(WireError::InvalidLength { .. })
        ));
        let mut bad_utf8 = raw.clone();
        bad_utf8[39] = 0xFF;
        assert_eq!(HubBeaconV1::decode(&bad_utf8), Err(WireError::InvalidUtf8));
        let mut bad_sig = decoded.clone();
        bad_sig.sig[0] ^= 0x01;
        assert_eq!(bad_sig.verify(), Err(WireError::InvalidSignature));

        // 0x24 HubLinkGrantV1 seal / encode / decode / open & rejection checks.
        let ch_id = [0xA5; 16];
        let ferry_sec = [0x5A; 32];
        let nonce = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        let grant = HubLinkGrantV1::seal(&hub_a, pk_b, ch_id, ferry_sec, nonce).unwrap();
        let grant_raw = OpsWireFrame::HubLinkGrant(grant.clone()).encode().unwrap();
        assert_eq!(grant_raw.len(), HUB_LINK_GRANT_V1_LEN);
        let grant_dec = match OpsWireFrame::decode(&grant_raw).unwrap() {
            OpsWireFrame::HubLinkGrant(g) => g,
            other => panic!("unexpected frame: {other:?}"),
        };
        let (opened_ch, opened_sec) = grant_dec.open(pk_a, &hub_b).unwrap();
        assert_eq!(opened_ch, ch_id);
        assert_eq!(opened_sec, ferry_sec);
        let k1 = HubLinkGrantV1::derive_grant_siv_key(&[0x11; 32], pk_a, pk_b, &nonce);
        let k2 = HubLinkGrantV1::derive_grant_siv_key(&[0x22; 32], pk_a, pk_b, &nonce);
        assert_ne!(k1, k2);
        assert_ne!(k1, [0u8; 32]);
        assert_ne!(k1, [1u8; 32]);

        assert_eq!(
            grant_dec.open(pk_c, &hub_b),
            Err(WireError::InvalidSignature)
        );
        assert_eq!(
            grant_dec.open(pk_a, &hub_c),
            Err(WireError::InvalidSignature)
        );
        let mut tampered_ct = grant_dec.clone();
        tampered_ct.ciphertext[0] ^= 0x80;
        assert_eq!(
            tampered_ct.open(pk_a, &hub_b),
            Err(WireError::InvalidSignature)
        );
        assert_eq!(
            HubLinkGrantV1::decode(&[0x99; HUB_LINK_GRANT_V1_LEN]),
            Err(WireError::UnsupportedOpsVersion(0x99))
        );
    }

    #[test]
    fn sub_digest_serde_pq_auth_and_ferry_bundle_boundaries() {
        let mut rng = ChaCha20Rng::from_seed([0x27; 32]);
        let kp = MaskKeypair::generate(&mut rng);
        let ch_id = [0x77; 16];
        let secret = [0x88; 32];

        let mut sd = SyncSubDigestV1 {
            flock_tag: FlockTag::derive(&ch_id),
            salt_nonce: 99,
            bucket_idx: 7,
            sub_digests: [0u16; 64],
        };
        sd.sub_digests[63] = 0xBEEF;
        assert!(OpsWireFrame::SyncSubDigest(sd).encode().is_ok());
        let json = serde_json::to_string(&sd).unwrap();
        let round: SyncSubDigestV1 = serde_json::from_str(&json).unwrap();
        assert_eq!(round, sd);
        let bad_json = json.replace(",48879]", "]");
        assert!(serde_json::from_str::<SyncSubDigestV1>(&bad_json).is_err());

        sd.bucket_idx = 8;
        assert!(matches!(
            OpsWireFrame::SyncSubDigest(sd).encode(),
            Err(WireError::SlotOutOfBounds { slot: 8, max: 7 })
        ));

        // open_pq_auth_frame minimum length (18B = 1B tag + >=1B inner + 16B MAC).
        let mac_key = [0x44; 32];
        assert_eq!(
            open_pq_auth_frame(&mac_key, &[OPS_TAG_PQ_AUTH_V1; 17]),
            Err(WireError::PqChannelAuthFailed)
        );
        let sealed_1b = seal_pq_auth_frame(&mac_key, &[0x20]).unwrap();
        assert_eq!(sealed_1b.len(), 18);
        assert_eq!(open_pq_auth_frame(&mac_key, &sealed_1b).unwrap(), &[0x20]);

        // Ferry bundle CSPRNG wrapper & bounds.
        let tx = SignedOpsTxV1::sign(
            &kp,
            &ch_id,
            1,
            1,
            100,
            vec![OpsAtomWire::MemberCheckIn {
                status: WelfareStatus::Safe,
                q_code: QCode::NONE,
                note: "pine-ridge".into(),
            }],
        )
        .unwrap();
        let tx_json = serde_json::to_string(&tx).unwrap();
        let tx_round: SignedOpsTxV1 = serde_json::from_str(&tx_json).unwrap();
        assert_eq!(tx_round, tx);

        let mut burns = BTreeMap::new();
        burns.insert(PeerId::from_bytes([0x12; 32]), [0x34; 32]);
        let bundle =
            seal_ferry_bundle_with_burns(std::slice::from_ref(&tx), &burns, &secret, &mut rng)
                .unwrap();
        let (opened_txs, opened_burns) = open_ferry_bundle_with_burns(&bundle, &secret).unwrap();
        assert_eq!(opened_txs, vec![tx]);
        assert_eq!(opened_burns, burns);

        assert!(matches!(
            open_ferry_bundle_with_burns(&bundle[..31], &secret),
            Err(WireError::FerryTruncated { actual: 31 })
        ));

        let mut too_many_burns = BTreeMap::new();
        for i in 0..=(MAX_FERRY_BURN_COUNT as u16) {
            let mut p = [0u8; 32];
            p[..2].copy_from_slice(&i.to_le_bytes());
            too_many_burns.insert(PeerId::from_bytes(p), [0xAA; 32]);
        }
        assert_eq!(
            seal_ferry_bundle_with_burns_and_salt(&[], &too_many_burns, &secret, [0x11; 16]),
            Err(WireError::FerryTooLarge)
        );
    }

    #[test]
    fn partial_atom_prefix_validation_and_half0_authorization() {
        // Budget & atom count guards.
        assert!(!validate_partial_atom_prefix(&[], 0, 0));
        assert!(!validate_partial_atom_prefix(&[], 3, 1));
        assert!(validate_partial_atom_prefix(&[], 4, 1));
        assert!(!validate_partial_atom_prefix(&[0xFF], 10, 1));

        // 0x01 MemberCheckIn: status & note length vs exact atom budget.
        assert!(validate_partial_atom_prefix(
            &[ATOM_TAG_MEMBER_CHECKIN, 1, 0, 5],
            9,
            1
        ));
        assert!(!validate_partial_atom_prefix(
            &[ATOM_TAG_MEMBER_CHECKIN, 0, 0, 5],
            9,
            1
        ));
        assert!(!validate_partial_atom_prefix(
            &[ATOM_TAG_MEMBER_CHECKIN, 1, 0, 5],
            10,
            1
        ));
        assert!(!validate_partial_atom_prefix(
            &[
                ATOM_TAG_MEMBER_CHECKIN,
                1,
                0,
                (MAX_MEMBER_NOTE_LEN + 1) as u8
            ],
            4 + MAX_MEMBER_NOTE_LEN + 1,
            1
        ));

        // 0x02 GuestCheckIn: min budget 7, slot <= MAX_WIRE_GUEST_SLOT, status, handle 1..=20, note <= 32.
        assert!(!validate_partial_atom_prefix(
            &[ATOM_TAG_GUEST_CHECKIN],
            6,
            1
        ));
        assert!(!validate_partial_atom_prefix(
            &[ATOM_TAG_GUEST_CHECKIN, 0xFF, 0xFF],
            12,
            1
        ));
        assert!(!validate_partial_atom_prefix(
            &[ATOM_TAG_GUEST_CHECKIN, 0, 0, 0],
            12,
            1
        ));
        assert!(!validate_partial_atom_prefix(
            &[ATOM_TAG_GUEST_CHECKIN, 0, 0, 1, 0],
            12,
            1
        ));
        assert!(validate_partial_atom_prefix(
            &[ATOM_TAG_GUEST_CHECKIN, 0, 0, 1, 3, b'a', b'b', b'c', 2],
            11,
            1
        ));
        assert!(!validate_partial_atom_prefix(
            &[ATOM_TAG_GUEST_CHECKIN, 0, 0, 1, 3, b'a', b'b', b'c', 2],
            12,
            1
        ));

        // 0x03 OpenPost: min budget 12, non-zero slot_inc/slot_seq, body len <= 64.
        assert!(!validate_partial_atom_prefix(&[ATOM_TAG_OPEN_POST], 11, 1));
        assert!(!validate_partial_atom_prefix(
            &[ATOM_TAG_OPEN_POST, 0, 0, 0, 0, 0],
            16,
            1
        ));
        assert!(!validate_partial_atom_prefix(
            &[ATOM_TAG_OPEN_POST, 0, 1, 0, 0, 0, 0, 0, 0, 0],
            16,
            1
        ));
        assert!(validate_partial_atom_prefix(
            &[ATOM_TAG_OPEN_POST, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 4],
            16,
            1
        ));

        // 0x04/0x05 MarkAnswered/ClosePost: exact 18B, slot <= 127, slot_inc != 0.
        assert!(!validate_partial_atom_prefix(
            &[ATOM_TAG_MARK_ANSWERED],
            17,
            1
        ));
        let mut ans = [0u8; 14];
        ans[0] = ATOM_TAG_CLOSE_POST;
        ans[9] = MAX_WIRE_POST_SLOT + 1;
        ans[10] = 1;
        assert!(!validate_partial_atom_prefix(&ans, 18, 1));
        ans[9] = 0;
        ans[10] = 0;
        assert!(!validate_partial_atom_prefix(&ans, 18, 1));
        ans[10] = 1;
        assert!(validate_partial_atom_prefix(&ans, 18, 1));

        // 0x06 PinBlob, 0x07 DismissQuarantined, 0x08 SetBulletin, 0x09 OpenPostV2,
        // 0x0A AssignPost, 0x0B TeamCheckIn, 0x0C GuestDispositionV2.
        assert!(!validate_partial_atom_prefix(&[ATOM_TAG_PIN_BLOB], 39, 1));
        let mut pin = [0u8; 39];
        pin[0] = ATOM_TAG_PIN_BLOB;
        pin[38] = 0;
        assert!(!validate_partial_atom_prefix(&pin, 40, 1));
        pin[38] = 5;
        assert!(validate_partial_atom_prefix(&pin, 44, 1));

        assert!(!validate_partial_atom_prefix(
            &[ATOM_TAG_DISMISS_QUARANTINED, 0],
            12,
            1
        ));
        assert!(validate_partial_atom_prefix(
            &[ATOM_TAG_DISMISS_QUARANTINED, 2],
            12,
            1
        ));

        assert!(!validate_partial_atom_prefix(
            &[ATOM_TAG_SET_BULLETIN, 0, 0, 0, 0, 3],
            9,
            1
        ));
        assert!(validate_partial_atom_prefix(
            &[ATOM_TAG_SET_BULLETIN, 1, 0, 0, 0, 3],
            9,
            1
        ));

        let mut v2 = [0u8; 12];
        v2[0] = ATOM_TAG_OPEN_POST_V2;
        v2[2] = 1;
        v2[6] = 1;
        v2[11] = 0x08 | 0x10; // geo (+8B) + contact (+2B) => min 24B
        assert!(!validate_partial_atom_prefix(&v2, 23, 1));
        assert!(validate_partial_atom_prefix(&v2, 24, 1));
        v2[11] = 0x03; // invalid urgency bits
        assert!(!validate_partial_atom_prefix(&v2, 24, 1));

        let mut ap = [0u8; 24];
        ap[0] = ATOM_TAG_ASSIGN_POST;
        ap[10] = 1;
        ap[14] = 1;
        ap[18] = 1;
        ap[22] = 4; // TaskState::Done
        ap[23] = 3;
        assert!(validate_partial_atom_prefix(&ap, 27, 1));
        ap[22] = 7; // invalid TaskState
        assert!(!validate_partial_atom_prefix(&ap, 27, 1));

        assert!(!validate_partial_atom_prefix(
            &[ATOM_TAG_TEAM_CHECKIN, MAX_WIRE_TEAM_SLOT + 1, 0],
            10,
            1
        ));
        assert!(!validate_partial_atom_prefix(
            &[ATOM_TAG_TEAM_CHECKIN, 0, 0x20],
            10,
            1
        ));
        assert!(validate_partial_atom_prefix(
            &[ATOM_TAG_TEAM_CHECKIN, 0, 0x01],
            10,
            1
        ));

        let mut gd = [0u8; 16];
        gd[0] = ATOM_TAG_GUEST_DISPOSITION_V2;
        gd[1] = 1;
        gd[12] = 1;
        assert!(validate_partial_atom_prefix(&gd, 24, 1));
        gd[1] = 0;
        assert!(!validate_partial_atom_prefix(&gd, 24, 1));
        gd[1] = 1;
        gd[12] = 0;
        assert!(!validate_partial_atom_prefix(&gd, 24, 1));

        // OpsHalfReassembler::push_half_authorized rejects unauthorized half0 signer without allocating slot.
        let mut rng = ChaCha20Rng::from_seed([0x22; 32]);
        let kp = MaskKeypair::generate(&mut rng);
        let big_tx = SignedOpsTxV1::sign(
            &kp,
            &[0x11; 16],
            1,
            1,
            100,
            vec![OpsAtomWire::OpenPostV2 {
                slot: 0,
                slot_inc: 1,
                slot_seq: 1,
                post_kind: PostKind::Need,
                q_code: QCode::Med,
                urgency: Urgency::Urgent,
                confirmed: false,
                geo: None,
                place: "Pine Ridge".into(),
                body: "B".repeat(60),
                contact: "Ch 3".into(),
            }],
        )
        .unwrap();
        let halves = encode_tx_for_mtu(&big_tx, 140).unwrap();
        assert_eq!(halves.len(), 2);
        let h0 = OpsTxHalfV1::decode(&halves[0]).unwrap();
        assert_eq!(h0.peek_half0_signer(), Some(big_tx.signer));

        let mut reasm = OpsHalfReassembler::new(4);
        assert_eq!(
            reasm.push_half_authorized(h0.clone(), |_| false),
            Err(WireError::HalfHeaderInvalid)
        );
        assert_eq!(reasm.pending_len(), 0);
        assert_eq!(reasm.push_half_authorized(h0, |_| true).unwrap(), None);
        assert_eq!(reasm.pending_len(), 1);
    }
}
