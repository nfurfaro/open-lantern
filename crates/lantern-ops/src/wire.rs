//! Exact byte-level wire codecs for `lantern-ops` (`PayloadType::Ops = 0xB`)
//! and encrypted white-noise `.bfferry` bundles.
//!
//! All multi-byte integers are little-endian (`LE`).
//! - [`SyncDigestV1`] (`ver_kind = 0x20`): fixed `32B` (exact 1-frame fit in `128B` `ModeChannel`).
//! - [`SignedOpsTxV1`] (`ver_kind = 0x21`): `114 + M` bytes (`M <= 126B`, hard-capped `<= 240B`).
//! - `.bfferry` bundles: `16B random_salt || DEFLATE+SIV_ciphertext || 16B SIV` (zero cleartext, zero magic header).

use std::collections::BTreeMap;
use std::io::{Read, Write};

use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use lantern_crypto::{
    MaskKeypair, derive_key, open_siv_v2_in_place, seal_siv_v2_in_place, sign_domain_v2,
    verify_domain_v2,
};
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;
use zeroize::Zeroize;

use crate::codebook::QCode;
use crate::types::{
    BlobHash, ClearQuarantineAction, DEFAULT_MAX_POST_SLOTS, DEFAULT_MAX_TEAMS_PER_HUB,
    DOMAIN_V2_OPS_FERRY_KEY, DOMAIN_V2_OPS_TX_SIG, FlockTag, GeoPoint, MAX_ASSIGNED_UNIT_LEN,
    MAX_BLOB_FILENAME_LEN, MAX_BULLETIN_LEN, MAX_GUEST_HANDLE_LEN, MAX_GUEST_NOTE_LEN,
    MAX_MEMBER_NOTE_LEN, MAX_POST_BODY_LEN, MAX_POST_PLACE_LEN, MAX_TEAM_CALLSIGN_LEN,
    MAX_TEAM_SECTOR_LEN, MAX_TX_ATOMS, OpHash, OpsAtom, PeerId, PostKind, TaskState, Urgency,
    WelfareStatus,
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
pub const ATOM_TAG_CLEAR_QUARANTINE: u8 = 0x07;
/// Atom tag for a coordinator `SetBulletin` (`C8`): `[0x08][lamport u32 LE][len u8][body]`.
pub const ATOM_TAG_SET_BULLETIN: u8 = 0x08;
/// Atom tag for `OpenPostV2` (`0x09`): urgency, confirmed flag, landmark, optional 8B geo pin.
pub const ATOM_TAG_OPEN_POST_V2: u8 = 0x09;
/// Atom tag for coordinator `AssignPost` (`0x0A`): task state, confirmed flag, assigned unit.
pub const ATOM_TAG_ASSIGN_POST: u8 = 0x0A;
/// Atom tag for `TeamCheckIn` (`0x0B`): field team accountability, headcount, interval, sector, geo.
pub const ATOM_TAG_TEAM_CHECKIN: u8 = 0x0B;

/// Highest field-team slot index accepted on the wire (`DEFAULT_MAX_TEAMS_PER_HUB - 1`).
pub const MAX_WIRE_TEAM_SLOT: u8 = DEFAULT_MAX_TEAMS_PER_HUB - 1;

const _: () = assert!(
    1 + 4 + 1 + MAX_BULLETIN_LEN <= SIGNED_TX_MAX_ATOMS_BYTES,
    "a max-length SetBulletin atom must fit one SignedOpsTxV1"
);
const _: () = assert!(
    1 + 1 + 4 + 4 + 1 + 1 + 8 + 1 + MAX_POST_PLACE_LEN + 1 + MAX_POST_BODY_LEN
        <= SIGNED_TX_MAX_ATOMS_BYTES,
    "a max-length OpenPostV2 atom (with geo) must fit one SignedOpsTxV1"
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
/// Maximum number of transactions in a single `.bfferry` bundle.
pub const MAX_FERRY_TX_COUNT: usize = 4096;
/// Hard decompression ceiling (`1 MiB`) against zip-bomb `.bfferry` inputs.
pub const MAX_FERRY_DECOMPRESSED_LEN: usize = 1024 * 1024;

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
    SlotOutOfBounds { slot: u8, max: u8 },
    #[error("invalid slot version (slot_inc and slot_seq must be >= 1)")]
    InvalidSlotVersion,
    #[error("invalid bulletin Lamport counter (must be >= 1)")]
    InvalidBulletinLamport,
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

/// Compact wire-level representation of an atomic operation (`0x01..=0x07`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum OpsAtomWire {
    MemberCheckIn {
        status: WelfareStatus,
        q_code: QCode,
        note: String,
    },
    GuestCheckIn {
        slot: u8,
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
    ClearQuarantine {
        action: ClearQuarantineAction,
        hub_prefix: [u8; 8],
        slot: u8,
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
            OpsAtom::ClearQuarantine { action, hub, slot } => Self::ClearQuarantine {
                action: *action,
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
                if *slot > 31 {
                    return Err(WireError::SlotOutOfBounds {
                        slot: *slot,
                        max: 31,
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
                out.push(*slot);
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
                        slot: *slot,
                        max: MAX_WIRE_POST_SLOT,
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
                        slot: *slot,
                        max: MAX_WIRE_POST_SLOT,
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
                        slot: *slot,
                        max: MAX_WIRE_POST_SLOT,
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
            Self::ClearQuarantine {
                action,
                hub_prefix,
                slot,
            } => {
                if *slot > 31 {
                    return Err(WireError::SlotOutOfBounds {
                        slot: *slot,
                        max: 31,
                    });
                }
                out.push(ATOM_TAG_CLEAR_QUARANTINE);
                out.push(action.to_byte());
                out.extend_from_slice(hub_prefix);
                out.push(*slot);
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
            } => {
                if *slot > MAX_WIRE_POST_SLOT {
                    return Err(WireError::SlotOutOfBounds {
                        slot: *slot,
                        max: MAX_WIRE_POST_SLOT,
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
                let mut flags = urgency.to_bits() & 0x03;
                if *confirmed {
                    flags |= 0x04;
                }
                if geo.is_some() {
                    flags |= 0x08;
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
                        slot: *slot,
                        max: MAX_WIRE_POST_SLOT,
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
                        slot: *slot,
                        max: MAX_WIRE_TEAM_SLOT,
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
                let hdr = take(3, cursor)?;
                let slot = hdr[0];
                if slot > 31 {
                    return Err(WireError::SlotOutOfBounds { slot, max: 31 });
                }
                let status = WelfareStatus::from_byte(hdr[1])
                    .ok_or(WireError::InvalidWelfareStatus(hdr[1]))?;
                let hlen = hdr[2] as usize;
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
                        slot,
                        max: MAX_WIRE_POST_SLOT,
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
                        slot,
                        max: MAX_WIRE_POST_SLOT,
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
            ATOM_TAG_CLEAR_QUARANTINE => {
                let b = take(10, cursor)?;
                let action = ClearQuarantineAction::from_byte(b[0])
                    .ok_or(WireError::InvalidClearAction(b[0]))?;
                let mut hub_prefix = [0u8; 8];
                hub_prefix.copy_from_slice(&b[1..9]);
                let slot = b[9];
                if slot > 31 {
                    return Err(WireError::SlotOutOfBounds { slot, max: 31 });
                }
                Ok(Self::ClearQuarantine {
                    action,
                    hub_prefix,
                    slot,
                })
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
                        slot,
                        max: MAX_WIRE_POST_SLOT,
                    });
                }
                let slot_inc = u32::from_le_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
                let slot_seq = u32::from_le_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]);
                if slot_inc == 0 || slot_seq == 0 {
                    return Err(WireError::InvalidSlotVersion);
                }
                let q_code = QCode::from_byte(hdr[9]);
                let flags = hdr[10];
                if flags & !0x0F != 0 {
                    return Err(WireError::InvalidFlags(flags));
                }
                let urgency =
                    Urgency::from_bits(flags & 0x03).ok_or(WireError::InvalidFlags(flags))?;
                let confirmed = (flags & 0x04) != 0;
                let has_geo = (flags & 0x08) != 0;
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
                })
            }
            ATOM_TAG_ASSIGN_POST => {
                let b = take(23, cursor)?;
                let mut prefix = [0u8; 8];
                prefix.copy_from_slice(&b[0..8]);
                let slot = b[8];
                if slot > MAX_WIRE_POST_SLOT {
                    return Err(WireError::SlotOutOfBounds {
                        slot,
                        max: MAX_WIRE_POST_SLOT,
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
                        slot,
                        max: MAX_WIRE_TEAM_SLOT,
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

impl SignedOpsTxV1 {
    /// Encode the unsigned `50 + M` header+atoms prefix (`bytes[0..50+M]`).
    fn encode_unsigned_body(
        signer: PeerId,
        inc: u32,
        seq: u64,
        epoch_day: u32,
        atoms: &[OpsAtomWire],
    ) -> Result<Vec<u8>, WireError> {
        if inc == 0 || seq == 0 {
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
        if inc == 0 || seq == 0 {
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

    /// Inspect the 50-byte `SignedOpsTxV1` header carried inside `half_idx == 0` BEFORE allocating
    /// a reassembly slot, returning `Some(signer)` iff the header tag, `(inc, seq)`, and `atom_count`
    /// are wire-valid.
    pub fn peek_half0_signer(&self) -> Option<PeerId> {
        if self.half_idx != 0 || self.data.len() < SIGNED_TX_HEADER_LEN {
            return None;
        }
        if self.data[0] != OPS_TAG_SIGNED_TX_V1 {
            return None;
        }
        let mut pk = [0u8; 32];
        pk.copy_from_slice(&self.data[1..33]);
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
        if inc == 0 || seq == 0 || atom_count == 0 || usize::from(atom_count) > MAX_TX_ATOMS {
            return None;
        }
        Some(PeerId(pk))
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

        if slot.h0.is_some() && slot.h1.is_some() {
            let done = self.slots.remove(&half.op_tag6).expect("present");
            let mut full = Vec::with_capacity(usize::from(done.total_len));
            full.extend_from_slice(done.h0.as_ref().expect("h0"));
            full.extend_from_slice(done.h1.as_ref().expect("h1"));
            if OpHash::compute(&full).0[..6] != half.op_tag6 {
                return Err(WireError::HalfHashMismatch);
            }
            let tx = SignedOpsTxV1::decode(&full)?;
            if !is_authorized_signer(&tx.signer) {
                return Err(WireError::HalfHeaderInvalid);
            }
            return Ok(Some(tx));
        }
        Ok(None)
    }
}

/// Top-level decoded `PayloadType::Ops (0xB)` wire frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpsWireFrame {
    SyncDigest(SyncDigestV1),
    SignedTx(SignedOpsTxV1),
    TxHalf(OpsTxHalfV1),
}

impl OpsWireFrame {
    /// Decode any v1 ops wire frame (`0x20`, `0x21`, or `0x22`).
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let &tag = bytes.first().ok_or(WireError::EmptyFrame)?;
        match tag {
            OPS_TAG_SYNC_DIGEST_V1 => Ok(Self::SyncDigest(SyncDigestV1::decode(bytes)?)),
            OPS_TAG_SIGNED_TX_V1 => Ok(Self::SignedTx(SignedOpsTxV1::decode(bytes)?)),
            OPS_TAG_RAW_HALF_V1 => Ok(Self::TxHalf(OpsTxHalfV1::decode(bytes)?)),
            other => Err(WireError::UnsupportedOpsVersion(other)),
        }
    }

    /// Encode this frame into its canonical wire byte representation.
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        match self {
            Self::SyncDigest(d) => Ok(d.encode().to_vec()),
            Self::SignedTx(tx) => tx.encode(),
            Self::TxHalf(h) => h.encode(),
        }
    }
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
    let mut canonical: BTreeMap<OpHash, Vec<u8>> = BTreeMap::new();
    for tx in txs {
        let encoded = tx.encode()?;
        let hash = OpHash::compute(&encoded);
        canonical.insert(hash, encoded);
    }
    if canonical.len() > MAX_FERRY_TX_COUNT {
        return Err(WireError::FerryTooLarge);
    }

    let count = u16::try_from(canonical.len()).map_err(|_| WireError::FerryTooLarge)?;
    let mut plain = Vec::with_capacity(2 + canonical.len() * 140);
    plain.extend_from_slice(&count.to_le_bytes());
    for raw in canonical.values() {
        let len_u8 =
            u8::try_from(raw.len()).map_err(|_| WireError::TxTooLarge { actual: raw.len() })?;
        plain.push(len_u8);
        plain.extend_from_slice(raw);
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

/// Authenticate, decrypt, inflate, and decode a white-noise `.bfferry` bundle.
///
/// Note: every returned `SignedOpsTxV1` is wire-valid, and callers MUST still verify each inner
/// `author_sig` (`SignedOpsTxV1::verify` or via `engine::step(OpsEvent::ReceiveOpsBatch { .. })`)
/// per `C3` so a compromised ferry carrier cannot inject forged records alongside authentic ones.
pub fn open_ferry_bundle(
    bytes: &[u8],
    flock_channel_secret: &[u8; 32],
) -> Result<Vec<SignedOpsTxV1>, WireError> {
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
    if cursor != plain.len() {
        return Err(WireError::TrailingBytes);
    }
    Ok(out)
}
