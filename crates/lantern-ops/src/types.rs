//! Core domain types, identifiers, CRDT records, views, events, and effects for `lantern-ops`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use lantern_crypto::{CryptoError, MaskId, MaskPublicKey, derive_key};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

use crate::codebook::QCode;
use crate::wire::{PqBurnRevocationV1, RosterVouchV1, SignedOpsTxV1, SyncDigestV1, WireError};

/// Domain-separation context for `FlockTag([u8; 4])`.
pub const DOMAIN_V2_OPS_FLOCK: &str = "blackfeather-v2-ops-flock";
/// Domain-separation context for `SignedOpsTxV1` Ed25519 author/Hub signatures (`C3`).
pub const DOMAIN_V2_OPS_TX_SIG: &str = "blackfeather-v2-ops-tx-sig";
/// Domain-separation context for content-addressed `OpHash([u8; 32])` (`P1`).
pub const DOMAIN_V2_OPS_TX_ID: &str = "blackfeather-v2-ops-tx-id";
/// Domain-separation context for `.bfferry` bundle encryption keys.
pub const DOMAIN_V2_OPS_FERRY_KEY: &str = "blackfeather-v2-ops-ferry-key";
/// Domain-separation context for WAL snapshot keyed BLAKE3 MAC.
pub const DOMAIN_V2_OPS_STATE_MAC: &str = "blackfeather-v2-ops-state-mac";
/// Domain-separation context for salted 8-bucket anti-entropy sync digests (`P7`).
pub const DOMAIN_V2_OPS_SYNC_BUCKET: &str = "blackfeather-v2-ops-sync-bucket";

/// Default maximum isolated `[Guest via Hub]` slots per Shelter Hub (`C2`, `D8`).
pub const DEFAULT_MAX_GUESTS_PER_HUB: u16 = 1024;
/// Hard wire sanity ceiling for guest slot indices (`0..=4095`).
pub const MAX_WIRE_GUEST_SLOT: u16 = 4095;
/// Default maximum bounded board post slots per Flock member / Shelter Hub (`C5`, `D8`).
pub const DEFAULT_MAX_POST_SLOTS: u8 = 128;
/// Default maximum active `BlobPin` records retained per signing Flock member (`P5` bounded memory).
pub const DEFAULT_MAX_BLOBS_PER_MEMBER: u8 = 32;
/// Default maximum automatic coarse UTC-day floor advance per step (`C7`).
pub const DEFAULT_MAX_EPOCH_STEP_DAYS: u32 = 30;
/// Maximum number of atomic operations in a single `SignedOpsTxV1` (`P4`).
pub const MAX_TX_ATOMS: usize = 4;
/// Maximum UTF-8 byte length of a Member check-in note.
pub const MAX_MEMBER_NOTE_LEN: usize = 48;
/// Maximum UTF-8 byte length of a Guest handle.
pub const MAX_GUEST_HANDLE_LEN: usize = 20;
/// Maximum UTF-8 byte length of a Guest check-in note.
pub const MAX_GUEST_NOTE_LEN: usize = 32;
/// Maximum UTF-8 byte length of a Mutual-Aid board post body.
pub const MAX_POST_BODY_LEN: usize = 64;
/// Maximum UTF-8 byte length of a pinned blob filename.
pub const MAX_BLOB_FILENAME_LEN: usize = 24;
/// Maximum UTF-8 byte length of a pinned coordinator bulletin (`C8`; empty body = clear).
pub const MAX_BULLETIN_LEN: usize = 112;
/// Default maximum bounded field-team slots per Hub (`0x0B TeamCheckIn`).
pub const DEFAULT_MAX_TEAMS_PER_HUB: u8 = 32;
/// Maximum UTF-8 byte length of a plain landmark / place string on `OpenPostV2` (`0x09`).
pub const MAX_POST_PLACE_LEN: usize = 20;
/// Maximum UTF-8 byte length of an optional poster contact / pickup spot on `OpenPostV2` (`0x09`).
pub const MAX_POST_CONTACT_LEN: usize = 18;
/// Maximum UTF-8 byte length of an assigned unit callsign on `AssignPost` (`0x0A`).
pub const MAX_ASSIGNED_UNIT_LEN: usize = 16;
/// Maximum UTF-8 byte length of a field team callsign on `TeamCheckIn` (`0x0B`).
pub const MAX_TEAM_CALLSIGN_LEN: usize = 16;
/// Maximum UTF-8 byte length of a field team sector/location on `TeamCheckIn` (`0x0B`).
pub const MAX_TEAM_SECTOR_LEN: usize = 24;

/// Validation errors at the shell -> core boundary (`parse, don't validate`).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ValidationError {
    #[error("hex string must be 64 lowercase/uppercase hex characters (32 bytes)")]
    InvalidHex32,
    #[error("member note exceeds maximum length ({MAX_MEMBER_NOTE_LEN} bytes)")]
    MemberNoteTooLong,
    #[error("guest handle must be 1..={MAX_GUEST_HANDLE_LEN} UTF-8 bytes")]
    InvalidGuestHandle,
    #[error("guest note exceeds maximum length ({MAX_GUEST_NOTE_LEN} bytes)")]
    GuestNoteTooLong,
    #[error("post body exceeds maximum length ({MAX_POST_BODY_LEN} bytes)")]
    PostBodyTooLong,
    #[error("blob filename must be 1..={MAX_BLOB_FILENAME_LEN} UTF-8 bytes")]
    InvalidBlobFilename,
    #[error("transaction must contain 1..={MAX_TX_ATOMS} atoms")]
    InvalidAtomCount,
    #[error("slot index out of configured bounds")]
    SlotOutOfBounds,
    #[error("slot_inc and slot_seq must be >= 1")]
    InvalidSlotVersion,
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_hex_32(s: &str) -> Result<[u8; 32], ValidationError> {
    let bytes = s.as_bytes();
    if bytes.len() != 64 {
        return Err(ValidationError::InvalidHex32);
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2]).ok_or(ValidationError::InvalidHex32)?;
        let lo = hex_nibble(bytes[i * 2 + 1]).ok_or(ValidationError::InvalidHex32)?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn encode_hex_32(raw: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in raw {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// 32-byte principal identity key (`MaskPublicKey` bytes on the wire and in roster config).
///
/// Serializes canonically as a 64-character lowercase hex string so it can be used directly
/// as a JSON map key in `BTreeMap<PeerId, _>`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerId(pub [u8; 32]);

impl PeerId {
    /// Construct from 32 raw bytes.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Access the raw 32 bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Deterministically derive a 32-byte `PeerId` from a human label (for tests and ITF replay).
    pub fn from_label(label: &str) -> Self {
        Self(derive_key(
            "blackfeather-v2-ops-test-peer",
            &[label.as_bytes()],
        ))
    }

    /// Embed a 16-byte `MaskId` into a `PeerId` (zero-padded upper 16 bytes) when only a `MaskId` is held.
    pub fn from_mask_id(id: MaskId) -> Self {
        let mut out = [0u8; 32];
        out[..16].copy_from_slice(&id.0);
        Self(out)
    }

    /// Parse a 64-hex-char string into a `PeerId`.
    pub fn from_hex(s: &str) -> Result<Self, ValidationError> {
        decode_hex_32(s).map(Self)
    }

    /// Encode as a 64-character lowercase hex string.
    pub fn to_hex(&self) -> String {
        encode_hex_32(&self.0)
    }

    /// 8-byte compact wire prefix (`self.0[0..8]`) carried in `MarkAnswered`, `ClosePost`,
    /// and `DismissQuarantined` atoms.
    pub const fn prefix8(&self) -> [u8; 8] {
        [
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5], self.0[6], self.0[7],
        ]
    }

    /// Parse and validate as a canonical non-weak Ed25519 [`MaskPublicKey`].
    pub fn to_mask_public_key(&self) -> Result<MaskPublicKey, CryptoError> {
        MaskPublicKey::from_bytes(self.0)
    }
}

impl From<MaskPublicKey> for PeerId {
    fn from(pk: MaskPublicKey) -> Self {
        Self(*pk.as_bytes())
    }
}

impl From<[u8; 32]> for PeerId {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl fmt::Debug for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PeerId({:02x}{:02x}{:02x}{:02x}..)",
            self.0[0], self.0[1], self.0[2], self.0[3]
        )
    }
}

impl fmt::Display for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl Serialize for PeerId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for PeerId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::from_hex(&s).map_err(serde::de::Error::custom)
    }
}

/// 4-byte Flock tag carried in `SyncDigestV1`:
/// `BLAKE3("blackfeather-v2-ops-flock", channel_id_16B)[0..4]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FlockTag(pub [u8; 4]);

impl FlockTag {
    /// Derive from a 16-byte Flock `channel_id`.
    pub fn derive(channel_id: &[u8; 16]) -> Self {
        let full = derive_key(DOMAIN_V2_OPS_FLOCK, &[channel_id]);
        let mut out = [0u8; 4];
        out.copy_from_slice(&full[..4]);
        Self(out)
    }

    /// Construct from raw 4 bytes.
    pub const fn from_bytes(bytes: [u8; 4]) -> Self {
        Self(bytes)
    }

    /// Access raw 4 bytes.
    pub const fn as_bytes(&self) -> &[u8; 4] {
        &self.0
    }
}

/// Content-addressed 32-byte transaction hash:
/// `BLAKE3("blackfeather-v2-ops-tx-id", signed_tx_bytes)`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OpHash(pub [u8; 32]);

impl OpHash {
    /// Compute the content-addressed hash of encoded `SignedOpsTxV1` bytes.
    pub fn compute(signed_tx_bytes: &[u8]) -> Self {
        Self(derive_key(DOMAIN_V2_OPS_TX_ID, &[signed_tx_bytes]))
    }

    /// Construct from raw 32 bytes.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Access raw 32 bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Parse a 64-hex-char string into an [`OpHash`].
    pub fn from_hex(s: &str) -> Result<Self, ValidationError> {
        decode_hex_32(s).map(Self)
    }

    /// Encode as a 64-character lowercase hex string.
    pub fn to_hex(&self) -> String {
        encode_hex_32(&self.0)
    }
}

impl fmt::Debug for OpHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "OpHash({:02x}{:02x}{:02x}{:02x}..)",
            self.0[0], self.0[1], self.0[2], self.0[3]
        )
    }
}

impl fmt::Display for OpHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl Serialize for OpHash {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for OpHash {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::from_hex(&s).map_err(serde::de::Error::custom)
    }
}

/// 32-byte BLAKE3 hash of a pinned local file (offline map, `.apk`, `.uf2`, etc.).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BlobHash(pub [u8; 32]);

impl BlobHash {
    /// Construct from raw 32 bytes.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Access raw 32 bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Hash raw file bytes with plain BLAKE3-256.
    pub fn hash_bytes(content: &[u8]) -> Self {
        Self(*blake3::hash(content).as_bytes())
    }

    /// Deterministically derive a 32-byte `BlobHash` from a label (for tests and ITF replay).
    pub fn from_label(label: &str) -> Self {
        Self(derive_key(
            "blackfeather-v2-ops-test-blob",
            &[label.as_bytes()],
        ))
    }

    /// Parse a 64-hex-char string into a [`BlobHash`].
    pub fn from_hex(s: &str) -> Result<Self, ValidationError> {
        decode_hex_32(s).map(Self)
    }

    /// Encode as a 64-character lowercase hex string.
    pub fn to_hex(&self) -> String {
        encode_hex_32(&self.0)
    }
}

impl fmt::Debug for BlobHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "BlobHash({:02x}{:02x}{:02x}{:02x}..)",
            self.0[0], self.0[1], self.0[2], self.0[3]
        )
    }
}

impl fmt::Display for BlobHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl Serialize for BlobHash {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for BlobHash {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::from_hex(&s).map_err(serde::de::Error::custom)
    }
}

/// Welfare status for Roll Call check-ins (`P3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WelfareStatus {
    /// `1` — Urgent assistance needed (pins to top of Roll Call).
    Help = 1,
    /// `2` — Safe / accounted for.
    Safe = 2,
    /// `3` — Evacuated / away from area.
    Away = 3,
}

impl WelfareStatus {
    /// Encode to single wire byte (`1..=3`).
    pub const fn to_byte(self) -> u8 {
        self as u8
    }

    /// Decode from single wire byte.
    pub const fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(Self::Help),
            2 => Some(Self::Safe),
            3 => Some(Self::Away),
            _ => None,
        }
    }

    /// Tie-break & urgency rank (`Help > Safe > Away`), matching `ops_spine.qnt`.
    pub const fn rank(self) -> u8 {
        match self {
            Self::Help => 3,
            Self::Safe => 2,
            Self::Away => 1,
        }
    }

    /// Commutative tie-break join when two check-ins share identical `(inc, seq)` (`Help` wins).
    pub const fn join_tie(self, other: Self) -> Self {
        if self.rank() >= other.rank() {
            self
        } else {
            other
        }
    }
}

/// Mutual-Aid board post kind (`C1`, `C5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PostKind {
    /// Request for urgent help / supplies (`bit7 = 0` on wire).
    Need = 0,
    /// Offer of supplies / skills / shelter (`bit7 = 1` on wire).
    Offer = 1,
}

impl PostKind {
    /// Encode to single bit (`0 = Need, 1 = Offer`).
    pub const fn to_bit(self) -> u8 {
        self as u8
    }

    /// Decode from single bit (`0 = Need, 1 = Offer`).
    pub const fn from_bit(bit: u8) -> Self {
        if bit == 0 { Self::Need } else { Self::Offer }
    }

    /// Urgency rank (`Need > Offer`), matching `ops_spine.qnt`.
    pub const fn rank(self) -> u8 {
        match self {
            Self::Need => 2,
            Self::Offer => 1,
        }
    }

    /// Commutative tie-break join when two opens share identical `(slot_inc, slot_seq)`.
    pub const fn join_tie(self, other: Self) -> Self {
        if self.rank() >= other.rank() {
            self
        } else {
            other
        }
    }
}

/// What a version-bound `0x0C SetGuestDisposition` does to the guest row it names (`C15`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClearQuarantineAction {
    /// `1` — Keep the guest check-in row and lift quarantine (`TrustGuestViaHub`).
    Keep = 1,
    /// `2` — Dismiss spam/forged guest row from active Roll Call view while keeping its slot floor.
    Dismiss = 2,
}

impl ClearQuarantineAction {
    /// Encode to single wire byte (`1 = Keep, 2 = Dismiss`).
    pub const fn to_byte(self) -> u8 {
        self as u8
    }

    /// Decode from single wire byte.
    pub const fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(Self::Keep),
            2 => Some(Self::Dismiss),
            _ => None,
        }
    }
}

/// Projected board post lifecycle (`C1`, `C6`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PostLifecycleView {
    Open,
    Answered(BTreeSet<PeerId>),
    Closed,
}

/// Projected trust badge for Roll Call, Board, and Blob Pins (`P2`, `C2`, `C6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustBadge {
    Verified,
    GuestViaHub,
    Quarantined,
}

/// Advisory clock / age projection (`C7`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClockBadge {
    Unverified,
    AgeDays(u32),
}

/// Roll Call table key isolating keyed `Member` rows from per-Hub `Guest` slots (`P2`, `C2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubjectKey {
    Member(PeerId),
    Guest { hub: PeerId, slot: u16 },
}

/// Mutual-Aid Board table key partitioning fixed post slots per author (`C5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct BoardKey {
    pub author: PeerId,
    pub slot: u8,
}

/// Version `(inc, seq)` of a Roll Call row body.
pub type RowVersion = (u32, u64);

/// Version `(slot_inc, slot_seq)` of a board post body.
pub type PostVersion = (u32, u32);

/// Committed Roll Call register record (`ops_spine.qnt` `CheckInRecord`).
///
/// `(inc, seq)` is the version of the newest check-in body, and only a check-in sets it (`C18`).
/// An `inc == 0` record holds coordinator marks that arrived ahead of any `GuestCheckIn` (`P1`);
/// `has_checkin()` becomes `true` once a check-in body arrives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckInRecord {
    pub inc: u32,
    pub seq: u64,
    pub status: WelfareStatus,
    pub q_code: QCode,
    pub handle: String,
    pub note: String,
    pub epoch_day: u32,
    pub signer: PeerId,
    /// Coordinators who dismissed this whole guest slot. Counts only while its Hub is revoked
    /// (`C15`), and only for coordinators who are not (`C6`).
    pub dismissed_by: BTreeSet<PeerId>,
    /// Newest row version each coordinator kept via `0x0C SetGuestDisposition`. A mark counts
    /// only while it equals this row's `(inc, seq)`; a newer one waits for that version (`C18`).
    pub ver_cleared_by: BTreeMap<PeerId, RowVersion>,
    /// Newest row version each coordinator dismissed via `0x0C SetGuestDisposition` (`C18`).
    pub ver_dismissed_by: BTreeMap<PeerId, RowVersion>,
}

impl CheckInRecord {
    /// Placeholder for a disposition that arrives before any `GuestCheckIn` (`inc == 0`).
    pub fn empty_placeholder(hub: PeerId) -> Self {
        Self {
            inc: 0,
            seq: 0,
            status: WelfareStatus::Safe,
            q_code: QCode::NONE,
            handle: String::new(),
            note: String::new(),
            epoch_day: 0,
            signer: hub,
            dismissed_by: BTreeSet::new(),
            ver_cleared_by: BTreeMap::new(),
            ver_dismissed_by: BTreeMap::new(),
        }
    }

    /// True once at least one valid `MemberCheckIn` / `GuestCheckIn` (`inc >= 1`) body has populated this row.
    #[inline]
    pub const fn has_checkin(&self) -> bool {
        self.inc > 0
    }

    /// Version of the newest check-in body, `(0, 0)` before any arrives.
    #[inline]
    pub const fn version(&self) -> RowVersion {
        (self.inc, self.seq)
    }

    /// Drop coordinator marks for versions older than this row's (`C18`, `P5`).
    pub fn prune_stale_marks(&mut self) {
        let version = self.version();
        self.ver_cleared_by.retain(|_, v| *v >= version);
        self.ver_dismissed_by.retain(|_, v| *v >= version);
    }

    /// True if a live coordinator kept this exact row version (`C15`, `F4`). Nothing slot-wide
    /// can lift quarantine: the slot may have been reused since. `sidelined` is everyone who is
    /// not a live coordinator right now ([`crate::OpsState::sidelined_set`]).
    pub fn is_cleared_live(&self, sidelined: &BTreeSet<PeerId>) -> bool {
        let version = self.version();
        self.ver_cleared_by
            .iter()
            .any(|(c, v)| *v == version && !sidelined.contains(c))
    }

    /// True if a live coordinator dismissed this row:
    /// - Slot-wide `0x07 DismissQuarantined` (`dismissed_by`) applies only when
    ///   `self.signer` is quarantined (`revoked.contains(&self.signer)`), so unversioned slot-wide
    ///   marks never poison reusable slots on an active Hub.
    /// - Version-bound `0x0C SetGuestDisposition(Dismiss)` (`ver_dismissed_by`) applies on BOTH
    ///   active and quarantined Hubs for the exact `(inc, seq)` occupant, and resets when
    ///   `(inc', seq') > (inc, seq)`.
    ///
    /// Either kind stops counting while its coordinator is in `sidelined`: blocked, without
    /// lineage, or no longer a coordinator (`C6`).
    pub fn is_dismissed_live(
        &self,
        revoked: &BTreeSet<PeerId>,
        sidelined: &BTreeSet<PeerId>,
    ) -> bool {
        let slot_dismissed = revoked.contains(&self.signer)
            && self.dismissed_by.iter().any(|c| !sidelined.contains(c));
        let version = self.version();
        let version_dismissed = self
            .ver_dismissed_by
            .iter()
            .any(|(c, v)| *v == version && !sidelined.contains(c));
        slot_dismissed || version_dismissed
    }
}

/// Projected Roll Call row for TUI, CLI, FFI, and `<4 KB` Shelter Hub HTML.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckInView {
    pub subject: SubjectKey,
    pub status: WelfareStatus,
    pub q_code: QCode,
    pub handle: String,
    pub note: String,
    pub trust: TrustBadge,
    pub clock: ClockBadge,
    pub help_pinned_top: bool,
    pub inc: u32,
    pub seq: u64,
}

/// Urgency tier for Needs & Offers (`0x09 OpenPostV2`).
///
/// Plain-language surface labels map directly to ICS priority tiers:
/// - `Emergency` (`2`) — life safety / immediate help (`P1`)
/// - `Urgent` (`1`) — time-sensitive today (`P2`)
/// - `Standard` (`0`) — routine / non-urgent (`P3`)
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Urgency {
    #[default]
    Standard = 0,
    Urgent = 1,
    Emergency = 2,
}

impl Urgency {
    /// Encode into the low 2 bits (`0..=2`).
    pub const fn to_bits(self) -> u8 {
        self as u8
    }

    /// Decode from 2-bit wire value (`0..=2`).
    pub const fn from_bits(bits: u8) -> Option<Self> {
        match bits & 0x03 {
            0 => Some(Self::Standard),
            1 => Some(Self::Urgent),
            2 => Some(Self::Emergency),
            _ => None,
        }
    }

    /// Priority rank (`Emergency > Urgent > Standard`).
    pub const fn rank(self) -> u8 {
        self as u8
    }

    /// Commutative tie-break join (higher urgency wins).
    pub const fn join_tie(self, other: Self) -> Self {
        if self.rank() >= other.rank() {
            self
        } else {
            other
        }
    }
}

/// Explicit coordinator task lifecycle state for Needs & Offers (`0x0A AssignPost`).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum TaskState {
    #[default]
    Unassigned = 0,
    Assigned = 1,
    Matched = 2,
    Hold = 3,
    Done = 4,
}

impl TaskState {
    /// Encode into the low 3 bits (`0..=4`).
    pub const fn to_bits(self) -> u8 {
        self as u8
    }

    /// Decode from 3-bit wire value (`0..=4`).
    pub const fn from_bits(bits: u8) -> Option<Self> {
        match bits & 0x07 {
            0 => Some(Self::Unassigned),
            1 => Some(Self::Assigned),
            2 => Some(Self::Matched),
            3 => Some(Self::Hold),
            4 => Some(Self::Done),
            _ => None,
        }
    }

    /// Deterministic tie-break rank when two assignments share the same Lamport clock.
    pub const fn rank(self) -> u8 {
        self as u8
    }
}

/// Compact fixed-point WGS84/NAD83 coordinate (`1e-5` degree ≈ `1.1 m` resolution, 8 bytes on wire).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct GeoPoint {
    /// Latitude in `1e-5` degrees (`-90_00000..=90_00000`).
    pub lat_e5: i32,
    /// Longitude in `1e-5` degrees (`-180_00000..=180_00000`).
    pub lon_e5: i32,
}

impl GeoPoint {
    /// Validate and construct a fixed-point coordinate.
    pub const fn new(lat_e5: i32, lon_e5: i32) -> Option<Self> {
        if lat_e5 < -9_000_000 || lat_e5 > 9_000_000 || lon_e5 < -18_000_000 || lon_e5 > 18_000_000
        {
            None
        } else {
            Some(Self { lat_e5, lon_e5 })
        }
    }
}

/// Per-coordinator assignment register on a board post (`0x0A AssignPost`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostAssignmentRecord {
    /// Post version this assignment targets; it counts only on that version (`C18`).
    pub slot_inc: u32,
    pub slot_seq: u32,
    pub inc: u32,
    pub seq: u64,
    pub lamport: u32,
    pub state: TaskState,
    pub confirmed: bool,
    pub unit: String,
    pub epoch_day: u32,
}

/// Field team table key partitioning bounded team slots per Hub (`0x0B TeamCheckIn`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct TeamKey {
    pub hub: PeerId,
    pub slot: u8,
}

/// Committed field team check-in register (`0x0B TeamCheckIn`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeamCheckInRecord {
    pub inc: u32,
    pub seq: u64,
    pub status: WelfareStatus,
    pub active_in_field: bool,
    pub headcount: u8,
    pub interval_mins: u8,
    pub geo: Option<GeoPoint>,
    pub callsign: String,
    pub sector: String,
    pub epoch_day: u32,
    pub signer: PeerId,
}

/// Projected field team accountability view (`PAR` underneath, plain language on top).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeamView {
    pub key: TeamKey,
    pub status: WelfareStatus,
    pub active_in_field: bool,
    pub headcount: u8,
    pub interval_mins: u8,
    pub geo: Option<GeoPoint>,
    pub callsign: String,
    pub sector: String,
    pub trust: TrustBadge,
    pub clock: ClockBadge,
    pub inc: u32,
    pub seq: u64,
}

/// Pure helper computing overdue minutes from shell-supplied monotonic/epoch timestamps.
/// Returns `Some(late_mins)` when `active_in_field`, `interval_mins > 0`, and elapsed time
/// strictly exceeds `interval_mins` minutes. Zero wall-clock calls in core.
pub const fn team_overdue_minutes(
    active_in_field: bool,
    interval_mins: u8,
    last_heard_secs: u64,
    now_secs: u64,
) -> Option<u32> {
    if !active_in_field || interval_mins == 0 {
        return None;
    }
    let elapsed_secs = now_secs.saturating_sub(last_heard_secs);
    let window_secs = (interval_mins as u64) * 60;
    if elapsed_secs > window_secs {
        let late_mins = (elapsed_secs - window_secs) / 60;
        let clamped = if late_mins == 0 { 1 } else { late_mins };
        Some(if clamped > u32::MAX as u64 {
            u32::MAX
        } else {
            clamped as u32
        })
    } else {
        None
    }
}

/// Committed per-author board slot register (`ops_spine.qnt` `PostSlotRecord`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostSlotRecord {
    pub slot_inc: u32,
    pub slot_seq: u32,
    pub post_kind: PostKind,
    pub q_code: QCode,
    pub body: String,
    pub epoch_day: u32,
    /// Newest post version each member marked answered. A mark counts only while it equals
    /// this record's `(slot_inc, slot_seq)`; a newer one waits for that version (`C18`).
    pub responders: BTreeMap<PeerId, PostVersion>,
    /// Newest post version the author closed (`C18`).
    pub author_closed: Option<PostVersion>,
    /// Newest post version each coordinator closed (`C18`).
    pub coord_closers: BTreeMap<PeerId, PostVersion>,
    /// Urgency tier (`0x09 OpenPostV2`; defaults to `Standard` for legacy `0x03` posts).
    #[serde(default)]
    pub urgency: Urgency,
    /// Coordinator-confirmed flag from `0x09 OpenPostV2`.
    #[serde(default)]
    pub confirmed: bool,
    /// Plain-language landmark / location (`<= 20B`).
    #[serde(default)]
    pub place: String,
    /// Optional poster name / pickup spot (`<= 18B`, `0x09 OpenPostV2` flag `0x10`).
    #[serde(default)]
    pub contact: String,
    /// Optional fixed-point geo coordinate for `/map.svg`.
    #[serde(default)]
    pub geo: Option<GeoPoint>,
    /// Per-coordinator task assignment registers (`0x0A AssignPost`), block-filterable (`C6`).
    /// Each holds the coordinator's assignment for the newest post version they targeted (`C18`).
    #[serde(default)]
    pub assignments: BTreeMap<PeerId, PostAssignmentRecord>,
}

impl PostSlotRecord {
    /// Empty unused slot sentinel (`slot_inc = 0, slot_seq = 0`): no post body yet.
    pub fn empty() -> Self {
        Self {
            slot_inc: 0,
            slot_seq: 0,
            post_kind: PostKind::Offer,
            q_code: QCode::NONE,
            body: String::new(),
            epoch_day: 0,
            responders: BTreeMap::new(),
            author_closed: None,
            coord_closers: BTreeMap::new(),
            urgency: Urgency::Standard,
            confirmed: false,
            place: String::new(),
            contact: String::new(),
            geo: None,
            assignments: BTreeMap::new(),
        }
    }

    /// Version of the newest post body, `(0, 0)` before any `OpenPost` arrives. Only the author's
    /// `OpenPost` sets it (`C18`).
    #[inline]
    pub const fn version(&self) -> PostVersion {
        (self.slot_inc, self.slot_seq)
    }

    /// True once an `OpenPost` body has populated this slot.
    #[inline]
    pub const fn has_open_body(&self) -> bool {
        self.slot_inc > 0
    }

    /// Unblocked members whose answer is for this exact post version (`C6`, `C18`).
    pub fn responders_live(&self, blocked: &BTreeSet<PeerId>) -> BTreeSet<PeerId> {
        let version = self.version();
        self.responders
            .iter()
            .filter(|(r, v)| **v == version && !blocked.contains(r))
            .map(|(r, _)| *r)
            .collect()
    }

    /// True if the author closed this exact post version (`C18`).
    pub fn is_author_closed(&self) -> bool {
        self.author_closed == Some(self.version())
    }

    /// Live coordinators whose close is for this exact post version (`C6`, `C18`). `sidelined`
    /// is everyone who is not a live coordinator right now.
    pub fn coord_closers_live(&self, sidelined: &BTreeSet<PeerId>) -> BTreeSet<PeerId> {
        let version = self.version();
        self.coord_closers
            .iter()
            .filter(|(c, v)| **v == version && !sidelined.contains(c))
            .map(|(c, _)| *c)
            .collect()
    }

    /// Live coordinators' assignments that target this exact post version (`C6`, `C18`).
    fn assignments_live<'a, 'b>(
        &'a self,
        sidelined: &'b BTreeSet<PeerId>,
    ) -> impl Iterator<Item = (&'a PeerId, &'a PostAssignmentRecord)> + use<'a, 'b> {
        let version = self.version();
        self.assignments.iter().filter(move |(coord, a)| {
            (a.slot_inc, a.slot_seq) == version && !sidelined.contains(coord)
        })
    }

    /// Drop marks and assignments for versions older than this post's (`C18`, `P5`).
    pub fn prune_stale_marks(&mut self) {
        let version = self.version();
        self.responders.retain(|_, v| *v >= version);
        self.coord_closers.retain(|_, v| *v >= version);
        self.author_closed = self.author_closed.filter(|v| *v >= version);
        self.assignments
            .retain(|_, a| (a.slot_inc, a.slot_seq) >= version);
    }

    /// Winning live coordinator assignment (`0x0A AssignPost`), ordered by `(lamport, state.rank(), coord)`.
    pub fn winning_assignment_live(
        &self,
        sidelined: &BTreeSet<PeerId>,
    ) -> Option<&PostAssignmentRecord> {
        self.assignments_live(sidelined)
            .max_by(|(c1, a1), (c2, a2)| {
                a1.lamport
                    .cmp(&a2.lamport)
                    .then_with(|| a1.state.rank().cmp(&a2.state.rank()))
                    .then_with(|| c1.cmp(c2))
            })
            .map(|(_, a)| a)
    }

    /// True if `author` confirmed the post at open and is a live coordinator, or the winning
    /// live coordinator assignment confirms it (`C6`). `confirmed` holds what the author signed;
    /// it counts only while the author is a coordinator.
    pub fn is_confirmed_live(&self, author: &PeerId, sidelined: &BTreeSet<PeerId>) -> bool {
        (self.confirmed && !sidelined.contains(author))
            || self
                .winning_assignment_live(sidelined)
                .is_some_and(|a| a.confirmed)
    }

    /// Self-excluding next Lamport counter for a coordinator `AssignPost` (`0x0A`) on this post:
    /// one above the highest counter held by any OTHER unblocked coordinator (`F-06`, `C6`, `P1`).
    ///
    /// Excluding `author` is order-independent because `author`'s new `(inc, seq + 1)` transaction
    /// overwrites `self.assignments[&author]`, preventing contagious `u32::MAX` self-pinning after
    /// `BlockPeer(rogue)`.
    pub fn next_assign_lamport_for(
        &self,
        author: PeerId,
        sidelined: &BTreeSet<PeerId>,
    ) -> Result<u32, WireError> {
        self.assignments_live(sidelined)
            .filter(|(coord, _)| **coord != author)
            .map(|(_, a)| a.lamport)
            .max()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(WireError::InvalidBulletinLamport)
    }
}

/// Projected Mutual-Aid Board post view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostView {
    pub key: BoardKey,
    pub slot_inc: u32,
    pub slot_seq: u32,
    pub post_kind: PostKind,
    pub q_code: QCode,
    pub body: String,
    pub lifecycle: PostLifecycleView,
    pub trust: TrustBadge,
    pub clock: ClockBadge,
    pub unanswered_need_top: bool,
    #[serde(default)]
    pub urgency: Urgency,
    #[serde(default)]
    pub confirmed: bool,
    #[serde(default)]
    pub place: String,
    #[serde(default)]
    pub contact: String,
    #[serde(default)]
    pub geo: Option<GeoPoint>,
    #[serde(default)]
    pub task_state: TaskState,
    #[serde(default)]
    pub assigned_unit: String,
}

/// Per-signer versioned metadata for a `PinBlob` entry (`P1` + `P5` bounded top-K lattice).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct BlobPinEntry {
    pub inc: u32,
    pub seq: u64,
    pub size: u32,
    pub kind: u8,
    pub filename: String,
}

/// Committed pinned blob metadata + set of signing pinners (`C6`, `P5`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobPinRecord {
    pub size: u32,
    pub kind: u8,
    pub filename: String,
    pub pinners: BTreeSet<PeerId>,
    /// Per-pinner monotonic `(inc, seq, size, kind, filename)` entries enabling order-independent
    /// per-member `top_K` eviction (`P1` + `P5`). Empty only on pre-hardening snapshots.
    #[serde(default)]
    pub pinner_entries: std::collections::BTreeMap<PeerId, BlobPinEntry>,
}

impl BlobPinRecord {
    /// Deterministically recompute `pinners`, `size`, `kind`, and `filename` from `pinner_entries`.
    pub fn recompute_from_entries(&mut self) {
        if self.pinner_entries.is_empty() {
            return;
        }
        self.pinners = self.pinner_entries.keys().copied().collect();
        if let Some((_, best)) = self.pinner_entries.iter().max_by(|(p1, e1), (p2, e2)| {
            (e1.inc, e1.seq, e1.size, e1.kind, &e1.filename, *p1).cmp(&(
                e2.inc,
                e2.seq,
                e2.size,
                e2.kind,
                &e2.filename,
                *p2,
            ))
        }) {
            self.size = best.size;
            self.kind = best.kind;
            self.filename = best.filename.clone();
        }
    }
}

/// Committed per-coordinator bulletin register (`C8`, `ops_spine.qnt` `BulletinRecord`).
///
/// Each coordinator owns exactly one register, replaced only by a strictly newer `(inc, seq)`
/// from that same coordinator. Which coordinator's register is shown is decided at projection
/// time by the Lamport counter `lamport` (ties broken by `PeerId` byte order).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BulletinRecord {
    pub inc: u32,
    pub seq: u64,
    pub lamport: u32,
    /// Bulletin text; empty means the coordinator cleared the pinned bulletin.
    pub body: String,
    pub epoch_day: u32,
}

/// Projected pinned coordinator bulletin (`C8`): the newest unblocked, non-empty register.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BulletinView {
    pub author: PeerId,
    pub lamport: u32,
    pub body: String,
    pub clock: ClockBadge,
}

/// Projected pinned blob view (`TrustVerified` iff `active_pinners` is non-empty).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobPinView {
    pub blob_hash: BlobHash,
    pub size: u32,
    pub kind: u8,
    pub filename: String,
    pub active_pinners: BTreeSet<PeerId>,
    pub trust: TrustBadge,
}

/// Complete pure projection emitted by [`crate::engine::project_view`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectedView {
    pub roll_call_view: std::collections::BTreeMap<SubjectKey, CheckInView>,
    pub roll_call_sorted: Vec<CheckInView>,
    pub board_view: std::collections::BTreeMap<BoardKey, PostView>,
    pub board_sorted: Vec<PostView>,
    pub blob_view: std::collections::BTreeMap<BlobHash, BlobPinView>,
    pub blob_sorted: Vec<BlobPinView>,
    /// Single pinned coordinator bulletin, or `None` when none exists or the newest is a clear.
    pub bulletin: Option<BulletinView>,
    /// Field team check-ins (`0x0B TeamCheckIn`).
    #[serde(default)]
    pub teams_view: std::collections::BTreeMap<TeamKey, TeamView>,
    #[serde(default)]
    pub teams_sorted: Vec<TeamView>,
}

/// Domain-level atomic operation inside a transaction (full `PeerId`s).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum OpsAtom {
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
        slot: u8,
        slot_inc: u32,
        slot_seq: u32,
        post_kind: PostKind,
        q_code: QCode,
        body: String,
    },
    MarkAnswered {
        target_author: PeerId,
        slot: u8,
        slot_inc: u32,
        slot_seq: u32,
    },
    ClosePost {
        target_author: PeerId,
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
    /// Coordinator hides every row of one guest slot while its Hub is revoked (`0x07`, `C15`).
    /// There is no slot-wide Keep: only [`OpsAtom::SetGuestDisposition`] can lift quarantine.
    DismissQuarantined { hub: PeerId, slot: u16 },
    /// Coordinator-only pinned bulletin (`C8`). `lamport >= 1`; empty `body` clears the pin.
    SetBulletin { lamport: u32, body: String },
    /// Extended Need/Offer post (`0x09`) with urgency, confirmed flag, plain landmark, optional contact, and optional geo pin.
    OpenPostV2 {
        slot: u8,
        slot_inc: u32,
        slot_seq: u32,
        post_kind: PostKind,
        q_code: QCode,
        urgency: Urgency,
        confirmed: bool,
        geo: Option<GeoPoint>,
        place: String,
        body: String,
        contact: String,
    },
    /// Coordinator task assignment & confirmation (`0x0A`) on an existing board post.
    AssignPost {
        target_author: PeerId,
        slot: u8,
        slot_inc: u32,
        slot_seq: u32,
        lamport: u32,
        state: TaskState,
        confirmed: bool,
        unit: String,
    },
    /// Field team check-in (`0x0B`) with headcount, check-in interval, sector, and optional geo pin.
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
    /// Coordinator version-bound guest disposition (`0x0C SetGuestDisposition`, `24 B` atom),
    /// scoping `Keep` / `Dismiss` strictly to `(hub, slot, target_inc, target_seq)`.
    SetGuestDisposition {
        action: ClearQuarantineAction,
        hub: PeerId,
        slot: u16,
        target_inc: u32,
        target_seq: u64,
    },
}

/// Channel-level symmetric PQ-PSK wire authentication policy (`D14`).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ChannelAuthMode {
    /// Reject any unauthenticated bare `0x20`/`0x21`/`0x22`/`0x25` frame (only `0x23`/`0x24`
    /// stranger-hub discovery remains un-MAC'd). Default for `--init-fleet` town kits (`PQ-2`).
    StrictPqMac,
    /// Transmit `0x26` when a symmetric channel MAC key is available, while accepting both `0x26`
    /// and legacy bare frames during rolling upgrades of existing single-hub vaults.
    #[default]
    HybridOptional,
}

/// Alarm reasons emitted by the pure `lantern-ops` state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpsAlarmReason {
    DiskCommitFailed,
    EpochSpikeQuarantined,
    IncarnationAutoBumped,
    /// A principal was permanently revoked via a verified 32-byte PQ hash-preimage burn (`D14`).
    PeerRevokedPq,
}

/// Input events to the pure `lantern-ops` state machine (`step`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpsEvent {
    /// Update active Flock roster sets (`members`, `coordinators`, `hub_relays`).
    ConfigureRoster {
        members: BTreeSet<PeerId>,
        coordinators: BTreeSet<PeerId>,
        hub_relays: BTreeSet<PeerId>,
    },
    /// Register a public 32-byte PQ burn commitment for `peer` (write-once per `PeerId`, `D14`).
    /// The shell may raise this only for a Desk source or a commitment signed by `peer` itself (`C16`).
    RegisterPqBurnCommit { peer: PeerId, commit: [u8; 32] },
    /// Join an inbound `0x28 RosterVouchV1` into the grow-only lineage edge set (`D15`, `D16`).
    /// Verified in-core against the live effective coordinators; staged through
    /// `PersistOpsDelta` (`P4`). Never mutates the configured anchors.
    ReceiveRosterVouch { vouch: RosterVouchV1 },
    /// Bump local incarnation `+ 1` and reset `local_seq = 0` on backup restore (`C4`).
    RecoverIncarnation,
    /// Immediately latch `peer` into `blocked_latch`, surviving `DiskCommitFail` (`P6`, `C2`, `C6`).
    BlockPeer { peer: PeerId },
    /// Inbound 32-byte hash-preimage PQ revocation (`0x25 PqBurnRevocationV1`, `D14`).
    ReceivePqBurn { target: PeerId, preimage: [u8; 32] },
    /// Advance advisory coarse UTC-day floor (quarantining jumps `> max_epoch_step_days`, `C7`).
    AdvanceEpoch { observed_epoch: u32 },
    /// Explicitly confirm an epoch jump larger than `max_epoch_step_days` (`C7`).
    ConfirmEpochJump { confirmed_epoch: u32 },
    /// Publish a locally-signed transaction (must match `(local_inc, local_seq + 1)`, `P4`).
    LocalPublishTx { tx: SignedOpsTxV1 },
    /// Receive a batch of self-signed ops from live `ModeChannel 0xB`, repair sync, or `.bfferry` (`C3`).
    ReceiveOpsBatch {
        carrier: PeerId,
        carrier_sig_valid: bool,
        ops: Vec<SignedOpsTxV1>,
    },
    /// Receive a 32-byte salted anti-entropy digest from a peer (`P7`, `C4`).
    ReceiveSyncDigest { peer: PeerId, digest: SyncDigestV1 },
    /// Durable WAL commit succeeded (`P4`).
    DiskCommitOk,
    /// Durable WAL commit failed (`P4`, `P6`).
    DiskCommitFail,
}

/// Closed effect outputs emitted by the pure `lantern-ops` state machine (`step`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum OpsEffect {
    /// Shell MUST durably persist pending WAL snapshot before calling `DiskCommitOk` (`P4`).
    PersistOpsDelta,
    /// Broadcast a committed self-signed transaction over `ModeChannel` (`PayloadType::Ops = 0xB`).
    BroadcastOpsFrame(SignedOpsTxV1),
    /// Broadcast a verified 70-byte `0x25 PqBurnRevocationV1` frame after WAL commit (`D14`, `P4`).
    BroadcastPqBurn(PqBurnRevocationV1),
    /// Re-seal missing unblocked ops into fresh forward-secret envelopes for `to_peer` (`P7`).
    SendRepairBatch {
        to_peer: PeerId,
        missing_ops: Vec<SignedOpsTxV1>,
    },
    /// Emit an operational alarm to TUI / CLI / logs.
    EmitOpsAlarm(OpsAlarmReason),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(byte: u8) -> PeerId {
        PeerId::from_bytes([byte; 32])
    }

    #[test]
    fn checkin_record_liveness_and_quarantine_dispositions() {
        let hub = peer(0x10);
        let coord_live = peer(0x20);
        let coord_blocked = peer(0x30);

        let mut rec = CheckInRecord::empty_placeholder(hub);
        rec.ver_cleared_by.insert(coord_live, (1, 1));
        assert!(!rec.has_checkin(), "a waiting mark is not a check-in");
        let mut blocked = BTreeSet::new();
        assert!(
            !rec.is_cleared_live(&blocked),
            "a mark for an unseen version does not count yet"
        );
        rec.inc = 1;
        rec.seq = 1;
        assert!(rec.has_checkin());

        assert!(rec.is_cleared_live(&blocked));
        blocked.insert(coord_live);
        assert!(!rec.is_cleared_live(&blocked));

        rec.ver_cleared_by.insert(coord_blocked, (1, 1));
        blocked.insert(coord_blocked);
        assert!(!rec.is_cleared_live(&blocked));
        let coord_live2 = peer(0x21);
        rec.ver_cleared_by.insert(coord_live2, (1, 2));
        assert!(
            !rec.is_cleared_live(&blocked),
            "a mark for a newer version does not count on this one"
        );
        rec.ver_cleared_by.insert(coord_live2, (1, 1));
        assert!(rec.is_cleared_live(&blocked));

        // Slot-wide dismissal only applies when hub signer itself is blocked.
        rec.dismissed_by.insert(coord_live2);
        assert!(!rec.is_dismissed_live(&blocked, &blocked));
        blocked.insert(hub);
        assert!(rec.is_dismissed_live(&blocked, &blocked));

        rec.dismissed_by = BTreeSet::from([coord_blocked]);
        assert!(!rec.is_dismissed_live(&blocked, &blocked));
        rec.dismissed_by.insert(coord_live2);
        assert!(rec.is_dismissed_live(&blocked, &blocked));

        // Version-bound dismissal applies even when hub is unblocked, unless coordinator is blocked.
        blocked.remove(&hub);
        assert!(!rec.is_dismissed_live(&blocked, &blocked));
        rec.ver_dismissed_by.insert(coord_blocked, (1, 1));
        assert!(!rec.is_dismissed_live(&blocked, &blocked));
        rec.ver_dismissed_by.insert(coord_live2, (2, 1));
        assert!(!rec.is_dismissed_live(&blocked, &blocked));
        rec.ver_dismissed_by.insert(coord_live2, (1, 1));
        assert!(rec.is_dismissed_live(&blocked, &blocked));

        // A newer occupant drops marks for the older one and keeps those still waiting.
        rec.ver_cleared_by.insert(coord_live2, (1, 2));
        rec.seq = 2;
        rec.prune_stale_marks();
        assert_eq!(rec.ver_cleared_by, BTreeMap::from([(coord_live2, (1, 2))]));
        assert!(rec.ver_dismissed_by.is_empty());
        assert!(rec.is_cleared_live(&blocked));
    }

    #[test]
    fn urgency_task_state_and_geopoint_boundaries() {
        assert_eq!(Urgency::from_bits(0), Some(Urgency::Standard));
        assert_eq!(Urgency::from_bits(1), Some(Urgency::Urgent));
        assert_eq!(Urgency::from_bits(2), Some(Urgency::Emergency));
        assert_eq!(Urgency::from_bits(3), None);
        assert_eq!(Urgency::Standard.join_tie(Urgency::Urgent), Urgency::Urgent);
        assert_eq!(Urgency::Urgent.join_tie(Urgency::Standard), Urgency::Urgent);
        assert_eq!(
            Urgency::Emergency.join_tie(Urgency::Urgent),
            Urgency::Emergency
        );

        assert_eq!(TaskState::from_bits(0), Some(TaskState::Unassigned));
        assert_eq!(TaskState::from_bits(1), Some(TaskState::Assigned));
        assert_eq!(TaskState::from_bits(2), Some(TaskState::Matched));
        assert_eq!(TaskState::from_bits(3), Some(TaskState::Hold));
        assert_eq!(TaskState::from_bits(4), Some(TaskState::Done));
        assert_eq!(TaskState::from_bits(5), None);
        assert_eq!(TaskState::from_bits(7), None);
        assert!(TaskState::Unassigned.rank() < TaskState::Assigned.rank());
        assert!(TaskState::Assigned.rank() < TaskState::Matched.rank());
        assert!(TaskState::Matched.rank() < TaskState::Hold.rank());
        assert!(TaskState::Hold.rank() < TaskState::Done.rank());

        assert!(GeoPoint::new(-9_000_000, -18_000_000).is_some());
        assert!(GeoPoint::new(9_000_000, 18_000_000).is_some());
        assert!(GeoPoint::new(-9_000_001, 0).is_none());
        assert!(GeoPoint::new(9_000_001, 0).is_none());
        assert!(GeoPoint::new(0, -18_000_001).is_none());
        assert!(GeoPoint::new(0, 18_000_001).is_none());
    }
}
