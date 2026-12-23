//! Spine 6 (`docs/spec/transport_spine.qnt`) Quint ITF conformance driver for the stateful
//! transport perimeter (`H-04`).
//!
//! Replays the committed witness corpus `docs/spec/traces/transport/<wit_*>.itf.json` (one trace
//! per `wit_*`, harvested by `scripts/harvest-transport-traces.sh`) plus any extra traces in
//! `$BF_TRANSPORT_ITF_DIR` (CI replays fresh random seeds this way) step by step against the real
//! Rust code, asserting every observable the model predicts:
//! - (a) `lantern_ops::decode_wire_frame_with_auth` accept/reject (and the exact `WireError`),
//! - (b) `OpsHalfReassembler::new(MAX_SLOTS).push_half_authorized(.., is_live_principal)` result
//!   and `pending_len()`, then engine admission of completed txs,
//! - (c) `compute_sync_digest` bucket mismatches, the emitted `0x27` set,
//!   `compute_sub_bucket_repair_ops` repairs and their `encode_tx_for_mtu_pq` frame lengths,
//! - (d) `lantern::ops_hub::ingest_udp_datagram` replies (kind, order, exact byte length), issued
//!   cookies and `UdpPeerTable` membership.
//!
//! Real Ed25519-signed transactions are ground (by `seq`) until their `OpHash` lands in the exact
//! `(bucket, sub-bucket)` cell the model assigns, and the salt is chosen so each bucket's 16-bit
//! contributions are GF(2)-independent: digest equality is then exactly set equality.

#![forbid(unsafe_code)]
#![deny(clippy::wildcard_enum_match_arm)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use lantern::ops_hub::{
    HubConfig, HubServerState, OPS_TAG_UDP_COOKIE_V1, UdpPeerTable, ingest_udp_datagram,
};
use lantern::ops_runtime::OpsRuntime;
use lantern_crypto::{MaskKeypair, derive_key, derive_pq_channel_mac_key};
use lantern_meshcore::meshcore::MAX_RAW_PAYLOAD_LEN;
use lantern_ops::{
    ATOM_TAG_MEMBER_CHECKIN, ChannelAuthMode, FlockTag, HubBeaconV1, OPS_TAG_SIGNED_TX_V1,
    OPS_TAG_SYNC_DIGEST_V1, OpHash, OpsAtomWire, OpsConfig, OpsEffect, OpsEvent,
    OpsHalfReassembler, OpsState, OpsTxHalfV1, OpsWireFrame, PQ_AUTH_OVERHEAD_LEN, PeerId, QCode,
    RAW_HALF_HEADER_LEN, SYNC_DIGEST_V1_LEN, SYNC_SUB_DIGEST_V1_LEN, SignedOpsTxV1, SyncDigestV1,
    SyncSubDigestV1, WelfareStatus, WireError, bucket_contribution, bucket_index,
    compute_sub_bucket_repair_ops, compute_sync_digest, compute_sync_sub_digest,
    decode_wire_frame_with_auth, encode_tx_for_mtu, encode_tx_for_mtu_pq, open_pq_auth_frame,
    seal_pq_auth_frame, step, sub_bucket_index,
};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use serde_json::Value;

// ============================================================================
// Constants locked against `docs/spec/transport_spine.qnt`
// ============================================================================

const CHANNEL_ID: [u8; 16] = *b"pine-ridge-spin6";
const FERRY_SECRET: [u8; 32] = [0x6C; 32];
const EPOCH: u32 = 20_600;
const KEY_LABEL: &str = "pine-ridge-spine6-itf-kp";

/// `MAX_SLOTS` / `LORA_MTU` / `SMALL_TX_LEN` / `LARGE_TX_LEN` in the model.
const MAX_SLOTS: usize = 2;
const LORA_MTU: usize = 172;
const SMALL_NOTE_LEN: usize = 10;
const LARGE_NOTE_LEN: usize = 48;
const SMALL_TX_LEN: usize = 128;
const LARGE_TX_LEN: usize = 166;
/// Wrong `total_len` carried by a forged `half_1` (`ForgedH1 { alt_len: true }`).
const ALT_TX_LEN: u16 = 160;

/// `0x29` wire layout (`ops_hub.rs`: `UDP_COOKIE_MAGIC`, `UDP_COOKIE_MODE_*`); asserted against
/// every real challenge the Hub emits.
const UDP_COOKIE_MAGIC: &[u8; 7] = b"LNUDPCK";
const COOKIE_CHALLENGE: u8 = 0x01;
const COOKIE_RESPONSE: u8 = 0x02;
const COOKIE_MUTUAL: u8 = 0x03;
const COOKIE_LEN: usize = 25;
const MUTUAL_LEN: usize = 41;
const BEACON_LEN: usize = 117;
const BEACON_PETNAME: &str = "pine-ridge";
const CHALLENGE_TOKEN: [u8; 16] = [0x5A; 16];
const FORGED_TOKEN: [u8; 16] = [0xA5; 16];
const ORPHAN_TAG6: [u8; 6] = [0x0F; 6];

// ============================================================================
// Typed model vocabulary (parse, don't validate)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Name {
    Ana,
    Bo,
    Cy,
    Mal,
    Eve,
    Hub,
    Peer,
    PeerHub,
}

const ROSTER: [Name; 4] = [Name::Ana, Name::Bo, Name::Cy, Name::Mal];
const ALL_NAMES: [Name; 8] = [
    Name::Ana,
    Name::Bo,
    Name::Cy,
    Name::Mal,
    Name::Eve,
    Name::Hub,
    Name::Peer,
    Name::PeerHub,
];

impl Name {
    fn label(self) -> &'static str {
        match self {
            Name::Ana => "ana",
            Name::Bo => "bo",
            Name::Cy => "cy",
            Name::Mal => "mal",
            Name::Eve => "eve",
            Name::Hub => "pine-ridge-hub",
            Name::Peer => "pine-ridge-peer",
            Name::PeerHub => "pine-ridge-peer-hub",
        }
    }

    fn parse(s: &str) -> Self {
        match s {
            "ana" => Name::Ana,
            "bo" => Name::Bo,
            "cy" => Name::Cy,
            "mal" => Name::Mal,
            "eve" => Name::Eve,
            other => panic!("unknown Quint principal `{other}`"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum OpId {
    A0,
    A1,
    M0,
    B1,
}

const ALL_OPS: [OpId; 4] = [OpId::A0, OpId::A1, OpId::M0, OpId::B1];

#[derive(Clone, Copy, Debug)]
struct OpInfo {
    signer: Name,
    bucket: usize,
    sub: usize,
    note_len: usize,
    tx_len: usize,
}

impl OpId {
    fn parse(s: &str) -> Self {
        match s {
            "a0" => OpId::A0,
            "a1" => OpId::A1,
            "m0" => OpId::M0,
            "b1" => OpId::B1,
            other => panic!("unknown Quint op `{other}`"),
        }
    }

    /// `OP_TABLE` in the model.
    fn info(self) -> OpInfo {
        let (signer, bucket, sub, large) = match self {
            OpId::A0 => (Name::Ana, 0, 0, false),
            OpId::A1 => (Name::Cy, 0, 1, true),
            OpId::M0 => (Name::Mal, 0, 0, true),
            OpId::B1 => (Name::Bo, 1, 0, false),
        };
        let (note_len, tx_len) = if large {
            (LARGE_NOTE_LEN, LARGE_TX_LEN)
        } else {
            (SMALL_NOTE_LEN, SMALL_TX_LEN)
        };
        OpInfo {
            signer,
            bucket,
            sub,
            note_len,
            tx_len,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Tag {
    A1,
    M0,
    Px,
    Ox,
    Sx,
}

impl Tag {
    fn parse(s: &str) -> Self {
        match s {
            "a1" => Tag::A1,
            "m0" => Tag::M0,
            "px" => Tag::Px,
            "ox" => Tag::Ox,
            "sx" => Tag::Sx,
            other => panic!("unknown Quint half tag `{other}`"),
        }
    }

    /// The op a completed reassembly yields (`HrComplete(t)` with `t` in `{a1, m0}`).
    fn op(self) -> OpId {
        match self {
            Tag::A1 => OpId::A1,
            Tag::M0 => OpId::M0,
            Tag::Px | Tag::Ox | Tag::Sx => panic!("half tag {self:?} never completes a tx"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Replica {
    Hub,
    Peer,
}

impl Replica {
    fn parse(s: &str) -> Self {
        match s {
            "hub" => Replica::Hub,
            "peer" => Replica::Peer,
            other => panic!("unknown Quint replica `{other}`"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wrap {
    Bare,
    MacGood,
    MacBad,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HalfMsg {
    RealH0(Tag),
    RealH1(Tag),
    ForgedH1 { tag: Tag, alt_len: bool },
    StrangerH0,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HalfResult {
    GateDropped,
    HeaderInvalid,
    Pending,
    Complete(Tag),
    HashMismatch,
    DecodeError,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Token {
    Issued { src: u8, slot: u8 },
    Forged,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UdpMsg {
    Digest,
    Challenge,
    Beacon,
    Resp(Token),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reply {
    Challenge,
    Digest,
    Response,
    Mutual,
}

impl Reply {
    /// `reply_len` in the model: every Hub reply is `0x26`-wrapped.
    fn wire_len(self) -> usize {
        PQ_AUTH_OVERHEAD_LEN
            + match self {
                Reply::Challenge | Reply::Response => COOKIE_LEN,
                Reply::Digest => SYNC_DIGEST_V1_LEN,
                Reply::Mutual => MUTUAL_LEN,
            }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Event {
    Init,
    Half {
        half: HalfMsg,
        wrap: Wrap,
    },
    Sync {
        src: Replica,
        dst: Replica,
        wrap: Wrap,
    },
    Author {
        replica: Replica,
        op: OpId,
    },
    Block {
        replica: Replica,
        peer: Name,
    },
    Udp {
        src: u8,
        msg: UdpMsg,
        wrap: Wrap,
    },
    Tick,
}

impl Event {
    fn kind(&self) -> &'static str {
        match self {
            Event::Init => "init",
            Event::Half { .. } => "half",
            Event::Sync { .. } => "sync",
            Event::Author { .. } => "author",
            Event::Block { .. } => "block",
            Event::Udp { .. } => "udp",
            Event::Tick => "tick",
        }
    }
}

/// The model state after one event, projected onto what the Rust side can observe.
struct PostState {
    mode: ChannelAuthMode,
    ops: BTreeMap<Replica, BTreeSet<OpId>>,
    blocked: BTreeMap<Replica, BTreeSet<Name>>,
    slot_count: usize,
    udp_table: BTreeSet<u8>,
    udp_slot: u8,
    issued: BTreeSet<(u8, u8)>,
    last_half: Option<HalfResult>,
    last_sync: Option<SyncObs>,
    last_udp: Option<UdpObs>,
}

struct SyncObs {
    gate_ok: bool,
    subdigests: BTreeSet<usize>,
    repair: BTreeSet<OpId>,
    frames: BTreeMap<OpId, Vec<usize>>,
}

struct UdpObs {
    inserted: bool,
    decoded: bool,
    replies: Vec<Reply>,
}

impl PostState {
    fn live(&self, r: Replica) -> BTreeSet<OpId> {
        let blocked = &self.blocked[&r];
        self.ops[&r]
            .iter()
            .copied()
            .filter(|o| !blocked.contains(&o.info().signer))
            .collect()
    }
}

// ============================================================================
// Minimal Quint ITF JSON readers
// ============================================================================

fn field<'a>(v: &'a Value, name: &str) -> &'a Value {
    v.get(name)
        .unwrap_or_else(|| panic!("ITF value lacks field `{name}`: {v}"))
}

fn big(v: &Value) -> i64 {
    if let Some(s) = v.get("#bigint").and_then(Value::as_str) {
        s.parse::<i64>().expect("valid #bigint")
    } else {
        v.as_i64()
            .unwrap_or_else(|| panic!("expected ITF integer, got {v}"))
    }
}

fn int_u8(v: &Value) -> u8 {
    u8::try_from(big(v)).unwrap_or_else(|_| panic!("ITF integer out of u8 range: {v}"))
}

fn int_usize(v: &Value) -> usize {
    usize::try_from(big(v)).unwrap_or_else(|_| panic!("ITF integer out of usize range: {v}"))
}

fn boolean(v: &Value) -> bool {
    v.as_bool()
        .unwrap_or_else(|| panic!("expected ITF bool, got {v}"))
}

fn string(v: &Value) -> &str {
    v.as_str()
        .unwrap_or_else(|| panic!("expected ITF string, got {v}"))
}

/// Quint sum-type value: `{"tag": "...", "value": ...}`.
fn sum(v: &Value) -> (&str, &Value) {
    (string(field(v, "tag")), field(v, "value"))
}

fn set_items(v: &Value) -> &[Value] {
    v.get("#set")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("expected ITF #set, got {v}"))
}

fn list_items(v: &Value) -> &[Value] {
    v.as_array()
        .unwrap_or_else(|| panic!("expected ITF list, got {v}"))
}

fn map_items(v: &Value) -> Vec<(&Value, &Value)> {
    v.get("#map")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("expected ITF #map, got {v}"))
        .iter()
        .map(|pair| {
            let kv = pair.as_array().expect("#map entry is a 2-element array");
            assert_eq!(kv.len(), 2, "malformed #map entry {pair}");
            (&kv[0], &kv[1])
        })
        .collect()
}

fn parse_mode(v: &Value) -> ChannelAuthMode {
    match sum(v).0 {
        "Strict" => ChannelAuthMode::StrictPqMac,
        "Hybrid" => ChannelAuthMode::HybridOptional,
        other => panic!("unknown Quint Mode `{other}`"),
    }
}

fn parse_wrap(v: &Value) -> Wrap {
    match sum(v).0 {
        "Bare" => Wrap::Bare,
        "MacGood" => Wrap::MacGood,
        "MacBad" => Wrap::MacBad,
        other => panic!("unknown Quint Wrap `{other}`"),
    }
}

fn parse_half_msg(v: &Value) -> HalfMsg {
    let (tag, val) = sum(v);
    match tag {
        "RealH0" => HalfMsg::RealH0(Tag::parse(string(val))),
        "RealH1" => HalfMsg::RealH1(Tag::parse(string(val))),
        "ForgedH1" => HalfMsg::ForgedH1 {
            tag: Tag::parse(string(field(val, "tag"))),
            alt_len: boolean(field(val, "alt_len")),
        },
        "StrangerH0" => HalfMsg::StrangerH0,
        other => panic!("unknown Quint HalfMsg `{other}`"),
    }
}

fn parse_half_result(v: &Value) -> HalfResult {
    let (tag, val) = sum(v);
    match tag {
        "HrGateDropped" => HalfResult::GateDropped,
        "HrHeaderInvalid" => HalfResult::HeaderInvalid,
        "HrPending" => HalfResult::Pending,
        "HrComplete" => HalfResult::Complete(Tag::parse(string(val))),
        "HrHashMismatch" => HalfResult::HashMismatch,
        "HrDecodeError" => HalfResult::DecodeError,
        other => panic!("unknown Quint HalfResult `{other}`"),
    }
}

fn parse_udp_msg(v: &Value) -> UdpMsg {
    let (tag, val) = sum(v);
    match tag {
        "UDigest" => UdpMsg::Digest,
        "UChallenge" => UdpMsg::Challenge,
        "UBeacon" => UdpMsg::Beacon,
        "UResp" => {
            let (tok, tv) = sum(val);
            UdpMsg::Resp(match tok {
                "TokIssued" => Token::Issued {
                    src: int_u8(field(tv, "src")),
                    slot: int_u8(field(tv, "slot")),
                },
                "TokForged" => Token::Forged,
                other => panic!("unknown Quint Token `{other}`"),
            })
        }
        other => panic!("unknown Quint UdpMsg `{other}`"),
    }
}

fn parse_reply(v: &Value) -> Reply {
    match sum(v).0 {
        "RChallenge" => Reply::Challenge,
        "RDigest" => Reply::Digest,
        "RResponse" => Reply::Response,
        "RMutual" => Reply::Mutual,
        other => panic!("unknown Quint Reply `{other}`"),
    }
}

fn parse_event(v: &Value) -> Event {
    let (tag, p) = sum(v);
    match tag {
        "EvInit" => Event::Init,
        "EvHalf" => Event::Half {
            half: parse_half_msg(field(p, "half")),
            wrap: parse_wrap(field(p, "wrap")),
        },
        "EvSync" => Event::Sync {
            src: Replica::parse(string(field(p, "src"))),
            dst: Replica::parse(string(field(p, "dst"))),
            wrap: parse_wrap(field(p, "wrap")),
        },
        "EvAuthor" => Event::Author {
            replica: Replica::parse(string(field(p, "replica"))),
            op: OpId::parse(string(field(p, "op"))),
        },
        "EvBlock" => Event::Block {
            replica: Replica::parse(string(field(p, "replica"))),
            peer: Name::parse(string(field(p, "peer"))),
        },
        "EvUdp" => Event::Udp {
            src: int_u8(field(p, "src")),
            msg: parse_udp_msg(field(p, "msg")),
            wrap: parse_wrap(field(p, "wrap")),
        },
        "EvTick" => Event::Tick,
        other => panic!("unknown Quint Event `{other}`"),
    }
}

fn parse_post(st: &Value) -> PostState {
    let ops = map_items(field(st, "ops"))
        .into_iter()
        .map(|(r, set)| {
            let ids = set_items(set)
                .iter()
                .map(|o| OpId::parse(string(o)))
                .collect();
            (Replica::parse(string(r)), ids)
        })
        .collect();
    let blocked = map_items(field(st, "blocked"))
        .into_iter()
        .map(|(r, set)| {
            let names = set_items(set)
                .iter()
                .map(|n| Name::parse(string(n)))
                .collect();
            (Replica::parse(string(r)), names)
        })
        .collect();
    let slot_count = map_items(field(field(st, "reasm"), "slots")).len();
    let issued = set_items(field(st, "issued"))
        .iter()
        .map(|i| (int_u8(field(i, "src")), int_u8(field(i, "slot"))))
        .collect();
    let last_half = match sum(field(st, "last_half")) {
        ("NoHalf", _) => None,
        ("HalfSeen", o) => Some(parse_half_result(field(o, "res"))),
        (other, _) => panic!("unknown Quint LastHalf `{other}`"),
    };
    let last_sync = match sum(field(st, "last_sync")) {
        ("NoSync", _) => None,
        ("SyncSeen", o) => Some(SyncObs {
            gate_ok: boolean(field(o, "gate_ok")),
            subdigests: set_items(field(o, "subdigests"))
                .iter()
                .map(int_usize)
                .collect(),
            repair: set_items(field(o, "repair"))
                .iter()
                .map(|x| OpId::parse(string(x)))
                .collect(),
            frames: map_items(field(o, "frames"))
                .into_iter()
                .map(|(k, lens)| {
                    let lens = list_items(lens).iter().map(int_usize).collect();
                    (OpId::parse(string(k)), lens)
                })
                .collect(),
        }),
        (other, _) => panic!("unknown Quint LastSync `{other}`"),
    };
    let last_udp = match sum(field(st, "last_udp")) {
        ("NoUdp", _) => None,
        ("UdpSeen", o) => Some(UdpObs {
            inserted: boolean(field(o, "inserted")),
            decoded: boolean(field(o, "decoded")),
            replies: list_items(field(o, "replies"))
                .iter()
                .map(parse_reply)
                .collect(),
        }),
        (other, _) => panic!("unknown Quint LastUdp `{other}`"),
    };
    PostState {
        mode: parse_mode(field(st, "mode")),
        ops,
        blocked,
        slot_count,
        udp_table: set_items(field(st, "udp_table"))
            .iter()
            .map(int_u8)
            .collect(),
        udp_slot: int_u8(field(st, "udp_slot")),
        issued,
        last_half,
        last_sync,
        last_udp,
    }
}

// ============================================================================
// Deterministic key bank and ground transaction universe
// ============================================================================

fn keypair(name: Name) -> MaskKeypair {
    MaskKeypair::from_seed(derive_key(KEY_LABEL, &[name.label().as_bytes()]))
}

struct KeyBank {
    peers: BTreeMap<Name, PeerId>,
    names: BTreeMap<PeerId, Name>,
}

impl KeyBank {
    fn build() -> Self {
        let mut peers = BTreeMap::new();
        let mut names = BTreeMap::new();
        for n in ALL_NAMES {
            let pid = PeerId::from(keypair(n).public_key());
            peers.insert(n, pid);
            names.insert(pid, n);
        }
        assert_eq!(names.len(), ALL_NAMES.len(), "key bank collision");
        Self { peers, names }
    }

    fn peer(&self, n: Name) -> PeerId {
        self.peers[&n]
    }

    fn name_of(&self, p: &PeerId) -> Name {
        *self
            .names
            .get(p)
            .unwrap_or_else(|| panic!("PeerId {p:?} is not in the Spine 6 key bank"))
    }
}

fn member_checkin_tx(kp: &MaskKeypair, seq: u64, note_len: usize) -> SignedOpsTxV1 {
    SignedOpsTxV1::sign(
        kp,
        &CHANNEL_ID,
        1,
        seq,
        EPOCH,
        vec![OpsAtomWire::MemberCheckIn {
            status: WelfareStatus::Safe,
            q_code: QCode::NONE,
            note: format!("{:-<note_len$}", "pine-ridge"),
        }],
    )
    .expect("sign MemberCheckIn")
}

/// Grind `seq` until the tx's real `OpHash` lands in the model's `(bucket, sub)` cell.
fn grind_op(op: OpId) -> SignedOpsTxV1 {
    let info = op.info();
    let kp = keypair(info.signer);
    for seq in 1..=200_000u64 {
        let tx = member_checkin_tx(&kp, seq, info.note_len);
        let h = tx.op_hash().expect("op_hash");
        if bucket_index(&h) == info.bucket && sub_bucket_index(&h) == info.sub {
            assert_eq!(
                tx.encode().expect("encode").len(),
                info.tx_len,
                "{op:?} size"
            );
            return tx;
        }
    }
    panic!(
        "could not grind {op:?} into cell ({}, {})",
        info.bucket, info.sub
    );
}

/// A 166-byte tx whose `half_0` header passes `peek_half0_signer` and whose `OpHash` matches its
/// `op_tag6`, but whose note turns into invalid UTF-8 inside `half_1` (`F-10` poison).
fn poison_raw(signer: PeerId) -> Vec<u8> {
    let mut raw = vec![0x5Cu8; LARGE_TX_LEN];
    raw[0] = OPS_TAG_SIGNED_TX_V1;
    raw[1..33].copy_from_slice(signer.as_bytes());
    raw[33..37].copy_from_slice(&1u32.to_le_bytes());
    raw[37..45].copy_from_slice(&7u64.to_le_bytes());
    raw[45..49].copy_from_slice(&EPOCH.to_le_bytes());
    raw[49] = 1;
    raw[50] = ATOM_TAG_MEMBER_CHECKIN;
    raw[51] = WelfareStatus::Safe.to_byte();
    raw[52] = QCode::NONE.to_byte();
    raw[53] = u8::try_from(LARGE_NOTE_LEN).expect("note len fits u8");
    let mid = LARGE_TX_LEN.div_ceil(2);
    for (i, b) in raw[54..54 + LARGE_NOTE_LEN].iter_mut().enumerate() {
        *b = if 54 + i < mid { b'p' } else { 0xFF };
    }
    raw
}

fn split_halves(raw: &[u8]) -> (Vec<u8>, Vec<u8>, [u8; 6]) {
    let mut tag6 = [0u8; 6];
    tag6.copy_from_slice(&OpHash::compute(raw).0[..6]);
    let total = u16::try_from(raw.len()).expect("tx fits u16");
    let mid = raw.len().div_ceil(2);
    let enc = |idx: u8, data: &[u8]| {
        OpsTxHalfV1 {
            half_idx: idx,
            op_tag6: tag6,
            total_len: total,
            data: data.to_vec(),
        }
        .encode()
        .expect("encode half")
    };
    (enc(0, &raw[..mid]), enc(1, &raw[mid..]), tag6)
}

struct Universe {
    txs: BTreeMap<OpId, SignedOpsTxV1>,
    by_hash: BTreeMap<OpHash, OpId>,
    salt: u32,
    real_h0: BTreeMap<Tag, Vec<u8>>,
    real_h1: BTreeMap<Tag, Vec<u8>>,
    tag6: BTreeMap<Tag, [u8; 6]>,
    stranger_h0: Vec<u8>,
}

impl Universe {
    fn build(bank: &KeyBank) -> Self {
        let mut txs = BTreeMap::new();
        let mut by_hash = BTreeMap::new();
        for op in ALL_OPS {
            let tx = grind_op(op);
            by_hash.insert(tx.op_hash().expect("op_hash"), op);
            txs.insert(op, tx);
        }
        let salt = (1..=10_000u32)
            .find(|&s| Self::salt_is_exact(&by_hash, s))
            .expect("no salt with GF(2)-independent bucket contributions");

        let mut real_h0 = BTreeMap::new();
        let mut real_h1 = BTreeMap::new();
        let mut tag6 = BTreeMap::new();
        for (tag, op) in [(Tag::A1, OpId::A1), (Tag::M0, OpId::M0)] {
            let raw = txs[&op].encode().expect("encode");
            let frames = encode_tx_for_mtu(&txs[&op], LORA_MTU - PQ_AUTH_OVERHEAD_LEN)
                .expect("split large tx");
            assert_eq!(frames.len(), 2, "{op:?} must need two 0x22 halves");
            let (h0, h1, t6) = split_halves(&raw);
            assert_eq!((&frames[0], &frames[1]), (&h0, &h1), "{op:?} split drift");
            real_h0.insert(tag, h0);
            real_h1.insert(tag, h1);
            tag6.insert(tag, t6);
        }

        let cy = bank.peer(Name::Cy);
        let poison = poison_raw(cy);
        assert_eq!(
            SignedOpsTxV1::decode(&poison),
            Err(WireError::InvalidUtf8),
            "poison tx must fail decode only at UTF-8"
        );
        let (p0, p1, pt) = split_halves(&poison);
        assert_eq!(
            OpsTxHalfV1::decode(&p0)
                .expect("poison half_0")
                .peek_half0_signer(),
            Some(cy),
            "poison half_0 header must pass peek_half0_signer"
        );
        real_h0.insert(Tag::Px, p0);
        real_h1.insert(Tag::Px, p1);
        tag6.insert(Tag::Px, pt);

        let eve_tx = member_checkin_tx(&keypair(Name::Eve), 1, LARGE_NOTE_LEN);
        let (stranger_h0, _, st6) = split_halves(&eve_tx.encode().expect("encode"));
        assert_eq!(
            OpsTxHalfV1::decode(&stranger_h0)
                .expect("stranger half_0")
                .peek_half0_signer(),
            Some(bank.peer(Name::Eve))
        );
        tag6.insert(Tag::Sx, st6);
        tag6.insert(Tag::Ox, ORPHAN_TAG6);
        let distinct: BTreeSet<[u8; 6]> = tag6.values().copied().collect();
        assert_eq!(distinct.len(), tag6.len(), "half tags must be distinct");

        let u = Self {
            txs,
            by_hash,
            salt,
            real_h0,
            real_h1,
            tag6,
            stranger_h0,
        };
        // A garbage `half_1` must really fail the 48-bit tag check against each genuine `half_0`.
        for tag in [Tag::A1, Tag::M0, Tag::Px] {
            let h0 = OpsTxHalfV1::decode(&u.real_h0[&tag]).expect("half_0");
            let h1 = OpsTxHalfV1::decode(&u.forged_h1(tag, false)).expect("forged half_1");
            let mut full = h0.data.clone();
            full.extend_from_slice(&h1.data);
            assert_ne!(
                OpHash::compute(&full).0[..6],
                u.tag6[&tag],
                "forged {tag:?} collides"
            );
        }
        u
    }

    /// Every bucket's salted 16-bit contributions are GF(2)-independent, so `XOR(A) == XOR(B)`
    /// iff `A == B` for any two subsets of the ops in that bucket (or in any of its cells).
    fn salt_is_exact(by_hash: &BTreeMap<OpHash, OpId>, salt: u32) -> bool {
        (0..8usize).all(|b| {
            let contribs: Vec<u16> = by_hash
                .keys()
                .filter(|h| bucket_index(h) == b)
                .map(|h| bucket_contribution(salt, h))
                .collect();
            (1u32..(1u32 << contribs.len())).all(|mask| {
                contribs
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| mask & (1 << i) != 0)
                    .fold(0u16, |acc, (_, c)| acc ^ c)
                    != 0
            })
        })
    }

    fn op_of_tx(&self, tx: &SignedOpsTxV1) -> OpId {
        let h = tx.op_hash().expect("op_hash");
        *self
            .by_hash
            .get(&h)
            .unwrap_or_else(|| panic!("tx {h:?} is not in the Spine 6 universe"))
    }

    fn op_of_hash(&self, h: &OpHash) -> OpId {
        *self
            .by_hash
            .get(h)
            .unwrap_or_else(|| panic!("op_log hash {h:?} is not in the Spine 6 universe"))
    }

    fn forged_h1(&self, tag: Tag, alt_len: bool) -> Vec<u8> {
        let total = if alt_len {
            ALT_TX_LEN
        } else {
            u16::try_from(LARGE_TX_LEN).expect("fits u16")
        };
        let len = OpsTxHalfV1::expected_half_len(usize::from(total), 1);
        OpsTxHalfV1 {
            half_idx: 1,
            op_tag6: self.tag6[&tag],
            total_len: total,
            data: vec![0xAA; len],
        }
        .encode()
        .expect("encode forged half_1")
    }

    fn half_bytes(&self, h: HalfMsg) -> Vec<u8> {
        let real = |m: &BTreeMap<Tag, Vec<u8>>, t: Tag| {
            m.get(&t)
                .unwrap_or_else(|| panic!("no genuine half for tag {t:?}"))
                .clone()
        };
        match h {
            HalfMsg::RealH0(t) => real(&self.real_h0, t),
            HalfMsg::RealH1(t) => real(&self.real_h1, t),
            HalfMsg::ForgedH1 { tag, alt_len } => self.forged_h1(tag, alt_len),
            HalfMsg::StrangerH0 => self.stranger_h0.clone(),
        }
    }
}

// ============================================================================
// Rust world driven by the trace
// ============================================================================

fn wrap_frame(mac: &[u8; 32], inner: &[u8], wrap: Wrap) -> Vec<u8> {
    match wrap {
        Wrap::Bare => inner.to_vec(),
        Wrap::MacGood => seal_pq_auth_frame(mac, inner).expect("seal 0x26"),
        Wrap::MacBad => {
            let mut f = seal_pq_auth_frame(mac, inner).expect("seal 0x26");
            let last = f.len() - 1;
            f[last] ^= 0x01;
            f
        }
    }
}

fn expected_gate_error(wrap: Wrap) -> WireError {
    match wrap {
        Wrap::Bare => WireError::PqChannelAuthRequired,
        Wrap::MacBad => WireError::PqChannelAuthFailed,
        Wrap::MacGood => panic!("a valid 0x26 MAC is never rejected by the perimeter gate"),
    }
}

fn frame_name(f: &OpsWireFrame) -> &'static str {
    match f {
        OpsWireFrame::SyncDigest(_) => "SyncDigest",
        OpsWireFrame::SignedTx(_) => "SignedTx",
        OpsWireFrame::TxHalf(_) => "TxHalf",
        OpsWireFrame::HubBeacon(_) => "HubBeacon",
        OpsWireFrame::HubLinkGrant(_) => "HubLinkGrant",
        OpsWireFrame::PqBurn(_) => "PqBurn",
        OpsWireFrame::SyncSubDigest(_) => "SyncSubDigest",
        OpsWireFrame::RosterVouch(_) => "RosterVouch",
    }
}

fn expect_half(f: OpsWireFrame) -> OpsTxHalfV1 {
    match f {
        OpsWireFrame::TxHalf(h) => h,
        other @ (OpsWireFrame::SyncDigest(_)
        | OpsWireFrame::SignedTx(_)
        | OpsWireFrame::HubBeacon(_)
        | OpsWireFrame::HubLinkGrant(_)
        | OpsWireFrame::PqBurn(_)
        | OpsWireFrame::SyncSubDigest(_)
        | OpsWireFrame::RosterVouch(_)) => panic!("expected TxHalf, got {}", frame_name(&other)),
    }
}

fn expect_digest(f: OpsWireFrame) -> SyncDigestV1 {
    match f {
        OpsWireFrame::SyncDigest(d) => d,
        other @ (OpsWireFrame::SignedTx(_)
        | OpsWireFrame::TxHalf(_)
        | OpsWireFrame::HubBeacon(_)
        | OpsWireFrame::HubLinkGrant(_)
        | OpsWireFrame::PqBurn(_)
        | OpsWireFrame::SyncSubDigest(_)
        | OpsWireFrame::RosterVouch(_)) => {
            panic!("expected SyncDigest, got {}", frame_name(&other))
        }
    }
}

fn expect_sub_digest(f: OpsWireFrame) -> SyncSubDigestV1 {
    match f {
        OpsWireFrame::SyncSubDigest(sd) => sd,
        other @ (OpsWireFrame::SyncDigest(_)
        | OpsWireFrame::SignedTx(_)
        | OpsWireFrame::TxHalf(_)
        | OpsWireFrame::HubBeacon(_)
        | OpsWireFrame::HubLinkGrant(_)
        | OpsWireFrame::PqBurn(_)
        | OpsWireFrame::RosterVouch(_)) => {
            panic!("expected SyncSubDigest, got {}", frame_name(&other))
        }
    }
}

/// What `push_half_authorized` returned, comparable against the model's `HalfResult`.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Pending,
    Complete(OpId),
    Failed(WireError),
}

fn cookie_raw(mode: u8, token: &[u8; 16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(COOKIE_LEN);
    out.push(OPS_TAG_UDP_COOKIE_V1);
    out.extend_from_slice(UDP_COOKIE_MAGIC);
    out.push(mode);
    out.extend_from_slice(token);
    out
}

fn udp_addr(src: u8) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, src)), 4970)
}

fn commit_if_staged(next: OpsState, effs: &[OpsEffect]) -> OpsState {
    if next.staged.is_none() {
        return next;
    }
    assert!(
        effs.contains(&OpsEffect::PersistOpsDelta),
        "staged delta without PersistOpsDelta (P4)"
    );
    let (committed, _) = step(&next, OpsEvent::DiskCommitOk);
    assert!(
        committed.staged.is_none(),
        "DiskCommitOk left a staged delta"
    );
    committed
}

#[derive(Default)]
struct Stats {
    counts: BTreeMap<&'static str, usize>,
}

impl Stats {
    fn bump(&mut self, k: &'static str) {
        *self.counts.entry(k).or_insert(0) += 1;
    }

    fn count(&self, k: &str) -> usize {
        self.counts.get(k).copied().unwrap_or(0)
    }

    fn merge(&mut self, other: &Stats) {
        for (k, v) in &other.counts {
            *self.counts.entry(k).or_insert(0) += v;
        }
    }
}

struct World {
    bank: KeyBank,
    universe: Universe,
    mode: ChannelAuthMode,
    mac: [u8; 32],
    hub: OpsState,
    peer: OpsState,
    reasm: OpsHalfReassembler,
    udp_hub: HubServerState,
    udp_table: UdpPeerTable,
    udp_base: Instant,
    tokens: BTreeMap<(u8, u8), [u8; 16]>,
    ctx: String,
}

impl World {
    fn new(mode: ChannelAuthMode, ctx: &str) -> Self {
        let bank = KeyBank::build();
        let universe = Universe::build(&bank);
        let mac = derive_pq_channel_mac_key(&CHANNEL_ID, &FERRY_SECRET);
        let roster: BTreeSet<PeerId> = ROSTER.iter().map(|n| bank.peer(*n)).collect();
        let make_replica = |self_name: Name| {
            let mut cfg = OpsConfig::production(
                bank.peer(self_name),
                CHANNEL_ID,
                roster.clone(),
                BTreeSet::new(),
                BTreeSet::new(),
            );
            cfg.channel_auth_mode = mode;
            OpsState::new(cfg, EPOCH)
        };
        let hub = make_replica(Name::Hub);
        let peer = make_replica(Name::Peer);

        // (d) runs on a real `HubServerState` whose committed store stays empty; the peer Hub key
        // is a live roster Hub so its beacons are accepted (GAP-2).
        let peer_hub = bank.peer(Name::PeerHub);
        let mut udp_members = roster.clone();
        udp_members.insert(peer_hub);
        let mut udp_cfg = OpsConfig::production(
            bank.peer(Name::Hub),
            CHANNEL_ID,
            udp_members,
            BTreeSet::new(),
            BTreeSet::from([peer_hub]),
        );
        udp_cfg.channel_auth_mode = mode;
        let rt = OpsRuntime::from_parts(
            hex::encode(CHANNEL_ID),
            "pine-ridge".to_string(),
            keypair(Name::Hub),
            OpsState::new(udp_cfg, EPOCH),
        );
        let mut rng = ChaCha20Rng::seed_from_u64(0x5EED_0006_0029);
        let hub_cfg = HubConfig::new("127.0.0.1:0".to_string(), None, &mut rng);
        let mut udp_hub = HubServerState::new(rt, BTreeMap::new(), hub_cfg, EPOCH, None);
        udp_hub.set_ferry_secret(FERRY_SECRET);
        let udp_base = Instant::now();
        assert_eq!(udp_hub.runtime.state.config.channel_auth_mode, mode);
        assert_eq!(udp_hub.pq_channel_mac_key(), Some(mac));
        assert!(udp_hub.runtime.state.committed.op_log.is_empty());

        Self {
            bank,
            universe,
            mode,
            mac,
            hub,
            peer,
            reasm: OpsHalfReassembler::new(MAX_SLOTS),
            udp_hub,
            udp_table: UdpPeerTable::new(),
            udp_base,
            tokens: BTreeMap::new(),
            ctx: ctx.to_string(),
        }
    }

    fn udp_now(&self, slot: u8) -> Instant {
        self.udp_base + Duration::from_secs(60 * u64::from(slot) + 1)
    }

    fn replica(&self, r: Replica) -> &OpsState {
        match r {
            Replica::Hub => &self.hub,
            Replica::Peer => &self.peer,
        }
    }

    fn replica_mut(&mut self, r: Replica) -> &mut OpsState {
        match r {
            Replica::Hub => &mut self.hub,
            Replica::Peer => &mut self.peer,
        }
    }

    /// Engine admission (`ReceiveOpsBatch` -> `DiskCommitOk`), carried by the tx's own signer.
    fn ingest(&mut self, r: Replica, tx: &SignedOpsTxV1) {
        let state = self.replica_mut(r);
        let (next, effs) = step(
            state,
            OpsEvent::ReceiveOpsBatch {
                carrier: tx.signer,
                carrier_sig_valid: true,
                ops: vec![tx.clone()],
            },
        );
        *state = commit_if_staged(next, &effs);
    }

    fn live_ops(&self, r: Replica) -> BTreeSet<OpId> {
        let state = self.replica(r);
        let revoked = state.revoked_set();
        state
            .committed
            .op_log
            .iter()
            .filter(|(_, tx)| !revoked.contains(&tx.signer))
            .map(|(h, _)| self.universe.op_of_hash(h))
            .collect()
    }

    fn apply(&mut self, ev: &Event, post: &PostState, stats: &mut Stats) {
        stats.bump(ev.kind());
        match *ev {
            Event::Init => panic!("{}: EvInit may only label state 0", self.ctx),
            Event::Half { half, wrap } => self.apply_half(half, wrap, post, stats),
            Event::Sync { src, dst, wrap } => self.apply_sync(src, dst, wrap, post, stats),
            Event::Author { replica, op } => {
                let tx = self.universe.txs[&op].clone();
                self.ingest(replica, &tx);
            }
            Event::Block { replica, peer } => {
                let pid = self.bank.peer(peer);
                let state = self.replica_mut(replica);
                let (next, effs) = step(state, OpsEvent::BlockPeer { peer: pid });
                *state = commit_if_staged(next, &effs);
            }
            Event::Udp { src, msg, wrap } => self.apply_udp(src, msg, wrap, post, stats),
            Event::Tick => {}
        }
        self.check_projection(post);
    }

    fn apply_half(&mut self, half: HalfMsg, wrap: Wrap, post: &PostState, stats: &mut Stats) {
        let ctx = self.ctx.clone();
        let want = post
            .last_half
            .unwrap_or_else(|| panic!("{ctx}: EvHalf must record HalfSeen"));
        let frame = wrap_frame(&self.mac, &self.universe.half_bytes(half), wrap);
        match decode_wire_frame_with_auth(&frame, self.mode, Some(&self.mac)) {
            Err(e) => {
                assert_eq!(
                    want,
                    HalfResult::GateDropped,
                    "{ctx}: Rust gate dropped {half:?}"
                );
                assert_eq!(e, expected_gate_error(wrap), "{ctx}: wrong gate error");
                stats.bump("half_gate_dropped");
            }
            Ok((decoded, pq)) => {
                assert_eq!(pq, wrap == Wrap::MacGood, "{ctx}: pq_authenticated flag");
                let h = expect_half(decoded);
                let eff = self.hub.effective_roster();
                let got = match self
                    .reasm
                    .push_half_authorized(h, |p| eff.is_live_principal(p))
                {
                    Ok(None) => Outcome::Pending,
                    Ok(Some(tx)) => {
                        let op = self.universe.op_of_tx(&tx);
                        assert_eq!(tx, self.universe.txs[&op], "{ctx}: reassembled tx drift");
                        self.ingest(Replica::Hub, &tx);
                        Outcome::Complete(op)
                    }
                    Err(e) => Outcome::Failed(e),
                };
                let expected = match want {
                    HalfResult::GateDropped => {
                        panic!("{ctx}: model dropped {half:?} at the gate but Rust decoded it")
                    }
                    HalfResult::Pending => Outcome::Pending,
                    HalfResult::Complete(tag) => Outcome::Complete(tag.op()),
                    HalfResult::HeaderInvalid => Outcome::Failed(WireError::HalfHeaderInvalid),
                    HalfResult::HashMismatch => Outcome::Failed(WireError::HalfHashMismatch),
                    HalfResult::DecodeError => Outcome::Failed(WireError::InvalidUtf8),
                };
                assert_eq!(got, expected, "{ctx}: push_half_authorized({half:?})");
                stats.bump(match want {
                    HalfResult::GateDropped => "half_gate_dropped",
                    HalfResult::Pending => "half_pending",
                    HalfResult::Complete(_) => "half_complete",
                    HalfResult::HeaderInvalid => "half_header_invalid",
                    HalfResult::HashMismatch => "half_hash_mismatch",
                    HalfResult::DecodeError => "half_decode_error",
                });
            }
        }
    }

    fn apply_sync(
        &mut self,
        src: Replica,
        dst: Replica,
        wrap: Wrap,
        post: &PostState,
        stats: &mut Stats,
    ) {
        let ctx = self.ctx.clone();
        let obs = post
            .last_sync
            .as_ref()
            .unwrap_or_else(|| panic!("{ctx}: EvSync must record SyncSeen"));
        let digest = compute_sync_digest(self.replica(src), self.universe.salt).encode();
        let frame = wrap_frame(&self.mac, &digest, wrap);
        let decoded = match decode_wire_frame_with_auth(&frame, self.mode, Some(&self.mac)) {
            Err(e) => {
                assert!(
                    !obs.gate_ok,
                    "{ctx}: Rust dropped a digest the model accepted"
                );
                assert_eq!(e, expected_gate_error(wrap), "{ctx}: wrong gate error");
                assert!(obs.subdigests.is_empty() && obs.repair.is_empty());
                stats.bump("sync_gate_dropped");
                return;
            }
            Ok((f, _)) => expect_digest(f),
        };
        assert!(obs.gate_ok, "{ctx}: model dropped a digest Rust accepted");

        // Stage 1: `dst` compares against its own digest and drills into mismatched buckets.
        let dst_state = self.replica(dst);
        let local = compute_sync_digest(dst_state, decoded.salt_nonce);
        let mismatched: BTreeSet<usize> = (0..8usize)
            .filter(|&b| local.bucket_digests[b] != decoded.bucket_digests[b])
            .collect();
        assert_eq!(mismatched, obs.subdigests, "{ctx}: 0x27 drill-down buckets");

        // Stage 2: `src` answers each `0x27` with only the mismatched sub-bucket cells.
        let mut repair_txs = Vec::new();
        for &b in &mismatched {
            let bucket = u8::try_from(b).expect("bucket fits u8");
            let sub = compute_sync_sub_digest(dst_state, decoded.salt_nonce, bucket);
            let wrapped = seal_pq_auth_frame(&self.mac, &sub.encode()).expect("seal 0x27");
            assert_eq!(wrapped.len(), SYNC_SUB_DIGEST_V1_LEN + PQ_AUTH_OVERHEAD_LEN);
            assert!(
                wrapped.len() <= LORA_MTU,
                "{ctx}: 0x26(0x27) exceeds the LoRa MTU"
            );
            let (f, pq) = decode_wire_frame_with_auth(&wrapped, self.mode, Some(&self.mac))
                .unwrap_or_else(|e| panic!("{ctx}: honest 0x27 rejected: {e}"));
            assert!(pq, "{ctx}: honest 0x27 must be PQ-authenticated");
            let sd = expect_sub_digest(f);
            repair_txs.extend(compute_sub_bucket_repair_ops(self.replica(src), &sd));
        }
        let repair: BTreeSet<OpId> = repair_txs
            .iter()
            .map(|tx| self.universe.op_of_tx(tx))
            .collect();
        assert_eq!(repair.len(), repair_txs.len(), "{ctx}: duplicate repair tx");
        assert_eq!(repair, obs.repair, "{ctx}: 0x27 repair set");
        for tx in &repair_txs {
            let op = self.universe.op_of_tx(tx);
            let frames = encode_tx_for_mtu_pq(tx, LORA_MTU, Some(&self.mac)).expect("encode");
            let lens: Vec<usize> = frames.iter().map(Vec::len).collect();
            assert!(
                lens.iter().all(|&n| n <= LORA_MTU),
                "{ctx}: frame over MTU {lens:?}"
            );
            assert_eq!(
                Some(&lens),
                obs.frames.get(&op),
                "{ctx}: {op:?} frame lengths"
            );
            if lens.len() == 2 {
                stats.bump("sync_split_frames");
            }
        }
        if !mismatched.is_empty() {
            stats.bump("sync_sub_digest");
        }
        if !repair_txs.is_empty() {
            stats.bump("sync_repair");
        }
        for tx in &repair_txs {
            self.ingest(dst, tx);
        }
    }

    fn udp_payload(&self, msg: UdpMsg, wrap: Wrap) -> Vec<u8> {
        let inner = match msg {
            UdpMsg::Digest => {
                let d = compute_sync_digest(&self.udp_hub.runtime.state, 0x5150).encode();
                assert_eq!(d.len(), SYNC_DIGEST_V1_LEN);
                d.to_vec()
            }
            UdpMsg::Challenge => cookie_raw(COOKIE_CHALLENGE, &CHALLENGE_TOKEN),
            UdpMsg::Beacon => {
                let b = HubBeaconV1::sign(
                    &keypair(Name::PeerHub),
                    FlockTag::derive(&CHANNEL_ID),
                    false,
                    BEACON_PETNAME.to_string(),
                    7,
                )
                .expect("sign beacon")
                .encode()
                .expect("encode beacon");
                assert_eq!(b.len(), BEACON_LEN);
                b
            }
            UdpMsg::Resp(Token::Issued { src, slot }) => {
                let tok = self.tokens.get(&(src, slot)).unwrap_or_else(|| {
                    panic!("{}: model echoed a cookie Rust never issued", self.ctx)
                });
                cookie_raw(COOKIE_RESPONSE, tok)
            }
            UdpMsg::Resp(Token::Forged) => {
                assert!(!self.tokens.values().any(|t| *t == FORGED_TOKEN));
                cookie_raw(COOKIE_RESPONSE, &FORGED_TOKEN)
            }
        };
        wrap_frame(&self.mac, &inner, wrap)
    }

    /// Classify one Hub reply, returning the cookie it carries when it issues one.
    fn classify_reply(&self, bytes: &[u8]) -> (Reply, Option<[u8; 16]>) {
        let inner = open_pq_auth_frame(&self.mac, bytes)
            .unwrap_or_else(|e| panic!("{}: Hub reply not 0x26-wrapped: {e}", self.ctx));
        assert!(!inner.is_empty());
        let token_at = |off: usize| {
            let mut t = [0u8; 16];
            t.copy_from_slice(&inner[off..off + 16]);
            t
        };
        match inner[0] {
            OPS_TAG_SYNC_DIGEST_V1 => {
                assert_eq!(
                    inner.len(),
                    SYNC_DIGEST_V1_LEN,
                    "{}: digest length",
                    self.ctx
                );
                (Reply::Digest, None)
            }
            OPS_TAG_UDP_COOKIE_V1 => {
                assert_eq!(&inner[1..8], UDP_COOKIE_MAGIC, "{}: cookie magic", self.ctx);
                match inner[8] {
                    COOKIE_CHALLENGE => (Reply::Challenge, Some(token_at(9))),
                    COOKIE_RESPONSE => (Reply::Response, None),
                    COOKIE_MUTUAL => {
                        assert_eq!(token_at(9), CHALLENGE_TOKEN, "{}: echoed token", self.ctx);
                        (Reply::Mutual, Some(token_at(25)))
                    }
                    other => panic!("{}: unknown 0x29 cookie mode {other:#04x}", self.ctx),
                }
            }
            other => panic!("{}: unexpected UDP reply tag {other:#04x}", self.ctx),
        }
    }

    fn apply_udp(&mut self, src: u8, msg: UdpMsg, wrap: Wrap, post: &PostState, stats: &mut Stats) {
        let ctx = self.ctx.clone();
        let obs = post
            .last_udp
            .as_ref()
            .unwrap_or_else(|| panic!("{ctx}: EvUdp must record UdpSeen"));
        let slot = post.udp_slot;
        let now = self.udp_now(slot);
        let addr = udp_addr(src);
        let payload = self.udp_payload(msg, wrap);
        let known_before = self.udp_table.is_known(addr, now);
        let replies = ingest_udp_datagram(
            &mut self.udp_hub,
            &mut self.udp_table,
            addr,
            &payload,
            0x7700 + u32::from(slot),
            now,
        )
        .unwrap_or_else(|e| panic!("{ctx}: ingest_udp_datagram failed: {e}"));
        let known_after = self.udp_table.is_known(addr, now);

        let mut kinds = Vec::with_capacity(replies.len());
        let mut out_bytes = 0usize;
        for (dst, bytes) in &replies {
            assert_eq!(*dst, addr, "{ctx}: UDP reply sent to a third party");
            let (kind, token) = self.classify_reply(bytes);
            assert_eq!(bytes.len(), kind.wire_len(), "{ctx}: {kind:?} wire length");
            out_bytes += bytes.len();
            if let Some(t) = token {
                let prev = self.tokens.insert((src, slot), t);
                assert!(prev.is_none_or(|p| p == t), "{ctx}: cookie not stateless");
            }
            kinds.push(kind);
        }
        assert_eq!(kinds, obs.replies, "{ctx}: replies to {msg:?} ({wrap:?})");
        assert_eq!(
            obs.inserted,
            !known_before && known_after,
            "{ctx}: UdpPeerTable insertion for {msg:?}"
        );

        if kinds.contains(&Reply::Challenge) {
            stats.bump("udp_challenge_issued");
        }
        match msg {
            UdpMsg::Digest => {
                if known_before && obs.decoded {
                    stats.bump("udp_known_digest");
                }
            }
            UdpMsg::Resp(_) => {
                if obs.inserted {
                    stats.bump("udp_cookie_verified");
                } else if obs.decoded && replies.is_empty() {
                    stats.bump("udp_cookie_rejected");
                }
            }
            UdpMsg::Challenge => {
                if !known_before && out_bytes > payload.len() {
                    stats.bump("udp_challenge_reflected");
                }
            }
            UdpMsg::Beacon => {
                if obs.inserted {
                    stats.bump("udp_beacon_inserted");
                }
            }
        }
    }

    fn check_projection(&mut self, post: &PostState) {
        let ctx = self.ctx.clone();
        assert_eq!(post.mode, self.mode, "{ctx}: channel auth mode drift");
        for r in [Replica::Hub, Replica::Peer] {
            assert_eq!(self.live_ops(r), post.live(r), "{ctx}: {r:?} live op set");
            let blocked: BTreeSet<Name> = self
                .replica(r)
                .blocked_latch
                .iter()
                .map(|p| self.bank.name_of(p))
                .collect();
            assert_eq!(blocked, post.blocked[&r], "{ctx}: {r:?} blocked_latch");
        }
        assert_eq!(
            self.reasm.pending_len(),
            post.slot_count,
            "{ctx}: reassembler pending_len"
        );
        let now = self.udp_now(post.udp_slot);
        for src in [1u8, 2] {
            assert_eq!(
                self.udp_table.is_known(udp_addr(src), now),
                post.udp_table.contains(&src),
                "{ctx}: UdpPeerTable membership of source {src}"
            );
        }
        let issued: BTreeSet<(u8, u8)> = self.tokens.keys().copied().collect();
        assert_eq!(issued, post.issued, "{ctx}: issued cookies");
    }
}

// ============================================================================
// Trace replay
// ============================================================================

struct ReplayOut {
    states: usize,
    mode: ChannelAuthMode,
    stats: Stats,
}

fn transport_trace_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/spec/traces/transport")
}

fn replay_transport_itf_file(path: &Path) -> ReplayOut {
    let raw = std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    let json: Value = serde_json::from_str(&raw)
        .unwrap_or_else(|e| panic!("invalid ITF JSON {}: {e}", path.display()));
    let vars: Vec<&str> = list_items(field(&json, "vars"))
        .iter()
        .map(string)
        .collect();
    for var in ["st", "ev"] {
        assert!(vars.contains(&var), "{}: ITF lacks `{var}`", path.display());
    }
    let states = list_items(field(&json, "states"));
    assert!(!states.is_empty(), "{}: empty trace", path.display());

    let s0 = parse_post(field(&states[0], "st"));
    assert_eq!(parse_event(field(&states[0], "ev")), Event::Init);
    let mut world = World::new(s0.mode, &format!("{} @0", path.display()));
    world.check_projection(&s0);

    let mut stats = Stats::default();
    for (i, state) in states.iter().enumerate().skip(1) {
        let ev = parse_event(field(state, "ev"));
        let post = parse_post(field(state, "st"));
        world.ctx = format!("{} @{i} {ev:?}", path.display());
        world.apply(&ev, &post, &mut stats);
    }
    ReplayOut {
        states: states.len(),
        mode: s0.mode,
        stats,
    }
}

/// Every `wit_*` in `transport_spine.qnt`, with the Rust-observed transitions its replay must
/// exercise (`a|b`: either one), so a witness trace can never replay vacuously.
const WITNESS_TRACES: &[(&str, &[&str])] = &[
    ("wit_a_strict_drops_forger", &["half_gate_dropped"]),
    ("wit_b_ooo_reassembly", &["half_pending", "half_complete"]),
    (
        "wit_b_forged_then_clean",
        &["half_hash_mismatch", "half_complete"],
    ),
    ("wit_b_poison_evicted", &["half_decode_error"]),
    (
        "wit_b_blocked_signer_dropped",
        &["block", "half_header_invalid"],
    ),
    ("wit_b_bounded_eviction", &["half_pending"]),
    (
        "wit_c_two_stage_drilldown",
        &["sync_sub_digest", "sync_repair"],
    ),
    (
        "wit_c_blocked_signer_withheld",
        &["block", "sync_sub_digest"],
    ),
    ("wit_c_large_op_split", &["sync_split_frames"]),
    (
        "wit_d_cookie_handshake_then_sync",
        &[
            "udp_challenge_issued",
            "udp_cookie_verified",
            "udp_known_digest",
        ],
    ),
    ("wit_d_bad_cookie_rejected", &["udp_cookie_rejected"]),
    ("wit_gap_challenge_reflection", &["udp_challenge_reflected"]),
    ("wit_gap_beacon_replay_insert", &["udp_beacon_inserted"]),
];

fn spec_witnesses() -> BTreeSet<String> {
    let spec = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/spec/transport_spine.qnt"),
    )
    .expect("read transport_spine.qnt");
    spec.lines()
        .filter_map(|l| l.trim().strip_prefix("val wit_"))
        .map(|rest| {
            let name: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            format!("wit_{name}")
        })
        .collect()
}

fn manifest_witnesses() -> BTreeSet<String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/spec/traces/transport_witnesses.tsv");
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    raw.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.split('\t').next().expect("witness column").to_string())
        .collect()
}

#[test]
fn transport_witness_corpus_matches_spec_and_manifest() {
    let spec = spec_witnesses();
    let table: BTreeSet<String> = WITNESS_TRACES
        .iter()
        .map(|(w, _)| (*w).to_string())
        .collect();
    assert_eq!(
        table, spec,
        "WITNESS_TRACES must list exactly the wit_* vals"
    );
    assert_eq!(
        manifest_witnesses(),
        spec,
        "transport_witnesses.tsv must list exactly the wit_* vals in transport_spine.qnt"
    );
}

#[test]
fn model_constants_match_rust_wire_layout() {
    assert_eq!(MAX_RAW_PAYLOAD_LEN, LORA_MTU, "LORA_MTU drift");
    assert_eq!(PQ_AUTH_OVERHEAD_LEN, 17, "PQ_OVERHEAD drift");
    assert_eq!(RAW_HALF_HEADER_LEN, 10, "RAW_HALF_HEADER_LEN drift");
    assert_eq!(SYNC_DIGEST_V1_LEN, 32, "DIGEST_LEN drift");
    assert_eq!(cookie_raw(COOKIE_RESPONSE, &FORGED_TOKEN).len(), COOKIE_LEN);
    // `LORA_MTU` frame split: one wrapped small tx, two wrapped halves for a large one.
    let bank = KeyBank::build();
    let u = Universe::build(&bank);
    let mac = derive_pq_channel_mac_key(&CHANNEL_ID, &FERRY_SECRET);
    for op in ALL_OPS {
        let frames = encode_tx_for_mtu_pq(&u.txs[&op], LORA_MTU, Some(&mac)).expect("encode");
        let want = if op.info().tx_len + PQ_AUTH_OVERHEAD_LEN <= LORA_MTU {
            1
        } else {
            2
        };
        assert_eq!(frames.len(), want, "{op:?} frame count");
    }
}

#[test]
fn replay_transport_witness_corpus() {
    let dir = transport_trace_dir();
    let mut corpus = Stats::default();
    let mut modes = BTreeSet::new();
    for &(wit, required) in WITNESS_TRACES {
        let path = dir.join(format!("{wit}.itf.json"));
        let out = replay_transport_itf_file(&path);
        assert!(out.states >= 2, "{wit}: expected >= 2 states");
        for kind in required {
            assert!(
                kind.split('|').any(|k| out.stats.count(k) > 0),
                "{wit}: replay never exercised `{kind}` (vacuous); saw {:?}",
                out.stats.counts
            );
        }
        modes.insert(format!("{:?}", out.mode));
        corpus.merge(&out.stats);
    }
    for kind in ["half", "sync", "author", "block", "udp"] {
        assert!(
            corpus.count(kind) > 0,
            "witness corpus never exercised `{kind}`; saw {:?}",
            corpus.counts
        );
    }
    assert!(
        modes.contains("StrictPqMac"),
        "witness corpus never ran under StrictPqMac"
    );
}

#[test]
fn replay_optional_extra_transport_traces() {
    let Ok(dir) = std::env::var("BF_TRANSPORT_ITF_DIR") else {
        return;
    };
    let mut entries: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("failed to read BF_TRANSPORT_ITF_DIR `{dir}`: {e}"))
        .map(|r| r.expect("dir entry").path())
        .filter(|p| p.extension().is_some_and(|ext| ext == "json"))
        .collect();
    entries.sort();
    assert!(
        !entries.is_empty(),
        "BF_TRANSPORT_ITF_DIR `{dir}` contained no .json traces"
    );
    for path in entries {
        eprintln!("replaying {}", path.display());
        let out = replay_transport_itf_file(&path);
        assert!(
            out.states >= 2,
            "expected >= 2 states in {}",
            path.display()
        );
    }
}
