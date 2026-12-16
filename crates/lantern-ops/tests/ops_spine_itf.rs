//! Standalone Spine 5 (`docs/spec/ops_spine.qnt` -> `lantern-ops::engine`) Quint ITF Conformance
//! Replay Driver & Dual-Rejection Reference-Monitor Suite.
//!
//! Replays the two-island (`east` = `ana`, `west` = `bo`) Quint traces
//! `../../docs/spec/traces/sample_spine5_ops.itf.json` and
//! `../../docs/spec/traces/sample_spine5_ops_bulletin.itf.json` step-by-step against real
//! Ed25519-signed `lantern_ops::step` and `lantern_ops::project_view` using
//! `OpsConfig::quint_spine5`, verifying exact state, effect, and projected-view equivalence at
//! every step.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use lantern_crypto::{MaskKeypair, derive_key};
use lantern_ops::{
    BlobHash, BoardKey, ClearQuarantineAction, ClockBadge, CommittedOpsStore, OpsAlarmReason,
    OpsAtom, OpsAtomWire, OpsConfig, OpsEffect, OpsEvent, OpsState, PeerId, PostKind,
    PostLifecycleView, QCode, SignedOpsTxV1, SubjectKey, TrustBadge, WelfareStatus,
    compute_sync_digest, project_clock, project_view, step as step_ops,
};
use serde::Deserialize;
use serde_json::Value;

/// Canonical Spine 5 (`lantern-ops`) effect names locked against `docs/spec/ops_spine.qnt`.
const OPS_ITF_EFFECTS: &[&str] = &[
    "PersistOpsDelta",
    "BroadcastOpsFrame",
    "SendRepairBatch",
    "EmitOpsAlarm",
];

const QUINT_SPINE5_CHANNEL_ID: [u8; 16] = *b"bf-ops-spine5-q5";
const QUINT_MEMBERS: &[&str] = &["ana", "bo", "carol", "dana", "eve"];
const QUINT_COORDINATORS: &[&str] = &["dana", "eve"];
const QUINT_HUB_RELAYS: &[&str] = &["hub1", "hub2"];
const QUINT_ALL_NAMES: &[&str] = &[
    "ana", "bo", "carol", "dana", "eve", "hub1", "hub2", "mallory",
];
/// Coordinators in ascending Quint `coord_rank` order (`C8` bulletin tie-break). Rust breaks
/// equal-Lamport ties by `PeerId` byte order, so the key bank asserts the two orders agree.
const QUINT_BULLETIN_RANK_ASC: &[&str] = &["dana", "eve"];

// ============================================================================
// Minimal Standalone Apalache / Quint ITF JSON Helpers
// ============================================================================

#[derive(Clone, Debug, Deserialize)]
struct RawItfEnvelope {
    vars: Vec<String>,
    states: Vec<Value>,
}

fn trace_path(filename: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/spec/traces")
        .join(filename)
}

fn itf_bigint_i64(v: &Value) -> i64 {
    if let Some(s) = v.get("#bigint").and_then(Value::as_str) {
        s.parse::<i64>().expect("valid #bigint i64")
    } else {
        v.as_i64().expect("integer value")
    }
}

fn itf_bigint_u64(v: &Value) -> u64 {
    u64::try_from(itf_bigint_i64(v)).expect("non-negative #bigint u64")
}

fn itf_bigint_u32(v: &Value) -> u32 {
    u32::try_from(itf_bigint_i64(v)).expect("valid #bigint u32")
}

fn itf_bigint_u8(v: &Value) -> u8 {
    u8::try_from(itf_bigint_i64(v)).expect("valid #bigint u8")
}

fn itf_tag_name(v: &Value) -> &str {
    v.get("tag")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("expected Quint sum-type `tag` in {v}"))
}

fn itf_set_elems(v: &Value) -> &[Value] {
    v.get("#set")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("expected Quint `#set` array in {v}"))
}

fn itf_map_entries(v: &Value) -> Vec<(&Value, &Value)> {
    v.get("#map")
        .and_then(Value::as_array)
        .unwrap_or_else(|| panic!("expected Quint `#map` array in {v}"))
        .iter()
        .map(|pair| {
            let arr = pair.as_array().expect("2-element #map pair");
            assert_eq!(arr.len(), 2);
            (&arr[0], &arr[1])
        })
        .collect()
}

fn assert_rejected_unchanged(state: &OpsState, event: &OpsEvent) {
    let (post, _effects) = step_ops(state, event.clone());
    assert_eq!(
        &post, state,
        "Reference monitor violation: rejected event {event:?} mutated core state!"
    );
}

// ============================================================================
// Deterministic Quint Principal Key Bank
// ============================================================================

/// Deterministic Ed25519 key bank mapping Spine 5 Quint principal labels to real `MaskKeypair`s.
struct QuintOpsKeyBank {
    keypairs: BTreeMap<String, MaskKeypair>,
    peers: BTreeMap<String, PeerId>,
    names: BTreeMap<PeerId, String>,
}

impl QuintOpsKeyBank {
    fn new() -> Self {
        let mut keypairs = BTreeMap::new();
        let mut peers = BTreeMap::new();
        let mut names = BTreeMap::new();
        for &name in QUINT_ALL_NAMES {
            let seed = derive_key("blackfeather-v2-ops-itf-kp", &[name.as_bytes()]);
            let kp = MaskKeypair::from_seed(seed);
            let pid = PeerId::from(kp.public_key());
            keypairs.insert(name.to_string(), kp);
            peers.insert(name.to_string(), pid);
            names.insert(pid, name.to_string());
        }
        for pair in QUINT_BULLETIN_RANK_ASC.windows(2) {
            assert!(
                peers[pair[0]] < peers[pair[1]],
                "Quint coord_rank order {QUINT_BULLETIN_RANK_ASC:?} disagrees with Rust PeerId order; \
                 swap coord_rank in docs/spec/ops_spine.qnt"
            );
        }
        Self {
            keypairs,
            peers,
            names,
        }
    }

    fn peer(&self, name: &str) -> PeerId {
        *self
            .peers
            .get(name)
            .unwrap_or_else(|| panic!("unknown Quint principal `{name}`"))
    }

    fn keypair(&self, name: &str) -> &MaskKeypair {
        self.keypairs
            .get(name)
            .unwrap_or_else(|| panic!("missing keypair for Quint principal `{name}`"))
    }

    fn name_of(&self, peer: &PeerId) -> &str {
        self.names
            .get(peer)
            .map(String::as_str)
            .unwrap_or("<unknown>")
    }

    fn quint_config(&self, self_name: &str) -> OpsConfig {
        let members: BTreeSet<PeerId> = QUINT_MEMBERS.iter().map(|n| self.peer(n)).collect();
        let coordinators: BTreeSet<PeerId> =
            QUINT_COORDINATORS.iter().map(|n| self.peer(n)).collect();
        let hub_relays: BTreeSet<PeerId> = QUINT_HUB_RELAYS.iter().map(|n| self.peer(n)).collect();
        OpsConfig::quint_spine5(
            self.peer(self_name),
            QUINT_SPINE5_CHANNEL_ID,
            members,
            coordinators,
            hub_relays,
        )
    }

    /// Sign a Quint `CanonicalOp` into a real Ed25519-signed `SignedOpsTxV1`.
    /// When `op.author_sig_valid == false`, flips a signature bit so real Ed25519 verification rejects it.
    fn materialize_tx(&self, op: &CanonicalOp) -> SignedOpsTxV1 {
        let kp = self.keypair(self.name_of(&op.signer));
        let wire_atoms: Vec<OpsAtomWire> = op.atoms.iter().map(CanonicalAtom::to_wire).collect();
        let mut tx = SignedOpsTxV1::sign(
            kp,
            &QUINT_SPINE5_CHANNEL_ID,
            op.inc,
            op.seq,
            op.epoch_day,
            wire_atoms,
        )
        .expect("Quint canonical op must fit <=240B SignedOpsTxV1");
        if !op.author_sig_valid {
            tx.author_sig[0] ^= 0xFF;
        }
        tx
    }
}

// ============================================================================
// Canonical Spine 5 Projections (Exact Field-for-Field Comparison vs Quint)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum CanonicalAtom {
    MemberCheckIn {
        status: WelfareStatus,
    },
    GuestCheckIn {
        slot: u8,
        status: WelfareStatus,
    },
    OpenPost {
        slot: u8,
        slot_inc: u32,
        slot_seq: u32,
        post_kind: PostKind,
        q_code: u8,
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
        blob_id: String,
        blob_hash: BlobHash,
    },
    ClearGuestQuarantine {
        hub: PeerId,
        slot: u8,
    },
    SetBulletin {
        lamport: u32,
        msg: String,
    },
}

impl CanonicalAtom {
    fn to_wire(&self) -> OpsAtomWire {
        match self {
            Self::MemberCheckIn { status } => OpsAtomWire::MemberCheckIn {
                status: *status,
                q_code: QCode::NONE,
                note: String::new(),
            },
            Self::GuestCheckIn { slot, status } => OpsAtomWire::GuestCheckIn {
                slot: u16::from(*slot),
                status: *status,
                handle: format!("g{slot}"),
                note: String::new(),
            },
            Self::OpenPost {
                slot,
                slot_inc,
                slot_seq,
                post_kind,
                q_code,
            } => OpsAtomWire::OpenPost {
                post_kind: *post_kind,
                slot: *slot,
                slot_inc: *slot_inc,
                slot_seq: *slot_seq,
                q_code: QCode::from_byte(*q_code),
                body: String::new(),
            },
            Self::MarkAnswered {
                target_author,
                slot,
                slot_inc,
                slot_seq,
            } => OpsAtomWire::MarkAnswered {
                target_author_prefix: target_author.prefix8(),
                slot: *slot,
                slot_inc: *slot_inc,
                slot_seq: *slot_seq,
            },
            Self::ClosePost {
                target_author,
                slot,
                slot_inc,
                slot_seq,
            } => OpsAtomWire::ClosePost {
                target_author_prefix: target_author.prefix8(),
                slot: *slot,
                slot_inc: *slot_inc,
                slot_seq: *slot_seq,
            },
            Self::PinBlob { blob_id, blob_hash } => OpsAtomWire::PinBlob {
                blob_hash: *blob_hash,
                size: 1,
                kind: 0,
                filename: blob_id.clone(),
            },
            Self::ClearGuestQuarantine { hub, slot } => OpsAtomWire::ClearQuarantine {
                action: ClearQuarantineAction::Keep,
                hub_prefix: hub.prefix8(),
                slot: u16::from(*slot),
            },
            Self::SetBulletin { lamport, msg } => OpsAtomWire::SetBulletin {
                lamport: *lamport,
                body: msg.clone(),
            },
        }
    }

    fn from_wire(atom: &OpsAtomWire, bank: &QuintOpsKeyBank) -> Self {
        let resolve = |prefix: &[u8; 8]| -> PeerId {
            *bank
                .peers
                .values()
                .find(|p| &p.prefix8() == prefix)
                .expect("unique prefix8 in Quint key bank")
        };
        match atom {
            OpsAtomWire::MemberCheckIn { status, .. } => Self::MemberCheckIn { status: *status },
            OpsAtomWire::GuestCheckIn { slot, status, .. } => Self::GuestCheckIn {
                slot: u8::try_from(*slot).expect("Quint Spine 5 guest slot fits u8"),
                status: *status,
            },
            OpsAtomWire::OpenPost {
                post_kind,
                slot,
                slot_inc,
                slot_seq,
                q_code,
                ..
            } => Self::OpenPost {
                slot: *slot,
                slot_inc: *slot_inc,
                slot_seq: *slot_seq,
                post_kind: *post_kind,
                q_code: q_code.to_byte(),
            },
            OpsAtomWire::MarkAnswered {
                target_author_prefix,
                slot,
                slot_inc,
                slot_seq,
            } => Self::MarkAnswered {
                target_author: resolve(target_author_prefix),
                slot: *slot,
                slot_inc: *slot_inc,
                slot_seq: *slot_seq,
            },
            OpsAtomWire::ClosePost {
                target_author_prefix,
                slot,
                slot_inc,
                slot_seq,
            } => Self::ClosePost {
                target_author: resolve(target_author_prefix),
                slot: *slot,
                slot_inc: *slot_inc,
                slot_seq: *slot_seq,
            },
            OpsAtomWire::PinBlob {
                blob_hash,
                filename,
                ..
            } => Self::PinBlob {
                blob_id: filename.clone(),
                blob_hash: *blob_hash,
            },
            OpsAtomWire::ClearQuarantine {
                hub_prefix, slot, ..
            } => Self::ClearGuestQuarantine {
                hub: resolve(hub_prefix),
                slot: u8::try_from(*slot).expect("Quint Spine 5 guest slot fits u8"),
            },
            OpsAtomWire::SetBulletin { lamport, body } => Self::SetBulletin {
                lamport: *lamport,
                msg: body.clone(),
            },
            OpsAtomWire::OpenPostV2 { .. }
            | OpsAtomWire::AssignPost { .. }
            | OpsAtomWire::TeamCheckIn { .. }
            | OpsAtomWire::SetGuestDisposition { .. } => {
                unreachable!("Spine 5 ITF traces only contain v1 0x01..=0x08 atoms")
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct CanonicalOp {
    signer: PeerId,
    inc: u32,
    seq: u64,
    epoch_day: u32,
    atoms: Vec<CanonicalAtom>,
    author_sig_valid: bool,
}

impl CanonicalOp {
    fn from_tx(tx: &SignedOpsTxV1, bank: &QuintOpsKeyBank) -> Self {
        Self {
            signer: tx.signer,
            inc: tx.inc,
            seq: tx.seq,
            epoch_day: tx.epoch_day,
            atoms: tx
                .atoms
                .iter()
                .map(|a| CanonicalAtom::from_wire(a, bank))
                .collect(),
            author_sig_valid: tx.verify(&QUINT_SPINE5_CHANNEL_ID).is_ok(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CanonicalCheckIn {
    inc: u32,
    seq: u64,
    status: WelfareStatus,
    epoch_day: u32,
    signer: PeerId,
    cleared_by: BTreeSet<PeerId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CanonicalPostSlot {
    slot_inc: u32,
    slot_seq: u32,
    has_open_body: bool,
    post_kind: PostKind,
    q_code: u8,
    epoch_day: u32,
    responders: BTreeSet<PeerId>,
    author_closed: bool,
    coord_closers: BTreeSet<PeerId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CanonicalBulletin {
    inc: u32,
    seq: u64,
    lamport: u32,
    msg: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CanonicalStore {
    epoch_floor: u32,
    local_inc: u32,
    local_seq: u64,
    roll_call: BTreeMap<SubjectKey, CanonicalCheckIn>,
    board: BTreeMap<BoardKey, CanonicalPostSlot>,
    blob_pins: BTreeMap<BlobHash, BTreeSet<PeerId>>,
    bulletins: BTreeMap<PeerId, CanonicalBulletin>,
    op_log: BTreeSet<CanonicalOp>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CanonicalStaged {
    next_store: CanonicalStore,
    signers_used: BTreeSet<PeerId>,
    commit_broadcasts: BTreeSet<CanonicalOp>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CanonicalNode {
    self_id: PeerId,
    committed: CanonicalStore,
    blocked_latch: BTreeSet<PeerId>,
    staged: Option<CanonicalStaged>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CanonicalEffect {
    PersistOpsDelta,
    BroadcastOpsFrame(CanonicalOp),
    SendRepairBatch(BTreeSet<CanonicalOp>),
    EmitOpsAlarm(OpsAlarmReason),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CanonicalCheckInView {
    status: WelfareStatus,
    trust: TrustBadge,
    clock: ClockBadge,
    help_pinned_top: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CanonicalPostView {
    post_kind: PostKind,
    q_code: u8,
    lifecycle: PostLifecycleView,
    trust: TrustBadge,
    clock: ClockBadge,
    unanswered_need_top: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CanonicalBlobView {
    active_pinners: BTreeSet<PeerId>,
    trust: TrustBadge,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CanonicalProjectedView {
    roll_call_view: BTreeMap<SubjectKey, CanonicalCheckInView>,
    board_view: BTreeMap<BoardKey, CanonicalPostView>,
    blob_view: BTreeMap<BlobHash, CanonicalBlobView>,
    /// `(author, lamport, msg)` of the pinned bulletin (`C8`).
    bulletin: Option<(PeerId, u32, String)>,
}

impl CanonicalNode {
    fn from_rust(state: &OpsState, bank: &QuintOpsKeyBank) -> Self {
        let to_store = |st: &CommittedOpsStore| CanonicalStore {
            epoch_floor: st.epoch_floor,
            local_inc: st.local_inc,
            local_seq: st.local_seq,
            roll_call: st
                .roll_call
                .iter()
                .map(|(&k, r)| {
                    (
                        k,
                        CanonicalCheckIn {
                            inc: r.inc,
                            seq: r.seq,
                            status: r.status,
                            epoch_day: r.epoch_day,
                            signer: r.signer,
                            cleared_by: r.cleared_by.clone(),
                        },
                    )
                })
                .collect(),
            board: st
                .board
                .iter()
                .map(|(&k, r)| {
                    (
                        k,
                        CanonicalPostSlot {
                            slot_inc: r.slot_inc,
                            slot_seq: r.slot_seq,
                            has_open_body: r.has_open_body,
                            post_kind: r.post_kind,
                            q_code: r.q_code.to_byte(),
                            epoch_day: r.epoch_day,
                            responders: r.responders.clone(),
                            author_closed: r.author_closed,
                            coord_closers: r.coord_closers.clone(),
                        },
                    )
                })
                .collect(),
            blob_pins: st
                .blob_pins
                .iter()
                .map(|(&h, r)| (h, r.pinners.clone()))
                .collect(),
            bulletins: st
                .bulletins
                .iter()
                .map(|(&a, r)| {
                    (
                        a,
                        CanonicalBulletin {
                            inc: r.inc,
                            seq: r.seq,
                            lamport: r.lamport,
                            msg: r.body.clone(),
                        },
                    )
                })
                .collect(),
            op_log: st
                .op_log
                .values()
                .map(|tx| CanonicalOp::from_tx(tx, bank))
                .collect(),
        };

        let staged = state.staged.as_ref().map(|sd| {
            let commit_broadcasts = sd
                .commit_effects
                .iter()
                .filter_map(|e| match e {
                    OpsEffect::BroadcastOpsFrame(tx) => Some(CanonicalOp::from_tx(tx, bank)),
                    _ => None,
                })
                .collect();
            CanonicalStaged {
                next_store: to_store(&sd.next_store),
                signers_used: sd.signers_used.clone(),
                commit_broadcasts,
            }
        });

        Self {
            self_id: state.config.self_id,
            committed: to_store(&state.committed),
            blocked_latch: state.blocked_latch.clone(),
            staged,
        }
    }

    /// Reference Quint `project_view` computed directly on a decoded Quint `CanonicalNode`.
    fn quint_project_view(&self) -> CanonicalProjectedView {
        let st = &self.committed;
        let blk = &self.blocked_latch;

        let roll_call_view = st
            .roll_call
            .iter()
            .filter(|(_, rec)| rec.inc > 0)
            .map(|(&subj, rec)| {
                let trust = match subj {
                    SubjectKey::Member(p) => {
                        if blk.contains(&p) {
                            TrustBadge::Quarantined
                        } else {
                            TrustBadge::Verified
                        }
                    }
                    SubjectKey::Guest { hub, .. } => {
                        if blk.contains(&hub) && !rec.cleared_by.iter().any(|c| !blk.contains(c)) {
                            TrustBadge::Quarantined
                        } else {
                            TrustBadge::GuestViaHub
                        }
                    }
                };
                let clock = project_clock(rec.epoch_day, st.epoch_floor);
                (
                    subj,
                    CanonicalCheckInView {
                        status: rec.status,
                        trust,
                        clock,
                        help_pinned_top: rec.status == WelfareStatus::Help
                            && trust != TrustBadge::Quarantined,
                    },
                )
            })
            .collect();

        let board_view = st
            .board
            .iter()
            .filter(|(_, rec)| rec.has_open_body)
            .map(|(&bkey, rec)| {
                let live_coords: BTreeSet<PeerId> = rec
                    .coord_closers
                    .iter()
                    .copied()
                    .filter(|c| !blk.contains(c))
                    .collect();
                let live_resps: BTreeSet<PeerId> = rec
                    .responders
                    .iter()
                    .copied()
                    .filter(|r| !blk.contains(r))
                    .collect();
                let is_closed = rec.author_closed || !live_coords.is_empty();
                let lifecycle = if is_closed {
                    PostLifecycleView::Closed
                } else if !live_resps.is_empty() {
                    PostLifecycleView::Answered(live_resps)
                } else {
                    PostLifecycleView::Open
                };
                let trust = if blk.contains(&bkey.author) {
                    TrustBadge::Quarantined
                } else {
                    TrustBadge::Verified
                };
                (
                    bkey,
                    CanonicalPostView {
                        post_kind: rec.post_kind,
                        q_code: rec.q_code,
                        lifecycle: lifecycle.clone(),
                        trust,
                        clock: project_clock(rec.epoch_day, st.epoch_floor),
                        unanswered_need_top: rec.post_kind == PostKind::Need
                            && lifecycle == PostLifecycleView::Open
                            && trust == TrustBadge::Verified,
                    },
                )
            })
            .collect();

        let blob_view = st
            .blob_pins
            .iter()
            .map(|(&bh, pinners)| {
                let active_pinners: BTreeSet<PeerId> = pinners
                    .iter()
                    .copied()
                    .filter(|p| !blk.contains(p))
                    .collect();
                let trust = if active_pinners.is_empty() {
                    TrustBadge::Quarantined
                } else {
                    TrustBadge::Verified
                };
                (
                    bh,
                    CanonicalBlobView {
                        active_pinners,
                        trust,
                    },
                )
            })
            .collect();

        // Quint `project_view` C8: max `(lamport, coord_rank)` over unblocked coordinators; a
        // winning empty `msg` is a clear. `coord_rank` order == `PeerId` order (asserted in the bank).
        let bulletin = st
            .bulletins
            .iter()
            .filter(|(a, _)| !blk.contains(a))
            .max_by(|(a1, r1), (a2, r2)| r1.lamport.cmp(&r2.lamport).then_with(|| a1.cmp(a2)))
            .filter(|(_, r)| !r.msg.is_empty())
            .map(|(&a, r)| (a, r.lamport, r.msg.clone()));

        CanonicalProjectedView {
            roll_call_view,
            board_view,
            blob_view,
            bulletin,
        }
    }
}

fn rust_projected_view(state: &OpsState) -> CanonicalProjectedView {
    let pv = project_view(state);
    CanonicalProjectedView {
        roll_call_view: pv
            .roll_call_view
            .into_iter()
            .map(|(k, v)| {
                (
                    k,
                    CanonicalCheckInView {
                        status: v.status,
                        trust: v.trust,
                        clock: v.clock,
                        help_pinned_top: v.help_pinned_top,
                    },
                )
            })
            .collect(),
        board_view: pv
            .board_view
            .into_iter()
            .map(|(k, v)| {
                (
                    k,
                    CanonicalPostView {
                        post_kind: v.post_kind,
                        q_code: v.q_code.to_byte(),
                        lifecycle: v.lifecycle,
                        trust: v.trust,
                        clock: v.clock,
                        unanswered_need_top: v.unanswered_need_top,
                    },
                )
            })
            .collect(),
        blob_view: pv
            .blob_view
            .into_iter()
            .map(|(k, v)| {
                (
                    k,
                    CanonicalBlobView {
                        active_pinners: v.active_pinners,
                        trust: v.trust,
                    },
                )
            })
            .collect(),
        bulletin: pv.bulletin.map(|b| (b.author, b.lamport, b.body)),
    }
}

// ============================================================================
// Quint ITF JSON Decoders
// ============================================================================

fn decode_welfare_status(v: &Value) -> WelfareStatus {
    match itf_tag_name(v) {
        "StatusHelp" => WelfareStatus::Help,
        "StatusSafe" => WelfareStatus::Safe,
        "StatusAway" => WelfareStatus::Away,
        other => panic!("unknown Quint WelfareStatus tag `{other}`"),
    }
}

fn decode_post_kind(v: &Value) -> PostKind {
    match itf_tag_name(v) {
        "PostNeed" => PostKind::Need,
        "PostOffer" => PostKind::Offer,
        other => panic!("unknown Quint PostKind tag `{other}`"),
    }
}

fn decode_subject_key(v: &Value, bank: &QuintOpsKeyBank) -> SubjectKey {
    let val = &v["value"];
    match itf_tag_name(v) {
        "SubjMember" => SubjectKey::Member(bank.peer(val.as_str().expect("member name"))),
        "SubjGuest" => SubjectKey::Guest {
            hub: bank.peer(val["hub"].as_str().expect("hub name")),
            slot: u16::from(itf_bigint_u8(&val["slot"])),
        },
        other => panic!("unknown Quint SubjectKey tag `{other}`"),
    }
}

fn decode_board_key(v: &Value, bank: &QuintOpsKeyBank) -> BoardKey {
    BoardKey {
        author: bank.peer(v["author"].as_str().expect("author name")),
        slot: itf_bigint_u8(&v["slot"]),
    }
}

fn decode_atom(v: &Value, bank: &QuintOpsKeyBank) -> CanonicalAtom {
    let val = &v["value"];
    match itf_tag_name(v) {
        "AtomMemberCheckIn" => CanonicalAtom::MemberCheckIn {
            status: decode_welfare_status(&val["status"]),
        },
        "AtomGuestCheckIn" => CanonicalAtom::GuestCheckIn {
            slot: itf_bigint_u8(&val["slot"]),
            status: decode_welfare_status(&val["status"]),
        },
        "AtomOpenPost" => CanonicalAtom::OpenPost {
            slot: itf_bigint_u8(&val["slot"]),
            slot_inc: itf_bigint_u32(&val["slot_inc"]),
            slot_seq: itf_bigint_u32(&val["slot_seq"]),
            post_kind: decode_post_kind(&val["post_kind"]),
            q_code: itf_bigint_u8(&val["q_code"]),
        },
        "AtomMarkAnswered" => CanonicalAtom::MarkAnswered {
            target_author: bank.peer(val["target_author"].as_str().expect("target_author")),
            slot: itf_bigint_u8(&val["slot"]),
            slot_inc: itf_bigint_u32(&val["slot_inc"]),
            slot_seq: itf_bigint_u32(&val["slot_seq"]),
        },
        "AtomClosePost" => CanonicalAtom::ClosePost {
            target_author: bank.peer(val["target_author"].as_str().expect("target_author")),
            slot: itf_bigint_u8(&val["slot"]),
            slot_inc: itf_bigint_u32(&val["slot_inc"]),
            slot_seq: itf_bigint_u32(&val["slot_seq"]),
        },
        "AtomPinBlob" => {
            let blob_id = val["blob_id"].as_str().expect("blob_id").to_string();
            let blob_hash = BlobHash::from_label(&blob_id);
            CanonicalAtom::PinBlob { blob_id, blob_hash }
        }
        "AtomClearGuestQuarantine" => CanonicalAtom::ClearGuestQuarantine {
            hub: bank.peer(val["hub"].as_str().expect("hub")),
            slot: itf_bigint_u8(&val["slot"]),
        },
        "AtomSetBulletin" => CanonicalAtom::SetBulletin {
            lamport: itf_bigint_u32(&val["lamport"]),
            msg: val["msg"].as_str().expect("msg").to_string(),
        },
        other => panic!("unknown Quint OpsAtom tag `{other}`"),
    }
}

fn decode_op(v: &Value, bank: &QuintOpsKeyBank) -> CanonicalOp {
    CanonicalOp {
        signer: bank.peer(v["signer"].as_str().expect("signer")),
        inc: itf_bigint_u32(&v["inc"]),
        seq: itf_bigint_u64(&v["seq"]),
        epoch_day: itf_bigint_u32(&v["epoch_day"]),
        atoms: v["atoms"]
            .as_array()
            .expect("atoms array")
            .iter()
            .map(|a| decode_atom(a, bank))
            .collect(),
        author_sig_valid: v["author_sig_valid"].as_bool().expect("author_sig_valid"),
    }
}

fn decode_store(v: &Value, bank: &QuintOpsKeyBank) -> CanonicalStore {
    let mut roll_call = BTreeMap::new();
    for (k, r) in itf_map_entries(&v["roll_call"]) {
        roll_call.insert(
            decode_subject_key(k, bank),
            CanonicalCheckIn {
                inc: itf_bigint_u32(&r["inc"]),
                seq: itf_bigint_u64(&r["seq"]),
                status: decode_welfare_status(&r["status"]),
                epoch_day: itf_bigint_u32(&r["epoch_day"]),
                signer: bank.peer(r["signer"].as_str().expect("signer")),
                cleared_by: itf_set_elems(&r["cleared_by"])
                    .iter()
                    .map(|p| bank.peer(p.as_str().expect("cleared_by")))
                    .collect(),
            },
        );
    }

    let mut board = BTreeMap::new();
    for (k, r) in itf_map_entries(&v["board"]) {
        board.insert(
            decode_board_key(k, bank),
            CanonicalPostSlot {
                slot_inc: itf_bigint_u32(&r["slot_inc"]),
                slot_seq: itf_bigint_u32(&r["slot_seq"]),
                has_open_body: r["has_open_body"].as_bool().expect("has_open_body"),
                post_kind: decode_post_kind(&r["post_kind"]),
                q_code: itf_bigint_u8(&r["q_code"]),
                epoch_day: itf_bigint_u32(&r["epoch_day"]),
                responders: itf_set_elems(&r["responders"])
                    .iter()
                    .map(|p| bank.peer(p.as_str().expect("responder")))
                    .collect(),
                author_closed: r["author_closed"].as_bool().expect("author_closed"),
                coord_closers: itf_set_elems(&r["coord_closers"])
                    .iter()
                    .map(|p| bank.peer(p.as_str().expect("coord_closer")))
                    .collect(),
            },
        );
    }

    let mut blob_pins = BTreeMap::new();
    for (k, pset) in itf_map_entries(&v["blob_pins"]) {
        let bh = BlobHash::from_label(k.as_str().expect("blob_id"));
        let pinners: BTreeSet<PeerId> = itf_set_elems(pset)
            .iter()
            .map(|p| bank.peer(p.as_str().expect("pinner")))
            .collect();
        blob_pins.insert(bh, pinners);
    }

    let mut bulletins = BTreeMap::new();
    for (k, r) in itf_map_entries(&v["bulletins"]) {
        bulletins.insert(
            bank.peer(k.as_str().expect("bulletin author")),
            CanonicalBulletin {
                inc: itf_bigint_u32(&r["inc"]),
                seq: itf_bigint_u64(&r["seq"]),
                lamport: itf_bigint_u32(&r["lamport"]),
                msg: r["msg"].as_str().expect("msg").to_string(),
            },
        );
    }

    let op_log: BTreeSet<CanonicalOp> = itf_set_elems(&v["op_log"])
        .iter()
        .map(|op| decode_op(op, bank))
        .collect();

    CanonicalStore {
        epoch_floor: itf_bigint_u32(&v["epoch_floor"]),
        local_inc: itf_bigint_u32(&v["local_inc"]),
        local_seq: itf_bigint_u64(&v["local_seq"]),
        roll_call,
        board,
        blob_pins,
        bulletins,
        op_log,
    }
}

fn decode_effects(v: &Value, bank: &QuintOpsKeyBank) -> Vec<CanonicalEffect> {
    itf_set_elems(v)
        .iter()
        .map(|ev| {
            let tag = itf_tag_name(ev);
            assert!(
                OPS_ITF_EFFECTS.contains(&tag),
                "unexpected Quint OpsEffect tag `{tag}`"
            );
            let val = &ev["value"];
            match tag {
                "PersistOpsDelta" => CanonicalEffect::PersistOpsDelta,
                "BroadcastOpsFrame" => CanonicalEffect::BroadcastOpsFrame(decode_op(val, bank)),
                "SendRepairBatch" => CanonicalEffect::SendRepairBatch(
                    itf_set_elems(val)
                        .iter()
                        .map(|op| decode_op(op, bank))
                        .collect(),
                ),
                "EmitOpsAlarm" => {
                    let reason = match val.as_str().expect("alarm string") {
                        "DiskCommitFailed" => OpsAlarmReason::DiskCommitFailed,
                        "EpochSpikeQuarantined" => OpsAlarmReason::EpochSpikeQuarantined,
                        other => panic!("unknown Quint OpsAlarmReason `{other}`"),
                    };
                    CanonicalEffect::EmitOpsAlarm(reason)
                }
                other => panic!("unhandled Quint OpsEffect tag `{other}`"),
            }
        })
        .collect()
}

fn decode_node(v: &Value, bank: &QuintOpsKeyBank) -> CanonicalNode {
    let self_id = bank.peer(v["self_id"].as_str().expect("self_id"));
    let committed = decode_store(&v["committed"], bank);
    let blocked_latch: BTreeSet<PeerId> = itf_set_elems(&v["blocked_latch"])
        .iter()
        .map(|p| bank.peer(p.as_str().expect("blocked peer")))
        .collect();
    let staged_v = &v["staged"];
    let staged = match itf_tag_name(staged_v) {
        "StagedOpsNone" => None,
        "StagedOpsDelta" => {
            let sv = &staged_v["value"];
            let commit_broadcasts = decode_effects(&sv["commit_effects"], bank)
                .into_iter()
                .filter_map(|e| match e {
                    CanonicalEffect::BroadcastOpsFrame(op) => Some(op),
                    _ => None,
                })
                .collect();
            Some(CanonicalStaged {
                next_store: decode_store(&sv["next_store"], bank),
                signers_used: itf_set_elems(&sv["signers_used"])
                    .iter()
                    .map(|p| bank.peer(p.as_str().expect("signer_used")))
                    .collect(),
                commit_broadcasts,
            })
        }
        other => panic!("unknown Quint StagedOps tag `{other}`"),
    };

    CanonicalNode {
        self_id,
        committed,
        blocked_latch,
        staged,
    }
}

// ============================================================================
// Transition Inference & Step-by-Step Two-Island Replay Driver
// ============================================================================

struct NodeStepTarget<'a> {
    label: &'a str,
    step_idx: usize,
    prev_q: &'a CanonicalNode,
    next_q: &'a CanonicalNode,
    expected_effs: &'a [CanonicalEffect],
}

/// Infer the exact `OpsEvent` that drove `prev -> expected_next` with `expected_effects` on a
/// single node, execute `lantern_ops::step`, and verify exact state + effect + projection
/// conformance.
fn replay_single_node_step(
    target: &NodeStepTarget<'_>,
    cur_rust: &OpsState,
    peer_rust: &OpsState,
    bank: &QuintOpsKeyBank,
) -> OpsState {
    let label = target.label;
    let step_idx = target.step_idx;
    let prev_q = target.prev_q;
    let next_q = target.next_q;
    let expected_effs = target.expected_effs;

    // 1. BlockPeer (can happen on both east & west simultaneously in Arm 5).
    if next_q.blocked_latch != prev_q.blocked_latch {
        let added: Vec<PeerId> = next_q
            .blocked_latch
            .difference(&prev_q.blocked_latch)
            .copied()
            .collect();
        assert_eq!(
            added.len(),
            1,
            "{label} step {step_idx}: expected 1 newly blocked peer"
        );
        let (post, effs) = step_ops(cur_rust, OpsEvent::BlockPeer { peer: added[0] });
        assert_eq!(effs, vec![OpsEffect::PersistOpsDelta]);
        assert_eq!(
            CanonicalNode::from_rust(&post, bank),
            *next_q,
            "{label} step {step_idx}: BlockPeer state mismatch"
        );
        return post;
    }

    // 2. Staged -> None (DiskCommitOk or DiskCommitFail).
    if prev_q.staged.is_some() && next_q.staged.is_none() {
        let is_fail = expected_effs.iter().any(|e| {
            matches!(
                e,
                CanonicalEffect::EmitOpsAlarm(OpsAlarmReason::DiskCommitFailed)
            )
        });
        let ev = if is_fail {
            OpsEvent::DiskCommitFail
        } else {
            OpsEvent::DiskCommitOk
        };
        let (post, effs) = step_ops(cur_rust, ev);
        let actual_effs = normalize_rust_effects(&effs, bank);
        assert_eq!(
            actual_effs, expected_effs,
            "{label} step {step_idx}: DiskCommit effect mismatch"
        );
        assert_eq!(
            CanonicalNode::from_rust(&post, bank),
            *next_q,
            "{label} step {step_idx}: DiskCommit state mismatch"
        );
        return post;
    }

    // 3. None -> Staged (AdvanceEpoch, ConfirmEpochJump, RecoverIncarnation, LocalPublishTx, or ReceiveOpsBatch).
    if prev_q.staged.is_none()
        && let Some(sd) = &next_q.staged
    {
        let ev = if sd.next_store.epoch_floor > prev_q.committed.epoch_floor {
            let delta = sd.next_store.epoch_floor - prev_q.committed.epoch_floor;
            if delta <= cur_rust.config.max_epoch_step_days {
                OpsEvent::AdvanceEpoch {
                    observed_epoch: sd.next_store.epoch_floor,
                }
            } else {
                OpsEvent::ConfirmEpochJump {
                    confirmed_epoch: sd.next_store.epoch_floor,
                }
            }
        } else if !sd.commit_broadcasts.is_empty() {
            assert_eq!(sd.commit_broadcasts.len(), 1);
            let op = sd.commit_broadcasts.iter().next().unwrap();
            OpsEvent::LocalPublishTx {
                tx: bank.materialize_tx(op),
            }
        } else if sd.next_store.op_log == prev_q.committed.op_log
            && sd.next_store.local_inc == prev_q.committed.local_inc + 1
            && sd.next_store.local_seq == 0
        {
            OpsEvent::RecoverIncarnation
        } else {
            let new_ops: Vec<&CanonicalOp> = sd
                .next_store
                .op_log
                .difference(&prev_q.committed.op_log)
                .collect();
            let ops_to_send: Vec<SignedOpsTxV1> = if !new_ops.is_empty() {
                new_ops.iter().map(|op| bank.materialize_tx(op)).collect()
            } else {
                // Duplicate valid op arrived and re-staged an identical store.
                let dup = prev_q
                    .committed
                    .op_log
                    .iter()
                    .find(|op| {
                        sd.signers_used.contains(&op.signer)
                            && !prev_q.blocked_latch.contains(&op.signer)
                    })
                    .unwrap_or_else(|| {
                        panic!("{label} step {step_idx}: duplicate ReceiveOpsBatch had no matching op in op_log")
                    });
                vec![bank.materialize_tx(dup)]
            };

            let op_signers: BTreeSet<PeerId> = ops_to_send.iter().map(|tx| tx.signer).collect();
            let carrier = sd
                .signers_used
                .difference(&op_signers)
                .next()
                .copied()
                .or_else(|| sd.signers_used.iter().next().copied())
                .expect("non-empty signers_used");

            OpsEvent::ReceiveOpsBatch {
                carrier,
                carrier_sig_valid: true,
                ops: ops_to_send,
            }
        };

        let (post, effs) = step_ops(cur_rust, ev.clone());
        let actual_effs = normalize_rust_effects(&effs, bank);
        assert_eq!(
            actual_effs, expected_effs,
            "{label} step {step_idx}: staged effect mismatch for {ev:?}"
        );
        assert_eq!(
            CanonicalNode::from_rust(&post, bank),
            *next_q,
            "{label} step {step_idx}: staged state mismatch for {ev:?}"
        );
        return post;
    }

    // 4. Unchanged node state: check EpochSpikeQuarantined or SendRepairBatch anti-entropy!
    assert_eq!(
        *next_q, *prev_q,
        "{label} step {step_idx}: unexpected state transition"
    );

    if expected_effs.iter().any(|e| {
        matches!(
            e,
            CanonicalEffect::EmitOpsAlarm(OpsAlarmReason::EpochSpikeQuarantined)
        )
    }) {
        let spike_epoch = cur_rust
            .committed
            .epoch_floor
            .saturating_add(cur_rust.config.max_epoch_step_days + 100);
        let (post, effs) = step_ops(
            cur_rust,
            OpsEvent::AdvanceEpoch {
                observed_epoch: spike_epoch,
            },
        );
        assert_eq!(
            post, *cur_rust,
            "{label} step {step_idx}: clock spike mutated state"
        );
        assert_eq!(
            normalize_rust_effects(&effs, bank),
            expected_effs,
            "{label} step {step_idx}: clock spike alarm mismatch"
        );
        return post;
    }

    if let Some(CanonicalEffect::SendRepairBatch(expected_missing)) = expected_effs
        .iter()
        .find(|e| matches!(e, CanonicalEffect::SendRepairBatch(_)))
    {
        // Exercise real 32B salted `SyncDigestV1` anti-entropy against `peer_rust`!
        let salt = (step_idx as u32).wrapping_mul(0x9E37_79B9) ^ 0xBF05_0001;
        let peer_digest = compute_sync_digest(peer_rust, salt);
        let (post, effs) = step_ops(
            cur_rust,
            OpsEvent::ReceiveSyncDigest {
                peer: peer_rust.config.self_id,
                digest: peer_digest,
            },
        );
        assert_eq!(
            post, *cur_rust,
            "{label} step {step_idx}: sync digest mutated state"
        );
        let sent: BTreeSet<CanonicalOp> = effs
            .iter()
            .flat_map(|e| match e {
                OpsEffect::SendRepairBatch { missing_ops, .. } => missing_ops
                    .iter()
                    .map(|tx| CanonicalOp::from_tx(tx, bank))
                    .collect::<Vec<_>>(),
                _ => Vec::new(),
            })
            .collect();
        // No blocked peer's op may ever leak in a repair batch (`P6` + `P7`).
        for op in &sent {
            assert!(
                !cur_rust.blocked_latch.contains(&op.signer),
                "{label} step {step_idx}: repair leaked blocked peer op"
            );
        }
        let local_digest = compute_sync_digest(cur_rust, salt);
        if local_digest.bucket_digests == peer_digest.bucket_digests {
            assert!(
                effs.is_empty(),
                "{label} step {step_idx}: expected empty repair when bucket digests match"
            );
        }
        if expected_missing.is_empty() {
            // Symmetric 8-bucket XOR sketch may differ if `peer_rust` holds extra ops in bucket `k`;
            // in that case any sent op from `cur_rust` MUST already be known to `peer_rust` (idempotent).
            let peer_ops: BTreeSet<CanonicalOp> = peer_rust
                .committed
                .op_log
                .values()
                .map(|tx| CanonicalOp::from_tx(tx, bank))
                .collect();
            assert!(
                sent.is_subset(&peer_ops),
                "{label} step {step_idx}: unexpected non-subset repair when expected_missing is empty"
            );
        } else {
            for op in expected_missing {
                assert!(
                    sent.contains(op),
                    "{label} step {step_idx}: salted SyncDigestV1 repair missed required op {op:?}"
                );
            }
        }
        return post;
    }

    cur_rust.clone()
}

fn normalize_rust_effects(effs: &[OpsEffect], bank: &QuintOpsKeyBank) -> Vec<CanonicalEffect> {
    let mut out = Vec::new();
    for e in effs {
        match e {
            OpsEffect::PersistOpsDelta => out.push(CanonicalEffect::PersistOpsDelta),
            OpsEffect::BroadcastOpsFrame(tx) => {
                out.push(CanonicalEffect::BroadcastOpsFrame(CanonicalOp::from_tx(
                    tx, bank,
                )));
            }
            OpsEffect::SendRepairBatch { missing_ops, .. } => {
                out.push(CanonicalEffect::SendRepairBatch(
                    missing_ops
                        .iter()
                        .map(|tx| CanonicalOp::from_tx(tx, bank))
                        .collect(),
                ));
            }
            OpsEffect::EmitOpsAlarm(OpsAlarmReason::IncarnationAutoBumped) => {
                // Rust emits an informational `IncarnationAutoBumped` alarm on self-op auto-bump;
                // `ops_spine.qnt` models the state bump without an extra alarm variant.
            }
            OpsEffect::EmitOpsAlarm(reason) => out.push(CanonicalEffect::EmitOpsAlarm(*reason)),
            OpsEffect::BroadcastPqBurn(_) => {}
        }
    }
    out
}

/// Replay a Quint Spine 5 ITF JSON string step-by-step against `lantern_ops::step` and
/// `lantern_ops::project_view`, verifying both `east` (`ana`) and `west` (`bo`) states,
/// effects, and projected views at every step.
fn replay_spine5_ops_itf_str(raw: &str) -> (Vec<String>, usize) {
    let env: RawItfEnvelope = serde_json::from_str(raw).expect("valid Spine 5 ITF JSON");
    assert!(env.states.len() >= 2, "expected at least 2 states in ITF");

    let bank = QuintOpsKeyBank::new();
    let mut cur_east = OpsState::new(bank.quint_config("ana"), 100);
    let mut cur_west = OpsState::new(bank.quint_config("bo"), 100);

    let mut prev_q_east = decode_node(&env.states[0]["east"], &bank);
    let mut prev_q_west = decode_node(&env.states[0]["west"], &bank);

    assert_eq!(
        CanonicalNode::from_rust(&cur_east, &bank),
        prev_q_east,
        "Spine 5 initial east state mismatch"
    );
    assert_eq!(
        CanonicalNode::from_rust(&cur_west, &bank),
        prev_q_west,
        "Spine 5 initial west state mismatch"
    );
    assert_eq!(
        rust_projected_view(&cur_east),
        prev_q_east.quint_project_view()
    );
    assert_eq!(
        rust_projected_view(&cur_west),
        prev_q_west.quint_project_view()
    );

    for (idx, step_val) in env.states.iter().enumerate().skip(1) {
        let next_q_east = decode_node(&step_val["east"], &bank);
        let next_q_west = decode_node(&step_val["west"], &bank);
        let eff_q_east = decode_effects(&step_val["east_effects"], &bank);
        let eff_q_west = decode_effects(&step_val["west_effects"], &bank);

        let next_rust_east = replay_single_node_step(
            &NodeStepTarget {
                label: "east",
                step_idx: idx,
                prev_q: &prev_q_east,
                next_q: &next_q_east,
                expected_effs: &eff_q_east,
            },
            &cur_east,
            &cur_west,
            &bank,
        );
        let next_rust_west = replay_single_node_step(
            &NodeStepTarget {
                label: "west",
                step_idx: idx,
                prev_q: &prev_q_west,
                next_q: &next_q_west,
                expected_effs: &eff_q_west,
            },
            &cur_west,
            &cur_east,
            &bank,
        );

        assert_eq!(
            rust_projected_view(&next_rust_east),
            next_q_east.quint_project_view(),
            "Spine 5 east project_view mismatch at step {idx}"
        );
        assert_eq!(
            rust_projected_view(&next_rust_west),
            next_q_west.quint_project_view(),
            "Spine 5 west project_view mismatch at step {idx}"
        );

        // P1: Whenever east & west have identical committed op_log, blocked_latch, and epoch_floor,
        // their Rust `project_view`s MUST be bit-for-bit identical!
        if next_rust_east.staged.is_none()
            && next_rust_west.staged.is_none()
            && next_rust_east.blocked_latch == next_rust_west.blocked_latch
            && next_rust_east.committed.epoch_floor == next_rust_west.committed.epoch_floor
            && next_rust_east.committed.op_log == next_rust_west.committed.op_log
        {
            assert_eq!(
                project_view(&next_rust_east),
                project_view(&next_rust_west),
                "Spine 5 P1 convergence violation at step {idx}"
            );
        }

        cur_east = next_rust_east;
        cur_west = next_rust_west;
        prev_q_east = next_q_east;
        prev_q_west = next_q_west;
    }

    (env.vars, env.states.len())
}

fn replay_spine5_ops_itf_file(path: &Path) -> (Vec<String>, usize) {
    let raw = std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    replay_spine5_ops_itf_str(&raw)
}

/// Deterministic dual-rejection suite verifying `assert_rejected_unchanged` across Spine 5
/// silent-drop, all-or-nothing, and quarantine paths (`P2`, `P4`, `P6`, `C1`–`C3`, `C7`, `F2`).
fn verify_spine5_dual_rejection_suite() {
    let bank = QuintOpsKeyBank::new();
    let s0 = OpsState::new(bank.quint_config("ana"), 100);

    let valid_ana_tx = SignedOpsTxV1::sign(
        bank.keypair("ana"),
        &QUINT_SPINE5_CHANNEL_ID,
        1,
        1,
        100,
        vec![OpsAtomWire::MemberCheckIn {
            status: WelfareStatus::Safe,
            q_code: QCode::NONE,
            note: String::new(),
        }],
    )
    .unwrap();

    let mut forged_ana_tx = valid_ana_tx.clone();
    forged_ana_tx.author_sig[0] ^= 0x55;

    let wrong_channel_tx = SignedOpsTxV1::sign(
        bank.keypair("ana"),
        b"other-flock-chan",
        1,
        1,
        100,
        vec![OpsAtomWire::MemberCheckIn {
            status: WelfareStatus::Help,
            q_code: QCode::Med,
            note: String::new(),
        }],
    )
    .unwrap();

    // Mixed atomic tx: Carol check-in (valid) + unauthorized ClosePost on Ana's post (invalid) -> all-or-nothing drop (`P4`, `C1`).
    let carol_mixed_bad_tx = SignedOpsTxV1::sign(
        bank.keypair("carol"),
        &QUINT_SPINE5_CHANNEL_ID,
        1,
        1,
        100,
        vec![
            OpsAtomWire::MemberCheckIn {
                status: WelfareStatus::Help,
                q_code: QCode::NONE,
                note: String::new(),
            },
            OpsAtomWire::ClosePost {
                target_author_prefix: bank.peer("ana").prefix8(),
                slot: 0,
                slot_inc: 1,
                slot_seq: 1,
            },
        ],
    )
    .unwrap();

    // Hub spoofing a Member check-in (`P2`).
    let hub_spoof_member_tx = SignedOpsTxV1::sign(
        bank.keypair("hub1"),
        &QUINT_SPINE5_CHANNEL_ID,
        1,
        1,
        100,
        vec![OpsAtomWire::MemberCheckIn {
            status: WelfareStatus::Safe,
            q_code: QCode::NONE,
            note: String::new(),
        }],
    )
    .unwrap();

    // Member attempting a Guest check-in (`C2`).
    let member_guest_tx = SignedOpsTxV1::sign(
        bank.keypair("bo"),
        &QUINT_SPINE5_CHANNEL_ID,
        1,
        1,
        100,
        vec![OpsAtomWire::from(&OpsAtom::GuestCheckIn {
            slot: 0,
            status: WelfareStatus::Safe,
            handle: "guest".into(),
            note: String::new(),
        })],
    )
    .unwrap();

    let silent_rejections = [
        // Stranger carrier
        OpsEvent::ReceiveOpsBatch {
            carrier: bank.peer("mallory"),
            carrier_sig_valid: true,
            ops: vec![valid_ana_tx.clone()],
        },
        // Invalid carrier sig
        OpsEvent::ReceiveOpsBatch {
            carrier: bank.peer("bo"),
            carrier_sig_valid: false,
            ops: vec![valid_ana_tx.clone()],
        },
        // Forged inner Ed25519 sig (`C3`)
        OpsEvent::ReceiveOpsBatch {
            carrier: bank.peer("carol"),
            carrier_sig_valid: true,
            ops: vec![forged_ana_tx],
        },
        // Wrong channel_id binding (`C3`)
        OpsEvent::ReceiveOpsBatch {
            carrier: bank.peer("carol"),
            carrier_sig_valid: true,
            ops: vec![wrong_channel_tx],
        },
        // All-or-nothing mixed invalid tx (`P4`, `C1`)
        OpsEvent::ReceiveOpsBatch {
            carrier: bank.peer("carol"),
            carrier_sig_valid: true,
            ops: vec![carol_mixed_bad_tx],
        },
        // Hub spoofing member (`P2`)
        OpsEvent::ReceiveOpsBatch {
            carrier: bank.peer("hub1"),
            carrier_sig_valid: true,
            ops: vec![hub_spoof_member_tx],
        },
        // Member spoofing guest (`C2`)
        OpsEvent::ReceiveOpsBatch {
            carrier: bank.peer("bo"),
            carrier_sig_valid: true,
            ops: vec![member_guest_tx],
        },
    ];

    for ev in &silent_rejections {
        assert_rejected_unchanged(&s0, ev);
        let (_, effs) = step_ops(&s0, ev.clone());
        assert!(effs.is_empty(), "expected 0 effects for rejected {ev:?}");
    }

    // Clock spike quarantine (`> +30d`, `C7`): unchanged state + alarm.
    let spike_ev = OpsEvent::AdvanceEpoch {
        observed_epoch: 250,
    };
    assert_rejected_unchanged(&s0, &spike_ev);
    let (_, spike_effs) = step_ops(&s0, spike_ev);
    assert_eq!(
        spike_effs,
        vec![OpsEffect::EmitOpsAlarm(
            OpsAlarmReason::EpochSpikeQuarantined
        )]
    );

    // Busy while staged (`F2`) leaves state unchanged with 0 effects.
    let (s_staged, eff_staged) = step_ops(
        &s0,
        OpsEvent::LocalPublishTx {
            tx: valid_ana_tx.clone(),
        },
    );
    assert!(s_staged.staged.is_some());
    assert_eq!(eff_staged, vec![OpsEffect::PersistOpsDelta]);
    let busy_ev = OpsEvent::AdvanceEpoch {
        observed_epoch: 101,
    };
    assert_rejected_unchanged(&s_staged, &busy_ev);

    // Blocked peer silence (`P6`) + survival across `DiskCommitFail` (`P4`).
    let (s_blk, _) = step_ops(
        &s_staged,
        OpsEvent::BlockPeer {
            peer: bank.peer("bo"),
        },
    );
    let (s_fail, fail_effs) = step_ops(&s_blk, OpsEvent::DiskCommitFail);
    assert!(s_fail.staged.is_none());
    assert!(s_fail.blocked_latch.contains(&bank.peer("bo")));
    assert_eq!(
        fail_effs,
        vec![OpsEffect::EmitOpsAlarm(OpsAlarmReason::DiskCommitFailed)]
    );
}

#[test]
fn replay_sample_spine5_ops_itf_and_dual_rejection() {
    let path = trace_path("sample_spine5_ops.itf.json");
    let (vars, states) = replay_spine5_ops_itf_file(&path);
    assert!(vars.contains(&"east".to_string()));
    assert!(vars.contains(&"west".to_string()));
    assert!(vars.contains(&"east_effects".to_string()));
    assert!(vars.contains(&"west_effects".to_string()));
    assert!(
        states >= 30,
        "expected >= 30 states in {}, got {states}",
        path.display()
    );
    verify_spine5_dual_rejection_suite();
}

/// C8 witness counterexample (`not(wit_c8_block_falls_back)`): coordinators pin, race, and
/// the winning coordinator is blocked so the older live bulletin takes over.
#[test]
fn replay_c8_bulletin_block_fallback_itf() {
    let path = trace_path("sample_spine5_ops_bulletin.itf.json");
    let (vars, states) = replay_spine5_ops_itf_file(&path);
    assert!(vars.contains(&"east".to_string()));
    assert!(vars.contains(&"west".to_string()));
    assert!(vars.contains(&"east_effects".to_string()));
    assert!(vars.contains(&"west_effects".to_string()));
    assert!(
        states >= 10,
        "expected >= 10 states in {}, got {states}",
        path.display()
    );
}

#[test]
fn replay_optional_extra_spine5_witness_traces() {
    let Ok(dir) = std::env::var("BF_SPINE5_ITF_DIR") else {
        return;
    };
    let mut entries: Vec<_> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("failed to read BF_SPINE5_ITF_DIR `{dir}`: {e}"))
        .map(|r| r.expect("dir entry").path())
        .filter(|p| p.extension().is_some_and(|ext| ext == "json"))
        .collect();
    entries.sort();
    assert!(
        !entries.is_empty(),
        "BF_SPINE5_ITF_DIR `{dir}` contained no .json traces"
    );
    for path in entries {
        let (_, states) = replay_spine5_ops_itf_file(&path);
        assert!(states >= 2, "expected >= 2 states in {}", path.display());
    }
}
