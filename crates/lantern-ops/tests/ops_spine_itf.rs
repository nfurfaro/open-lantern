//! Standalone Spine 5 (`docs/spec/ops_spine.qnt` -> `lantern-ops::engine`) Quint ITF Conformance
//! Replay Driver & Dual-Rejection Reference-Monitor Suite.
//!
//! Replays two-island (`east` = `ana`, `west` = `bo`) Quint traces step-by-step against real
//! Ed25519-signed `lantern_ops::step` and `lantern_ops::project_view` using
//! `OpsConfig::quint_spine5` (plus `StrictPqMac` and the registered `D14` burn commitments),
//! verifying exact state, effect, and projected-view equivalence at every step:
//! - the committed witness corpus `docs/spec/traces/<wit_*>.itf.json` (one counterexample trace per
//!   `wit_*` in `ops_spine.qnt`, harvested by `scripts/harvest-quint-traces.sh`), and
//! - any extra traces in `$BF_SPINE5_ITF_DIR` (CI replays fresh random-seed traces this way).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use lantern_crypto::{MaskKeypair, derive_key, derive_pq_burn_commit};
use lantern_ops::{
    BlobHash, BoardKey, ChannelAuthMode, ClearQuarantineAction, CommittedOpsStore, OpsAlarmReason,
    OpsAtom, OpsAtomWire, OpsConfig, OpsEffect, OpsEvent, OpsState, PeerId, PostKind,
    ProjectedView, QCode, RosterVouchV1, SignedOpsTxV1, SubjectKey, TaskState, TeamKey, TrustBadge,
    Urgency, WelfareStatus, WireError, compact_op_log, compute_sync_digest,
    decode_wire_frame_with_auth, project_view, seal_pq_auth_frame, slot_reuse_priority,
    step as step_ops,
};
use serde::Deserialize;
use serde_json::Value;

#[path = "common/quint_oracle.rs"]
mod quint_oracle;

use quint_oracle::{
    CanonicalAssignment, CanonicalBulletin, CanonicalCheckIn, CanonicalPostSlot,
    CanonicalProjectedView, CanonicalTeamCheckIn, CanonicalVouch, SpecAnchors, SpecRows,
    SpineSpecOracle, canonical_vouches, spec_project_view_hubs, spec_roster,
};

/// Canonical Spine 5 (`lantern-ops`) effect names locked against `docs/spec/ops_spine.qnt`.
const OPS_ITF_EFFECTS: &[&str] = &[
    "PersistOpsDelta",
    "BroadcastOpsFrame",
    "BroadcastPqBurn",
    "SendRepairBatch",
    "EmitOpsAlarm",
];

/// `D14` principals with a registered public PQ burn commitment (`ops_spine.qnt` `PQ_BURN_COMMITS`),
/// paired with the Quint label of their matching cold preimage.
const QUINT_PQ_BURN_PREIMAGES: &[(&str, &str)] = &[
    ("hub1", "preimage_hub1"),
    ("hub2", "preimage_hub2"),
    ("eve", "preimage_eve"),
];

/// `C16`: preimages of the commitments `mia` (or whoever stole her key) signed for herself. The
/// one `eve` invented for her, `preimage_mia_forged`, is deliberately absent.
const QUINT_SELF_SIGNED_BURN_PREIMAGES: &[(&str, &str)] =
    &[("mia", "preimage_mia"), ("mia", "preimage_mia_stolen")];

/// Symmetric `0x26 PqChannelAuthV1` MAC key shared by the Quint Flock (`D14`, `StrictPqMac`).
const QUINT_PQ_CHANNEL_MAC_KEY_LABEL: &str = "open-lantern-itf-pq-channel-mac";

const QUINT_SPINE5_CHANNEL_ID: [u8; 16] = *b"bf-ops-spine5-q5";
const QUINT_MEMBERS: &[&str] = &["ana", "bo", "carol", "dana", "eve"];
const QUINT_COORDINATORS: &[&str] = &["dana", "eve"];
const QUINT_HUB_RELAYS: &[&str] = &["hub1", "hub2"];
const QUINT_ALL_NAMES: &[&str] = &[
    "ana", "bo", "carol", "dana", "eve", "hub1", "hub2", "mallory", "mia", "nik",
];
/// `D15` principals anchored nowhere (`ops_spine.qnt` `VOUCH_CANDIDATES`): effective only
/// through a live `RosterVouch` lineage.
const QUINT_VOUCH_CANDIDATES: &[&str] = &["mia", "nik"];
/// Every Quint principal in ascending `peer_rank` order (`D15` per-voucher cap keeps the lowest).
/// Rust keeps the lowest `PeerId`s, so the key bank asserts the two orders agree.
const QUINT_PEER_RANK_ASC: &[&str] = &[
    "dana", "carol", "eve", "hub2", "nik", "mia", "ana", "bo", "mallory", "hub1",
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
        assert_eq!(QUINT_PEER_RANK_ASC.len(), QUINT_ALL_NAMES.len());
        for pair in QUINT_PEER_RANK_ASC.windows(2) {
            assert!(
                peers[pair[0]] < peers[pair[1]],
                "Quint peer_rank order {QUINT_PEER_RANK_ASC:?} disagrees with Rust PeerId order; \
                 fix peer_rank in docs/spec/ops_spine.qnt"
            );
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
        let mut cfg = OpsConfig::quint_spine5(
            self.peer(self_name),
            QUINT_SPINE5_CHANNEL_ID,
            members,
            coordinators,
            hub_relays,
        );
        // `make_empty_node` starts every Quint island with `strict_pq_mac: true` (`D14`, `PQ-2`).
        cfg.channel_auth_mode = ChannelAuthMode::StrictPqMac;
        // `ops_spine.qnt` `MAX_ROSTER_VOUCHES_PER_VOUCHER` (`D15`, `P5`).
        assert_eq!(cfg.max_roster_vouches_per_voucher, 1);
        cfg
    }

    /// Sign a Quint lineage edge into a real `0x28 RosterVouchV1` from the voucher's key.
    fn sign_vouch(&self, v: &CanonicalVouch) -> RosterVouchV1 {
        let voucher = self.name_of(&v.voucher).to_string();
        RosterVouchV1::sign(
            self.keypair(&voucher),
            &QUINT_SPINE5_CHANNEL_ID,
            v.peer,
            v.is_coord,
            v.is_hub,
            v.pq_burn_commit,
        )
        .expect("sign RosterVouchV1")
    }

    /// Real commitment for a Quint commit label (`"commit_mia"` opens with `"preimage_mia"`).
    fn burn_commit(&self, target: PeerId, label: &str) -> [u8; 32] {
        let suffix = label.strip_prefix("commit_").expect("commit label");
        derive_pq_burn_commit(
            target.as_bytes(),
            &self.preimage(&format!("preimage_{suffix}")),
        )
    }

    /// Deterministic 32-byte cold preimage for a Quint preimage label (`"preimage_hub1"`, ...).
    /// Unregistered labels such as `"wrong_preimage"` derive bytes matching no commitment.
    fn preimage(&self, label: &str) -> [u8; 32] {
        derive_key("open-lantern-itf-pq-preimage", &[label.as_bytes()])
    }

    fn preimage_label(&self, bytes: &[u8; 32]) -> &'static str {
        [
            "preimage_hub1",
            "preimage_hub2",
            "preimage_eve",
            "preimage_mia",
            "preimage_mia_stolen",
            "preimage_mia_forged",
            "wrong_preimage",
        ]
        .into_iter()
        .find(|l| &self.preimage(l) == bytes)
        .unwrap_or_else(|| panic!("unknown PQ burn preimage bytes {bytes:02x?}"))
    }

    fn pq_channel_mac_key(&self) -> [u8; 32] {
        derive_key(QUINT_PQ_CHANNEL_MAC_KEY_LABEL, &[&QUINT_SPINE5_CHANNEL_ID])
    }

    /// Fresh Rust node matching Quint `make_empty_node(self_name)`: strict PQ MAC plus the
    /// write-once `PQ_BURN_COMMITS` registered through the real `RegisterPqBurnCommit` event.
    fn initial_state(&self, self_name: &str) -> OpsState {
        let mut st = OpsState::new(self.quint_config(self_name), 100);
        for &(target, preimage_label) in QUINT_PQ_BURN_PREIMAGES {
            let target_pid = self.peer(target);
            let commit =
                derive_pq_burn_commit(target_pid.as_bytes(), &self.preimage(preimage_label));
            let (next, effs) = step_ops(
                &st,
                OpsEvent::RegisterPqBurnCommit {
                    peer: target_pid,
                    commit,
                },
            );
            assert!(effs.is_empty(), "RegisterPqBurnCommit must be effect-free");
            st = next;
        }
        st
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
    DismissQuarantined {
        hub: PeerId,
        slot: u8,
    },
    /// `F-05` version-bound `0x0C SetGuestDisposition` (24-byte atom).
    SetGuestDisposition {
        action: ClearQuarantineAction,
        hub: PeerId,
        slot: u8,
        target_inc: u32,
        target_seq: u64,
    },
    SetBulletin {
        lamport: u32,
        msg: String,
    },
    OpenPostV2 {
        slot: u8,
        slot_inc: u32,
        slot_seq: u32,
        post_kind: PostKind,
        q_code: u8,
        urgency: Urgency,
        confirmed: bool,
        place: String,
        body: String,
        contact: String,
    },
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
    TeamCheckIn {
        slot: u8,
        status: WelfareStatus,
        active_in_field: bool,
        headcount: u8,
        interval_mins: u8,
        callsign: String,
        sector: String,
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
            Self::DismissQuarantined { hub, slot } => OpsAtomWire::DismissQuarantined {
                hub_prefix: hub.prefix8(),
                slot: u16::from(*slot),
            },
            Self::SetGuestDisposition {
                action,
                hub,
                slot,
                target_inc,
                target_seq,
            } => OpsAtomWire::SetGuestDisposition {
                action: *action,
                hub_prefix: hub.prefix8(),
                slot: u16::from(*slot),
                target_inc: *target_inc,
                target_seq: *target_seq,
            },
            Self::SetBulletin { lamport, msg } => OpsAtomWire::SetBulletin {
                lamport: *lamport,
                body: msg.clone(),
            },
            Self::OpenPostV2 {
                slot,
                slot_inc,
                slot_seq,
                post_kind,
                q_code,
                urgency,
                confirmed,
                place,
                body,
                contact,
            } => OpsAtomWire::OpenPostV2 {
                post_kind: *post_kind,
                slot: *slot,
                slot_inc: *slot_inc,
                slot_seq: *slot_seq,
                q_code: QCode::from_byte(*q_code),
                urgency: *urgency,
                confirmed: *confirmed,
                geo: None,
                place: place.clone(),
                body: body.clone(),
                contact: contact.clone(),
            },
            Self::AssignPost {
                target_author,
                slot,
                slot_inc,
                slot_seq,
                lamport,
                state,
                confirmed,
                unit,
            } => OpsAtomWire::AssignPost {
                target_author_prefix: target_author.prefix8(),
                slot: *slot,
                slot_inc: *slot_inc,
                slot_seq: *slot_seq,
                lamport: *lamport,
                state: *state,
                confirmed: *confirmed,
                unit: unit.clone(),
            },
            Self::TeamCheckIn {
                slot,
                status,
                active_in_field,
                headcount,
                interval_mins,
                callsign,
                sector,
            } => OpsAtomWire::TeamCheckIn {
                slot: *slot,
                status: *status,
                active_in_field: *active_in_field,
                headcount: *headcount,
                interval_mins: *interval_mins,
                geo: None,
                callsign: callsign.clone(),
                sector: sector.clone(),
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
            OpsAtomWire::DismissQuarantined { hub_prefix, slot } => Self::DismissQuarantined {
                hub: resolve(hub_prefix),
                slot: u8::try_from(*slot).expect("Quint Spine 5 guest slot fits u8"),
            },
            OpsAtomWire::SetBulletin { lamport, body } => Self::SetBulletin {
                lamport: *lamport,
                msg: body.clone(),
            },
            OpsAtomWire::SetGuestDisposition {
                action,
                hub_prefix,
                slot,
                target_inc,
                target_seq,
            } => Self::SetGuestDisposition {
                action: *action,
                hub: resolve(hub_prefix),
                slot: u8::try_from(*slot).expect("Quint Spine 5 guest slot fits u8"),
                target_inc: *target_inc,
                target_seq: *target_seq,
            },
            OpsAtomWire::OpenPostV2 {
                post_kind,
                slot,
                slot_inc,
                slot_seq,
                q_code,
                urgency,
                confirmed,
                place,
                body,
                contact,
                ..
            } => Self::OpenPostV2 {
                slot: *slot,
                slot_inc: *slot_inc,
                slot_seq: *slot_seq,
                post_kind: *post_kind,
                q_code: q_code.to_byte(),
                urgency: *urgency,
                confirmed: *confirmed,
                place: place.clone(),
                body: body.clone(),
                contact: contact.clone(),
            },
            OpsAtomWire::AssignPost {
                target_author_prefix,
                slot,
                slot_inc,
                slot_seq,
                lamport,
                state,
                confirmed,
                unit,
            } => Self::AssignPost {
                target_author: resolve(target_author_prefix),
                slot: *slot,
                slot_inc: *slot_inc,
                slot_seq: *slot_seq,
                lamport: *lamport,
                state: *state,
                confirmed: *confirmed,
                unit: unit.clone(),
            },
            OpsAtomWire::TeamCheckIn {
                slot,
                status,
                active_in_field,
                headcount,
                interval_mins,
                callsign,
                sector,
                ..
            } => Self::TeamCheckIn {
                slot: *slot,
                status: *status,
                active_in_field: *active_in_field,
                headcount: *headcount,
                interval_mins: *interval_mins,
                callsign: callsign.clone(),
                sector: sector.clone(),
            },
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
struct CanonicalStore {
    epoch_floor: u32,
    local_inc: u32,
    local_seq: u64,
    roll_call: BTreeMap<SubjectKey, CanonicalCheckIn>,
    board: BTreeMap<BoardKey, CanonicalPostSlot>,
    blob_pins: BTreeMap<BlobHash, BTreeSet<PeerId>>,
    bulletins: BTreeMap<PeerId, CanonicalBulletin>,
    teams: BTreeMap<TeamKey, CanonicalTeamCheckIn>,
    /// `D14`: verified burn target -> revealed 32-byte preimage.
    pq_burn_proofs: BTreeMap<PeerId, [u8; 32]>,
    /// `D15`/`D16`: verified lineage edges.
    roster_vouches: BTreeSet<CanonicalVouch>,
    /// `C16`: `(peer, commitment)` pairs the peer signed for itself.
    self_burn_commits: BTreeSet<(PeerId, [u8; 32])>,
    op_log: BTreeSet<CanonicalOp>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CanonicalStaged {
    next_store: CanonicalStore,
    signers_used: BTreeSet<PeerId>,
    commit_effects: BTreeSet<CanonicalEffect>,
}

impl CanonicalStaged {
    fn commit_broadcasts(&self) -> Vec<&CanonicalOp> {
        self.commit_effects
            .iter()
            .filter_map(|e| match e {
                CanonicalEffect::BroadcastOpsFrame(op) => Some(op),
                _ => None,
            })
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CanonicalNode {
    self_id: PeerId,
    strict_pq_mac: bool,
    committed: CanonicalStore,
    blocked_latch: BTreeSet<PeerId>,
    staged: Option<CanonicalStaged>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum CanonicalEffect {
    PersistOpsDelta,
    BroadcastOpsFrame(CanonicalOp),
    /// `D14` `0x25 PqBurnRevocationV1` broadcast, identified by its burn target.
    BroadcastPqBurn(PeerId),
    SendRepairBatch(BTreeSet<CanonicalOp>),
    EmitOpsAlarm(OpsAlarmReason),
}

impl CanonicalNode {
    fn from_rust(state: &OpsState, bank: &QuintOpsKeyBank) -> Self {
        let to_store = |st: &CommittedOpsStore| {
            let rows = SpecRows::from_rust(st);
            CanonicalStore {
                epoch_floor: rows.epoch_floor,
                local_inc: st.local_inc,
                local_seq: st.local_seq,
                roll_call: rows.roll_call,
                board: rows.board,
                blob_pins: rows.blob_pins,
                bulletins: rows.bulletins,
                teams: rows.teams,
                pq_burn_proofs: st.pq_burn_proofs.clone(),
                roster_vouches: canonical_vouches(st),
                self_burn_commits: st.self_burn_commits.keys().copied().collect(),
                op_log: st
                    .op_log
                    .values()
                    .map(|tx| CanonicalOp::from_tx(tx, bank))
                    .collect(),
            }
        };

        let staged = state.staged.as_ref().map(|sd| CanonicalStaged {
            next_store: to_store(&sd.next_store),
            signers_used: sd.signers_used.clone(),
            commit_effects: normalize_rust_effects(&sd.commit_effects, bank),
        });

        Self {
            self_id: state.config.self_id,
            strict_pq_mac: state.config.channel_auth_mode == ChannelAuthMode::StrictPqMac,
            committed: to_store(&state.committed),
            blocked_latch: state.blocked_latch.clone(),
            staged,
        }
    }

    /// `ops_spine.qnt` `effective_roster(...).revoked`, from the shared spec mirror (`D15`).
    fn quint_roster(&self, bank: &QuintOpsKeyBank) -> quint_oracle::SpecRoster {
        let ids = |names: &[&str]| names.iter().map(|n| bank.peer(n)).collect();
        let anchors = SpecAnchors {
            members: ids(QUINT_MEMBERS),
            coordinators: ids(QUINT_COORDINATORS),
            hub_relays: ids(QUINT_HUB_RELAYS),
            vouch_candidates: ids(QUINT_VOUCH_CANDIDATES),
        };
        let mut roster = spec_roster(
            &anchors,
            &self.committed.roster_vouches,
            &self.blocked_latch,
        );
        for subj in self.committed.roll_call.keys() {
            if let SubjectKey::Guest { hub, .. } = subj {
                roster.known_hubs.insert(*hub);
            }
        }
        roster
    }

    /// Reference Quint `project_view` computed directly on a decoded Quint `CanonicalNode`.
    fn quint_project_view(&self, bank: &QuintOpsKeyBank) -> CanonicalProjectedView {
        let st = &self.committed;
        let rows = SpecRows {
            epoch_floor: st.epoch_floor,
            roll_call: st.roll_call.clone(),
            board: st.board.clone(),
            blob_pins: st.blob_pins.clone(),
            bulletins: st.bulletins.clone(),
            teams: st.teams.clone(),
        };
        let roster = self.quint_roster(bank);
        spec_project_view_hubs(
            &rows,
            &roster.revoked,
            &roster.unhubbed(),
            &roster.sidelined(),
        )
    }
}

fn rust_projected_view(state: &OpsState) -> CanonicalProjectedView {
    CanonicalProjectedView::from_rust(project_view(state))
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

fn decode_urgency(v: &Value) -> Urgency {
    match itf_tag_name(v) {
        "UrgStandard" => Urgency::Standard,
        "UrgUrgent" => Urgency::Urgent,
        "UrgEmergency" => Urgency::Emergency,
        other => panic!("unknown Quint PostUrgency tag `{other}`"),
    }
}

fn decode_task_state(v: &Value) -> TaskState {
    match itf_tag_name(v) {
        "TaskUnassigned" => TaskState::Unassigned,
        "TaskAssigned" => TaskState::Assigned,
        "TaskMatched" => TaskState::Matched,
        "TaskHold" => TaskState::Hold,
        "TaskDone" => TaskState::Done,
        other => panic!("unknown Quint TaskState tag `{other}`"),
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

fn decode_team_key(v: &Value, bank: &QuintOpsKeyBank) -> TeamKey {
    TeamKey {
        hub: bank.peer(v["hub"].as_str().expect("team hub name")),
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
        "AtomDismissQuarantined" => CanonicalAtom::DismissQuarantined {
            hub: bank.peer(val["hub"].as_str().expect("hub")),
            slot: itf_bigint_u8(&val["slot"]),
        },
        "AtomSetGuestDisposition" => CanonicalAtom::SetGuestDisposition {
            action: match itf_tag_name(&val["disp_action"]) {
                "DispKeep" => ClearQuarantineAction::Keep,
                "DispDismiss" => ClearQuarantineAction::Dismiss,
                other => panic!("unknown Quint GuestDispositionAction tag `{other}`"),
            },
            hub: bank.peer(val["hub"].as_str().expect("hub")),
            slot: itf_bigint_u8(&val["slot"]),
            target_inc: itf_bigint_u32(&val["target_inc"]),
            target_seq: itf_bigint_u64(&val["target_seq"]),
        },
        "AtomSetBulletin" => CanonicalAtom::SetBulletin {
            lamport: itf_bigint_u32(&val["lamport"]),
            msg: val["msg"].as_str().expect("msg").to_string(),
        },
        "AtomOpenPostV2" => CanonicalAtom::OpenPostV2 {
            slot: itf_bigint_u8(&val["slot"]),
            slot_inc: itf_bigint_u32(&val["slot_inc"]),
            slot_seq: itf_bigint_u32(&val["slot_seq"]),
            post_kind: decode_post_kind(&val["post_kind"]),
            q_code: itf_bigint_u8(&val["q_code"]),
            urgency: decode_urgency(&val["urgency"]),
            confirmed: val["confirmed"].as_bool().expect("confirmed"),
            place: val["place"].as_str().expect("place").to_string(),
            body: val["body"].as_str().expect("body").to_string(),
            contact: val["contact"].as_str().expect("contact").to_string(),
        },
        "AtomAssignPost" => CanonicalAtom::AssignPost {
            target_author: bank.peer(val["target_author"].as_str().expect("target_author")),
            slot: itf_bigint_u8(&val["slot"]),
            slot_inc: itf_bigint_u32(&val["slot_inc"]),
            slot_seq: itf_bigint_u32(&val["slot_seq"]),
            lamport: itf_bigint_u32(&val["lamport"]),
            state: decode_task_state(&val["state"]),
            confirmed: val["confirmed"].as_bool().expect("confirmed"),
            unit: val["unit"].as_str().expect("unit").to_string(),
        },
        "AtomTeamCheckIn" => CanonicalAtom::TeamCheckIn {
            slot: itf_bigint_u8(&val["slot"]),
            status: decode_welfare_status(&val["status"]),
            active_in_field: val["active_in_field"].as_bool().expect("active_in_field"),
            headcount: itf_bigint_u8(&val["headcount"]),
            interval_mins: itf_bigint_u8(&val["interval_mins"]),
            callsign: val["callsign"].as_str().expect("callsign").to_string(),
            sector: val["sector"].as_str().expect("sector").to_string(),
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

/// An ITF `(inc, seq)` tuple.
fn decode_version<S>(v: &Value, seq: fn(&Value) -> S) -> (u32, S) {
    let parts = v["#tup"].as_array().expect("version tuple");
    assert_eq!(parts.len(), 2, "version tuple has two parts");
    (itf_bigint_u32(&parts[0]), seq(&parts[1]))
}

fn decode_assignments(v: &Value, bank: &QuintOpsKeyBank) -> BTreeMap<PeerId, CanonicalAssignment> {
    itf_map_entries(v)
        .into_iter()
        .map(|(p, r)| {
            (
                bank.peer(p.as_str().expect("assign coordinator")),
                CanonicalAssignment {
                    target_ver: decode_version(&r["target_ver"], itf_bigint_u32),
                    inc: itf_bigint_u32(&r["inc"]),
                    seq: itf_bigint_u64(&r["seq"]),
                    lamport: itf_bigint_u32(&r["lamport"]),
                    state: decode_task_state(&r["state"]),
                    confirmed: r["confirmed"].as_bool().expect("confirmed"),
                    unit: r["unit"].as_str().expect("unit").to_string(),
                    epoch_day: itf_bigint_u32(&r["epoch_day"]),
                },
            )
        })
        .collect()
}

/// A `C18` mark register: signer to the newest version they marked.
fn decode_marks<S>(
    v: &Value,
    bank: &QuintOpsKeyBank,
    seq: fn(&Value) -> S,
) -> BTreeMap<PeerId, (u32, S)> {
    itf_map_entries(v)
        .into_iter()
        .map(|(p, ver)| {
            (
                bank.peer(p.as_str().expect("mark signer")),
                decode_version(ver, seq),
            )
        })
        .collect()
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
                dismissed_by: decode_peer_set(&r["dismissed_by"], bank),
                ver_cleared_by: decode_marks(&r["ver_cleared_by"], bank, itf_bigint_u64),
                ver_dismissed_by: decode_marks(&r["ver_dismissed_by"], bank, itf_bigint_u64),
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
                post_kind: decode_post_kind(&r["post_kind"]),
                q_code: itf_bigint_u8(&r["q_code"]),
                urgency: decode_urgency(&r["urgency"]),
                confirmed: r["confirmed"].as_bool().expect("confirmed"),
                place: r["place"].as_str().expect("place").to_string(),
                body: r["body"].as_str().expect("body").to_string(),
                contact: r["contact"].as_str().expect("contact").to_string(),
                epoch_day: itf_bigint_u32(&r["epoch_day"]),
                responders: decode_marks(&r["responders"], bank, itf_bigint_u32),
                author_closed: decode_version(&r["author_closed"], itf_bigint_u32),
                coord_closers: decode_marks(&r["coord_closers"], bank, itf_bigint_u32),
                assignments: decode_assignments(&r["assignments"], bank),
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

    let mut teams = BTreeMap::new();
    for (k, r) in itf_map_entries(&v["teams"]) {
        teams.insert(
            decode_team_key(k, bank),
            CanonicalTeamCheckIn {
                inc: itf_bigint_u32(&r["inc"]),
                seq: itf_bigint_u64(&r["seq"]),
                status: decode_welfare_status(&r["status"]),
                active_in_field: r["active_in_field"].as_bool().expect("active_in_field"),
                headcount: itf_bigint_u8(&r["headcount"]),
                interval_mins: itf_bigint_u8(&r["interval_mins"]),
                callsign: r["callsign"].as_str().expect("callsign").to_string(),
                sector: r["sector"].as_str().expect("sector").to_string(),
                epoch_day: itf_bigint_u32(&r["epoch_day"]),
                signer: bank.peer(r["signer"].as_str().expect("team signer")),
            },
        );
    }

    let pq_burn_proofs: BTreeMap<PeerId, [u8; 32]> = itf_map_entries(&v["pq_burn_proofs"])
        .into_iter()
        .map(|(t, pre)| {
            (
                bank.peer(t.as_str().expect("burn target")),
                bank.preimage(pre.as_str().expect("burn preimage label")),
            )
        })
        .collect();

    let op_log: BTreeSet<CanonicalOp> = itf_set_elems(&v["op_log"])
        .iter()
        .map(|op| decode_op(op, bank))
        .collect();

    let roster_vouches = itf_set_elems(&v["roster_vouches"])
        .iter()
        .map(|e| {
            assert_eq!(
                e["sig_valid"].as_bool(),
                Some(true),
                "Quint stored an unverified vouch"
            );
            let peer = bank.peer(e["peer"].as_str().expect("peer"));
            let commit = e["commit"].as_str().expect("commit");
            CanonicalVouch {
                voucher: bank.peer(e["voucher"].as_str().expect("voucher")),
                peer,
                is_coord: e["is_coord"].as_bool().expect("is_coord"),
                is_hub: e["is_hub"].as_bool().expect("is_hub"),
                pq_burn_commit: (!commit.is_empty()).then(|| bank.burn_commit(peer, commit)),
            }
        })
        .collect();

    let self_burn_commits = itf_set_elems(&v["self_burn_commits"])
        .iter()
        .map(|c| {
            let peer = bank.peer(c["peer"].as_str().expect("peer"));
            let commit = c["commit"].as_str().expect("commit");
            (peer, bank.burn_commit(peer, commit))
        })
        .collect();

    CanonicalStore {
        epoch_floor: itf_bigint_u32(&v["epoch_floor"]),
        local_inc: itf_bigint_u32(&v["local_inc"]),
        local_seq: itf_bigint_u64(&v["local_seq"]),
        roll_call,
        board,
        blob_pins,
        bulletins,
        teams,
        pq_burn_proofs,
        roster_vouches,
        self_burn_commits,
        op_log,
    }
}

fn decode_peer_set(v: &Value, bank: &QuintOpsKeyBank) -> BTreeSet<PeerId> {
    itf_set_elems(v)
        .iter()
        .map(|p| bank.peer(p.as_str().expect("principal name")))
        .collect()
}

fn decode_effects(v: &Value, bank: &QuintOpsKeyBank) -> BTreeSet<CanonicalEffect> {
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
                "BroadcastPqBurn" => {
                    CanonicalEffect::BroadcastPqBurn(bank.peer(val.as_str().expect("burn target")))
                }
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
                        "PeerRevokedPq" => OpsAlarmReason::PeerRevokedPq,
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
            Some(CanonicalStaged {
                next_store: decode_store(&sv["next_store"], bank),
                signers_used: decode_peer_set(&sv["signers_used"], bank),
                commit_effects: decode_effects(&sv["commit_effects"], bank),
            })
        }
        other => panic!("unknown Quint StagedOps tag `{other}`"),
    };

    CanonicalNode {
        self_id,
        strict_pq_mac: v["strict_pq_mac"].as_bool().expect("strict_pq_mac"),
        committed,
        blocked_latch,
        staged,
    }
}

// ============================================================================
// Transition Inference & Step-by-Step Two-Island Replay Driver
// ============================================================================

/// Which inferred `lantern_ops::step` transitions a replay exercised (non-vacuity evidence).
#[derive(Debug, Default)]
struct ReplayStats {
    transitions: BTreeMap<&'static str, usize>,
}

impl ReplayStats {
    fn hit(&mut self, kind: &'static str) {
        *self.transitions.entry(kind).or_default() += 1;
    }

    /// Count each wire atom kind carried by a replayed transaction.
    fn hit_atoms(&mut self, tx: &SignedOpsTxV1) {
        for atom in &tx.atoms {
            self.hit(match atom {
                OpsAtomWire::MemberCheckIn { .. } => "atom:MemberCheckIn",
                OpsAtomWire::GuestCheckIn { .. } => "atom:GuestCheckIn",
                OpsAtomWire::OpenPost { .. } => "atom:OpenPost",
                OpsAtomWire::MarkAnswered { .. } => "atom:MarkAnswered",
                OpsAtomWire::ClosePost { .. } => "atom:ClosePost",
                OpsAtomWire::PinBlob { .. } => "atom:PinBlob",
                OpsAtomWire::DismissQuarantined { .. } => "atom:DismissQuarantined",
                OpsAtomWire::SetBulletin { .. } => "atom:SetBulletin",
                OpsAtomWire::SetGuestDisposition { .. } => "atom:SetGuestDisposition",
                OpsAtomWire::OpenPostV2 { .. } => "atom:OpenPostV2",
                OpsAtomWire::AssignPost { .. } => "atom:AssignPost",
                OpsAtomWire::TeamCheckIn { .. } => "atom:TeamCheckIn",
            });
        }
    }

    fn count(&self, kind: &str) -> usize {
        self.transitions.get(kind).copied().unwrap_or(0)
    }

    fn merge(&mut self, other: &Self) {
        for (k, v) in &other.transitions {
            *self.transitions.entry(k).or_default() += v;
        }
    }
}

struct NodeStepTarget<'a> {
    label: &'a str,
    step_idx: usize,
    prev_q: &'a CanonicalNode,
    next_q: &'a CanonicalNode,
    expected_effs: &'a BTreeSet<CanonicalEffect>,
}

impl NodeStepTarget<'_> {
    /// Assert that Rust reached exactly the Quint post-state with exactly the Quint effects.
    fn assert_conforms(
        &self,
        what: &str,
        post: &OpsState,
        effs: &BTreeSet<CanonicalEffect>,
        bank: &QuintOpsKeyBank,
    ) {
        let (label, step_idx) = (self.label, self.step_idx);
        assert_eq!(
            effs, self.expected_effs,
            "{label} step {step_idx}: {what} effect mismatch"
        );
        let actual = CanonicalNode::from_rust(post, bank);
        if actual != *self.next_q {
            panic!(
                "{label} step {step_idx}: {what} state mismatch (Rust vs Quint):\n{}",
                describe_node_diff(&actual, self.next_q, bank)
            );
        }
    }
}

/// Human-readable field-level diff between a Rust-projected node and its Quint counterpart.
fn describe_node_diff(
    rust: &CanonicalNode,
    quint: &CanonicalNode,
    bank: &QuintOpsKeyBank,
) -> String {
    fn store_diff(
        tag: &str,
        r: &CanonicalStore,
        q: &CanonicalStore,
        bank: &QuintOpsKeyBank,
        out: &mut Vec<String>,
    ) {
        let show_op = |op: &CanonicalOp| {
            format!(
                "{}@({},{}) ep{} {:?}",
                bank.name_of(&op.signer),
                op.inc,
                op.seq,
                op.epoch_day,
                op.atoms
            )
        };
        for op in r.op_log.difference(&q.op_log) {
            out.push(format!("{tag}.op_log: Rust-only {}", show_op(op)));
        }
        for op in q.op_log.difference(&r.op_log) {
            out.push(format!("{tag}.op_log: Quint-only {}", show_op(op)));
        }
        macro_rules! field {
            ($f:ident) => {
                if r.$f != q.$f {
                    out.push(format!(
                        "{tag}.{}: Rust {:?} != Quint {:?}",
                        stringify!($f),
                        r.$f,
                        q.$f
                    ));
                }
            };
        }
        field!(epoch_floor);
        field!(local_inc);
        field!(local_seq);
        field!(roll_call);
        field!(board);
        field!(blob_pins);
        field!(bulletins);
        field!(teams);
        field!(pq_burn_proofs);
        field!(roster_vouches);
        field!(self_burn_commits);
    }
    let mut out = Vec::new();
    if rust.blocked_latch != quint.blocked_latch {
        out.push(format!(
            "blocked_latch: Rust {:?} != Quint {:?}",
            rust.blocked_latch, quint.blocked_latch
        ));
    }
    if rust.strict_pq_mac != quint.strict_pq_mac {
        out.push("strict_pq_mac differs".into());
    }
    store_diff(
        "committed",
        &rust.committed,
        &quint.committed,
        bank,
        &mut out,
    );
    match (&rust.staged, &quint.staged) {
        (None, None) => {}
        (Some(r), Some(q)) => {
            store_diff("staged", &r.next_store, &q.next_store, bank, &mut out);
            if r.signers_used != q.signers_used {
                out.push(format!(
                    "staged.signers_used: Rust {:?} != Quint {:?}",
                    r.signers_used, q.signers_used
                ));
            }
            if r.commit_effects != q.commit_effects {
                out.push(format!(
                    "staged.commit_effects: Rust {:?} != Quint {:?}",
                    r.commit_effects, q.commit_effects
                ));
            }
        }
        (r, q) => out.push(format!(
            "staged: Rust {} != Quint {}",
            if r.is_some() { "Some" } else { "None" },
            if q.is_some() { "Some" } else { "None" }
        )),
    }
    out.join("\n")
}

impl CanonicalNode {
    /// The store a node would hold after its pending WAL delta commits.
    fn pending_store(&self) -> &CanonicalStore {
        self.staged
            .as_ref()
            .map_or(&self.committed, |sd| &sd.next_store)
    }
}

/// Run a sequence of events through `lantern_ops::step`, unioning their normalized effects.
fn step_all(
    cur: &OpsState,
    events: Vec<OpsEvent>,
    bank: &QuintOpsKeyBank,
) -> (OpsState, BTreeSet<CanonicalEffect>) {
    let mut st = cur.clone();
    let mut all = BTreeSet::new();
    for ev in events {
        let (next, effs) = step_ops(&st, ev);
        all.extend(normalize_rust_effects(&effs, bank));
        st = next;
    }
    (st, all)
}

/// Infer the exact `OpsEvent` sequence that drove `prev -> expected_next` with `expected_effects`
/// on a single node, execute `lantern_ops::step`, and verify exact state + effect conformance.
fn replay_single_node_step(
    target: &NodeStepTarget<'_>,
    cur_rust: &OpsState,
    peer_rust: &OpsState,
    bank: &QuintOpsKeyBank,
    stats: &mut ReplayStats,
) -> OpsState {
    let label = target.label;
    let step_idx = target.step_idx;
    let prev_q = target.prev_q;
    let next_q = target.next_q;
    let expected_effs = target.expected_effs;

    // 1. D14 `ReceivePqBurn` (Arm 7b), optionally preceded by an anti-entropy op repair batch on
    //    the same island (Arm 6 folds `node_receive_batch` then `node_receive_pq_burn` per target).
    let new_burns: Vec<PeerId> = next_q
        .pending_store()
        .pq_burn_proofs
        .keys()
        .filter(|t| !prev_q.pending_store().pq_burn_proofs.contains_key(*t))
        .copied()
        .collect();
    if !new_burns.is_empty() {
        assert!(
            prev_q.staged.is_none(),
            "{label} step {step_idx}: Quint only burns from an unstaged island"
        );
        let mut events = Vec::new();
        let new_ops: Vec<SignedOpsTxV1> = next_q
            .pending_store()
            .op_log
            .difference(&prev_q.committed.op_log)
            .map(|op| bank.materialize_tx(op))
            .collect();
        if !new_ops.is_empty() {
            stats.hit("receive_ops_batch");
            new_ops.iter().for_each(|tx| stats.hit_atoms(tx));
            events.push(OpsEvent::ReceiveOpsBatch {
                carrier: peer_rust.config.self_id,
                carrier_sig_valid: true,
                ops: new_ops,
            });
        }
        for t in new_burns {
            stats.hit("receive_pq_burn");
            let preimage = next_q.pending_store().pq_burn_proofs[&t];
            events.push(OpsEvent::ReceivePqBurn {
                target: t,
                preimage,
            });
        }
        let (post, effs) = step_all(cur_rust, events, bank);
        target.assert_conforms("ReceivePqBurn", &post, &effs, bank);
        return post;
    }

    // 2. BlockPeer (can happen on both east & west simultaneously in Arm 5 / F2 / Arm 8c).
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
        stats.hit("block_peer");
        let (post, effs) = step_all(cur_rust, vec![OpsEvent::BlockPeer { peer: added[0] }], bank);
        target.assert_conforms("BlockPeer", &post, &effs, bank);
        return post;
    }

    // 3. Staged -> None (DiskCommitOk or DiskCommitFail).
    if prev_q.staged.is_some() && next_q.staged.is_none() {
        let is_fail = expected_effs.contains(&CanonicalEffect::EmitOpsAlarm(
            OpsAlarmReason::DiskCommitFailed,
        ));
        let ev = if is_fail {
            stats.hit("disk_commit_fail");
            OpsEvent::DiskCommitFail
        } else {
            stats.hit("disk_commit_ok");
            OpsEvent::DiskCommitOk
        };
        let (post, effs) = step_all(cur_rust, vec![ev], bank);
        target.assert_conforms("DiskCommit", &post, &effs, bank);
        return post;
    }

    // 4. None -> Staged (AdvanceEpoch, ConfirmEpochJump, RecoverIncarnation, LocalPublishTx, or ReceiveOpsBatch).
    if prev_q.staged.is_none()
        && let Some(sd) = &next_q.staged
    {
        let ev = if sd.next_store.roster_vouches != prev_q.committed.roster_vouches
            || sd.next_store.self_burn_commits != prev_q.committed.self_burn_commits
        {
            // `D15` / `C16` `ReceiveRosterVouch`: at most one joined edge (a duplicate upgrade or a
            // cap eviction may also drop one), at most one self-signed burn commitment, and
            // nothing else changes.
            let added: Vec<&CanonicalVouch> = sd
                .next_store
                .roster_vouches
                .difference(&prev_q.committed.roster_vouches)
                .collect();
            let commits: Vec<&(PeerId, [u8; 32])> = sd
                .next_store
                .self_burn_commits
                .difference(&prev_q.committed.self_burn_commits)
                .collect();
            let vouch = match (added.as_slice(), commits.as_slice()) {
                ([edge], []) => (*edge).clone(),
                ([edge], [(peer, commit)]) => {
                    assert_eq!((edge.voucher, edge.peer), (*peer, *peer));
                    assert_eq!(edge.pq_burn_commit, Some(*commit));
                    (*edge).clone()
                }
                // The vouch lost the edge join or was cut by the cap; its commitment still counts.
                ([], [(peer, commit)]) => CanonicalVouch {
                    voucher: *peer,
                    peer: *peer,
                    is_coord: true,
                    is_hub: false,
                    pq_burn_commit: Some(*commit),
                },
                _ => panic!("{label} step {step_idx}: one vouch cannot cause this change"),
            };
            let mut only_vouch = prev_q.committed.clone();
            only_vouch.roster_vouches = sd.next_store.roster_vouches.clone();
            only_vouch.self_burn_commits = sd.next_store.self_burn_commits.clone();
            assert_eq!(
                only_vouch, sd.next_store,
                "{label} step {step_idx}: ReceiveRosterVouch changes only edges and commitments"
            );
            if vouch.pq_burn_commit.is_some() {
                stats.hit("vouch_with_burn_commit");
            }
            OpsEvent::ReceiveRosterVouch {
                vouch: bank.sign_vouch(&vouch),
            }
        } else if sd.next_store.epoch_floor > prev_q.committed.epoch_floor {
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
        } else if let [op] = sd.commit_broadcasts().as_slice() {
            OpsEvent::LocalPublishTx {
                tx: bank.materialize_tx(op),
            }
        } else if sd.next_store.op_log == prev_q.committed.op_log
            && sd.next_store.local_inc == prev_q.committed.local_inc + 1
            && sd.next_store.local_seq == 0
        {
            OpsEvent::RecoverIncarnation
        } else {
            assert!(
                sd.commit_effects.is_empty(),
                "{label} step {step_idx}: unexpected staged commit effects {:?}",
                sd.commit_effects
            );
            let ops_to_send: Vec<SignedOpsTxV1> = sd
                .next_store
                .op_log
                .difference(&prev_q.committed.op_log)
                .map(|op| bank.materialize_tx(op))
                .collect();
            assert!(
                !ops_to_send.is_empty(),
                "{label} step {step_idx}: Quint staged a ReceiveOpsBatch that adds no op \
                 (Rust H-5 never stages an unchanged store)"
            );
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

        stats.hit(match &ev {
            OpsEvent::AdvanceEpoch { .. } => "advance_epoch",
            OpsEvent::ConfirmEpochJump { .. } => "confirm_epoch_jump",
            OpsEvent::LocalPublishTx { .. } => "local_publish",
            OpsEvent::RecoverIncarnation => "recover_incarnation",
            OpsEvent::ReceiveRosterVouch { .. } => "receive_roster_vouch",
            _ => "receive_ops_batch",
        });
        match &ev {
            OpsEvent::ReceiveOpsBatch { ops, .. } => ops.iter().for_each(|tx| stats.hit_atoms(tx)),
            OpsEvent::LocalPublishTx { tx } => stats.hit_atoms(tx),
            _ => {}
        }
        let (post, effs) = step_all(cur_rust, vec![ev.clone()], bank);
        target.assert_conforms(&format!("staged {ev:?}"), &post, &effs, bank);
        return post;
    }

    // 5. F-01 `node_compact_op_log` (Arm 8a mode 2): unstaged, only `op_log` shrinks.
    if prev_q.staged.is_none()
        && next_q.staged.is_none()
        && next_q.committed.op_log != prev_q.committed.op_log
    {
        assert!(
            next_q.committed.op_log.is_subset(&prev_q.committed.op_log),
            "{label} step {step_idx}: unstaged op_log change must be a compaction"
        );
        assert!(
            expected_effs.is_empty(),
            "{label} step {step_idx}: compaction is effect-free"
        );
        stats.hit("compact_op_log");
        let mut post = cur_rust.clone();
        // `D15` + `C19`: compaction purges blocked signers and keeps dormant ops.
        let eff = post.effective_roster();
        let eff_cfg = eff.apply_to(&post.config);
        let blocked = post.blocked_latch.clone();
        compact_op_log(&mut post.committed, &blocked, &eff.revoked, &eff_cfg);
        target.assert_conforms("compact_op_log", &post, &BTreeSet::new(), bank);
        return post;
    }

    // 6. Unchanged node state: check EpochSpikeQuarantined or SendRepairBatch anti-entropy!
    assert_eq!(
        *next_q, *prev_q,
        "{label} step {step_idx}: unexpected state transition"
    );

    // Idempotent re-latch: `BlockPeer` of an already-blocked peer still emits `PersistOpsDelta`.
    if expected_effs.len() == 1 && expected_effs.contains(&CanonicalEffect::PersistOpsDelta) {
        stats.hit("re_block_peer");
        let mut post = None;
        for &peer in &prev_q.blocked_latch {
            let (p, effs) = step_all(cur_rust, vec![OpsEvent::BlockPeer { peer }], bank);
            target.assert_conforms("re-BlockPeer", &p, &effs, bank);
            assert_eq!(
                &p, cur_rust,
                "{label} step {step_idx}: re-BlockPeer mutated state"
            );
            post = Some(p);
        }
        return post.unwrap_or_else(|| {
            panic!(
                "{label} step {step_idx}: PersistOpsDelta with no state change and nothing blocked"
            )
        });
    }

    if expected_effs.contains(&CanonicalEffect::EmitOpsAlarm(
        OpsAlarmReason::EpochSpikeQuarantined,
    )) {
        stats.hit("epoch_spike_quarantined");
        let spike_epoch = cur_rust
            .committed
            .epoch_floor
            .saturating_add(cur_rust.config.max_epoch_step_days + 100);
        let (post, effs) = step_all(
            cur_rust,
            vec![OpsEvent::AdvanceEpoch {
                observed_epoch: spike_epoch,
            }],
            bank,
        );
        assert_eq!(
            post, *cur_rust,
            "{label} step {step_idx}: clock spike mutated state"
        );
        assert_eq!(
            &effs, expected_effs,
            "{label} step {step_idx}: clock spike alarm mismatch"
        );
        return post;
    }

    if let Some(CanonicalEffect::SendRepairBatch(expected_missing)) = expected_effs
        .iter()
        .find(|e| matches!(e, CanonicalEffect::SendRepairBatch(_)))
    {
        stats.hit("sync_digest_repair");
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
        let mut sent = BTreeSet::new();
        for e in &effs {
            match e {
                OpsEffect::SendRepairBatch { missing_ops, .. } => {
                    sent.extend(missing_ops.iter().map(|tx| CanonicalOp::from_tx(tx, bank)));
                }
                // D14 burn repair: Quint models it on the receiving island (Arm 6 fold); the
                // sender may only relay burns it has itself committed.
                OpsEffect::BroadcastPqBurn(burn) => assert_eq!(
                    cur_rust.committed.pq_burn_proofs.get(&burn.target),
                    Some(&burn.preimage),
                    "{label} step {step_idx}: repair relayed an uncommitted PQ burn"
                ),
                other => panic!("{label} step {step_idx}: unexpected sync effect {other:?}"),
            }
        }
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
                sent.is_empty(),
                "{label} step {step_idx}: expected empty repair when bucket digests match"
            );
        }
        let peer_ops: BTreeSet<CanonicalOp> = peer_rust
            .committed
            .op_log
            .values()
            .map(|tx| CanonicalOp::from_tx(tx, bank))
            .collect();
        if expected_missing.is_empty() {
            // Symmetric 8-bucket XOR sketch may differ if `peer_rust` holds extra ops in bucket `k`;
            // in that case any sent op from `cur_rust` MUST already be known to `peer_rust` (idempotent).
            assert!(
                sent.is_subset(&peer_ops),
                "{label} step {step_idx}: unexpected non-subset repair when expected_missing is empty"
            );
        } else {
            // Quint names ops by `op_id`, so one signed message can have two names there
            // (`ana_inc2_help_0` and `ana_local_sos`). Rust never resends what the peer holds.
            for op in expected_missing.difference(&peer_ops) {
                assert!(
                    sent.contains(op),
                    "{label} step {step_idx}: salted SyncDigestV1 repair missed required op {op:?}"
                );
            }
        }
        return post;
    }

    assert!(
        expected_effs.is_empty(),
        "{label} step {step_idx}: unmatched no-op effects {expected_effs:?}"
    );
    stats.hit("noop");
    cur_rust.clone()
}

/// `D14` `StrictPqMac` gate (Arm 7a, `node_receive_batch_pq` with `pq_mac_valid == false`): a
/// quantum adversary that forges a *valid* Ed25519 signature still cannot inject a bare `0x21`
/// frame, because `decode_wire_frame_with_auth` rejects it before `step` ever runs; the same
/// frame sealed under the Flock's `0x26` channel MAC is accepted.
fn assert_strict_pq_mac_rejects_quantum_forger(state: &OpsState, bank: &QuintOpsKeyBank) {
    assert_eq!(state.config.channel_auth_mode, ChannelAuthMode::StrictPqMac);
    let quantum_op = CanonicalOp {
        signer: bank.peer("ana"),
        inc: 99,
        seq: 99,
        epoch_day: 105,
        atoms: vec![CanonicalAtom::MemberCheckIn {
            status: WelfareStatus::Safe,
        }],
        author_sig_valid: true,
    };
    let bare = bank
        .materialize_tx(&quantum_op)
        .encode()
        .expect("encode quantum-forged tx");
    let key = bank.pq_channel_mac_key();
    assert!(
        matches!(
            decode_wire_frame_with_auth(&bare, state.config.channel_auth_mode, Some(&key)),
            Err(WireError::PqChannelAuthRequired)
        ),
        "StrictPqMac accepted a bare 0x21 frame from a quantum Ed25519 forger"
    );
    let sealed = seal_pq_auth_frame(&key, &bare).expect("seal 0x26 frame");
    let (_, authed) =
        decode_wire_frame_with_auth(&sealed, state.config.channel_auth_mode, Some(&key))
            .expect("valid 0x26 PqChannelAuthV1 frame must decode");
    assert!(authed, "0x26 frame must report channel authentication");
    let mut tampered = sealed;
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert!(
        decode_wire_frame_with_auth(&tampered, state.config.channel_auth_mode, Some(&key)).is_err(),
        "tampered 0x26 MAC must be rejected"
    );
}

/// `ops_spine.qnt` `live_principal_view`: the projection without rows of revoked principals.
fn live_principal_view(state: &OpsState) -> ProjectedView {
    let eff = state.effective_roster();
    let live_subject = |s: &SubjectKey| match s {
        SubjectKey::Member(p) => !eff.revoked.contains(p),
        SubjectKey::Guest { hub, .. } => !eff.revoked.contains(hub) && eff.hub_relays.contains(hub),
    };
    let mut v = project_view(state);
    v.roll_call_view.retain(|k, _| live_subject(k));
    v.roll_call_sorted.retain(|r| live_subject(&r.subject));
    v.board_view.retain(|k, _| !eff.revoked.contains(&k.author));
    v.board_sorted
        .retain(|p| !eff.revoked.contains(&p.key.author));
    v.blob_view.retain(|_, b| !b.active_pinners.is_empty());
    v.blob_sorted.retain(|b| !b.active_pinners.is_empty());
    v.teams_view.retain(|k, _| !eff.revoked.contains(&k.hub));
    v.teams_sorted.retain(|t| !eff.revoked.contains(&t.key.hub));
    v
}

/// Project Rust effects onto the Quint effect set. Every variant maps explicitly (no wildcard,
/// no silent drop) except the documented informational `IncarnationAutoBumped` alarm.
fn normalize_rust_effects(effs: &[OpsEffect], bank: &QuintOpsKeyBank) -> BTreeSet<CanonicalEffect> {
    let mut out = BTreeSet::new();
    for e in effs {
        let canon = match e {
            OpsEffect::PersistOpsDelta => CanonicalEffect::PersistOpsDelta,
            OpsEffect::BroadcastOpsFrame(tx) => {
                CanonicalEffect::BroadcastOpsFrame(CanonicalOp::from_tx(tx, bank))
            }
            OpsEffect::BroadcastPqBurn(burn) => {
                assert_eq!(
                    burn.flock_tag,
                    lantern_ops::FlockTag::derive(&QUINT_SPINE5_CHANNEL_ID),
                    "BroadcastPqBurn bound to the wrong Flock"
                );
                // Only a preimage opening a Desk or self-signed commitment may ever be relayed.
                let label = bank.preimage_label(&burn.preimage);
                assert!(
                    QUINT_PQ_BURN_PREIMAGES
                        .iter()
                        .chain(QUINT_SELF_SIGNED_BURN_PREIMAGES)
                        .any(|&(t, l)| bank.peer(t) == burn.target && l == label),
                    "BroadcastPqBurn relayed an unverified preimage `{label}`"
                );
                CanonicalEffect::BroadcastPqBurn(burn.target)
            }
            OpsEffect::SendRepairBatch { missing_ops, .. } => CanonicalEffect::SendRepairBatch(
                missing_ops
                    .iter()
                    .map(|tx| CanonicalOp::from_tx(tx, bank))
                    .collect(),
            ),
            OpsEffect::EmitOpsAlarm(OpsAlarmReason::IncarnationAutoBumped) => {
                // Rust emits an informational `IncarnationAutoBumped` alarm on self-op auto-bump;
                // `ops_spine.qnt` models the state bump without an extra alarm variant.
                continue;
            }
            OpsEffect::EmitOpsAlarm(reason) => {
                // Alarms carry no subject, so two burns saved by one write raise the same alarm
                // twice. The model's effects are a set: both count as one.
                out.insert(CanonicalEffect::EmitOpsAlarm(*reason));
                continue;
            }
        };
        assert!(out.insert(canon), "duplicate Rust effect {e:?} in one step");
    }
    out
}

/// Replay a Quint Spine 5 ITF JSON string step-by-step against `lantern_ops::step` and
/// `lantern_ops::project_view`, verifying both `east` (`ana`) and `west` (`bo`) states,
/// effects, and projected views at every step.
fn replay_spine5_ops_itf_str(raw: &str) -> ReplayOutcome {
    let env: RawItfEnvelope = serde_json::from_str(raw).expect("valid Spine 5 ITF JSON");
    assert!(env.states.len() >= 2, "expected at least 2 states in ITF");

    let bank = QuintOpsKeyBank::new();
    let mut stats = ReplayStats::default();
    let mut cur_east = bank.initial_state("ana");
    let mut cur_west = bank.initial_state("bo");
    let ids = |names: &[&str]| names.iter().map(|n| bank.peer(n)).collect();
    let mut oracle = SpineSpecOracle::new(
        SpecAnchors {
            members: ids(QUINT_MEMBERS),
            coordinators: ids(QUINT_COORDINATORS),
            hub_relays: ids(QUINT_HUB_RELAYS),
            vouch_candidates: ids(QUINT_VOUCH_CANDIDATES),
        },
        &[cur_east.clone(), cur_west.clone()],
    );
    oracle.assert_all(&[cur_east.clone(), cur_west.clone()]);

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
        prev_q_east.quint_project_view(&bank)
    );
    assert_eq!(
        rust_projected_view(&cur_west),
        prev_q_west.quint_project_view(&bank)
    );

    for (idx, step_val) in env.states.iter().enumerate().skip(1) {
        // Arm 7a witness: the strict channel MAC just blocked a quantum forger on East.
        if itf_flag_flipped(
            &env.states[idx - 1],
            step_val,
            "d14_obs",
            "seen_quantum_forger_blocked",
        ) {
            assert_strict_pq_mac_rejects_quantum_forger(&cur_east, &bank);
            stats.hit("strict_pq_mac_gate");
        }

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
            &mut stats,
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
            &mut stats,
        );

        assert_eq!(
            rust_projected_view(&next_rust_east),
            next_q_east.quint_project_view(&bank),
            "Spine 5 east project_view mismatch at step {idx}"
        );
        assert_eq!(
            rust_projected_view(&next_rust_west),
            next_q_west.quint_project_view(&bank),
            "Spine 5 west project_view mismatch at step {idx}"
        );

        // P1(b), as `inv_p1_convergence`: identical op_log, vouch edges, blocked_latch and
        // epoch_floor => identical views of live principals. Quarantined residue of revoked ones
        // may differ (`F3`).
        if next_rust_east.staged.is_none()
            && next_rust_west.staged.is_none()
            && next_rust_east.blocked_latch == next_rust_west.blocked_latch
            && next_rust_east.committed.epoch_floor == next_rust_west.committed.epoch_floor
            && next_rust_east.committed.op_log == next_rust_west.committed.op_log
            && next_rust_east.committed.roster_vouches == next_rust_west.committed.roster_vouches
        {
            assert_eq!(
                live_principal_view(&next_rust_east),
                live_principal_view(&next_rust_west),
                "Spine 5 P1 convergence violation at step {idx}"
            );
        }

        // C4: an incarnation bump (backup restore or self-op auto-bump) reached committed state.
        for (cur, next) in [(&cur_east, &next_rust_east), (&cur_west, &next_rust_west)] {
            if next.committed.local_inc > cur.committed.local_inc {
                stats.hit("committed_incarnation_bump");
            }
        }

        cur_east = next_rust_east;
        cur_west = next_rust_west;
        oracle.ghosts[0]
            .ever_blocked
            .extend(cur_east.blocked_latch.iter().copied());
        oracle.ghosts[0]
            .applied
            .extend(cur_east.committed.op_log.clone());
        oracle.ghosts[1]
            .ever_blocked
            .extend(cur_west.blocked_latch.iter().copied());
        oracle.ghosts[1]
            .applied
            .extend(cur_west.committed.op_log.clone());
        oracle.assert_all(&[cur_east.clone(), cur_west.clone()]);
        prev_q_east = next_q_east;
        prev_q_west = next_q_west;
    }

    ReplayOutcome {
        vars: env.vars,
        states: env.states.len(),
        stats,
    }
}

struct ReplayOutcome {
    vars: Vec<String>,
    states: usize,
    stats: ReplayStats,
}

/// True when the boolean record field `var.field` flips `false -> true` between two ITF states.
/// Absent fields (pre-`D14` traces) never flip.
fn itf_flag_flipped(prev: &Value, next: &Value, var: &str, field: &str) -> bool {
    let get = |s: &Value| {
        s.get(var)
            .and_then(|v| v.get(field))
            .and_then(Value::as_bool)
    };
    get(prev) == Some(false) && get(next) == Some(true)
}

fn replay_spine5_ops_itf_file(path: &Path) -> ReplayOutcome {
    let raw = std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    replay_spine5_ops_itf_str(&raw)
}

/// Deterministic dual-rejection suite verifying `assert_rejected_unchanged` across Spine 5
/// silent-drop, all-or-nothing, and quarantine paths (`P2`, `P4`, `P6`, `C1`–`C3`, `C7`, `F2`).
fn verify_spine5_dual_rejection_suite() {
    let bank = QuintOpsKeyBank::new();
    let s0 = bank.initial_state("ana");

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

    // Non-coordinator member attempting an `AssignPost` (`F5`, `C20`).
    let member_assign_tx = SignedOpsTxV1::sign(
        bank.keypair("carol"),
        &QUINT_SPINE5_CHANNEL_ID,
        1,
        2,
        100,
        vec![OpsAtomWire::AssignPost {
            target_author_prefix: bank.peer("ana").prefix8(),
            slot: 0,
            slot_inc: 1,
            slot_seq: 1,
            lamport: 1,
            state: TaskState::Assigned,
            confirmed: true,
            unit: "eng1".into(),
        }],
    )
    .unwrap();

    // `TeamCheckIn` exceeding `max_teams_per_hub` (`2` in `quint_spine5`, `P5`).
    let oob_team_tx = SignedOpsTxV1::sign(
        bank.keypair("hub1"),
        &QUINT_SPINE5_CHANNEL_ID,
        1,
        2,
        100,
        vec![OpsAtomWire::TeamCheckIn {
            slot: 2,
            status: WelfareStatus::Safe,
            active_in_field: true,
            headcount: 3,
            interval_mins: 15,
            geo: None,
            callsign: "sar3".into(),
            sector: "ridge".into(),
        }],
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
        // Non-coordinator signing AssignPost (`F5`, `C20`)
        OpsEvent::ReceiveOpsBatch {
            carrier: bank.peer("carol"),
            carrier_sig_valid: true,
            ops: vec![member_assign_tx],
        },
        // Out-of-bounds TeamCheckIn slot (`P5`)
        OpsEvent::ReceiveOpsBatch {
            carrier: bank.peer("hub1"),
            carrier_sig_valid: true,
            ops: vec![oob_team_tx],
        },
    ];

    for ev in &silent_rejections {
        assert_rejected_unchanged(&s0, ev);
        let (_, effs) = step_ops(&s0, ev.clone());
        assert!(effs.is_empty(), "expected 0 effects for rejected {ev:?}");
    }

    // D14 burn rejections (`OM22`): a wrong preimage, a preimage for a principal with no registered
    // commitment, and a cross-target preimage never latch, stage, or emit anything.
    let burn_rejections = [
        OpsEvent::ReceivePqBurn {
            target: bank.peer("hub1"),
            preimage: bank.preimage("wrong_preimage"),
        },
        OpsEvent::ReceivePqBurn {
            target: bank.peer("hub1"),
            preimage: bank.preimage("preimage_hub2"),
        },
        OpsEvent::ReceivePqBurn {
            target: bank.peer("ana"),
            preimage: bank.preimage("preimage_hub1"),
        },
    ];
    for ev in &burn_rejections {
        assert_rejected_unchanged(&s0, ev);
        let (_, effs) = step_ops(&s0, ev.clone());
        assert!(effs.is_empty(), "expected 0 effects for rejected {ev:?}");
    }
    // A valid burn latches immediately, stages, and only relays the burn after `DiskCommitOk`;
    // replaying the same burn once committed is a silent no-op.
    let valid_burn = OpsEvent::ReceivePqBurn {
        target: bank.peer("hub1"),
        preimage: bank.preimage("preimage_hub1"),
    };
    let (s_burn, burn_effs) = step_ops(&s0, valid_burn.clone());
    assert_eq!(burn_effs, vec![OpsEffect::PersistOpsDelta]);
    assert!(s_burn.blocked_latch.contains(&bank.peer("hub1")));
    let (s_burned, commit_effs) = step_ops(&s_burn, OpsEvent::DiskCommitOk);
    assert_eq!(
        normalize_rust_effects(&commit_effs, &bank),
        BTreeSet::from([
            CanonicalEffect::BroadcastPqBurn(bank.peer("hub1")),
            CanonicalEffect::EmitOpsAlarm(OpsAlarmReason::PeerRevokedPq),
        ])
    );
    assert_rejected_unchanged(&s_burned, &valid_burn);
    let (_, replay_effs) = step_ops(&s_burned, valid_burn);
    assert!(
        replay_effs.is_empty(),
        "replayed committed burn must be silent"
    );

    // D14 StrictPqMac (`OM24`): a bare 0x21 frame from a quantum Ed25519 forger never decodes.
    assert_strict_pq_mac_rejects_quantum_forger(&s0, &bank);

    // D15 `ReceiveRosterVouch` rejections: forged signature, non-coordinator voucher, foreign
    // channel, and a voucher burned before the vouch arrives.
    let edge = |voucher: &str, peer: &str, is_coord: bool| CanonicalVouch {
        voucher: bank.peer(voucher),
        peer: bank.peer(peer),
        is_coord,
        is_hub: false,
        pq_burn_commit: None,
    };
    let vouch_ev = |v: RosterVouchV1| OpsEvent::ReceiveRosterVouch { vouch: v };
    let eve_mia = bank.sign_vouch(&edge("eve", "mia", false));
    let mut forged_vouch = eve_mia.clone();
    forged_vouch.sig[0] ^= 0x55;
    let foreign_vouch = RosterVouchV1::sign(
        bank.keypair("eve"),
        b"other-flock-chan",
        bank.peer("mia"),
        false,
        false,
        None,
    )
    .unwrap();
    let (s_eve_burned, _) = step_all(
        &s0,
        vec![OpsEvent::ReceivePqBurn {
            target: bank.peer("eve"),
            preimage: bank.preimage("preimage_eve"),
        }],
        &bank,
    );
    let (s_nik_blocked, _) = step_all(
        &s0,
        vec![OpsEvent::BlockPeer {
            peer: bank.peer("nik"),
        }],
        &bank,
    );
    for (st, ev) in [
        (&s0, vouch_ev(forged_vouch)),
        (&s0, vouch_ev(bank.sign_vouch(&edge("ana", "nik", false)))),
        (&s0, vouch_ev(foreign_vouch)),
        (&s_eve_burned, vouch_ev(eve_mia.clone())),
        // `mia` is no coordinator until an `is_coord` edge lands (no transitive authority yet).
        (&s0, vouch_ev(bank.sign_vouch(&edge("mia", "nik", false)))),
    ] {
        assert_rejected_unchanged(st, &ev);
        assert!(step_ops(st, ev).1.is_empty());
    }
    // C14: a vouch for a blocked peer is stored like any other, yet never makes the peer live.
    let (s_nik_vouched, _) = step_all(
        &s_nik_blocked,
        vec![
            vouch_ev(bank.sign_vouch(&edge("dana", "nik", false))),
            OpsEvent::DiskCommitOk,
        ],
        &bank,
    );
    assert_eq!(s_nik_vouched.committed.roster_vouches.len(), 1);
    assert!(s_nik_vouched.revoked_set().contains(&bank.peer("nik")));
    // A valid vouch only stages (`P4`): edges reach `committed` on `DiskCommitOk`, then an op by
    // the vouched peer is accepted; the identical vouch replayed afterwards is a silent no-op.
    let (s_vouch, vouch_effs) = step_ops(&s0, vouch_ev(eve_mia.clone()));
    assert_eq!(vouch_effs, vec![OpsEffect::PersistOpsDelta]);
    assert!(s_vouch.committed.roster_vouches.is_empty());
    let (s_vouched, vouch_commit_effs) = step_ops(&s_vouch, OpsEvent::DiskCommitOk);
    assert!(vouch_commit_effs.is_empty());
    assert!(
        s_vouched
            .effective_roster()
            .is_live_principal(&bank.peer("mia"))
    );
    assert_rejected_unchanged(&s_vouched, &vouch_ev(eve_mia));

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

    // H-03 + C20 + C21: non-coordinator `OpenPostV2(confirmed=true)` is stored as signed but
    // gated to `confirmed == false` and priority 5 (`Urgent`), and a vouched Hub (`is_hub: true`)
    // cannot mix `MemberCheckIn` + `GuestCheckIn` in one transaction (`WireError::MixedStanding`),
    // while coordinator `SetGuestDisposition(Keep)` after vouched-Hub revocation lifts quarantine.
    let carol_v2_spoof = SignedOpsTxV1::sign(
        bank.keypair("carol"),
        &QUINT_SPINE5_CHANNEL_ID,
        1,
        1,
        100,
        vec![OpsAtomWire::OpenPostV2 {
            post_kind: PostKind::Need,
            slot: 0,
            slot_inc: 1,
            slot_seq: 1,
            q_code: QCode::Med,
            urgency: Urgency::Urgent,
            confirmed: true,
            geo: None,
            place: "hall".into(),
            body: "meds".into(),
            contact: "desk1".into(),
        }],
    )
    .unwrap();
    let (s_v2, _) = step_all(
        &s0,
        vec![
            OpsEvent::ReceiveOpsBatch {
                carrier: bank.peer("carol"),
                carrier_sig_valid: true,
                ops: vec![carol_v2_spoof],
            },
            OpsEvent::DiskCommitOk,
        ],
        &bank,
    );
    let k_carol0 = BoardKey {
        author: bank.peer("carol"),
        slot: 0,
    };
    assert!(s_v2.committed.board[&k_carol0].confirmed);
    assert!(!project_view(&s_v2).board_view[&k_carol0].confirmed);
    assert_eq!(
        slot_reuse_priority(
            &s_v2.committed.board[&k_carol0],
            &bank.peer("carol"),
            &s_v2.revoked_set(),
            &s_v2.sidelined_set(),
        ),
        5
    );

    assert_eq!(
        s0.build_local_tx(
            bank.keypair("nik"),
            100,
            &[
                OpsAtom::MemberCheckIn {
                    status: WelfareStatus::Safe,
                    q_code: QCode::NONE,
                    note: String::new(),
                },
                OpsAtom::GuestCheckIn {
                    slot: 0,
                    status: WelfareStatus::Help,
                    handle: "g0".into(),
                    note: String::new(),
                },
            ],
        ),
        Err(WireError::MixedStanding)
    );
    let mixed_hub_member = SignedOpsTxV1::sign(
        bank.keypair("nik"),
        &QUINT_SPINE5_CHANNEL_ID,
        1,
        1,
        100,
        vec![
            OpsAtomWire::MemberCheckIn {
                status: WelfareStatus::Safe,
                q_code: QCode::NONE,
                note: String::new(),
            },
            OpsAtomWire::GuestCheckIn {
                slot: 0,
                status: WelfareStatus::Help,
                handle: "g0".into(),
                note: String::new(),
            },
        ],
    )
    .unwrap();
    assert!(mixed_hub_member.standing().is_none());

    let eve_nik_hub = bank.sign_vouch(&CanonicalVouch {
        voucher: bank.peer("eve"),
        peer: bank.peer("nik"),
        is_coord: false,
        is_hub: true,
        pq_burn_commit: None,
    });
    let (s_nik_hub, _) = step_all(
        &s0,
        vec![
            OpsEvent::ReceiveRosterVouch {
                vouch: eve_nik_hub.clone(),
            },
            OpsEvent::DiskCommitOk,
        ],
        &bank,
    );
    let (s_mixed_refused, eff_mixed_refused) = step_ops(
        &s_nik_hub,
        OpsEvent::ReceiveOpsBatch {
            carrier: bank.peer("dana"),
            carrier_sig_valid: true,
            ops: vec![mixed_hub_member],
        },
    );
    assert_eq!(s_mixed_refused, s_nik_hub);
    assert!(eff_mixed_refused.is_empty());
    let nik_guest = SignedOpsTxV1::sign(
        bank.keypair("nik"),
        &QUINT_SPINE5_CHANNEL_ID,
        1,
        2,
        100,
        vec![OpsAtomWire::GuestCheckIn {
            slot: 0,
            status: WelfareStatus::Help,
            handle: "g0".into(),
            note: String::new(),
        }],
    )
    .unwrap();
    let dana_keep_nik = SignedOpsTxV1::sign(
        bank.keypair("dana"),
        &QUINT_SPINE5_CHANNEL_ID,
        1,
        9,
        100,
        vec![OpsAtomWire::SetGuestDisposition {
            action: ClearQuarantineAction::Keep,
            hub_prefix: bank.peer("nik").prefix8(),
            slot: 0,
            target_inc: 1,
            target_seq: 2,
        }],
    )
    .unwrap();
    let (s_hub_burned, _) = step_all(
        &s0,
        vec![
            OpsEvent::ReceiveRosterVouch { vouch: eve_nik_hub },
            OpsEvent::DiskCommitOk,
            OpsEvent::ReceiveOpsBatch {
                carrier: bank.peer("dana"),
                carrier_sig_valid: true,
                ops: vec![nik_guest],
            },
            OpsEvent::DiskCommitOk,
            OpsEvent::ReceivePqBurn {
                target: bank.peer("eve"),
                preimage: bank.preimage("preimage_eve"),
            },
            OpsEvent::DiskCommitOk,
        ],
        &bank,
    );
    let g_nik0 = SubjectKey::Guest {
        hub: bank.peer("nik"),
        slot: 0,
    };
    assert_eq!(
        project_view(&s_hub_burned).roll_call_view[&g_nik0].trust,
        TrustBadge::Quarantined
    );
    let (s_hub_kept, _) = step_all(
        &s_hub_burned,
        vec![
            OpsEvent::ReceiveOpsBatch {
                carrier: bank.peer("dana"),
                carrier_sig_valid: true,
                ops: vec![dana_keep_nik],
            },
            OpsEvent::DiskCommitOk,
        ],
        &bank,
    );
    assert_eq!(
        project_view(&s_hub_kept).roll_call_view[&g_nik0].trust,
        TrustBadge::GuestViaHub
    );
}

/// Committed witness corpus (`docs/spec/traces/<witness>.itf.json`, harvested by
/// `scripts/harvest-quint-traces.sh` from `docs/spec/traces/witnesses.tsv`): every `wit_*`
/// non-vacuity witness of `ops_spine.qnt`, each paired with the Rust transitions its
/// counterexample trace MUST drive through `lantern_ops::step` (so a replay can never pass
/// vacuously by skipping the behaviour the witness is about). `a|b` accepts either transition.
const WITNESS_TRACES: &[(&str, &[&str])] = &[
    (
        "wit_c1_ooo_answer_and_close",
        &["atom:MarkAnswered", "atom:ClosePost"],
    ),
    (
        "wit_c2_hub_cap_and_quarantine",
        &["atom:GuestCheckIn", "block_peer|receive_pq_burn"],
    ),
    (
        "wit_c3_forged_relay_rejected",
        &["receive_ops_batch", "atom:MemberCheckIn"],
    ),
    (
        "wit_c4_restore_inc_wins",
        &["committed_incarnation_bump", "atom:MemberCheckIn"],
    ),
    (
        "wit_c5_slot_reuse_and_anti_zombie",
        &["atom:OpenPost", "atom:ClosePost"],
    ),
    (
        "wit_c6_member_block_strips_vouches",
        &["atom:MarkAnswered", "atom:PinBlob", "block_peer"],
    ),
    (
        "wit_c7_dead_clock_sos_and_age",
        &["advance_epoch", "atom:MemberCheckIn"],
    ),
    ("wit_c8_newer_bulletin_wins", &["atom:SetBulletin"]),
    ("wit_c8_lamport_tie_broken", &["atom:SetBulletin"]),
    ("wit_c8_clear_hides_bulletin", &["atom:SetBulletin"]),
    (
        "wit_c8_block_falls_back",
        &["atom:SetBulletin", "block_peer|receive_pq_burn"],
    ),
    (
        "wit_c15_slot_dismiss_and_coord_revoke",
        &["atom:DismissQuarantined", "block_peer|receive_pq_burn"],
    ),
    (
        "wit_c15_exact_keep_outlives_hub_burn",
        &["atom:SetGuestDisposition", "receive_pq_burn"],
    ),
    (
        "wit_d14_pq_burn_and_mac_verified",
        &["receive_pq_burn", "strict_pq_mac_gate"],
    ),
    ("wit_f01_equiv_compacted_sync", &["compact_op_log"]),
    (
        "wit_f05_dismiss_revoke_and_reuse",
        &["atom:SetGuestDisposition"],
    ),
    (
        "wit_f06_lamport_self_healed",
        &["atom:SetBulletin", "block_peer|receive_pq_burn"],
    ),
    (
        "wit_d15_burn_revokes_lineage",
        &[
            "receive_roster_vouch",
            "atom:MemberCheckIn",
            "receive_pq_burn",
        ],
    ),
    (
        "wit_d15_transitive_coordinator_lineage",
        &["receive_roster_vouch", "atom:MemberCheckIn"],
    ),
    (
        "wit_d15_cap_eviction_revokes",
        &["receive_roster_vouch", "atom:MemberCheckIn"],
    ),
    (
        "wit_c16_genuine_burn_despite_lie",
        &["vouch_with_burn_commit", "receive_pq_burn"],
    ),
    (
        "wit_c18_unseen_answer_waits",
        &["atom:OpenPost", "atom:MarkAnswered"],
    ),
    (
        "wit_c18_unseen_dismiss_waits",
        &["atom:GuestCheckIn", "atom:SetGuestDisposition"],
    ),
    (
        "wit_c20_demoted_close_waits",
        &[
            "receive_roster_vouch",
            "atom:ClosePost",
            "block_peer|receive_pq_burn",
        ],
    ),
    (
        "wit_c19_dormant_op_regained",
        &[
            "receive_roster_vouch",
            "atom:MemberCheckIn",
            "block_peer|receive_pq_burn",
        ],
    ),
    ("wit_h03_open_post_v2_confirmed_gate", &["atom:OpenPostV2"]),
    (
        "wit_f5_assign_post_fallback",
        &["atom:AssignPost", "block_peer|receive_pq_burn"],
    ),
    (
        "wit_h03_team_checkin_quarantined",
        &["atom:TeamCheckIn", "block_peer|receive_pq_burn"],
    ),
    (
        "wit_d15_vouched_hub_keep_after_revoke",
        &[
            "receive_roster_vouch",
            "atom:GuestCheckIn",
            "atom:SetGuestDisposition",
            "block_peer|receive_pq_burn",
        ],
    ),
];

/// Transitions the corpus as a whole must exercise beyond the per-witness requirements,
/// including all 12/12 `OpsAtomWire` tags (`0x01`..=`0x0C`).
const CORPUS_REQUIRED_TRANSITIONS: &[&str] = &[
    "disk_commit_ok",
    "disk_commit_fail",
    "local_publish",
    "sync_digest_repair",
    "atom:MemberCheckIn",
    "atom:GuestCheckIn",
    "atom:OpenPost",
    "atom:MarkAnswered",
    "atom:ClosePost",
    "atom:PinBlob",
    "atom:DismissQuarantined",
    "atom:SetBulletin",
    "atom:OpenPostV2",
    "atom:AssignPost",
    "atom:TeamCheckIn",
    "atom:SetGuestDisposition",
];

fn witness_manifest_names() -> BTreeSet<String> {
    let path = trace_path("witnesses.tsv");
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    raw.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.split('\t').next().expect("witness column").to_string())
        .collect()
}

#[test]
fn witness_corpus_matches_spec_and_manifest() {
    let spec = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/spec/ops_spine.qnt"),
    )
    .expect("read ops_spine.qnt");
    let spec_wits: BTreeSet<String> = spec
        .lines()
        .filter_map(|l| l.trim().strip_prefix("val wit_"))
        .map(|rest| {
            let name: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            format!("wit_{name}")
        })
        .collect();
    let table: BTreeSet<String> = WITNESS_TRACES
        .iter()
        .map(|(w, _)| (*w).to_string())
        .collect();
    assert_eq!(
        table, spec_wits,
        "WITNESS_TRACES must list exactly the wit_* vals in ops_spine.qnt"
    );
    assert_eq!(
        witness_manifest_names(),
        spec_wits,
        "docs/spec/traces/witnesses.tsv must list exactly the wit_* vals in ops_spine.qnt"
    );
}

#[test]
fn replay_witness_corpus_against_rust_step() {
    let mut corpus = ReplayStats::default();
    for &(wit, required) in WITNESS_TRACES {
        let path = trace_path(&format!("{wit}.itf.json"));
        let out = replay_spine5_ops_itf_file(&path);
        for var in ["east", "west", "east_effects", "west_effects"] {
            assert!(
                out.vars.iter().any(|v| v == var),
                "{wit}: ITF lacks `{var}`"
            );
        }
        assert!(out.states >= 2, "{wit}: expected >= 2 states");
        // `a|b`: either transition satisfies the requirement (`BlockPeer` and a verified
        // `ReceivePqBurn` both latch `blocked_latch` for burnable principals, `D14`).
        for kind in required {
            assert!(
                kind.split('|').any(|k| out.stats.count(k) > 0),
                "{wit}: replay never exercised `{kind}` (vacuous witness replay); saw {:?}",
                out.stats.transitions
            );
        }
        corpus.merge(&out.stats);
    }
    for kind in CORPUS_REQUIRED_TRANSITIONS {
        assert!(
            corpus.count(kind) > 0,
            "witness corpus never exercised `{kind}`; saw {:?}",
            corpus.transitions
        );
    }
}

#[test]
fn spine5_dual_rejection_suite() {
    verify_spine5_dual_rejection_suite();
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
        eprintln!("replaying {}", path.display());
        let out = replay_spine5_ops_itf_file(&path);
        assert!(
            out.states >= 2,
            "expected >= 2 states in {}",
            path.display()
        );
    }
}

/// `ops_spine.qnt` `vouch_enc_rank` orders `mia`'s two self-signed vouches by commitment bytes.
#[test]
fn quint_vouch_enc_rank_matches_commitment_byte_order() {
    let bank = QuintOpsKeyBank::new();
    let mia = bank.peer("mia");
    assert!(
        bank.burn_commit(mia, "commit_mia") < bank.burn_commit(mia, "commit_mia_stolen"),
        "swap the commitment tie-break in vouch_enc_rank"
    );
}
