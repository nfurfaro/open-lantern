//! Pure-Rust mirror of `val inv` in `docs/spec/ops_spine.qnt`, checked directly on `OpsState`.
//!
//! Shared by two test crates:
//! - `ops_spine_itf.rs` uses the canonical rows, [`spec_revoked`] and [`spec_project_view`] to
//!   compare Rust with replayed Quint traces;
//! - `dst_ops_islands.rs` runs [`SpineSpecOracle`] after every simulated step.
//!
//! Revocation, projection and authorization are written from the spec and never call
//! `lantern_ops::{project_view, project_clock, roster, ...}` to produce the *expected* value, so
//! the code under test is not its own oracle. `inv_p1` (c) replays a compacted log through the real
//! `step` on purpose: there, compaction and apply are the code under test.
//!
//! `D15_ORDER_CHECKS` / `C16_ORDER_CHECKS` are state-independent scenarios, so they live as
//! deterministic tests in `d15_roster_lineage.rs` and are not repeated per step.

// Each test crate that includes this module uses a different part of it.
#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use lantern_crypto::derive_pq_burn_commit;
use lantern_ops::{
    BlobHash, BoardKey, ChannelAuthMode, ClearQuarantineAction, ClockBadge, CommittedOpsStore,
    FlockTag, OpHash, OpsAlarmReason, OpsAtomWire, OpsConfig, OpsEffect, OpsEvent, OpsState,
    PeerId, PostKind, PostLifecycleView, ProjectedView, SignedOpsTxV1, SubjectKey, SyncDigestV1,
    TaskState, TeamKey, TrustBadge, Urgency, WelfareStatus, bucket_index, compact_op_log,
    compute_repair_ops, compute_sync_digest, pq_burn_op_hash, project_view, step,
};
use serde_json::{Value, json};

// ============================================================================
// Canonical rows and views (the fields `ops_spine.qnt` models)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalCheckIn {
    pub inc: u32,
    pub seq: u64,
    pub status: WelfareStatus,
    pub epoch_day: u32,
    pub signer: PeerId,
    pub dismissed_by: BTreeSet<PeerId>,
    /// `C18` mark registers: the newest row version each coordinator marked.
    pub ver_cleared_by: BTreeMap<PeerId, (u32, u64)>,
    pub ver_dismissed_by: BTreeMap<PeerId, (u32, u64)>,
}

/// `ops_spine.qnt` `marks_at`: signers whose mark is for exactly `version`.
pub fn marks_at<V: PartialEq>(marks: &BTreeMap<PeerId, V>, version: &V) -> BTreeSet<PeerId> {
    marks
        .iter()
        .filter(|(_, v)| *v == version)
        .map(|(p, _)| *p)
        .collect()
}

impl CanonicalCheckIn {
    pub fn has_body(&self) -> bool {
        self.inc > 0
    }
    pub fn cleared(&self) -> BTreeSet<PeerId> {
        marks_at(&self.ver_cleared_by, &(self.inc, self.seq))
    }
    pub fn dismissed(&self) -> BTreeSet<PeerId> {
        marks_at(&self.ver_dismissed_by, &(self.inc, self.seq))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalAssignment {
    pub target_ver: (u32, u32),
    pub inc: u32,
    pub seq: u64,
    pub lamport: u32,
    pub state: TaskState,
    pub confirmed: bool,
    pub unit: String,
    pub epoch_day: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalPostSlot {
    pub slot_inc: u32,
    pub slot_seq: u32,
    pub post_kind: PostKind,
    pub q_code: u8,
    pub urgency: Urgency,
    pub confirmed: bool,
    pub place: String,
    pub body: String,
    pub contact: String,
    pub epoch_day: u32,
    /// `C18` mark registers: the newest post version each member answered or coordinator closed.
    pub responders: BTreeMap<PeerId, (u32, u32)>,
    /// Newest version the author closed, `(0, 0)` if none.
    pub author_closed: (u32, u32),
    pub coord_closers: BTreeMap<PeerId, (u32, u32)>,
    /// `F5` + `C18`: per-coordinator task assignment registers (`0x0A AssignPost`).
    pub assignments: BTreeMap<PeerId, CanonicalAssignment>,
}

impl CanonicalPostSlot {
    pub fn version(&self) -> (u32, u32) {
        (self.slot_inc, self.slot_seq)
    }
    pub fn has_open_body(&self) -> bool {
        self.slot_inc > 0
    }
    pub fn responders_now(&self) -> BTreeSet<PeerId> {
        marks_at(&self.responders, &self.version())
    }
    pub fn coord_closers_now(&self) -> BTreeSet<PeerId> {
        marks_at(&self.coord_closers, &self.version())
    }
    pub fn author_closed_now(&self) -> bool {
        self.has_open_body() && self.author_closed == self.version()
    }
    pub fn winning_assignment_live(
        &self,
        out: &BTreeSet<PeerId>,
    ) -> Option<(PeerId, &CanonicalAssignment)> {
        let ver = self.version();
        self.assignments
            .iter()
            .filter(|(c, a)| a.target_ver == ver && !out.contains(c))
            .max_by(|(c1, a1), (c2, a2)| {
                (a1.lamport, a1.state.rank(), *c1).cmp(&(a2.lamport, a2.state.rank(), *c2))
            })
            .map(|(&c, a)| (c, a))
    }
    pub fn confirmed_live(&self, author: &PeerId, out: &BTreeSet<PeerId>) -> bool {
        (self.confirmed && !out.contains(author))
            || self
                .winning_assignment_live(out)
                .is_some_and(|(_, a)| a.confirmed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalTeamCheckIn {
    pub inc: u32,
    pub seq: u64,
    pub status: WelfareStatus,
    pub active_in_field: bool,
    pub headcount: u8,
    pub interval_mins: u8,
    pub callsign: String,
    pub sector: String,
    pub epoch_day: u32,
    pub signer: PeerId,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalBulletin {
    pub inc: u32,
    pub seq: u64,
    pub lamport: u32,
    pub msg: String,
}

/// `D15` lineage edge as stored (signature verified on receipt).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct CanonicalVouch {
    pub voucher: PeerId,
    pub peer: PeerId,
    pub is_coord: bool,
    pub is_hub: bool,
    pub pq_burn_commit: Option<[u8; 32]>,
}

/// The rows `project_view` reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecRows {
    pub epoch_floor: u32,
    pub roll_call: BTreeMap<SubjectKey, CanonicalCheckIn>,
    pub board: BTreeMap<BoardKey, CanonicalPostSlot>,
    pub blob_pins: BTreeMap<BlobHash, BTreeSet<PeerId>>,
    pub bulletins: BTreeMap<PeerId, CanonicalBulletin>,
    pub teams: BTreeMap<TeamKey, CanonicalTeamCheckIn>,
}

impl SpecRows {
    pub fn from_rust(st: &CommittedOpsStore) -> Self {
        Self {
            epoch_floor: st.epoch_floor,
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
                            dismissed_by: r.dismissed_by.clone(),
                            ver_cleared_by: r.ver_cleared_by.clone(),
                            ver_dismissed_by: r.ver_dismissed_by.clone(),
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
                            post_kind: r.post_kind,
                            q_code: r.q_code.to_byte(),
                            urgency: r.urgency,
                            confirmed: r.confirmed,
                            place: r.place.clone(),
                            body: r.body.clone(),
                            contact: r.contact.clone(),
                            epoch_day: r.epoch_day,
                            responders: r.responders.clone(),
                            author_closed: r.author_closed.unwrap_or((0, 0)),
                            coord_closers: r.coord_closers.clone(),
                            assignments: r
                                .assignments
                                .iter()
                                .map(|(&c, a)| {
                                    (
                                        c,
                                        CanonicalAssignment {
                                            target_ver: (a.slot_inc, a.slot_seq),
                                            inc: a.inc,
                                            seq: a.seq,
                                            lamport: a.lamport,
                                            state: a.state,
                                            confirmed: a.confirmed,
                                            unit: a.unit.clone(),
                                            epoch_day: a.epoch_day,
                                        },
                                    )
                                })
                                .collect(),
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
            teams: st
                .teams
                .iter()
                .map(|(&k, r)| {
                    (
                        k,
                        CanonicalTeamCheckIn {
                            inc: r.inc,
                            seq: r.seq,
                            status: r.status,
                            active_in_field: r.active_in_field,
                            headcount: r.headcount,
                            interval_mins: r.interval_mins,
                            callsign: r.callsign.clone(),
                            sector: r.sector.clone(),
                            epoch_day: r.epoch_day,
                            signer: r.signer,
                        },
                    )
                })
                .collect(),
        }
    }
}

pub fn canonical_vouches(st: &CommittedOpsStore) -> BTreeSet<CanonicalVouch> {
    st.roster_vouches
        .iter()
        .flat_map(|(&voucher, edges)| {
            edges.iter().map(move |(&peer, v)| CanonicalVouch {
                voucher,
                peer,
                is_coord: v.is_coord,
                is_hub: v.is_hub,
                pq_burn_commit: v.pq_burn_commit,
            })
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalCheckInView {
    pub status: WelfareStatus,
    pub trust: TrustBadge,
    pub clock: ClockBadge,
    pub help_pinned_top: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalPostView {
    pub post_kind: PostKind,
    pub q_code: u8,
    pub urgency: Urgency,
    pub confirmed: bool,
    pub place: String,
    pub body: String,
    pub contact: String,
    pub task_state: TaskState,
    pub assigned_unit: String,
    pub lifecycle: PostLifecycleView,
    pub trust: TrustBadge,
    pub clock: ClockBadge,
    pub unanswered_need_top: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalTeamView {
    pub status: WelfareStatus,
    pub active_in_field: bool,
    pub headcount: u8,
    pub interval_mins: u8,
    pub callsign: String,
    pub sector: String,
    pub trust: TrustBadge,
    pub clock: ClockBadge,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalBlobView {
    pub active_pinners: BTreeSet<PeerId>,
    pub trust: TrustBadge,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalProjectedView {
    pub roll_call_view: BTreeMap<SubjectKey, CanonicalCheckInView>,
    pub board_view: BTreeMap<BoardKey, CanonicalPostView>,
    pub blob_view: BTreeMap<BlobHash, CanonicalBlobView>,
    /// `(author, lamport, msg)` of the pinned bulletin (`C8`).
    pub bulletin: Option<(PeerId, u32, String)>,
    pub teams_view: BTreeMap<TeamKey, CanonicalTeamView>,
}

impl CanonicalProjectedView {
    pub fn from_rust(pv: ProjectedView) -> Self {
        Self {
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
                            urgency: v.urgency,
                            confirmed: v.confirmed,
                            place: v.place,
                            body: v.body,
                            contact: v.contact,
                            task_state: v.task_state,
                            assigned_unit: v.assigned_unit,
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
            teams_view: pv
                .teams_view
                .into_iter()
                .map(|(k, v)| {
                    (
                        k,
                        CanonicalTeamView {
                            status: v.status,
                            active_in_field: v.active_in_field,
                            headcount: v.headcount,
                            interval_mins: v.interval_mins,
                            callsign: v.callsign,
                            sector: v.sector,
                            trust: v.trust,
                            clock: v.clock,
                        },
                    )
                })
                .collect(),
        }
    }
}

// ============================================================================
// Spec functions: `effective_roster`, `project_clock`, `project_view`
// ============================================================================

/// Desk-anchored roster plus every principal that is only ever effective through a vouch.
#[derive(Debug, Clone, Default)]
pub struct SpecAnchors {
    pub members: BTreeSet<PeerId>,
    pub coordinators: BTreeSet<PeerId>,
    pub hub_relays: BTreeSet<PeerId>,
    pub vouch_candidates: BTreeSet<PeerId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecRoster {
    pub members: BTreeSet<PeerId>,
    pub coordinators: BTreeSet<PeerId>,
    pub hub_relays: BTreeSet<PeerId>,
    pub known_hubs: BTreeSet<PeerId>,
    pub revoked: BTreeSet<PeerId>,
}

impl SpecRoster {
    pub fn is_live_principal(&self, p: &PeerId) -> bool {
        (self.members.contains(p) || self.hub_relays.contains(p)) && !self.revoked.contains(p)
    }

    pub fn is_live_coordinator(&self, p: &PeerId) -> bool {
        self.coordinators.contains(p) && !self.revoked.contains(p)
    }

    /// `ops_spine.qnt` `sidelined` (`C20`): everyone whose coordinator marks do not count.
    pub fn sidelined(&self) -> BTreeSet<PeerId> {
        let mut out = self.revoked.clone();
        out.extend(
            self.members
                .union(&self.hub_relays)
                .filter(|p| !self.coordinators.contains(p)),
        );
        out
    }

    pub fn live_subject(&self, s: &SubjectKey) -> bool {
        match s {
            SubjectKey::Member(p) => !self.revoked.contains(p),
            // A guest row counts only while its Hub holds live Hub standing (`C2`, `D15`).
            SubjectKey::Guest { hub, .. } => {
                !self.revoked.contains(hub) && self.hub_relays.contains(hub)
            }
        }
    }

    /// Everyone whose guest rows are residue: the revoked, and every known Hub that is not an
    /// effective Hub now (the Hub-role analog of `sidelined`).
    pub fn unhubbed(&self) -> BTreeSet<PeerId> {
        let mut out = self.revoked.clone();
        out.extend(self.known_hubs.difference(&self.hub_relays));
        out
    }
}

/// `ops_spine.qnt` `effective_roster` (`D15`).
pub fn spec_roster(
    anchors: &SpecAnchors,
    edges: &BTreeSet<CanonicalVouch>,
    blocked: &BTreeSet<PeerId>,
) -> SpecRoster {
    let mut r = SpecRoster {
        members: anchors.members.clone(),
        coordinators: anchors.coordinators.clone(),
        hub_relays: anchors.hub_relays.clone(),
        known_hubs: anchors.hub_relays.clone(),
        revoked: blocked.clone(),
    };
    if edges.is_empty() {
        return r;
    }
    loop {
        let mut changed = false;
        for e in edges {
            if blocked.contains(&e.voucher)
                || !r.coordinators.contains(&e.voucher)
                || blocked.contains(&e.peer)
            {
                continue;
            }
            changed |= r.members.insert(e.peer);
            if e.is_coord {
                changed |= r.coordinators.insert(e.peer);
            }
            if e.is_hub {
                changed |= r.hub_relays.insert(e.peer);
            }
        }
        if !changed {
            break;
        }
    }
    r.known_hubs.extend(r.hub_relays.iter().copied());
    r.known_hubs
        .extend(edges.iter().filter(|e| e.is_hub).map(|e| e.peer));
    let endpoints = edges.iter().flat_map(|e| [e.voucher, e.peer]);
    for p in anchors.vouch_candidates.iter().copied().chain(endpoints) {
        if !(r.members.contains(&p) || r.hub_relays.contains(&p) || r.coordinators.contains(&p)) {
            r.revoked.insert(p);
        }
    }
    r
}

/// `ops_spine.qnt` `project_clock` (`C7`).
pub fn spec_project_clock(epoch_day: u32, epoch_floor: u32) -> ClockBadge {
    if epoch_day == 0 || u64::from(epoch_day) > u64::from(epoch_floor) + 1 {
        ClockBadge::Unverified
    } else {
        ClockBadge::AgeDays(epoch_floor.saturating_sub(epoch_day))
    }
}

fn any_live(set: &BTreeSet<PeerId>, revoked: &BTreeSet<PeerId>) -> bool {
    set.iter().any(|p| !revoked.contains(p))
}

/// `F-05` + `C15`: hidden by a live mark on this exact version, or by a live slot-wide mark while
/// the Hub is revoked.
fn guest_dismissed(
    rec: &CanonicalCheckIn,
    revoked: &BTreeSet<PeerId>,
    out: &BTreeSet<PeerId>,
) -> bool {
    any_live(&rec.dismissed(), out)
        || (revoked.contains(&rec.signer) && any_live(&rec.dismissed_by, out))
}

/// `ops_spine.qnt` `project_view`. `blk` is the roster's revoked set and `out` its sidelined set:
/// coordinator marks count only from signers outside `out` (`C20`).
///
/// In the Quint universe every guest row belongs to a Desk-anchored Hub, so the unhubbed set
/// equals `blk`; see [`spec_project_view_hubs`] for vouched Hubs.
pub fn spec_project_view(
    st: &SpecRows,
    blk: &BTreeSet<PeerId>,
    out: &BTreeSet<PeerId>,
) -> CanonicalProjectedView {
    spec_project_view_hubs(st, blk, blk, out)
}

/// [`spec_project_view`] where guest rows of a Hub in `unhubbed` (revoked, or without live Hub
/// standing) are residue: quarantined unless a live coordinator kept that exact version, and
/// hidden by a live slot-wide dismissal (`C2`, `C15`, `D15`).
pub fn spec_project_view_hubs(
    st: &SpecRows,
    blk: &BTreeSet<PeerId>,
    unhubbed: &BTreeSet<PeerId>,
    out: &BTreeSet<PeerId>,
) -> CanonicalProjectedView {
    let badge = |p: &PeerId| {
        if blk.contains(p) {
            TrustBadge::Quarantined
        } else {
            TrustBadge::Verified
        }
    };
    let residue_of = |subj: &SubjectKey| match subj {
        SubjectKey::Member(_) => blk,
        SubjectKey::Guest { .. } => unhubbed,
    };
    let roll_call_view = st
        .roll_call
        .iter()
        .filter(|(subj, rec)| rec.has_body() && !guest_dismissed(rec, residue_of(subj), out))
        .map(|(&subj, rec)| {
            let trust = match subj {
                SubjectKey::Member(p) => badge(&p),
                SubjectKey::Guest { hub, .. } => {
                    if unhubbed.contains(&hub) && !any_live(&rec.cleared(), out) {
                        TrustBadge::Quarantined
                    } else {
                        TrustBadge::GuestViaHub
                    }
                }
            };
            (
                subj,
                CanonicalCheckInView {
                    status: rec.status,
                    trust,
                    clock: spec_project_clock(rec.epoch_day, st.epoch_floor),
                    help_pinned_top: rec.status == WelfareStatus::Help
                        && trust != TrustBadge::Quarantined,
                },
            )
        })
        .collect();

    let board_view = st
        .board
        .iter()
        .filter(|(_, rec)| rec.has_open_body())
        .map(|(&bkey, rec)| {
            let live_resps: BTreeSet<PeerId> =
                rec.responders_now().difference(blk).copied().collect();
            let lifecycle = if rec.author_closed_now() || any_live(&rec.coord_closers_now(), out) {
                PostLifecycleView::Closed
            } else if !live_resps.is_empty() {
                PostLifecycleView::Answered(live_resps)
            } else {
                PostLifecycleView::Open
            };
            let trust = badge(&bkey.author);
            let win = rec.winning_assignment_live(out);
            let (task_state, assigned_unit) = win
                .map(|(_, a)| (a.state, a.unit.clone()))
                .unwrap_or((TaskState::Unassigned, String::new()));
            (
                bkey,
                CanonicalPostView {
                    post_kind: rec.post_kind,
                    q_code: rec.q_code,
                    urgency: rec.urgency,
                    confirmed: rec.confirmed_live(&bkey.author, out),
                    place: rec.place.clone(),
                    body: rec.body.clone(),
                    contact: rec.contact.clone(),
                    task_state,
                    assigned_unit,
                    unanswered_need_top: rec.post_kind == PostKind::Need
                        && lifecycle == PostLifecycleView::Open
                        && trust == TrustBadge::Verified,
                    lifecycle,
                    trust,
                    clock: spec_project_clock(rec.epoch_day, st.epoch_floor),
                },
            )
        })
        .collect();

    let blob_view = st
        .blob_pins
        .iter()
        .map(|(&bh, pinners)| {
            let active_pinners: BTreeSet<PeerId> = pinners.difference(blk).copied().collect();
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

    // C8: greatest `(lamport, coordinator)` register of an unrevoked coordinator; a winning empty
    // message is a clear. Quint's `coord_rank` order is `PeerId` order.
    let bulletin = st
        .bulletins
        .iter()
        .filter(|(a, _)| !out.contains(a))
        .max_by_key(|(a, r)| (r.lamport, **a))
        .filter(|(_, r)| !r.msg.is_empty())
        .map(|(&a, r)| (a, r.lamport, r.msg.clone()));

    let teams_view = st
        .teams
        .iter()
        .map(|(&tk, rec)| {
            (
                tk,
                CanonicalTeamView {
                    status: rec.status,
                    active_in_field: rec.active_in_field,
                    headcount: rec.headcount,
                    interval_mins: rec.interval_mins,
                    callsign: rec.callsign.clone(),
                    sector: rec.sector.clone(),
                    trust: badge(&tk.hub),
                    clock: spec_project_clock(rec.epoch_day, st.epoch_floor),
                },
            )
        })
        .collect();

    CanonicalProjectedView {
        roll_call_view,
        board_view,
        blob_view,
        bulletin,
        teams_view,
    }
}

// ============================================================================
// Spec authorization and "this atom took effect" (`P2`, `P4`, `C1`, `C2`, `C8`)
// ============================================================================

/// A broken conjunct. The text always starts with the conjunct's name in `ops_spine.qnt`.
pub type Check = Result<(), String>;

macro_rules! ensure {
    ($cond:expr, $($arg:tt)+) => {
        if !$cond {
            return Err(format!($($arg)+));
        }
    };
}

fn resolve<'a>(ids: impl IntoIterator<Item = &'a PeerId>, prefix: &[u8; 8]) -> Option<PeerId> {
    let mut hits = ids.into_iter().filter(|p| p.prefix8() == *prefix);
    let first = *hits.next()?;
    hits.next().is_none().then_some(first)
}

/// `ops_spine.qnt` `atom_needs_coordinator` (`C20`), decided from the bytes alone.
fn needs_coordinator(signer: &PeerId, atom: &OpsAtomWire) -> bool {
    match atom {
        OpsAtomWire::DismissQuarantined { .. }
        | OpsAtomWire::SetGuestDisposition { .. }
        | OpsAtomWire::SetBulletin { .. }
        | OpsAtomWire::AssignPost { .. } => true,
        OpsAtomWire::ClosePost {
            target_author_prefix,
            ..
        } => *target_author_prefix != signer.prefix8(),
        _ => false,
    }
}

/// Only a Hub may sign it (`C2`). Quint's `MEMBERS` and `HUB_RELAYS` are disjoint and no vouch
/// grants the Hub role, so there this never separates two atoms authorization would accept.
fn needs_hub(atom: &OpsAtomWire) -> bool {
    matches!(atom, OpsAtomWire::GuestCheckIn { .. })
}

/// Acts as a Hub: counts only while its signer is an effective Hub (`C2`, `D15`).
pub fn spec_acts_as_hub(tx: &SignedOpsTxV1) -> bool {
    tx.atoms.iter().any(needs_hub)
}

/// `ops_spine.qnt` `op_acts_as_coordinator` (`C20`).
pub fn spec_acts_as_coordinator(tx: &SignedOpsTxV1) -> bool {
    tx.atoms.iter().any(|a| needs_coordinator(&tx.signer, a))
}

/// `ops_spine.qnt` `atom_marks_entry_of` (`C21`): the other peer whose entry an atom marks.
fn marks_entry_of(signer: &PeerId, atom: &OpsAtomWire) -> Option<[u8; 8]> {
    let prefix = match atom {
        OpsAtomWire::MarkAnswered {
            target_author_prefix,
            ..
        }
        | OpsAtomWire::ClosePost {
            target_author_prefix,
            ..
        }
        | OpsAtomWire::AssignPost {
            target_author_prefix,
            ..
        } => target_author_prefix,
        OpsAtomWire::DismissQuarantined { hub_prefix, .. }
        | OpsAtomWire::SetGuestDisposition { hub_prefix, .. } => hub_prefix,
        _ => return None,
    };
    (*prefix != signer.prefix8()).then_some(*prefix)
}

/// `ops_spine.qnt` `op_one_standing` (`C21`): every atom waits on the same things.
fn spec_one_standing(tx: &SignedOpsTxV1) -> bool {
    let of = |a: &OpsAtomWire| {
        (
            needs_coordinator(&tx.signer, a),
            needs_hub(a),
            marks_entry_of(&tx.signer, a),
        )
    };
    tx.atoms.first().is_none_or(|first| {
        let want = of(first);
        tx.atoms.iter().all(|a| of(a) == want)
    })
}

fn resolve_hub(r: &SpecRoster, prefix: &[u8; 8]) -> Option<PeerId> {
    let live = resolve(&r.hub_relays, prefix);
    live.or_else(|| resolve(&r.known_hubs, prefix))
}

/// `ops_spine.qnt` `op_dormant` (`C19`, `C20`, `F4`): signed by, or marking an entry of, a peer
/// that has lost every live lineage without being blocked; marking a guest row of a non-effective
/// vouched Hub; or acting as coordinator or Hub for a signer who does not hold that role now.
pub fn spec_dormant(tx: &SignedOpsTxV1, r: &SpecRoster, blocked: &BTreeSet<PeerId>) -> bool {
    let unrooted: BTreeSet<PeerId> = r.revoked.difference(blocked).copied().collect();
    let members: BTreeSet<PeerId> = r.members.union(&unrooted).copied().collect();
    let dormant_hubs: BTreeSet<PeerId> = r.known_hubs.difference(&r.hub_relays).copied().collect();
    unrooted.contains(&tx.signer)
        || (spec_acts_as_coordinator(tx) && r.sidelined().contains(&tx.signer))
        || (spec_acts_as_hub(tx) && !r.hub_relays.contains(&tx.signer))
        || tx.atoms.iter().any(|atom| match atom {
            OpsAtomWire::MarkAnswered {
                target_author_prefix,
                ..
            }
            | OpsAtomWire::ClosePost {
                target_author_prefix,
                ..
            }
            | OpsAtomWire::AssignPost {
                target_author_prefix,
                ..
            } => {
                let author = resolve(&members, target_author_prefix);
                author.is_some_and(|p| unrooted.contains(&p))
            }
            OpsAtomWire::DismissQuarantined { hub_prefix, .. }
            | OpsAtomWire::SetGuestDisposition { hub_prefix, .. } => {
                let hub = resolve_hub(r, hub_prefix);
                hub.is_some_and(|h| dormant_hubs.contains(&h))
            }
            _ => false,
        })
}

/// True if an unrevoked signer's mark is for exactly `version`.
fn live_at<V: PartialEq>(
    marks: &BTreeMap<PeerId, V>,
    version: &V,
    revoked: &BTreeSet<PeerId>,
) -> bool {
    marks
        .iter()
        .any(|(p, v)| v == version && !revoked.contains(p))
}

/// Would the spec accept `tx` whole? One unauthorized atom rejects all of it (`P4`).
pub fn spec_authorizes(r: &SpecRoster, cfg: &OpsConfig, tx: &SignedOpsTxV1) -> bool {
    let s = tx.signer;
    let post_ok = |slot: u8, inc: u32, seq: u32| slot < cfg.max_post_slots && inc > 0 && seq > 0;
    r.is_live_principal(&s)
        && tx.inc > 0
        && tx.inc < u32::MAX
        && tx.seq > 0
        && (1..=4).contains(&tx.atoms.len())
        && tx.verify(&cfg.channel_id).is_ok()
        && spec_one_standing(tx)
        && tx.atoms.iter().all(|atom| match atom {
            OpsAtomWire::MemberCheckIn { .. } | OpsAtomWire::PinBlob { .. } => {
                r.members.contains(&s)
            }
            OpsAtomWire::GuestCheckIn { .. } => r.hub_relays.contains(&s),
            OpsAtomWire::OpenPost {
                slot,
                slot_inc,
                slot_seq,
                ..
            }
            | OpsAtomWire::OpenPostV2 {
                slot,
                slot_inc,
                slot_seq,
                ..
            } => r.members.contains(&s) && post_ok(*slot, *slot_inc, *slot_seq),
            OpsAtomWire::MarkAnswered {
                target_author_prefix,
                slot,
                slot_inc,
                slot_seq,
            } => {
                r.members.contains(&s)
                    && post_ok(*slot, *slot_inc, *slot_seq)
                    && resolve(&r.members, target_author_prefix).is_some()
            }
            OpsAtomWire::ClosePost {
                target_author_prefix,
                slot,
                slot_inc,
                slot_seq,
            } => {
                r.members.contains(&s)
                    && post_ok(*slot, *slot_inc, *slot_seq)
                    && resolve(&r.members, target_author_prefix)
                        .is_some_and(|author| author == s || r.coordinators.contains(&s))
            }
            OpsAtomWire::AssignPost {
                target_author_prefix,
                slot,
                slot_inc,
                slot_seq,
                lamport,
                ..
            } => {
                r.coordinators.contains(&s)
                    && post_ok(*slot, *slot_inc, *slot_seq)
                    && *lamport > 0
                    && resolve(&r.members, target_author_prefix).is_some()
            }
            OpsAtomWire::DismissQuarantined { hub_prefix, .. } => {
                r.coordinators.contains(&s) && resolve_hub(r, hub_prefix).is_some()
            }
            OpsAtomWire::SetGuestDisposition {
                hub_prefix,
                target_inc,
                target_seq,
                ..
            } => {
                r.coordinators.contains(&s)
                    && *target_inc > 0
                    && *target_seq > 0
                    && resolve_hub(r, hub_prefix).is_some()
            }
            OpsAtomWire::SetBulletin { lamport, .. } => r.coordinators.contains(&s) && *lamport > 0,
            OpsAtomWire::TeamCheckIn { slot, callsign, .. } => {
                (r.members.contains(&s) || r.hub_relays.contains(&s))
                    && *slot < cfg.max_teams_per_hub
                    && !callsign.is_empty()
            }
        })
}

/// Is this atom visible in `st`, or superseded by a strictly newer version of the same register?
fn atom_took_effect(
    st: &CommittedOpsStore,
    known: &BTreeSet<PeerId>,
    max_blobs: u8,
    tx: &SignedOpsTxV1,
    atom: &OpsAtomWire,
) -> bool {
    let s = tx.signer;
    let post = |author: PeerId,
                slot: u8,
                v: (u32, u32),
                at_v: &dyn Fn(&lantern_ops::PostSlotRecord) -> bool| {
        st.board.get(&BoardKey { author, slot }).is_some_and(|rec| {
            let cur = (rec.slot_inc, rec.slot_seq);
            cur > v || at_v(rec)
        })
    };
    let row = |k: SubjectKey| {
        st.roll_call
            .get(&k)
            .is_some_and(|r| (r.inc, r.seq) >= (tx.inc, tx.seq))
    };
    match atom {
        OpsAtomWire::MemberCheckIn { .. } => row(SubjectKey::Member(s)),
        OpsAtomWire::GuestCheckIn { slot, .. } => row(SubjectKey::Guest {
            hub: s,
            slot: *slot,
        }),
        OpsAtomWire::OpenPost {
            slot,
            slot_inc,
            slot_seq,
            ..
        }
        | OpsAtomWire::OpenPostV2 {
            slot,
            slot_inc,
            slot_seq,
            ..
        } => post(s, *slot, (*slot_inc, *slot_seq), &|r| {
            (r.slot_inc, r.slot_seq) == (*slot_inc, *slot_seq)
        }),
        OpsAtomWire::MarkAnswered {
            target_author_prefix,
            slot,
            slot_inc,
            slot_seq,
        } => resolve(known, target_author_prefix).is_some_and(|a| {
            // C18: the mark is in the signer's register, or a newer one of theirs replaced it.
            post(a, *slot, (*slot_inc, *slot_seq), &|r| {
                r.responders
                    .get(&s)
                    .is_some_and(|v| *v >= (*slot_inc, *slot_seq))
            })
        }),
        OpsAtomWire::ClosePost {
            target_author_prefix,
            slot,
            slot_inc,
            slot_seq,
        } => resolve(known, target_author_prefix).is_some_and(|a| {
            post(a, *slot, (*slot_inc, *slot_seq), &|r| {
                let v = if a == s {
                    r.author_closed.as_ref()
                } else {
                    r.coord_closers.get(&s)
                };
                v.is_some_and(|v| *v >= (*slot_inc, *slot_seq))
            })
        }),
        OpsAtomWire::PinBlob { blob_hash, .. } => {
            let held = |r: &lantern_ops::BlobPinRecord| r.pinners.contains(&s);
            st.blob_pins.get(blob_hash).is_some_and(held)
                || st.blob_pins.values().filter(|r| held(r)).count() >= usize::from(max_blobs)
        }
        OpsAtomWire::DismissQuarantined { hub_prefix, slot } => resolve(known, hub_prefix)
            .and_then(|hub| st.roll_call.get(&SubjectKey::Guest { hub, slot: *slot }))
            .is_some_and(|r| r.dismissed_by.contains(&s)),
        OpsAtomWire::SetGuestDisposition {
            action,
            hub_prefix,
            slot,
            target_inc,
            target_seq,
        } => resolve(known, hub_prefix)
            .and_then(|hub| st.roll_call.get(&SubjectKey::Guest { hub, slot: *slot }))
            .is_some_and(|r| {
                let marks = match action {
                    ClearQuarantineAction::Keep => &r.ver_cleared_by,
                    ClearQuarantineAction::Dismiss => &r.ver_dismissed_by,
                };
                (r.inc, r.seq) > (*target_inc, *target_seq)
                    || marks
                        .get(&s)
                        .is_some_and(|v| *v >= (*target_inc, *target_seq))
            }),
        OpsAtomWire::SetBulletin { .. } => st
            .bulletins
            .get(&s)
            .is_some_and(|r| (r.inc, r.seq) >= (tx.inc, tx.seq)),
        OpsAtomWire::AssignPost {
            target_author_prefix,
            slot,
            slot_inc,
            slot_seq,
            ..
        } => resolve(known, target_author_prefix).is_some_and(|a| {
            post(a, *slot, (*slot_inc, *slot_seq), &|r| {
                r.assignments.get(&s).is_some_and(|ar| {
                    ((ar.slot_inc, ar.slot_seq), (ar.inc, ar.seq))
                        >= ((*slot_inc, *slot_seq), (tx.inc, tx.seq))
                })
            })
        }),
        OpsAtomWire::TeamCheckIn { slot, .. } => st
            .teams
            .get(&TeamKey {
                hub: s,
                slot: *slot,
            })
            .is_some_and(|r| (r.inc, r.seq) >= (tx.inc, tx.seq)),
    }
}

// ============================================================================
// SpineSpecOracle
// ============================================================================

/// What the oracle derives from one node, plus the ghost history the spec keeps beside it.
#[derive(Debug, Clone)]
pub struct NodeGhost {
    pub edges: BTreeSet<CanonicalVouch>,
    pub roster: SpecRoster,
    /// The spec's own projection (equal to Rust's, or `check_node` fails).
    pub view: CanonicalProjectedView,
    /// Rust's full projection, and the same without rows of revoked principals.
    pub full: ProjectedView,
    pub live: ProjectedView,
    /// `ever_blocked_*`: a latch entry may never disappear.
    pub ever_blocked: BTreeSet<PeerId>,
    /// `applied_log`: every op this node has committed, including ones compaction dropped.
    pub applied: BTreeMap<OpHash, SignedOpsTxV1>,
    staged_ops: BTreeMap<OpHash, SignedOpsTxV1>,
}

/// `ops_spine.qnt` `live_principal_view`, by the spec's revocation set.
pub fn live_principal_view(mut v: ProjectedView, r: &SpecRoster) -> ProjectedView {
    v.roll_call_view.retain(|k, _| r.live_subject(k));
    v.roll_call_sorted
        .retain(|row| r.live_subject(&row.subject));
    v.board_view.retain(|k, _| !r.revoked.contains(&k.author));
    v.board_sorted
        .retain(|p| !r.revoked.contains(&p.key.author));
    v.blob_view.retain(|_, b| !b.active_pinners.is_empty());
    v.blob_sorted.retain(|b| !b.active_pinners.is_empty());
    v.teams_view.retain(|k, _| !r.revoked.contains(&k.hub));
    v.teams_sorted.retain(|t| !r.revoked.contains(&t.key.hub));
    v
}

/// Only the rows that differ, for readable failures.
pub fn view_diff(a: &ProjectedView, b: &ProjectedView) -> String {
    fn rows<K: Ord + std::fmt::Debug, V: PartialEq + std::fmt::Debug>(
        out: &mut String,
        a: &BTreeMap<K, V>,
        b: &BTreeMap<K, V>,
    ) {
        for k in a.keys().chain(b.keys()).collect::<BTreeSet<_>>() {
            if a.get(k) != b.get(k) {
                out.push_str(&format!(
                    "\n{k:?}\n  left:  {:?}\n  right: {:?}",
                    a.get(k),
                    b.get(k)
                ));
            }
        }
    }
    let mut out = String::new();
    rows(&mut out, &a.roll_call_view, &b.roll_call_view);
    rows(&mut out, &a.board_view, &b.board_view);
    rows(&mut out, &a.blob_view, &b.blob_view);
    rows(&mut out, &a.teams_view, &b.teams_view);
    if a.bulletin != b.bulletin {
        out.push_str(&format!(
            "\nbulletin\n  left:  {:?}\n  right: {:?}",
            a.bulletin, b.bulletin
        ));
    }
    if out.is_empty() {
        out.push_str("same rows, different sort order");
    }
    out
}

pub struct SpineSpecOracle {
    pub anchors: SpecAnchors,
    pub ghosts: Vec<NodeGhost>,
    /// Vouch signatures already verified: `(signer, encoded vouch)`.
    verified_vouches: BTreeSet<(PeerId, Vec<u8>)>,
    pub steps_checked: u64,
    pub replays_checked: u64,
    pub equal_history_pairs: u64,
    pub equal_log_pairs: u64,
}

impl SpineSpecOracle {
    pub fn new(anchors: SpecAnchors, nodes: &[OpsState]) -> Self {
        let mut oracle = Self {
            anchors,
            ghosts: Vec::new(),
            verified_vouches: BTreeSet::new(),
            steps_checked: 0,
            replays_checked: 0,
            equal_history_pairs: 0,
            equal_log_pairs: 0,
        };
        for n in nodes {
            let g = oracle.derive(n, BTreeSet::new(), BTreeMap::new(), BTreeMap::new());
            oracle.ghosts.push(g);
        }
        oracle
    }

    fn derive(
        &self,
        n: &OpsState,
        ever_blocked: BTreeSet<PeerId>,
        applied: BTreeMap<OpHash, SignedOpsTxV1>,
        staged_ops: BTreeMap<OpHash, SignedOpsTxV1>,
    ) -> NodeGhost {
        let edges = canonical_vouches(&n.committed);
        let mut roster = spec_roster(&self.anchors, &edges, &n.blocked_latch);
        for subj in n.committed.roll_call.keys() {
            if let SubjectKey::Guest { hub, .. } = subj {
                roster.known_hubs.insert(*hub);
            }
        }
        let view = spec_project_view_hubs(
            &SpecRows::from_rust(&n.committed),
            &roster.revoked,
            &roster.unhubbed(),
            &roster.sidelined(),
        );
        let full = project_view(n);
        let live = live_principal_view(full.clone(), &roster);
        NodeGhost {
            edges,
            roster,
            view,
            full,
            live,
            ever_blocked,
            applied,
            staged_ops,
        }
    }

    fn known(&self) -> BTreeSet<PeerId> {
        let a = &self.anchors;
        [&a.members, &a.hub_relays, &a.vouch_candidates]
            .into_iter()
            .flatten()
            .copied()
            .collect()
    }

    /// Check one transition of node `idx` (`pre --ev--> nodes[idx]`, emitting `effs`), then every
    /// conjunct of `val inv` that the transition can have changed: those of node `idx`, and the
    /// pairwise ones between it and every other node. The other nodes did not move, so this is
    /// equivalent to rechecking the whole cluster. Returns the node's ghost from before the step.
    pub fn observe(
        &mut self,
        nodes: &[OpsState],
        idx: usize,
        pre: &OpsState,
        ev: &OpsEvent,
        effs: &[OpsEffect],
    ) -> Result<NodeGhost, String> {
        let post = &nodes[idx];
        let before = self.ghosts[idx].clone();
        let accepted = self.check_transition(&before, pre, ev, post, effs)?;

        let mut ever_blocked = before.ever_blocked.clone();
        ever_blocked.extend(post.blocked_latch.iter().copied());
        if let OpsEvent::BlockPeer { peer } = ev {
            ever_blocked.insert(*peer);
        }
        let mut applied = before.applied.clone();
        let mut staged_ops = before.staged_ops.clone();
        match ev {
            OpsEvent::DiskCommitOk => applied.append(&mut staged_ops),
            _ if post.staged.is_none() => {
                staged_ops.clear();
                // Accepted, but every op was already absorbed, so there was nothing to commit.
                applied.extend(accepted);
            }
            _ => staged_ops.extend(accepted),
        }
        self.ghosts[idx] = self.derive(post, ever_blocked, applied, staged_ops);

        self.check_effects(idx, effs)?;
        self.check_node(nodes, idx)?;
        if post.committed != pre.committed || post.blocked_latch != pre.blocked_latch {
            self.check_compacted_replay(nodes, idx)?;
        }
        for other in (0..nodes.len()).filter(|&o| o != idx) {
            self.check_pair(nodes, idx, other)?;
        }
        self.steps_checked += 1;
        Ok(before)
    }

    /// Every conjunct on every node and every pair, regardless of what changed last.
    pub fn check_all(&mut self, nodes: &[OpsState]) -> Check {
        for idx in 0..nodes.len() {
            let g = self.ghosts[idx].clone();
            self.ghosts[idx] = self.derive(&nodes[idx], g.ever_blocked, g.applied, g.staged_ops);
        }
        for idx in 0..nodes.len() {
            self.check_node(nodes, idx)?;
            self.check_compacted_replay(nodes, idx)?;
            for other in idx + 1..nodes.len() {
                self.check_pair(nodes, idx, other)?;
            }
        }
        Ok(())
    }

    pub fn assert_all(&mut self, nodes: &[OpsState]) {
        if let Err(e) = self.check_all(nodes) {
            panic!("SpineSpecOracle: {e}");
        }
    }

    // ------------------------------------------------------------------------
    // Transition conjuncts (the spec's sticky `*_bug_seen` observers)
    // ------------------------------------------------------------------------

    /// Returns the ops the spec accepts from this event.
    fn check_transition(
        &self,
        g: &NodeGhost,
        pre: &OpsState,
        ev: &OpsEvent,
        post: &OpsState,
        effs: &[OpsEffect],
    ) -> Result<BTreeMap<OpHash, SignedOpsTxV1>, String> {
        let unchanged = |why: &str| -> Check {
            ensure!(post == pre && effs.is_empty(), "{why}");
            Ok(())
        };
        let mut accepted = BTreeMap::new();

        // P4: nothing is sent on a step that only stages; commits replace the store whole.
        let sends = |e: &OpsEffect| {
            matches!(
                e,
                OpsEffect::BroadcastOpsFrame(_)
                    | OpsEffect::SendRepairBatch { .. }
                    | OpsEffect::BroadcastPqBurn(_)
            )
        };
        match ev {
            OpsEvent::DiskCommitOk => {
                if let Some(sd) = &pre.staged {
                    ensure!(
                        post.committed == sd.next_store && effs == sd.commit_effects,
                        "inv_p4_atomic_wal: commit did not install exactly the staged delta"
                    );
                }
            }
            OpsEvent::ReceiveSyncDigest { .. } => ensure!(
                post.staged.is_none() || !effs.iter().any(sends),
                "inv_p4_atomic_wal: digest reply sent before its staged delta was durable"
            ),
            _ => ensure!(
                !effs.iter().any(sends),
                "inv_p4_atomic_wal: radio effect before DiskCommitOk on {ev:?}"
            ),
        }
        if !matches!(ev, OpsEvent::DiskCommitOk) {
            let mut durable = post.committed.clone();
            if matches!(
                ev,
                OpsEvent::BlockPeer { .. } | OpsEvent::ReceivePqBurn { .. }
            ) {
                // A block may purge the revoked signers' ops at once; nothing else.
                durable.op_log.clone_from(&pre.committed.op_log);
            }
            ensure!(
                durable == pre.committed,
                "inv_p4_atomic_wal: durable store changed without DiskCommitOk on {ev:?}"
            );
            ensure!(
                post.staged == pre.staged
                    || post.staged.is_none()
                    || effs.contains(&OpsEffect::PersistOpsDelta),
                "inv_p4_atomic_wal: staged a delta without asking the shell to persist it"
            );
        }

        // P6: the latch only grows, and only by the peer this event revokes.
        let burn_accepted = |target: &PeerId, preimage: &[u8; 32]| {
            opens_commitment(&pre.config, &pre.committed, target, preimage)
        };
        let mut latch = pre.blocked_latch.clone();
        match ev {
            OpsEvent::BlockPeer { peer } => {
                latch.insert(*peer);
            }
            OpsEvent::ReceivePqBurn { target, preimage } if burn_accepted(target, preimage) => {
                latch.insert(*target);
            }
            _ => {}
        }
        ensure!(
            post.blocked_latch == latch,
            "inv_p6_revoked_containment: latch is {:?}, expected {latch:?}",
            post.blocked_latch
        );

        let cur = &pre.committed;
        let next = post
            .staged
            .as_ref()
            .map_or(&post.committed, |sd| &sd.next_store);
        check_monotone(cur, next)?;
        if !matches!(ev, OpsEvent::DiskCommitOk) && pre.staged.is_none() {
            ensure!(
                next.epoch_floor == cur.epoch_floor
                    || matches!(
                        ev,
                        OpsEvent::AdvanceEpoch { observed_epoch: d }
                            if *d == next.epoch_floor
                                && *d <= cur.epoch_floor + pre.config.max_epoch_step_days
                    )
                    || matches!(ev, OpsEvent::ConfirmEpochJump { confirmed_epoch: d } if *d == next.epoch_floor),
                "inv_c7_epoch_safety: day floor jumped {} -> {} on {ev:?}",
                cur.epoch_floor,
                next.epoch_floor
            );
        }

        match ev {
            OpsEvent::LocalPublishTx { tx } => {
                let ok = pre.staged.is_none()
                    && tx.signer == pre.config.self_id
                    && (tx.inc, tx.seq) == (cur.local_inc, cur.local_seq + 1)
                    && spec_authorizes(&g.roster, &pre.config, tx);
                if ok {
                    check_slot_choice(g, pre, tx)?;
                    accepted.insert(op_hash(tx), tx.clone());
                    ensure!(
                        post.staged.is_some(),
                        "inv_p4_atomic_wal: a valid local op was dropped"
                    );
                    self.check_batch(pre, next, &accepted)?;
                } else {
                    unchanged("inv_p2_provenance: an invalid local op changed state")?;
                }
            }
            OpsEvent::ReceiveOpsBatch {
                carrier,
                carrier_sig_valid,
                ops,
            } => {
                if pre.staged.is_none() && *carrier_sig_valid && g.roster.is_live_principal(carrier)
                {
                    accepted.extend(
                        ops.iter()
                            .filter(|tx| spec_authorizes(&g.roster, &pre.config, tx))
                            .map(|tx| (op_hash(tx), tx.clone())),
                    );
                }
                if accepted.is_empty() {
                    unchanged("inv_p2_provenance: a batch with no acceptable op changed state")?;
                } else {
                    self.check_batch(pre, next, &accepted)?;
                }
            }
            OpsEvent::ReceivePqBurn { target, preimage } => {
                if burn_accepted(target, preimage) {
                    let held = |st: &CommittedOpsStore| st.pq_burn_proofs.contains_key(target);
                    ensure!(
                        held(next),
                        "inv_d14_pq_burn_and_mac: a genuine burn left no proof to pass on"
                    );
                } else {
                    unchanged("inv_d14_pq_burn_and_mac: a wrong preimage changed state")?;
                }
            }
            OpsEvent::ReceiveRosterVouch { vouch } => {
                let live: BTreeSet<PeerId> = g
                    .roster
                    .coordinators
                    .difference(&g.roster.revoked)
                    .copied()
                    .collect();
                let voucher = vouch
                    .verify_against_coordinators(&pre.config.channel_id, &live, &BTreeSet::new())
                    .ok()
                    // C14: a vouch for a blocked peer is stored like any other.
                    .filter(|_| pre.staged.is_none());
                let Some(voucher) = voucher else {
                    unchanged("inv_d15_roster_lineage: an unverified vouch changed state")?;
                    return Ok(accepted);
                };
                // `edge_join`: one edge per (voucher, peer), then keep the lowest `cap` peers.
                let mut want = cur.roster_vouches.clone();
                let out = want.entry(voucher).or_default();
                let wins = out
                    .get(&vouch.peer_pk)
                    .is_none_or(|old| vouch.encode() > old.encode());
                if wins {
                    out.insert(vouch.peer_pk, vouch.clone());
                }
                let cap = usize::from(pre.config.max_roster_vouches_per_voucher);
                *out = std::mem::take(out).into_iter().take(cap).collect();
                ensure!(
                    next.roster_vouches == want,
                    "inv_d15_roster_lineage: stored edges differ from the spec's edge_join"
                );
            }
            OpsEvent::ReceiveSyncDigest { peer, digest } => {
                if pre.staged.is_none() && g.roster.is_live_principal(peer) {
                    self.check_burns_offered(pre, digest, effs, post)?;
                } else {
                    unchanged("inv_p6_revoked_containment: answered a revoked or unknown peer")?;
                }
            }
            OpsEvent::AdvanceEpoch { observed_epoch }
                if *observed_epoch > cur.epoch_floor + pre.config.max_epoch_step_days =>
            {
                ensure!(
                    post == pre,
                    "inv_c7_epoch_safety: a clock spike changed state"
                );
                ensure!(
                    pre.staged.is_some()
                        || effs
                            == [OpsEffect::EmitOpsAlarm(
                                OpsAlarmReason::EpochSpikeQuarantined,
                            )],
                    "inv_c7_epoch_safety: a clock spike raised no alarm"
                );
            }
            _ => {}
        }
        Ok(accepted)
    }

    /// P2 + P4: `next` holds every accepted op whole, and nothing that no accepted op explains.
    fn check_batch(
        &self,
        pre: &OpsState,
        next: &CommittedOpsStore,
        accepted: &BTreeMap<OpHash, SignedOpsTxV1>,
    ) -> Check {
        let known = self.known();
        let cur = &pre.committed;
        let mut subjects = BTreeSet::new();
        let mut posts = BTreeSet::new();
        let mut teams = BTreeSet::new();
        let mut signers = BTreeSet::new();
        for tx in accepted.values() {
            signers.insert(tx.signer);
            for atom in &tx.atoms {
                ensure!(
                    atom_took_effect(next, &known, pre.config.max_blobs_per_member, tx, atom),
                    "inv_p4_atomic_wal: part of an accepted op is missing: {atom:?}"
                );
                match atom {
                    OpsAtomWire::MemberCheckIn { .. } => {
                        subjects.insert(SubjectKey::Member(tx.signer));
                    }
                    OpsAtomWire::GuestCheckIn { slot, .. } => {
                        subjects.insert(SubjectKey::Guest {
                            hub: tx.signer,
                            slot: *slot,
                        });
                    }
                    OpsAtomWire::DismissQuarantined { hub_prefix, slot }
                    | OpsAtomWire::SetGuestDisposition {
                        hub_prefix, slot, ..
                    } => {
                        subjects.extend(
                            resolve(&known, hub_prefix)
                                .map(|hub| SubjectKey::Guest { hub, slot: *slot }),
                        );
                    }
                    OpsAtomWire::OpenPost { slot, .. } | OpsAtomWire::OpenPostV2 { slot, .. } => {
                        posts.insert(BoardKey {
                            author: tx.signer,
                            slot: *slot,
                        });
                    }
                    OpsAtomWire::MarkAnswered {
                        target_author_prefix,
                        slot,
                        ..
                    }
                    | OpsAtomWire::ClosePost {
                        target_author_prefix,
                        slot,
                        ..
                    }
                    | OpsAtomWire::AssignPost {
                        target_author_prefix,
                        slot,
                        ..
                    } => {
                        posts.extend(resolve(&known, target_author_prefix).map(|author| {
                            BoardKey {
                                author,
                                slot: *slot,
                            }
                        }));
                    }
                    OpsAtomWire::TeamCheckIn { slot, .. } => {
                        teams.insert(TeamKey {
                            hub: tx.signer,
                            slot: *slot,
                        });
                    }
                    OpsAtomWire::PinBlob { .. } | OpsAtomWire::SetBulletin { .. } => {}
                }
            }
        }
        for (h, tx) in &next.op_log {
            ensure!(
                cur.op_log.contains_key(h) || accepted.contains_key(h),
                "inv_p2_provenance: an op the spec rejects entered op_log: {tx:?}"
            );
        }
        for (k, rec) in &next.roll_call {
            ensure!(
                cur.roll_call.get(k) == Some(rec) || subjects.contains(k),
                "inv_p2_provenance: roll-call row {k:?} changed with no accepted op"
            );
        }
        for (k, rec) in &next.board {
            ensure!(
                cur.board.get(k) == Some(rec) || posts.contains(k),
                "inv_p2_provenance: post {k:?} changed with no accepted op"
            );
        }
        for (k, rec) in &next.teams {
            ensure!(
                cur.teams.get(k) == Some(rec) || teams.contains(k),
                "inv_h03_team_checkins: team {k:?} changed with no accepted op"
            );
        }
        let none = BTreeSet::new();
        for h in cur.blob_pins.keys().chain(next.blob_pins.keys()) {
            let pins = |st: &CommittedOpsStore| {
                st.blob_pins
                    .get(h)
                    .map_or_else(|| none.clone(), |r| r.pinners.clone())
            };
            ensure!(
                pins(cur)
                    .symmetric_difference(&pins(next))
                    .all(|p| signers.contains(p)),
                "inv_p2_provenance: a pin changed for someone who signed nothing"
            );
        }
        for (a, rec) in &next.bulletins {
            ensure!(
                cur.bulletins.get(a) == Some(rec) || signers.contains(a),
                "inv_c8_bulletin_authority: bulletin of {a:?} changed with no accepted op"
            );
        }
        Ok(())
    }

    /// D14 `pq_burn_sync_missed_bug_seen`: a digest that shows a burn is missing gets it offered.
    fn check_burns_offered(
        &self,
        pre: &OpsState,
        digest: &SyncDigestV1,
        effs: &[OpsEffect],
        post: &OpsState,
    ) -> Check {
        let offers = post
            .staged
            .as_ref()
            .map_or(effs, |sd| sd.commit_effects.as_slice());
        let mine = compute_sync_digest(pre, digest.salt_nonce);
        for (&target, &preimage) in &pre.committed.pq_burn_proofs {
            let b = bucket_index(&pq_burn_op_hash(&pre.config.channel_id, target, preimage));
            if mine.bucket_digests[b] == digest.bucket_digests[b] {
                continue;
            }
            ensure!(
                offers
                    .iter()
                    .any(|e| matches!(e, OpsEffect::BroadcastPqBurn(x) if x.target == target)),
                "inv_d14_pq_burn_and_mac: sync did not offer a burn the peer is missing"
            );
        }
        Ok(())
    }

    // ------------------------------------------------------------------------
    // State conjuncts
    // ------------------------------------------------------------------------

    /// P6 + P7 + D15 + C19: nothing signed by a revoked principal, and nothing dormant, is ever
    /// transmitted.
    fn check_effects(&self, idx: usize, effs: &[OpsEffect]) -> Check {
        let g = &self.ghosts[idx];
        let revoked = &g.roster.revoked;
        for e in effs {
            let sent = match e {
                OpsEffect::BroadcastOpsFrame(tx) => std::slice::from_ref(tx),
                OpsEffect::SendRepairBatch { missing_ops, .. } => missing_ops.as_slice(),
                _ => &[],
            };
            ensure!(
                sent.iter().all(|tx| !revoked.contains(&tx.signer)),
                "inv_p6_revoked_containment: transmitted an op signed by a revoked principal"
            );
            let repair = matches!(e, OpsEffect::SendRepairBatch { .. });
            ensure!(
                !repair
                    || sent
                        .iter()
                        .all(|tx| !spec_dormant(tx, &g.roster, &g.ever_blocked)),
                "inv_d15_roster_lineage: offered an op that waits on a peer with no lineage"
            );
        }
        Ok(())
    }

    fn check_node(&mut self, nodes: &[OpsState], idx: usize) -> Check {
        let n = &nodes[idx];
        self.check_c16_and_edges(n)?;
        let g = &self.ghosts[idx];
        let a = &self.anchors;
        let st = &n.committed;
        let r = &g.roster;
        let blk = &r.revoked;
        let unhubbed = r.unhubbed();
        let sidelined = r.sidelined();
        let out = &sidelined;
        let max_slot = u32::from(n.config.max_guests_per_hub);
        let member = |p: &PeerId| a.members.contains(p) || a.vouch_candidates.contains(p);
        let coord = |p: &PeerId| a.coordinators.contains(p) || a.vouch_candidates.contains(p);
        let hub = |p: &PeerId| a.hub_relays.contains(p) || a.vouch_candidates.contains(p);

        let rust = CanonicalProjectedView::from_rust(g.full.clone());
        ensure!(
            rust == g.view,
            "project_view: Rust differs from the spec projection\n rust: {rust:?}\n spec: {:?}",
            g.view
        );

        // P1 + C1: answers, closes, and assignments held in op_log are on the board, or superseded.
        let known = self.known();
        for tx in st.op_log.values() {
            for atom in &tx.atoms {
                if matches!(
                    atom,
                    OpsAtomWire::MarkAnswered { .. }
                        | OpsAtomWire::ClosePost { .. }
                        | OpsAtomWire::AssignPost { .. }
                ) {
                    ensure!(
                        atom_took_effect(st, &known, n.config.max_blobs_per_member, tx, atom),
                        "inv_p1_convergence: a board mark or assignment in op_log is missing"
                    );
                }
            }
        }

        for (subj, rec) in &st.roll_call {
            let ok = match subj {
                SubjectKey::Member(p) => member(p) && rec.signer == *p,
                SubjectKey::Guest { hub: h, slot } => {
                    hub(h) && u32::from(*slot) < max_slot && rec.signer == *h
                }
            };
            ensure!(
                ok,
                "inv_p2_provenance: row {subj:?} signed by {:?}",
                rec.signer
            );
        }
        ensure!(
            st.blob_pins
                .values()
                .all(|rec| rec.pinners.iter().all(member)),
            "inv_p2_provenance: a blob is pinned by a non-member"
        );

        for (subj, row) in &g.full.roll_call_view {
            ensure!(
                row.help_pinned_top
                    == (row.status == WelfareStatus::Help && row.trust != TrustBadge::Quarantined),
                "inv_p3_clockless_help_first: wrong Help pin on {subj:?}"
            );
        }
        for tx in st.op_log.values() {
            for atom in &tx.atoms {
                if matches!(atom, OpsAtomWire::MemberCheckIn { .. }) {
                    ensure!(
                        atom_took_effect(st, &known, n.config.max_blobs_per_member, tx, atom),
                        "inv_p3_clockless_help_first: an older check-in beat a newer one"
                    );
                }
            }
        }

        ensure!(
            st.board
                .keys()
                .all(|k| member(&k.author) && k.slot < n.config.max_post_slots),
            "inv_p5_bounded_anti_zombie: post outside the per-author slots"
        );

        // P6 + C1 + C2 + C6 + C15 + F2
        ensure!(
            g.ever_blocked.is_subset(&n.blocked_latch),
            "inv_p6_revoked_containment: a block was forgotten"
        );
        if let Some(sd) = &n.staged {
            // A restore (`RecoverIncarnation`) on a node that has blocked its own key stages only a
            // counter bump, in Rust and in Quint's `node_recover_incarnation` alike. The model
            // never blocks `east`'s own key, so it never meets this state. No op is in flight.
            let self_id = n.config.self_id;
            let bare_restore = sd.signers_used == BTreeSet::from([self_id])
                && sd.commit_effects.is_empty()
                && sd.next_store.op_log == st.op_log
                && sd.next_store.local_inc == st.local_inc + 1;
            ensure!(
                bare_restore || sd.signers_used.is_disjoint(&n.blocked_latch),
                "inv_p6_revoked_containment: staged delta signed or carried by a blocked peer"
            );
        }
        for (k, post) in &g.full.board_view {
            let rec = &st.board[k];
            let ok = match &post.lifecycle {
                PostLifecycleView::Answered(rs) => !rs.is_empty() && rs.is_disjoint(blk),
                PostLifecycleView::Closed => {
                    let v = (rec.slot_inc, rec.slot_seq);
                    rec.author_closed == Some(v) || live_at(&rec.coord_closers, &v, out)
                }
                PostLifecycleView::Open => true,
            };
            ensure!(
                ok,
                "inv_p6_revoked_containment: revoked vouch counts on {k:?}"
            );
        }
        for b in g.full.blob_view.values() {
            ensure!(
                b.active_pinners.is_disjoint(blk)
                    && (!b.active_pinners.is_empty() || b.trust == TrustBadge::Quarantined),
                "inv_p6_revoked_containment: revoked pinner keeps a blob trusted"
            );
        }
        for (subj, rec) in &st.roll_call {
            let row = g.full.roll_call_view.get(subj);
            match subj {
                SubjectKey::Member(p) => ensure!(
                    !(blk.contains(p) && rec.inc > 0)
                        || row.is_some_and(|v| v.trust == TrustBadge::Quarantined),
                    "inv_p6_revoked_containment: revoked member is not Quarantined"
                ),
                SubjectKey::Guest { hub: h, slot } => {
                    let version = (rec.inc, rec.seq);
                    let dismissed = live_at(&rec.ver_dismissed_by, &version, out)
                        || (unhubbed.contains(h) && any_live(&rec.dismissed_by, out));
                    ensure!(
                        row.is_some() == (rec.inc > 0 && !dismissed),
                        "inv_f05_guest_disposition: wrong visibility for {subj:?}"
                    );
                    ensure!(
                        !unhubbed.contains(h)
                            || live_at(&rec.ver_cleared_by, &version, out)
                            || row.is_none_or(|v| v.trust == TrustBadge::Quarantined),
                        "inv_p6_revoked_containment: guest of a revoked or demoted Hub is trusted"
                    );
                    // F-05 + C18: every live mark, counting or still waiting, is for this version
                    // or a newer one and has its signed op for exactly the version it names.
                    for (marks, want) in [
                        (&rec.ver_dismissed_by, ClearQuarantineAction::Dismiss),
                        (&rec.ver_cleared_by, ClearQuarantineAction::Keep),
                    ] {
                        for (c, marked) in marks.iter().filter(|(c, _)| !blk.contains(c)) {
                            ensure!(
                                *marked >= version,
                                "inv_f05_guest_disposition: stale {want:?} kept on {subj:?}"
                            );
                            let backed = st.op_log.values().any(|tx| {
                                tx.signer == *c
                                    && tx.atoms.iter().any(|at| {
                                        matches!(at, OpsAtomWire::SetGuestDisposition {
                                            action, hub_prefix, slot: s, target_inc, target_seq,
                                        } if *action == want
                                            && *hub_prefix == h.prefix8()
                                            && s == slot
                                            && (*target_inc, *target_seq) == *marked)
                                    })
                            });
                            ensure!(
                                coord(c) && backed,
                                "inv_f05_guest_disposition: {want:?} on {subj:?} has no signed op \
                                 for this version"
                            );
                        }
                    }
                }
            }
        }

        ensure!(
            st.epoch_floor >= 100,
            "inv_c7_epoch_safety: day floor fell below its start"
        );

        // C8 + F-06
        for (author, rec) in &st.bulletins {
            ensure!(
                coord(author),
                "inv_c8_bulletin_authority: non-coordinator holds a bulletin"
            );
            ensure!(
                rec.lamport >= 1,
                "inv_f06_lamport_recovery: bulletin counter out of bounds"
            );
            ensure!(
                st.op_log.values().all(|tx| {
                    tx.signer != *author
                        || (tx.inc, tx.seq) <= (rec.inc, rec.seq)
                        || !tx
                            .atoms
                            .iter()
                            .any(|at| matches!(at, OpsAtomWire::SetBulletin { .. }))
                }),
                "inv_c8_bulletin_authority: op_log holds a newer bulletin than the register"
            );
        }
        let newest = st
            .bulletins
            .iter()
            .filter(|(p, _)| !out.contains(p))
            .max_by_key(|(p, rec)| (rec.lamport, **p));
        let pinned_ok = match (&g.full.bulletin, newest) {
            (None, newest) => newest.is_none_or(|(_, rec)| rec.body.is_empty()),
            (Some(b), Some((p, rec))) => {
                b.author == *p
                    && b.lamport == rec.lamport
                    && b.body == rec.body
                    && !b.body.is_empty()
            }
            (Some(_), None) => false,
        };
        ensure!(
            pinned_ok,
            "inv_c8_bulletin_authority: pinned bulletin is not the newest live one"
        );
        for c in r.coordinators.difference(blk) {
            let max_other = st
                .bulletins
                .iter()
                .filter(|(p, _)| *p != c && !out.contains(p))
                .map(|(_, rec)| rec.lamport)
                .max()
                .unwrap_or(0);
            let got = n.next_bulletin_lamport_for(*c).ok();
            ensure!(
                got == max_other.checked_add(1),
                "inv_f06_lamport_recovery: next counter is {got:?}, newest other is {max_other}"
            );
        }

        for (target, preimage) in &st.pq_burn_proofs {
            ensure!(
                opens_commitment(&n.config, st, target, preimage)
                    && n.blocked_latch.contains(target),
                "inv_d14_pq_burn_and_mac: stored burn proof is not genuine, or not latched"
            );
        }

        // D15
        for (subj, row) in &g.full.roll_call_view {
            if let SubjectKey::Member(p) = subj {
                ensure!(
                    row.trust != TrustBadge::Verified || r.is_live_principal(p),
                    "inv_d15_roster_lineage: Verified row for someone with no live lineage"
                );
            }
        }
        for (k, post) in &g.full.board_view {
            ensure!(
                post.trust != TrustBadge::Verified || r.is_live_principal(&k.author),
                "inv_d15_roster_lineage: Verified post for someone with no live lineage"
            );
        }
        for (tk, tv) in &g.full.teams_view {
            ensure!(
                tv.trust != TrustBadge::Verified || r.is_live_principal(&tk.hub),
                "inv_d15_roster_lineage: Verified team for someone with no live lineage"
            );
        }

        // H-03 + F5 (`inv_f5_board_v2_and_assign`): V2 post confirmation, per-coordinator
        // assignments, C18 target-version pruning, and F-06 self-excluding assign Lamport.
        for (k, rec) in &st.board {
            let ver = (rec.slot_inc, rec.slot_seq);
            let live_win = rec
                .assignments
                .iter()
                .filter(|(c, ar)| (ar.slot_inc, ar.slot_seq) == ver && !out.contains(c))
                .max_by(|(c1, a1), (c2, a2)| {
                    (a1.lamport, a1.state.rank(), *c1).cmp(&(a2.lamport, a2.state.rank(), *c2))
                });
            let (exp_state, exp_unit) = live_win
                .map(|(_, ar)| (ar.state, ar.unit.as_str()))
                .unwrap_or((TaskState::Unassigned, ""));
            let exp_confirmed = (rec.confirmed && !out.contains(&k.author))
                || live_win.is_some_and(|(_, ar)| ar.confirmed);
            for (c, ar) in &rec.assignments {
                ensure!(
                    coord(c) && ar.lamport >= 1 && (ar.slot_inc, ar.slot_seq) >= ver,
                    "inv_f5_board_v2_and_assign: invalid or stale assignment by {c:?} on {k:?}"
                );
                let matches_assign = |tx: &SignedOpsTxV1| {
                    tx.signer == *c
                        && (tx.inc, tx.seq, tx.epoch_day) == (ar.inc, ar.seq, ar.epoch_day)
                        && tx.atoms.iter().any(|at| {
                            matches!(at, OpsAtomWire::AssignPost {
                                target_author_prefix,
                                slot,
                                slot_inc,
                                slot_seq,
                                lamport,
                                state,
                                confirmed,
                                unit,
                            } if *target_author_prefix == k.author.prefix8()
                                && *slot == k.slot
                                && (*slot_inc, *slot_seq) == (ar.slot_inc, ar.slot_seq)
                                && *lamport == ar.lamport
                                && *state == ar.state
                                && *confirmed == ar.confirmed
                                && *unit == ar.unit)
                        })
                };
                ensure!(
                    g.applied.values().any(matches_assign),
                    "inv_f5_board_v2_and_assign: assignment by {c:?} on {k:?} has no applied op"
                );
                if !blk.contains(c) && !n.blocked_latch.contains(&k.author) {
                    ensure!(
                        st.op_log.values().any(matches_assign),
                        "inv_f5_board_v2_and_assign: assignment by {c:?} on {k:?} has no signed op"
                    );
                }
            }
            for c in r.coordinators.difference(blk) {
                let max_other = rec
                    .assignments
                    .iter()
                    .filter(|(p, ar)| {
                        *p != c && !out.contains(p) && (ar.slot_inc, ar.slot_seq) == ver
                    })
                    .map(|(_, ar)| ar.lamport)
                    .max()
                    .unwrap_or(0);
                let got = rec.next_assign_lamport_for(*c, out).ok();
                ensure!(
                    got == max_other.checked_add(1),
                    "inv_f5_board_v2_and_assign: next counter {got:?} != {max_other} + 1"
                );
            }
            if rec.slot_inc > 0 {
                let Some(pv) = g.full.board_view.get(k) else {
                    return Err(format!(
                        "inv_f5_board_v2_and_assign: active post {k:?} missing from board_view"
                    ));
                };
                ensure!(
                    pv.task_state == exp_state
                        && pv.assigned_unit == exp_unit
                        && pv.confirmed == exp_confirmed
                        && pv.urgency == rec.urgency
                        && pv.place == rec.place
                        && pv.body == rec.body
                        && pv.contact == rec.contact,
                    "inv_f5_board_v2_and_assign: projected V2/assign fields mismatch on {k:?}"
                );
            } else {
                ensure!(
                    !g.full.board_view.contains_key(k),
                    "inv_f5_board_v2_and_assign: placeholder post {k:?} shown in board_view"
                );
            }
        }

        // H-03 (`inv_h03_team_checkins`): per-signer bounded team slots, provenance & quarantine.
        ensure!(
            g.full.teams_view.len() == st.teams.len(),
            "inv_h03_team_checkins: teams_view count differs from committed teams"
        );
        for (tk, rec) in &st.teams {
            ensure!(
                (member(&tk.hub) || hub(&tk.hub))
                    && tk.slot < n.config.max_teams_per_hub
                    && rec.signer == tk.hub
                    && !rec.callsign.is_empty()
                    && rec.inc >= 1
                    && rec.seq >= 1,
                "inv_h03_team_checkins: malformed or unauthorized team row {tk:?}"
            );
            let exp_trust = if blk.contains(&tk.hub) {
                TrustBadge::Quarantined
            } else {
                TrustBadge::Verified
            };
            ensure!(
                g.full
                    .teams_view
                    .get(tk)
                    .is_some_and(|tv| tv.trust == exp_trust && tv.status == rec.status),
                "inv_h03_team_checkins: projected team trust/status mismatch on {tk:?}"
            );
            ensure!(
                blk.contains(&tk.hub)
                    || g.applied
                        .values()
                        .any(|tx| tx.signer == tk.hub && (tx.inc, tx.seq) == (rec.inc, rec.seq)),
                "inv_h03_team_checkins: team {tk:?} is at a version its signer never published"
            );
        }
        ensure!(
            st.op_log
                .values()
                .all(|tx| r.is_live_principal(&tx.signer) || blk.contains(&tx.signer)),
            "inv_d15_roster_lineage: op_log holds a signer unknown to the roster"
        );
        let blank = SyncDigestV1 {
            flock_tag: FlockTag::derive(&n.config.channel_id),
            salt_nonce: 0x5EED,
            sender_inc: 1,
            sender_seq_lo24: 0,
            bucket_digests: [0; 8],
        };
        let live_and_awake = |tx: &SignedOpsTxV1| {
            r.is_live_principal(&tx.signer) && !spec_dormant(tx, r, &n.blocked_latch)
        };
        ensure!(
            compute_repair_ops(n, &blank).iter().all(live_and_awake),
            "inv_d15_roster_lineage: sync would offer a revoked or dormant op"
        );
        ensure!(
            n.blocked_latch.is_subset(blk) && n.revoked_set().is_subset(blk),
            "inv_d15_roster_lineage: revoked set disagrees with the spec"
        );

        // P1 + C18: only its owner's own op sets an entry's version, so nobody else's mark can
        // hide or replace it. Every body is at a version its owner published, and never older
        // than one this node has applied.
        for (k, rec) in &st.board {
            let published = |tx: &SignedOpsTxV1| {
                tx.signer == k.author
                    && tx.atoms.iter().any(|at| {
                        matches!(at,
                            OpsAtomWire::OpenPost { slot, slot_inc, slot_seq, .. }
                            | OpsAtomWire::OpenPostV2 { slot, slot_inc, slot_seq, .. }
                            if *slot == k.slot && (*slot_inc, *slot_seq) == (rec.slot_inc, rec.slot_seq))
                    })
            };
            ensure!(
                rec.slot_inc == 0 || g.applied.values().any(published),
                "inv_p1_convergence: post {k:?} is at a version its author never published"
            );
        }
        for (subj, rec) in &st.roll_call {
            ensure!(
                rec.inc == 0
                    || g.applied
                        .values()
                        .any(|tx| tx.signer == rec.signer && (tx.inc, tx.seq) == (rec.inc, rec.seq)),
                "inv_p1_convergence: row {subj:?} is at a version its owner never published"
            );
        }
        for tx in g.applied.values() {
            for atom in &tx.atoms {
                let held = match atom {
                    OpsAtomWire::OpenPost {
                        slot,
                        slot_inc,
                        slot_seq,
                        ..
                    }
                    | OpsAtomWire::OpenPostV2 {
                        slot,
                        slot_inc,
                        slot_seq,
                        ..
                    } => st
                        .board
                        .get(&BoardKey {
                            author: tx.signer,
                            slot: *slot,
                        })
                        .is_some_and(|r| (r.slot_inc, r.slot_seq) >= (*slot_inc, *slot_seq)),
                    OpsAtomWire::MemberCheckIn { .. } => st
                        .roll_call
                        .get(&SubjectKey::Member(tx.signer))
                        .is_some_and(|r| (r.inc, r.seq) >= (tx.inc, tx.seq)),
                    OpsAtomWire::GuestCheckIn { slot, .. } => st
                        .roll_call
                        .get(&SubjectKey::Guest {
                            hub: tx.signer,
                            slot: *slot,
                        })
                        .is_some_and(|r| (r.inc, r.seq) >= (tx.inc, tx.seq)),
                    OpsAtomWire::TeamCheckIn { slot, .. } => st
                        .teams
                        .get(&TeamKey {
                            hub: tx.signer,
                            slot: *slot,
                        })
                        .is_some_and(|r| (r.inc, r.seq) >= (tx.inc, tx.seq)),
                    _ => true,
                };
                ensure!(
                    held,
                    "inv_p1_convergence: an applied entry by {:?} is gone or older than applied",
                    tx.signer
                );
            }
        }
        Ok(())
    }

    /// D15 edges and C16 commitments, committed and staged: signed by who they claim, within cap.
    fn check_c16_and_edges(&mut self, n: &OpsState) -> Check {
        for st in std::iter::once(&n.committed).chain(n.staged.iter().map(|sd| &sd.next_store)) {
            for (voucher, out) in &st.roster_vouches {
                ensure!(
                    self.anchors.coordinators.contains(voucher)
                        || self.anchors.vouch_candidates.contains(voucher),
                    "inv_d15_roster_lineage: edge from someone who can never be a coordinator"
                );
                ensure!(
                    out.len() <= usize::from(n.config.max_roster_vouches_per_voucher),
                    "inv_d15_roster_lineage: voucher exceeds its edge cap"
                );
                for (peer, v) in out {
                    ensure!(
                        v.peer_pk == *peer && self.signed_by(n, *voucher, v),
                        "inv_d15_roster_lineage: stored edge is not signed by its voucher"
                    );
                }
            }
            for ((peer, commit), v) in &st.self_burn_commits {
                ensure!(
                    v.peer_pk == *peer
                        && v.pq_burn_commit == Some(*commit)
                        && self.signed_by(n, *peer, v),
                    "inv_c16_burn_commit_provenance: burn commitment not signed by its owner"
                );
            }
        }
        Ok(())
    }

    fn signed_by(&mut self, n: &OpsState, signer: PeerId, v: &lantern_ops::RosterVouchV1) -> bool {
        let key = (signer, v.encode());
        if self.verified_vouches.contains(&key) {
            return true;
        }
        let ok = v
            .verify_against_coordinators(
                &n.config.channel_id,
                &BTreeSet::from([signer]),
                &BTreeSet::new(),
            )
            .is_ok();
        if ok {
            self.verified_vouches.insert(key);
        }
        ok
    }

    /// `inv_p1` (c): a late joiner fed only the compacted log sees what this node sees.
    fn check_compacted_replay(&mut self, nodes: &[OpsState], idx: usize) -> Check {
        let n = &nodes[idx];
        if n.staged.is_some() {
            return Ok(());
        }
        let g = &self.ghosts[idx];
        let r = &g.roster;
        let mut cfg = n.config.clone();
        cfg.members.clone_from(&r.members);
        cfg.coordinators.clone_from(&r.coordinators);
        cfg.hub_relays.clone_from(&r.hub_relays);
        let mut compacted = n.committed.clone();
        compact_op_log(&mut compacted, &n.blocked_latch, &r.revoked, &cfg);

        let mut fresh = OpsState::new(n.config.clone(), n.committed.epoch_floor);
        fresh.blocked_latch.clone_from(&n.blocked_latch);
        fresh
            .committed
            .roster_vouches
            .clone_from(&n.committed.roster_vouches);
        let ops: Vec<SignedOpsTxV1> = compacted
            .op_log
            .into_values()
            .filter(|tx| !r.revoked.contains(&tx.signer) && !spec_dormant(tx, r, &n.blocked_latch))
            .collect();
        let carrier = r
            .members
            .iter()
            .chain(&r.hub_relays)
            .find(|p| r.is_live_principal(p))
            .copied();
        if let Some(carrier) = carrier
            && !ops.is_empty()
        {
            let (staged, _) = step(
                &fresh,
                OpsEvent::ReceiveOpsBatch {
                    carrier,
                    carrier_sig_valid: true,
                    ops,
                },
            );
            fresh = step(&staged, OpsEvent::DiskCommitOk).0;
        }
        let vf = project_view(&fresh);
        self.replays_checked += 1;
        let has_dormant_hub_residue = !r.known_hubs.is_subset(&r.hub_relays);
        if r.revoked.is_empty() && !has_dormant_hub_residue {
            ensure!(
                vf == g.full,
                "inv_p1_convergence: compacted replay (left) differs from the node (right): {}",
                view_diff(&vf, &g.full)
            );
        } else {
            let vf = live_principal_view(vf, r);
            ensure!(
                vf == g.live,
                "inv_p1_convergence: compacted replay (left) differs from the node (right) for \
                 live principals: {}",
                view_diff(&vf, &g.live)
            );
        }
        Ok(())
    }

    /// `inv_p1` (a) and (b).
    fn check_pair(&mut self, nodes: &[OpsState], i: usize, j: usize) -> Check {
        let (a, b) = (&nodes[i], &nodes[j]);
        let (ga, gb) = (&self.ghosts[i], &self.ghosts[j]);
        if a.staged.is_some()
            || b.staged.is_some()
            || a.blocked_latch != b.blocked_latch
            || ga.edges != gb.edges
            || a.committed.epoch_floor != b.committed.epoch_floor
        {
            return Ok(());
        }
        if !ga.applied.is_empty() && ga.applied.keys().eq(gb.applied.keys()) {
            self.equal_history_pairs += 1;
            ensure!(
                ga.full == gb.full,
                "inv_p1_convergence: nodes {i} and {j} applied the same ops but differ"
            );
        }
        if !a.committed.op_log.is_empty() && a.committed.op_log.keys().eq(b.committed.op_log.keys())
        {
            self.equal_log_pairs += 1;
            ensure!(
                ga.live == gb.live,
                "inv_p1_convergence: nodes {i} and {j} hold the same op_log but differ: {}",
                view_diff(&ga.live, &gb.live)
            );
        }
        Ok(())
    }
}

fn op_hash(tx: &SignedOpsTxV1) -> OpHash {
    tx.op_hash().expect("op must hash")
}

/// `verify_pq_burn`: does `preimage` open a Desk-set commitment, or one `target` signed itself?
fn opens_commitment(
    cfg: &OpsConfig,
    st: &CommittedOpsStore,
    target: &PeerId,
    preimage: &[u8; 32],
) -> bool {
    let commit = derive_pq_burn_commit(target.as_bytes(), preimage);
    cfg.pq_burn_commits.get(target) == Some(&commit)
        || st.self_burn_commits.contains_key(&(*target, commit))
}

/// P5 + C1 + C5 + F-05: registers only move forward. `zombie_resurrection_bug_seen` is the case
/// where a closed post loses its close at the same version.
fn check_monotone(cur: &CommittedOpsStore, next: &CommittedOpsStore) -> Check {
    for (k, old) in &cur.board {
        let Some(new) = next.board.get(k) else {
            return Err(format!("inv_p5_bounded_anti_zombie: post {k:?} vanished"));
        };
        let (vo, vn) = ((old.slot_inc, old.slot_seq), (new.slot_inc, new.slot_seq));
        // C18: at one version a register only moves to a newer version; a newer body may drop
        // marks for the older one, never marks for itself or later.
        let kept = |o: &BTreeMap<PeerId, (u32, u32)>, n: &BTreeMap<PeerId, (u32, u32)>| {
            o.iter()
                .all(|(p, v)| *v < vn || n.get(p).is_some_and(|w| w >= v))
        };
        let assign_kept = old.assignments.iter().all(|(c, ao)| {
            (ao.slot_inc, ao.slot_seq) < vn
                || new.assignments.get(c).is_some_and(|an| {
                    ((an.slot_inc, an.slot_seq), (an.inc, an.seq))
                        >= ((ao.slot_inc, ao.slot_seq), (ao.inc, ao.seq))
                })
        });
        ensure!(
            vn >= vo
                && (old.author_closed.is_none_or(|v| v < vn)
                    || new.author_closed >= old.author_closed)
                && kept(&old.coord_closers, &new.coord_closers)
                && kept(&old.responders, &new.responders)
                && assign_kept,
            "inv_p5_bounded_anti_zombie: post {k:?} went backwards"
        );
    }
    for (k, old) in &cur.roll_call {
        let Some(new) = next.roll_call.get(k) else {
            return Err(format!("inv_p3_clockless_help_first: row {k:?} vanished"));
        };
        let (vo, vn) = ((old.inc, old.seq), (new.inc, new.seq));
        let kept = |o: &BTreeMap<PeerId, (u32, u64)>, n: &BTreeMap<PeerId, (u32, u64)>| {
            o.iter()
                .all(|(p, v)| *v < vn || n.get(p).is_some_and(|w| w >= v))
        };
        ensure!(
            vn >= vo
                && kept(&old.ver_cleared_by, &new.ver_cleared_by)
                && kept(&old.ver_dismissed_by, &new.ver_dismissed_by),
            "inv_p3_clockless_help_first: row {k:?} went backwards"
        );
    }
    for (a, old) in &cur.bulletins {
        ensure!(
            next.bulletins
                .get(a)
                .is_some_and(|new| (new.inc, new.seq) >= (old.inc, old.seq)),
            "inv_c8_bulletin_authority: bulletin register went backwards"
        );
    }
    for (k, old) in &cur.teams {
        ensure!(
            next.teams
                .get(k)
                .is_some_and(|new| (new.inc, new.seq) >= (old.inc, old.seq)),
            "inv_h03_team_checkins: team {k:?} vanished or went backwards"
        );
    }
    ensure!(
        next.epoch_floor >= cur.epoch_floor,
        "inv_c7_epoch_safety: day floor went backwards"
    );
    Ok(())
}

/// P5 (`help_evicted_before_safe_bug_seen`, `need_evicted_before_offer_bug_seen`): a node's own
/// new entry never overwrites a live Help while another slot would do, nor an open Need while one
/// of its own Offers (or a free, answered or closed slot) would.
fn check_slot_choice(g: &NodeGhost, pre: &OpsState, tx: &SignedOpsTxV1) -> Check {
    let st = &pre.committed;
    let blk = &g.roster.revoked;
    let unhubbed = g.roster.unhubbed();
    let sidelined = g.roster.sidelined();
    let out = &sidelined;
    for atom in &tx.atoms {
        match atom {
            OpsAtomWire::GuestCheckIn { slot, .. } => {
                let rows = SpecRows::from_rust(st).roll_call;
                let live_help = |slot: u16| {
                    rows.get(&SubjectKey::Guest {
                        hub: tx.signer,
                        slot,
                    })
                    .is_some_and(|r| {
                        r.has_body()
                            && r.status == WelfareStatus::Help
                            && !guest_dismissed(r, &unhubbed, out)
                    })
                };
                ensure!(
                    !live_help(*slot) || (0..pre.config.max_guests_per_hub).all(live_help),
                    "inv_p5_bounded_anti_zombie: a Help guest was evicted before a Safe one"
                );
            }
            OpsAtomWire::OpenPost { slot, .. } | OpsAtomWire::OpenPostV2 { slot, .. } => {
                let rows = SpecRows::from_rust(st).board;
                let slot_prio = |s: u8| -> u8 {
                    let Some(r) = rows.get(&BoardKey {
                        author: tx.signer,
                        slot: s,
                    }) else {
                        return 0;
                    };
                    if !r.has_open_body() {
                        return 0;
                    }
                    if r.author_closed_now() || any_live(&r.coord_closers_now(), out) {
                        1
                    } else if any_live(&r.responders_now(), blk) {
                        2
                    } else if r.post_kind == PostKind::Offer {
                        3
                    } else if r.confirmed_live(&tx.signer, out) {
                        7
                    } else {
                        match r.urgency {
                            Urgency::Standard => 4,
                            Urgency::Urgent => 5,
                            Urgency::Emergency => 6,
                        }
                    }
                };
                let chosen = slot_prio(*slot);
                ensure!(
                    (0..pre.config.max_post_slots).all(|s| slot_prio(s) >= chosen),
                    "inv_p5_bounded_anti_zombie: higher-priority post slot evicted before lower"
                );
            }
            _ => {}
        }
    }
    Ok(())
}

// ============================================================================
// ITF export (`Rust DST -> Quint`)
// ============================================================================

/// One step of a DST run, seen as the spec's two islands.
#[derive(Debug, Clone)]
pub struct DstSnapshot {
    pub east: OpsState,
    pub west: OpsState,
    pub east_ghost: NodeGhost,
    pub west_ghost: NodeGhost,
    pub east_effects: Vec<OpsEffect>,
    pub west_effects: Vec<OpsEffect>,
    /// Spec `seen_*` observers that have fired so far.
    pub seen: BTreeSet<&'static str>,
}

/// Readable names for the keys and hashes in an exported trace.
#[derive(Debug, Clone, Default)]
pub struct ItfNames {
    pub peers: BTreeMap<PeerId, String>,
    pub blobs: BTreeMap<BlobHash, String>,
}

fn itf_int(v: impl Into<u64>) -> Value {
    json!({ "#bigint": v.into().to_string() })
}

fn itf_set(items: impl IntoIterator<Item = Value>) -> Value {
    json!({ "#set": items.into_iter().collect::<Vec<_>>() })
}

fn itf_map(items: impl IntoIterator<Item = (Value, Value)>) -> Value {
    json!({ "#map": items.into_iter().map(|(k, v)| json!([k, v])).collect::<Vec<_>>() })
}

fn itf_ver<A: Into<u64>, B: Into<u64>>(v: (A, B)) -> Value {
    json!({ "#tup": [itf_int(v.0), itf_int(v.1)] })
}

fn itf_tag(tag: &str) -> Value {
    json!({ "tag": tag, "value": { "#tup": [] } })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

impl ItfNames {
    fn peer(&self, p: &PeerId) -> Value {
        Value::String(
            self.peers
                .get(p)
                .unwrap_or_else(|| panic!("no ITF name for {p:?}"))
                .clone(),
        )
    }

    fn by_prefix(&self, prefix: &[u8; 8]) -> Value {
        self.peer(&resolve(self.peers.keys(), prefix).expect("prefix names one principal"))
    }

    fn peers<'a>(&self, ps: impl IntoIterator<Item = &'a PeerId>) -> Value {
        itf_set(ps.into_iter().map(|p| self.peer(p)))
    }

    fn marks<A, B>(&self, marks: &BTreeMap<PeerId, (A, B)>) -> Value
    where
        A: Into<u64> + Copy,
        B: Into<u64> + Copy,
    {
        itf_map(marks.iter().map(|(p, v)| (self.peer(p), itf_ver(*v))))
    }

    fn blob(&self, h: &BlobHash) -> Value {
        Value::String(
            self.blobs
                .get(h)
                .unwrap_or_else(|| panic!("no ITF name for {h:?}"))
                .clone(),
        )
    }

    fn subject(&self, k: &SubjectKey) -> Value {
        match k {
            SubjectKey::Member(p) => json!({ "tag": "SubjMember", "value": self.peer(p) }),
            SubjectKey::Guest { hub, slot } => json!({
                "tag": "SubjGuest",
                "value": { "hub": self.peer(hub), "slot": itf_int(*slot) },
            }),
        }
    }

    fn atom(&self, atom: &OpsAtomWire) -> Value {
        let (tag, value) = match atom {
            OpsAtomWire::MemberCheckIn { status, .. } => (
                "AtomMemberCheckIn",
                json!({ "status": itf_status(*status) }),
            ),
            OpsAtomWire::GuestCheckIn { slot, status, .. } => (
                "AtomGuestCheckIn",
                json!({ "slot": itf_int(*slot), "status": itf_status(*status) }),
            ),
            OpsAtomWire::OpenPost {
                post_kind,
                slot,
                slot_inc,
                slot_seq,
                q_code,
                ..
            } => (
                "AtomOpenPost",
                json!({
                    "slot": itf_int(*slot), "slot_inc": itf_int(*slot_inc),
                    "slot_seq": itf_int(*slot_seq), "post_kind": itf_kind(*post_kind),
                    "q_code": itf_int(q_code.to_byte()),
                }),
            ),
            OpsAtomWire::MarkAnswered {
                target_author_prefix,
                slot,
                slot_inc,
                slot_seq,
            }
            | OpsAtomWire::ClosePost {
                target_author_prefix,
                slot,
                slot_inc,
                slot_seq,
            } => (
                if matches!(atom, OpsAtomWire::ClosePost { .. }) {
                    "AtomClosePost"
                } else {
                    "AtomMarkAnswered"
                },
                json!({
                    "target_author": self.by_prefix(target_author_prefix), "slot": itf_int(*slot),
                    "slot_inc": itf_int(*slot_inc), "slot_seq": itf_int(*slot_seq),
                }),
            ),
            OpsAtomWire::PinBlob { blob_hash, .. } => {
                ("AtomPinBlob", json!({ "blob_id": self.blob(blob_hash) }))
            }
            OpsAtomWire::DismissQuarantined { hub_prefix, slot } => (
                "AtomDismissQuarantined",
                json!({ "hub": self.by_prefix(hub_prefix), "slot": itf_int(*slot) }),
            ),
            OpsAtomWire::SetGuestDisposition {
                action,
                hub_prefix,
                slot,
                target_inc,
                target_seq,
            } => (
                "AtomSetGuestDisposition",
                json!({
                    "disp_action": itf_tag(match action {
                        ClearQuarantineAction::Keep => "DispKeep",
                        ClearQuarantineAction::Dismiss => "DispDismiss",
                    }),
                    "hub": self.by_prefix(hub_prefix), "slot": itf_int(*slot),
                    "target_inc": itf_int(*target_inc), "target_seq": itf_int(*target_seq),
                }),
            ),
            OpsAtomWire::SetBulletin { lamport, body } => (
                "AtomSetBulletin",
                json!({ "lamport": itf_int(*lamport), "msg": body }),
            ),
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
            } => (
                "AtomOpenPostV2",
                json!({
                    "slot": itf_int(*slot),
                    "slot_inc": itf_int(*slot_inc),
                    "slot_seq": itf_int(*slot_seq),
                    "post_kind": itf_kind(*post_kind),
                    "q_code": itf_int(q_code.to_byte()),
                    "urgency": itf_urgency(*urgency),
                    "confirmed": *confirmed,
                    "place": place,
                    "body": body,
                    "contact": contact,
                }),
            ),
            OpsAtomWire::AssignPost {
                target_author_prefix,
                slot,
                slot_inc,
                slot_seq,
                lamport,
                state,
                confirmed,
                unit,
            } => (
                "AtomAssignPost",
                json!({
                    "target_author": self.by_prefix(target_author_prefix),
                    "slot": itf_int(*slot),
                    "slot_inc": itf_int(*slot_inc),
                    "slot_seq": itf_int(*slot_seq),
                    "lamport": itf_int(*lamport),
                    "state": itf_task_state(*state),
                    "confirmed": *confirmed,
                    "unit": unit,
                }),
            ),
            OpsAtomWire::TeamCheckIn {
                slot,
                status,
                active_in_field,
                headcount,
                interval_mins,
                callsign,
                sector,
                ..
            } => (
                "AtomTeamCheckIn",
                json!({
                    "slot": itf_int(*slot),
                    "status": itf_status(*status),
                    "active_in_field": *active_in_field,
                    "headcount": itf_int(*headcount),
                    "interval_mins": itf_int(*interval_mins),
                    "callsign": callsign,
                    "sector": sector,
                }),
            ),
        };
        json!({ "tag": tag, "value": value })
    }

    /// `op_id` is the op hash, so equal ids mean equal signed ops.
    fn op(&self, tx: &SignedOpsTxV1, channel_id: &[u8; 16]) -> Value {
        json!({
            "op_id": hex(op_hash(tx).as_bytes()),
            "signer": self.peer(&tx.signer),
            "inc": itf_int(tx.inc),
            "seq": itf_int(tx.seq),
            "epoch_day": itf_int(tx.epoch_day),
            "atoms": tx.atoms.iter().map(|a| self.atom(a)).collect::<Vec<_>>(),
            "author_sig_valid": tx.verify(channel_id).is_ok(),
        })
    }

    fn effects(&self, effs: &[OpsEffect], channel_id: &[u8; 16]) -> Value {
        itf_set(effs.iter().map(|e| match e {
            OpsEffect::PersistOpsDelta => itf_tag("PersistOpsDelta"),
            OpsEffect::BroadcastOpsFrame(tx) => {
                json!({ "tag": "BroadcastOpsFrame", "value": self.op(tx, channel_id) })
            }
            OpsEffect::BroadcastPqBurn(b) => {
                json!({ "tag": "BroadcastPqBurn", "value": self.peer(&b.target) })
            }
            OpsEffect::SendRepairBatch { missing_ops, .. } => json!({
                "tag": "SendRepairBatch",
                "value": itf_set(missing_ops.iter().map(|tx| self.op(tx, channel_id))),
            }),
            OpsEffect::EmitOpsAlarm(reason) => {
                json!({ "tag": "EmitOpsAlarm", "value": format!("{reason:?}") })
            }
        }))
    }

    fn store(
        &self,
        st: &CommittedOpsStore,
        applied: &BTreeMap<OpHash, SignedOpsTxV1>,
        channel_id: &[u8; 16],
    ) -> Value {
        let rows = SpecRows::from_rust(st);
        let commit = |c: &Option<[u8; 32]>| c.map_or_else(String::new, |c| hex(&c));
        json!({
            "epoch_floor": itf_int(st.epoch_floor),
            "local_inc": itf_int(st.local_inc),
            "local_seq": itf_int(st.local_seq),
            "roll_call": itf_map(rows.roll_call.iter().map(|(k, r)| (self.subject(k), json!({
                "inc": itf_int(r.inc), "seq": itf_int(r.seq),
                "status": itf_status(r.status), "epoch_day": itf_int(r.epoch_day),
                "signer": self.peer(&r.signer), "dismissed_by": self.peers(&r.dismissed_by),
                "ver_cleared_by": self.marks(&r.ver_cleared_by),
                "ver_dismissed_by": self.marks(&r.ver_dismissed_by),
            })))),
            "board": itf_map(rows.board.iter().map(|(k, r)| (
                json!({ "author": self.peer(&k.author), "slot": itf_int(k.slot) }),
                json!({
                    "slot_inc": itf_int(r.slot_inc),
                    "slot_seq": itf_int(r.slot_seq),
                    "post_kind": itf_kind(r.post_kind),
                    "q_code": itf_int(r.q_code),
                    "urgency": itf_urgency(r.urgency),
                    "confirmed": r.confirmed,
                    "place": r.place,
                    "body": r.body,
                    "contact": r.contact,
                    "epoch_day": itf_int(r.epoch_day),
                    "responders": self.marks(&r.responders),
                    "author_closed": itf_ver(r.author_closed),
                    "coord_closers": self.marks(&r.coord_closers),
                    "assignments": itf_map(r.assignments.iter().map(|(c, ar)| (
                        self.peer(c),
                        json!({
                            "target_ver": itf_ver(ar.target_ver),
                            "inc": itf_int(ar.inc),
                            "seq": itf_int(ar.seq),
                            "lamport": itf_int(ar.lamport),
                            "state": itf_task_state(ar.state),
                            "confirmed": ar.confirmed,
                            "unit": ar.unit,
                            "epoch_day": itf_int(ar.epoch_day),
                        }),
                    ))),
                }),
            ))),
            "blob_pins": itf_map(rows.blob_pins.iter().map(|(h, p)| (self.blob(h), self.peers(p)))),
            "bulletins": itf_map(rows.bulletins.iter().map(|(a, r)| (self.peer(a), json!({
                "inc": itf_int(r.inc), "seq": itf_int(r.seq),
                "lamport": itf_int(r.lamport), "msg": r.msg,
            })))),
            "teams": itf_map(rows.teams.iter().map(|(tk, tr)| (
                json!({ "hub": self.peer(&tk.hub), "slot": itf_int(tk.slot) }),
                json!({
                    "inc": itf_int(tr.inc),
                    "seq": itf_int(tr.seq),
                    "status": itf_status(tr.status),
                    "active_in_field": tr.active_in_field,
                    "headcount": itf_int(tr.headcount),
                    "interval_mins": itf_int(tr.interval_mins),
                    "callsign": tr.callsign,
                    "sector": tr.sector,
                    "epoch_day": itf_int(tr.epoch_day),
                    "signer": self.peer(&tr.signer),
                }),
            ))),
            "pq_burn_proofs": itf_map(st.pq_burn_proofs.iter()
                .map(|(t, p)| (self.peer(t), Value::String(hex(p))))),
            "roster_vouches": itf_set(canonical_vouches(st).iter().map(|v| json!({
                "voucher": self.peer(&v.voucher), "peer": self.peer(&v.peer),
                "is_coord": v.is_coord, "is_hub": v.is_hub,
                "commit": commit(&v.pq_burn_commit), "sig_valid": true,
            }))),
            "self_burn_commits": itf_set(st.self_burn_commits.keys().map(|(p, c)| json!({
                "peer": self.peer(p), "commit": hex(c),
            }))),
            "op_log": itf_set(st.op_log.values().map(|tx| self.op(tx, channel_id))),
            "applied_log": itf_set(applied.values().map(|tx| self.op(tx, channel_id))),
        })
    }

    fn node(&self, n: &OpsState, g: &NodeGhost) -> Value {
        let ch = &n.config.channel_id;
        let staged = match &n.staged {
            None => itf_tag("StagedOpsNone"),
            Some(sd) => {
                let mut applied = g.applied.clone();
                applied.extend(g.staged_ops.clone());
                json!({ "tag": "StagedOpsDelta", "value": {
                    "next_store": self.store(&sd.next_store, &applied, ch),
                    "signers_used": self.peers(&sd.signers_used),
                    "commit_effects": self.effects(&sd.commit_effects, ch),
                }})
            }
        };
        json!({
            "self_id": self.peer(&n.config.self_id),
            "strict_pq_mac": n.config.channel_auth_mode == ChannelAuthMode::StrictPqMac,
            "committed": self.store(&n.committed, &g.applied, ch),
            "blocked_latch": self.peers(&n.blocked_latch),
            "staged": staged,
        })
    }
}

fn itf_status(s: WelfareStatus) -> Value {
    itf_tag(match s {
        WelfareStatus::Help => "StatusHelp",
        WelfareStatus::Safe => "StatusSafe",
        WelfareStatus::Away => "StatusAway",
    })
}

fn itf_kind(k: PostKind) -> Value {
    itf_tag(match k {
        PostKind::Need => "PostNeed",
        PostKind::Offer => "PostOffer",
    })
}

fn itf_urgency(u: Urgency) -> Value {
    itf_tag(match u {
        Urgency::Standard => "UrgStandard",
        Urgency::Urgent => "UrgUrgent",
        Urgency::Emergency => "UrgEmergency",
    })
}

fn itf_task_state(s: TaskState) -> Value {
    itf_tag(match s {
        TaskState::Unassigned => "TaskUnassigned",
        TaskState::Assigned => "TaskAssigned",
        TaskState::Matched => "TaskMatched",
        TaskState::Hold => "TaskHold",
        TaskState::Done => "TaskDone",
    })
}

/// Sticky bug observers. The oracle fails the run the moment one would become true, so every
/// exported state carries `false`.
const ITF_BUG_VARS: [&str; 9] = [
    "wal_violation_seen",
    "partial_tx_bug_seen",
    "unauthorized_close_bug_seen",
    "guest_spoofed_member_bug_seen",
    "help_evicted_before_safe_bug_seen",
    "need_evicted_before_offer_bug_seen",
    "zombie_resurrection_bug_seen",
    "forged_op_accepted_bug_seen",
    "unquarantined_spike_bug_seen",
];

const ITF_SEEN_VARS: [&str; 7] = [
    "seen_c1_ooo_answer_and_close",
    "seen_c2_hub_cap_and_quarantine",
    "seen_c3_forged_relay_rejected",
    "seen_c4_restore_inc_wins",
    "seen_c5_slot_reuse_and_anti_zombie",
    "seen_c6_member_block_strips_vouches",
    "seen_c7_dead_clock_sos_and_age",
];

/// Write a DST run as an ITF trace with the variables and record shapes of `ops_spine.qnt`, for
/// ITF viewers and scripts. Quint 0.35 has no command that evaluates invariants on a given trace;
/// the per-step check of a Rust run is [`SpineSpecOracle`], not this file.
pub fn export_dst_run_to_itf(
    run: &[DstSnapshot],
    names: &ItfNames,
    path: &Path,
) -> std::io::Result<()> {
    let states: Vec<Value> = run
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let seen = |name: &str| Value::Bool(s.seen.contains(name));
            let mut st = serde_json::Map::new();
            st.insert("#meta".into(), json!({ "index": i }));
            st.insert("east".into(), names.node(&s.east, &s.east_ghost));
            st.insert("west".into(), names.node(&s.west, &s.west_ghost));
            let ch = &s.east.config.channel_id;
            st.insert("east_effects".into(), names.effects(&s.east_effects, ch));
            st.insert("west_effects".into(), names.effects(&s.west_effects, ch));
            for v in ITF_BUG_VARS {
                st.insert(v.into(), Value::Bool(false));
            }
            for v in ITF_SEEN_VARS {
                st.insert(v.into(), seen(v));
            }
            st.insert(
                "d14_obs".into(),
                json!({
                    "pq_burn_wrong_preimage_bug_seen": false,
                    "quantum_forger_accepted_bug_seen": false,
                    "pq_burn_sync_missed_bug_seen": false,
                    "seen_pq_burn_replicated": seen("seen_pq_burn_replicated"),
                    "seen_quantum_forger_blocked": seen("seen_quantum_forger_blocked"),
                }),
            );
            st.insert(
                "hardening_obs".into(),
                json!({
                    "lamport_self_pin_bug_seen": false,
                    "seen_f01_equiv_compacted_sync": seen("seen_f01_equiv_compacted_sync"),
                    "seen_f05_dismiss_revoke_and_reuse": seen("seen_f05_dismiss_revoke_and_reuse"),
                    "seen_f06_lamport_self_healed": seen("seen_f06_lamport_self_healed"),
                    "ever_blocked_east": names.peers(&s.east_ghost.ever_blocked),
                    "ever_blocked_west": names.peers(&s.west_ghost.ever_blocked),
                }),
            );
            Value::Object(st)
        })
        .collect();
    let vars: Vec<&String> = states
        .first()
        .and_then(Value::as_object)
        .map(|o| o.keys().filter(|k| *k != "#meta").collect())
        .unwrap_or_default();
    let doc = json!({
        "#meta": {
            "format": "ITF",
            "format-description": "https://apalache-mc.org/docs/adr/015adr-trace.html",
            "source": "crates/lantern-ops/tests/dst_ops_islands.rs",
        },
        "vars": vars,
        "states": states,
    });
    std::fs::write(path, serde_json::to_vec(&doc)?)
}
