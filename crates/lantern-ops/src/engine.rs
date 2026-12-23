//! Pure deterministic state machine for `lantern-ops` (1:1 refinement of Spine 5).
//!
//! All transitions are pure: `step(&OpsState, OpsEvent) -> (OpsState, Vec<OpsEffect>)`.
//! Zero `HashMap`/`HashSet`, zero wall-clock calls, zero ambient RNG.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use lantern_crypto::{MaskKeypair, verify_pq_burn_preimage};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::codebook::QCode;
use crate::roster::{
    EffectiveRoster, MAX_ROSTER_VOUCHES_PER_VOUCHER, RosterVouchEdges, SelfBurnCommits,
    compute_effective_roster, join_roster_vouch, join_self_burn_commit, self_burn_commits_of,
    verify_roster_vouch,
};
use crate::sync::{
    compact_op_log, compute_repair_ops, compute_repair_pq_burns, known_hub_relays,
    resolve_known_hub, resolve_prefix8,
};
use crate::types::{
    BlobHash, BlobPinEntry, BlobPinRecord, BlobPinView, BoardKey, BulletinRecord, BulletinView,
    ChannelAuthMode, CheckInRecord, CheckInView, ClearQuarantineAction, ClockBadge,
    DEFAULT_MAX_BLOBS_PER_MEMBER, DEFAULT_MAX_EPOCH_STEP_DAYS, DEFAULT_MAX_GUESTS_PER_HUB,
    DEFAULT_MAX_POST_SLOTS, DEFAULT_MAX_TEAMS_PER_HUB, FlockTag, GeoPoint, MAX_TX_ATOMS,
    MAX_WIRE_GUEST_SLOT, OpHash, OpsAlarmReason, OpsAtom, OpsEffect, OpsEvent, PeerId,
    PostAssignmentRecord, PostKind, PostLifecycleView, PostSlotRecord, PostView, ProjectedView,
    SubjectKey, TaskState, TeamCheckInRecord, TeamKey, TeamView, TrustBadge, Urgency,
    WelfareStatus,
};
use crate::wire::{
    OpsAtomWire, PqBurnRevocationV1, SIGNED_TX_MAX_ATOMS_BYTES, SignedOpsTxV1, WireError,
};

mod serde_entry_btree {
    use super::*;

    pub fn serialize<K, V, S>(map: &BTreeMap<K, V>, serializer: S) -> Result<S::Ok, S::Error>
    where
        K: Serialize,
        V: Serialize,
        S: Serializer,
    {
        let entries: Vec<(&K, &V)> = map.iter().collect();
        entries.serialize(serializer)
    }

    pub fn deserialize<'de, K, V, D>(deserializer: D) -> Result<BTreeMap<K, V>, D::Error>
    where
        K: Deserialize<'de> + Ord,
        V: Deserialize<'de>,
        D: Deserializer<'de>,
    {
        let entries: Vec<(K, V)> = Vec::deserialize(deserializer)?;
        Ok(entries.into_iter().collect())
    }
}

const fn default_max_blobs_per_member() -> u8 {
    DEFAULT_MAX_BLOBS_PER_MEMBER
}

const fn default_max_teams_per_hub() -> u8 {
    DEFAULT_MAX_TEAMS_PER_HUB
}

const fn default_max_roster_vouches_per_voucher() -> u16 {
    MAX_ROSTER_VOUCHES_PER_VOUCHER
}

/// Parameterizable configuration for [`OpsState`], supporting both production defaults
/// (`32` guest slots/Hub, `32` post slots/member, `32` blob pins/member) and exact Spine 5 Quint ITF replay (`2` / `2` / `2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpsConfig {
    pub self_id: PeerId,
    pub channel_id: [u8; 16],
    pub members: BTreeSet<PeerId>,
    pub coordinators: BTreeSet<PeerId>,
    pub hub_relays: BTreeSet<PeerId>,
    pub max_guests_per_hub: u16,
    pub max_post_slots: u8,
    #[serde(default = "default_max_blobs_per_member")]
    pub max_blobs_per_member: u8,
    #[serde(default = "default_max_teams_per_hub")]
    pub max_teams_per_hub: u8,
    /// Per-voucher cap on stored `D15` lineage edges (`P5`); overflow keeps the lowest `PeerId`s.
    #[serde(default = "default_max_roster_vouches_per_voucher")]
    pub max_roster_vouches_per_voucher: u16,
    pub max_epoch_step_days: u32,
    /// When `true` (production default), superseded transactions are pruned from `op_log` on commit.
    pub compact_op_log: bool,
    /// Public 32-byte post-quantum burn commitments per authorized principal (write-once per `PeerId`, `D14`).
    #[serde(default)]
    pub pq_burn_commits: BTreeMap<PeerId, [u8; 32]>,
    /// Channel-level symmetric PQ-PSK wire authentication mode (`D14`).
    #[serde(default)]
    pub channel_auth_mode: ChannelAuthMode,
}

impl OpsConfig {
    /// Production defaults (`MAX_GUESTS_PER_HUB = 32`, `MAX_POST_SLOTS = 32`, `MAX_BLOBS_PER_MEMBER = 32`, `MAX_EPOCH_STEP_DAYS = 30`).
    pub fn production(
        self_id: PeerId,
        channel_id: [u8; 16],
        members: BTreeSet<PeerId>,
        coordinators: BTreeSet<PeerId>,
        hub_relays: BTreeSet<PeerId>,
    ) -> Self {
        Self {
            self_id,
            channel_id,
            members,
            coordinators,
            hub_relays,
            max_guests_per_hub: DEFAULT_MAX_GUESTS_PER_HUB,
            max_post_slots: DEFAULT_MAX_POST_SLOTS,
            max_blobs_per_member: DEFAULT_MAX_BLOBS_PER_MEMBER,
            max_teams_per_hub: DEFAULT_MAX_TEAMS_PER_HUB,
            max_roster_vouches_per_voucher: MAX_ROSTER_VOUCHES_PER_VOUCHER,
            max_epoch_step_days: DEFAULT_MAX_EPOCH_STEP_DAYS,
            compact_op_log: true,
            pq_burn_commits: BTreeMap::new(),
            channel_auth_mode: ChannelAuthMode::HybridOptional,
        }
    }

    /// Exact Spine 5 (`docs/spec/ops_spine.qnt`) bounded parameters for ITF trace conformance replay.
    pub fn quint_spine5(
        self_id: PeerId,
        channel_id: [u8; 16],
        members: BTreeSet<PeerId>,
        coordinators: BTreeSet<PeerId>,
        hub_relays: BTreeSet<PeerId>,
    ) -> Self {
        Self {
            self_id,
            channel_id,
            members,
            coordinators,
            hub_relays,
            max_guests_per_hub: 2,
            max_post_slots: 2,
            max_blobs_per_member: 2,
            max_teams_per_hub: 2,
            max_roster_vouches_per_voucher: 1,
            max_epoch_step_days: DEFAULT_MAX_EPOCH_STEP_DAYS,
            compact_op_log: false,
            pq_burn_commits: BTreeMap::new(),
            channel_auth_mode: ChannelAuthMode::HybridOptional,
        }
    }

    /// Whether `peer` is a known principal in either `members` or `hub_relays`.
    pub fn is_known_principal(&self, peer: &PeerId) -> bool {
        self.members.contains(peer) || self.hub_relays.contains(peer)
    }
}

/// Committed durable state persisted atomically across WAL commits (`ops_spine.qnt` `CommittedOpsStore`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommittedOpsStore {
    pub epoch_floor: u32,
    pub local_inc: u32,
    pub local_seq: u64,
    #[serde(with = "serde_entry_btree")]
    pub roll_call: BTreeMap<SubjectKey, CheckInRecord>,
    #[serde(with = "serde_entry_btree")]
    pub board: BTreeMap<BoardKey, PostSlotRecord>,
    pub blob_pins: BTreeMap<BlobHash, BlobPinRecord>,
    /// Per-coordinator bulletin registers (`C8`). `#[serde(default)]` loads pre-`C8` snapshots,
    /// whose true value is an empty map (no bulletin atom existed before `C8`).
    #[serde(default)]
    pub bulletins: BTreeMap<PeerId, BulletinRecord>,
    /// Bounded field team check-ins per Hub (`0x0B TeamCheckIn`).
    #[serde(default, with = "serde_entry_btree")]
    pub teams: BTreeMap<TeamKey, TeamCheckInRecord>,
    /// Verified public 32-byte PQ burn preimage proofs replicated across islands (`D14`).
    #[serde(default)]
    pub pq_burn_proofs: BTreeMap<PeerId, [u8; 32]>,
    /// Verified signed `0x28 RosterVouchV1` lineage edges (`D15`, `D16`). `#[serde(default)]`
    /// loads pre-`D16` snapshots with no edges; older builds ignore the field.
    #[serde(default)]
    pub roster_vouches: RosterVouchEdges,
    /// PQ burn commitments signed by the peer they belong to (`C16`). `#[serde(default)]` loads
    /// older snapshots with none; peers re-announce theirs.
    #[serde(default, with = "serde_entry_btree")]
    pub self_burn_commits: SelfBurnCommits,
    pub op_log: BTreeMap<OpHash, SignedOpsTxV1>,
}

impl CommittedOpsStore {
    /// Create a fresh empty store starting at `initial_epoch_floor` with `(inc=1, seq=0)`.
    pub fn new(initial_epoch_floor: u32) -> Self {
        Self {
            epoch_floor: initial_epoch_floor,
            local_inc: 1,
            local_seq: 0,
            roll_call: BTreeMap::new(),
            board: BTreeMap::new(),
            blob_pins: BTreeMap::new(),
            bulletins: BTreeMap::new(),
            teams: BTreeMap::new(),
            pq_burn_proofs: BTreeMap::new(),
            roster_vouches: BTreeMap::new(),
            self_burn_commits: BTreeMap::new(),
            op_log: BTreeMap::new(),
        }
    }
}

/// Write-ahead staged commit waiting for `DiskCommitOk` or `DiskCommitFail` (`P4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagedOpsDelta {
    pub next_store: CommittedOpsStore,
    pub signers_used: BTreeSet<PeerId>,
    pub commit_effects: Vec<OpsEffect>,
}

/// Complete deterministic state of the `lantern-ops` engine (`ops_spine.qnt` `NodeState`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpsState {
    pub config: OpsConfig,
    pub committed: CommittedOpsStore,
    pub blocked_latch: BTreeSet<PeerId>,
    pub staged: Option<StagedOpsDelta>,
}

/// Every principal referenced by `store`: roll-call subjects, signers and Coordinator marks;
/// board authors, responders, closers and task assignees; blob pinners; bulletin and team
/// registers; burned peers; op-log signers; and lineage-edge endpoints (`D15` residue scan).
fn store_principals(store: &CommittedOpsStore) -> BTreeSet<PeerId> {
    let mut out = BTreeSet::new();
    for (subj, rec) in &store.roll_call {
        match subj {
            SubjectKey::Member(p) => out.insert(*p),
            SubjectKey::Guest { hub, .. } => out.insert(*hub),
        };
        out.insert(rec.signer);
        out.extend(rec.dismissed_by.iter().copied());
        out.extend(rec.ver_cleared_by.keys().copied());
        out.extend(rec.ver_dismissed_by.keys().copied());
    }
    for (key, rec) in &store.board {
        out.insert(key.author);
        out.extend(rec.responders.keys().copied());
        out.extend(rec.coord_closers.keys().copied());
        out.extend(rec.assignments.keys().copied());
    }
    for rec in store.blob_pins.values() {
        out.extend(rec.pinners.iter().copied());
        out.extend(rec.pinner_entries.keys().copied());
    }
    out.extend(store.bulletins.keys().copied());
    for (key, rec) in &store.teams {
        out.insert(key.hub);
        out.insert(rec.signer);
    }
    out.extend(store.pq_burn_proofs.keys().copied());
    out.extend(store.self_burn_commits.keys().map(|(peer, _)| *peer));
    out.extend(store.op_log.values().map(|tx| tx.signer));
    for (voucher, edges) in &store.roster_vouches {
        out.insert(*voucher);
        out.extend(edges.keys().copied());
    }
    out
}

impl OpsState {
    /// Construct a fresh node state starting at `initial_epoch_floor`.
    pub fn new(config: OpsConfig, initial_epoch_floor: u32) -> Self {
        Self {
            config,
            committed: CommittedOpsStore::new(initial_epoch_floor),
            blocked_latch: BTreeSet::new(),
            staged: None,
        }
    }

    /// True if `preimage` opens a burn commitment for `target` set by the Desk
    /// (`config.pq_burn_commits`) or signed by `target` itself (`C16`).
    fn burn_preimage_is_accepted(&self, target: &PeerId, preimage: &[u8; 32]) -> bool {
        self.config
            .pq_burn_commits
            .get(target)
            .into_iter()
            .chain(self_burn_commits_of(
                &self.committed.self_burn_commits,
                target,
            ))
            .any(|commit| verify_pq_burn_preimage(target.as_bytes(), preimage, commit))
    }

    /// `D15` effective roster over the committed lineage edges.
    ///
    /// Once any lineage edge exists, `revoked` also covers every principal the committed store
    /// still references (rows, marks, registers, op signers) that is no longer effective. A peer
    /// whose only edge was evicted by the per-voucher cap is "a vouched peer that is no longer
    /// effective" too: without this, its residue would keep projecting `Verified` and its ops
    /// would stay in the sync digest that no peer can accept (`P2`, `P6`, `P7`).
    pub fn effective_roster(&self) -> EffectiveRoster {
        let mut eff = compute_effective_roster(
            &self.config,
            &self.committed.roster_vouches,
            &self.blocked_latch,
        );
        if !self.committed.roster_vouches.is_empty() {
            let unrooted: Vec<PeerId> = store_principals(&self.committed)
                .into_iter()
                .filter(|p| {
                    !(eff.members.contains(p)
                        || eff.hub_relays.contains(p)
                        || eff.coordinators.contains(p))
                })
                .collect();
            eff.revoked.extend(unrooted);
        }
        eff
    }

    /// `(effective config, revoked set)` used wherever the engine previously consulted
    /// `(config, blocked_latch)` for trust (`D15`). Borrows when there are no lineage edges.
    pub(crate) fn lineage(&self) -> (Cow<'_, OpsConfig>, Cow<'_, BTreeSet<PeerId>>) {
        if self.committed.roster_vouches.is_empty() {
            return (
                Cow::Borrowed(&self.config),
                Cow::Borrowed(&self.blocked_latch),
            );
        }
        let eff = self.effective_roster();
        (
            Cow::Owned(eff.apply_to(&self.config)),
            Cow::Owned(eff.revoked),
        )
    }

    /// `D15` revocation filter: `blocked_latch` ∪ vouched peers with no live lineage.
    pub fn revoked_set(&self) -> Cow<'_, BTreeSet<PeerId>> {
        self.lineage().1
    }

    /// Everyone whose coordinator marks do not count right now (`C6`, `C22`): the revoked set
    /// plus every known peer who is not a coordinator.
    pub fn sidelined_set(&self) -> BTreeSet<PeerId> {
        let (config, revoked) = self.lineage();
        sidelined_peers(&config, &revoked)
    }

    /// Select the next bounded guest slot for `hub`, protecting active non-dismissed `Help` rows (`C2`).
    pub fn select_guest_slot(&self, hub: PeerId) -> u16 {
        let (config, revoked) = self.lineage();
        select_hub_guest_slot_live(
            &self.committed,
            &unhubbed_peers(&config, &self.committed, &revoked),
            &sidelined_peers(&config, &revoked),
            hub,
            self.config.max_guests_per_hub,
        )
    }

    /// Select the next bounded board post slot `(slot, slot_inc, slot_seq)` for `author` (`C5`).
    pub fn select_post_slot(&self, author: PeerId) -> (u8, u32, u32) {
        select_author_post_slot(
            &self.committed,
            &self.revoked_set(),
            &self.sidelined_set(),
            author,
            self.config.max_post_slots,
        )
    }

    /// Sign a local transaction at `(local_inc, local_seq + 1)` bound to `self.config.channel_id`.
    ///
    /// Pass the returned `SignedOpsTxV1` to [`step`] via [`OpsEvent::LocalPublishTx`].
    pub fn build_local_tx(
        &self,
        keypair: &MaskKeypair,
        epoch_day: u32,
        atoms: &[OpsAtom],
    ) -> Result<SignedOpsTxV1, WireError> {
        let wire_atoms: Vec<OpsAtomWire> = atoms.iter().map(OpsAtomWire::from).collect();
        let tx = SignedOpsTxV1::sign(
            keypair,
            &self.config.channel_id,
            self.committed.local_inc,
            self.committed.local_seq.saturating_add(1),
            epoch_day,
            wire_atoms,
        )?;
        // `C23`: every node would refuse it, this one included. Use [`split_by_standing`].
        if tx.standing().is_none() {
            return Err(WireError::MixedStanding);
        }
        Ok(tx)
    }

    /// Allocate a bounded guest slot for `hub_keypair` (`C2`) and sign a `GuestCheckIn` tx.
    pub fn build_local_guest_tx(
        &self,
        hub_keypair: &MaskKeypair,
        epoch_day: u32,
        status: WelfareStatus,
        handle: String,
        note: String,
    ) -> Result<SignedOpsTxV1, WireError> {
        let hub_id = PeerId::from(hub_keypair.public_key());
        let slot = self.select_guest_slot(hub_id);
        let atom = OpsAtom::GuestCheckIn {
            slot,
            status,
            handle,
            note,
        };
        self.build_local_tx(hub_keypair, epoch_day, &[atom])
    }

    /// Self-excluding next bulletin Lamport counter for `author`: one above the highest counter
    /// held by any OTHER live coordinator (`F-06`, `C8`, `C9`, `P1`).
    ///
    /// Excluding `author` as well as `blocked_latch` is 100% order-independent because `author`'s
    /// new `(inc, seq + 1)` transaction overwrites `author`'s own register on every replica,
    /// eliminating contagious `u32::MAX` self-pinning after `BlockPeer(rogue)`.
    pub fn next_bulletin_lamport_for(&self, author: PeerId) -> Result<u32, WireError> {
        let sidelined = self.sidelined_set();
        self.committed
            .bulletins
            .iter()
            .filter(|(coord, _)| **coord != author && !sidelined.contains(coord))
            .map(|(_, rec)| rec.lamport)
            .max()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(WireError::InvalidBulletinLamport)
    }

    /// Next bulletin Lamport counter for `self.config.self_id`: delegates to
    /// [`Self::next_bulletin_lamport_for`] (`C8`, `F-06`).
    pub fn next_bulletin_lamport(&self) -> Result<u32, WireError> {
        self.next_bulletin_lamport_for(self.config.self_id)
    }

    /// Sign a coordinator `SetBulletin` tx at the next Lamport counter (`C8`).
    ///
    /// An empty `body` clears the pinned bulletin.
    pub fn build_local_bulletin_tx(
        &self,
        keypair: &MaskKeypair,
        epoch_day: u32,
        body: String,
    ) -> Result<SignedOpsTxV1, WireError> {
        let author = PeerId::from(keypair.public_key());
        let atom = OpsAtom::SetBulletin {
            lamport: self.next_bulletin_lamport_for(author)?,
            body,
        };
        self.build_local_tx(keypair, epoch_day, &[atom])
    }

    /// Pack up to [`MAX_TX_ATOMS`] (`4`) `GuestCheckIn` atoms per [`SignedOpsTxV1`] whenever
    /// their encoded atom bytes fit within [`SIGNED_TX_MAX_ATOMS_BYTES`] (`126 B`), assigning
    /// sequential `(start_inc, start_seq + k)` coordinates (`P4`).
    pub fn build_local_guest_batch_txs(
        keypair: &MaskKeypair,
        channel_id: &[u8; 16],
        start_inc: u32,
        start_seq: u64,
        epoch_day: u32,
        guests: &[(u16, WelfareStatus, String, String)],
    ) -> Result<Vec<SignedOpsTxV1>, WireError> {
        if guests.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        let mut batch: Vec<OpsAtomWire> = Vec::with_capacity(MAX_TX_ATOMS);
        let mut batch_bytes = 0usize;
        let mut cur_seq = start_seq;
        let mut scratch = Vec::with_capacity(64);

        for (slot, status, handle, note) in guests {
            let atom = OpsAtomWire::GuestCheckIn {
                slot: *slot,
                status: *status,
                handle: handle.clone(),
                note: note.clone(),
            };
            scratch.clear();
            atom.encode_into(&mut scratch)?;
            let atom_len = scratch.len();

            if !batch.is_empty()
                && (batch.len() >= MAX_TX_ATOMS
                    || batch_bytes + atom_len > SIGNED_TX_MAX_ATOMS_BYTES)
            {
                let tx = SignedOpsTxV1::sign(
                    keypair,
                    channel_id,
                    start_inc,
                    cur_seq,
                    epoch_day,
                    std::mem::take(&mut batch),
                )?;
                out.push(tx);
                cur_seq = cur_seq.checked_add(1).ok_or(WireError::InvalidSequence)?;
                batch_bytes = 0;
            }
            batch.push(atom);
            batch_bytes += atom_len;
        }

        if !batch.is_empty() {
            let tx =
                SignedOpsTxV1::sign(keypair, channel_id, start_inc, cur_seq, epoch_day, batch)?;
            out.push(tx);
        }
        Ok(out)
    }
}

/// Strictly lexicographic `(inc, seq)` comparison (`P3`, `C4`).
#[inline]
pub const fn pair_gt_u64(i1: u32, s1: u64, i2: u32, s2: u64) -> bool {
    (i1 > i2) || (i1 == i2 && s1 > s2)
}

#[inline]
pub const fn pair_lt_u64(i1: u32, s1: u64, i2: u32, s2: u64) -> bool {
    (i1 < i2) || (i1 == i2 && s1 < s2)
}

#[inline]
pub const fn pair_gt_u32(i1: u32, s1: u32, i2: u32, s2: u32) -> bool {
    (i1 > i2) || (i1 == i2 && s1 > s2)
}

#[inline]
pub const fn pair_lt_u32(i1: u32, s1: u32, i2: u32, s2: u32) -> bool {
    (i1 < i2) || (i1 == i2 && s1 < s2)
}

/// C7: Advisory coarse UTC-day age/clock-health projection (never drops check-ins or posts).
pub const fn project_clock(epoch_day: u32, epoch_floor: u32) -> ClockBadge {
    if epoch_day == 0 || epoch_day > epoch_floor.saturating_add(1) {
        ClockBadge::Unverified
    } else {
        ClockBadge::AgeDays(epoch_floor.saturating_sub(epoch_day))
    }
}

/// C2: Pick a guest slot in `0..max_guests_per_hub` for `hub`, choosing unused first, then
/// lowest-`(inc, seq)` non-`Help` (`Safe`/`Away` or dismissed) before EVER overwriting an active `Help` slot.
pub fn select_hub_guest_slot(
    store: &CommittedOpsStore,
    hub: PeerId,
    max_guests_per_hub: u16,
) -> u16 {
    let empty_blocked = BTreeSet::new();
    select_hub_guest_slot_live(
        store,
        &empty_blocked,
        &empty_blocked,
        hub,
        max_guests_per_hub,
    )
}

/// Block-aware variant of [`select_hub_guest_slot`] accounting for coordinator `dismissed_by` sets (`C2`, `C6`).
pub fn select_hub_guest_slot_live(
    store: &CommittedOpsStore,
    revoked: &BTreeSet<PeerId>,
    sidelined: &BTreeSet<PeerId>,
    hub: PeerId,
    max_guests_per_hub: u16,
) -> u16 {
    let cap = max_guests_per_hub.max(1);
    for slot in 0..cap {
        if store
            .roll_call
            .get(&SubjectKey::Guest { hub, slot })
            .is_none_or(|r| !r.has_checkin())
        {
            return slot;
        }
    }

    let mut best_slot = 0u16;
    let mut best_is_help = true;
    let mut best_ver = (u32::MAX, u64::MAX);

    for slot in 0..cap {
        let rec = &store.roll_call[&SubjectKey::Guest { hub, slot }];
        let is_help =
            rec.status == WelfareStatus::Help && !rec.is_dismissed_live(revoked, sidelined);
        let ver = (rec.inc, rec.seq);
        let better = if !is_help && best_is_help {
            true
        } else if is_help && !best_is_help {
            false
        } else {
            ver < best_ver
        };
        if better {
            best_slot = slot;
            best_is_help = is_help;
            best_ver = ver;
        }
    }
    best_slot
}

/// Everyone whose coordinator marks do not count under `config` (the effective roster) and its
/// `revoked` set: the revoked, and known peers without the coordinator role (`C6`, `C22`).
pub fn sidelined_peers(config: &OpsConfig, revoked: &BTreeSet<PeerId>) -> BTreeSet<PeerId> {
    let mut out = revoked.clone();
    out.extend(
        config
            .members
            .iter()
            .chain(&config.hub_relays)
            .filter(|p| !config.coordinators.contains(p)),
    );
    out
}

/// Everyone whose guest rows are residue under `config` (the effective roster) and its `revoked`
/// set (`C2`, `C15`, `D15`): the revoked and, once lineage edges exist, every Hub holding a guest
/// row that is not an effective Hub now. This is the Hub-role analog of [`sidelined_peers`]: a
/// vouched Hub can lose the Hub role and stay a live member, and its guests then count only
/// through a live coordinator's exact `Keep`, while slot-wide dismissals apply to them.
fn unhubbed_peers(
    config: &OpsConfig,
    store: &CommittedOpsStore,
    revoked: &BTreeSet<PeerId>,
) -> BTreeSet<PeerId> {
    let mut out = revoked.clone();
    if !store.roster_vouches.is_empty() {
        for subj in store.roll_call.keys() {
            if let SubjectKey::Guest { hub, .. } = subj
                && !config.hub_relays.contains(hub)
            {
                out.insert(*hub);
            }
        }
    }
    out
}

/// Split `atoms` into the groups that may each travel in one transaction signed by `signer`
/// (`C23`): atoms that share a standing, in first-appearance order.
pub fn split_by_standing(signer: &PeerId, atoms: &[OpsAtom]) -> Vec<Vec<OpsAtom>> {
    let mut groups: Vec<(crate::wire::AtomStanding, Vec<OpsAtom>)> = Vec::new();
    for atom in atoms {
        let standing = OpsAtomWire::from(atom).standing(signer);
        match groups.iter_mut().find(|(s, _)| *s == standing) {
            Some((_, group)) => group.push(atom.clone()),
            None => groups.push((standing, vec![atom.clone()])),
        }
    }
    groups.into_iter().map(|(_, group)| group).collect()
}

/// Reuse priority for board slots (`C5`, `D8`):
/// `Unused(0) < Closed(1) < Answered(2) < Open Offer(3) < Unconfirmed Standard Need(4)
///  < Unconfirmed Urgent Need(5) < Unconfirmed Emergency Need(6) < Confirmed Need(7)`.
///
/// `revoked` filters members' answers, `sidelined` filters coordinator marks (`C22`).
pub fn slot_reuse_priority(
    rec: &PostSlotRecord,
    author: &PeerId,
    revoked: &BTreeSet<PeerId>,
    sidelined: &BTreeSet<PeerId>,
) -> u8 {
    if !rec.has_open_body() {
        return 0;
    }
    let is_closed = rec.is_author_closed() || !rec.coord_closers_live(sidelined).is_empty();
    let is_answered = !rec.responders_live(revoked).is_empty();
    if is_closed {
        1
    } else if is_answered {
        2
    } else if rec.post_kind == PostKind::Offer {
        3
    } else if rec.is_confirmed_live(author, sidelined) {
        7
    } else {
        match rec.urgency {
            Urgency::Standard => 4,
            Urgency::Urgent => 5,
            Urgency::Emergency => 6,
        }
    }
}

/// C5: Pick a post slot in `0..max_post_slots` for `author`, returning `(slot, next_slot_inc, next_slot_seq)`.
pub fn select_author_post_slot(
    store: &CommittedOpsStore,
    revoked: &BTreeSet<PeerId>,
    sidelined: &BTreeSet<PeerId>,
    author: PeerId,
    max_post_slots: u8,
) -> (u8, u32, u32) {
    let cap = max_post_slots.max(1);
    let empty = PostSlotRecord::empty();
    let mut chosen = 0u8;
    let mut best_prio = u8::MAX;
    let mut best_ver = (u32::MAX, u32::MAX);

    for slot in 0..cap {
        let key = BoardKey { author, slot };
        let rec = store.board.get(&key).unwrap_or(&empty);
        let prio = slot_reuse_priority(rec, &author, revoked, sidelined);
        let ver = (rec.slot_inc, rec.slot_seq);
        if prio < best_prio || (prio == best_prio && ver < best_ver) {
            chosen = slot;
            best_prio = prio;
            best_ver = ver;
        }
    }

    let crec = store
        .board
        .get(&BoardKey {
            author,
            slot: chosen,
        })
        .unwrap_or(&empty);
    let mut next_inc = store.local_inc.max(crec.slot_inc).max(1);
    let next_seq = if next_inc > crec.slot_inc {
        1
    } else if crec.slot_seq == u32::MAX {
        next_inc = crec.slot_inc.saturating_add(1);
        1
    } else {
        crec.slot_seq.saturating_add(1).max(1)
    };
    (chosen, next_inc, next_seq)
}

/// Resolve and authorize a single wire atom for `signer` (`P2`, `P4`, `C1`, `C2`).
fn resolve_and_authorize_atom(
    config: &OpsConfig,
    known_hubs: &BTreeSet<PeerId>,
    signer: PeerId,
    atom: &OpsAtomWire,
) -> Option<OpsAtom> {
    match atom {
        OpsAtomWire::MemberCheckIn {
            status,
            q_code,
            note,
        } => {
            if !config.members.contains(&signer) {
                return None;
            }
            Some(OpsAtom::MemberCheckIn {
                status: *status,
                q_code: *q_code,
                note: note.clone(),
            })
        }
        OpsAtomWire::GuestCheckIn {
            slot,
            status,
            handle,
            note,
        } => {
            // Decouple remote receive validation (`MAX_WIRE_GUEST_SLOT`) from local `--max-guests`
            // allocation cap (`config.max_guests_per_hub`) so hubs with heterogeneous `--max-guests`
            // converge cleanly without dropping `HELP` rows or flapping digests (`FAQ-002`).
            if !config.hub_relays.contains(&signer) || *slot > MAX_WIRE_GUEST_SLOT {
                return None;
            }
            Some(OpsAtom::GuestCheckIn {
                slot: *slot,
                status: *status,
                handle: handle.clone(),
                note: note.clone(),
            })
        }
        OpsAtomWire::OpenPost {
            post_kind,
            slot,
            slot_inc,
            slot_seq,
            q_code,
            body,
        } => {
            if !config.members.contains(&signer)
                || *slot >= config.max_post_slots
                || *slot_inc == 0
                || *slot_seq == 0
            {
                return None;
            }
            Some(OpsAtom::OpenPost {
                slot: *slot,
                slot_inc: *slot_inc,
                slot_seq: *slot_seq,
                post_kind: *post_kind,
                q_code: *q_code,
                body: body.clone(),
            })
        }
        OpsAtomWire::MarkAnswered {
            target_author_prefix,
            slot,
            slot_inc,
            slot_seq,
        } => {
            if !config.members.contains(&signer)
                || *slot >= config.max_post_slots
                || *slot_inc == 0
                || *slot_seq == 0
            {
                return None;
            }
            let target_author = resolve_prefix8(&config.members, target_author_prefix)?;
            Some(OpsAtom::MarkAnswered {
                target_author,
                slot: *slot,
                slot_inc: *slot_inc,
                slot_seq: *slot_seq,
            })
        }
        OpsAtomWire::ClosePost {
            target_author_prefix,
            slot,
            slot_inc,
            slot_seq,
        } => {
            if !config.members.contains(&signer)
                || *slot >= config.max_post_slots
                || *slot_inc == 0
                || *slot_seq == 0
            {
                return None;
            }
            let target_author = resolve_prefix8(&config.members, target_author_prefix)?;
            // C1: ONLY the post's author OR a designated Shelter Coordinator can Close!
            if signer != target_author && !config.coordinators.contains(&signer) {
                return None;
            }
            Some(OpsAtom::ClosePost {
                target_author,
                slot: *slot,
                slot_inc: *slot_inc,
                slot_seq: *slot_seq,
            })
        }
        OpsAtomWire::PinBlob {
            blob_hash,
            size,
            kind,
            filename,
        } => {
            if !config.members.contains(&signer) {
                return None;
            }
            Some(OpsAtom::PinBlob {
                blob_hash: *blob_hash,
                size: *size,
                kind: *kind,
                filename: filename.clone(),
            })
        }
        OpsAtomWire::DismissQuarantined { hub_prefix, slot } => {
            if !config.coordinators.contains(&signer) || *slot > MAX_WIRE_GUEST_SLOT {
                return None;
            }
            let hub = resolve_known_hub(&config.hub_relays, known_hubs, hub_prefix)?;
            Some(OpsAtom::DismissQuarantined { hub, slot: *slot })
        }
        OpsAtomWire::SetBulletin { lamport, body } => {
            // C8: ONLY designated Coordinators can pin or clear the bulletin.
            if !config.coordinators.contains(&signer) || *lamport == 0 {
                return None;
            }
            Some(OpsAtom::SetBulletin {
                lamport: *lamport,
                body: body.clone(),
            })
        }
        OpsAtomWire::OpenPostV2 {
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
            if !config.members.contains(&signer)
                || *slot >= config.max_post_slots
                || *slot_inc == 0
                || *slot_seq == 0
            {
                return None;
            }
            Some(OpsAtom::OpenPostV2 {
                slot: *slot,
                slot_inc: *slot_inc,
                slot_seq: *slot_seq,
                post_kind: *post_kind,
                q_code: *q_code,
                urgency: *urgency,
                // Kept as signed; it counts only while the author is a live coordinator (`C22`).
                confirmed: *confirmed,
                geo: *geo,
                place: place.clone(),
                body: body.clone(),
                contact: contact.clone(),
            })
        }
        OpsAtomWire::AssignPost {
            target_author_prefix,
            slot,
            slot_inc,
            slot_seq,
            lamport,
            state,
            confirmed,
            unit,
        } => {
            if !config.coordinators.contains(&signer)
                || *slot >= config.max_post_slots
                || *slot_inc == 0
                || *slot_seq == 0
                || *lamport == 0
            {
                return None;
            }
            let target_author = resolve_prefix8(&config.members, target_author_prefix)?;
            Some(OpsAtom::AssignPost {
                target_author,
                slot: *slot,
                slot_inc: *slot_inc,
                slot_seq: *slot_seq,
                lamport: *lamport,
                state: *state,
                confirmed: *confirmed,
                unit: unit.clone(),
            })
        }
        OpsAtomWire::TeamCheckIn {
            slot,
            status,
            active_in_field,
            headcount,
            interval_mins,
            geo,
            callsign,
            sector,
        } => {
            if !config.is_known_principal(&signer) || *slot >= config.max_teams_per_hub {
                return None;
            }
            Some(OpsAtom::TeamCheckIn {
                slot: *slot,
                status: *status,
                active_in_field: *active_in_field,
                headcount: *headcount,
                interval_mins: *interval_mins,
                geo: *geo,
                callsign: callsign.clone(),
                sector: sector.clone(),
            })
        }
        OpsAtomWire::SetGuestDisposition {
            action,
            hub_prefix,
            slot,
            target_inc,
            target_seq,
        } => {
            if !config.coordinators.contains(&signer)
                || *slot > MAX_WIRE_GUEST_SLOT
                || *target_inc == 0
                || *target_seq == 0
            {
                return None;
            }
            let hub = resolve_known_hub(&config.hub_relays, known_hubs, hub_prefix)?;
            Some(OpsAtom::SetGuestDisposition {
                action: *action,
                hub,
                slot: *slot,
                target_inc: *target_inc,
                target_seq: *target_seq,
            })
        }
    }
}

/// Validate an entire `SignedOpsTxV1` all-or-nothing (`P2`, `P4`, `P6`, `C3`):
/// verifies inner Ed25519 signature, known unblocked principal, positive `(inc < u32::MAX, seq)`,
/// `1..=4` atoms, and authorization of EVERY atom before mutating a single field.
fn validate_and_resolve_tx(
    config: &OpsConfig,
    known_hubs: &BTreeSet<PeerId>,
    blocked: &BTreeSet<PeerId>,
    tx: &SignedOpsTxV1,
) -> Option<(OpHash, Vec<OpsAtom>)> {
    if !config.is_known_principal(&tx.signer) || blocked.contains(&tx.signer) {
        return None;
    }
    if tx.inc == 0
        || tx.inc == u32::MAX
        || tx.seq == 0
        || tx.atoms.is_empty()
        || tx.atoms.len() > MAX_TX_ATOMS
    {
        return None;
    }
    // `C23`: every atom must wait on the same standing.
    tx.standing()?;
    tx.verify(&config.channel_id).ok()?;
    let op_hash = tx.op_hash().ok()?;

    let mut resolved = Vec::with_capacity(tx.atoms.len());
    for atom in &tx.atoms {
        let auth = resolve_and_authorize_atom(config, known_hubs, tx.signer, atom)?;
        resolved.push(auth);
    }
    Some((op_hash, resolved))
}

/// Body fields of a post in whole-atom tie-break order (`F-01`).
fn post_body_rank(
    rec: &PostSlotRecord,
) -> (u8, u8, bool, QCode, &str, &str, &str, Option<GeoPoint>, u32) {
    (
        rec.post_kind.rank(),
        rec.urgency.to_bits(),
        rec.confirmed,
        rec.q_code,
        rec.body.as_str(),
        rec.place.as_str(),
        rec.contact.as_str(),
        rec.geo,
        rec.epoch_day,
    )
}

/// Join an author's `OpenPost` body into its slot (`C5`, `F-01`, `C18`). Only this sets the
/// slot's version; marks that were waiting for `incoming`'s version start to count, and marks
/// for older versions are dropped.
fn merge_open_post(store: &mut CommittedOpsStore, bkey: BoardKey, incoming: PostSlotRecord) {
    let rec = store
        .board
        .entry(bkey)
        .or_insert_with(PostSlotRecord::empty);
    let replace_body = match incoming.version().cmp(&rec.version()) {
        Ordering::Greater => true,
        Ordering::Equal => post_body_rank(&incoming) > post_body_rank(rec),
        Ordering::Less => false,
    };
    if replace_body {
        *rec = PostSlotRecord {
            responders: std::mem::take(&mut rec.responders),
            author_closed: rec.author_closed,
            coord_closers: std::mem::take(&mut rec.coord_closers),
            assignments: std::mem::take(&mut rec.assignments),
            ..incoming
        };
        rec.prune_stale_marks();
    }
}

/// Raise `who`'s mark register to `version` if that is newer (`C18`).
fn raise_mark<V: Ord + Copy>(marks: &mut BTreeMap<PeerId, V>, who: PeerId, version: V) {
    let cur = marks.entry(who).or_insert(version);
    if version > *cur {
        *cur = version;
    }
}

fn apply_atom(
    config: &OpsConfig,
    store: &mut CommittedOpsStore,
    tx: &SignedOpsTxV1,
    atom: &OpsAtom,
) {
    match atom {
        OpsAtom::MemberCheckIn {
            status,
            q_code,
            note,
        } => {
            let rec = store
                .roll_call
                .entry(SubjectKey::Member(tx.signer))
                .or_insert_with(|| CheckInRecord::empty_placeholder(tx.signer));
            let replace_body = match (tx.inc, tx.seq).cmp(&rec.version()) {
                Ordering::Greater => true,
                // F-01: Whole-atom deterministic tuple tie-break (zero Franken-record field tearing).
                Ordering::Equal => {
                    (status.rank(), *q_code, note.as_str(), tx.epoch_day)
                        > (
                            rec.status.rank(),
                            rec.q_code,
                            rec.note.as_str(),
                            rec.epoch_day,
                        )
                }
                Ordering::Less => false,
            };
            if replace_body {
                rec.inc = tx.inc;
                rec.seq = tx.seq;
                rec.status = *status;
                rec.q_code = *q_code;
                rec.handle = String::new();
                rec.note = note.clone();
                rec.epoch_day = tx.epoch_day;
                rec.signer = tx.signer;
                rec.prune_stale_marks();
            }
        }
        OpsAtom::GuestCheckIn {
            slot,
            status,
            handle,
            note,
        } => {
            // P1 + C2 + C15: slot-wide `0x07` dismissals outlive slot reuse, and coordinator
            // marks that arrived first wait in the placeholder for their version (`C18`).
            let rec = store
                .roll_call
                .entry(SubjectKey::Guest {
                    hub: tx.signer,
                    slot: *slot,
                })
                .or_insert_with(|| CheckInRecord::empty_placeholder(tx.signer));
            let replace_body = match (tx.inc, tx.seq).cmp(&rec.version()) {
                // F-05: marks for the older occupant are pruned, so a new guest in
                // `(hub, slot)` is never poisoned.
                Ordering::Greater => true,
                // F-01: Whole-atom tuple tie-break on body fields.
                Ordering::Equal => {
                    (status.rank(), handle.as_str(), note.as_str(), tx.epoch_day)
                        > (
                            rec.status.rank(),
                            rec.handle.as_str(),
                            rec.note.as_str(),
                            rec.epoch_day,
                        )
                }
                Ordering::Less => false,
            };
            if replace_body {
                rec.inc = tx.inc;
                rec.seq = tx.seq;
                rec.status = *status;
                rec.q_code = crate::codebook::QCode::NONE;
                rec.handle = handle.clone();
                rec.note = note.clone();
                rec.epoch_day = tx.epoch_day;
                rec.signer = tx.signer;
                rec.prune_stale_marks();
            }
        }
        OpsAtom::OpenPost {
            slot,
            slot_inc,
            slot_seq,
            post_kind,
            q_code,
            body,
        } => {
            let bkey = BoardKey {
                author: tx.signer,
                slot: *slot,
            };
            let incoming = PostSlotRecord {
                slot_inc: *slot_inc,
                slot_seq: *slot_seq,
                post_kind: *post_kind,
                q_code: *q_code,
                body: body.clone(),
                epoch_day: tx.epoch_day,
                ..PostSlotRecord::empty()
            };
            merge_open_post(store, bkey, incoming);
        }
        OpsAtom::MarkAnswered {
            target_author,
            slot,
            slot_inc,
            slot_seq,
        } => {
            let rec = store
                .board
                .entry(BoardKey {
                    author: *target_author,
                    slot: *slot,
                })
                .or_insert_with(PostSlotRecord::empty);
            let version = (*slot_inc, *slot_seq);
            if version < rec.version() {
                return;
            }
            raise_mark(&mut rec.responders, tx.signer, version);
        }
        OpsAtom::ClosePost {
            target_author,
            slot,
            slot_inc,
            slot_seq,
        } => {
            let rec = store
                .board
                .entry(BoardKey {
                    author: *target_author,
                    slot: *slot,
                })
                .or_insert_with(PostSlotRecord::empty);
            let version = (*slot_inc, *slot_seq);
            if version < rec.version() {
                return;
            }
            if tx.signer == *target_author {
                rec.author_closed = rec.author_closed.max(Some(version));
            } else {
                raise_mark(&mut rec.coord_closers, tx.signer, version);
            }
        }
        OpsAtom::PinBlob {
            blob_hash,
            size,
            kind,
            filename,
        } => {
            let candidate = BlobPinEntry {
                inc: tx.inc,
                seq: tx.seq,
                size: *size,
                kind: *kind,
                filename: filename.clone(),
            };
            let entry = store
                .blob_pins
                .entry(*blob_hash)
                .or_insert_with(|| BlobPinRecord {
                    size: *size,
                    kind: *kind,
                    filename: filename.clone(),
                    pinners: BTreeSet::new(),
                    pinner_entries: BTreeMap::new(),
                });
            let replace = entry
                .pinner_entries
                .get(&tx.signer)
                .is_none_or(|cur| candidate > *cur);
            if replace {
                entry.pinner_entries.insert(tx.signer, candidate);
                entry.recompute_from_entries();
            }

            // P1 + P5: Deterministic order-independent `top_K` (`max_blobs_per_member`) per signer!
            let cap = usize::from(config.max_blobs_per_member.max(1));
            let mut signer_pins: Vec<(u32, u64, BlobHash)> = store
                .blob_pins
                .iter()
                .filter_map(|(&bh, rec)| {
                    rec.pinner_entries
                        .get(&tx.signer)
                        .map(|ent| (ent.inc, ent.seq, bh))
                })
                .collect();
            if signer_pins.len() > cap {
                signer_pins.sort_unstable();
                let evict_count = signer_pins.len() - cap;
                for (_, _, victim_bh) in signer_pins.into_iter().take(evict_count) {
                    let remove_whole = if let Some(rec) = store.blob_pins.get_mut(&victim_bh) {
                        rec.pinner_entries.remove(&tx.signer);
                        rec.pinners.remove(&tx.signer);
                        rec.recompute_from_entries();
                        rec.pinner_entries.is_empty() && rec.pinners.is_empty()
                    } else {
                        false
                    };
                    if remove_whole {
                        store.blob_pins.remove(&victim_bh);
                    }
                }
            }
        }
        OpsAtom::DismissQuarantined { hub, slot } => {
            let subj = SubjectKey::Guest {
                hub: *hub,
                slot: *slot,
            };
            // P1 + C2 + C6 + C15: pre-stage an `(inc = 0, seq = 0)` sentinel when this arrives
            // ahead of `GuestCheckIn`.
            store
                .roll_call
                .entry(subj)
                .or_insert_with(|| CheckInRecord::empty_placeholder(*hub))
                .dismissed_by
                .insert(tx.signer);
        }
        OpsAtom::SetBulletin { lamport, body } => {
            let incoming = BulletinRecord {
                inc: tx.inc,
                seq: tx.seq,
                lamport: *lamport,
                body: body.clone(),
                epoch_day: tx.epoch_day,
            };
            let replace = match store.bulletins.get(&tx.signer) {
                None => true,
                // C8 + C4: per-coordinator register ordered by clockless `(inc, seq)`.
                Some(cur) if pair_gt_u64(incoming.inc, incoming.seq, cur.inc, cur.seq) => true,
                // Equivocation at an equal `(inc, seq)`: deterministic join so arrival order
                // never matters (`P1`).
                Some(cur) if incoming.inc == cur.inc && incoming.seq == cur.seq => {
                    (incoming.lamport, &incoming.body, incoming.epoch_day)
                        > (cur.lamport, &cur.body, cur.epoch_day)
                }
                Some(_) => false,
            };
            if replace {
                store.bulletins.insert(tx.signer, incoming);
            }
        }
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
        } => {
            let bkey = BoardKey {
                author: tx.signer,
                slot: *slot,
            };
            let incoming = PostSlotRecord {
                slot_inc: *slot_inc,
                slot_seq: *slot_seq,
                post_kind: *post_kind,
                q_code: *q_code,
                body: body.clone(),
                epoch_day: tx.epoch_day,
                urgency: *urgency,
                confirmed: *confirmed,
                place: place.clone(),
                contact: contact.clone(),
                geo: *geo,
                ..PostSlotRecord::empty()
            };
            merge_open_post(store, bkey, incoming);
        }
        OpsAtom::AssignPost {
            target_author,
            slot,
            slot_inc,
            slot_seq,
            lamport,
            state,
            confirmed,
            unit,
        } => {
            let rec = store
                .board
                .entry(BoardKey {
                    author: *target_author,
                    slot: *slot,
                })
                .or_insert_with(PostSlotRecord::empty);
            if (*slot_inc, *slot_seq) < rec.version() {
                return;
            }
            let incoming = PostAssignmentRecord {
                slot_inc: *slot_inc,
                slot_seq: *slot_seq,
                inc: tx.inc,
                seq: tx.seq,
                lamport: *lamport,
                state: *state,
                confirmed: *confirmed,
                unit: unit.clone(),
                epoch_day: tx.epoch_day,
            };
            // C18: newest targeted post version first, then the coordinator's own `(inc, seq)`,
            // then a whole-atom tie-break, so arrival order never matters (`P1`).
            let rank = |a: &PostAssignmentRecord| {
                (
                    (a.slot_inc, a.slot_seq),
                    (a.inc, a.seq),
                    a.lamport,
                    a.state.rank(),
                    a.confirmed,
                    a.unit.clone(),
                    a.epoch_day,
                )
            };
            if rec
                .assignments
                .get(&tx.signer)
                .is_none_or(|prev| rank(&incoming) > rank(prev))
            {
                rec.assignments.insert(tx.signer, incoming);
            }
        }
        OpsAtom::TeamCheckIn {
            slot,
            status,
            active_in_field,
            headcount,
            interval_mins,
            geo,
            callsign,
            sector,
        } => {
            let tkey = TeamKey {
                hub: tx.signer,
                slot: *slot,
            };
            let incoming = TeamCheckInRecord {
                inc: tx.inc,
                seq: tx.seq,
                status: *status,
                active_in_field: *active_in_field,
                headcount: *headcount,
                interval_mins: *interval_mins,
                geo: *geo,
                callsign: callsign.clone(),
                sector: sector.clone(),
                epoch_day: tx.epoch_day,
                signer: tx.signer,
            };
            match store.teams.get(&tkey) {
                None => {
                    store.teams.insert(tkey, incoming);
                }
                Some(cur) => {
                    if pair_gt_u64(incoming.inc, incoming.seq, cur.inc, cur.seq) {
                        store.teams.insert(tkey, incoming);
                    } else if incoming.inc == cur.inc && incoming.seq == cur.seq {
                        // F-01: Whole-atom deterministic tuple comparison (zero Franken-record field tearing).
                        let incoming_tuple = (
                            status.rank(),
                            *active_in_field,
                            *headcount,
                            *interval_mins,
                            *geo,
                            callsign.as_str(),
                            sector.as_str(),
                            tx.epoch_day,
                        );
                        let cur_tuple = (
                            cur.status.rank(),
                            cur.active_in_field,
                            cur.headcount,
                            cur.interval_mins,
                            cur.geo,
                            cur.callsign.as_str(),
                            cur.sector.as_str(),
                            cur.epoch_day,
                        );
                        if incoming_tuple > cur_tuple {
                            store.teams.insert(tkey, incoming);
                        }
                    }
                }
            }
        }
        OpsAtom::SetGuestDisposition {
            action,
            hub,
            slot,
            target_inc,
            target_seq,
        } => {
            // C18: the mark never touches the row body. One for a version this node has not
            // seen waits in the coordinator's register until that `GuestCheckIn` arrives (`P1`).
            let rec = store
                .roll_call
                .entry(SubjectKey::Guest {
                    hub: *hub,
                    slot: *slot,
                })
                .or_insert_with(|| CheckInRecord::empty_placeholder(*hub));
            let version = (*target_inc, *target_seq);
            if version < rec.version() {
                // Stale disposition targeting an already-superseded occupant of `(hub, slot)`.
                return;
            }
            let marks = match action {
                ClearQuarantineAction::Keep => &mut rec.ver_cleared_by,
                ClearQuarantineAction::Dismiss => &mut rec.ver_dismissed_by,
            };
            raise_mark(marks, tx.signer, version);
        }
    }
}

/// Apply one validated `SignedOpsTxV1` atomically (`P4`) + `C4` high-water auto-bump check.
/// Returns `true` if `local_inc` was auto-bumped.
fn apply_validated_tx(
    config: &OpsConfig,
    store: &mut CommittedOpsStore,
    op_hash: OpHash,
    tx: &SignedOpsTxV1,
    atoms: &[OpsAtom],
) -> bool {
    for atom in atoms {
        apply_atom(config, store, tx, atom);
    }
    store.op_log.insert(op_hash, tx.clone());

    if tx.signer == config.self_id && pair_gt_u64(tx.inc, tx.seq, store.local_inc, store.local_seq)
    {
        store.local_inc = tx.inc.saturating_add(1);
        store.local_seq = 0;
        true
    } else {
        false
    }
}

/// Pure projection of Roll Call (`HELP`-first), Mutual-Aid Board (unanswered-`NEED`-first),
/// and Blob Pins accounting for `blocked_latch` (`P3`, `C1`, `C2`, `C6`, `C7`).
pub fn project_view(state: &OpsState) -> ProjectedView {
    let st = &state.committed;
    let (eff_cfg, revoked) = state.lineage();
    let blk: &BTreeSet<PeerId> = &revoked;
    // `C22`: coordinator marks count only while their signer is a live coordinator.
    let sidelined = sidelined_peers(&eff_cfg, blk);
    let out: &BTreeSet<PeerId> = &sidelined;
    // Guest rows of a Hub without live Hub standing are residue (`C2`, `C15`, `D15`).
    let unhubbed = unhubbed_peers(&eff_cfg, st, blk);

    let mut roll_call_view = BTreeMap::new();
    for (&subj, rec) in &st.roll_call {
        let residue_of = match subj {
            SubjectKey::Member(_) => blk,
            SubjectKey::Guest { .. } => &unhubbed,
        };
        if !rec.has_checkin() || rec.is_dismissed_live(residue_of, out) {
            continue;
        }
        let trust = match subj {
            SubjectKey::Member(p) => {
                if blk.contains(&p) {
                    TrustBadge::Quarantined
                } else {
                    TrustBadge::Verified
                }
            }
            SubjectKey::Guest { hub, .. } => {
                if unhubbed.contains(&hub) && !rec.is_cleared_live(out) {
                    TrustBadge::Quarantined
                } else {
                    TrustBadge::GuestViaHub
                }
            }
        };
        let view = CheckInView {
            subject: subj,
            status: rec.status,
            q_code: rec.q_code,
            handle: rec.handle.clone(),
            note: rec.note.clone(),
            trust,
            clock: project_clock(rec.epoch_day, st.epoch_floor),
            help_pinned_top: rec.status == WelfareStatus::Help && trust != TrustBadge::Quarantined,
            inc: rec.inc,
            seq: rec.seq,
        };
        roll_call_view.insert(subj, view);
    }

    let mut roll_call_sorted: Vec<CheckInView> = roll_call_view.values().cloned().collect();
    roll_call_sorted.sort_by(|a, b| {
        b.help_pinned_top
            .cmp(&a.help_pinned_top)
            .then_with(|| trust_sort_rank(b.trust).cmp(&trust_sort_rank(a.trust)))
            .then_with(|| b.status.rank().cmp(&a.status.rank()))
            .then_with(|| b.inc.cmp(&a.inc))
            .then_with(|| b.seq.cmp(&a.seq))
            .then_with(|| a.subject.cmp(&b.subject))
    });

    let mut board_view = BTreeMap::new();
    for (&bkey, rec) in &st.board {
        if !rec.has_open_body() {
            continue;
        }
        // C6 + C18 + C22: only marks for this exact post version count, from unblocked members
        // and live coordinators.
        let live_coords = rec.coord_closers_live(out);
        let live_resps = rec.responders_live(blk);
        let is_closed = rec.is_author_closed() || !live_coords.is_empty();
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
        let unanswered_need_top = rec.post_kind == PostKind::Need
            && lifecycle == PostLifecycleView::Open
            && trust == TrustBadge::Verified;
        // Winning live coordinator assignment (`0x0A AssignPost`), ordered by `(lamport, state.rank(), coord)`.
        let winning_assignment = rec.winning_assignment_live(out);
        let (task_state, assigned_unit, assignment_confirmed) = match winning_assignment {
            Some(a) => (a.state, a.unit.clone(), a.confirmed),
            None => (TaskState::Unassigned, String::new(), false),
        };
        let confirmed = (rec.confirmed && !out.contains(&bkey.author)) || assignment_confirmed;
        board_view.insert(
            bkey,
            PostView {
                key: bkey,
                slot_inc: rec.slot_inc,
                slot_seq: rec.slot_seq,
                post_kind: rec.post_kind,
                q_code: rec.q_code,
                body: rec.body.clone(),
                lifecycle,
                trust,
                clock: project_clock(rec.epoch_day, st.epoch_floor),
                unanswered_need_top,
                urgency: rec.urgency,
                confirmed,
                place: rec.place.clone(),
                contact: rec.contact.clone(),
                geo: rec.geo,
                task_state,
                assigned_unit,
            },
        );
    }

    let mut board_sorted: Vec<PostView> = board_view.values().cloned().collect();
    board_sorted.sort_by(|a, b| {
        b.unanswered_need_top
            .cmp(&a.unanswered_need_top)
            .then_with(|| trust_sort_rank(b.trust).cmp(&trust_sort_rank(a.trust)))
            .then_with(|| lifecycle_sort_rank(&b.lifecycle).cmp(&lifecycle_sort_rank(&a.lifecycle)))
            .then_with(|| b.urgency.rank().cmp(&a.urgency.rank()))
            .then_with(|| b.post_kind.rank().cmp(&a.post_kind.rank()))
            .then_with(|| b.slot_inc.cmp(&a.slot_inc))
            .then_with(|| b.slot_seq.cmp(&a.slot_seq))
            .then_with(|| a.key.cmp(&b.key))
    });

    let mut blob_view = BTreeMap::new();
    for (&blob_hash, rec) in &st.blob_pins {
        let active_pinners: BTreeSet<PeerId> = rec
            .pinners
            .iter()
            .copied()
            .filter(|p| !blk.contains(p))
            .collect();
        let trust = if active_pinners.is_empty() {
            TrustBadge::Quarantined
        } else {
            TrustBadge::Verified
        };
        blob_view.insert(
            blob_hash,
            BlobPinView {
                blob_hash,
                size: rec.size,
                kind: rec.kind,
                filename: rec.filename.clone(),
                active_pinners,
                trust,
            },
        );
    }

    let mut blob_sorted: Vec<BlobPinView> = blob_view.values().cloned().collect();
    blob_sorted.sort_by(|a, b| {
        trust_sort_rank(b.trust)
            .cmp(&trust_sort_rank(a.trust))
            .then_with(|| a.filename.cmp(&b.filename))
            .then_with(|| a.blob_hash.cmp(&b.blob_hash))
    });

    // C8 + C6 + C22: newest `(lamport, author)` register among live coordinators wins; a winning
    // empty body is a clear and shows nothing (it never falls back to an older bulletin).
    let bulletin = st
        .bulletins
        .iter()
        .filter(|(author, _)| !out.contains(author))
        .max_by(|(a1, r1), (a2, r2)| r1.lamport.cmp(&r2.lamport).then_with(|| a1.cmp(a2)))
        .filter(|(_, rec)| !rec.body.is_empty())
        .map(|(author, rec)| BulletinView {
            author: *author,
            lamport: rec.lamport,
            body: rec.body.clone(),
            clock: project_clock(rec.epoch_day, st.epoch_floor),
        });

    let mut teams_view = BTreeMap::new();
    for (&tkey, rec) in &st.teams {
        let trust = if blk.contains(&tkey.hub) {
            TrustBadge::Quarantined
        } else {
            TrustBadge::Verified
        };
        teams_view.insert(
            tkey,
            TeamView {
                key: tkey,
                status: rec.status,
                active_in_field: rec.active_in_field,
                headcount: rec.headcount,
                interval_mins: rec.interval_mins,
                geo: rec.geo,
                callsign: rec.callsign.clone(),
                sector: rec.sector.clone(),
                trust,
                clock: project_clock(rec.epoch_day, st.epoch_floor),
                inc: rec.inc,
                seq: rec.seq,
            },
        );
    }

    let mut teams_sorted: Vec<TeamView> = teams_view.values().cloned().collect();
    teams_sorted.sort_by(|a, b| {
        trust_sort_rank(b.trust)
            .cmp(&trust_sort_rank(a.trust))
            .then_with(|| b.status.rank().cmp(&a.status.rank()))
            .then_with(|| b.active_in_field.cmp(&a.active_in_field))
            .then_with(|| b.inc.cmp(&a.inc))
            .then_with(|| b.seq.cmp(&a.seq))
            .then_with(|| a.key.cmp(&b.key))
    });

    ProjectedView {
        roll_call_view,
        roll_call_sorted,
        board_view,
        board_sorted,
        blob_view,
        blob_sorted,
        bulletin,
        teams_view,
        teams_sorted,
    }
}

const fn trust_sort_rank(t: TrustBadge) -> u8 {
    match t {
        TrustBadge::Verified => 3,
        TrustBadge::GuestViaHub => 2,
        TrustBadge::Quarantined => 1,
    }
}

fn lifecycle_sort_rank(l: &PostLifecycleView) -> u8 {
    match l {
        PostLifecycleView::Open => 3,
        PostLifecycleView::Answered(_) => 2,
        PostLifecycleView::Closed => 1,
    }
}

/// Pure deterministic state transition function (`P1`–`P7`, `C1`–`C7`, `F1`–`F2`).
pub fn step(state: &OpsState, event: OpsEvent) -> (OpsState, Vec<OpsEffect>) {
    match event {
        OpsEvent::ConfigureRoster {
            members,
            coordinators,
            hub_relays,
        } => {
            if state.staged.is_some() {
                return (state.clone(), Vec::new());
            }
            let mut next = state.clone();
            next.config.members = members;
            next.config.coordinators = coordinators;
            next.config.hub_relays = hub_relays;
            (next, Vec::new())
        }

        // D14: Write-once registration of a public 32-byte PQ burn commitment per PeerId.
        // A compromised key cannot overwrite its own previously registered commitment.
        OpsEvent::RegisterPqBurnCommit { peer, commit } => {
            if state.staged.is_some() {
                return (state.clone(), Vec::new());
            }
            let mut next = state.clone();
            next.config.pq_burn_commits.entry(peer).or_insert(commit);
            (next, Vec::new())
        }

        // D15 + D16 + P4: join a verified roster vouch into the grow-only lineage edge set and
        // stage it for durable commit. Anchors (`config`) are never touched.
        OpsEvent::ReceiveRosterVouch { vouch } => {
            if state.staged.is_some() {
                return (state.clone(), Vec::new());
            }
            let st = &state.committed;
            let Ok(voucher) = verify_roster_vouch(
                &state.config,
                &st.roster_vouches,
                &state.blocked_latch,
                &vouch,
            ) else {
                return (state.clone(), Vec::new());
            };
            let edges = join_roster_vouch(&state.config, &st.roster_vouches, voucher, &vouch);
            // C16: only the peer itself may announce its burn commitment over the air.
            let burn_commits = join_self_burn_commit(&st.self_burn_commits, voucher, &vouch);
            if edges.is_none() && burn_commits.is_none() {
                return (state.clone(), Vec::new());
            }
            let mut next_store = state.committed.clone();
            if let Some(edges) = edges {
                next_store.roster_vouches = edges;
            }
            if let Some(burn_commits) = burn_commits {
                next_store.self_burn_commits = burn_commits;
            }
            let mut next = state.clone();
            next.staged = Some(StagedOpsDelta {
                next_store,
                signers_used: BTreeSet::new(),
                commit_effects: Vec::new(),
            });
            (next, vec![OpsEffect::PersistOpsDelta])
        }

        // P6 + C2 + C6 + F2: BlockPeer preempts immediately into `blocked_latch`, survives
        // `DiskCommitFail`, cancels any staged delta signed/carried by `peer`, and emits
        // `PersistOpsDelta` so the shell flushes `blocked_latch` durably before any power loss.
        OpsEvent::BlockPeer { peer } => {
            let mut next = state.clone();
            next.blocked_latch.insert(peer);
            if let Some(sd) = &next.staged
                && sd.signers_used.contains(&peer)
            {
                next.staged = None;
            }
            if next.config.compact_op_log {
                // `C20`: only `peer`'s own ops go. Peers whose lineage ran through `peer` keep
                // theirs, unsent, in case someone else vouches for them.
                next.committed.op_log.retain(|_, tx| tx.signer != peer);
                if let Some(sd) = &mut next.staged {
                    sd.next_store.op_log.retain(|_, tx| tx.signer != peer);
                }
            }
            (next, vec![OpsEffect::PersistOpsDelta])
        }

        // D14 (PQ-1 + P4 + P6): Hash-preimage PQ emergency revocation.
        // Consults zero Ed25519 operations; latches `blocked_latch` immediately (surviving
        // `DiskCommitFail`), stages `pq_burn_proofs` for island sync, and gates `BroadcastPqBurn`
        // strictly behind `PersistOpsDelta` -> `DiskCommitOk` (`P4`).
        OpsEvent::ReceivePqBurn { target, preimage } => {
            if state.blocked_latch.contains(&target)
                && state.committed.pq_burn_proofs.contains_key(&target)
            {
                return (state.clone(), Vec::new());
            }
            if !state.burn_preimage_is_accepted(&target, &preimage) {
                return (state.clone(), Vec::new());
            }

            let mut next = state.clone();
            next.blocked_latch.insert(target);
            if let Some(sd) = &next.staged
                && sd.signers_used.contains(&target)
            {
                next.staged = None;
            }
            let burn_frame = PqBurnRevocationV1::new(&state.config.channel_id, target, preimage);
            // `C20`: only `target`'s own ops go; peers it vouched for keep theirs, unsent.
            if let Some(sd) = &mut next.staged {
                sd.next_store.pq_burn_proofs.insert(target, preimage);
                if next.config.compact_op_log {
                    sd.next_store.op_log.retain(|_, tx| tx.signer != target);
                }
                sd.commit_effects
                    .push(OpsEffect::BroadcastPqBurn(burn_frame));
                sd.commit_effects
                    .push(OpsEffect::EmitOpsAlarm(OpsAlarmReason::PeerRevokedPq));
            } else {
                let mut next_store = next.committed.clone();
                next_store.pq_burn_proofs.insert(target, preimage);
                if next.config.compact_op_log {
                    next_store.op_log.retain(|_, tx| tx.signer != target);
                }
                next.staged = Some(StagedOpsDelta {
                    next_store,
                    signers_used: BTreeSet::new(),
                    commit_effects: vec![
                        OpsEffect::BroadcastPqBurn(burn_frame),
                        OpsEffect::EmitOpsAlarm(OpsAlarmReason::PeerRevokedPq),
                    ],
                });
            }
            (next, vec![OpsEffect::PersistOpsDelta])
        }

        // C4: Spare-device backup recovery bumps `local_inc + 1`, resets `local_seq = 0`.
        OpsEvent::RecoverIncarnation => {
            if state.staged.is_some() {
                return (state.clone(), Vec::new());
            }
            let mut next_store = state.committed.clone();
            next_store.local_inc = next_store.local_inc.saturating_add(1);
            next_store.local_seq = 0;
            let mut signers_used = BTreeSet::new();
            signers_used.insert(state.config.self_id);
            let mut next = state.clone();
            next.staged = Some(StagedOpsDelta {
                next_store,
                signers_used,
                commit_effects: Vec::new(),
            });
            (next, vec![OpsEffect::PersistOpsDelta])
        }

        // C7: Monotonic advisory epoch floor with +30d spike quarantine.
        OpsEvent::AdvanceEpoch { observed_epoch } => {
            if state.staged.is_some() || observed_epoch <= state.committed.epoch_floor {
                return (state.clone(), Vec::new());
            }
            if observed_epoch
                <= state
                    .committed
                    .epoch_floor
                    .saturating_add(state.config.max_epoch_step_days)
            {
                let mut next_store = state.committed.clone();
                next_store.epoch_floor = observed_epoch;
                let mut next = state.clone();
                next.staged = Some(StagedOpsDelta {
                    next_store,
                    signers_used: BTreeSet::new(),
                    commit_effects: Vec::new(),
                });
                (next, vec![OpsEffect::PersistOpsDelta])
            } else {
                (
                    state.clone(),
                    vec![OpsEffect::EmitOpsAlarm(
                        OpsAlarmReason::EpochSpikeQuarantined,
                    )],
                )
            }
        }

        OpsEvent::ConfirmEpochJump { confirmed_epoch } => {
            if state.staged.is_some() || confirmed_epoch <= state.committed.epoch_floor {
                return (state.clone(), Vec::new());
            }
            let mut next_store = state.committed.clone();
            next_store.epoch_floor = confirmed_epoch;
            let mut next = state.clone();
            next.staged = Some(StagedOpsDelta {
                next_store,
                signers_used: BTreeSet::new(),
                commit_effects: Vec::new(),
            });
            (next, vec![OpsEffect::PersistOpsDelta])
        }

        // P4: Local publish stages WAL commit BEFORE emitting `BroadcastOpsFrame`.
        OpsEvent::LocalPublishTx { tx } => {
            if state.staged.is_some() || state.blocked_latch.contains(&state.config.self_id) {
                return (state.clone(), Vec::new());
            }
            let expected_seq = state.committed.local_seq.saturating_add(1);
            if tx.signer != state.config.self_id
                || tx.inc != state.committed.local_inc
                || tx.seq != expected_seq
            {
                return (state.clone(), Vec::new());
            }
            let (eff_cfg, revoked) = state.lineage();
            let known_hubs = known_hub_relays(&eff_cfg, &state.committed);
            let Some((op_hash, resolved_atoms)) =
                validate_and_resolve_tx(&eff_cfg, &known_hubs, &revoked, &tx)
            else {
                return (state.clone(), Vec::new());
            };

            let mut next_store = state.committed.clone();
            next_store.local_seq = expected_seq;
            apply_validated_tx(&eff_cfg, &mut next_store, op_hash, &tx, &resolved_atoms);
            if state.config.compact_op_log {
                compact_op_log(&mut next_store, &state.blocked_latch, &revoked, &eff_cfg);
            }

            let mut signers_used = BTreeSet::new();
            signers_used.insert(state.config.self_id);
            let mut next = state.clone();
            next.staged = Some(StagedOpsDelta {
                next_store,
                signers_used,
                commit_effects: vec![OpsEffect::BroadcastOpsFrame(tx)],
            });
            (next, vec![OpsEffect::PersistOpsDelta])
        }

        // C3 + P1 + P2 + P4 + P6: Verify carrier & each inner author signature independently.
        OpsEvent::ReceiveOpsBatch {
            carrier,
            carrier_sig_valid,
            ops,
        } => {
            let (eff_cfg, revoked) = state.lineage();
            if state.staged.is_some()
                || !carrier_sig_valid
                || !eff_cfg.is_known_principal(&carrier)
                || revoked.contains(&carrier)
            {
                return (state.clone(), Vec::new());
            }

            let known_hubs = known_hub_relays(&eff_cfg, &state.committed);
            let mut valid_batch = Vec::new();
            for tx in ops {
                if let Some((op_hash, atoms)) =
                    validate_and_resolve_tx(&eff_cfg, &known_hubs, &revoked, &tx)
                {
                    valid_batch.push((op_hash, tx, atoms));
                }
            }
            if valid_batch.is_empty() {
                return (state.clone(), Vec::new());
            }

            let mut next_store = state.committed.clone();
            let mut signers_used = BTreeSet::new();
            signers_used.insert(carrier);
            let mut auto_bumped = false;

            for (op_hash, tx, atoms) in valid_batch {
                signers_used.insert(tx.signer);
                if apply_validated_tx(&eff_cfg, &mut next_store, op_hash, &tx, &atoms) {
                    auto_bumped = true;
                }
            }
            if state.config.compact_op_log {
                compact_op_log(&mut next_store, &state.blocked_latch, &revoked, &eff_cfg);
            }
            // H-5: Do not stage a WAL commit / fsync when replaying stale or already-applied ops
            // produces an identical committed store.
            if next_store == state.committed && !auto_bumped {
                return (state.clone(), Vec::new());
            }

            let mut commit_effects = Vec::new();
            if auto_bumped {
                commit_effects.push(OpsEffect::EmitOpsAlarm(
                    OpsAlarmReason::IncarnationAutoBumped,
                ));
            }
            let mut next = state.clone();
            next.staged = Some(StagedOpsDelta {
                next_store,
                signers_used,
                commit_effects,
            });
            (next, vec![OpsEffect::PersistOpsDelta])
        }

        // P7 + C4: Anti-entropy digest comparison & remote self-watermark auto-bump.
        OpsEvent::ReceiveSyncDigest { peer, digest } => {
            let (eff_cfg, revoked) = state.lineage();
            if state.staged.is_some()
                || !eff_cfg.is_known_principal(&peer)
                || revoked.contains(&peer)
                || digest.flock_tag != FlockTag::derive(&state.config.channel_id)
            {
                return (state.clone(), Vec::new());
            }

            let missing_ops = compute_repair_ops(state, &digest);
            let missing_burns = compute_repair_pq_burns(state, &digest);

            let local_seq_lo24 = (state.committed.local_seq & 0x00FF_FFFF) as u32;
            let remote_ahead = peer == state.config.self_id
                && match digest.sender_inc.cmp(&state.committed.local_inc) {
                    Ordering::Greater => true,
                    Ordering::Equal => digest.sender_seq_lo24 > local_seq_lo24,
                    Ordering::Less => false,
                };

            if remote_ahead {
                let mut next_store = state.committed.clone();
                next_store.local_inc = digest.sender_inc.saturating_add(1);
                next_store.local_seq = 0;

                let mut signers_used = BTreeSet::new();
                signers_used.insert(peer);
                let mut commit_effects = vec![OpsEffect::EmitOpsAlarm(
                    OpsAlarmReason::IncarnationAutoBumped,
                )];
                if !missing_ops.is_empty() {
                    commit_effects.push(OpsEffect::SendRepairBatch {
                        to_peer: peer,
                        missing_ops,
                    });
                }
                for burn in missing_burns {
                    commit_effects.push(OpsEffect::BroadcastPqBurn(burn));
                }

                let mut next = state.clone();
                next.staged = Some(StagedOpsDelta {
                    next_store,
                    signers_used,
                    commit_effects,
                });
                (next, vec![OpsEffect::PersistOpsDelta])
            } else if !missing_ops.is_empty() || !missing_burns.is_empty() {
                let mut effects = Vec::new();
                if !missing_ops.is_empty() {
                    effects.push(OpsEffect::SendRepairBatch {
                        to_peer: peer,
                        missing_ops,
                    });
                }
                for burn in missing_burns {
                    effects.push(OpsEffect::BroadcastPqBurn(burn));
                }
                (state.clone(), effects)
            } else {
                (state.clone(), Vec::new())
            }
        }

        // P4: WAL commit gate release.
        OpsEvent::DiskCommitOk => {
            let Some(sd) = state.staged.clone() else {
                return (state.clone(), Vec::new());
            };
            let mut next = state.clone();
            next.committed = sd.next_store;
            next.staged = None;
            (next, sd.commit_effects)
        }

        // P4 + P6: Abort staged delta without emitting radio effects; `blocked_latch` persists!
        OpsEvent::DiskCommitFail => {
            if state.staged.is_none() {
                return (state.clone(), Vec::new());
            }
            let mut next = state.clone();
            next.staged = None;
            (
                next,
                vec![OpsEffect::EmitOpsAlarm(OpsAlarmReason::DiskCommitFailed)],
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codebook::QCode;
    use crate::sync::compute_sync_digest;
    use lantern_crypto::{MaskKeypair, derive_pq_burn_commit};
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn pair_order_clock_projection_and_slot_allocators() {
        assert!(!pair_lt_u64(1, 5, 1, 5));
        assert!(pair_lt_u64(1, 4, 1, 5));
        assert!(!pair_lt_u64(1, 6, 1, 5));
        assert!(pair_gt_u64(1, 6, 1, 5));
        assert!(!pair_gt_u64(1, 5, 1, 5));

        assert_eq!(project_clock(0, 100), ClockBadge::Unverified);
        assert_eq!(project_clock(101, 100), ClockBadge::AgeDays(0));
        assert_eq!(project_clock(102, 100), ClockBadge::Unverified);
        assert_eq!(project_clock(97, 100), ClockBadge::AgeDays(3));

        let hub = PeerId::from_bytes([0x11; 32]);
        let author = PeerId::from_bytes([0x22; 32]);
        let coord = PeerId::from_bytes([0x33; 32]);
        let mut store = CommittedOpsStore::new(100);
        let mut blocked = BTreeSet::new();

        // Unused guest slots chosen in order 0, then 1.
        assert_eq!(select_hub_guest_slot(&store, hub, 2), 0);
        let mut r0 = CheckInRecord::empty_placeholder(hub);
        r0.inc = 1;
        r0.seq = 2;
        r0.status = WelfareStatus::Safe;
        store
            .roll_call
            .insert(SubjectKey::Guest { hub, slot: 0 }, r0);
        assert_eq!(select_hub_guest_slot(&store, hub, 2), 1);

        // Two Safe guest slots: strictly lower (inc, seq) wins (slot 1 at (1, 1) < slot 0 at (1, 2)).
        let mut r1 = CheckInRecord::empty_placeholder(hub);
        r1.inc = 1;
        r1.seq = 1;
        r1.status = WelfareStatus::Safe;
        store
            .roll_call
            .insert(SubjectKey::Guest { hub, slot: 1 }, r1);
        assert_eq!(select_hub_guest_slot(&store, hub, 2), 1);

        // Safe preferred over Help regardless of whether Help is in slot 0 or slot 1.
        store
            .roll_call
            .get_mut(&SubjectKey::Guest { hub, slot: 1 })
            .unwrap()
            .status = WelfareStatus::Help;
        assert_eq!(select_hub_guest_slot(&store, hub, 2), 0);

        // Version-dismissed Help slot is reusable ahead of an active Help slot.
        store
            .roll_call
            .get_mut(&SubjectKey::Guest { hub, slot: 0 })
            .unwrap()
            .status = WelfareStatus::Help;
        store
            .roll_call
            .get_mut(&SubjectKey::Guest { hub, slot: 0 })
            .unwrap()
            .ver_dismissed_by
            .insert(coord, (1, 2));
        assert_eq!(
            select_hub_guest_slot_live(&store, &blocked, &blocked, hub, 2),
            0
        );

        // Board slot reuse priority & version tie-breaking.
        let mut p0 = PostSlotRecord::empty();
        p0.slot_inc = 1;
        p0.slot_seq = 5;
        p0.post_kind = PostKind::Offer;
        p0.coord_closers.insert(coord, (1, 6));
        assert_eq!(
            slot_reuse_priority(&p0, &author, &blocked, &blocked),
            3,
            "a close for an unseen version does not count"
        );
        p0.coord_closers.insert(coord, (1, 5));
        assert_eq!(slot_reuse_priority(&p0, &author, &blocked, &blocked), 1);
        blocked.insert(coord);
        assert_eq!(slot_reuse_priority(&p0, &author, &blocked, &blocked), 3);
        p0.author_closed = Some((1, 5));
        assert_eq!(slot_reuse_priority(&p0, &author, &blocked, &blocked), 1);

        let mut p1 = p0.clone();
        p1.slot_seq = 2;
        p1.author_closed = Some((1, 2));
        store.board.insert(BoardKey { author, slot: 0 }, p0);
        store.board.insert(BoardKey { author, slot: 1 }, p1);
        // Equal priority (1) picks lower (slot_inc, slot_seq) -> slot 1, incrementing seq to 3.
        assert_eq!(
            select_author_post_slot(&store, &blocked, &blocked, author, 2),
            (1, 1, 3)
        );
        // When store.local_inc > crec.slot_inc, next_seq resets to 1.
        store.local_inc = 3;
        assert_eq!(
            select_author_post_slot(&store, &blocked, &blocked, author, 2),
            (1, 3, 1)
        );
    }

    #[test]
    fn step_boundary_guards_and_view_sort_ranks() {
        let mut rng = ChaCha20Rng::from_seed([0x77; 32]);
        let ana_kp = MaskKeypair::generate(&mut rng);
        let bo_kp = MaskKeypair::generate(&mut rng);
        let hub_kp = MaskKeypair::generate(&mut rng);
        let ana = PeerId::from_bytes(*ana_kp.public_key().as_bytes());
        let bo = PeerId::from_bytes(*bo_kp.public_key().as_bytes());
        let hub = PeerId::from_bytes(*hub_kp.public_key().as_bytes());

        let mut cfg = OpsConfig::production(
            ana,
            [0x33; 16],
            BTreeSet::from([ana, bo]),
            BTreeSet::from([ana]),
            BTreeSet::from([hub]),
        );
        let preimage = [0xAB; 32];
        cfg.pq_burn_commits
            .insert(hub, derive_pq_burn_commit(hub.as_bytes(), &preimage));

        let mut st = OpsState::new(cfg.clone(), 100);

        // ConfirmEpochJump boundary: <= epoch_floor rejected; > epoch_floor accepted unless staged.
        let (s_eq, e_eq) = step(
            &st,
            OpsEvent::ConfirmEpochJump {
                confirmed_epoch: 100,
            },
        );
        assert!(e_eq.is_empty() && s_eq.staged.is_none());
        let (s_jmp, e_jmp) = step(
            &st,
            OpsEvent::ConfirmEpochJump {
                confirmed_epoch: 150,
            },
        );
        assert_eq!(e_jmp, vec![OpsEffect::PersistOpsDelta]);
        let (_, e_while_staged) = step(
            &s_jmp,
            OpsEvent::ConfirmEpochJump {
                confirmed_epoch: 200,
            },
        );
        assert!(e_while_staged.is_empty());

        // LocalPublishTx boundary: wrong signer, wrong inc, wrong seq, and self-blocked all rejected.
        let wrong_signer = SignedOpsTxV1::sign(
            &bo_kp,
            &cfg.channel_id,
            1,
            1,
            100,
            vec![crate::wire::OpsAtomWire::MemberCheckIn {
                status: WelfareStatus::Safe,
                q_code: QCode::NONE,
                note: "bo".into(),
            }],
        )
        .unwrap();
        assert!(
            step(&st, OpsEvent::LocalPublishTx { tx: wrong_signer })
                .1
                .is_empty()
        );

        let valid_local = st
            .build_local_tx(
                &ana_kp,
                100,
                &[OpsAtom::MemberCheckIn {
                    status: WelfareStatus::Safe,
                    q_code: QCode::NONE,
                    note: "ana".into(),
                }],
            )
            .unwrap();
        let mut wrong_inc = valid_local.clone();
        wrong_inc.inc = 2;
        assert!(
            step(&st, OpsEvent::LocalPublishTx { tx: wrong_inc })
                .1
                .is_empty()
        );
        let mut wrong_seq = valid_local.clone();
        wrong_seq.seq = 2;
        assert!(
            step(&st, OpsEvent::LocalPublishTx { tx: wrong_seq })
                .1
                .is_empty()
        );

        let (st_self_blk, _) = step(&st, OpsEvent::BlockPeer { peer: ana });
        assert!(
            step(
                &st_self_blk,
                OpsEvent::LocalPublishTx {
                    tx: valid_local.clone()
                }
            )
            .1
            .is_empty()
        );

        // ReceivePqBurn while another peer's delta is in flight purges ONLY target's ops from staged op_log.
        let hub_tx = SignedOpsTxV1::sign(
            &hub_kp,
            &cfg.channel_id,
            1,
            1,
            100,
            vec![crate::wire::OpsAtomWire::GuestCheckIn {
                slot: 0,
                status: WelfareStatus::Safe,
                handle: "Guest".into(),
                note: "Hall".into(),
            }],
        )
        .unwrap();
        let (s1, _) = step(
            &st,
            OpsEvent::ReceiveOpsBatch {
                carrier: hub,
                carrier_sig_valid: true,
                ops: vec![hub_tx],
            },
        );
        let (s1, _) = step(&s1, OpsEvent::DiskCommitOk);
        st = s1;
        let (s_staged_ana, _) = step(&st, OpsEvent::LocalPublishTx { tx: valid_local });
        let (s_pq, _) = step(
            &s_staged_ana,
            OpsEvent::ReceivePqBurn {
                target: hub,
                preimage,
            },
        );
        let (s_pq_ok, _) = step(&s_pq, OpsEvent::DiskCommitOk);
        assert!(s_pq_ok.committed.op_log.values().all(|tx| tx.signer == ana));
        assert_eq!(s_pq_ok.committed.op_log.len(), 1);

        // ReceiveSyncDigest self-watermark boundary: equal lo24 does NOT bump; strictly greater lo24 bumps.
        let mut d_same = compute_sync_digest(&s_pq_ok, 7);
        assert!(
            step(
                &s_pq_ok,
                OpsEvent::ReceiveSyncDigest {
                    peer: ana,
                    digest: d_same,
                },
            )
            .1
            .is_empty()
        );
        d_same.sender_seq_lo24 += 1;
        d_same.bucket_digests = [0u16; 8];
        let (s_bump, e_bump) = step(
            &s_pq_ok,
            OpsEvent::ReceiveSyncDigest {
                peer: ana,
                digest: d_same,
            },
        );
        assert_eq!(e_bump, vec![OpsEffect::PersistOpsDelta]);
        let (s_bump_ok, commit_effs) = step(&s_bump, OpsEvent::DiskCommitOk);
        assert_eq!(s_bump_ok.committed.local_inc, 2);
        assert!(
            commit_effs
                .iter()
                .any(|e| matches!(e, OpsEffect::SendRepairBatch { .. }))
        );

        // Sort ranks: TrustBadge (Verified > GuestViaHub > Quarantined) & PostLifecycleView (Open > Answered > Closed).
        assert!(trust_sort_rank(TrustBadge::Verified) > trust_sort_rank(TrustBadge::GuestViaHub));
        assert!(
            trust_sort_rank(TrustBadge::GuestViaHub) > trust_sort_rank(TrustBadge::Quarantined)
        );
        let ans_set = BTreeSet::from([bo]);
        assert!(
            lifecycle_sort_rank(&PostLifecycleView::Open)
                > lifecycle_sort_rank(&PostLifecycleView::Answered(ans_set.clone()))
        );
        assert!(
            lifecycle_sort_rank(&PostLifecycleView::Answered(ans_set))
                > lifecycle_sort_rank(&PostLifecycleView::Closed)
        );
    }
}
