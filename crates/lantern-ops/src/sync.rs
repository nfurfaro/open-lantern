//! 8-bucket salted BLAKE3 anti-entropy sync digests (`P7`) and minimal supporting
//! `op_log` compaction (`P5`).

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use lantern_crypto::derive_key;

use crate::engine::{CommittedOpsStore, OpsConfig, OpsState};
use crate::types::{
    BlobHash, BoardKey, ClearQuarantineAction, DOMAIN_V2_OPS_SYNC_BUCKET, FlockTag, OpHash, PeerId,
    SubjectKey, TeamKey, Urgency,
};
use crate::wire::{OpsAtomWire, PqBurnRevocationV1, SignedOpsTxV1, SyncDigestV1, SyncSubDigestV1};

/// Deterministic content-addressed [`OpHash`] for a `0x25 PqBurnRevocationV1` proof so
/// 32-byte `SyncDigestV1` beacons automatically detect missing PQ revocations across islands (`D14`).
pub fn pq_burn_op_hash(channel_id: &[u8; 16], target: PeerId, preimage: [u8; 32]) -> OpHash {
    let frame = PqBurnRevocationV1::new(channel_id, target, preimage);
    OpHash::compute(&frame.encode())
}

/// Partition an [`OpHash`] into one of 8 sync buckets (`op_hash[0] & 0x07`).
#[inline]
pub const fn bucket_index(op_hash: &OpHash) -> usize {
    (op_hash.0[0] & 0x07) as usize
}

/// Partition an [`OpHash`] into one of 64 orthogonal sub-buckets (`op_hash[1] & 0x3F`),
/// providing `8 * 64 = 512` 2-stage reconciliation cells (`0x27 SyncSubDigestV1`, `F-07`).
#[inline]
pub const fn sub_bucket_index(op_hash: &OpHash) -> usize {
    (op_hash.0[1] & 0x3F) as usize
}

/// Compute the 16-bit salted BLAKE3 XOR contribution for `op_hash` under `salt_nonce`.
pub fn bucket_contribution(salt_nonce: u32, op_hash: &OpHash) -> u16 {
    let digest = derive_key(
        DOMAIN_V2_OPS_SYNC_BUCKET,
        &[&salt_nonce.to_le_bytes(), op_hash.as_bytes()],
    );
    u16::from_le_bytes([digest[0], digest[1]])
}

/// Compute this node's exact 32-byte [`SyncDigestV1`] for `salt_nonce` over all unblocked
/// committed transactions in `state.committed.op_log`.
pub fn compute_sync_digest(state: &OpsState, salt_nonce: u32) -> SyncDigestV1 {
    let mut bucket_digests = [0u16; 8];
    let unsent = UnsentOps::of(state);
    for (op_hash, tx) in &state.committed.op_log {
        if unsent.covers(tx) {
            continue;
        }
        let idx = bucket_index(op_hash);
        bucket_digests[idx] ^= bucket_contribution(salt_nonce, op_hash);
    }
    for (&target, &preimage) in &state.committed.pq_burn_proofs {
        let burn_hash = pq_burn_op_hash(&state.config.channel_id, target, preimage);
        let idx = bucket_index(&burn_hash);
        bucket_digests[idx] ^= bucket_contribution(salt_nonce, &burn_hash);
    }
    SyncDigestV1 {
        flock_tag: FlockTag::derive(&state.config.channel_id),
        salt_nonce,
        sender_inc: state.committed.local_inc,
        sender_seq_lo24: (state.committed.local_seq & 0x00FF_FFFF) as u32,
        bucket_digests,
    }
}

/// Compare a peer's [`SyncDigestV1`] against `state` using the peer's `salt_nonce` and return
/// all unblocked committed [`SignedOpsTxV1`]s in differing buckets in deterministic [`OpHash`] order.
pub fn compute_repair_ops(state: &OpsState, peer_digest: &SyncDigestV1) -> Vec<SignedOpsTxV1> {
    if peer_digest.flock_tag != FlockTag::derive(&state.config.channel_id) {
        return Vec::new();
    }
    let local = compute_sync_digest(state, peer_digest.salt_nonce);
    let mut diff_bucket = [false; 8];
    let mut any_diff = false;
    for (i, slot) in diff_bucket.iter_mut().enumerate() {
        if local.bucket_digests[i] != peer_digest.bucket_digests[i] {
            *slot = true;
            any_diff = true;
        }
    }
    if !any_diff {
        return Vec::new();
    }

    let mut out = Vec::new();
    let unsent = UnsentOps::of(state);
    for (op_hash, tx) in &state.committed.op_log {
        if unsent.covers(tx) {
            continue;
        }
        if diff_bucket[bucket_index(op_hash)] {
            out.push(tx.clone());
        }
    }
    out
}

/// Compare a peer's [`SyncDigestV1`] against `state` and return any committed `0x25`
/// [`PqBurnRevocationV1`] proofs in differing buckets so partitioned islands converge on
/// post-quantum revocations (`D14`, `P1`, `P7`).
pub fn compute_repair_pq_burns(
    state: &OpsState,
    peer_digest: &SyncDigestV1,
) -> Vec<PqBurnRevocationV1> {
    if state.committed.pq_burn_proofs.is_empty()
        || peer_digest.flock_tag != FlockTag::derive(&state.config.channel_id)
    {
        return Vec::new();
    }
    let local = compute_sync_digest(state, peer_digest.salt_nonce);
    let mut diff_bucket = [false; 8];
    let mut any_diff = false;
    for (i, slot) in diff_bucket.iter_mut().enumerate() {
        if local.bucket_digests[i] != peer_digest.bucket_digests[i] {
            *slot = true;
            any_diff = true;
        }
    }
    if !any_diff {
        return Vec::new();
    }

    let mut out = Vec::new();
    for (&target, &preimage) in &state.committed.pq_burn_proofs {
        let burn_hash = pq_burn_op_hash(&state.config.channel_id, target, preimage);
        if diff_bucket[bucket_index(&burn_hash)] {
            out.push(PqBurnRevocationV1::new(
                &state.config.channel_id,
                target,
                preimage,
            ));
        }
    }
    out
}

/// Compute this node's 138-byte [`SyncSubDigestV1`] (`0x27`) for `bucket_idx` (`0..=7`) under
/// `salt_nonce`. The XOR across all 64 `sub_digests` equals `SyncDigestV1.bucket_digests[bucket_idx]`.
pub fn compute_sync_sub_digest(
    state: &OpsState,
    salt_nonce: u32,
    bucket_idx: u8,
) -> SyncSubDigestV1 {
    let mut sub_digests = [0u16; 64];
    let target_bucket = usize::from(bucket_idx);
    if target_bucket < 8 {
        let unsent = UnsentOps::of(state);
        for (op_hash, tx) in &state.committed.op_log {
            if unsent.covers(tx) {
                continue;
            }
            if bucket_index(op_hash) == target_bucket {
                sub_digests[sub_bucket_index(op_hash)] ^= bucket_contribution(salt_nonce, op_hash);
            }
        }
        for (&target, &preimage) in &state.committed.pq_burn_proofs {
            let burn_hash = pq_burn_op_hash(&state.config.channel_id, target, preimage);
            if bucket_index(&burn_hash) == target_bucket {
                sub_digests[sub_bucket_index(&burn_hash)] ^=
                    bucket_contribution(salt_nonce, &burn_hash);
            }
        }
    }
    SyncSubDigestV1 {
        flock_tag: FlockTag::derive(&state.config.channel_id),
        salt_nonce,
        bucket_idx,
        sub_digests,
    }
}

/// Compare a peer's [`SyncSubDigestV1`] (`0x27`) against `state` and return only unblocked
/// committed [`SignedOpsTxV1`]s in `(sub_digest.bucket_idx, differing_sub_bucket)` in [`OpHash`] order.
pub fn compute_sub_bucket_repair_ops(
    state: &OpsState,
    sub_digest: &SyncSubDigestV1,
) -> Vec<SignedOpsTxV1> {
    if sub_digest.bucket_idx > 7
        || sub_digest.flock_tag != FlockTag::derive(&state.config.channel_id)
    {
        return Vec::new();
    }
    let local = compute_sync_sub_digest(state, sub_digest.salt_nonce, sub_digest.bucket_idx);
    let mut diff_sub = [false; 64];
    let mut any_diff = false;
    for (i, slot) in diff_sub.iter_mut().enumerate() {
        if local.sub_digests[i] != sub_digest.sub_digests[i] {
            *slot = true;
            any_diff = true;
        }
    }
    if !any_diff {
        return Vec::new();
    }

    let target_bucket = usize::from(sub_digest.bucket_idx);
    let mut out = Vec::new();
    let unsent = UnsentOps::of(state);
    for (op_hash, tx) in &state.committed.op_log {
        if unsent.covers(tx) {
            continue;
        }
        if bucket_index(op_hash) == target_bucket && diff_sub[sub_bucket_index(op_hash)] {
            out.push(tx.clone());
        }
    }
    out
}

/// Compare a peer's [`SyncSubDigestV1`] (`0x27`) against `state` and return only committed `0x25`
/// [`PqBurnRevocationV1`] proofs in `(sub_digest.bucket_idx, differing_sub_bucket)`.
pub fn compute_sub_bucket_repair_pq_burns(
    state: &OpsState,
    sub_digest: &SyncSubDigestV1,
) -> Vec<PqBurnRevocationV1> {
    if state.committed.pq_burn_proofs.is_empty()
        || sub_digest.bucket_idx > 7
        || sub_digest.flock_tag != FlockTag::derive(&state.config.channel_id)
    {
        return Vec::new();
    }
    let local = compute_sync_sub_digest(state, sub_digest.salt_nonce, sub_digest.bucket_idx);
    let mut diff_sub = [false; 64];
    let mut any_diff = false;
    for (i, slot) in diff_sub.iter_mut().enumerate() {
        if local.sub_digests[i] != sub_digest.sub_digests[i] {
            *slot = true;
            any_diff = true;
        }
    }
    if !any_diff {
        return Vec::new();
    }

    let target_bucket = usize::from(sub_digest.bucket_idx);
    let mut out = Vec::new();
    for (&target, &preimage) in &state.committed.pq_burn_proofs {
        let burn_hash = pq_burn_op_hash(&state.config.channel_id, target, preimage);
        if bucket_index(&burn_hash) == target_bucket && diff_sub[sub_bucket_index(&burn_hash)] {
            out.push(PqBurnRevocationV1::new(
                &state.config.channel_id,
                target,
                preimage,
            ));
        }
    }
    out
}

/// Every Hub principal this node can identify for guest dispositions (`C2`, `C15`, `F4`, `D15`):
/// effective `hub_relays` (Desk anchors + live vouched Hubs), every peer endorsed with `is_hub`
/// in a stored lineage edge, and every Hub that already holds a `Guest` row in `roll_call`.
///
/// Retaining vouched Hubs after they lose lineage or are blocked lets a live coordinator `Keep`
/// or `Dismiss` their quarantined guest residue (`F4`) and prevents `compact_op_log` from
/// dropping live disposition ops (`inv_f05_guest_disposition`).
pub(crate) fn known_hub_relays(cfg: &OpsConfig, store: &CommittedOpsStore) -> BTreeSet<PeerId> {
    let mut hubs = cfg.hub_relays.clone();
    for edges in store.roster_vouches.values() {
        for (&peer, vouch) in edges {
            if vouch.is_hub {
                hubs.insert(peer);
            }
        }
    }
    for subj in store.roll_call.keys() {
        if let SubjectKey::Guest { hub, .. } = subj {
            hubs.insert(*hub);
        }
    }
    hubs
}

/// Resolve an 8-byte principal prefix uniquely against `set`.
pub(crate) fn resolve_prefix8(set: &BTreeSet<PeerId>, prefix: &[u8; 8]) -> Option<PeerId> {
    let mut found: Option<PeerId> = None;
    for &peer in set {
        if &peer.prefix8() == prefix {
            if found.is_some() {
                return None;
            }
            found = Some(peer);
        }
    }
    found
}

/// Resolve an 8-byte Hub prefix for guest dispositions (`SetGuestDisposition` /
/// `DismissQuarantined`), preferring `eff_hubs` before falling back to `known_hubs` so a
/// revoked voucher's retained edge can never shadow a live or anchored Hub.
pub(crate) fn resolve_known_hub(
    eff_hubs: &BTreeSet<PeerId>,
    known_hubs: &BTreeSet<PeerId>,
    prefix: &[u8; 8],
) -> Option<PeerId> {
    let live = resolve_prefix8(eff_hubs, prefix);
    live.or_else(|| resolve_prefix8(known_hubs, prefix))
}

/// Ops that wait on someone's standing (`C19`, `C20`, `F4`): on a peer who has lost every live
/// lineage without being blocked, on a non-effective vouched Hub whose quarantined guests a
/// coordinator marked (`Keep`/`Dismiss`), or on a signer who acted as coordinator or Hub and is
/// not one now.
///
/// These ops stay in `op_log` untouched and are left out of sync while their target or role is
/// not effective, because late-joining peers without that vouch cannot resolve or accept them
/// meanwhile (`P7`).
pub(crate) struct DormantOps {
    unrooted: BTreeSet<PeerId>,
    members: BTreeSet<PeerId>,
    eff_hub_relays: BTreeSet<PeerId>,
    known_hubs: BTreeSet<PeerId>,
    dormant_hubs: BTreeSet<PeerId>,
    sidelined: BTreeSet<PeerId>,
}

impl DormantOps {
    /// `config` is the effective roster config and `revoked` its revoked set (`D15`).
    pub(crate) fn new(
        config: &OpsConfig,
        store: &CommittedOpsStore,
        revoked: &BTreeSet<PeerId>,
        blocked: &BTreeSet<PeerId>,
    ) -> Self {
        let known_hubs = known_hub_relays(config, store);
        Self::with_known_hubs(config, &known_hubs, revoked, blocked)
    }

    pub(crate) fn with_known_hubs(
        config: &OpsConfig,
        known_hubs: &BTreeSet<PeerId>,
        revoked: &BTreeSet<PeerId>,
        blocked: &BTreeSet<PeerId>,
    ) -> Self {
        let unrooted: BTreeSet<PeerId> = revoked.difference(blocked).copied().collect();
        let dormant_hubs: BTreeSet<PeerId> =
            known_hubs.difference(&config.hub_relays).copied().collect();
        Self {
            members: config.members.union(&unrooted).copied().collect(),
            eff_hub_relays: config.hub_relays.clone(),
            known_hubs: known_hubs.clone(),
            dormant_hubs,
            sidelined: crate::engine::sidelined_peers(config, revoked),
            unrooted,
        }
    }

    /// True if `tx` was signed by an unrooted peer, marks an unrooted member's post or a
    /// non-effective Hub's guest row, or acts as coordinator or Hub for a signer who is not one
    /// now.
    pub(crate) fn covers(&self, tx: &SignedOpsTxV1) -> bool {
        if self.unrooted.contains(&tx.signer) {
            return true;
        }
        if tx.acts_as_coordinator() && self.sidelined.contains(&tx.signer) {
            return true;
        }
        if tx.acts_as_hub() && !self.eff_hub_relays.contains(&tx.signer) {
            return true;
        }
        tx.atoms.iter().any(|atom| match atom {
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
                let target = resolve_prefix8(&self.members, target_author_prefix);
                target.is_some_and(|peer| self.unrooted.contains(&peer))
            }
            OpsAtomWire::DismissQuarantined { hub_prefix, .. }
            | OpsAtomWire::SetGuestDisposition { hub_prefix, .. } => {
                let hub = resolve_known_hub(&self.eff_hub_relays, &self.known_hubs, hub_prefix);
                hub.is_some_and(|peer| self.dormant_hubs.contains(&peer))
            }
            OpsAtomWire::MemberCheckIn { .. }
            | OpsAtomWire::GuestCheckIn { .. }
            | OpsAtomWire::OpenPost { .. }
            | OpsAtomWire::PinBlob { .. }
            | OpsAtomWire::SetBulletin { .. }
            | OpsAtomWire::OpenPostV2 { .. }
            | OpsAtomWire::TeamCheckIn { .. } => false,
        })
    }
}

/// Committed ops this node does not offer to peers: those signed by a revoked peer, and dormant
/// ones (`P7`, `C19`).
struct UnsentOps<'a> {
    revoked: Cow<'a, BTreeSet<PeerId>>,
    dormant: DormantOps,
}

impl<'a> UnsentOps<'a> {
    fn of(state: &'a OpsState) -> Self {
        let (config, revoked) = state.lineage();
        let dormant = DormantOps::new(&config, &state.committed, &revoked, &state.blocked_latch);
        Self { revoked, dormant }
    }

    fn covers(&self, tx: &SignedOpsTxV1) -> bool {
        self.revoked.contains(&tx.signer) || self.dormant.covers(tx)
    }
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum SupportFactKey {
    MemberCheckIn(PeerId),
    GuestCheckIn(PeerId, u16),
    QuarantineDismiss(PeerId, u16, PeerId),
    GuestDispositionClear(PeerId, u16, PeerId),
    GuestDispositionDismiss(PeerId, u16, PeerId),
    BoardOpen(PeerId, u8),
    BoardAnswered(PeerId, u8, PeerId),
    BoardClosed(PeerId, u8, PeerId),
    BlobPin(BlobHash, PeerId),
    Bulletin(PeerId),
    BoardAssign(PeerId, u8, PeerId),
    TeamCheckIn(PeerId, u8),
}

fn collect_supporting_facts(
    store: &CommittedOpsStore,
    tx: &SignedOpsTxV1,
    config: &OpsConfig,
    known_hubs: &BTreeSet<PeerId>,
    out: &mut Vec<SupportFactKey>,
) {
    for atom in &tx.atoms {
        match atom {
            OpsAtomWire::MemberCheckIn {
                status,
                q_code,
                note,
            } => {
                if store
                    .roll_call
                    .get(&SubjectKey::Member(tx.signer))
                    .is_some_and(|rec| {
                        rec.has_checkin()
                            && rec.inc == tx.inc
                            && rec.seq == tx.seq
                            && rec.status == *status
                            && rec.q_code == *q_code
                            && rec.note == *note
                            && rec.epoch_day == tx.epoch_day
                    })
                {
                    out.push(SupportFactKey::MemberCheckIn(tx.signer));
                }
            }
            OpsAtomWire::GuestCheckIn {
                slot,
                status,
                handle,
                note,
            } => {
                if store
                    .roll_call
                    .get(&SubjectKey::Guest {
                        hub: tx.signer,
                        slot: *slot,
                    })
                    .is_some_and(|rec| {
                        rec.has_checkin()
                            && rec.inc == tx.inc
                            && rec.seq == tx.seq
                            && rec.status == *status
                            && rec.handle == *handle
                            && rec.note == *note
                            && rec.epoch_day == tx.epoch_day
                    })
                {
                    out.push(SupportFactKey::GuestCheckIn(tx.signer, *slot));
                }
            }
            OpsAtomWire::OpenPost {
                post_kind,
                slot,
                slot_inc,
                slot_seq,
                q_code,
                body,
            } => {
                if store
                    .board
                    .get(&BoardKey {
                        author: tx.signer,
                        slot: *slot,
                    })
                    .is_some_and(|rec| {
                        rec.slot_inc == *slot_inc
                            && rec.slot_seq == *slot_seq
                            && rec.post_kind == *post_kind
                            && rec.urgency == Urgency::Standard
                            && !rec.confirmed
                            && rec.q_code == *q_code
                            && rec.body == *body
                            && rec.place.is_empty()
                            && rec.contact.is_empty()
                            && rec.geo.is_none()
                            && rec.epoch_day == tx.epoch_day
                    })
                {
                    out.push(SupportFactKey::BoardOpen(tx.signer, *slot));
                }
            }
            OpsAtomWire::MarkAnswered {
                target_author_prefix,
                slot,
                slot_inc,
                slot_seq,
            } => {
                if let Some(author) = resolve_prefix8(&config.members, target_author_prefix)
                    && store
                        .board
                        .get(&BoardKey {
                            author,
                            slot: *slot,
                        })
                        .is_some_and(|rec| {
                            rec.responders.get(&tx.signer) == Some(&(*slot_inc, *slot_seq))
                        })
                {
                    out.push(SupportFactKey::BoardAnswered(author, *slot, tx.signer));
                }
            }
            OpsAtomWire::ClosePost {
                target_author_prefix,
                slot,
                slot_inc,
                slot_seq,
            } => {
                if let Some(author) = resolve_prefix8(&config.members, target_author_prefix)
                    && store
                        .board
                        .get(&BoardKey {
                            author,
                            slot: *slot,
                        })
                        .is_some_and(|rec| {
                            let version = (*slot_inc, *slot_seq);
                            if tx.signer == author {
                                rec.author_closed == Some(version)
                            } else {
                                rec.coord_closers.get(&tx.signer) == Some(&version)
                            }
                        })
                {
                    out.push(SupportFactKey::BoardClosed(author, *slot, tx.signer));
                }
            }
            OpsAtomWire::PinBlob {
                blob_hash,
                size,
                kind,
                filename,
            } => {
                if store.blob_pins.get(blob_hash).is_some_and(|rec| {
                    if let Some(ent) = rec.pinner_entries.get(&tx.signer) {
                        ent.inc == tx.inc
                            && ent.seq == tx.seq
                            && ent.size == *size
                            && ent.kind == *kind
                            && ent.filename == *filename
                    } else {
                        rec.pinners.contains(&tx.signer)
                    }
                }) {
                    out.push(SupportFactKey::BlobPin(*blob_hash, tx.signer));
                }
            }
            OpsAtomWire::DismissQuarantined { hub_prefix, slot } => {
                if let Some(hub) = resolve_known_hub(&config.hub_relays, known_hubs, hub_prefix)
                    && let Some(rec) = store.roll_call.get(&SubjectKey::Guest { hub, slot: *slot })
                    && rec.dismissed_by.contains(&tx.signer)
                {
                    out.push(SupportFactKey::QuarantineDismiss(hub, *slot, tx.signer));
                }
            }
            OpsAtomWire::SetBulletin { lamport, body } => {
                if store.bulletins.get(&tx.signer).is_some_and(|rec| {
                    rec.inc == tx.inc
                        && rec.seq == tx.seq
                        && rec.lamport == *lamport
                        && rec.body == *body
                        && rec.epoch_day == tx.epoch_day
                }) {
                    out.push(SupportFactKey::Bulletin(tx.signer));
                }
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
                if store
                    .board
                    .get(&BoardKey {
                        author: tx.signer,
                        slot: *slot,
                    })
                    .is_some_and(|rec| {
                        rec.slot_inc == *slot_inc
                            && rec.slot_seq == *slot_seq
                            && rec.post_kind == *post_kind
                            && rec.urgency == *urgency
                            // The flag is stored as signed (`C20`).
                            && rec.confirmed == *confirmed
                            && rec.q_code == *q_code
                            && rec.body == *body
                            && rec.place == *place
                            && rec.contact == *contact
                            && rec.geo == *geo
                            && rec.epoch_day == tx.epoch_day
                    })
                {
                    out.push(SupportFactKey::BoardOpen(tx.signer, *slot));
                }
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
                if let Some(author) = resolve_prefix8(&config.members, target_author_prefix)
                    && store
                        .board
                        .get(&BoardKey {
                            author,
                            slot: *slot,
                        })
                        .is_some_and(|rec| {
                            rec.assignments.get(&tx.signer).is_some_and(|a| {
                                a.slot_inc == *slot_inc
                                    && a.slot_seq == *slot_seq
                                    && a.inc == tx.inc
                                    && a.seq == tx.seq
                                    && a.lamport == *lamport
                                    && a.state == *state
                                    && a.confirmed == *confirmed
                                    && a.unit == *unit
                                    && a.epoch_day == tx.epoch_day
                            })
                        })
                {
                    out.push(SupportFactKey::BoardAssign(author, *slot, tx.signer));
                }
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
                if store
                    .teams
                    .get(&TeamKey {
                        hub: tx.signer,
                        slot: *slot,
                    })
                    .is_some_and(|rec| {
                        rec.inc == tx.inc
                            && rec.seq == tx.seq
                            && rec.status == *status
                            && rec.active_in_field == *active_in_field
                            && rec.headcount == *headcount
                            && rec.interval_mins == *interval_mins
                            && rec.geo == *geo
                            && rec.callsign == *callsign
                            && rec.sector == *sector
                            && rec.epoch_day == tx.epoch_day
                    })
                {
                    out.push(SupportFactKey::TeamCheckIn(tx.signer, *slot));
                }
            }
            OpsAtomWire::SetGuestDisposition {
                action,
                hub_prefix,
                slot,
                target_inc,
                target_seq,
            } => {
                if let Some(hub) = resolve_known_hub(&config.hub_relays, known_hubs, hub_prefix)
                    && let Some(rec) = store.roll_call.get(&SubjectKey::Guest { hub, slot: *slot })
                {
                    // C18: a mark waiting for a version this node has not seen is still the
                    // coordinator's winning register, so its op stays in the log and syncs.
                    let version = Some(&(*target_inc, *target_seq));
                    match action {
                        ClearQuarantineAction::Keep => {
                            if rec.ver_cleared_by.get(&tx.signer) == version {
                                out.push(SupportFactKey::GuestDispositionClear(
                                    hub, *slot, tx.signer,
                                ));
                            }
                        }
                        ClearQuarantineAction::Dismiss => {
                            if rec.ver_dismissed_by.get(&tx.signer) == version {
                                out.push(SupportFactKey::GuestDispositionDismiss(
                                    hub, *slot, tx.signer,
                                ));
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Deterministically compact `store.op_log` to the canonical minimal supporting transaction set
/// for the currently winning registers: keeps at most ONE highest-`(inc, seq, op_hash)` unblocked
/// transaction per live register/vouch/pin/clear/bulletin (`P5` + `P7`).
///
/// `config` and `revoked` are the effective roster (`D15`). Ops of `blocked` signers are purged.
/// Dormant ops are kept as they are (`C19`): they would otherwise be gone if the peer they wait
/// on is vouched for again, leaving rows no node could pass on.
pub fn compact_op_log(
    store: &mut CommittedOpsStore,
    blocked: &BTreeSet<PeerId>,
    revoked: &BTreeSet<PeerId>,
    config: &OpsConfig,
) {
    let known_hubs = known_hub_relays(config, store);
    let dormant = DormantOps::with_known_hubs(config, &known_hubs, revoked, blocked);
    let mut keep_set: BTreeSet<OpHash> = BTreeSet::new();
    let mut best_by_fact: BTreeMap<SupportFactKey, (u32, u64, OpHash)> = BTreeMap::new();
    let mut facts = Vec::new();
    for (&op_hash, tx) in &store.op_log {
        if blocked.contains(&tx.signer) {
            continue;
        }
        if dormant.covers(tx) {
            keep_set.insert(op_hash);
            continue;
        }
        if revoked.contains(&tx.signer) {
            continue;
        }
        facts.clear();
        collect_supporting_facts(store, tx, config, &known_hubs, &mut facts);
        let cand = (tx.inc, tx.seq, op_hash);
        for fk in facts.drain(..) {
            match best_by_fact.get_mut(&fk) {
                Some(cur) => {
                    if cand > *cur {
                        *cur = cand;
                    }
                }
                None => {
                    best_by_fact.insert(fk, cand);
                }
            }
        }
    }
    keep_set.extend(best_by_fact.into_values().map(|(_, _, h)| h));
    store.op_log.retain(|h, _| keep_set.contains(h));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codebook::QCode;
    use crate::engine::{OpsConfig, OpsState};
    use crate::types::{FlockTag, OpsAtom, WelfareStatus};
    use lantern_crypto::MaskKeypair;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn sync_digest_lo24_and_sub_bucket_boundary_guards() {
        let mut rng = ChaCha20Rng::from_seed([0x41; 32]);
        let ana_kp = MaskKeypair::generate(&mut rng);
        let ana = PeerId::from_bytes(*ana_kp.public_key().as_bytes());
        let cfg = OpsConfig::production(
            ana,
            [0x55; 16],
            BTreeSet::from([ana]),
            BTreeSet::new(),
            BTreeSet::new(),
        );
        let mut state = OpsState::new(cfg.clone(), 100);
        state.committed.local_seq = 0x0123_4567;

        let tx = state
            .build_local_tx(
                &ana_kp,
                100,
                &[OpsAtom::MemberCheckIn {
                    status: WelfareStatus::Safe,
                    q_code: QCode::NONE,
                    note: "pine-ridge".into(),
                }],
            )
            .unwrap();
        let tx_hash = tx.op_hash().unwrap();
        state.committed.op_log.insert(tx_hash, tx.clone());

        // Populate burns across multiple distinct top-level buckets (including bucket 7).
        let mut burn_in_7 = None;
        let mut burn_other = None;
        for i in 1u8..=200 {
            let target = PeerId::from_bytes([i; 32]);
            let preimage = [i.wrapping_mul(17); 32];
            let bh = pq_burn_op_hash(&cfg.channel_id, target, preimage);
            let bidx = bucket_index(&bh);
            if bidx == 7 && burn_in_7.is_none() {
                burn_in_7 = Some((target, preimage));
                state.committed.pq_burn_proofs.insert(target, preimage);
            } else if bidx != 7 && burn_other.is_none() {
                burn_other = Some((target, preimage, bidx));
                state.committed.pq_burn_proofs.insert(target, preimage);
            }
            if burn_in_7.is_some() && burn_other.is_some() {
                break;
            }
        }
        let (target7, preimage7) = burn_in_7.expect("must find burn in bucket 7");
        let (_target_other, _preimage_other, other_bidx) =
            burn_other.expect("must find burn outside bucket 7");

        let d = compute_sync_digest(&state, 0xDEAD_BEEF);
        assert_eq!(d.sender_seq_lo24, 0x0023_4567);

        // Out-of-range sub-digest bucket (>= 8) returns all-zero sub-digests.
        let oob = compute_sync_sub_digest(&state, 0xDEAD_BEEF, 8);
        assert_eq!(oob.sub_digests, [0u16; 64]);

        // Wrong flock_tag on digest/sub-digest must return empty repairs even when burns/ops exist.
        let mut empty_peer_digest = SyncDigestV1 {
            flock_tag: FlockTag::derive(&[0x99; 16]),
            salt_nonce: 0xDEAD_BEEF,
            sender_inc: 1,
            sender_seq_lo24: 0,
            bucket_digests: [0u16; 8],
        };
        assert!(compute_repair_pq_burns(&state, &empty_peer_digest).is_empty());
        empty_peer_digest.flock_tag = FlockTag::derive(&cfg.channel_id);
        assert_eq!(compute_repair_pq_burns(&state, &empty_peer_digest).len(), 2);

        // Sub-bucket repair at valid boundary bucket_idx == 7 returns ONLY bucket 7's burn,
        // while wrong flock_tag or bucket_idx >= 8 (8, 9) returns empty.
        let mut peer_sub7 = SyncSubDigestV1 {
            flock_tag: FlockTag::derive(&cfg.channel_id),
            salt_nonce: 0xDEAD_BEEF,
            bucket_idx: 7,
            sub_digests: [0u16; 64],
        };
        let burns7 = compute_sub_bucket_repair_pq_burns(&state, &peer_sub7);
        assert_eq!(burns7.len(), 1);
        assert_eq!(burns7[0].target, target7);
        assert_eq!(burns7[0].preimage, preimage7);
        assert_ne!(other_bidx, 7);

        peer_sub7.flock_tag = FlockTag::derive(&[0x99; 16]);
        assert!(compute_sub_bucket_repair_pq_burns(&state, &peer_sub7).is_empty());
        assert!(compute_sub_bucket_repair_ops(&state, &peer_sub7).is_empty());

        for bad_idx in [8u8, 9u8] {
            let bad_sub = SyncSubDigestV1 {
                flock_tag: FlockTag::derive(&cfg.channel_id),
                salt_nonce: 0xDEAD_BEEF,
                bucket_idx: bad_idx,
                sub_digests: [0u16; 64],
            };
            assert!(compute_sub_bucket_repair_pq_burns(&state, &bad_sub).is_empty());
            assert!(compute_sub_bucket_repair_ops(&state, &bad_sub).is_empty());
        }

        let tx_bidx = bucket_index(&tx_hash) as u8;
        let peer_sub_tx = SyncSubDigestV1 {
            flock_tag: FlockTag::derive(&cfg.channel_id),
            salt_nonce: 0xDEAD_BEEF,
            bucket_idx: tx_bidx,
            sub_digests: [0u16; 64],
        };
        assert_eq!(
            compute_sub_bucket_repair_ops(&state, &peer_sub_tx),
            vec![tx]
        );
    }
}
