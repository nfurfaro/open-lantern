//! 8-bucket salted BLAKE3 anti-entropy sync digests (`P7`) and minimal supporting
//! `op_log` compaction (`P5`).

use std::collections::{BTreeMap, BTreeSet};

use lantern_crypto::derive_key;

use crate::engine::{CommittedOpsStore, OpsConfig, OpsState};
use crate::types::{
    BlobHash, BoardKey, ClearQuarantineAction, DOMAIN_V2_OPS_SYNC_BUCKET, FlockTag, OpHash, PeerId,
    SubjectKey, TeamKey,
};
use crate::wire::{OpsAtomWire, PqBurnRevocationV1, SignedOpsTxV1, SyncDigestV1};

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
    for (op_hash, tx) in &state.committed.op_log {
        if state.blocked_latch.contains(&tx.signer) {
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
    for (op_hash, tx) in &state.committed.op_log {
        if state.blocked_latch.contains(&tx.signer) {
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

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum SupportFactKey {
    MemberCheckIn(PeerId),
    GuestCheckIn(PeerId, u16),
    QuarantineClear(PeerId, u16, PeerId),
    QuarantineDismiss(PeerId, u16, PeerId),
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
    out: &mut Vec<SupportFactKey>,
) {
    for atom in &tx.atoms {
        match atom {
            OpsAtomWire::MemberCheckIn { .. } => {
                if store
                    .roll_call
                    .get(&SubjectKey::Member(tx.signer))
                    .is_some_and(|rec| rec.has_checkin() && rec.inc == tx.inc && rec.seq == tx.seq)
                {
                    out.push(SupportFactKey::MemberCheckIn(tx.signer));
                }
            }
            OpsAtomWire::GuestCheckIn { slot, .. } => {
                if store
                    .roll_call
                    .get(&SubjectKey::Guest {
                        hub: tx.signer,
                        slot: *slot,
                    })
                    .is_some_and(|rec| rec.has_checkin() && rec.inc == tx.inc && rec.seq == tx.seq)
                {
                    out.push(SupportFactKey::GuestCheckIn(tx.signer, *slot));
                }
            }
            OpsAtomWire::OpenPost {
                slot,
                slot_inc,
                slot_seq,
                ..
            } => {
                if store
                    .board
                    .get(&BoardKey {
                        author: tx.signer,
                        slot: *slot,
                    })
                    .is_some_and(|rec| {
                        rec.has_open_body && rec.slot_inc == *slot_inc && rec.slot_seq == *slot_seq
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
                            rec.slot_inc == *slot_inc
                                && rec.slot_seq == *slot_seq
                                && rec.responders.contains(&tx.signer)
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
                            rec.slot_inc == *slot_inc
                                && rec.slot_seq == *slot_seq
                                && ((tx.signer == author && rec.author_closed)
                                    || rec.coord_closers.contains(&tx.signer))
                        })
                {
                    out.push(SupportFactKey::BoardClosed(author, *slot, tx.signer));
                }
            }
            OpsAtomWire::PinBlob { blob_hash, .. } => {
                if store.blob_pins.get(blob_hash).is_some_and(|rec| {
                    if let Some(ent) = rec.pinner_entries.get(&tx.signer) {
                        ent.inc == tx.inc && ent.seq == tx.seq
                    } else {
                        rec.pinners.contains(&tx.signer)
                    }
                }) {
                    out.push(SupportFactKey::BlobPin(*blob_hash, tx.signer));
                }
            }
            OpsAtomWire::ClearQuarantine {
                action,
                hub_prefix,
                slot,
            } => {
                if let Some(hub) = resolve_prefix8(&config.hub_relays, hub_prefix)
                    && let Some(rec) = store.roll_call.get(&SubjectKey::Guest { hub, slot: *slot })
                {
                    if rec.cleared_by.contains(&tx.signer) || rec.cleared_quarantine {
                        out.push(SupportFactKey::QuarantineClear(hub, *slot, tx.signer));
                    }
                    if *action == ClearQuarantineAction::Dismiss
                        && (rec.dismissed_by.contains(&tx.signer) || rec.dismissed)
                    {
                        out.push(SupportFactKey::QuarantineDismiss(hub, *slot, tx.signer));
                    }
                }
            }
            OpsAtomWire::SetBulletin { .. } => {
                if store
                    .bulletins
                    .get(&tx.signer)
                    .is_some_and(|rec| rec.inc == tx.inc && rec.seq == tx.seq)
                {
                    out.push(SupportFactKey::Bulletin(tx.signer));
                }
            }
            OpsAtomWire::OpenPostV2 {
                slot,
                slot_inc,
                slot_seq,
                ..
            } => {
                if store
                    .board
                    .get(&BoardKey {
                        author: tx.signer,
                        slot: *slot,
                    })
                    .is_some_and(|rec| {
                        rec.has_open_body && rec.slot_inc == *slot_inc && rec.slot_seq == *slot_seq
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
                ..
            } => {
                if let Some(author) = resolve_prefix8(&config.members, target_author_prefix)
                    && store
                        .board
                        .get(&BoardKey {
                            author,
                            slot: *slot,
                        })
                        .is_some_and(|rec| {
                            rec.slot_inc == *slot_inc
                                && rec.slot_seq == *slot_seq
                                && rec
                                    .assignments
                                    .get(&tx.signer)
                                    .is_some_and(|a| a.inc == tx.inc && a.seq == tx.seq)
                        })
                {
                    out.push(SupportFactKey::BoardAssign(author, *slot, tx.signer));
                }
            }
            OpsAtomWire::TeamCheckIn { slot, .. } => {
                if store
                    .teams
                    .get(&TeamKey {
                        hub: tx.signer,
                        slot: *slot,
                    })
                    .is_some_and(|rec| rec.inc == tx.inc && rec.seq == tx.seq)
                {
                    out.push(SupportFactKey::TeamCheckIn(tx.signer, *slot));
                }
            }
        }
    }
}

/// Deterministically compact `store.op_log` to the canonical minimal supporting transaction set
/// for the currently winning registers: keeps at most ONE highest-`(inc, seq, op_hash)` unblocked
/// transaction per live register/vouch/pin/clear/bulletin (`P5` + `P7`).
pub fn compact_op_log(
    store: &mut CommittedOpsStore,
    blocked_latch: &BTreeSet<PeerId>,
    config: &OpsConfig,
) {
    let mut best_by_fact: BTreeMap<SupportFactKey, (u32, u64, OpHash)> = BTreeMap::new();
    let mut facts = Vec::new();
    for (&op_hash, tx) in &store.op_log {
        if blocked_latch.contains(&tx.signer) {
            continue;
        }
        facts.clear();
        collect_supporting_facts(store, tx, config, &mut facts);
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
    let keep_set: BTreeSet<OpHash> = best_by_fact.into_values().map(|(_, _, h)| h).collect();
    store.op_log.retain(|h, _| keep_set.contains(h));
}
