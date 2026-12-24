//! `D15` lineage-bound roster: transitive `0x28 RosterVouchV1` trust derived purely from Desk
//! anchors plus a grow-only set of verified signed vouch edges (`D16`: persisted in
//! [`CommittedOpsStore::roster_vouches`](crate::CommittedOpsStore)).
//!
//! * **Anchors** are the locally configured `OpsConfig::{members, coordinators, hub_relays}`
//!   (`--init-fleet`, Desk-approved links, accepted invites, and — on migration — every peer an
//!   older build had already merged into `config`).
//! * **Effective roster** = anchors ∪ every peer reachable from them through edges whose
//!   voucher is itself an effective, unblocked coordinator (fixpoint).
//! * **Revoked** = `blocked_latch` ∪ every vouched peer that is no longer effective. It replaces
//!   `blocked_latch` as the filter for validation, projection, digests, and compaction, but it
//!   does not latch: a Desk re-link re-anchors the peer.
//!
//! Edges are retained even when their voucher stops counting, so the derived roster is a pure
//! function of `(anchors, edges, blocked_latch)` and therefore independent of the order in which
//! vouches, burns, and blocks arrive (`P1`).

use std::collections::{BTreeMap, BTreeSet};

use crate::engine::OpsConfig;
use crate::types::{FlockTag, PeerId};
use crate::wire::RosterVouchV1;

/// Default maximum stored vouch edges per voucher (`P5`, `OpsConfig::max_roster_vouches_per_voucher`).
/// Overflow keeps the `K` lowest `PeerId`s, a deterministic order-independent top-K; a voucher can
/// only crowd out its own edges.
pub const MAX_ROSTER_VOUCHES_PER_VOUCHER: u16 = 128;

/// Verified signed vouch edges: `voucher -> (vouched peer -> canonical signed vouch)`.
pub type RosterVouchEdges = BTreeMap<PeerId, BTreeMap<PeerId, RosterVouchV1>>;

/// Maximum stored self-signed PQ burn commitments per peer (`C16`, `P5`). An honest peer only ever
/// signs one; more than one means its key is being misused. At the cap, held commitments stay, so
/// a thief cannot evict one this node already accepted.
pub const MAX_SELF_BURN_COMMITS_PER_PEER: usize = 4;

/// Self-signed PQ burn commitments (`C16`): `(peer, commitment) -> the vouch `peer` signed for
/// itself`. The signed vouch is kept so it can be relayed byte-for-byte.
pub type SelfBurnCommits = BTreeMap<(PeerId, [u8; 32]), RosterVouchV1>;

/// Commitments in `held` that `peer` signed for itself, in byte order.
pub(crate) fn self_burn_commits_of<'a>(
    held: &'a SelfBurnCommits,
    peer: &PeerId,
) -> impl Iterator<Item = &'a [u8; 32]> {
    held.range((*peer, [0u8; 32])..=(*peer, [0xFFu8; 32]))
        .map(|((_, commit), _)| commit)
}

/// Roster derived from anchors + vouch edges + `blocked_latch` (`D15`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveRoster {
    pub members: BTreeSet<PeerId>,
    pub coordinators: BTreeSet<PeerId>,
    pub hub_relays: BTreeSet<PeerId>,
    /// `blocked_latch` ∪ vouched peers that lost every live lineage to an anchor.
    pub revoked: BTreeSet<PeerId>,
}

impl EffectiveRoster {
    /// Known (`members ∪ hub_relays`) and not revoked: may sign or carry ops.
    pub fn is_live_principal(&self, peer: &PeerId) -> bool {
        (self.members.contains(peer) || self.hub_relays.contains(peer))
            && !self.revoked.contains(peer)
    }

    /// Effective coordinator that is not revoked: may vouch, post bulletins, close posts.
    pub fn is_live_coordinator(&self, peer: &PeerId) -> bool {
        self.coordinators.contains(peer) && !self.revoked.contains(peer)
    }

    /// `base` with its roster sets replaced by the effective ones.
    pub fn apply_to(&self, base: &OpsConfig) -> OpsConfig {
        let mut cfg = base.clone();
        cfg.members = self.members.clone();
        cfg.coordinators = self.coordinators.clone();
        cfg.hub_relays = self.hub_relays.clone();
        cfg
    }
}

/// Compute the `D15` effective roster.
pub fn compute_effective_roster(
    config: &OpsConfig,
    edges: &RosterVouchEdges,
    blocked: &BTreeSet<PeerId>,
) -> EffectiveRoster {
    let mut members = config.members.clone();
    let mut coordinators = config.coordinators.clone();
    let mut hub_relays = config.hub_relays.clone();
    // Fixpoint: each pass can only add; bounded by the number of distinct edge targets.
    loop {
        let mut changed = false;
        for (voucher, out) in edges {
            if blocked.contains(voucher) || !coordinators.contains(voucher) {
                continue;
            }
            for (peer, vouch) in out {
                if blocked.contains(peer) {
                    continue;
                }
                changed |= members.insert(*peer);
                if vouch.is_coord {
                    changed |= coordinators.insert(*peer);
                }
                if vouch.is_hub {
                    changed |= hub_relays.insert(*peer);
                }
            }
        }
        if !changed {
            break;
        }
    }
    let mut revoked = blocked.clone();
    for (voucher, out) in edges {
        for peer in std::iter::once(voucher).chain(out.keys()) {
            let known =
                members.contains(peer) || hub_relays.contains(peer) || coordinators.contains(peer);
            if !known {
                revoked.insert(*peer);
            }
        }
    }
    EffectiveRoster {
        members,
        coordinators,
        hub_relays,
        revoked,
    }
}

/// Why an inbound vouch was not stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VouchRejection {
    /// `flock_tag` does not match this channel.
    WrongChannel,
    /// Signature does not verify against any live effective coordinator.
    UnverifiedVoucher,
}

/// Verify `vouch` against the current effective roster and return its authenticated voucher.
pub(crate) fn verify_roster_vouch(
    config: &OpsConfig,
    edges: &RosterVouchEdges,
    blocked: &BTreeSet<PeerId>,
    vouch: &RosterVouchV1,
) -> Result<PeerId, VouchRejection> {
    if vouch.flock_tag != FlockTag::derive(&config.channel_id) {
        return Err(VouchRejection::WrongChannel);
    }
    // `C14`: a vouch for a blocked peer is stored like any other, so the edge set does not depend
    // on whether the block or the vouch arrived first. The peer stays revoked either way.
    let eff = compute_effective_roster(config, edges, blocked);
    let live_coords: BTreeSet<PeerId> = eff
        .coordinators
        .iter()
        .filter(|c| !eff.revoked.contains(c))
        .copied()
        .collect();
    vouch
        .verify_against_coordinators(&config.channel_id, &live_coords, &eff.revoked)
        .map_err(|_| VouchRejection::UnverifiedVoucher)
}

/// Join a vouch already verified as signed by `voucher` into the edge map (`None` if the join is
/// a no-op). Join on a duplicate `(voucher, peer)` keeps the greater canonical encoding, so it is
/// commutative and idempotent.
pub(crate) fn join_roster_vouch(
    config: &OpsConfig,
    edges: &RosterVouchEdges,
    voucher: PeerId,
    vouch: &RosterVouchV1,
) -> Option<RosterVouchEdges> {
    let existing = edges.get(&voucher).and_then(|m| m.get(&vouch.peer_pk));
    if let Some(prev) = existing
        && prev.encode() >= vouch.encode()
    {
        return None;
    }
    let mut next = edges.clone();
    let out = next.entry(voucher).or_default();
    out.insert(vouch.peer_pk, vouch.clone());
    let cap = usize::from(config.max_roster_vouches_per_voucher);
    while out.len() > cap {
        out.pop_last();
    }
    (next != *edges).then_some(next)
}

/// Join the PQ burn commitment of a vouch already verified as signed by `voucher` (`C16`).
/// `None` if nothing changes, in particular whenever `voucher` speaks for another peer: a
/// commitment relayed by anyone but its owner is never accepted.
pub(crate) fn join_self_burn_commit(
    held: &SelfBurnCommits,
    voucher: PeerId,
    vouch: &RosterVouchV1,
) -> Option<SelfBurnCommits> {
    let commit = vouch.pq_burn_commit?;
    if voucher != vouch.peer_pk {
        return None;
    }
    let refused = match held.get(&(voucher, commit)) {
        // Re-signed for a new channel: replace the copy other peers can no longer verify.
        Some(prev) => prev.flock_tag == vouch.flock_tag,
        None => self_burn_commits_of(held, &voucher).count() >= MAX_SELF_BURN_COMMITS_PER_PEER,
    };
    if refused {
        return None;
    }
    let mut next = held.clone();
    next.insert((voucher, commit), vouch.clone());
    Some(next)
}
