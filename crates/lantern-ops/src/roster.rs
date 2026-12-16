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
    /// Vouched peer is in `blocked_latch`.
    BlockedPeer,
}

/// Verify `vouch` against the current effective roster and return the edge map with it joined
/// in (`None` if the join is a no-op). Join on a duplicate `(voucher, peer)` keeps the greater
/// canonical encoding, so it is commutative and idempotent.
pub(crate) fn join_roster_vouch(
    config: &OpsConfig,
    edges: &RosterVouchEdges,
    blocked: &BTreeSet<PeerId>,
    vouch: &RosterVouchV1,
) -> Result<Option<RosterVouchEdges>, VouchRejection> {
    if vouch.flock_tag != FlockTag::derive(&config.channel_id) {
        return Err(VouchRejection::WrongChannel);
    }
    if blocked.contains(&vouch.peer_pk) {
        return Err(VouchRejection::BlockedPeer);
    }
    let eff = compute_effective_roster(config, edges, blocked);
    let live_coords: BTreeSet<PeerId> = eff
        .coordinators
        .iter()
        .filter(|c| !eff.revoked.contains(c))
        .copied()
        .collect();
    let voucher = vouch
        .verify_against_coordinators(&config.channel_id, &live_coords, &eff.revoked)
        .map_err(|_| VouchRejection::UnverifiedVoucher)?;

    let existing = edges.get(&voucher).and_then(|m| m.get(&vouch.peer_pk));
    if let Some(prev) = existing
        && prev.encode() >= vouch.encode()
    {
        return Ok(None);
    }
    let mut next = edges.clone();
    let out = next.entry(voucher).or_default();
    out.insert(vouch.peer_pk, vouch.clone());
    let cap = usize::from(config.max_roster_vouches_per_voucher);
    while out.len() > cap {
        out.pop_last();
    }
    if next == *edges {
        return Ok(None);
    }
    Ok(Some(next))
}
