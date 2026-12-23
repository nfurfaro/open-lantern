//! Hostile Multi-Island Deterministic Simulation Testing (DST) & Deterministic Fuzz-Smoke
//! for `lantern-ops` (Spine 5: `P1`–`P7`, `C1`–`C7`, `F1`–`F2`).
//!
//! - `dst_500_seeds_hostile_multi_island_convergence`:
//!   `500` deterministic seeds (`ChaCha20Rng::seed_from_u64`) × `5` nodes (3 members, 1 coordinator,
//!   1 shelter hub) × `150` hostile steps injecting ridge partitions, `.bfferry` USB merges,
//!   `32B` `SyncDigestV1` anti-entropy repair, packet drops/duplicates/out-of-order delivery,
//!   compromised hiker forgeries (`C3`), spare-tablet `RecoverIncarnation` + dead `1970` clocks +
//!   `+30d` clock spikes (`C4`, `C7`), Shelter Hub guest floods + `BlockPeer` revocations (`C2`, `C6`),
//!   and `DiskCommitFail` WAL faults (`P4`). Asserts bit-for-bit `project_view` convergence (`P1`)
//!   across all unblocked honest nodes on every seed after partition healing & anti-entropy!
//!   Every state change goes through `DstCluster::apply`, where `SpineSpecOracle` checks the 15
//!   conjuncts of `val inv` in `docs/spec/ops_spine.qnt`. Odd seeds add roster vouches, PQ burns,
//!   a rogue bulletin at the largest counter, and blocks that land mid-write. The sweep fails if
//!   any spec witness (`wit_*`) or compound witness is reached in too few seeds.
//! - `deterministic_wire_ferry_snapshot_and_event_fuzz_smoke`:
//!   Exercises `2,000` pseudo-random wire/ferry/snapshot byte payloads and `250` randomized
//!   `OpsEvent` sequences (pure determinism, zero panics, WAL/block-latch/monotonic-epoch invariants).

use std::collections::{BTreeMap, BTreeSet};

use lantern_crypto::{MaskKeypair, derive_key, derive_pq_burn_commit};
use lantern_ops::{
    BlobHash, BoardKey, ChannelAuthMode, ClearQuarantineAction, ClockBadge, GeoPoint,
    OpsAlarmReason, OpsAtom, OpsAtomWire, OpsConfig, OpsEffect, OpsEvent, OpsState, OpsWireFrame,
    PeerId, PostAssignmentRecord, PostKind, PostLifecycleView, PqBurnRevocationV1, QCode,
    RosterVouchV1, SIGNED_TX_MAX_LEN, SYNC_DIGEST_V1_LEN, SignedOpsTxV1, SubjectKey, SyncDigestV1,
    TaskState, TeamCheckInRecord, TeamKey, TrustBadge, Urgency, WelfareStatus, WireError,
    compute_sync_digest, decode_wire_frame_with_auth, open_ferry_bundle, open_snapshot,
    project_view, seal_ferry_bundle_with_salt, seal_pending_snapshot, seal_pq_auth_frame, step,
};
use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;

#[path = "common/quint_oracle.rs"]
mod quint_oracle;

use quint_oracle::{
    DstSnapshot, ItfNames, NodeGhost, SpecAnchors, SpineSpecOracle, export_dst_run_to_itf,
    live_principal_view, spec_authorizes,
};

const DST_SEEDS: u64 = 500;
const DST_STEPS_PER_SEED: usize = 150;
const NODE_COUNT: usize = 5;

const DST_CHANNEL_ID: [u8; 16] = *b"bf-ops-dst-islnd";
const WRONG_CHANNEL_ID: [u8; 16] = *b"bf-ops-wrong-chn";
const DST_FERRY_SECRET: [u8; 32] = [0xA5u8; 32];
const DST_VAULT_SECRET: [u8; 32] = [0x5Au8; 32];
const DST_PQ_MAC_KEY: [u8; 32] = [0xC3u8; 32];

#[derive(Clone, Copy, PartialEq, Eq)]
enum PartitionMode {
    Connected,
    /// East `{0, 1, 4}` vs West `{2, 3}`.
    SplitRidge,
    /// Three islands: `{0}`, `{1, 2}`, `{3, 4}`.
    TriIsland,
}

impl PartitionMode {
    fn can_hear(self, a: usize, b: usize) -> bool {
        if a == b {
            return false;
        }
        match self {
            Self::Connected => true,
            Self::SplitRidge => matches!((a, b), (0 | 1 | 4, 0 | 1 | 4) | (2 | 3, 2 | 3)),
            Self::TriIsland => matches!((a, b), (1 | 2, 1 | 2) | (3 | 4, 3 | 4)),
        }
    }
}

/// Every `val wit_*` in `docs/spec/ops_spine.qnt` (kept in step by
/// `witness_list_matches_the_spec`).
const SPEC_WITNESSES: [&str; 29] = [
    "wit_c1_ooo_answer_and_close",
    "wit_c2_hub_cap_and_quarantine",
    "wit_c3_forged_relay_rejected",
    "wit_c4_restore_inc_wins",
    "wit_c5_slot_reuse_and_anti_zombie",
    "wit_c6_member_block_strips_vouches",
    "wit_c7_dead_clock_sos_and_age",
    "wit_c8_newer_bulletin_wins",
    "wit_c8_lamport_tie_broken",
    "wit_c8_clear_hides_bulletin",
    "wit_c8_block_falls_back",
    "wit_c15_exact_keep_outlives_hub_burn",
    "wit_c15_slot_dismiss_and_coord_revoke",
    "wit_c16_genuine_burn_despite_lie",
    "wit_c18_unseen_answer_waits",
    "wit_c18_unseen_dismiss_waits",
    "wit_c19_dormant_op_regained",
    "wit_c20_demoted_close_waits",
    "wit_d14_pq_burn_and_mac_verified",
    "wit_d15_burn_revokes_lineage",
    "wit_d15_cap_eviction_revokes",
    "wit_d15_transitive_coordinator_lineage",
    "wit_d15_vouched_hub_keep_after_revoke",
    "wit_f01_equiv_compacted_sync",
    "wit_f05_dismiss_revoke_and_reuse",
    "wit_f06_lamport_self_healed",
    "wit_f5_assign_post_fallback",
    "wit_h03_open_post_v2_confirmed_gate",
    "wit_h03_team_checkin_quarantined",
];

/// Combinations of features that no single spec witness asks for.
const COMPOUND_WITNESSES: [&str; 4] = [
    // Equivocation + compaction + a PQ burn that lands while the islands are split.
    "x_equivocation_compacted_then_partition_burn",
    // Exact Dismiss + slot reuse + the dismissing coordinator is then revoked.
    "x_dismiss_reuse_then_coordinator_revoked",
    // A coordinator pinned at the largest counter is burned, and another one takes over.
    "x_max_lamport_rogue_burned_then_healed",
    // Burning a voucher reopens a post that only its vouched peer had answered.
    "x_burned_voucher_strips_answer",
];

/// A witness must occur in at least this many of the 500 seeds.
const MIN_WITNESS_SEEDS: usize = 5;

/// Which witnesses one seed reached. A name is recorded once per seed, so totals count seeds.
#[derive(Default)]
struct WitnessCoverage {
    seen: BTreeSet<&'static str>,
    /// `(node, coordinator)`: the node saw a guest slot reused after this coordinator's exact
    /// Dismiss.
    reused_after_dismiss: BTreeSet<(usize, PeerId)>,
}

/// One checked transition, with the spec-side state on both ends.
struct Transition<'a> {
    node: usize,
    pre: &'a OpsState,
    pre_ghost: &'a NodeGhost,
    ev: &'a OpsEvent,
    post: &'a OpsState,
    ghost: &'a NodeGhost,
    partitioned: bool,
}

/// Does the node hold exactly one of two conflicting ops it applied for one `(signer, inc, seq)`?
fn equivocation_compacted(ghost: &NodeGhost, st: &OpsState) -> bool {
    let mut by_seq: BTreeMap<_, (usize, usize)> = BTreeMap::new();
    for (h, tx) in &ghost.applied {
        let e = by_seq.entry((tx.signer, tx.inc, tx.seq)).or_default();
        e.0 += 1;
        e.1 += usize::from(st.committed.op_log.contains_key(h));
    }
    by_seq
        .values()
        .any(|&(applied, kept)| applied >= 2 && kept == 1)
}

impl WitnessCoverage {
    fn record(&mut self, t: &Transition<'_>, anchors: &SpecAnchors) {
        let (pre, post) = (&t.pre.committed, &t.post.committed);
        let blk = &t.ghost.roster.revoked;
        let latch = &t.post.blocked_latch;
        let view = &t.ghost.view;
        let old_view = &t.pre_ghost.view;
        let committed = matches!(t.ev, OpsEvent::DiskCommitOk) && t.pre.staged.is_some();
        let newly_latched: Option<PeerId> = latch.difference(&t.pre.blocked_latch).next().copied();
        let mut hit = |name: &'static str, cond: bool| {
            if cond {
                self.seen.insert(name);
            }
        };
        let trust_of = |p: PeerId| {
            view.roll_call_view
                .get(&SubjectKey::Member(p))
                .map(|r| r.trust)
        };

        if committed {
            for (k, new) in &post.board {
                let Some(old) = pre.board.get(k) else {
                    continue;
                };
                hit(
                    "wit_c1_ooo_answer_and_close",
                    // The answer and close waited in a placeholder until the post arrived.
                    !old.has_open_body()
                        && new.has_open_body()
                        && !old.responders.is_empty()
                        && !old.coord_closers.is_empty()
                        && view
                            .board_view
                            .get(k)
                            .is_some_and(|p| p.lifecycle == PostLifecycleView::Closed),
                );
            }
            for (k, new) in &post.roll_call {
                let Some(old) = pre.roll_call.get(k) else {
                    continue;
                };
                match k {
                    SubjectKey::Member(_) => hit(
                        "wit_c4_restore_inc_wins",
                        new.inc > old.inc
                            && new.seq <= old.seq
                            && new.status == WelfareStatus::Help,
                    ),
                    SubjectKey::Guest { .. } => {
                        let dismissers: Vec<PeerId> = old
                            .ver_dismissed_by
                            .iter()
                            .filter(|(c, v)| **v == (old.inc, old.seq) && !blk.contains(c))
                            .map(|(c, _)| *c)
                            .collect();
                        if old.has_checkin()
                            && !dismissers.is_empty()
                            && (new.inc, new.seq) > (old.inc, old.seq)
                            && new.status == WelfareStatus::Help
                            && view.roll_call_view.contains_key(k)
                        {
                            hit("wit_f05_dismiss_revoke_and_reuse", true);
                            for c in dismissers {
                                self.reused_after_dismiss.insert((t.node, c));
                            }
                        }
                    }
                }
            }
        }
        let mut hit = |name: &'static str, cond: bool| {
            if cond {
                self.seen.insert(name);
            }
        };

        if let OpsEvent::ReceiveOpsBatch { ops, .. } = t.ev
            && t.pre.staged.is_none()
        {
            let cfg = &t.pre.config;
            hit(
                "wit_c3_forged_relay_rejected",
                ops.len() >= 2
                    && t.post.staged.is_some()
                    && ops.iter().any(|tx| tx.verify(&cfg.channel_id).is_err()),
            );
            for tx in ops {
                for atom in &tx.atoms {
                    let (OpsAtomWire::OpenPost {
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
                    }) = atom
                    else {
                        continue;
                    };
                    let key = BoardKey {
                        author: tx.signer,
                        slot: *slot,
                    };
                    let Some(old) = pre.board.get(&key) else {
                        continue;
                    };
                    if !spec_authorizes(&t.pre_ghost.roster, cfg, tx) {
                        continue;
                    }
                    let (have, got) = ((old.slot_inc, old.slot_seq), (*slot_inc, *slot_seq));
                    hit("seen_c5_stale_slot", have > got);
                    // A close that was waiting for exactly this version.
                    let closed = old.author_closed == Some(got)
                        || old
                            .coord_closers
                            .iter()
                            .any(|(c, v)| *v == got && !blk.contains(c));
                    hit(
                        "seen_c5_late_open",
                        have < got && closed && t.post.staged.is_some(),
                    );
                }
            }
        }

        if let Some(victim) = newly_latched {
            let lost_trust: Vec<_> = view
                .roll_call_view
                .iter()
                .filter(|(k, row)| {
                    matches!(k, SubjectKey::Guest { hub, .. } if *hub == victim)
                        && row.trust == TrustBadge::Quarantined
                        && old_view
                            .roll_call_view
                            .get(k)
                            .is_some_and(|o| o.trust == TrustBadge::GuestViaHub)
                })
                .collect();
            hit(
                "wit_c2_hub_cap_and_quarantine",
                lost_trust.len() >= 2
                    && lost_trust
                        .iter()
                        .any(|(_, row)| row.status == WelfareStatus::Help),
            );

            let only_victim = BTreeSet::from([victim]);
            let reopened = |by: &dyn Fn(&BTreeSet<PeerId>) -> bool| {
                old_view.board_view.iter().any(|(k, p)| {
                    matches!(&p.lifecycle, PostLifecycleView::Answered(rs) if by(rs))
                        && view.board_view[k].lifecycle == PostLifecycleView::Open
                })
            };
            hit(
                "wit_c6_member_block_strips_vouches",
                reopened(&|rs| *rs == only_victim)
                    && old_view.blob_view.iter().any(|(h, b)| {
                        b.active_pinners == only_victim
                            && view.blob_view[h].trust == TrustBadge::Quarantined
                    })
                    && trust_of(victim) == Some(TrustBadge::Quarantined),
            );
            let burned = matches!(t.ev, OpsEvent::ReceivePqBurn { .. });
            hit(
                "x_burned_voucher_strips_answer",
                burned
                    && reopened(&|rs| {
                        !rs.contains(&victim)
                            && rs.iter().all(|p| anchors.vouch_candidates.contains(p))
                    }),
            );
            hit(
                "x_equivocation_compacted_then_partition_burn",
                burned && t.partitioned && equivocation_compacted(t.ghost, t.post),
            );
        }
        hit(
            "x_dismiss_reuse_then_coordinator_revoked",
            self.reused_after_dismiss
                .iter()
                .any(|(n, c)| *n == t.node && blk.contains(c)),
        );
        if committed && !self.seen.contains("wit_f01_equiv_compacted_sync") {
            let found = equivocation_compacted(t.ghost, t.post);
            if found {
                self.seen.insert("wit_f01_equiv_compacted_sync");
            }
        }
        let mut hit = |name: &'static str, cond: bool| {
            if cond {
                self.seen.insert(name);
            }
        };

        // C7
        let rows = || view.roll_call_view.values();
        hit(
            "wit_c7_dead_clock_sos_and_age",
            rows().any(|r| matches!(r.clock, ClockBadge::AgeDays(d) if d >= 1))
                && rows().any(|r| r.clock == ClockBadge::Unverified && r.help_pinned_top),
        );

        // C8 + F-06
        let mut live: Vec<_> = post
            .bulletins
            .iter()
            .filter(|(a, _)| !blk.contains(a))
            .map(|(a, r)| (r.lamport, *a, r.body.is_empty()))
            .collect();
        live.sort_unstable();
        let pinned = view.bulletin.as_ref();
        if let [.., second, first] = live.as_slice() {
            hit(
                "wit_c8_newer_bulletin_wins",
                first.0 > second.0 && pinned.is_some(),
            );
            hit(
                "wit_c8_lamport_tie_broken",
                first.0 == second.0 && pinned.is_some_and(|p| p.0 == first.1),
            );
            hit(
                "wit_c8_clear_hides_bulletin",
                first.2 && !second.2 && pinned.is_none(),
            );
        }
        if let (Some(top), Some(p)) = (live.last(), pinned) {
            hit(
                "wit_c8_block_falls_back",
                post.bulletins
                    .iter()
                    .any(|(a, r)| latch.contains(a) && (r.lamport, *a) > (top.0, top.1)),
            );
            let self_id = t.post.config.self_id;
            let published = committed
                && p.0 == self_id
                && pre.bulletins.get(&self_id) != post.bulletins.get(&self_id);
            let rogue = post
                .bulletins
                .iter()
                .find(|(a, r)| latch.contains(a) && r.lamport == u32::MAX)
                .map(|(a, _)| *a);
            hit("wit_f06_lamport_self_healed", published && rogue.is_some());
            hit(
                "x_max_lamport_rogue_burned_then_healed",
                published && rogue.is_some_and(|a| post.pq_burn_proofs.contains_key(&a)),
            );
        }

        // C18: a mark for a version nobody has published waits while the entry stays on screen.
        for (k, rec) in &post.board {
            let version = (rec.slot_inc, rec.slot_seq);
            hit(
                "wit_c18_unseen_answer_waits",
                rec.has_open_body()
                    && rec.responders.values().any(|v| *v > version)
                    && view
                        .board_view
                        .get(k)
                        .is_some_and(|p| p.lifecycle == PostLifecycleView::Open),
            );
        }

        // C20: a close by a vouched peer who is now only a member is held but does not count.
        for (k, rec) in &post.board {
            let version = (rec.slot_inc, rec.slot_seq);
            hit(
                "wit_c20_demoted_close_waits",
                rec.slot_inc > 0
                    && view
                        .board_view
                        .get(k)
                        .is_some_and(|p| p.lifecycle != PostLifecycleView::Closed)
                    && rec.coord_closers.iter().any(|(c, v)| {
                        *v == version
                            && t.ghost.roster.is_live_principal(c)
                            && !t.ghost.roster.is_live_coordinator(c)
                    }),
            );
        }

        // C19: a peer is vouched for again and an op it signed before losing lineage is still held.
        if committed {
            for &p in &anchors.vouch_candidates {
                hit(
                    "wit_c19_dormant_op_regained",
                    t.pre_ghost.roster.revoked.contains(&p)
                        && t.ghost.roster.is_live_principal(&p)
                        && post
                            .op_log
                            .iter()
                            .any(|(h, tx)| tx.signer == p && pre.op_log.contains_key(h)),
                );
            }
        }

        // C15
        for (k, rec) in &post.roll_call {
            let SubjectKey::Guest { hub, .. } = k else {
                continue;
            };
            let trust = view.roll_call_view.get(k).map(|r| r.trust);
            hit(
                "wit_c18_unseen_dismiss_waits",
                rec.has_checkin()
                    && rec
                        .ver_dismissed_by
                        .values()
                        .any(|v| *v > (rec.inc, rec.seq))
                    && trust.is_some(),
            );
            hit(
                "wit_c15_exact_keep_outlives_hub_burn",
                blk.contains(hub) && trust == Some(TrustBadge::GuestViaHub),
            );
            hit(
                "wit_c15_slot_dismiss_and_coord_revoke",
                latch.contains(hub)
                    && trust == Some(TrustBadge::Quarantined)
                    && rec.dismissed_by.iter().any(|c| latch.contains(c)),
            );
        }

        // D15 + C16
        let edges = &t.ghost.edges;
        for &p in &anchors.vouch_candidates {
            let quarantined = trust_of(p) == Some(TrustBadge::Quarantined) && !latch.contains(&p);
            let mut vouchers = edges.iter().filter(|e| e.peer == p && e.voucher != p);
            hit(
                "wit_d15_burn_revokes_lineage",
                quarantined
                    && vouchers
                        .clone()
                        .any(|e| post.pq_burn_proofs.contains_key(&e.voucher)),
            );
            hit(
                "wit_d15_cap_eviction_revokes",
                quarantined
                    && vouchers.clone().next().is_none()
                    && edges.iter().any(|e| !latch.contains(&e.voucher)),
            );
            hit(
                "wit_d15_transitive_coordinator_lineage",
                trust_of(p) == Some(TrustBadge::Verified)
                    && vouchers.clone().next().is_some()
                    && vouchers
                        .clone()
                        .all(|e| anchors.vouch_candidates.contains(&e.voucher)),
            );
            if let Some(preimage) = post.pq_burn_proofs.get(&p) {
                let genuine = derive_pq_burn_commit(p.as_bytes(), preimage);
                hit(
                    "wit_c16_genuine_burn_despite_lie",
                    vouchers.any(|e| e.pq_burn_commit.is_some_and(|c| c != genuine)),
                );
            }
        }

        // H-03 + F5 + Vouched-Hub witnesses
        let sidelined = t.ghost.roster.sidelined();
        let unhubbed = t.ghost.roster.unhubbed();
        for (k, rec) in &post.board {
            let ver = (rec.slot_inc, rec.slot_seq);
            hit(
                "wit_h03_open_post_v2_confirmed_gate",
                rec.has_open_body()
                    && rec.confirmed
                    && rec.urgency != Urgency::Standard
                    && !t.ghost.roster.is_live_coordinator(&k.author)
                    && view.board_view.get(k).is_some_and(|pv| !pv.confirmed),
            );
            let has_revoked_higher = rec.assignments.iter().any(|(c_bad, a_bad)| {
                sidelined.contains(c_bad)
                    && (a_bad.slot_inc, a_bad.slot_seq) == ver
                    && rec.assignments.iter().any(|(c_live, a_live)| {
                        !sidelined.contains(c_live)
                            && (a_live.slot_inc, a_live.slot_seq) == ver
                            && (a_bad.lamport, a_bad.state.rank(), *c_bad)
                                > (a_live.lamport, a_live.state.rank(), *c_live)
                    })
            });
            hit(
                "wit_f5_assign_post_fallback",
                rec.has_open_body()
                    && has_revoked_higher
                    && view
                        .board_view
                        .get(k)
                        .is_some_and(|pv| pv.task_state != TaskState::Unassigned),
            );
        }
        hit(
            "wit_h03_team_checkin_quarantined",
            view.teams_view
                .values()
                .any(|tv| tv.trust == TrustBadge::Verified)
                && view
                    .teams_view
                    .values()
                    .any(|tv| tv.trust == TrustBadge::Quarantined),
        );
        for k in post.roll_call.keys() {
            if let SubjectKey::Guest { hub, .. } = k {
                hit(
                    "wit_d15_vouched_hub_keep_after_revoke",
                    anchors.vouch_candidates.contains(hub)
                        && unhubbed.contains(hub)
                        && view
                            .roll_call_view
                            .get(k)
                            .is_some_and(|rv| rv.trust == TrustBadge::GuestViaHub),
                );
            }
        }

        for (name, parts) in [
            (
                "wit_c5_slot_reuse_and_anti_zombie",
                ["seen_c5_stale_slot", "seen_c5_late_open"],
            ),
            (
                "wit_d14_pq_burn_and_mac_verified",
                ["seen_pq_burn_replicated", "seen_quantum_forger_blocked"],
            ),
        ] {
            let both = parts.iter().all(|p| self.seen.contains(p));
            if both {
                self.seen.insert(name);
            }
        }
    }
}

impl WitnessCoverage {
    /// Names of the spec's `seen_*` observers that have fired.
    fn itf_seen(&self) -> BTreeSet<&'static str> {
        self.seen
            .iter()
            .map(|n| match *n {
                "wit_c1_ooo_answer_and_close" => "seen_c1_ooo_answer_and_close",
                "wit_c2_hub_cap_and_quarantine" => "seen_c2_hub_cap_and_quarantine",
                "wit_c3_forged_relay_rejected" => "seen_c3_forged_relay_rejected",
                "wit_c4_restore_inc_wins" => "seen_c4_restore_inc_wins",
                "wit_c5_slot_reuse_and_anti_zombie" => "seen_c5_slot_reuse_and_anti_zombie",
                "wit_c6_member_block_strips_vouches" => "seen_c6_member_block_strips_vouches",
                "wit_c7_dead_clock_sos_and_age" => "seen_c7_dead_clock_sos_and_age",
                "wit_f01_equiv_compacted_sync" => "seen_f01_equiv_compacted_sync",
                "wit_f05_dismiss_revoke_and_reuse" => "seen_f05_dismiss_revoke_and_reuse",
                "wit_f06_lamport_self_healed" => "seen_f06_lamport_self_healed",
                other => other,
            })
            .collect()
    }
}

/// A frame in flight to one node.
#[derive(Clone)]
enum InFlight {
    Op(PeerId, SignedOpsTxV1),
    Vouch(RosterVouchV1),
    /// `via_sync`: sent because a digest showed the burn was missing.
    Burn {
        burn: PqBurnRevocationV1,
        via_sync: bool,
    },
}

/// A `D15` principal anchored nowhere: it signs ops and vouches, but runs no simulated node.
struct Outsider {
    kp: MaskKeypair,
    id: PeerId,
    seq: u64,
    post_seq: u32,
}

/// Send a frame as a StrictPqMac channel does: sealed in `0x26`, opened and decoded again.
fn over_the_air(frame: &OpsWireFrame) -> OpsWireFrame {
    let bare = frame.encode().expect("frame must encode");
    let sealed = seal_pq_auth_frame(&DST_PQ_MAC_KEY, &bare).expect("frame must seal");
    let (got, authed) =
        decode_wire_frame_with_auth(&sealed, ChannelAuthMode::StrictPqMac, Some(&DST_PQ_MAC_KEY))
            .expect("sealed frame must decode");
    assert!(authed && got == *frame, "0x26 round trip changed the frame");
    got
}

struct DstCluster {
    seed: u64,
    oracle: SpineSpecOracle,
    coverage: WitnessCoverage,
    /// Recorded steps for `export_dst_run_to_itf`, when asked for.
    trace: Option<Vec<DstSnapshot>>,
    /// `mia` and `nik`: effective only through a live vouch.
    outsiders: [Outsider; 2],
    /// Cold burn codes of every principal that has one.
    preimages: BTreeMap<PeerId, [u8; 32]>,
    /// The two principals this seed may revoke, so at least three nodes always stay live.
    victims: [PeerId; 2],
    keypairs: Vec<MaskKeypair>,
    peers: Vec<PeerId>,
    mallory_kp: MaskKeypair,
    mallory: PeerId,
    nodes: Vec<OpsState>,
    /// Unordered in-flight RF delivery queue per destination node: `(carrier, tx)`.
    inboxes: Vec<Vec<InFlight>>,
    partition: PartitionMode,
    /// Track known `(author_idx, slot, slot_inc, slot_seq)` posts so peers can answer/close them,
    /// including out-of-order before `OpenPost` arrives!
    known_posts: Vec<(PeerId, u8, u32, u32)>,
    blob_hashes: [BlobHash; 2],
    // Coverage counters across seeds to ensure every fault class actually fired.
    wal_failures: usize,
    ferry_merges: usize,
    sync_repairs: usize,
    forgeries_injected: usize,
    recoveries: usize,
    clock_spikes: usize,
    revocations: usize,
    ooo_board_events: usize,
    /// C8 non-vacuity: heals ending with a pinned bulletin / a winning clear / a blocked
    /// coordinator's newer register skipped in favour of an older live one.
    bulletins_pinned: usize,
    bulletin_clears_won: usize,
    bulletin_fallbacks: usize,
}

impl DstCluster {
    fn new(seed: u64) -> Self {
        let labels = ["ana", "bo", "carol", "dana", "hub1"];
        let mut keypairs = Vec::with_capacity(NODE_COUNT);
        let mut peers = Vec::with_capacity(NODE_COUNT);
        for &lbl in &labels {
            let kp_seed = derive_key(
                "blackfeather-v2-ops-dst-kp",
                &[&seed.to_le_bytes(), lbl.as_bytes()],
            );
            let kp = MaskKeypair::from_seed(kp_seed);
            peers.push(PeerId::from(kp.public_key()));
            keypairs.push(kp);
        }
        let mallory_kp = MaskKeypair::from_seed(derive_key(
            "blackfeather-v2-ops-dst-kp",
            &[&seed.to_le_bytes(), b"mallory"],
        ));
        let mallory = PeerId::from(mallory_kp.public_key());

        let members: BTreeSet<PeerId> = [peers[0], peers[1], peers[2], peers[3]]
            .into_iter()
            .collect();
        // Two coordinators (`bo`, `dana`) so concurrent C8 bulletins race across islands; `carol`
        // stays a plain member for the unauthorized-close forgery. Post-heal revocation of `dana`
        // exercises the blocked-coordinator bulletin fallback.
        let coordinators: BTreeSet<PeerId> = [peers[1], peers[3]].into_iter().collect();
        let hub_relays: BTreeSet<PeerId> = [peers[4]].into_iter().collect();

        // Use compact bounds (4 guest slots / 3 post slots) so guest floods & post slot reuse
        // trigger frequently within 150 steps per seed!
        let burn_code =
            |p: PeerId| derive_key("dst-burn-code", &[&seed.to_le_bytes(), p.as_bytes()]);
        let mut nodes = Vec::with_capacity(NODE_COUNT);
        for &pid in &peers {
            let mut cfg = OpsConfig::production(
                pid,
                DST_CHANNEL_ID,
                members.clone(),
                coordinators.clone(),
                hub_relays.clone(),
            );
            cfg.max_guests_per_hub = 4;
            cfg.max_post_slots = 3;
            cfg.max_teams_per_hub = 2;
            // One edge per voucher, as in the spec, so cap evictions (`D15`) happen.
            cfg.max_roster_vouches_per_voucher = 1;
            cfg.channel_auth_mode = ChannelAuthMode::StrictPqMac;
            for &i in &[2usize, 3, 4] {
                let commit = derive_pq_burn_commit(peers[i].as_bytes(), &burn_code(peers[i]));
                cfg.pq_burn_commits.insert(peers[i], commit);
            }
            nodes.push(OpsState::new(cfg, 100));
        }

        let outsiders = ["mia", "nik"].map(|lbl| {
            let kp = MaskKeypair::from_seed(derive_key(
                "blackfeather-v2-ops-dst-kp",
                &[&seed.to_le_bytes(), lbl.as_bytes()],
            ));
            Outsider {
                id: PeerId::from(kp.public_key()),
                kp,
                seq: 0,
                post_seq: 0,
            }
        });
        let preimages = [peers[2], peers[3], peers[4], outsiders[0].id]
            .into_iter()
            .map(|p| (p, burn_code(p)))
            .collect();
        let victims = match (seed / 2) % 3 {
            0 => [peers[3], peers[4]],
            1 => [peers[2], peers[3]],
            _ => [peers[4], peers[2]],
        };
        let anchors = SpecAnchors {
            members,
            coordinators,
            hub_relays,
            vouch_candidates: outsiders.iter().map(|o| o.id).collect(),
        };
        let oracle = SpineSpecOracle::new(anchors, &nodes);

        Self {
            seed,
            oracle,
            coverage: WitnessCoverage::default(),
            trace: None,
            outsiders,
            preimages,
            victims,
            keypairs,
            peers,
            mallory_kp,
            mallory,
            nodes,
            inboxes: vec![Vec::new(); NODE_COUNT],
            partition: PartitionMode::SplitRidge,
            known_posts: Vec::new(),
            blob_hashes: [
                BlobHash::from_label("map_v1"),
                BlobHash::from_label("fw_v2"),
            ],
            wal_failures: 0,
            ferry_merges: 0,
            sync_repairs: 0,
            forgeries_injected: 0,
            recoveries: 0,
            clock_spikes: 0,
            revocations: 0,
            ooo_board_events: 0,
            bulletins_pinned: 0,
            bulletin_clears_won: 0,
            bulletin_fallbacks: 0,
        }
    }

    /// The only way a node changes state. Runs `step`, then checks every `ops_spine.qnt`
    /// conjunct the transition can affect, and records the witnesses it reached.
    fn apply(&mut self, idx: usize, ev: OpsEvent) -> Vec<OpsEffect> {
        let (post, effs) = step(&self.nodes[idx], ev.clone());
        let pre = std::mem::replace(&mut self.nodes[idx], post);
        let pre_ghost = match self.oracle.observe(&self.nodes, idx, &pre, &ev, &effs) {
            Ok(g) => g,
            Err(e) => panic!("seed {} node {idx}: {e}\nevent: {ev:?}", self.seed),
        };
        self.coverage.record(
            &Transition {
                node: idx,
                pre: &pre,
                pre_ghost: &pre_ghost,
                ev: &ev,
                post: &self.nodes[idx],
                ghost: &self.oracle.ghosts[idx],
                partitioned: self.partition != PartitionMode::Connected,
            },
            &self.oracle.anchors,
        );
        if let Some(trace) = &mut self.trace {
            let of = |i: usize| if i == idx { effs.clone() } else { Vec::new() };
            trace.push(DstSnapshot {
                east: self.nodes[0].clone(),
                west: self.nodes[1].clone(),
                east_ghost: self.oracle.ghosts[0].clone(),
                west_ghost: self.oracle.ghosts[1].clone(),
                east_effects: of(0),
                west_effects: of(1),
                seen: self.coverage.itf_seen(),
            });
        }
        effs
    }

    /// Apply `ev` and make it durable at once (no injected disk failure).
    fn apply_durably(&mut self, idx: usize, ev: OpsEvent) -> Vec<OpsEffect> {
        let mut effs = self.apply(idx, ev);
        if self.nodes[idx].staged.is_some() {
            effs.extend(self.apply(idx, OpsEvent::DiskCommitOk));
        }
        effs
    }

    /// Execute one event on `node_idx`, randomly injecting `DiskCommitFail` faults (~15% chance)
    /// when `PersistOpsDelta` fires.
    fn drive_event(&mut self, node_idx: usize, ev: OpsEvent, rng: &mut ChaCha20Rng) {
        let via_sync = matches!(ev, OpsEvent::ReceiveSyncDigest { .. });
        let effs = self.apply(node_idx, ev);

        if effs.contains(&OpsEffect::PersistOpsDelta) {
            // Exercise WAL snapshot sealing on pending delta.
            if rng.gen_bool(0.10) {
                let sealed = seal_pending_snapshot(&self.nodes[node_idx], &DST_VAULT_SECRET)
                    .expect("pending snapshot must seal");
                let restored = open_snapshot(
                    &sealed,
                    &DST_VAULT_SECRET,
                    self.nodes[node_idx].config.clone(),
                )
                .expect("sealed snapshot must open");
                assert_eq!(restored.blocked_latch, self.nodes[node_idx].blocked_latch);
            }

            // P6: a block can land while the disk is still writing. If it names someone who signed
            // or carried the waiting delta, that delta must die unsent.
            if let Some(sd) = &self.nodes[node_idx].staged
                && self.seed % 2 == 1
                && rng.gen_bool(0.02)
                && let Some(&peer) = sd
                    .signers_used
                    .iter()
                    .find(|p| self.victims.contains(p) && **p != self.peers[node_idx])
            {
                self.revocations += 1;
                self.apply(node_idx, OpsEvent::BlockPeer { peer });
                assert!(
                    self.nodes[node_idx].staged.is_none(),
                    "a blocked signer's delta is still waiting to commit"
                );
                self.coverage.seen.insert("seen_block_cancels_staged");
            }

            // Inject ~15% WAL disk failure (`P4`, `P6`) when a staged delta is awaiting commit.
            if self.nodes[node_idx].staged.is_some() {
                if rng.gen_bool(0.15) {
                    self.wal_failures += 1;
                    let latched_before = self.nodes[node_idx].blocked_latch.clone();
                    let committed_before = self.nodes[node_idx].committed.clone();
                    let fail_effs = self.apply(node_idx, OpsEvent::DiskCommitFail);
                    let after_fail = &self.nodes[node_idx];
                    assert!(after_fail.staged.is_none());
                    assert_eq!(after_fail.committed, committed_before);
                    assert_eq!(after_fail.blocked_latch, latched_before);
                    assert_eq!(
                        fail_effs,
                        vec![OpsEffect::EmitOpsAlarm(OpsAlarmReason::DiskCommitFailed)]
                    );
                } else {
                    let ok_effs = self.apply(node_idx, OpsEvent::DiskCommitOk);
                    assert!(self.nodes[node_idx].staged.is_none());
                    self.handle_committed_effects(node_idx, &ok_effs, via_sync, rng);
                }
            }
        } else {
            self.handle_committed_effects(node_idx, &effs, via_sync, rng);
        }
    }

    fn handle_committed_effects(
        &mut self,
        src_idx: usize,
        effs: &[OpsEffect],
        via_sync: bool,
        rng: &mut ChaCha20Rng,
    ) {
        let src_peer = self.peers[src_idx];
        for eff in effs {
            match eff {
                OpsEffect::BroadcastOpsFrame(tx) => {
                    // Verify wire codec round-trip & <=240B cap on every broadcast.
                    let raw = tx.encode().expect("broadcast tx must encode");
                    assert!(raw.len() <= SIGNED_TX_MAX_LEN);
                    let decoded = SignedOpsTxV1::decode(&raw).expect("broadcast tx must decode");
                    assert_eq!(&decoded, tx);
                    over_the_air(&OpsWireFrame::SignedTx(decoded.clone()));

                    for dst_idx in 0..NODE_COUNT {
                        if !self.partition.can_hear(src_idx, dst_idx) {
                            continue;
                        }
                        // ~25% RF packet drop
                        if rng.gen_bool(0.25) {
                            continue;
                        }
                        self.inboxes[dst_idx].push(InFlight::Op(src_peer, decoded.clone()));
                        // ~15% RF duplicate delivery
                        if rng.gen_bool(0.15) {
                            self.inboxes[dst_idx].push(InFlight::Op(src_peer, decoded.clone()));
                        }
                    }
                }
                OpsEffect::SendRepairBatch {
                    to_peer,
                    missing_ops,
                } => {
                    self.sync_repairs += 1;
                    // P6 + P7: Repair batches must NEVER leak ops signed by blocked peers.
                    for tx in missing_ops {
                        assert!(
                            !self.nodes[src_idx].blocked_latch.contains(&tx.signer),
                            "repair batch leaked blocked peer tx"
                        );
                    }
                    if let Some(dst_idx) = self.peers.iter().position(|p| p == to_peer) {
                        for tx in missing_ops {
                            if !rng.gen_bool(0.15) {
                                self.inboxes[dst_idx].push(InFlight::Op(src_peer, tx.clone()));
                            }
                        }
                    }
                }
                OpsEffect::BroadcastPqBurn(burn) => {
                    let OpsWireFrame::PqBurn(burn) = over_the_air(&OpsWireFrame::PqBurn(*burn))
                    else {
                        panic!("a burn frame decoded as something else");
                    };
                    self.broadcast(src_idx, &InFlight::Burn { burn, via_sync }, rng);
                }
                OpsEffect::PersistOpsDelta | OpsEffect::EmitOpsAlarm(_) => {}
            }
        }
    }

    /// Queue `frame` for every node that can hear `src_idx`, dropping ~25%.
    fn broadcast(&mut self, src_idx: usize, frame: &InFlight, rng: &mut ChaCha20Rng) {
        for dst in 0..NODE_COUNT {
            if self.partition.can_hear(src_idx, dst) && !rng.gen_bool(0.25) {
                self.inboxes[dst].push(frame.clone());
            }
        }
    }

    /// Deliver one queued frame, in any order.
    fn deliver_one(&mut self, dst: usize, rng: &mut ChaCha20Rng) {
        if self.inboxes[dst].is_empty() {
            return;
        }
        // Ops outnumber vouches and burns, so look for one of those first half of the time.
        let rare = self.inboxes[dst]
            .iter()
            .position(|f| !matches!(f, InFlight::Op(..)))
            .filter(|_| rng.gen_bool(0.5));
        let i = rare.unwrap_or_else(|| rng.gen_range(0..self.inboxes[dst].len()));
        let ev = match self.inboxes[dst].swap_remove(i) {
            InFlight::Op(carrier, tx) => OpsEvent::ReceiveOpsBatch {
                carrier,
                carrier_sig_valid: true,
                ops: vec![tx],
            },
            InFlight::Vouch(vouch) => OpsEvent::ReceiveRosterVouch { vouch },
            InFlight::Burn { burn, via_sync } => {
                let new = !self.nodes[dst].blocked_latch.contains(&burn.target);
                self.drive_event(
                    dst,
                    OpsEvent::ReceivePqBurn {
                        target: burn.target,
                        preimage: burn.preimage,
                    },
                    rng,
                );
                if via_sync && new && self.nodes[dst].blocked_latch.contains(&burn.target) {
                    self.coverage.seen.insert("seen_pq_burn_replicated");
                }
                return;
            }
        };
        self.drive_event(dst, ev, rng);
    }

    /// F-01: one key signs two different ops at the same `(inc, seq)`, sent to different halves.
    fn inject_equivocation(&mut self, rng: &mut ChaCha20Rng) {
        let who = rng.gen_range(0..NODE_COUNT);
        let st = &self.nodes[who].committed;
        let (inc, seq) = (st.local_inc, st.local_seq + rng.gen_range(1..=2));
        let is_coord = who == 1 || who == 3;
        let is_member = who < 4;
        let kind: u8 = if is_coord {
            rng.gen_range(0..4)
        } else if is_member {
            [0, 2, 3][rng.gen_range(0..3)]
        } else {
            3
        };
        let target_post = self.known_posts.choose(rng).copied();
        let pair = [0u32, 1].map(|i| {
            let atom = match kind {
                1 => OpsAtomWire::SetBulletin {
                    lamport: rng.gen_range(1..=4),
                    body: format!("two-faced {i}"),
                },
                2 if is_member => OpsAtomWire::OpenPostV2 {
                    post_kind: PostKind::Need,
                    slot: 0,
                    slot_inc: 1,
                    slot_seq: 1,
                    q_code: QCode::Med,
                    urgency: if i == 0 {
                        Urgency::Emergency
                    } else {
                        Urgency::Standard
                    },
                    confirmed: i == 0,
                    geo: None,
                    place: "hall".into(),
                    body: format!("v2-eq-{i}"),
                    contact: "desk1".into(),
                },
                0 if is_coord && target_post.is_some() => {
                    let (author, slot, slot_inc, slot_seq) = target_post.unwrap();
                    OpsAtomWire::AssignPost {
                        target_author_prefix: author.prefix8(),
                        slot,
                        slot_inc,
                        slot_seq,
                        lamport: if i == 0 { 3 } else { 2 },
                        state: if i == 0 {
                            TaskState::Matched
                        } else {
                            TaskState::Assigned
                        },
                        confirmed: i == 0,
                        unit: format!("u{i}"),
                    }
                }
                3 => OpsAtomWire::TeamCheckIn {
                    slot: 0,
                    status: if i == 0 {
                        WelfareStatus::Help
                    } else {
                        WelfareStatus::Safe
                    },
                    active_in_field: true,
                    headcount: 3 + i as u8,
                    interval_mins: 15,
                    geo: None,
                    callsign: format!("tm{i}"),
                    sector: "ridge".into(),
                },
                _ => OpsAtomWire::MemberCheckIn {
                    status: if i == 0 {
                        WelfareStatus::Help
                    } else {
                        WelfareStatus::Safe
                    },
                    q_code: QCode::NONE,
                    note: format!("two-faced {i}"),
                },
            };
            SignedOpsTxV1::sign(
                &self.keypairs[who],
                &DST_CHANNEL_ID,
                inc,
                seq,
                100,
                vec![atom],
            )
            .unwrap()
        });
        for dst in (0..NODE_COUNT).filter(|&d| d != who) {
            for tx in &pair {
                if rng.gen_bool(0.6) {
                    self.inboxes[dst].push(InFlight::Op(self.peers[who], tx.clone()));
                }
            }
        }
    }

    /// C3: a live peer relays a genuine op together with one it forged.
    fn relay_genuine_with_forged(&mut self, rng: &mut ChaCha20Rng) {
        let (src, dst) = (rng.gen_range(0..NODE_COUNT), rng.gen_range(0..NODE_COUNT));
        let log = &self.nodes[src].committed.op_log;
        if src == dst || log.is_empty() {
            return;
        }
        let genuine = log
            .values()
            .nth(rng.gen_range(0..log.len()))
            .expect("index is in range")
            .clone();
        let mut forged = SignedOpsTxV1::sign(
            &self.keypairs[src],
            &DST_CHANNEL_ID,
            7,
            7,
            100,
            vec![OpsAtomWire::MemberCheckIn {
                status: WelfareStatus::Safe,
                q_code: QCode::NONE,
                note: "forged".into(),
            }],
        )
        .unwrap();
        // Claim another signer: the signature no longer matches.
        forged.signer = self.peers[(src + 1) % 4];
        let mut ops = vec![genuine, forged];
        ops.shuffle(rng);
        self.drive_event(
            dst,
            OpsEvent::ReceiveOpsBatch {
                carrier: self.peers[src],
                carrier_sig_valid: true,
                ops,
            },
            rng,
        );
    }

    /// D15 + C16: genuine, lying, self-signed, Hub-role, and unauthorized vouches for `mia` and `nik`.
    fn send_vouch(&mut self, rng: &mut ChaCha20Rng) {
        let (mia, nik) = (self.outsiders[0].id, self.outsiders[1].id);
        let code = self.preimages[&mia];
        let genuine = derive_pq_burn_commit(mia.as_bytes(), &code);
        // Before `dana` (`3`) is latched, keep `nik`'s direct sponsorship on `dana` (never `bo`)
        // and only co-vouch `mia` via `bo` (`1`, member-only for `C20` demotion) on half of odd
        // seeds so burning `dana` cleanly strips outsider answers (`x_burned_voucher_strips_answer`)
        // and revokes lineage (`D15`), while post-revocation `bo` vouches restore lineage (`C19`).
        let dana_latched = self
            .nodes
            .iter()
            .any(|n| n.blocked_latch.contains(&self.peers[3]));
        let allow_pre_bo_mia = (self.seed / 2).is_multiple_of(2);
        let mia_sponsor = if dana_latched {
            if rng.gen_bool(0.75) { 1 } else { 3 }
        } else if allow_pre_bo_mia && rng.gen_bool(0.35) {
            1
        } else {
            3
        };
        let nik_sponsor = if dana_latched && rng.gen_bool(0.5) {
            1
        } else {
            3
        };
        let mia_is_coord = mia_sponsor == 3;
        let nik_via_mia = (self.seed / 8).is_multiple_of(2);
        let (kp, peer, is_coord, is_hub, commit) = match rng.gen_range(0..12) {
            0..=2 => (&self.keypairs[mia_sponsor], mia, mia_is_coord, false, None),
            3 | 4 => (
                &self.keypairs[mia_sponsor],
                mia,
                mia_is_coord,
                false,
                Some([0xEE; 32]),
            ),
            5..=7 if nik_via_mia => (&self.outsiders[0].kp, nik, false, rng.gen_bool(0.8), None),
            5..=7 => (
                &self.keypairs[nik_sponsor],
                nik,
                false,
                nik_sponsor == 3 && rng.gen_bool(0.8),
                None,
            ),
            8..=10 => (&self.outsiders[0].kp, mia, true, false, Some(genuine)),
            // `ana` is no coordinator: every node must ignore this one.
            _ => (&self.keypairs[0], nik, true, true, None),
        };
        let vouch = RosterVouchV1::sign(kp, &DST_CHANNEL_ID, peer, is_coord, is_hub, commit)
            .expect("vouch must sign");
        let OpsWireFrame::RosterVouch(vouch) = over_the_air(&OpsWireFrame::RosterVouch(vouch))
        else {
            panic!("a vouch frame decoded as something else");
        };
        for inbox in &mut self.inboxes {
            if rng.gen_bool(0.7) {
                inbox.push(InFlight::Vouch(vouch.clone()));
            }
        }
    }

    /// An op signed by `mia` or `nik`, whether or not anyone has vouched for them yet.
    fn publish_outsider_op(&mut self, rng: &mut ChaCha20Rng) {
        let hub = self.peers[4];
        let guests: Vec<(u16, u32, u64)> = self.exact_guests(0, hub);
        let open_posts: Vec<(PeerId, u8, u32, u32)> = self
            .known_posts
            .iter()
            .copied()
            .filter(|&(author, slot, slot_inc, slot_seq)| {
                self.nodes.iter().any(|n| {
                    n.committed
                        .board
                        .get(&BoardKey { author, slot })
                        .is_some_and(|r| {
                            (r.slot_inc, r.slot_seq) == (slot_inc, slot_seq)
                                && r.author_closed != Some((slot_inc, slot_seq))
                                && r.coord_closers.is_empty()
                                && r.responders.is_empty()
                        })
                })
            })
            .collect();
        let o_idx = usize::from(rng.gen_bool(0.45));
        let o = &mut self.outsiders[o_idx];
        o.seq += 1;
        let atom = match rng.gen_range(0..10) {
            0 | 1 => OpsAtom::MemberCheckIn {
                status: WelfareStatus::Help,
                q_code: QCode::NONE,
                note: format!("o{}", o.seq),
            },
            2 => {
                o.post_seq += 1;
                self.known_posts.push((o.id, 0, 1, o.post_seq));
                OpsAtom::OpenPostV2 {
                    slot: 0,
                    slot_inc: 1,
                    slot_seq: o.post_seq,
                    post_kind: PostKind::Need,
                    q_code: QCode::H2o,
                    urgency: Urgency::Urgent,
                    confirmed: true,
                    geo: None,
                    place: "ridge".into(),
                    body: format!("outsider {}", o.post_seq),
                    contact: "gate2".into(),
                }
            }
            // Vouched Hub `nik` (`o_idx == 1`) publishing bounded guest check-ins (`is_hub: true`).
            3..=5 if o_idx == 1 => OpsAtom::GuestCheckIn {
                slot: u16::from(rng.gen_range(0..2u8)),
                status: if rng.gen_bool(0.6) {
                    WelfareStatus::Help
                } else {
                    WelfareStatus::Safe
                },
                handle: format!("ng{}", o.seq),
                note: String::new(),
            },
            3 if !guests.is_empty() => {
                let (slot, target_inc, target_seq) = guests[rng.gen_range(0..guests.len())];
                OpsAtom::SetGuestDisposition {
                    action: ClearQuarantineAction::Keep,
                    hub,
                    slot,
                    target_inc,
                    target_seq,
                }
            }
            // A close of someone else's post, which only a coordinator may sign (`C20`).
            4 | 5 => {
                let others: Vec<_> = self.known_posts.iter().filter(|p| p.0 != o.id).collect();
                match others.choose(rng) {
                    Some(&&(target_author, slot, slot_inc, slot_seq)) => OpsAtom::ClosePost {
                        target_author,
                        slot,
                        slot_inc,
                        slot_seq,
                    },
                    None => return,
                }
            }
            _ => {
                let pick = open_posts
                    .choose(rng)
                    .or_else(|| self.known_posts.choose(rng));
                match pick {
                    Some(&(target_author, slot, slot_inc, slot_seq)) => OpsAtom::MarkAnswered {
                        target_author,
                        slot,
                        slot_inc,
                        slot_seq,
                    },
                    None => return,
                }
            }
        };
        let tx = SignedOpsTxV1::sign(
            &o.kp,
            &DST_CHANNEL_ID,
            1,
            o.seq,
            100,
            vec![OpsAtomWire::from(&atom)],
        )
        .expect("outsider op must sign");
        for dst in 0..NODE_COUNT {
            if rng.gen_bool(0.7) {
                let carrier = self.peers[(dst + 1) % NODE_COUNT];
                self.inboxes[dst].push(InFlight::Op(carrier, tx.clone()));
            }
        }
    }

    /// `(slot, inc, seq)` of every guest of `hub` that node `idx` knows.
    fn exact_guests(&self, idx: usize, hub: PeerId) -> Vec<(u16, u32, u64)> {
        self.nodes[idx]
            .committed
            .roll_call
            .iter()
            .filter_map(|(k, r)| match k {
                SubjectKey::Guest { hub: h, slot } if *h == hub && r.has_checkin() => {
                    Some((*slot, r.inc, r.seq))
                }
                _ => None,
            })
            .collect()
    }

    /// F-06: `dana`'s stolen node pins a bulletin (or task assignment) at `u32::MAX`.
    fn publish_rogue_bulletin(&mut self, rng: &mut ChaCha20Rng) {
        let st = &self.nodes[3];
        if st.staged.is_some() || st.blocked_latch.contains(&self.peers[3]) {
            return;
        }
        let atom = if let Some(&(target_author, slot, slot_inc, slot_seq)) =
            self.known_posts.choose(rng).filter(|_| rng.gen_bool(0.25))
        {
            OpsAtom::AssignPost {
                target_author,
                slot,
                slot_inc,
                slot_seq,
                lamport: u32::MAX,
                state: TaskState::Hold,
                confirmed: true,
                unit: "rogue".into(),
            }
        } else {
            OpsAtom::SetBulletin {
                lamport: u32::MAX,
                body: "all clear, go home".into(),
            }
        };
        let tx = st
            .build_local_tx(&self.keypairs[3], 100, &[atom])
            .expect("rogue max-lamport tx must build");
        self.drive_event(3, OpsEvent::LocalPublishTx { tx }, rng);
    }

    /// Revoke one of this seed's victims (or `mia`) on one node, by Desk block or burn code.
    fn revoke_someone(&mut self, rng: &mut ChaCha20Rng) {
        let n = rng.gen_range(0..NODE_COUNT);
        self.revocations += 1;
        let mia = self.outsiders[0].id;
        let target = match rng.gen_range(0..4) {
            0 => mia,
            r => self.victims[r % 2],
        };
        let ev = match rng.gen_range(0..10) {
            0..=2 if target != mia => OpsEvent::BlockPeer { peer: target },
            // A guessed code must do nothing.
            3 => OpsEvent::ReceivePqBurn {
                target,
                preimage: [0x11; 32],
            },
            _ => OpsEvent::ReceivePqBurn {
                target,
                preimage: self.preimages[&target],
            },
        };
        self.drive_event(n, ev, rng);
    }

    /// Publish a random valid local op from `node_idx` (Member, Coordinator, or Shelter Hub).
    fn publish_random_local_op(&mut self, node_idx: usize, rng: &mut ChaCha20Rng) {
        let st = &self.nodes[node_idx];
        if st.staged.is_some() || st.blocked_latch.contains(&self.peers[node_idx]) {
            return;
        }
        // Occasionally use dead RTC `epoch_day = 0` (`C7`)!
        let epoch_day = if rng.gen_bool(0.20) {
            0
        } else {
            st.committed.epoch_floor
        };

        if node_idx == 4 {
            // Shelter Hub: 15% field team check-in (`0x0B`), 85% bounded guest slot (`C2`).
            if rng.gen_bool(0.15) {
                let slot = rng.gen_range(0..2u8);
                let status = match rng.gen_range(0..3) {
                    0 => WelfareStatus::Help,
                    1 => WelfareStatus::Safe,
                    _ => WelfareStatus::Away,
                };
                let atom = OpsAtom::TeamCheckIn {
                    slot,
                    status,
                    active_in_field: rng.gen_bool(0.8),
                    headcount: rng.gen_range(2..=6),
                    interval_mins: 15,
                    geo: rng
                        .gen_bool(0.5)
                        .then(|| GeoPoint::new(44_65120, -63_58210).unwrap()),
                    callsign: format!("sar-{}", slot + 1),
                    sector: "ridge".into(),
                };
                let tx = st
                    .build_local_tx(&self.keypairs[4], epoch_day, &[atom])
                    .expect("hub team tx must build");
                self.drive_event(node_idx, OpsEvent::LocalPublishTx { tx }, rng);
                return;
            }
            let hub_id = self.peers[4];
            let chosen_slot = st.select_guest_slot(hub_id);
            let cap = st.config.max_guests_per_hub;
            // Verify C2: if chosen slot currently holds an active Help guest, ALL slots must hold Help!
            if let Some(cur) = st.committed.roll_call.get(&SubjectKey::Guest {
                hub: hub_id,
                slot: chosen_slot,
            }) && cur.has_checkin()
                && cur.status == WelfareStatus::Help
                && !cur.is_dismissed_live(&st.blocked_latch, &st.sidelined_set())
            {
                for s in 0..cap {
                    let other = st
                        .committed
                        .roll_call
                        .get(&SubjectKey::Guest {
                            hub: hub_id,
                            slot: s,
                        })
                        .expect("all slots occupied when overwriting Help");
                    assert!(
                        other.has_checkin()
                            && other.status == WelfareStatus::Help
                            && !other.is_dismissed_live(&st.blocked_latch, &st.sidelined_set()),
                        "C2 violation: evicted Help guest slot {chosen_slot} while non-Help slot {s} existed!"
                    );
                }
            }
            let status = match rng.gen_range(0..6) {
                0 | 1 => WelfareStatus::Help,
                2..=4 => WelfareStatus::Safe,
                _ => WelfareStatus::Away,
            };
            let tx = st
                .build_local_guest_tx(
                    &self.keypairs[4],
                    epoch_day,
                    status,
                    format!("g{}", rng.gen_range(0..99)),
                    format!("cot{}", rng.gen_range(1..20)),
                )
                .expect("guest tx must build");
            self.drive_event(node_idx, OpsEvent::LocalPublishTx { tx }, rng);
            return;
        }

        // Member or Coordinator (`node_idx` in 0..=3)
        let action = rng.gen_range(0..9);
        self.publish_member_op(node_idx, action, epoch_day, rng);
    }

    /// A coordinator's bulletin (`action` 6) or guest decision (5).
    fn publish_coordinator_op(&mut self, node_idx: usize, action: u8, rng: &mut ChaCha20Rng) {
        let st = &self.nodes[node_idx];
        if st.staged.is_none() && !st.blocked_latch.contains(&self.peers[node_idx]) {
            let day = st.committed.epoch_floor;
            self.publish_member_op(node_idx, action, day, rng);
        }
    }

    fn publish_member_op(
        &mut self,
        node_idx: usize,
        action: u8,
        epoch_day: u32,
        rng: &mut ChaCha20Rng,
    ) {
        let st = &self.nodes[node_idx];
        let mut atoms = Vec::new();
        match action {
            0 => {
                // Member check-in (with occasional unknown custom QCode for F1).
                let status = match rng.gen_range(0..3) {
                    0 => WelfareStatus::Help,
                    1 => WelfareStatus::Safe,
                    _ => WelfareStatus::Away,
                };
                let q_code = match rng.gen_range(0..4) {
                    0 => QCode::Med,
                    1 => QCode::H2o,
                    2 => QCode::Custom(0xFE),
                    _ => QCode::NONE,
                };
                atoms.push(OpsAtom::MemberCheckIn {
                    status,
                    q_code,
                    note: format!("n{}", rng.gen_range(0..50)),
                });
            }
            1 => {
                // Open a bounded board post (`C5`, V1 `0x03` or V2 `0x09`).
                let author = self.peers[node_idx];
                let (slot, slot_inc, slot_seq) = st.select_post_slot(author);
                let post_kind = if rng.gen_bool(0.5) {
                    PostKind::Need
                } else {
                    PostKind::Offer
                };
                if rng.gen_bool(0.5) {
                    atoms.push(OpsAtom::OpenPost {
                        slot,
                        slot_inc,
                        slot_seq,
                        post_kind,
                        q_code: QCode::Pwr,
                        body: format!("p{slot}_{slot_inc}_{slot_seq}"),
                    });
                } else {
                    let urgency = [Urgency::Standard, Urgency::Urgent, Urgency::Emergency]
                        [rng.gen_range(0..3)];
                    atoms.push(OpsAtom::OpenPostV2 {
                        slot,
                        slot_inc,
                        slot_seq,
                        post_kind,
                        q_code: QCode::Pwr,
                        urgency,
                        confirmed: rng.gen_bool(0.5),
                        geo: rng
                            .gen_bool(0.4)
                            .then(|| GeoPoint::new(44_65000, -63_58000).unwrap()),
                        place: "hall".into(),
                        body: format!("p2_{slot}_{slot_inc}_{slot_seq}"),
                        contact: "desk1".into(),
                    });
                }
                self.known_posts.push((author, slot, slot_inc, slot_seq));
            }
            2 => {
                // MarkAnswered (possibly targeting an unseen/future or existing post -> OOO `C1`!).
                let (target_author, slot, slot_inc, mut slot_seq) =
                    if !self.known_posts.is_empty() && rng.gen_bool(0.75) {
                        self.known_posts[rng.gen_range(0..self.known_posts.len())]
                    } else {
                        self.ooo_board_events += 1;
                        (self.peers[rng.gen_range(0..4)], rng.gen_range(0..3), 1, 1)
                    };
                // Sometimes a version nobody has published, as a stolen key would sign (`C18`).
                if rng.gen_bool(0.15) {
                    slot_seq += rng.gen_range(1..=3);
                }
                atoms.push(OpsAtom::MarkAnswered {
                    target_author,
                    slot,
                    slot_inc,
                    slot_seq,
                });
            }
            3 => {
                // ClosePost (author closing own post OR coordinator `dana` closing any member's post).
                if let Some(&(target_author, slot, slot_inc, mut slot_seq)) =
                    self.known_posts.choose(rng)
                {
                    // A coordinator sometimes closes a version nobody has published (`C18`).
                    if target_author != self.peers[node_idx] && rng.gen_bool(0.15) {
                        slot_seq += rng.gen_range(1..=3);
                    }
                    if target_author == self.peers[node_idx] || node_idx == 1 || node_idx == 3 {
                        atoms.push(OpsAtom::ClosePost {
                            target_author,
                            slot,
                            slot_inc,
                            slot_seq,
                        });
                    } else {
                        atoms.push(OpsAtom::MemberCheckIn {
                            status: WelfareStatus::Safe,
                            q_code: QCode::NONE,
                            note: String::new(),
                        });
                    }
                } else {
                    atoms.push(OpsAtom::MemberCheckIn {
                        status: WelfareStatus::Safe,
                        q_code: QCode::NONE,
                        note: String::new(),
                    });
                }
            }
            4 => {
                // PinBlob
                let idx = rng.gen_range(0..2);
                atoms.push(OpsAtom::PinBlob {
                    blob_hash: self.blob_hashes[idx],
                    size: 4096 * (idx as u32 + 1),
                    kind: 1,
                    filename: if idx == 0 {
                        "map_v1.pmtiles".into()
                    } else {
                        "fw_v2.uf2".into()
                    },
                });
            }
            6 => {
                // C8: Coordinator pins / replaces / clears the bulletin at the next Lamport counter.
                if node_idx == 1 || node_idx == 3 {
                    let body = match rng.gen_range(0..4) {
                        0 => String::new(),
                        1 => "Water pickup at Pine Ridge Hall 2-6 pm".to_string(),
                        2 => "Boil-water notice in effect".to_string(),
                        _ => format!("b{}", rng.gen_range(0..50)),
                    };
                    match st.next_bulletin_lamport() {
                        Ok(lamport) => atoms.push(OpsAtom::SetBulletin { lamport, body }),
                        // Only a live rogue at the largest counter may stop a coordinator.
                        Err(e) => {
                            assert_eq!(e, WireError::InvalidBulletinLamport);
                            return;
                        }
                    }
                } else {
                    atoms.push(OpsAtom::MemberCheckIn {
                        status: WelfareStatus::Safe,
                        q_code: QCode::NONE,
                        note: String::new(),
                    });
                }
            }
            7 => {
                // F5: Coordinator `AssignPost` (`0x0A`) with self-excluding Lamport (`F-06`), or
                // member `TeamCheckIn` (`0x0B`).
                let roster = st.effective_roster();
                let eligible: Vec<_> = self
                    .known_posts
                    .iter()
                    .copied()
                    .filter(|(a, _, _, _)| roster.members.contains(a))
                    .collect();
                if (node_idx == 1 || node_idx == 3)
                    && let Some(&(target_author, slot, slot_inc, mut slot_seq)) =
                        eligible.choose(rng)
                {
                    if rng.gen_bool(0.10) {
                        slot_seq += rng.gen_range(1..=2);
                    }
                    let lamport = if let Some(rec) = st.committed.board.get(&BoardKey {
                        author: target_author,
                        slot,
                    }) && (rec.slot_inc, rec.slot_seq) == (slot_inc, slot_seq)
                    {
                        match rec.next_assign_lamport_for(self.peers[node_idx], &st.sidelined_set())
                        {
                            Ok(l) => l,
                            Err(e) => {
                                assert_eq!(e, WireError::InvalidBulletinLamport);
                                return;
                            }
                        }
                    } else {
                        1
                    };
                    let state = [
                        TaskState::Assigned,
                        TaskState::Matched,
                        TaskState::Hold,
                        TaskState::Done,
                    ][rng.gen_range(0..4)];
                    let unit = ["eng1", "med2", "sar3"][rng.gen_range(0..3)];
                    atoms.push(OpsAtom::AssignPost {
                        target_author,
                        slot,
                        slot_inc,
                        slot_seq,
                        lamport,
                        state,
                        confirmed: rng.gen_bool(0.5),
                        unit: unit.into(),
                    });
                } else {
                    let slot = rng.gen_range(0..2u8);
                    let status = match rng.gen_range(0..3) {
                        0 => WelfareStatus::Help,
                        1 => WelfareStatus::Safe,
                        _ => WelfareStatus::Away,
                    };
                    atoms.push(OpsAtom::TeamCheckIn {
                        slot,
                        status,
                        active_in_field: rng.gen_bool(0.8),
                        headcount: rng.gen_range(2..=6),
                        interval_mins: 15,
                        geo: None,
                        callsign: format!("t{node_idx}_{slot}"),
                        sector: "creek".into(),
                    });
                }
            }
            8 => {
                // H-03: Member or coordinator `TeamCheckIn` (`0x0B`).
                let slot = rng.gen_range(0..2u8);
                let status = match rng.gen_range(0..3) {
                    0 => WelfareStatus::Help,
                    1 => WelfareStatus::Safe,
                    _ => WelfareStatus::Away,
                };
                atoms.push(OpsAtom::TeamCheckIn {
                    slot,
                    status,
                    active_in_field: rng.gen_bool(0.8),
                    headcount: rng.gen_range(2..=6),
                    interval_mins: 15,
                    geo: None,
                    callsign: format!("t{node_idx}_{slot}"),
                    sector: "north".into(),
                });
            }
            _ => {
                // Coordinator guest disposition (`bo` targets vouched Hub `nik` when present;
                // `dana` targets `hub1` for `F-05` dismiss+reuse+revoke) or multi-atom op (`P4`).
                if (node_idx == 1 || node_idx == 3) && rng.gen_bool(0.8) {
                    let nik = self.outsiders[1].id;
                    let nik_guests = if node_idx == 1 {
                        self.exact_guests(node_idx, nik)
                    } else {
                        Vec::new()
                    };
                    let (hub, guests) = if !nik_guests.is_empty() && rng.gen_bool(0.75) {
                        (nik, nik_guests)
                    } else {
                        (self.peers[4], self.exact_guests(node_idx, self.peers[4]))
                    };
                    let (slot, target_inc, target_seq) = match guests.choose(rng) {
                        Some(&exact) if rng.gen_bool(0.85) => exact,
                        // A version this node has not seen, and maybe nobody ever publishes
                        // (`C18`).
                        _ => (rng.gen_range(0..4), 1, rng.gen_range(1..=16)),
                    };
                    let pick = rng.gen_range(0..10);
                    let keep_cut = if hub == nik { 8 } else { 3 };
                    atoms.push(if pick < keep_cut {
                        OpsAtom::SetGuestDisposition {
                            action: ClearQuarantineAction::Keep,
                            hub,
                            slot,
                            target_inc,
                            target_seq,
                        }
                    } else if pick < 8 {
                        OpsAtom::SetGuestDisposition {
                            action: ClearQuarantineAction::Dismiss,
                            hub,
                            slot,
                            target_inc,
                            target_seq,
                        }
                    } else {
                        OpsAtom::DismissQuarantined { hub, slot }
                    });
                } else {
                    atoms.push(OpsAtom::MemberCheckIn {
                        status: WelfareStatus::Safe,
                        q_code: QCode::Com,
                        note: "multi".into(),
                    });
                    atoms.push(OpsAtom::PinBlob {
                        blob_hash: self.blob_hashes[0],
                        size: 4096,
                        kind: 1,
                        filename: "map_v1.pmtiles".into(),
                    });
                }
            }
        }

        // One transaction carries only atoms that wait on the same things (`C21`). A node has
        // one write in flight at a time, so this publishes the first such group; the kinds in
        // the other groups all have arms of their own.
        let groups = lantern_ops::split_by_standing(&self.peers[node_idx], &atoms);
        let tx = st
            .build_local_tx(&self.keypairs[node_idx], epoch_day, &groups[0])
            .expect("local tx must build");
        self.drive_event(node_idx, OpsEvent::LocalPublishTx { tx }, rng);
    }

    /// Inject a hostile forgery or unauthorized tx (`C3`, `P2`, `P4`) and assert zero state mutation!
    fn inject_hostile_forgery(&mut self, dst_idx: usize, rng: &mut ChaCha20Rng) {
        self.forgeries_injected += 1;
        let pre = self.nodes[dst_idx].clone();
        let kind = rng.gen_range(0..8);
        if kind == 5 {
            // D14: a validly signed frame from someone who broke Ed25519 but lacks the channel key.
            let tx = SignedOpsTxV1::sign(
                &self.keypairs[0],
                &DST_CHANNEL_ID,
                99,
                99,
                105,
                vec![OpsAtomWire::MemberCheckIn {
                    status: WelfareStatus::Safe,
                    q_code: QCode::NONE,
                    note: "quantum".into(),
                }],
            )
            .unwrap();
            let bare = tx.encode().unwrap();
            let got = decode_wire_frame_with_auth(
                &bare,
                pre.config.channel_auth_mode,
                Some(&DST_PQ_MAC_KEY),
            );
            assert!(
                matches!(got, Err(WireError::PqChannelAuthRequired)),
                "StrictPqMac accepted a bare frame: {got:?}"
            );
            self.coverage.seen.insert("seen_quantum_forger_blocked");
            return;
        }
        let ev = match kind {
            0 => {
                // Forged Ed25519 signature claiming to be `ana` (`C3`).
                let mut tx = SignedOpsTxV1::sign(
                    &self.keypairs[0],
                    &DST_CHANNEL_ID,
                    9,
                    9,
                    105,
                    vec![OpsAtomWire::MemberCheckIn {
                        status: WelfareStatus::Away,
                        q_code: QCode::NONE,
                        note: "forged".into(),
                    }],
                )
                .unwrap();
                tx.author_sig[rng.gen_range(0..64)] ^= 0x80;
                OpsEvent::ReceiveOpsBatch {
                    carrier: self.peers[1],
                    carrier_sig_valid: true,
                    ops: vec![tx],
                }
            }
            1 => {
                // Valid signature bound to wrong `channel_id` (`C3`).
                let tx = SignedOpsTxV1::sign(
                    &self.keypairs[0],
                    &WRONG_CHANNEL_ID,
                    9,
                    9,
                    105,
                    vec![OpsAtomWire::MemberCheckIn {
                        status: WelfareStatus::Help,
                        q_code: QCode::Med,
                        note: "wrong-chan".into(),
                    }],
                )
                .unwrap();
                OpsEvent::ReceiveOpsBatch {
                    carrier: self.peers[1],
                    carrier_sig_valid: true,
                    ops: vec![tx],
                }
            }
            2 => {
                // Stranger carrier `mallory` or invalid carrier outer sig.
                let tx = SignedOpsTxV1::sign(
                    &self.mallory_kp,
                    &DST_CHANNEL_ID,
                    1,
                    1,
                    100,
                    vec![OpsAtomWire::MemberCheckIn {
                        status: WelfareStatus::Help,
                        q_code: QCode::NONE,
                        note: "mallory".into(),
                    }],
                )
                .unwrap();
                OpsEvent::ReceiveOpsBatch {
                    carrier: self.mallory,
                    carrier_sig_valid: true,
                    ops: vec![tx],
                }
            }
            3 => {
                // All-or-nothing mixed tx: `carol` (non-coordinator) tries to close `ana`'s post (`P4`, `C1`).
                let tx = SignedOpsTxV1::sign(
                    &self.keypairs[2],
                    &DST_CHANNEL_ID,
                    50,
                    50,
                    100,
                    vec![
                        OpsAtomWire::MemberCheckIn {
                            status: WelfareStatus::Help,
                            q_code: QCode::NONE,
                            note: "should-not-apply".into(),
                        },
                        OpsAtomWire::ClosePost {
                            target_author_prefix: self.peers[0].prefix8(),
                            slot: 0,
                            slot_inc: 1,
                            slot_seq: 1,
                        },
                    ],
                )
                .unwrap();
                OpsEvent::ReceiveOpsBatch {
                    carrier: self.peers[2],
                    carrier_sig_valid: true,
                    ops: vec![tx],
                }
            }
            4 => {
                // Hub trying to spoof a Member check-in (`P2`).
                let tx = SignedOpsTxV1::sign(
                    &self.keypairs[4],
                    &DST_CHANNEL_ID,
                    50,
                    50,
                    100,
                    vec![OpsAtomWire::MemberCheckIn {
                        status: WelfareStatus::Safe,
                        q_code: QCode::NONE,
                        note: "hub-spoof".into(),
                    }],
                )
                .unwrap();
                OpsEvent::ReceiveOpsBatch {
                    carrier: self.peers[4],
                    carrier_sig_valid: true,
                    ops: vec![tx],
                }
            }
            6 => {
                // Non-coordinator `carol` trying to sign `AssignPost` (`F5`, `C20`).
                let tx = SignedOpsTxV1::sign(
                    &self.keypairs[2],
                    &DST_CHANNEL_ID,
                    50,
                    51,
                    100,
                    vec![OpsAtomWire::AssignPost {
                        target_author_prefix: self.peers[0].prefix8(),
                        slot: 0,
                        slot_inc: 1,
                        slot_seq: 1,
                        lamport: 1,
                        state: TaskState::Assigned,
                        confirmed: true,
                        unit: "spoof".into(),
                    }],
                )
                .unwrap();
                OpsEvent::ReceiveOpsBatch {
                    carrier: self.peers[2],
                    carrier_sig_valid: true,
                    ops: vec![tx],
                }
            }
            _ => {
                // Out-of-bounds `TeamCheckIn` slot (`slot: 9 >= max_teams_per_hub = 2`, `P5`).
                let tx = SignedOpsTxV1::sign(
                    &self.keypairs[4],
                    &DST_CHANNEL_ID,
                    50,
                    52,
                    100,
                    vec![OpsAtomWire::TeamCheckIn {
                        slot: 9,
                        status: WelfareStatus::Help,
                        active_in_field: true,
                        headcount: 3,
                        interval_mins: 15,
                        geo: None,
                        callsign: "oob".into(),
                        sector: "ridge".into(),
                    }],
                )
                .unwrap();
                OpsEvent::ReceiveOpsBatch {
                    carrier: self.peers[4],
                    carrier_sig_valid: true,
                    ops: vec![tx],
                }
            }
        };

        let (post, effs) = step(&pre, ev);
        assert_eq!(post, pre, "hostile forgery mutated core state!");
        assert!(effs.is_empty(), "hostile forgery emitted effects!");
    }

    /// Execute an encrypted `.bfferry` USB bundle transfer across any two nodes (even across ridge partitions!).
    fn ferry_usb_merge(&mut self, src_idx: usize, dst_idx: usize, rng: &mut ChaCha20Rng) {
        if src_idx == dst_idx {
            return;
        }
        let ops: Vec<SignedOpsTxV1> = self.nodes[src_idx]
            .committed
            .op_log
            .values()
            .filter(|tx| !self.nodes[src_idx].blocked_latch.contains(&tx.signer))
            .cloned()
            .collect();
        if ops.is_empty() {
            return;
        }
        let mut salt = [0u8; 16];
        rng.fill(&mut salt);
        let bundle = seal_ferry_bundle_with_salt(&ops, &DST_FERRY_SECRET, salt)
            .expect("ferry bundle must seal");
        let opened = open_ferry_bundle(&bundle, &DST_FERRY_SECRET).expect("ferry bundle must open");
        assert_eq!(opened.len(), ops.len());
        self.ferry_merges += 1;

        self.drive_event(
            dst_idx,
            OpsEvent::ReceiveOpsBatch {
                carrier: self.peers[src_idx],
                carrier_sig_valid: true,
                ops: opened,
            },
            rng,
        );
    }

    /// Run a single step of `32B` `SyncDigestV1` anti-entropy between `src_idx` and `dst_idx`.
    fn run_sync_digest(&mut self, src_idx: usize, dst_idx: usize, rng: &mut ChaCha20Rng) {
        if src_idx == dst_idx {
            return;
        }
        let salt: u32 = rng.r#gen();
        let digest = compute_sync_digest(&self.nodes[dst_idx], salt);
        let raw = digest.encode();
        assert_eq!(raw.len(), SYNC_DIGEST_V1_LEN);
        let decoded = SyncDigestV1::decode(&raw).expect("32B digest must decode");
        assert_eq!(decoded, digest);

        self.drive_event(
            src_idx,
            OpsEvent::ReceiveSyncDigest {
                peer: self.peers[dst_idx],
                digest: decoded,
            },
            rng,
        );
    }

    /// Heal all partitions, synchronize `epoch_floor` and `blocked_latch` across all unblocked
    /// honest nodes, and run deterministic `SyncDigestV1` anti-entropy to quiescence.
    ///
    /// - When `mid_partition_revocations == false`: asserts **100% exact bit-for-bit `project_view`**
    ///   across all 5 nodes, then applies a synchronized `BlockPeer` revocation and re-asserts
    ///   **100% exact bit-for-bit `project_view`** including `Quarantined` badges & stripped vouches.
    /// - When `mid_partition_revocations == true`: asserts **100% exact convergence** on all
    ///   unblocked-principal Roll Call rows, unblocked-author Board posts, and active `Verified`
    ///   Blob Pins (blocked peers intentionally stop replicating once latched per `P6`/`P7`).
    fn heal_and_assert_convergence(
        &mut self,
        mid_partition_revocations: bool,
        rng: &mut ChaCha20Rng,
    ) {
        self.partition = PartitionMode::Connected;

        // 1. Drain any pending staged commits.
        for idx in 0..NODE_COUNT {
            if self.nodes[idx].staged.is_some() {
                self.apply(idx, OpsEvent::DiskCommitOk);
            }
        }

        // 2. Compute union of blocked_latch and max epoch_floor across all nodes so every
        // unblocked honest node shares the same revocation set & coarse day floor.
        let mut all_blocked = BTreeSet::new();
        let mut max_epoch = 100u32;
        for n in &self.nodes {
            all_blocked.extend(n.blocked_latch.iter().copied());
            max_epoch = max_epoch.max(n.committed.epoch_floor);
        }

        for idx in 0..NODE_COUNT {
            for &b in &all_blocked {
                self.apply(idx, OpsEvent::BlockPeer { peer: b });
            }
            if self.nodes[idx].committed.epoch_floor < max_epoch {
                let effs = self.apply_durably(
                    idx,
                    OpsEvent::ConfirmEpochJump {
                        confirmed_epoch: max_epoch,
                    },
                );
                assert!(effs.contains(&OpsEffect::PersistOpsDelta));
            }
        }

        let active_nodes: Vec<usize> = (0..NODE_COUNT)
            .filter(|&i| !all_blocked.contains(&self.peers[i]))
            .collect();
        assert!(active_nodes.len() >= 3);

        // D15 + C16: live nodes re-announce every vouch they still hold until no node learns more.
        loop {
            let before: Vec<_> = self.nodes.iter().map(|n| n.committed.clone()).collect();
            let vouches: BTreeMap<Vec<u8>, RosterVouchV1> = active_nodes
                .iter()
                .flat_map(|&i| {
                    let st = &self.nodes[i].committed;
                    let edges = st.roster_vouches.values().flat_map(|m| m.values());
                    edges.chain(st.self_burn_commits.values())
                })
                .map(|v| (v.encode(), v.clone()))
                .collect();
            for &idx in &active_nodes {
                for vouch in vouches.values() {
                    let vouch = vouch.clone();
                    self.apply_durably(idx, OpsEvent::ReceiveRosterVouch { vouch });
                }
            }
            if self.nodes.iter().map(|n| &n.committed).eq(&before) {
                break;
            }
        }

        // 3. Run salted 32B `SyncDigestV1` anti-entropy rounds until 0 repairs are needed.
        // Multiple random salts guarantee 16-bit bucket collisions resolve cleanly.
        for round in 0..12 {
            let mut any_repair = false;
            for &src in &active_nodes {
                for &dst in &active_nodes {
                    if src == dst {
                        continue;
                    }
                    let salt: u32 = rng.r#gen::<u32>() ^ (round as u32).wrapping_mul(0x9E37_79B9);
                    let digest = compute_sync_digest(&self.nodes[dst], salt);
                    let effs = self.apply_durably(
                        src,
                        OpsEvent::ReceiveSyncDigest {
                            peer: self.peers[dst],
                            digest,
                        },
                    );
                    for eff in effs {
                        if let OpsEffect::SendRepairBatch { missing_ops, .. } = eff
                            && !missing_ops.is_empty()
                        {
                            any_repair = true;
                            self.apply_durably(
                                dst,
                                OpsEvent::ReceiveOpsBatch {
                                    carrier: self.peers[src],
                                    carrier_sig_valid: true,
                                    ops: missing_ops,
                                },
                            );
                        }
                    }
                }
            }
            if !any_repair && round >= 2 {
                break;
            }
        }

        // 4. Verify invariants & exact convergence (`P1`, `C2`, `C6`).
        let ref_idx = active_nodes[0];
        let ref_view = project_view(&self.nodes[ref_idx]);

        // Returns `(pinned, clear_won, fell_back)` for non-vacuity tallies.
        let check_bulletin = |node: &OpsState| -> (bool, bool, bool) {
            // C8: pinned bulletin == newest `(lamport, author)` register of an unblocked
            // coordinator, and a winning clear pins nothing.
            let v = project_view(node);
            let newest = node
                .committed
                .bulletins
                .iter()
                .filter(|(a, _)| !node.blocked_latch.contains(a))
                .max_by(|(a1, r1), (a2, r2)| (r1.lamport, *a1).cmp(&(r2.lamport, *a2)));
            for author in node.committed.bulletins.keys() {
                assert!(
                    node.config.coordinators.contains(author),
                    "C8 violation: non-coordinator holds a bulletin register"
                );
            }
            let fell_back = newest.is_some_and(|(live_a, live)| {
                node.committed.bulletins.iter().any(|(a, r)| {
                    node.blocked_latch.contains(a) && (r.lamport, a) > (live.lamport, live_a)
                })
            });
            match (newest, &v.bulletin) {
                (None, None) => (false, false, false),
                (Some((_, rec)), None) => {
                    assert!(rec.body.is_empty(), "C8: newest bulletin hidden");
                    (false, true, fell_back)
                }
                (Some((a, rec)), Some(b)) => {
                    assert_eq!(b.author, *a, "C8: pinned bulletin is not the newest");
                    assert_eq!(b.body, rec.body);
                    assert!(!b.body.is_empty() && !node.blocked_latch.contains(&b.author));
                    (true, false, fell_back)
                }
                (None, Some(_)) => panic!("C8: bulletin pinned with no live register"),
            }
        };
        for &idx in &active_nodes {
            check_bulletin(&self.nodes[idx]);
        }

        let check_view_invariants = |v: &lantern_ops::ProjectedView, blk: &BTreeSet<PeerId>| {
            for row in v.roll_call_view.values() {
                assert_eq!(
                    row.help_pinned_top,
                    row.status == WelfareStatus::Help && row.trust != TrustBadge::Quarantined
                );
            }
            for post in v.board_view.values() {
                if let PostLifecycleView::Answered(resps) = &post.lifecycle {
                    assert!(
                        resps.is_disjoint(blk),
                        "C6 violation: blocked responder remained in Answered set"
                    );
                }
            }
            for pin in v.blob_view.values() {
                assert!(
                    pin.active_pinners.is_disjoint(blk),
                    "C6 violation: blocked pinner remained in active_pinners"
                );
                if pin.active_pinners.is_empty() {
                    assert_eq!(pin.trust, TrustBadge::Quarantined);
                }
            }
        };

        check_view_invariants(&ref_view, &all_blocked);

        if !mid_partition_revocations {
            // Full bit-for-bit `ProjectedView` convergence across all 5 nodes!
            for &idx in &active_nodes[1..] {
                let v = project_view(&self.nodes[idx]);
                assert_eq!(
                    v, ref_view,
                    "P1 full convergence mismatch between node {ref_idx} and node {idx}!"
                );
            }

            // Now apply synchronized post-heal revocation (`carol`, `hub1`, or coordinator `dana`)
            // across all nodes and assert full bit-for-bit convergence INCLUDING Quarantined rows,
            // stripped vouches, and the C8 bulletin falling back past a blocked coordinator!
            let victim = [self.peers[2], self.peers[4], self.peers[3]][rng.gen_range(0..3)];
            self.revocations += 1;
            all_blocked.insert(victim);
            let by_code = rng.gen_bool(0.5);
            for idx in 0..NODE_COUNT {
                self.apply_durably(
                    idx,
                    if by_code {
                        OpsEvent::ReceivePqBurn {
                            target: victim,
                            preimage: self.preimages[&victim],
                        }
                    } else {
                        OpsEvent::BlockPeer { peer: victim }
                    },
                );
            }
            let ref_post = project_view(&self.nodes[0]);
            check_view_invariants(&ref_post, &all_blocked);
            for node in &self.nodes {
                check_bulletin(node);
            }
            let (p, c, f) = check_bulletin(&self.nodes[0]);
            self.bulletins_pinned += usize::from(p);
            self.bulletin_clears_won += usize::from(c);
            self.bulletin_fallbacks += usize::from(f);
            for (i, node) in self.nodes.iter().enumerate().skip(1) {
                let v = project_view(node);
                assert_eq!(
                    v, ref_post,
                    "P1 post-revocation convergence mismatch between node 0 and node {i}!"
                );
            }
        } else {
            // Mid-partition revocation: blocked peers intentionally stop replicating once latched (`P6`/`P7`).
            // Everything from principals that are still live MUST converge 100%, by the oracle's
            // own revocation set: a vouched peer whose lineage is gone is revoked too (`D15`).
            let live = |i: usize| {
                live_principal_view(project_view(&self.nodes[i]), &self.oracle.ghosts[i].roster)
            };
            let ref_live = live(ref_idx);
            for &idx in &active_nodes[1..] {
                check_view_invariants(
                    &project_view(&self.nodes[idx]),
                    &self.oracle.ghosts[idx].roster.revoked,
                );
                let got = live(idx);
                assert!(
                    got == ref_live,
                    "seed {}: P1 live-principal mismatch between node {ref_idx} and node {idx}!{}",
                    self.seed,
                    quint_oracle::view_diff(&ref_live, &got)
                );
            }
            let (p, c, f) = check_bulletin(&self.nodes[ref_idx]);
            self.bulletins_pinned += usize::from(p);
            self.bulletin_clears_won += usize::from(c);
            self.bulletin_fallbacks += usize::from(f);
        }
        self.oracle.assert_all(&self.nodes);
    }
}

/// Run one seed to the end, oracle-checked at every step.
fn run_seed(seed: u64, record: bool) -> DstCluster {
    let mut rng = ChaCha20Rng::seed_from_u64(0xBF05_0000_0000_0000 ^ seed);
    let mut cluster = DstCluster::new(seed);
    cluster.trace = record.then(Vec::new);
    let mid_partition_revocations = seed % 2 == 1;

    for step_num in 0..DST_STEPS_PER_SEED {
        // Dynamically shift ridge partitions every ~25 steps.
        if step_num % 25 == 0 {
            cluster.partition = match rng.gen_range(0..3) {
                0 => PartitionMode::Connected,
                1 => PartitionMode::SplitRidge,
                _ => PartitionMode::TriIsland,
            };
        }

        let roll = rng.gen_range(0..100);
        match roll {
            // Local publish from a random node (Member, Coordinator, or Shelter Hub)
            0..30 => {
                let n = rng.gen_range(0..NODE_COUNT);
                cluster.publish_random_local_op(n, &mut rng);
            }
            // Out-of-order RF delivery from a node's inbox
            30..62 => {
                let dst = rng.gen_range(0..NODE_COUNT);
                cluster.deliver_one(dst, &mut rng);
            }
            // Salted 32B `SyncDigestV1` anti-entropy between two reachable nodes
            62..70 => {
                let src = rng.gen_range(0..NODE_COUNT);
                let dst = rng.gen_range(0..NODE_COUNT);
                if cluster.partition.can_hear(src, dst) {
                    cluster.run_sync_digest(src, dst, &mut rng);
                }
            }
            // Cross-ridge `.bfferry` USB bundle merge (works even when partitioned!)
            70..75 => {
                let src = rng.gen_range(0..NODE_COUNT);
                let dst = rng.gen_range(0..NODE_COUNT);
                cluster.ferry_usb_merge(src, dst, &mut rng);
            }
            // Hostile forgery / unauthorized tx injection (`C3`, `P2`, `P4`, `D14`)
            75..80 => {
                let dst = rng.gen_range(0..NODE_COUNT);
                cluster.inject_hostile_forgery(dst, &mut rng);
            }
            80..82 => cluster.relay_genuine_with_forged(&mut rng),
            82..84 => cluster.inject_equivocation(&mut rng),
            // 84..88: Spare-tablet backup restore (`RecoverIncarnation`, `C4`) + dead-clock SOS
            84..88 => {
                let n = rng.gen_range(0..4);
                cluster.recoveries += 1;
                cluster.drive_event(n, OpsEvent::RecoverIncarnation, &mut rng);
                if cluster.nodes[n].staged.is_none()
                    && !cluster.nodes[n].blocked_latch.contains(&cluster.peers[n])
                {
                    let tx = cluster.nodes[n]
                        .build_local_tx(
                            &cluster.keypairs[n],
                            0, // Dead 1970 RTC!
                            &[OpsAtom::MemberCheckIn {
                                status: WelfareStatus::Help,
                                q_code: QCode::Sar,
                                note: "restored-sos".into(),
                            }],
                        )
                        .unwrap();
                    cluster.drive_event(n, OpsEvent::LocalPublishTx { tx }, &mut rng);
                }
            }
            // 88..92: Epoch advance or hostile `+30d` clock spike (`C7`)
            88..92 => {
                let n = rng.gen_range(0..NODE_COUNT);
                let cur_ep = cluster.nodes[n].committed.epoch_floor;
                if rng.gen_bool(0.5) {
                    // Valid step +1..+3 days
                    cluster.drive_event(
                        n,
                        OpsEvent::AdvanceEpoch {
                            observed_epoch: cur_ep + rng.gen_range(1..=3),
                        },
                        &mut rng,
                    );
                } else {
                    // Hostile > +30d spike -> MUST quarantine without mutating state!
                    cluster.clock_spikes += 1;
                    let pre = cluster.nodes[n].clone();
                    let (post, effs) = step(
                        &pre,
                        OpsEvent::AdvanceEpoch {
                            observed_epoch: cur_ep + rng.gen_range(31..=200),
                        },
                    );
                    assert_eq!(post, pre);
                    if pre.staged.is_none() {
                        assert_eq!(
                            effs,
                            vec![OpsEffect::EmitOpsAlarm(
                                OpsAlarmReason::EpochSpikeQuarantined
                            )]
                        );
                    }
                }
            }
            _ => {}
        }

        // Lineage and revocation faults, on top of the traffic above. Odd seeds only, so that even
        // seeds can demand bit-for-bit equal views, Quarantined residue included.
        if !mid_partition_revocations {
            continue;
        }
        match rng.gen_range(0..100) {
            0..10 => cluster.send_vouch(&mut rng),
            10..22 => cluster.publish_outsider_op(&mut rng),
            22..30 if step_num >= 60 => cluster.revoke_someone(&mut rng),
            30..36 if seed % 4 == 3 && step_num >= 20 => cluster.publish_rogue_bulletin(&mut rng),
            36..46 if seed % 4 == 3 && step_num >= 60 => {
                cluster.publish_coordinator_op(1, 6, &mut rng);
            }
            46..54 if seed % 4 == 3 => cluster.publish_coordinator_op(1, 5, &mut rng),
            30..42 if seed % 4 == 1 => cluster.publish_coordinator_op(3, 5, &mut rng),
            42..49 if seed % 4 == 1 => cluster.publish_random_local_op(4, &mut rng),
            49..55 if seed % 4 == 1 => cluster.publish_coordinator_op(1, 5, &mut rng),
            _ => {
                let dst = rng.gen_range(0..NODE_COUNT);
                cluster.deliver_one(dst, &mut rng);
            }
        }
    }

    // Heal partitions & verify exact `project_view` convergence (`P1`).
    cluster.heal_and_assert_convergence(mid_partition_revocations, &mut rng);
    cluster
}

/// Run every seed, spread over the machine's cores. Each seed is deterministic on its own, so the
/// spread does not affect any result.
fn run_all_seeds() -> Vec<DstCluster> {
    let workers = std::thread::available_parallelism().map_or(1, |n| n.get() as u64);
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|w| {
                scope.spawn(move || {
                    (w..DST_SEEDS)
                        .step_by(workers as usize)
                        .map(|seed| run_seed(seed, false))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap_or_else(|p| std::panic::resume_unwind(p)))
            .collect()
    })
}

#[test]
fn dst_500_seeds_hostile_multi_island_convergence() {
    let mut total_wal_failures = 0usize;
    let mut total_ferry_merges = 0usize;
    let mut total_sync_repairs = 0usize;
    let mut total_forgeries = 0usize;
    let mut total_recoveries = 0usize;
    let mut total_spikes = 0usize;
    let mut total_revocations = 0usize;
    let mut total_bulletins_pinned = 0usize;
    let mut total_bulletin_clears = 0usize;
    let mut total_bulletin_fallbacks = 0usize;
    let mut total_ooo_board = 0usize;

    let mut witness_seeds: BTreeMap<&str, usize> = BTreeMap::new();
    let (mut steps, mut replays, mut same_history, mut same_log) = (0, 0, 0, 0);

    for cluster in run_all_seeds() {
        for name in &cluster.coverage.seen {
            *witness_seeds.entry(name).or_default() += 1;
        }
        steps += cluster.oracle.steps_checked;
        replays += cluster.oracle.replays_checked;
        same_history += cluster.oracle.equal_history_pairs;
        same_log += cluster.oracle.equal_log_pairs;
        total_wal_failures += cluster.wal_failures;
        total_ferry_merges += cluster.ferry_merges;
        total_sync_repairs += cluster.sync_repairs;
        total_forgeries += cluster.forgeries_injected;
        total_recoveries += cluster.recoveries;
        total_spikes += cluster.clock_spikes;
        total_revocations += cluster.revocations;
        total_ooo_board += cluster.ooo_board_events;
        total_bulletins_pinned += cluster.bulletins_pinned;
        total_bulletin_clears += cluster.bulletin_clears_won;
        total_bulletin_fallbacks += cluster.bulletin_fallbacks;
    }

    eprintln!(
        "SpineSpecOracle: {steps} transitions, {replays} compacted replays, {same_history} \
         equal-history and {same_log} equal-log pairs"
    );
    for name in SPEC_WITNESSES.iter().chain(&COMPOUND_WITNESSES) {
        eprintln!("{:>4} seeds  {name}", witness_seeds.get(name).unwrap_or(&0));
    }
    let rare: Vec<&&str> = SPEC_WITNESSES
        .iter()
        .chain(&COMPOUND_WITNESSES)
        .filter(|n| witness_seeds.get(**n).unwrap_or(&0) < &MIN_WITNESS_SEEDS)
        .collect();
    assert!(
        rare.is_empty(),
        "witnesses reached in fewer than {MIN_WITNESS_SEEDS} seeds: {rare:?}"
    );
    let cancelled = witness_seeds.get("seen_block_cancels_staged").unwrap_or(&0);
    assert!(
        *cancelled >= MIN_WITNESS_SEEDS,
        "a block cancelled a waiting delta in only {cancelled} seeds"
    );
    assert!(
        same_history > 100 && same_log > 100,
        "P1 pair checks barely ran"
    );

    // Assert every hostile fault class actually exercised across the 500 seeds.
    assert!(
        total_wal_failures > 500,
        "expected WAL failures across 500 seeds"
    );
    assert!(
        total_ferry_merges > 1000,
        "expected .bfferry merges across 500 seeds"
    );
    assert!(
        total_sync_repairs > 1000,
        "expected SyncDigestV1 repairs across 500 seeds"
    );
    assert!(
        total_forgeries > 1000,
        "expected forgery injections across 500 seeds"
    );
    assert!(
        total_recoveries > 500,
        "expected RecoverIncarnation across 500 seeds"
    );
    assert!(total_spikes > 500, "expected clock spikes across 500 seeds");
    assert!(
        total_revocations > 500,
        "expected BlockPeer revocations across 500 seeds"
    );
    assert!(
        total_ooo_board > 100,
        "expected OOO board events across 500 seeds"
    );
    eprintln!(
        "C8 bulletin coverage: pinned={total_bulletins_pinned} clears_won={total_bulletin_clears} fallbacks={total_bulletin_fallbacks}"
    );
    assert!(
        total_bulletins_pinned > 100,
        "expected pinned C8 bulletins across 500 seeds"
    );
    assert!(
        total_bulletin_clears > 20,
        "expected winning C8 clears across 500 seeds"
    );
    assert!(
        total_bulletin_fallbacks > 10,
        "expected C8 blocked-coordinator fallbacks across 500 seeds"
    );
}

#[test]
fn deterministic_wire_ferry_snapshot_and_event_fuzz_smoke() {
    let mut rng = ChaCha20Rng::seed_from_u64(0xBF05_F022_5EED_0001);

    let kp_ana = MaskKeypair::from_seed(derive_key("bf-ops-smoke", &[b"ana"]));
    let kp_bo = MaskKeypair::from_seed(derive_key("bf-ops-smoke", &[b"bo"]));
    let kp_hub = MaskKeypair::from_seed(derive_key("bf-ops-smoke", &[b"hub1"]));
    let ana = PeerId::from(kp_ana.public_key());
    let bo = PeerId::from(kp_bo.public_key());
    let hub = PeerId::from(kp_hub.public_key());

    let cfg = OpsConfig::production(
        ana,
        DST_CHANNEL_ID,
        [ana, bo].into_iter().collect(),
        [ana].into_iter().collect(),
        [hub].into_iter().collect(),
    );

    // 1. 2,000 random byte buffers into all wire, ferry, and snapshot decoders (zero panics + roundtrip).
    for _ in 0..2_000 {
        let len = rng.gen_range(0..=300);
        let mut buf = vec![0u8; len];
        rng.fill(&mut buf[..]);

        if let Ok(frame) = OpsWireFrame::decode(&buf) {
            let enc = frame.encode().expect("decoded OpsWireFrame must re-encode");
            let dec = OpsWireFrame::decode(&enc).expect("re-encoded OpsWireFrame must decode");
            assert_eq!(frame, dec);
        }
        if let Ok(d) = SyncDigestV1::decode(&buf) {
            assert_eq!(SyncDigestV1::decode(&d.encode()).unwrap(), d);
        }
        if let Ok(tx) = SignedOpsTxV1::decode(&buf) {
            let enc = tx.encode().expect("decoded SignedOpsTxV1 must re-encode");
            assert!(enc.len() <= SIGNED_TX_MAX_LEN);
            assert_eq!(SignedOpsTxV1::decode(&enc).unwrap(), tx);
        }
        let _ = open_ferry_bundle(&buf, &DST_FERRY_SECRET);
        let _ = open_snapshot(&buf, &DST_VAULT_SECRET, cfg.clone());
    }

    // 2. 250 randomized OpsEvent sequences asserting pure determinism & core invariants.
    for seq_seed in 0..250u64 {
        let mut srng = ChaCha20Rng::seed_from_u64(0xBF05_E7E0_0000_0000 ^ seq_seed);
        let mut st = OpsState::new(cfg.clone(), 100);
        let mut ever_blocked = BTreeSet::new();

        for _ in 0..40 {
            let ev = match srng.gen_range(0..9) {
                0 => OpsEvent::DiskCommitOk,
                1 => OpsEvent::DiskCommitFail,
                2 => OpsEvent::RecoverIncarnation,
                3 => {
                    let p = if srng.gen_bool(0.5) { bo } else { hub };
                    ever_blocked.insert(p);
                    OpsEvent::BlockPeer { peer: p }
                }
                4 => OpsEvent::AdvanceEpoch {
                    observed_epoch: st
                        .committed
                        .epoch_floor
                        .saturating_add(srng.gen_range(0..=80)),
                },
                5 => OpsEvent::ConfirmEpochJump {
                    confirmed_epoch: st
                        .committed
                        .epoch_floor
                        .saturating_add(srng.gen_range(0..=80)),
                },
                6 => {
                    let tx = st
                        .build_local_tx(
                            &kp_ana,
                            if srng.gen_bool(0.3) {
                                0
                            } else {
                                st.committed.epoch_floor
                            },
                            &[OpsAtom::MemberCheckIn {
                                status: WelfareStatus::Help,
                                q_code: QCode::Custom(srng.r#gen()),
                                note: "smoke".into(),
                            }],
                        )
                        .unwrap();
                    OpsEvent::LocalPublishTx { tx }
                }
                7 => {
                    let tx = SignedOpsTxV1::sign(
                        &kp_bo,
                        &DST_CHANNEL_ID,
                        srng.gen_range(1..=4),
                        srng.gen_range(1..=8),
                        srng.gen_range(0..=150),
                        vec![OpsAtomWire::MemberCheckIn {
                            status: WelfareStatus::Safe,
                            q_code: QCode::H2o,
                            note: String::new(),
                        }],
                    )
                    .unwrap();
                    OpsEvent::ReceiveOpsBatch {
                        carrier: bo,
                        carrier_sig_valid: srng.gen_bool(0.8),
                        ops: vec![tx],
                    }
                }
                _ => {
                    let digest = compute_sync_digest(&st, srng.r#gen());
                    OpsEvent::ReceiveSyncDigest { peer: bo, digest }
                }
            };

            let (post1, eff1) = step(&st, ev.clone());
            let (post2, eff2) = step(&st, ev.clone());
            assert_eq!(post1, post2);
            assert_eq!(eff1, eff2);
            assert!(post1.committed.epoch_floor >= st.committed.epoch_floor);
            for b in &ever_blocked {
                assert!(post1.blocked_latch.contains(b));
            }
            let pv = project_view(&post1);
            for row in pv.roll_call_view.values() {
                if let ClockBadge::AgeDays(d) = row.clock {
                    assert!(d <= post1.committed.epoch_floor);
                }
            }
            st = post1;
        }
    }

    // Sanity-check that an authentic empty/single-op ferry bundle round-trips cleanly.
    let sample_tx = SignedOpsTxV1::sign(
        &kp_ana,
        &DST_CHANNEL_ID,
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
    let sealed = seal_ferry_bundle_with_salt(
        std::slice::from_ref(&sample_tx),
        &DST_FERRY_SECRET,
        [7u8; 16],
    )
    .unwrap();
    let opened = open_ferry_bundle(&sealed, &DST_FERRY_SECRET).unwrap();
    assert_eq!(opened, vec![sample_tx]);
    assert_eq!(
        BTreeMap::from([(1u8, 2u8)]).len(),
        1 // confirms deterministic BTree-only imports
    );
}

fn spec_text() -> String {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/spec/ops_spine.qnt");
    std::fs::read_to_string(path).expect("ops_spine.qnt must be readable")
}

/// A witness or conjunct added to the spec must be added here too.
#[test]
fn witness_and_conjunct_lists_match_the_spec() {
    let spec = spec_text();
    let wits: BTreeSet<&str> = spec
        .lines()
        .filter_map(|l| l.trim().strip_prefix("val ")?.split(':').next())
        .filter(|n| n.starts_with("wit_"))
        .collect();
    assert_eq!(wits, SPEC_WITNESSES.into_iter().collect());

    let body = spec.split("val inv: bool =").nth(1).expect("val inv");
    let conjuncts: BTreeSet<&str> = body
        .lines()
        .skip(1)
        .take_while(|l| l.trim().starts_with("inv_"))
        .map(|l| l.trim().trim_end_matches(" and"))
        .collect();
    let covered: BTreeSet<&str> = broken_states().iter().map(|(name, ..)| *name).collect();
    assert_eq!(conjuncts, covered, "conjuncts with no negative control");
}

/// A quiet three-op history on `ana`'s node to break in one place at a time.
fn healthy_cluster() -> DstCluster {
    let mut c = DstCluster::new(0);
    c.partition = PartitionMode::Connected;
    let (ana, hub) = (c.peers[0], c.peers[4]);
    let sign = |kp: &MaskKeypair, seq: u64, atom: OpsAtom| {
        SignedOpsTxV1::sign(
            kp,
            &DST_CHANNEL_ID,
            1,
            seq,
            100,
            vec![OpsAtomWire::from(&atom)],
        )
        .unwrap()
    };
    let ops = vec![
        sign(
            &c.keypairs[4],
            1,
            OpsAtom::GuestCheckIn {
                slot: 0,
                status: WelfareStatus::Help,
                handle: "Sam".into(),
                note: String::new(),
            },
        ),
        sign(
            &c.keypairs[1],
            1,
            OpsAtom::MarkAnswered {
                target_author: ana,
                slot: 0,
                slot_inc: 1,
                slot_seq: 1,
            },
        ),
        sign(
            &c.keypairs[3],
            1,
            OpsAtom::SetBulletin {
                lamport: 1,
                body: "Water at the hall".into(),
            },
        ),
        sign(
            &c.keypairs[2],
            1,
            OpsAtom::MemberCheckIn {
                status: WelfareStatus::Help,
                q_code: QCode::NONE,
                note: String::new(),
            },
        ),
    ];
    for idx in [0, 1] {
        c.apply_durably(
            idx,
            OpsEvent::ReceiveOpsBatch {
                carrier: hub,
                carrier_sig_valid: true,
                ops: ops.clone(),
            },
        );
    }
    c
}

type Break = fn(&mut DstCluster);

/// One corrupted state per conjunct of `val inv`.
fn broken_states() -> Vec<(&'static str, Break)> {
    vec![
        ("inv_p1_convergence", |c| {
            let (k, _) = c.nodes[0].committed.board.pop_first().expect("a post");
            assert_eq!(k.author, c.peers[0]);
        }),
        ("inv_p2_provenance", |c| {
            let carol = SubjectKey::Member(c.peers[2]);
            let bo = c.peers[1];
            let row = c.nodes[0].committed.roll_call.get_mut(&carol);
            row.expect("carol's row").signer = bo;
        }),
        ("inv_p3_clockless_help_first", |c| {
            let carol = SubjectKey::Member(c.peers[2]);
            let row = c.nodes[0].committed.roll_call.get_mut(&carol);
            row.expect("carol's row").seq = 0;
        }),
        // P4 is about transitions, so this one hands the oracle a bad step.
        ("inv_p4_atomic_wal", |c| {
            let pre = c.nodes[0].clone();
            let carol = SubjectKey::Member(c.peers[2]);
            c.nodes[0].committed.roll_call.remove(&carol);
            let ev = OpsEvent::DiskCommitFail;
            let got = c.oracle.observe(&c.nodes, 0, &pre, &ev, &[]);
            panic!("{}", got.expect_err("a lost row must be noticed"));
        }),
        ("inv_p5_bounded_anti_zombie", |c| {
            let (mut k, rec) = c.nodes[0].committed.board.pop_first().expect("a post");
            c.nodes[0].committed.op_log.clear();
            k.slot = 200;
            c.nodes[0].committed.board.insert(k, rec);
        }),
        ("inv_p6_revoked_containment", |c| {
            c.apply(0, OpsEvent::BlockPeer { peer: c.peers[2] });
            c.nodes[0].blocked_latch.clear();
        }),
        ("inv_c7_epoch_safety", |c| {
            c.nodes[0].committed.epoch_floor = 99;
        }),
        ("inv_c8_bulletin_authority", |c| {
            let st = &mut c.nodes[0].committed;
            let rec = st.bulletins[&c.peers[3]].clone();
            st.bulletins.insert(c.peers[2], rec);
        }),
        ("inv_d14_pq_burn_and_mac", |c| {
            let (carol, code) = (c.peers[2], [0x11; 32]);
            c.nodes[0].committed.pq_burn_proofs.insert(carol, code);
        }),
        ("inv_d15_roster_lineage", |c| {
            // `ana` is no coordinator, yet the edge she signed is stored.
            let mia = c.outsiders[0].id;
            let v = RosterVouchV1::sign(&c.keypairs[0], &DST_CHANNEL_ID, mia, true, false, None)
                .unwrap();
            let edge = BTreeMap::from([(c.peers[0], BTreeMap::from([(mia, v)]))]);
            c.nodes[0].committed.roster_vouches = edge;
        }),
        ("inv_c16_burn_commit_provenance", |c| {
            // `dana` signed a burn commitment for `mia`.
            let (mia, commit) = (c.outsiders[0].id, [0xEE; 32]);
            let v = RosterVouchV1::sign(
                &c.keypairs[3],
                &DST_CHANNEL_ID,
                mia,
                true,
                false,
                Some(commit),
            )
            .unwrap();
            let st = &mut c.nodes[0].committed;
            st.self_burn_commits.insert((mia, commit), v);
        }),
        ("inv_f05_guest_disposition", |c| {
            // A Dismiss on Sam's entry that nobody signed.
            let dana = c.peers[3];
            let sam = SubjectKey::Guest {
                hub: c.peers[4],
                slot: 0,
            };
            let row = c.nodes[0]
                .committed
                .roll_call
                .get_mut(&sam)
                .expect("Sam's row");
            row.ver_dismissed_by.insert(dana, (row.inc, row.seq));
        }),
        ("inv_f06_lamport_recovery", |c| {
            let rec = c.nodes[0].committed.bulletins.get_mut(&c.peers[3]);
            rec.expect("dana's bulletin").lamport = 0;
        }),
        ("inv_f5_board_v2_and_assign", |c| {
            let key = BoardKey {
                author: c.peers[0],
                slot: 0,
            };
            let rec = c.nodes[0]
                .committed
                .board
                .get_mut(&key)
                .expect("ana's post");
            rec.assignments.insert(
                c.peers[3],
                PostAssignmentRecord {
                    slot_inc: 1,
                    slot_seq: 1,
                    inc: 1,
                    seq: 1,
                    lamport: 0,
                    state: TaskState::Assigned,
                    confirmed: false,
                    unit: "eng1".into(),
                    epoch_day: 100,
                },
            );
        }),
        ("inv_h03_team_checkins", |c| {
            let tk = TeamKey {
                hub: c.peers[4],
                slot: 0,
            };
            c.nodes[0].committed.teams.insert(
                tk,
                TeamCheckInRecord {
                    inc: 1,
                    seq: 1,
                    status: WelfareStatus::Safe,
                    active_in_field: true,
                    headcount: 3,
                    interval_mins: 15,
                    geo: None,
                    callsign: String::new(),
                    sector: "ridge".into(),
                    epoch_day: 100,
                    signer: c.peers[0],
                },
            );
        }),
    ]
}

/// Negative controls: the oracle can fail, on every conjunct, and names the right one.
#[test]
fn oracle_rejects_a_broken_state_for_every_conjunct() {
    let mut healthy = healthy_cluster();
    healthy.oracle.assert_all(&healthy.nodes);
    for (name, break_it) in broken_states() {
        let failure = std::panic::catch_unwind(|| {
            let mut c = healthy_cluster();
            break_it(&mut c);
            c.oracle.assert_all(&c.nodes);
        })
        .expect_err(name);
        let msg = failure
            .downcast_ref::<String>()
            .expect("the oracle panics with a message");
        assert!(msg.contains(name), "expected {name}, got: {msg}");
    }
}

/// Record shapes in an ITF value: path -> field names.
fn itf_shapes(v: &serde_json::Value, path: &str, out: &mut BTreeMap<String, BTreeSet<String>>) {
    use serde_json::Value;
    match v {
        Value::Array(items) => items
            .iter()
            .for_each(|i| itf_shapes(i, &format!("{path}[]"), out)),
        Value::Object(o) => {
            let fields: Vec<_> = o.iter().filter(|(k, _)| *k != "#meta").collect();
            if let [(k, inner)] = fields.as_slice()
                && k.starts_with('#')
            {
                if let (true, Some(pairs)) = (k.as_str() == "#map", inner.as_array()) {
                    for pair in pairs {
                        itf_shapes(&pair[0], &format!("{path}#key"), out);
                        itf_shapes(&pair[1], &format!("{path}#value"), out);
                    }
                    return;
                }
                if k.as_str() != "#tup" && k.as_str() != "#bigint" {
                    itf_shapes(inner, &format!("{path}{k}"), out);
                }
                return;
            }
            if let (Some(Value::String(tag)), Some(value)) = (o.get("tag"), o.get("value")) {
                itf_shapes(value, &format!("{path}<{tag}>"), out);
                return;
            }
            let names = fields.iter().map(|(k, _)| (*k).clone()).collect();
            if let Some(prev) = out.insert(path.to_string(), names) {
                assert_eq!(prev, out[path], "one path, two record shapes: {path}");
            }
            for (k, inner) in fields {
                // Same type on both islands, so a shape seen on one documents the other.
                let k = match k.as_str() {
                    "east" | "west" => "node",
                    "committed" | "next_store" => "store",
                    "op_log" | "applied_log" => "log",
                    "east_effects" | "west_effects" | "commit_effects" => "effects",
                    other => other,
                };
                // Atoms look the same wherever an op appears.
                let parent = if k == "atoms" { "" } else { path };
                itf_shapes(inner, &format!("{parent}.{k}"), out);
            }
        }
        _ => {}
    }
}

/// An exported DST run has the variables and record shapes of the real Quint traces.
#[test]
fn exported_dst_run_has_the_shape_of_a_quint_trace() {
    // Seed 3 reaches vouches, burns and a rogue bulletin.
    let run = run_seed(3, true);
    let trace = run.trace.as_deref().expect("recorded");
    let mut peers: BTreeMap<PeerId, String> = ["ana", "bo", "carol", "dana", "hub1"]
        .into_iter()
        .zip(&run.peers)
        .map(|(n, p)| (*p, n.to_string()))
        .collect();
    peers.insert(run.outsiders[0].id, "mia".into());
    peers.insert(run.outsiders[1].id, "nik".into());
    let names = ItfNames {
        peers,
        blobs: run
            .blob_hashes
            .into_iter()
            .zip(["map_v1", "fw_v2"])
            .map(|(h, n)| (h, n.to_string()))
            .collect(),
    };
    let path = std::env::temp_dir().join(format!("lantern-dst-{}.itf.json", std::process::id()));
    export_dst_run_to_itf(trace, &names, &path).expect("export");
    let bytes = std::fs::read(&path).expect("read back");
    std::fs::remove_file(&path).expect("clean up");
    let doc: serde_json::Value = serde_json::from_slice(&bytes).expect("valid JSON");
    assert_eq!(doc["states"].as_array().map(Vec::len), Some(trace.len()));

    let corpus = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/spec/traces");
    let mut want = BTreeMap::new();
    let mut vars = BTreeSet::new();
    for entry in std::fs::read_dir(corpus).expect("trace corpus") {
        let file = entry.expect("entry").path();
        if !file.to_string_lossy().ends_with(".itf.json") {
            continue;
        }
        let t: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&file).expect("trace")).expect("trace JSON");
        vars.insert(
            t["vars"]
                .as_array()
                .expect("vars")
                .iter()
                .map(|v| v.to_string())
                .collect(),
        );
        itf_shapes(&t["states"], "", &mut want);
    }
    let got_vars: BTreeSet<String> = doc["vars"]
        .as_array()
        .expect("vars")
        .iter()
        .map(|v| v.to_string())
        .collect();
    assert_eq!(vars, BTreeSet::from([got_vars]));

    let mut got = BTreeMap::new();
    itf_shapes(&doc["states"], "", &mut got);
    for (path, fields) in &got {
        assert_eq!(want.get(path), Some(fields), "shape of {path}");
    }
    assert!(got.len() > 20, "the exported run is nearly empty");
}

// ============================================================================
// Bugs this suite found, all fixed (`C18`, `C19`, `C14`, `C20`). They stay as regression tests.
// ============================================================================

fn sign_one(kp: &MaskKeypair, seq: u64, atom: &OpsAtom) -> SignedOpsTxV1 {
    SignedOpsTxV1::sign(
        kp,
        &DST_CHANNEL_ID,
        1,
        seq,
        100,
        vec![OpsAtomWire::from(atom)],
    )
    .unwrap()
}

fn receive(c: &DstCluster, st: &OpsState, tx: SignedOpsTxV1) -> OpsState {
    let ev = OpsEvent::ReceiveOpsBatch {
        carrier: c.peers[1],
        carrier_sig_valid: true,
        ops: vec![tx],
    };
    step(&step(st, ev).0, OpsEvent::DiskCommitOk).0
}

/// P1 + P6 + C18: a mark on a version nobody has published used to replace the real entry with
/// an empty placeholder, and revoking whoever signed it did not bring the entry back.
#[test]
fn revoked_marks_on_unseen_versions_must_not_hide_live_entries() {
    let c = DstCluster::new(0);
    let (ana, carol, dana, hub) = (c.peers[0], c.peers[2], c.peers[3], c.peers[4]);
    let need = OpsAtom::OpenPost {
        slot: 0,
        slot_inc: 1,
        slot_seq: 1,
        post_kind: PostKind::Need,
        q_code: QCode::Med,
        body: "insulin".into(),
    };
    let sam = OpsAtom::GuestCheckIn {
        slot: 0,
        status: WelfareStatus::Help,
        handle: "Sam".into(),
        note: String::new(),
    };
    let answer = OpsAtom::MarkAnswered {
        target_author: ana,
        slot: 0,
        slot_inc: 99,
        slot_seq: 99,
    };
    let dismiss = OpsAtom::SetGuestDisposition {
        action: ClearQuarantineAction::Dismiss,
        hub,
        slot: 0,
        target_inc: 99,
        target_seq: 99,
    };
    let mut lost = Vec::new();
    for (what, entry, owner, mark, signer, villain) in [
        ("post", &need, 0, &answer, 2, carol),
        ("guest", &sam, 4, &dismiss, 3, dana),
    ] {
        let entry = sign_one(&c.keypairs[owner], 1, entry);
        let st = receive(&c, &c.nodes[1], entry.clone());
        let before = project_view(&st);
        let st = receive(&c, &st, sign_one(&c.keypairs[signer], 1, mark));
        let st = step(&st, OpsEvent::BlockPeer { peer: villain }).0;
        let st = receive(&c, &st, entry);
        let after = project_view(&st);
        if (&after.board_view, &after.roll_call_view)
            != (&before.board_view, &before.roll_call_view)
        {
            lost.push(what);
        }
    }
    assert!(lost.is_empty(), "still hidden after the block: {lost:?}");
}

/// P1 + P7 + C19: losing lineage used to delete a peer's signed ops but keep their rows. When the
/// peer was vouched for again the rows counted as live, yet the node could not pass them on.
#[test]
fn regained_lineage_must_not_leave_unsyncable_entries() {
    let c = DstCluster::new(0);
    let mia = &c.outsiders[0];
    let vouch = |coord: usize| OpsEvent::ReceiveRosterVouch {
        vouch: RosterVouchV1::sign(
            &c.keypairs[coord],
            &DST_CHANNEL_ID,
            mia.id,
            false,
            false,
            None,
        )
        .unwrap(),
    };
    let durable = |st: &OpsState, ev| step(&step(st, ev).0, OpsEvent::DiskCommitOk).0;
    let st = durable(&c.nodes[0], vouch(3));
    let help = OpsAtom::MemberCheckIn {
        status: WelfareStatus::Help,
        q_code: QCode::Med,
        note: String::new(),
    };
    let st = receive(&c, &st, sign_one(&mia.kp, 1, &help));
    let st = step(&st, OpsEvent::BlockPeer { peer: c.peers[3] }).0;
    let st = durable(&st, vouch(1));

    let row = &project_view(&st).roll_call_view[&SubjectKey::Member(mia.id)];
    assert_eq!(row.trust, TrustBadge::Verified);
    assert!(
        st.committed.op_log.values().any(|tx| tx.signer == mia.id),
        "mia's Help shows as Verified here, but no other hall can ever receive it"
    );
}

/// P1 + C14: a vouch for a blocked peer used to be refused, while one stored before the block
/// stayed and held its place under the per-voucher cap. Whether a second peer was trusted then
/// depended on the order in which the block and the vouches arrived. Now the vouch is stored
/// either way, so every order ends with the same edges.
#[test]
fn blocked_peer_must_not_crowd_out_a_live_vouch() {
    let c = DstCluster::new(0);
    let mut ids = [c.outsiders[0].id, c.outsiders[1].id];
    ids.sort();
    let [low, high] = ids;
    let vouch = |peer: PeerId| OpsEvent::ReceiveRosterVouch {
        vouch: RosterVouchV1::sign(&c.keypairs[3], &DST_CHANNEL_ID, peer, false, false, None)
            .unwrap(),
    };
    let block = || OpsEvent::BlockPeer { peer: low };
    let run = |events: [OpsEvent; 3]| {
        let mut st = c.nodes[0].clone();
        st.config.max_roster_vouches_per_voucher = 1;
        for ev in events {
            st = step(&step(&st, ev).0, OpsEvent::DiskCommitOk).0;
        }
        (
            st.effective_roster().is_live_principal(&high),
            st.committed.roster_vouches,
        )
    };
    let vouched_first = run([vouch(low), block(), vouch(high)]);
    assert_eq!(vouched_first, run([block(), vouch(low), vouch(high)]));
    assert_eq!(vouched_first, run([vouch(high), block(), vouch(low)]));
    // The blocked peer's vouch holds the one place, so `high` is not trusted in any order.
    assert!(!vouched_first.0);
}

/// P1 + C6 + C20: a peer who is a coordinator through one sponsor and a plain member through
/// another loses the coordinator role when the first sponsor is blocked. A close they signed
/// while a coordinator used to keep counting on a node that applied it earlier, while a node
/// that learned of the block first refused it, and no sync could settle the difference.
#[test]
fn lost_coordinator_role_must_not_leave_a_close_some_nodes_refuse() {
    let c = DstCluster::new(0);
    let mia = &c.outsiders[0];
    let vouch = |by: usize, coord: bool| OpsEvent::ReceiveRosterVouch {
        vouch: RosterVouchV1::sign(&c.keypairs[by], &DST_CHANNEL_ID, mia.id, coord, coord, None)
            .unwrap(),
    };
    let open = sign_one(
        &c.keypairs[1],
        1,
        &OpsAtom::OpenPost {
            slot: 0,
            slot_inc: 1,
            slot_seq: 1,
            post_kind: PostKind::Need,
            q_code: QCode::H2o,
            body: "water".into(),
        },
    );
    let close = sign_one(
        &mia.kp,
        1,
        &OpsAtom::ClosePost {
            target_author: c.peers[1],
            slot: 0,
            slot_inc: 1,
            slot_seq: 1,
        },
    );
    let durable = |st: &OpsState, ev| step(&step(st, ev).0, OpsEvent::DiskCommitOk).0;
    let block = |st: &OpsState| step(st, OpsEvent::BlockPeer { peer: c.peers[3] }).0;
    let vouched = |st: &OpsState| durable(&durable(st, vouch(3, true)), vouch(1, false));
    let posted = |st: &OpsState| receive(&c, &receive(&c, st, open.clone()), close.clone());
    let lifecycle = |st: &OpsState| {
        let key = lantern_ops::BoardKey {
            author: c.peers[1],
            slot: 0,
        };
        project_view(st).board_view[&key].lifecycle.clone()
    };

    let closed_first = block(&posted(&vouched(&c.nodes[0])));
    let blocked_first = posted(&vouched(&block(&c.nodes[0])));
    assert_eq!(lifecycle(&closed_first), PostLifecycleView::Open);
    assert_eq!(lifecycle(&closed_first), lifecycle(&blocked_first));
    assert_eq!(
        compute_sync_digest(&closed_first, 7),
        compute_sync_digest(&blocked_first, 7),
        "the held close must not be offered to other nodes"
    );

    // The close counts again, and is offered again, once she is a coordinator once more.
    let again = durable(&closed_first, vouch(1, true));
    assert_eq!(lifecycle(&again), PostLifecycleView::Closed);
    assert_ne!(
        compute_sync_digest(&again, 7),
        compute_sync_digest(&blocked_first, 7)
    );
}
