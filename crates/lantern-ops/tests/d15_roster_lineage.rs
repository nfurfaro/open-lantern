//! `D15` lineage-bound roster revocation + `D16` durable vouch edges (pure core).
//!
//! Cast (neutral placeholders): `north` is the local node; `east` and `west` are Desk-anchored
//! coordinator Hubs; `mallory` is a sockpuppet key minted by a stolen `east`; `south` is a Hub
//! that only `east` vouched for.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use lantern_crypto::{MaskKeypair, derive_key, derive_pq_burn_commit};
use lantern_ops::{
    ClearQuarantineAction, MAX_ROSTER_VOUCHES_PER_VOUCHER, MAX_SELF_BURN_COMMITS_PER_PEER, OpsAtom,
    OpsAtomWire, OpsConfig, OpsEffect, OpsEvent, OpsState, PeerId, QCode, RosterVouchV1,
    SignedOpsTxV1, SubjectKey, TrustBadge, WelfareStatus, WireError, compute_repair_ops,
    compute_sync_digest, open_snapshot, project_view, seal_committed_snapshot, step,
};

#[path = "common/quint_oracle.rs"]
mod quint_oracle;

use quint_oracle::{SpecAnchors, SpineSpecOracle};

const CH: [u8; 16] = *b"pine-ridge-lin01";
const DAY: u32 = 20_650;

struct Cast {
    north: PeerId,
    east_kp: MaskKeypair,
    east: PeerId,
    west_kp: MaskKeypair,
    west: PeerId,
    mallory_kp: MaskKeypair,
    mallory: PeerId,
    south_kp: MaskKeypair,
    south: PeerId,
    east_preimage: [u8; 32],
}

fn kp(label: &str) -> (MaskKeypair, PeerId) {
    let kp = MaskKeypair::from_seed(derive_key("pine-ridge-d15-kp", &[label.as_bytes()]));
    let id = PeerId::from(kp.public_key());
    (kp, id)
}

impl Cast {
    fn new() -> Self {
        let (_, north) = kp("north");
        let (east_kp, east) = kp("east");
        let (west_kp, west) = kp("west");
        let (mallory_kp, mallory) = kp("mallory");
        let (south_kp, south) = kp("south");
        Self {
            north,
            east_kp,
            east,
            west_kp,
            west,
            mallory_kp,
            mallory,
            south_kp,
            south,
            east_preimage: derive_key("pine-ridge-d15-burn", &[b"east"]),
        }
    }

    /// `north`'s anchors: itself, `east`, `west` (all coordinator Hubs). `east` has a PQ commit.
    fn north_state(&self) -> OpsState {
        let anchors = BTreeSet::from([self.north, self.east, self.west]);
        let cfg = OpsConfig::production(self.north, CH, anchors.clone(), anchors.clone(), anchors);
        let mut st = OpsState::new(cfg, DAY);
        st.config.pq_burn_commits.insert(
            self.east,
            derive_pq_burn_commit(self.east.as_bytes(), &self.east_preimage),
        );
        st
    }

    fn vouch(&self, by: &MaskKeypair, peer: PeerId, is_coord: bool) -> RosterVouchV1 {
        RosterVouchV1::sign(by, &CH, peer, is_coord, is_coord, None).unwrap()
    }
}

fn commit(state: &OpsState, event: OpsEvent) -> (OpsState, Vec<OpsEffect>) {
    let (s1, mut eff) = step(state, event);
    if s1.staged.is_some() {
        assert!(eff.contains(&OpsEffect::PersistOpsDelta));
        let (s2, eff2) = step(&s1, OpsEvent::DiskCommitOk);
        eff.extend(eff2);
        return (s2, eff);
    }
    (s1, eff)
}

fn apply_all(mut st: OpsState, events: &[OpsEvent]) -> OpsState {
    for ev in events {
        st = commit(&st, ev.clone()).0;
    }
    st
}

fn checkin(kp: &MaskKeypair, seq: u64, status: WelfareStatus) -> SignedOpsTxV1 {
    let atoms = [OpsAtom::MemberCheckIn {
        status,
        q_code: QCode::Med,
        note: "pine ridge".into(),
    }];
    let wire: Vec<OpsAtomWire> = atoms.iter().map(OpsAtomWire::from).collect();
    SignedOpsTxV1::sign(kp, &CH, 1, seq, DAY, wire).unwrap()
}

fn batch(carrier: PeerId, tx: SignedOpsTxV1) -> OpsEvent {
    OpsEvent::ReceiveOpsBatch {
        carrier,
        carrier_sig_valid: true,
        ops: vec![tx],
    }
}

fn burn_east(c: &Cast) -> OpsEvent {
    OpsEvent::ReceivePqBurn {
        target: c.east,
        preimage: c.east_preimage,
    }
}

/// Observable outcome that must agree across replicas / arrival orders (`P1`): the projected
/// view minus quarantined residue, and the set of live principals.
///
/// Two things are deliberately excluded, both inherited unchanged from `BlockPeer` (`C6`):
/// * a revoked peer's row that was applied *before* the revocation stays visible as
///   `Quarantined`, while one arriving *after* is never applied, so quarantined residue depends
///   on arrival order (asserted separately: it is always `Quarantined` and never pinned);
/// * the raw revoked set: a vouch rejected because its voucher was already burned leaves the peer
///   *unknown* rather than *revoked*; both mean "not live".
fn observable(st: &OpsState) -> (Vec<lantern_ops::CheckInView>, BTreeSet<PeerId>) {
    let eff = st.effective_roster();
    let live: BTreeSet<PeerId> = eff
        .members
        .iter()
        .chain(eff.hub_relays.iter())
        .filter(|p| eff.is_live_principal(p))
        .copied()
        .collect();
    let view = project_view(st);
    for row in &view.roll_call_sorted {
        if let lantern_ops::SubjectKey::Member(p) = row.subject
            && !eff.is_live_principal(&p)
        {
            assert_eq!(
                row.trust,
                TrustBadge::Quarantined,
                "revoked residue must be quarantined"
            );
            assert!(!row.help_pinned_top, "revoked residue must never pin HELP");
        }
    }
    let rows = view
        .roll_call_sorted
        .into_iter()
        .filter(|r| r.trust != TrustBadge::Quarantined)
        .collect();
    (rows, live)
}

#[test]
fn d15_vouch_grants_transitive_membership_without_touching_anchors() {
    let c = Cast::new();
    let st = c.north_state();
    let anchors_before = st.config.clone();
    let (st, eff) = commit(
        &st,
        OpsEvent::ReceiveRosterVouch {
            vouch: c.vouch(&c.east_kp, c.mallory, true),
        },
    );
    assert!(
        eff.contains(&OpsEffect::PersistOpsDelta),
        "P4: vouch must be WAL-gated"
    );
    assert_eq!(
        st.config, anchors_before,
        "D15: anchors are never mutated by a vouch"
    );
    let roster = st.effective_roster();
    assert!(roster.is_live_principal(&c.mallory));
    assert!(roster.is_live_coordinator(&c.mallory));

    // Mallory's op is now accepted.
    let st = commit(
        &st,
        batch(c.east, checkin(&c.mallory_kp, 1, WelfareStatus::Safe)),
    )
    .0;
    assert_eq!(st.committed.op_log.len(), 1);
}

#[test]
fn d15_unverified_or_wrong_channel_vouch_is_rejected() {
    let c = Cast::new();
    let st = c.north_state();
    // Mallory (not a coordinator) cannot vouch for South.
    let (st1, eff) = step(
        &st,
        OpsEvent::ReceiveRosterVouch {
            vouch: c.vouch(&c.mallory_kp, c.south, true),
        },
    );
    assert!(eff.is_empty());
    assert_eq!(st1, st);
    // East's vouch for another channel.
    let other =
        RosterVouchV1::sign(&c.east_kp, b"cedar-hollow-x01", c.south, true, true, None).unwrap();
    let (st2, eff) = step(&st, OpsEvent::ReceiveRosterVouch { vouch: other });
    assert!(eff.is_empty());
    assert_eq!(st2, st);
}

fn sockpuppet_setup(c: &Cast) -> Vec<OpsEvent> {
    vec![
        // Stolen East mints Mallory; South is vouched by East AND West.
        OpsEvent::ReceiveRosterVouch {
            vouch: c.vouch(&c.east_kp, c.mallory, true),
        },
        OpsEvent::ReceiveRosterVouch {
            vouch: c.vouch(&c.east_kp, c.south, true),
        },
        OpsEvent::ReceiveRosterVouch {
            vouch: c.vouch(&c.west_kp, c.south, true),
        },
        batch(c.east, checkin(&c.mallory_kp, 1, WelfareStatus::Help)),
        batch(c.west, checkin(&c.south_kp, 1, WelfareStatus::Safe)),
    ]
}

/// `C19`: `peer`'s ops are held but left out of what this node offers to others.
fn held_but_unsent(st: &OpsState, peer: PeerId) -> bool {
    let mut without = st.clone();
    without.committed.op_log.retain(|_, tx| tx.signer != peer);
    without.committed.op_log.len() < st.committed.op_log.len()
        && compute_sync_digest(st, 7) == compute_sync_digest(&without, 7)
}

#[test]
fn d15_burning_voucher_strips_sole_vouched_sockpuppet_but_keeps_co_vouched_peer() {
    let c = Cast::new();
    let st = apply_all(c.north_state(), &sockpuppet_setup(&c));
    assert!(st.effective_roster().is_live_principal(&c.mallory));
    assert_eq!(st.committed.op_log.len(), 2);

    let st = commit(&st, burn_east(&c)).0;
    let roster = st.effective_roster();
    assert!(roster.revoked.contains(&c.east));
    assert!(
        roster.revoked.contains(&c.mallory),
        "D15: Mallory's only lineage ran through burned East"
    );
    assert!(
        roster.is_live_principal(&c.south),
        "D15: South keeps West's independent lineage"
    );
    assert!(roster.is_live_principal(&c.west));

    // Mallory's HELP row is quarantined (not pinned), South stays Verified.
    let view = project_view(&st);
    let row = |p: PeerId| {
        view.roll_call_sorted
            .iter()
            .find(|r| r.subject == lantern_ops::SubjectKey::Member(p))
            .map(|r| (r.trust, r.help_pinned_top))
    };
    assert!(matches!(
        row(c.mallory),
        None | Some((TrustBadge::Quarantined, false))
    ));
    assert_eq!(row(c.south), Some((TrustBadge::Verified, false)));

    // C19: Mallory's ops are held, in case someone else vouches for her, but are excluded
    // from anti-entropy; new ones are rejected.
    assert!(held_but_unsent(&st, c.mallory));
    let (after, eff) = step(
        &st,
        batch(c.west, checkin(&c.mallory_kp, 2, WelfareStatus::Help)),
    );
    assert!(eff.is_empty());
    assert_eq!(after, st);
    // Mallory can no longer vouch either (she was a coordinator via East).
    let (after, eff) = step(
        &st,
        OpsEvent::ReceiveRosterVouch {
            vouch: c.vouch(&c.mallory_kp, c.north, true),
        },
    );
    assert!(eff.is_empty());
    assert_eq!(after, st);
}

#[test]
fn d15_block_peer_strips_lineage_like_pq_burn() {
    let c = Cast::new();
    let st = apply_all(c.north_state(), &sockpuppet_setup(&c));
    let st = commit(&st, OpsEvent::BlockPeer { peer: c.east }).0;
    let roster = st.effective_roster();
    assert!(roster.revoked.contains(&c.mallory));
    assert!(roster.is_live_principal(&c.south));
    assert!(
        held_but_unsent(&st, c.mallory),
        "C19: ops of a peer whose only lineage ran through the blocked key are held, unsent"
    );
    assert!(st.committed.op_log.values().any(|tx| tx.signer == c.south));

    // Another coordinator vouches for her: the held op is offered again, and survives compaction.
    let revouched = commit(
        &st,
        OpsEvent::ReceiveRosterVouch {
            vouch: c.vouch(&c.west_kp, c.mallory, false),
        },
    )
    .0;
    assert!(revouched.effective_roster().is_live_principal(&c.mallory));
    assert!(!held_but_unsent(&revouched, c.mallory));
    let later = commit(
        &revouched,
        batch(c.west, checkin(&c.south_kp, 2, WelfareStatus::Away)),
    )
    .0;
    assert!(
        later
            .committed
            .op_log
            .values()
            .any(|tx| tx.signer == c.mallory)
    );

    // Blocking her own key removes her ops for good.
    let blocked = commit(&st, OpsEvent::BlockPeer { peer: c.mallory }).0;
    assert!(
        blocked
            .committed
            .op_log
            .values()
            .all(|tx| tx.signer != c.mallory)
    );
}

/// Every permutation of `[vouch(E->M), Mallory's op, burn(E)]` (plus a re-delivery of Mallory's
/// op to model post-vouch anti-entropy repair, `P7`) yields the same view, live set, revoked set
/// and sync digest (`P1`).
#[test]
fn d15_all_six_arrival_orders_converge() {
    let c = Cast::new();
    let events = [
        OpsEvent::ReceiveRosterVouch {
            vouch: c.vouch(&c.east_kp, c.mallory, true),
        },
        batch(c.east, checkin(&c.mallory_kp, 1, WelfareStatus::Help)),
        burn_east(&c),
    ];
    let perms: [[usize; 3]; 6] = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    let mut outcomes = Vec::new();
    for p in perms {
        let mut seq: Vec<OpsEvent> = p.iter().map(|&i| events[i].clone()).collect();
        seq.push(events[1].clone()); // anti-entropy re-delivery
        let st = apply_all(c.north_state(), &seq);
        assert!(
            !st.effective_roster().is_live_principal(&c.mallory),
            "Mallory must end not-live for order {p:?}"
        );
        // C19: an order that applied her op before the burn still holds it, unsent.
        assert!(
            st.committed
                .op_log
                .values()
                .all(|tx| tx.signer != c.mallory)
                || held_but_unsent(&st, c.mallory),
            "Mallory's op must not be offered for order {p:?}"
        );
        outcomes.push((observable(&st), compute_sync_digest(&st, 7), p));
    }
    for (o, d, p) in &outcomes[1..] {
        assert_eq!(
            o, &outcomes[0].0,
            "P1: view/roster diverged for order {p:?}"
        );
        assert_eq!(
            d, &outcomes[0].1,
            "P1: sync digest diverged for order {p:?}"
        );
    }
}

/// Without a burn, the vouch arriving after Mallory's op still converges once anti-entropy
/// re-delivers the op (`P7`).
#[test]
fn d15_op_before_vouch_converges_after_repair() {
    let c = Cast::new();
    let op = batch(c.east, checkin(&c.mallory_kp, 1, WelfareStatus::Help));
    let vouch = OpsEvent::ReceiveRosterVouch {
        vouch: c.vouch(&c.east_kp, c.mallory, true),
    };
    let a = apply_all(c.north_state(), &[vouch.clone(), op.clone()]);
    let b = apply_all(c.north_state(), &[op.clone(), vouch.clone()]);
    assert_eq!(
        b.committed.op_log.len(),
        0,
        "unknown signer dropped before its vouch"
    );
    let b = apply_all(b, &[op]);
    assert_eq!(observable(&a), observable(&b));
    assert_eq!(a.committed, b.committed);
}

#[test]
fn d15_revocation_does_not_latch_desk_reanchor_restores() {
    let c = Cast::new();
    let st = apply_all(c.north_state(), &sockpuppet_setup(&c));
    let st = commit(&st, burn_east(&c)).0;
    assert!(st.effective_roster().revoked.contains(&c.mallory));
    let mut members = st.config.members.clone();
    members.insert(c.mallory);
    let st = commit(
        &st,
        OpsEvent::ConfigureRoster {
            members,
            coordinators: st.config.coordinators.clone(),
            hub_relays: st.config.hub_relays.clone(),
        },
    )
    .0;
    let roster = st.effective_roster();
    assert!(
        roster.is_live_principal(&c.mallory),
        "Desk re-anchor restores Mallory"
    );
    assert!(
        roster.revoked.contains(&c.east),
        "blocked_latch still latches East"
    );
}

#[test]
fn d15_join_is_idempotent_and_commutative() {
    let c = Cast::new();
    let v1 = OpsEvent::ReceiveRosterVouch {
        vouch: c.vouch(&c.east_kp, c.south, false),
    };
    let v2 = OpsEvent::ReceiveRosterVouch {
        vouch: c.vouch(&c.west_kp, c.south, true),
    };
    let v3 = OpsEvent::ReceiveRosterVouch {
        vouch: c.vouch(&c.east_kp, c.south, true),
    };
    let ab = apply_all(c.north_state(), &[v1.clone(), v2.clone(), v3.clone()]);
    let ba = apply_all(c.north_state(), &[v3.clone(), v2.clone(), v1.clone()]);
    assert_eq!(ab.committed.roster_vouches, ba.committed.roster_vouches);
    // Duplicate delivery: no WAL write.
    let (_, eff) = step(&ab, v2);
    assert!(
        eff.is_empty(),
        "duplicate vouch must not stage a WAL commit"
    );
}

#[test]
fn d15_per_voucher_edges_are_bounded_by_deterministic_top_k() {
    let c = Cast::new();
    let mut fwd = c.north_state();
    let mut rev = c.north_state();
    let n = usize::from(MAX_ROSTER_VOUCHES_PER_VOUCHER) + 8;
    let vouches: Vec<OpsEvent> = (0..n)
        .map(|i| OpsEvent::ReceiveRosterVouch {
            vouch: c.vouch(&c.east_kp, kp(&format!("flood-{i}")).1, false),
        })
        .collect();
    for v in &vouches {
        fwd = commit(&fwd, v.clone()).0;
    }
    for v in vouches.iter().rev() {
        rev = commit(&rev, v.clone()).0;
    }
    assert_eq!(
        fwd.committed.roster_vouches[&c.east].len(),
        usize::from(MAX_ROSTER_VOUCHES_PER_VOUCHER)
    );
    assert_eq!(fwd.committed.roster_vouches, rev.committed.roster_vouches);
}

#[test]
fn d16_edges_survive_snapshot_round_trip_and_old_snapshots_load() {
    let c = Cast::new();
    let st = apply_all(c.north_state(), &sockpuppet_setup(&c));
    let secret = [7u8; 32];
    let sealed = seal_committed_snapshot(&st.committed, &st.blocked_latch, &secret).unwrap();
    let reopened = open_snapshot(&sealed, &secret, st.config.clone()).unwrap();
    assert_eq!(
        reopened.committed.roster_vouches,
        st.committed.roster_vouches
    );
    assert_eq!(reopened.effective_roster(), st.effective_roster());

    // Pre-D16 snapshot (no `roster_vouches` key) still deserializes, with no edges.
    let mut json = serde_json_value(&st.committed);
    json.as_object_mut().unwrap().remove("roster_vouches");
    let old: lantern_ops::CommittedOpsStore = serde_json::from_value(json).unwrap();
    assert!(old.roster_vouches.is_empty());
}

fn serde_json_value(store: &lantern_ops::CommittedOpsStore) -> serde_json::Value {
    serde_json::to_value(store).unwrap()
}

/// A peer whose only lineage edge is evicted by the per-voucher cap loses its lineage like any
/// other no-longer-effective vouched peer: its residue is `Quarantined`, its ops leave the sync
/// digest, and an island that evicted first converges with one that evicted after the check-in.
#[test]
fn d15_cap_evicted_peer_is_revoked_not_left_verified() {
    let c = Cast::new();
    let capped = || {
        let mut st = c.north_state();
        st.config.max_roster_vouches_per_voucher = 1;
        st
    };
    let (a_kp, a) = kp("evict-a");
    let (b_kp, b) = kp("evict-b");
    // `hi` sorts after `lo`, so `east`'s vouch for `lo` evicts its vouch for `hi`.
    let ((hi_kp, hi), lo) = if a > b {
        ((a_kp, a), b)
    } else {
        ((b_kp, b), a)
    };
    let vouch_hi = OpsEvent::ReceiveRosterVouch {
        vouch: c.vouch(&c.east_kp, hi, false),
    };
    let vouch_lo = OpsEvent::ReceiveRosterVouch {
        vouch: c.vouch(&c.east_kp, lo, false),
    };
    let hi_help = batch(c.east, checkin(&hi_kp, 1, WelfareStatus::Help));

    let applied_then_evicted = apply_all(
        capped(),
        &[vouch_hi.clone(), hi_help.clone(), vouch_lo.clone()],
    );
    let evicted_first = apply_all(capped(), &[vouch_hi, vouch_lo, hi_help]);

    for st in [&applied_then_evicted, &evicted_first] {
        assert_eq!(
            st.committed.roster_vouches[&c.east]
                .keys()
                .collect::<Vec<_>>(),
            vec![&lo]
        );
        assert!(!st.effective_roster().is_live_principal(&hi));
    }
    assert!(
        applied_then_evicted.revoked_set().contains(&hi),
        "evicted peer with residue must be revoked"
    );
    let row =
        &project_view(&applied_then_evicted).roll_call_view[&lantern_ops::SubjectKey::Member(hi)];
    assert_eq!(
        row.trust,
        TrustBadge::Quarantined,
        "evicted peer's residue must not stay Verified"
    );
    assert!(
        !project_view(&evicted_first)
            .roll_call_view
            .contains_key(&lantern_ops::SubjectKey::Member(hi)),
        "check-in arriving after eviction is rejected"
    );
    assert_eq!(
        compute_sync_digest(&applied_then_evicted, 7),
        compute_sync_digest(&evicted_first, 7),
        "evicted peer's ops must leave the sync digest"
    );
}

fn vouch_south_with_code(c: &Cast, by: &MaskKeypair, preimage: &[u8; 32]) -> OpsEvent {
    let commit = derive_pq_burn_commit(c.south.as_bytes(), preimage);
    OpsEvent::ReceiveRosterVouch {
        vouch: RosterVouchV1::sign(by, &CH, c.south, true, true, Some(commit)).unwrap(),
    }
}

fn burn_south(c: &Cast, preimage: [u8; 32]) -> OpsEvent {
    OpsEvent::ReceivePqBurn {
        target: c.south,
        preimage,
    }
}

const GENUINE: [u8; 32] = [0x51; 32];
const FORGED: [u8; 32] = [0xE7; 32];

#[test]
fn c16_only_the_owner_sets_a_burn_commitment_in_every_arrival_order() {
    let c = Cast::new();
    let forged = vouch_south_with_code(&c, &c.east_kp, &FORGED);
    let second_hand = vouch_south_with_code(&c, &c.west_kp, &GENUINE);
    let own = vouch_south_with_code(&c, &c.south_kp, &GENUINE);
    for order in [
        [&forged, &second_hand, &own],
        [&second_hand, &forged, &own],
        [&forged, &own, &second_hand],
        [&second_hand, &own, &forged],
    ] {
        let before_own = order.iter().take_while(|e| **e != &own).count();
        let mut st = c.north_state();
        for (i, ev) in order.into_iter().enumerate() {
            if i <= before_own {
                let (early, _) = commit(&st, burn_south(&c, GENUINE));
                assert!(
                    !early.blocked_latch.contains(&c.south),
                    "a second-hand commitment must not arm the burn code"
                );
            }
            st = commit(&st, ev.clone()).0;
        }
        let (forged_burn, _) = commit(&st, burn_south(&c, FORGED));
        assert!(!forged_burn.blocked_latch.contains(&c.south));
        let (burned, _) = commit(&st, burn_south(&c, GENUINE));
        assert!(burned.blocked_latch.contains(&c.south));
        assert!(burned.committed.pq_burn_proofs.contains_key(&c.south));
    }
}

#[test]
fn c16_stolen_key_cannot_disable_or_evict_a_held_commitment() {
    let c = Cast::new();
    let mut st = apply_all(
        c.north_state(),
        &[
            vouch_south_with_code(&c, &c.west_kp, &GENUINE),
            vouch_south_with_code(&c, &c.south_kp, &GENUINE),
        ],
    );
    // Whoever stole South's key signs many other commitments with it.
    for i in 0..20u8 {
        st = commit(&st, vouch_south_with_code(&c, &c.south_kp, &[i; 32])).0;
    }
    let held = st
        .committed
        .self_burn_commits
        .keys()
        .filter(|(peer, _)| *peer == c.south)
        .count();
    assert_eq!(held, MAX_SELF_BURN_COMMITS_PER_PEER);
    let (burned, _) = commit(&st, burn_south(&c, GENUINE));
    assert!(burned.blocked_latch.contains(&c.south));
}

#[test]
fn c16_genuine_commitment_is_accepted_after_a_stolen_key_spoke_first() {
    let c = Cast::new();
    // Try both byte orders, so the result cannot depend on which signed vouch wins the edge join.
    for other in [[0x01; 32], [0x02; 32], [0x03; 32], [0x04; 32]] {
        let st = apply_all(
            c.north_state(),
            &[
                vouch_south_with_code(&c, &c.west_kp, &GENUINE),
                vouch_south_with_code(&c, &c.south_kp, &other),
                vouch_south_with_code(&c, &c.south_kp, &GENUINE),
            ],
        );
        let (burned, _) = commit(&st, burn_south(&c, GENUINE));
        assert!(burned.blocked_latch.contains(&c.south));
    }
}

#[test]
fn c16_commitment_waits_for_the_durable_write_and_survives_restart() {
    let c = Cast::new();
    let st = commit(
        &c.north_state(),
        vouch_south_with_code(&c, &c.west_kp, &GENUINE),
    )
    .0;
    let own = vouch_south_with_code(&c, &c.south_kp, &GENUINE);
    let (staged, eff) = step(&st, own.clone());
    assert_eq!(eff, vec![OpsEffect::PersistOpsDelta]);
    let (failed, _) = step(&staged, OpsEvent::DiskCommitFail);
    assert!(failed.committed.self_burn_commits.is_empty());

    let st = commit(&failed, own).0;
    let key = [7u8; 32];
    let sealed = seal_committed_snapshot(&st.committed, &st.blocked_latch, &key).unwrap();
    let rebooted = open_snapshot(&sealed, &key, st.config.clone()).unwrap();
    assert_eq!(rebooted.committed, st.committed);
    let (burned, _) = commit(&rebooted, burn_south(&c, GENUINE));
    assert!(burned.blocked_latch.contains(&c.south));
}

fn sign(kp: &MaskKeypair, seq: u64, atoms: &[OpsAtom]) -> SignedOpsTxV1 {
    let wire: Vec<OpsAtomWire> = atoms.iter().map(OpsAtomWire::from).collect();
    SignedOpsTxV1::sign(kp, &CH, 1, seq, DAY, wire).unwrap()
}

fn open_post(confirmed: bool) -> OpsAtom {
    OpsAtom::OpenPostV2 {
        slot: 0,
        slot_inc: 1,
        slot_seq: 1,
        post_kind: lantern_ops::PostKind::Need,
        q_code: QCode::Med,
        urgency: lantern_ops::Urgency::Standard,
        confirmed,
        geo: None,
        place: String::new(),
        body: "pine ridge".into(),
        contact: String::new(),
    }
}

fn close_post(author: PeerId) -> OpsAtom {
    OpsAtom::ClosePost {
        target_author: author,
        slot: 0,
        slot_inc: 1,
        slot_seq: 1,
    }
}

/// `C21`: one signature covers a whole transaction, so all its atoms must wait on the same
/// things: the same role, and the same other peer whose entry they mark.
#[test]
fn c21_atoms_that_wait_on_different_things_do_not_share_a_transaction() {
    let c = Cast::new();
    let st = apply_all(
        c.north_state(),
        &[
            batch(c.west, sign(&c.west_kp, 1, &[open_post(false)])),
            batch(c.east, sign(&c.east_kp, 1, &[open_post(false)])),
        ],
    );
    let check_in = OpsAtom::MemberCheckIn {
        status: WelfareStatus::Safe,
        q_code: QCode::Med,
        note: "pine ridge".into(),
    };
    let answer = |author: PeerId| OpsAtom::MarkAnswered {
        target_author: author,
        slot: 0,
        slot_inc: 1,
        slot_seq: 1,
    };
    let refused: [&[OpsAtom]; 4] = [
        // A coordinator close with a check-in.
        &[close_post(c.west), check_in.clone()],
        // Marks on two different authors' posts.
        &[answer(c.west), answer(c.north)],
        // An answer (any member) with a close (coordinators only) of the same post.
        &[answer(c.west), close_post(c.west)],
        // A coordinator close of another's post with a close of one's own.
        &[close_post(c.west), close_post(c.east)],
    ];
    for atoms in refused {
        let (after, effects) = step(&st, batch(c.east, sign(&c.east_kp, 2, atoms)));
        assert_eq!(after, st, "{atoms:?}");
        assert!(effects.is_empty());
        // Sent as one transaction per standing, each part is accepted.
        let parts = lantern_ops::split_by_standing(&c.east, atoms);
        assert_eq!(parts.len(), 2, "{atoms:?}");
        let mut cur = st.clone();
        for (i, part) in parts.iter().enumerate() {
            let next = commit(&cur, batch(c.east, sign(&c.east_kp, 2 + i as u64, part))).0;
            assert_ne!(next, cur, "{part:?}");
            cur = next;
        }
    }

    // Atoms that wait on the same things still travel together.
    let together = sign(&c.east_kp, 2, &[check_in, close_post(c.east)]);
    assert_ne!(commit(&st, batch(c.east, together)).0, st);
}

/// `C20`: a coordinator's close of another's post, and a `confirmed` flag set at open, stop
/// counting when the signer is no longer a coordinator, and count again when the role returns.
#[test]
fn c20_coordinator_close_and_confirmed_flag_follow_the_role() {
    let c = Cast::new();
    let south_as = |by: &MaskKeypair, coord: bool| OpsEvent::ReceiveRosterVouch {
        vouch: RosterVouchV1::sign(by, &CH, c.south, coord, false, None).unwrap(),
    };
    let st = apply_all(
        c.north_state(),
        &[
            south_as(&c.east_kp, true),
            south_as(&c.west_kp, false),
            batch(c.west, sign(&c.west_kp, 1, &[open_post(false)])),
            batch(c.south, sign(&c.south_kp, 1, &[open_post(true)])),
            batch(c.south, sign(&c.south_kp, 2, &[close_post(c.west)])),
        ],
    );
    let seen = |s: &OpsState| {
        let view = project_view(s).board_view;
        let of = |p: PeerId| view.iter().find(|(k, _)| k.author == p).unwrap().1;
        (of(c.south).confirmed, of(c.west).lifecycle.clone())
    };
    assert_eq!(seen(&st), (true, lantern_ops::PostLifecycleView::Closed));

    let demoted = commit(&st, burn_east(&c)).0;
    assert!(demoted.effective_roster().is_live_principal(&c.south));
    assert_eq!(
        seen(&demoted),
        (false, lantern_ops::PostLifecycleView::Open)
    );

    let again = commit(&demoted, south_as(&c.west_kp, true)).0;
    assert_eq!(seen(&again), (true, lantern_ops::PostLifecycleView::Closed));
}

struct OracleHarness {
    nodes: Vec<OpsState>,
    oracle: SpineSpecOracle,
}

impl OracleHarness {
    fn new(c: &Cast, self_ids: &[PeerId]) -> Self {
        Self::with_cap_and_candidates(
            c,
            self_ids,
            MAX_ROSTER_VOUCHES_PER_VOUCHER,
            &[c.south, c.mallory],
        )
    }

    fn with_cap_and_candidates(
        c: &Cast,
        self_ids: &[PeerId],
        vouch_cap: u16,
        candidates: &[PeerId],
    ) -> Self {
        let anchors = BTreeSet::from([c.north, c.east, c.west]);
        let east_commit = derive_pq_burn_commit(c.east.as_bytes(), &c.east_preimage);
        let nodes: Vec<OpsState> = self_ids
            .iter()
            .map(|&self_id| {
                let cfg = OpsConfig::production(
                    self_id,
                    CH,
                    anchors.clone(),
                    anchors.clone(),
                    anchors.clone(),
                );
                let mut st = OpsState::new(cfg, DAY);
                st.config.max_roster_vouches_per_voucher = vouch_cap;
                st.config.pq_burn_commits.insert(c.east, east_commit);
                st
            })
            .collect();
        let spec_anchors = SpecAnchors {
            members: anchors.clone(),
            coordinators: anchors.clone(),
            hub_relays: anchors,
            vouch_candidates: candidates.iter().copied().collect(),
        };
        let oracle = SpineSpecOracle::new(spec_anchors, &nodes);
        Self { nodes, oracle }
    }

    fn step_durable(&mut self, idx: usize, ev: OpsEvent) -> Vec<OpsEffect> {
        let pre = self.nodes[idx].clone();
        let (staged, mut effs) = step(&pre, ev.clone());
        self.nodes[idx] = staged;
        if let Err(e) = self.oracle.observe(&self.nodes, idx, &pre, &ev, &effs) {
            panic!("oracle failed on node {idx} ({ev:?}): {e}");
        }
        if self.nodes[idx].staged.is_some() {
            let prev = self.nodes[idx].clone();
            let ev = OpsEvent::DiskCommitOk;
            let (committed, ok_effs) = step(&prev, ev.clone());
            self.nodes[idx] = committed;
            if let Err(e) = self.oracle.observe(&self.nodes, idx, &prev, &ev, &ok_effs) {
                panic!("oracle failed on DiskCommitOk for node {idx}: {e}");
            }
            effs.extend(ok_effs);
        }
        effs
    }

    fn sync_once(&mut self, src: usize, dst: usize, salt: u32) -> usize {
        let dst_id = self.nodes[dst].config.self_id;
        let src_id = self.nodes[src].config.self_id;
        let digest = compute_sync_digest(&self.nodes[dst], salt);
        let effs = self.step_durable(
            src,
            OpsEvent::ReceiveSyncDigest {
                peer: dst_id,
                digest,
            },
        );
        let mut repaired = 0usize;
        for eff in effs {
            if let OpsEffect::SendRepairBatch { missing_ops, .. } = eff
                && !missing_ops.is_empty()
            {
                repaired += missing_ops.len();
                self.step_durable(
                    dst,
                    OpsEvent::ReceiveOpsBatch {
                        carrier: src_id,
                        carrier_sig_valid: true,
                        ops: missing_ops,
                    },
                );
            }
        }
        repaired
    }

    fn assert_all(&mut self) {
        self.oracle.assert_all(&self.nodes);
    }
}

fn vouch_role(by: &MaskKeypair, peer: PeerId, is_coord: bool, is_hub: bool) -> OpsEvent {
    let vouch = RosterVouchV1::sign(by, &CH, peer, is_coord, is_hub, None).unwrap();
    OpsEvent::ReceiveRosterVouch { vouch }
}

fn guest_checkin(kp: &MaskKeypair, seq: u64, slot: u16, handle: &str) -> SignedOpsTxV1 {
    let atom = OpsAtom::GuestCheckIn {
        slot,
        status: WelfareStatus::Help,
        handle: handle.into(),
        note: "pine ridge hall".into(),
    };
    sign(kp, seq, &[atom])
}

fn guest_disp(
    kp: &MaskKeypair,
    seq: u64,
    action: ClearQuarantineAction,
    hub: PeerId,
    slot: u16,
    target_seq: u64,
) -> SignedOpsTxV1 {
    let atom = OpsAtom::SetGuestDisposition {
        action,
        hub,
        slot,
        target_inc: 1,
        target_seq,
    };
    sign(kp, seq, &[atom])
}

/// Case A (`F4`, `C15`, `C19`, `P1`, `P7`): when a vouched Hub `south` checks in guests and then
/// loses its vouch (`east` burned or blocked), a live coordinator can still `Keep` (lifting
/// quarantine to `GuestViaHub`) or `Dismiss` (hiding spam) those quarantined guest rows locally
/// and over the wire, in every arrival order, while keeping the dispositions dormant/unsent in
/// anti-entropy until `south` regains Hub lineage.
#[test]
fn c15_c19_guest_keep_and_dismiss_after_vouched_hub_loses_lineage() {
    let c = Cast::new();
    let (north_kp, _) = kp("north");
    let mut h = OracleHarness::new(&c, &[c.north, c.west]);

    let v_east_south = vouch_role(&c.east_kp, c.south, false, true);
    let g_rosa = guest_checkin(&c.south_kp, 1, 0, "Rosa");
    let g_spam = guest_checkin(&c.south_kp, 2, 1, "PineSpam");

    for idx in [0, 1] {
        h.step_durable(idx, v_east_south.clone());
        h.step_durable(idx, batch(c.east, g_rosa.clone()));
        h.step_durable(idx, batch(c.east, g_spam.clone()));
    }

    let rosa_key = SubjectKey::Guest {
        hub: c.south,
        slot: 0,
    };
    let spam_key = SubjectKey::Guest {
        hub: c.south,
        slot: 1,
    };

    // Node 0 (`north`) hears `burn_east` BEFORE `Keep`/`Dismiss`; Node 1 (`west`) applies `Keep`
    // and `Dismiss` BEFORE `burn_east`.
    h.step_durable(0, burn_east(&c));
    let quarantined_view = project_view(&h.nodes[0]);
    assert_eq!(
        quarantined_view.roll_call_view[&rosa_key].trust,
        TrustBadge::Quarantined
    );
    assert!(!quarantined_view.roll_call_view[&rosa_key].help_pinned_top);
    assert_eq!(
        quarantined_view.roll_call_view[&spam_key].trust,
        TrustBadge::Quarantined
    );

    // `south` without lineage cannot publish new guest check-ins; a plain member (`mallory`)
    // cannot sign dispositions; and a coordinator cannot target a non-Hub member (`mallory`).
    let g_late = guest_checkin(&c.south_kp, 3, 2, "Late");
    let before_rejects = h.nodes[0].clone();
    assert!(h.step_durable(0, batch(c.west, g_late)).is_empty());
    assert_eq!(h.nodes[0], before_rejects);

    h.step_durable(0, vouch_role(&c.west_kp, c.mallory, false, false));
    h.step_durable(1, vouch_role(&c.west_kp, c.mallory, false, false));
    let mallory_keep = guest_disp(&c.mallory_kp, 1, ClearQuarantineAction::Keep, c.south, 0, 1);
    let target_member = guest_disp(&c.west_kp, 9, ClearQuarantineAction::Keep, c.mallory, 0, 1);
    let before_unauth = h.nodes[0].clone();
    assert!(h.step_durable(0, batch(c.west, mallory_keep)).is_empty());
    assert!(h.step_durable(0, batch(c.west, target_member)).is_empty());
    assert_eq!(h.nodes[0], before_unauth);

    // Local `/desk/resolve-guest` path on `north`: `build_local_tx` + `LocalPublishTx` keeps Rosa
    // AFTER `south` lost its vouch!
    let keep_atom = OpsAtom::SetGuestDisposition {
        action: ClearQuarantineAction::Keep,
        hub: c.south,
        slot: 0,
        target_inc: 1,
        target_seq: 1,
    };
    let keep_tx = h.nodes[0]
        .build_local_tx(&north_kp, DAY, &[keep_atom])
        .unwrap();
    let keep_effs = h.step_durable(
        0,
        OpsEvent::LocalPublishTx {
            tx: keep_tx.clone(),
        },
    );
    assert!(keep_effs.contains(&OpsEffect::BroadcastOpsFrame(keep_tx.clone())));

    // Wire `ReceiveOpsBatch` path: `west` signs `Dismiss` on slot 1 while `south` is still live on
    // Node 1, and `north` receives it AFTER `south` lost its vouch on Node 0.
    let dismiss_tx = guest_disp(&c.west_kp, 1, ClearQuarantineAction::Dismiss, c.south, 1, 2);
    h.step_durable(1, batch(c.north, keep_tx.clone()));
    h.step_durable(
        1,
        OpsEvent::LocalPublishTx {
            tx: dismiss_tx.clone(),
        },
    );
    h.step_durable(1, burn_east(&c));
    h.step_durable(0, batch(c.west, dismiss_tx.clone()));

    // Trigger `compact_op_log` on both nodes via a live check-in and verify neither disposition is
    // dropped and neither is leaked into `SyncDigestV1` while `south` has no lineage.
    let west_safe = checkin(&c.west_kp, 2, WelfareStatus::Safe);
    h.step_durable(
        1,
        OpsEvent::LocalPublishTx {
            tx: west_safe.clone(),
        },
    );
    h.step_durable(0, batch(c.west, west_safe.clone()));

    let v0 = project_view(&h.nodes[0]);
    let v1 = project_view(&h.nodes[1]);
    assert_eq!(v0, v1, "P1: opposite Keep/Dismiss vs burn orders diverged");
    assert_eq!(v0.roll_call_view[&rosa_key].trust, TrustBadge::GuestViaHub);
    assert!(v0.roll_call_view[&rosa_key].help_pinned_top);
    assert!(!v0.roll_call_view.contains_key(&spam_key));

    let keep_hash = keep_tx.op_hash().unwrap();
    let dismiss_hash = dismiss_tx.op_hash().unwrap();
    for node in &h.nodes {
        assert!(node.committed.op_log.contains_key(&keep_hash));
        assert!(node.committed.op_log.contains_key(&dismiss_hash));
    }
    assert_eq!(
        compute_sync_digest(&h.nodes[0], 11).bucket_digests,
        compute_sync_digest(&h.nodes[1], 11).bucket_digests
    );

    // A fresh late joiner that only hears `burn_east` and `west_safe` (never `v_east_south`) has
    // the exact same sync digest, so anti-entropy offers zero unresolvable dispositions (`P7`).
    let late = apply_all(c.north_state(), &[burn_east(&c), batch(c.west, west_safe)]);
    let late_digest = compute_sync_digest(&late, 11);
    assert_eq!(
        compute_sync_digest(&h.nodes[0], 11).bucket_digests,
        late_digest.bucket_digests
    );
    assert!(compute_repair_ops(&h.nodes[0], &late_digest).is_empty());

    // Slot-wide `DismissQuarantined` (`0x07`) also resolves `south` after `BlockPeer(east)`.
    let slot_dis = sign(
        &c.west_kp,
        1,
        &[OpsAtom::DismissQuarantined {
            hub: c.south,
            slot: 0,
        }],
    );
    let after_blk_dis = apply_all(
        c.north_state(),
        &[
            v_east_south,
            batch(c.east, g_rosa),
            OpsEvent::BlockPeer { peer: c.east },
            batch(c.west, slot_dis),
        ],
    );
    let after_blk_view = project_view(&after_blk_dis);
    assert!(!after_blk_view.roll_call_view.contains_key(&rosa_key));

    h.assert_all();
}

/// `F-05` + `F4`: when a vouched Hub `south` itself is blocked (`BlockPeer` or `ReceivePqBurn`),
/// live coordinator `Keep`/`Dismiss` marks remain backed in `op_log` across `compact_op_log`
/// (`inv_f05_guest_disposition`) and are accepted whether signed before or after the block/burn.
#[test]
fn f05_f4_blocked_vouched_hub_retains_and_accepts_guest_dispositions_across_compaction() {
    let c = Cast::new();
    let south_preimage = derive_key("pine-ridge-d15-burn", &[b"south"]);
    let v_east_south = vouch_south_with_code(&c, &c.east_kp, &FORGED);
    let v_south_self = vouch_south_with_code(&c, &c.south_kp, &south_preimage);
    let g_rosa = guest_checkin(&c.south_kp, 1, 0, "Rosa");
    let keep_rosa = guest_disp(&c.west_kp, 1, ClearQuarantineAction::Keep, c.south, 0, 1);
    let west_safe = checkin(&c.west_kp, 2, WelfareStatus::Safe);
    let rosa_key = SubjectKey::Guest {
        hub: c.south,
        slot: 0,
    };

    for cutoff in [
        OpsEvent::BlockPeer { peer: c.south },
        burn_south(&c, south_preimage),
    ] {
        let mut h = OracleHarness::new(&c, &[c.north, c.west]);
        // Node 0: `Keep` applied BEFORE `south` is cut off, followed by `west_safe` compaction.
        for ev in [
            v_east_south.clone(),
            v_south_self.clone(),
            batch(c.east, g_rosa.clone()),
            batch(c.west, keep_rosa.clone()),
            cutoff.clone(),
            batch(c.west, west_safe.clone()),
        ] {
            h.step_durable(0, ev);
        }
        // Node 1: `Keep` applied AFTER `south` is cut off, followed by `west_safe` compaction.
        for ev in [
            v_east_south.clone(),
            v_south_self.clone(),
            batch(c.east, g_rosa.clone()),
            cutoff.clone(),
            batch(c.west, keep_rosa.clone()),
            batch(c.west, west_safe.clone()),
        ] {
            h.step_durable(1, ev);
        }

        h.assert_all();
        assert_eq!(project_view(&h.nodes[0]), project_view(&h.nodes[1]));
        assert_eq!(
            project_view(&h.nodes[0]).roll_call_view[&rosa_key].trust,
            TrustBadge::GuestViaHub
        );
        let keep_hash = keep_rosa.op_hash().unwrap();
        assert_eq!(h.nodes[0].committed.op_log, h.nodes[1].committed.op_log);
        assert!(h.nodes[0].committed.op_log.contains_key(&keep_hash));
        assert_eq!(
            compute_sync_digest(&h.nodes[0], 19).bucket_digests,
            compute_sync_digest(&h.nodes[1], 19).bucket_digests
        );
    }
}

/// Cases B & C (`C18`, `C19`, `P1`, `P7`):
/// - `Keep`/`Dismiss` arriving before `south`'s vouch drops and converges after vouch + repair;
/// - `Keep`/`Dismiss` arriving after `south`'s vouch (even after `east` is burned!) and before
///   `GuestCheckIn` pre-stages in a placeholder without rendering until `GuestCheckIn` arrives;
/// - Dormant `Keep`/`Dismiss` applied while `south` lacked lineage stay unsent during a plain
///   member-only re-vouch (`is_hub = false`), then wake up and replicate across islands once a
///   live coordinator re-vouches `south` as a Hub (`is_hub = true`).
#[test]
fn c18_c19_guest_disposition_arrival_orders_and_lineage_restore_converge() {
    let c = Cast::new();
    let (north_kp, _) = kp("north");
    let v_east_south = vouch_role(&c.east_kp, c.south, false, true);
    // A different voucher than `v_west_hub`: two vouches for the same `(voucher, peer)` keep only
    // the greater encoding, which would make the Hub re-vouch below depend on signature bytes.
    let v_north_member_only = vouch_role(&north_kp, c.south, false, false);
    let v_west_hub = vouch_role(&c.west_kp, c.south, false, true);
    let g_rosa = guest_checkin(&c.south_kp, 1, 0, "Rosa");
    let g_spam = guest_checkin(&c.south_kp, 2, 1, "PineSpam");
    let rosa_key = SubjectKey::Guest {
        hub: c.south,
        slot: 0,
    };
    let spam_key = SubjectKey::Guest {
        hub: c.south,
        slot: 1,
    };

    // Case B1: dispositions arriving before `south`'s vouch has ever been seen are ignored, then
    // converge bit-for-bit once `south`'s vouch arrives and anti-entropy repairs missing ops.
    let keep_b = guest_disp(&c.west_kp, 1, ClearQuarantineAction::Keep, c.south, 0, 1);
    let mut hb = OracleHarness::new(&c, &[c.north, c.west]);
    hb.step_durable(0, v_east_south.clone());
    hb.step_durable(0, batch(c.east, g_rosa.clone()));
    hb.step_durable(0, batch(c.west, keep_b.clone()));

    hb.step_durable(1, batch(c.west, keep_b));
    assert!(hb.nodes[1].committed.op_log.is_empty());
    assert!(hb.nodes[1].committed.roll_call.is_empty());
    hb.step_durable(1, v_east_south.clone());
    assert_eq!(hb.sync_once(0, 1, 23), 2);
    // `west` received its own `keep_b` back, so its `C4` watermark (`local_inc`) bumped; compare
    // only the replicated fields.
    let (n0, n1) = (&hb.nodes[0].committed, &hb.nodes[1].committed);
    assert_eq!(n0.roll_call, n1.roll_call);
    assert_eq!(n0.roster_vouches, n1.roster_vouches);
    assert_eq!(n0.op_log, n1.op_log);
    assert_eq!(project_view(&hb.nodes[0]), project_view(&hb.nodes[1]));
    hb.assert_all();

    // Case B2 + Case C across two partitioned islands (`north` and `west`) plus a late joiner:
    let mut hc = OracleHarness::new(&c, &[c.north, c.west]);
    // Node 0 (`north`): `south` checks in Rosa + Spam, loses lineage on `burn_east`, and `north`
    // locally keeps Rosa while `south` has no lineage.
    for ev in [
        v_east_south.clone(),
        batch(c.east, g_rosa.clone()),
        batch(c.east, g_spam.clone()),
        burn_east(&c),
    ] {
        hc.step_durable(0, ev);
    }
    let keep_atom = OpsAtom::SetGuestDisposition {
        action: ClearQuarantineAction::Keep,
        hub: c.south,
        slot: 0,
        target_inc: 1,
        target_seq: 1,
    };
    let north_keep = hc.nodes[0]
        .build_local_tx(&north_kp, DAY, &[keep_atom])
        .unwrap();
    hc.step_durable(0, OpsEvent::LocalPublishTx { tx: north_keep });

    // Node 1 (`west`): hears `v_east_south` and `burn_east` BEFORE `g_spam` ever arrives, then
    // locally pre-stages `Dismiss` on unseen `(south, slot = 1, 1, 2)` (`C18` + Case A/B2!).
    hc.step_durable(1, v_east_south);
    hc.step_durable(1, burn_east(&c));
    let dismiss_atom = OpsAtom::SetGuestDisposition {
        action: ClearQuarantineAction::Dismiss,
        hub: c.south,
        slot: 1,
        target_inc: 1,
        target_seq: 2,
    };
    let west_dismiss = hc.nodes[1]
        .build_local_tx(&c.west_kp, DAY, &[dismiss_atom])
        .unwrap();
    hc.step_durable(1, OpsEvent::LocalPublishTx { tx: west_dismiss });
    assert!(
        !project_view(&hc.nodes[1])
            .roll_call_view
            .contains_key(&spam_key),
        "C18: pre-staged Dismiss on unseen guest version must not render a placeholder"
    );

    // While `south` has no Hub lineage — and even after a member-only vouch (`is_hub = false`) —
    // anti-entropy between Node 0 and Node 1 offers nothing (`C19`, `P7`).
    assert_eq!(hc.sync_once(0, 1, 31), 0);
    assert_eq!(hc.sync_once(1, 0, 37), 0);
    hc.step_durable(0, v_north_member_only.clone());
    hc.step_durable(1, v_north_member_only);
    // `south` is a live member again but not a Hub: its guests stay residue. Rosa counts only
    // through `north`'s exact `Keep`; Spam is `Quarantined` (`C2`, `C15`, `D15`).
    let demoted = hc.nodes[0].effective_roster();
    assert!(demoted.is_live_principal(&c.south));
    assert!(!demoted.hub_relays.contains(&c.south));
    let demoted_view = project_view(&hc.nodes[0]);
    assert_eq!(
        demoted_view.roll_call_view[&rosa_key].trust,
        TrustBadge::GuestViaHub
    );
    assert_eq!(
        demoted_view.roll_call_view[&spam_key].trust,
        TrustBadge::Quarantined
    );
    assert!(!demoted_view.roll_call_view[&spam_key].help_pinned_top);
    let g_demoted = guest_checkin(&c.south_kp, 3, 2, "Late");
    let before_demoted = hc.nodes[0].clone();
    assert!(hc.step_durable(0, batch(c.west, g_demoted)).is_empty());
    assert_eq!(hc.nodes[0], before_demoted);
    assert_eq!(hc.sync_once(0, 1, 41), 0);
    assert_eq!(hc.sync_once(1, 0, 43), 0);

    // Once `west` vouches for `south` as a Hub (`is_hub = true`), dormant guest check-ins and
    // dormant `Keep`/`Dismiss` dispositions wake up and repair across both islands.
    hc.step_durable(0, v_west_hub.clone());
    hc.step_durable(1, v_west_hub.clone());
    for salt in [47, 53, 59] {
        hc.sync_once(0, 1, salt);
        hc.sync_once(1, 0, salt ^ 0x55);
    }
    hc.assert_all();

    let v_north = project_view(&hc.nodes[0]);
    let v_west = project_view(&hc.nodes[1]);
    assert_eq!(v_north, v_west);
    assert_eq!(
        v_north.roll_call_view[&rosa_key].trust,
        TrustBadge::GuestViaHub
    );
    assert!(v_north.roll_call_view[&rosa_key].help_pinned_top);
    assert!(!v_north.roll_call_view.contains_key(&spam_key));

    // A fresh late-joining replica that hears only `burn_east` + `v_west_hub` repairs from Node 0
    // to the identical view and sync digest (`P1`, `P7`).
    let mut fresh = apply_all(c.north_state(), &[burn_east(&c), v_west_hub]);
    for salt in [61, 67] {
        let missing = compute_repair_ops(&hc.nodes[0], &compute_sync_digest(&fresh, salt));
        if !missing.is_empty() {
            fresh = commit(
                &fresh,
                OpsEvent::ReceiveOpsBatch {
                    carrier: c.north,
                    carrier_sig_valid: true,
                    ops: missing,
                },
            )
            .0;
        }
    }
    assert_eq!(fresh.committed.op_log.len(), 4);
    assert_eq!(project_view(&fresh), v_north);
    assert_eq!(
        compute_sync_digest(&fresh, 67).bucket_digests,
        compute_sync_digest(&hc.nodes[0], 67).bucket_digests
    );
}

/// Non-vacuity of the `roll_call` fallback in `known_hub_relays` (`D15`, `P5`, `C15`, `C19`, `F4`):
/// when vouched Hub `hi` (`is_hub = true`) checks in guests and its vouch edge is evicted from
/// `roster_vouches` by a lower-`PeerId` vouch under `max_roster_vouches_per_voucher = 1`, `hi` is
/// absent from both `eff_cfg.hub_relays` and `roster_vouches`. Live coordinators can still `Keep`
/// and `Dismiss` `hi`'s quarantined guest rows via `roll_call` presence alone, retain those marks
/// across `compact_op_log`, keep them unsent while `hi` lacks lineage, and sync them once a second
/// coordinator vouches `hi` as a Hub.
#[test]
fn d15_cap_evicted_vouched_hub_guest_dispositions_use_roll_call_fallback() {
    let c = Cast::new();
    let (north_kp, _) = kp("north");
    let (a_kp, a) = kp("evict-hub-a");
    let (b_kp, b) = kp("evict-hub-b");
    let ((hi_kp, hi), lo) = if a > b {
        ((a_kp, a), b)
    } else {
        ((b_kp, b), a)
    };
    assert_ne!(hi.prefix8(), lo.prefix8());

    let mut h =
        OracleHarness::with_cap_and_candidates(&c, &[c.north, c.west], 1, &[c.south, hi, lo]);
    let v_east_hi = vouch_role(&c.east_kp, hi, false, true);
    let v_east_lo = vouch_role(&c.east_kp, lo, false, false);
    let g_rosa = guest_checkin(&hi_kp, 1, 0, "Rosa");
    let g_spam = guest_checkin(&hi_kp, 2, 1, "PineSpam");
    let rosa_key = SubjectKey::Guest { hub: hi, slot: 0 };
    let spam_key = SubjectKey::Guest { hub: hi, slot: 1 };

    for idx in [0, 1] {
        h.step_durable(idx, v_east_hi.clone());
        h.step_durable(idx, batch(c.east, g_rosa.clone()));
        h.step_durable(idx, batch(c.east, g_spam.clone()));
    }

    // Node 0 evicts `east -> hi` BEFORE dispositions; Node 1 applies `west`'s `Keep` BEFORE
    // eviction. Once `east -> lo` lands, `hi` has zero edges in `roster_vouches`.
    h.step_durable(0, v_east_lo.clone());
    let east_edges_0 = &h.nodes[0].committed.roster_vouches[&c.east];
    assert!(!east_edges_0.contains_key(&hi));
    assert!(!h.nodes[0].effective_roster().hub_relays.contains(&hi));
    assert_eq!(
        project_view(&h.nodes[0]).roll_call_view[&rosa_key].trust,
        TrustBadge::Quarantined
    );

    let west_keep = guest_disp(&c.west_kp, 1, ClearQuarantineAction::Keep, hi, 0, 1);
    h.step_durable(
        1,
        OpsEvent::LocalPublishTx {
            tx: west_keep.clone(),
        },
    );
    h.step_durable(1, v_east_lo.clone());
    let east_edges_1 = &h.nodes[1].committed.roster_vouches[&c.east];
    assert!(!east_edges_1.contains_key(&hi));

    let dismiss_atom = OpsAtom::SetGuestDisposition {
        action: ClearQuarantineAction::Dismiss,
        hub: hi,
        slot: 1,
        target_inc: 1,
        target_seq: 2,
    };
    let north_dismiss = h.nodes[0]
        .build_local_tx(&north_kp, DAY, &[dismiss_atom])
        .unwrap();
    h.step_durable(
        0,
        OpsEvent::LocalPublishTx {
            tx: north_dismiss.clone(),
        },
    );
    h.step_durable(0, batch(c.west, west_keep.clone()));
    h.step_durable(1, batch(c.north, north_dismiss.clone()));

    // Trigger compaction on both nodes while `hi` has zero `roster_vouches` edges.
    let west_safe = checkin(&c.west_kp, 2, WelfareStatus::Safe);
    h.step_durable(
        1,
        OpsEvent::LocalPublishTx {
            tx: west_safe.clone(),
        },
    );
    h.step_durable(0, batch(c.west, west_safe.clone()));

    let v0 = project_view(&h.nodes[0]);
    let v1 = project_view(&h.nodes[1]);
    assert_eq!(v0, v1);
    assert_eq!(v0.roll_call_view[&rosa_key].trust, TrustBadge::GuestViaHub);
    assert!(v0.roll_call_view[&rosa_key].help_pinned_top);
    assert!(!v0.roll_call_view.contains_key(&spam_key));

    let keep_hash = west_keep.op_hash().unwrap();
    let dismiss_hash = north_dismiss.op_hash().unwrap();
    for node in &h.nodes {
        assert!(node.committed.op_log.contains_key(&keep_hash));
        assert!(node.committed.op_log.contains_key(&dismiss_hash));
    }

    let mut late = c.north_state();
    late.config.max_roster_vouches_per_voucher = 1;
    late = apply_all(late, &[v_east_lo, batch(c.west, west_safe)]);
    let late_digest = compute_sync_digest(&late, 71);
    assert_eq!(
        compute_sync_digest(&h.nodes[0], 71).bucket_digests,
        late_digest.bucket_digests
    );
    assert!(compute_repair_ops(&h.nodes[0], &late_digest).is_empty());

    // `west` vouches `hi` as a Hub (`is_hub = true`): dormant check-ins and dispositions wake up.
    let v_west_hi = vouch_role(&c.west_kp, hi, false, true);
    h.step_durable(0, v_west_hi.clone());
    h.step_durable(1, v_west_hi.clone());
    late = commit(&late, v_west_hi).0;
    for salt in [73, 79] {
        let missing = compute_repair_ops(&h.nodes[0], &compute_sync_digest(&late, salt));
        if !missing.is_empty() {
            late = commit(
                &late,
                OpsEvent::ReceiveOpsBatch {
                    carrier: c.north,
                    carrier_sig_valid: true,
                    ops: missing,
                },
            )
            .0;
        }
    }
    assert_eq!(late.committed.op_log, h.nodes[0].committed.op_log);
    assert_eq!(project_view(&late), project_view(&h.nodes[0]));
    h.assert_all();
}

/// Hub-role analog of `C20`/`C21`:
/// - `[MemberCheckIn, GuestCheckIn]` have different standings (`needs_hub = false` vs `true`), so
///   bundling them in one tx is rejected with `WireError::MixedStanding` locally and ignored over
///   the wire, while `split_by_standing` separates them cleanly;
/// - When `south` holds Hub standing via `east` (`is_hub = true`) and plain member standing via
///   `west` (`is_hub = false`), burning `east` demotes `south` to member-only: `south`'s
///   `MemberCheckIn` stays `Verified` and syncs, while `south`'s `GuestCheckIn` becomes dormant
///   residue (`Quarantined`, hidden by slot-wide `DismissQuarantined`, and unsent in anti-entropy)
///   until `south` regains `is_hub = true`.
#[test]
fn c20_c21_hub_role_standing_split_and_demoted_hub_guest_residue() {
    let c = Cast::new();
    let mut h = OracleHarness::new(&c, &[c.north, c.west]);
    let v_east_hub = vouch_role(&c.east_kp, c.south, false, true);
    let v_west_member = vouch_role(&c.west_kp, c.south, false, false);
    for idx in [0, 1] {
        h.step_durable(idx, v_east_hub.clone());
        h.step_durable(idx, v_west_member.clone());
    }

    let member_atom = OpsAtom::MemberCheckIn {
        status: WelfareStatus::Safe,
        q_code: QCode::Med,
        note: "pine ridge".into(),
    };
    let guest_atom = OpsAtom::GuestCheckIn {
        slot: 0,
        status: WelfareStatus::Help,
        handle: "Rosa".into(),
        note: "pine ridge hall".into(),
    };
    let mixed_atoms = [member_atom.clone(), guest_atom.clone()];
    assert_eq!(
        h.nodes[0].build_local_tx(&c.south_kp, DAY, &mixed_atoms),
        Err(WireError::MixedStanding)
    );
    let mixed_wire: Vec<OpsAtomWire> = mixed_atoms.iter().map(OpsAtomWire::from).collect();
    let mixed_tx = SignedOpsTxV1::sign(&c.south_kp, &CH, 1, 1, DAY, mixed_wire).unwrap();
    assert!(mixed_tx.standing().is_none());
    let before_mixed = h.nodes[0].clone();
    assert!(h.step_durable(0, batch(c.east, mixed_tx)).is_empty());
    assert_eq!(h.nodes[0], before_mixed);

    let groups = lantern_ops::split_by_standing(&c.south, &mixed_atoms);
    assert_eq!(groups, vec![vec![member_atom], vec![guest_atom]]);
    let member_tx = sign(&c.south_kp, 1, &groups[0]);
    let guest_tx = sign(&c.south_kp, 2, &groups[1]);
    assert!(!member_tx.acts_as_hub());
    assert!(guest_tx.acts_as_hub());

    // Node 0 receives both split txs and then burns `east`, demoting `south` to member-only.
    h.step_durable(0, batch(c.east, member_tx));
    h.step_durable(0, batch(c.east, guest_tx));
    h.step_durable(0, burn_east(&c));
    h.step_durable(1, burn_east(&c));

    // Sync Node 0 -> Node 1 while `south` is member-only: `MemberCheckIn` repairs (`1` op), while
    // `GuestCheckIn` stays dormant/unsent (`P7`, `C19`).
    for salt in [83, 89] {
        h.sync_once(0, 1, salt);
    }
    let south_member = SubjectKey::Member(c.south);
    let rosa_key = SubjectKey::Guest {
        hub: c.south,
        slot: 0,
    };
    let v0 = project_view(&h.nodes[0]);
    let v1 = project_view(&h.nodes[1]);
    assert_eq!(v0.roll_call_view[&south_member].trust, TrustBadge::Verified);
    assert_eq!(v1.roll_call_view[&south_member].trust, TrustBadge::Verified);
    assert_eq!(v0.roll_call_view[&rosa_key].trust, TrustBadge::Quarantined);
    assert!(!v1.roll_call_view.contains_key(&rosa_key));

    // Slot-wide `DismissQuarantined` applies to a demoted Hub's guest residue.
    let slot_dis = sign(
        &c.west_kp,
        1,
        &[OpsAtom::DismissQuarantined {
            hub: c.south,
            slot: 0,
        }],
    );
    h.step_durable(0, batch(c.west, slot_dis));
    let v0_dis = project_view(&h.nodes[0]);
    assert!(!v0_dis.roll_call_view.contains_key(&rosa_key));

    h.assert_all();
}
