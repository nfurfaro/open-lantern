//! `D15` lineage-bound roster revocation + `D16` durable vouch edges (pure core).
//!
//! Cast (neutral placeholders): `north` is the local node; `east` and `west` are Desk-anchored
//! coordinator Hubs; `mallory` is a sockpuppet key minted by a stolen `east`; `south` is a Hub
//! that only `east` vouched for.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use lantern_crypto::{MaskKeypair, derive_key, derive_pq_burn_commit};
use lantern_ops::{
    MAX_ROSTER_VOUCHES_PER_VOUCHER, MAX_SELF_BURN_COMMITS_PER_PEER, OpsAtom, OpsAtomWire,
    OpsConfig, OpsEffect, OpsEvent, OpsState, PeerId, QCode, RosterVouchV1, SignedOpsTxV1,
    TrustBadge, WelfareStatus, compute_sync_digest, open_snapshot, project_view,
    seal_committed_snapshot, step,
};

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
