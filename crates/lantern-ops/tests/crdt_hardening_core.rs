//! TDD unit & property test suite for `lantern-ops` CRDT hardening roadmap:
//! - F-01: Whole-atom equivocation tie-breaking + `compact_op_log` post-compaction convergence
//! - F-05: slot-wide `0x07 DismissQuarantined` + `0x0C SetGuestDisposition` version-bound guest disposition
//! - F-06: Self-excluding `next_bulletin_lamport_for` & `next_assign_lamport_for` recovery
//! - F-10: `u32::MAX` board/incarnation bounds, `OpsHalfReassembler` prefix hardening, `MAX_FERRY_TX_COUNT = 65_535`
//! - Phase 2 & 3: `0x27 SyncSubDigestV1`, `0x28 RosterVouchV1`, 4-atom guest batching, and `fountain` LT codec

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use lantern_crypto::{MaskKeypair, derive_key, derive_pq_burn_commit, derive_pq_channel_mac_key};
use lantern_ops::{
    ATOM_TAG_GUEST_DISPOSITION_V2, BlobHash, BoardKey, ChannelAuthMode, ClearQuarantineAction,
    DEFAULT_FOUNTAIN_CHUNK_SIZE, DOMAIN_V2_OPS_ROSTER_VOUCH, FOUNTAIN_DROPLET_HEADER_LEN,
    FountainDecoder, FountainDropletV1, FountainEncoder, FountainError, GeoPoint,
    MAX_FERRY_TX_COUNT, MAX_FOUNTAIN_DROPLET_LEN, MAX_GUEST_HANDLE_LEN, MAX_GUEST_NOTE_LEN,
    OPS_TAG_ROSTER_VOUCH_V1, OPS_TAG_SYNC_SUB_DIGEST_V1, OpHash, OpsAtom, OpsAtomWire, OpsConfig,
    OpsEffect, OpsEvent, OpsHalfReassembler, OpsState, OpsTxHalfV1, OpsWireFrame,
    PQ_AUTH_OVERHEAD_LEN, PeerId, PostKind, QCode, ROSTER_VOUCH_V1_MAX_LEN,
    ROSTER_VOUCH_V1_MIN_LEN, RosterVouchV1, SIGNED_TX_MAX_ATOMS_BYTES, SIGNED_TX_MAX_LEN,
    SYNC_SUB_DIGEST_V1_LEN, SignedOpsTxV1, SubjectKey, SyncSubDigestV1, TaskState, TeamKey,
    TrustBadge, Urgency, WelfareStatus, WireError, compute_repair_ops,
    compute_sub_bucket_repair_ops, compute_sub_bucket_repair_pq_burns, compute_sync_digest,
    compute_sync_sub_digest, decode_wire_frame_with_auth, encode_tx_for_mtu, fountain_bundle_tag4,
    open_ferry_bundle_with_burns, open_snapshot, project_view, seal_committed_snapshot,
    seal_ferry_bundle_with_burns_and_salt, seal_pq_auth_frame, select_author_post_slot, step,
    sub_bucket_index,
};
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;

const PINE_RIDGE_CHANNEL: [u8; 16] = *b"pine-ridge-ops01";

struct PineRidgeRoster {
    ana_kp: MaskKeypair,
    ana: PeerId,
    bo_kp: MaskKeypair,
    bo: PeerId,
    dana_kp: MaskKeypair,
    dana: PeerId,
    eve_kp: MaskKeypair,
    eve: PeerId,
    frank_kp: MaskKeypair,
    frank: PeerId,
    hub1_kp: MaskKeypair,
    hub1: PeerId,
    hub2_kp: MaskKeypair,
    hub2: PeerId,
}

impl PineRidgeRoster {
    fn new() -> Self {
        let mk = |label: &str| {
            let kp = MaskKeypair::from_seed(derive_key(
                "pine-ridge-crdt-hardening-kp",
                &[label.as_bytes()],
            ));
            let id = PeerId::from(kp.public_key());
            (kp, id)
        };
        let (ana_kp, ana) = mk("ana");
        let (bo_kp, bo) = mk("bo");
        let (dana_kp, dana) = mk("dana");
        let (eve_kp, eve) = mk("eve");
        let (frank_kp, frank) = mk("frank");
        let (hub1_kp, hub1) = mk("pine-ridge-hub1");
        let (hub2_kp, hub2) = mk("pine-ridge-hub2");
        Self {
            ana_kp,
            ana,
            bo_kp,
            bo,
            dana_kp,
            dana,
            eve_kp,
            eve,
            frank_kp,
            frank,
            hub1_kp,
            hub1,
            hub2_kp,
            hub2,
        }
    }

    fn config(&self, self_id: PeerId) -> OpsConfig {
        let members = BTreeSet::from([
            self.ana, self.bo, self.dana, self.eve, self.frank, self.hub1, self.hub2,
        ]);
        let coordinators = BTreeSet::from([self.dana, self.eve, self.frank]);
        let hub_relays = BTreeSet::from([self.hub1, self.hub2]);
        OpsConfig::production(
            self_id,
            PINE_RIDGE_CHANNEL,
            members,
            coordinators,
            hub_relays,
        )
    }
}

fn sign_tx(
    kp: &MaskKeypair,
    inc: u32,
    seq: u64,
    epoch_day: u32,
    atoms: &[OpsAtom],
) -> SignedOpsTxV1 {
    let wire_atoms: Vec<OpsAtomWire> = atoms.iter().map(OpsAtomWire::from).collect();
    SignedOpsTxV1::sign(kp, &PINE_RIDGE_CHANNEL, inc, seq, epoch_day, wire_atoms)
        .expect("sign test tx")
}

fn commit(state: &OpsState, event: OpsEvent) -> (OpsState, Vec<OpsEffect>) {
    let (s1, eff1) = step(state, event);
    if s1.staged.is_some() {
        assert!(eff1.contains(&OpsEffect::PersistOpsDelta));
        let (s2, eff2) = step(&s1, OpsEvent::DiskCommitOk);
        let mut all = eff1;
        all.extend(eff2);
        (s2, all)
    } else {
        (s1, eff1)
    }
}

/// Deterministically search for a pair `(tx_win, tx_lose)` where `tx_win.op_hash() < tx_lose.op_hash()`,
/// exercising the exact F-01 failure mode where `compact_op_log` previously picked the higher `OpHash`.
fn find_lower_hash_winner_pair(
    mut make_win: impl FnMut(usize) -> SignedOpsTxV1,
    mut make_lose: impl FnMut(usize) -> SignedOpsTxV1,
) -> (SignedOpsTxV1, SignedOpsTxV1) {
    for i in 0..256 {
        let w = make_win(i);
        let wh = w.op_hash().unwrap();
        for j in 0..256 {
            let l = make_lose(j);
            let lh = l.op_hash().unwrap();
            if wh < lh {
                return (w, l);
            }
        }
    }
    panic!("must find op_hash(win) < op_hash(lose) within 256x256 trials");
}

#[test]
fn f01_whole_atom_equivocation_no_franken_record_and_compact_op_log_convergence() {
    let r = PineRidgeRoster::new();

    // 1. MemberCheckIn: Help (lower q_code, shorter note, lower epoch_day, LOWER OpHash)
    // vs Safe (higher q_code, lexicographically higher note, higher epoch_day, HIGHER OpHash).
    let (m_win, m_lose) = find_lower_hash_winner_pair(
        |i| {
            sign_tx(
                &r.ana_kp,
                1,
                1,
                100,
                &[OpsAtom::MemberCheckIn {
                    status: WelfareStatus::Help,
                    q_code: QCode::Med,
                    note: format!("pine-ridge med {i}"),
                }],
            )
        },
        |j| {
            sign_tx(
                &r.ana_kp,
                1,
                1,
                109,
                &[OpsAtom::MemberCheckIn {
                    status: WelfareStatus::Safe,
                    q_code: QCode::Com,
                    note: format!("zzzz-safe-override-{j}"),
                }],
            )
        },
    );

    // 2. GuestCheckIn: Help vs Safe at equal (inc=1, seq=1).
    let (g_win, g_lose) = find_lower_hash_winner_pair(
        |i| {
            sign_tx(
                &r.hub1_kp,
                1,
                1,
                100,
                &[OpsAtom::GuestCheckIn {
                    slot: 3,
                    status: WelfareStatus::Help,
                    handle: format!("Ada-{i}"),
                    note: "north creek".into(),
                }],
            )
        },
        |j| {
            sign_tx(
                &r.hub1_kp,
                1,
                1,
                108,
                &[OpsAtom::GuestCheckIn {
                    slot: 3,
                    status: WelfareStatus::Safe,
                    handle: format!("Zoe-{j}"),
                    note: "zzzz-fine".into(),
                }],
            )
        },
    );

    // 3. OpenPostV2: Need vs Offer at equal (slot_inc=1, slot_seq=1) (even across different tx.seq!).
    let (p_win, p_lose) = find_lower_hash_winner_pair(
        |i| {
            sign_tx(
                &r.bo_kp,
                1,
                1,
                100,
                &[OpsAtom::OpenPostV2 {
                    slot: 0,
                    slot_inc: 1,
                    slot_seq: 1,
                    post_kind: PostKind::Need,
                    q_code: QCode::Med,
                    urgency: Urgency::Standard,
                    confirmed: false,
                    geo: None,
                    place: "pine-hall".into(),
                    body: format!("insulin need {i}"),
                    contact: "cot-2".into(),
                }],
            )
        },
        |j| {
            sign_tx(
                &r.bo_kp,
                1,
                2,
                109,
                &[OpsAtom::OpenPostV2 {
                    slot: 0,
                    slot_inc: 1,
                    slot_seq: 1,
                    post_kind: PostKind::Offer,
                    q_code: QCode::Com,
                    urgency: Urgency::Emergency,
                    confirmed: false,
                    geo: GeoPoint::new(45_00000, -122_00000),
                    place: "zzzz-place".into(),
                    body: format!("zzzz-offer-{j}"),
                    contact: "zzzz-desk".into(),
                }],
            )
        },
    );

    // 4. SetBulletin: higher lamport with lower OpHash vs lower lamport with higher OpHash.
    let (b_win, b_lose) = find_lower_hash_winner_pair(
        |i| {
            sign_tx(
                &r.dana_kp,
                1,
                1,
                100,
                &[OpsAtom::SetBulletin {
                    lamport: 9,
                    body: format!("Pine Ridge boil water #{i}"),
                }],
            )
        },
        |j| {
            sign_tx(
                &r.dana_kp,
                1,
                1,
                105,
                &[OpsAtom::SetBulletin {
                    lamport: 2,
                    body: format!("zzzz stale notice #{j}"),
                }],
            )
        },
    );

    // 5. TeamCheckIn: Help (lower other fields, lower OpHash) vs Safe (higher other fields, higher OpHash).
    let (t_win, t_lose) = find_lower_hash_winner_pair(
        |i| {
            sign_tx(
                &r.hub2_kp,
                1,
                1,
                100,
                &[OpsAtom::TeamCheckIn {
                    slot: 1,
                    status: WelfareStatus::Help,
                    active_in_field: false,
                    headcount: 2,
                    interval_mins: 15,
                    geo: None,
                    callsign: format!("SAR-{i}"),
                    sector: "east-ridge".into(),
                }],
            )
        },
        |j| {
            sign_tx(
                &r.hub2_kp,
                1,
                1,
                107,
                &[OpsAtom::TeamCheckIn {
                    slot: 1,
                    status: WelfareStatus::Safe,
                    active_in_field: true,
                    headcount: 9,
                    interval_mins: 60,
                    geo: GeoPoint::new(44_50000, -121_50000),
                    callsign: format!("ZZZ-{j}"),
                    sector: "zzzz-sector".into(),
                }],
            )
        },
    );

    // Also attach a MarkAnswered vouch on Bo's post, plus equivocating AssignPost (differing
    // only in epoch_day!) and PinBlob (differing in size/filename) with lower-OpHash winners!
    let vouch = sign_tx(
        &r.ana_kp,
        1,
        2,
        101,
        &[OpsAtom::MarkAnswered {
            target_author: r.bo,
            slot: 0,
            slot_inc: 1,
            slot_seq: 1,
        }],
    );
    let (assign_win, assign_lose) = find_lower_hash_winner_pair(
        |i| {
            sign_tx(
                &r.eve_kp,
                1,
                1,
                105 + (i as u32 % 3),
                &[OpsAtom::AssignPost {
                    target_author: r.bo,
                    slot: 0,
                    slot_inc: 1,
                    slot_seq: 1,
                    lamport: 4,
                    state: TaskState::Assigned,
                    confirmed: true,
                    unit: "Pine-1".into(),
                }],
            )
        },
        |j| {
            sign_tx(
                &r.eve_kp,
                1,
                1,
                90 + (j as u32 % 3),
                &[OpsAtom::AssignPost {
                    target_author: r.bo,
                    slot: 0,
                    slot_inc: 1,
                    slot_seq: 1,
                    lamport: 4,
                    state: TaskState::Assigned,
                    confirmed: true,
                    unit: "Pine-1".into(),
                }],
            )
        },
    );
    let map_blob = BlobHash::from_label("pine-ridge-offline-map");
    let (pin_win, pin_lose) = find_lower_hash_winner_pair(
        |i| {
            sign_tx(
                &r.frank_kp,
                1,
                1,
                100,
                &[OpsAtom::PinBlob {
                    blob_hash: map_blob,
                    size: 9_000 + i as u32,
                    kind: 2,
                    filename: "pine-map.pmtiles".into(),
                }],
            )
        },
        |j| {
            sign_tx(
                &r.frank_kp,
                1,
                1,
                100,
                &[OpsAtom::PinBlob {
                    blob_hash: map_blob,
                    size: 1_000 + j as u32,
                    kind: 1,
                    filename: "old-map.pmtiles".into(),
                }],
            )
        },
    );

    let all_ops = vec![
        m_win.clone(),
        m_lose,
        g_win.clone(),
        g_lose,
        p_win.clone(),
        p_lose,
        b_win.clone(),
        b_lose,
        t_win.clone(),
        t_lose,
        vouch,
        assign_win,
        assign_lose,
        pin_win,
        pin_lose,
    ];

    // Apply in forward order on Island A and reverse order on Island B, committing one by one
    // so `compact_op_log` runs after EVERY single step!
    let mut node_a = OpsState::new(r.config(r.ana), 110);
    for tx in &all_ops {
        (node_a, _) = commit(
            &node_a,
            OpsEvent::ReceiveOpsBatch {
                carrier: r.hub1,
                carrier_sig_valid: true,
                ops: vec![tx.clone()],
            },
        );
    }

    let mut node_b = OpsState::new(r.config(r.bo), 110);
    for tx in all_ops.iter().rev() {
        (node_b, _) = commit(
            &node_b,
            OpsEvent::ReceiveOpsBatch {
                carrier: r.hub1,
                carrier_sig_valid: true,
                ops: vec![tx.clone()],
            },
        );
    }

    let view_a = project_view(&node_a);
    let view_b = project_view(&node_b);
    assert_eq!(
        view_a, view_b,
        "forward vs reverse equivocation views must match"
    );

    // Verify ZERO Franken-record field tearing: winning atom's exact fields are preserved intact!
    let ana_rec = &node_a.committed.roll_call[&SubjectKey::Member(r.ana)];
    assert_eq!(ana_rec.status, WelfareStatus::Help);
    assert_eq!(ana_rec.q_code, QCode::Med);
    assert_eq!(ana_rec.epoch_day, 100);
    assert!(ana_rec.note.starts_with("pine-ridge med "));

    let guest_rec = &node_a.committed.roll_call[&SubjectKey::Guest {
        hub: r.hub1,
        slot: 3,
    }];
    assert_eq!(guest_rec.status, WelfareStatus::Help);
    assert!(guest_rec.handle.starts_with("Ada-"));
    assert_eq!(guest_rec.note, "north creek");
    assert_eq!(guest_rec.epoch_day, 100);

    let post_rec = &node_a.committed.board[&BoardKey {
        author: r.bo,
        slot: 0,
    }];
    assert_eq!(post_rec.post_kind, PostKind::Need);
    assert_eq!(post_rec.q_code, QCode::Med);
    assert_eq!(post_rec.urgency, Urgency::Standard);
    assert_eq!(post_rec.place, "pine-hall");
    assert_eq!(post_rec.contact, "cot-2");
    assert_eq!(post_rec.geo, None);
    assert_eq!(post_rec.epoch_day, 100);
    assert!(
        post_rec.responders.contains_key(&r.ana),
        "responders set must stay unioned"
    );

    let team_rec = &node_a.committed.teams[&TeamKey {
        hub: r.hub2,
        slot: 1,
    }];
    assert_eq!(team_rec.status, WelfareStatus::Help);
    assert!(!team_rec.active_in_field);
    assert_eq!(team_rec.headcount, 2);
    assert_eq!(team_rec.interval_mins, 15);
    assert_eq!(team_rec.geo, None);
    assert!(team_rec.callsign.starts_with("SAR-"));
    assert_eq!(team_rec.sector, "east-ridge");
    assert_eq!(team_rec.epoch_day, 100);

    assert_eq!(
        view_a.bulletin.as_ref().map(|b| b.lamport),
        Some(9),
        "high-lamport bulletin must win"
    );

    // Sync compacted `node_a` to a brand-new late-joining `node_c` via salted anti-entropy repair!
    let mut node_c = OpsState::new(r.config(r.frank), 110);
    let c_digest = compute_sync_digest(&node_c, 0xCAFE_1234);
    let repairs = compute_repair_ops(&node_a, &c_digest);
    (node_c, _) = commit(
        &node_c,
        OpsEvent::ReceiveOpsBatch {
            carrier: r.hub1,
            carrier_sig_valid: true,
            ops: repairs,
        },
    );

    assert_eq!(
        project_view(&node_c),
        view_a,
        "late-joining node C syncing from compacted node A must converge to identical Help/Need/Bulletin view"
    );
    for salt in [0u32, 1, 0xDEAD_BEEF] {
        assert_eq!(
            compute_sync_digest(&node_a, salt).bucket_digests,
            compute_sync_digest(&node_c, salt).bucket_digests
        );
        assert_eq!(
            compute_sync_digest(&node_a, salt).bucket_digests,
            compute_sync_digest(&node_b, salt).bucket_digests
        );
    }
}

#[test]
fn c15_slot_wide_dismiss_never_counts_as_a_keep() {
    let r = PineRidgeRoster::new();
    let mut st = OpsState::new(r.config(r.ana), 100);
    let guest_tx = sign_tx(
        &r.hub1_kp,
        1,
        1,
        100,
        &[OpsAtom::GuestCheckIn {
            slot: 0,
            status: WelfareStatus::Help,
            handle: "SpamBot".into(),
            note: "noise".into(),
        }],
    );
    let dismiss_tx = sign_tx(
        &r.dana_kp,
        1,
        1,
        100,
        &[OpsAtom::DismissQuarantined {
            hub: r.hub1,
            slot: 0,
        }],
    );
    (st, _) = commit(
        &st,
        OpsEvent::ReceiveOpsBatch {
            carrier: r.hub1,
            carrier_sig_valid: true,
            ops: vec![guest_tx, dismiss_tx],
        },
    );
    let rec = &st.committed.roll_call[&SubjectKey::Guest {
        hub: r.hub1,
        slot: 0,
    }];
    assert!(rec.dismissed_by.contains(&r.dana));
    assert!(
        rec.ver_cleared_by.is_empty(),
        "a Dismiss must never lift quarantine"
    );
}

#[test]
fn f05_set_guest_disposition_0x0c_active_dismiss_out_of_order_slot_reuse_and_block_reversal() {
    let r = PineRidgeRoster::new();
    let disp_atom = OpsAtom::SetGuestDisposition {
        action: ClearQuarantineAction::Dismiss,
        hub: r.hub1,
        slot: 7,
        target_inc: 1,
        target_seq: 1,
    };
    let mut atom_bytes = Vec::new();
    OpsAtomWire::from(&disp_atom)
        .encode_into(&mut atom_bytes)
        .expect("encode 0x0C SetGuestDisposition");
    assert_eq!(atom_bytes[0], ATOM_TAG_GUEST_DISPOSITION_V2);
    assert_eq!(ATOM_TAG_GUEST_DISPOSITION_V2, 0x0C);
    assert_eq!(atom_bytes.len(), 24, "0x0C atom must be exact 24 bytes");

    let disp_tx = sign_tx(&r.dana_kp, 1, 1, 100, &[disp_atom]);
    let raw_disp = disp_tx.encode().unwrap();
    assert_eq!(raw_disp.len(), 138, "bare 0x0C SignedOpsTxV1 must be 138B");
    let mac_key = derive_pq_channel_mac_key(&PINE_RIDGE_CHANNEL, &[0x55; 32]);
    let wrapped = seal_pq_auth_frame(&mac_key, &raw_disp).unwrap();
    assert_eq!(wrapped.len(), 155);
    assert!(wrapped.len() <= 172);
    assert_eq!(SignedOpsTxV1::decode(&raw_disp).unwrap(), disp_tx);

    // Non-coordinator cannot authorize SetGuestDisposition.
    let unauth_disp = sign_tx(
        &r.bo_kp,
        1,
        1,
        100,
        &[OpsAtom::SetGuestDisposition {
            action: ClearQuarantineAction::Dismiss,
            hub: r.hub1,
            slot: 7,
            target_inc: 1,
            target_seq: 1,
        }],
    );
    let st0 = OpsState::new(r.config(r.ana), 100);
    let (st_unauth, eff_unauth) = step(
        &st0,
        OpsEvent::ReceiveOpsBatch {
            carrier: r.bo,
            carrier_sig_valid: true,
            ops: vec![unauth_disp],
        },
    );
    assert!(eff_unauth.is_empty());
    assert_eq!(st_unauth, st0);

    // Out-of-order pre-stage check: `disp_tx` arrives BEFORE `guest1`!
    let guest1 = sign_tx(
        &r.hub1_kp,
        1,
        1,
        100,
        &[OpsAtom::GuestCheckIn {
            slot: 7,
            status: WelfareStatus::Help,
            handle: "DuplicateRow".into(),
            note: "test".into(),
        }],
    );
    let guest2 = sign_tx(
        &r.hub1_kp,
        1,
        2,
        101,
        &[OpsAtom::GuestCheckIn {
            slot: 7,
            status: WelfareStatus::Help,
            handle: "NewFamily".into(),
            note: "pine ridge gym".into(),
        }],
    );

    let (st_pre, _) = commit(
        &st0,
        OpsEvent::ReceiveOpsBatch {
            carrier: r.dana,
            carrier_sig_valid: true,
            ops: vec![disp_tx.clone()],
        },
    );
    assert!(
        project_view(&st_pre).roll_call_sorted.is_empty(),
        "pre-staged SetGuestDisposition placeholder must NOT render before GuestCheckIn arrives"
    );
    // Snapshot roundtrip of pre-staged placeholder preserves `has_checkin() == false`!
    let snap = seal_committed_snapshot(&st_pre.committed, &st_pre.blocked_latch, &[0x42; 32])
        .expect("seal snapshot");
    let restored_pre = open_snapshot(&snap, &[0x42; 32], r.config(r.ana)).expect("open snapshot");
    assert!(project_view(&restored_pre).roll_call_sorted.is_empty());

    // Now `guest1` arrives on an ACTIVE (unblocked) Hub -> both orders converge to dismissed!
    let (st_ba, _) = commit(
        &st_pre,
        OpsEvent::ReceiveOpsBatch {
            carrier: r.hub1,
            carrier_sig_valid: true,
            ops: vec![guest1.clone()],
        },
    );
    let (mut st_ab, _) = commit(
        &st0,
        OpsEvent::ReceiveOpsBatch {
            carrier: r.hub1,
            carrier_sig_valid: true,
            ops: vec![guest1.clone()],
        },
    );
    // Before dismissal, active-Hub guest1 is visible:
    assert_eq!(project_view(&st_ab).roll_call_sorted.len(), 1);
    (st_ab, _) = commit(
        &st_ab,
        OpsEvent::ReceiveOpsBatch {
            carrier: r.dana,
            carrier_sig_valid: true,
            ops: vec![disp_tx.clone()],
        },
    );
    assert_eq!(project_view(&st_ab), project_view(&st_ba));
    assert!(
        project_view(&st_ab).roll_call_sorted.is_empty(),
        "Desk [Dismiss] via 0x0C must hide guest row on active unblocked Hub"
    );

    // C6: Blocking the dismissing coordinator immediately resurfaces the guest row!
    let (st_blocked_coord, _) = commit(&st_ab, OpsEvent::BlockPeer { peer: r.dana });
    assert_eq!(
        project_view(&st_blocked_coord).roll_call_sorted.len(),
        1,
        "blocking dismissing coordinator must immediately undo dismissal"
    );

    // All 6 permutations of `[guest1(1,1), disp_tx(1,1), guest2(1,2)]` must converge so `NewFamily`
    // at `(1, 2)` is visible, unpoisoned, and has empty `ver_dismissed_by` / `ver_cleared_by`!
    let perms = [
        [&guest1, &disp_tx, &guest2],
        [&guest1, &guest2, &disp_tx],
        [&disp_tx, &guest1, &guest2],
        [&disp_tx, &guest2, &guest1],
        [&guest2, &guest1, &disp_tx],
        [&guest2, &disp_tx, &guest1],
    ];
    let mut ref_view = None;
    for perm in perms {
        let mut s = OpsState::new(r.config(r.ana), 101);
        for tx in perm {
            (s, _) = commit(
                &s,
                OpsEvent::ReceiveOpsBatch {
                    carrier: r.hub1,
                    carrier_sig_valid: true,
                    ops: vec![(*tx).clone()],
                },
            );
        }
        let v = project_view(&s);
        assert_eq!(v.roll_call_sorted.len(), 1);
        assert_eq!(v.roll_call_sorted[0].handle, "NewFamily");
        assert_eq!(v.roll_call_sorted[0].trust, TrustBadge::GuestViaHub);
        let rec = &s.committed.roll_call[&SubjectKey::Guest {
            hub: r.hub1,
            slot: 7,
        }];
        assert!(rec.ver_dismissed_by.is_empty());
        assert!(rec.ver_cleared_by.is_empty());
        assert_eq!(
            s.committed.op_log.len(),
            1,
            "compact_op_log must prune superseded guest1 and disp_tx"
        );
        if let Some(prev) = &ref_view {
            assert_eq!(&v, prev);
        } else {
            ref_view = Some(v);
        }
    }
}

#[test]
fn f06_self_excluding_lamport_recovers_from_blocked_rogue_u32_max_minus_1() {
    let r = PineRidgeRoster::new();
    let mut st_dana = OpsState::new(r.config(r.dana), 101);

    // Frank posts normal bulletin at lamport = 2, and opens a post that Frank assigns at lamport = 2.
    // The post travels on its own: coordinator atoms never share a transaction with others.
    let frank_post = sign_tx(
        &r.frank_kp,
        1,
        1,
        100,
        &[OpsAtom::OpenPost {
            slot: 0,
            slot_inc: 1,
            slot_seq: 1,
            post_kind: PostKind::Need,
            q_code: QCode::Med,
            body: "cots needed".into(),
        }],
    );
    let frank_bul = sign_tx(
        &r.frank_kp,
        1,
        2,
        100,
        &[
            OpsAtom::SetBulletin {
                lamport: 2,
                body: "Pine Ridge clinic open".into(),
            },
            OpsAtom::AssignPost {
                target_author: r.frank,
                slot: 0,
                slot_inc: 1,
                slot_seq: 1,
                lamport: 2,
                state: TaskState::Assigned,
                confirmed: true,
                unit: "Team-A".into(),
            },
        ],
    );

    // Compromised coordinator Eve inflates BOTH bulletin and assignment to `u32::MAX - 1`!
    let rogue_eve = sign_tx(
        &r.eve_kp,
        1,
        1,
        100,
        &[OpsAtom::SetBulletin {
            lamport: u32::MAX - 1,
            body: "FAKE ALL CLEAR".into(),
        }],
    );
    // A bulletin marks nobody's entry and an assignment marks Frank's: one transaction each.
    let rogue_eve_assign = sign_tx(
        &r.eve_kp,
        1,
        2,
        100,
        &[OpsAtom::AssignPost {
            target_author: r.frank,
            slot: 0,
            slot_inc: 1,
            slot_seq: 1,
            lamport: u32::MAX - 1,
            state: TaskState::Hold,
            confirmed: false,
            unit: "ROGUE".into(),
        }],
    );
    (st_dana, _) = commit(
        &st_dana,
        OpsEvent::ReceiveOpsBatch {
            carrier: r.frank,
            carrier_sig_valid: true,
            ops: vec![
                frank_post.clone(),
                frank_bul.clone(),
                rogue_eve.clone(),
                rogue_eve_assign.clone(),
            ],
        },
    );

    // Honest coordinator Dana emergency-counters BEFORE Eve is blocked, landing Dana at `u32::MAX`.
    assert_eq!(st_dana.next_bulletin_lamport(), Ok(u32::MAX));
    let bkey = BoardKey {
        author: r.frank,
        slot: 0,
    };
    assert_eq!(
        st_dana.committed.board[&bkey].next_assign_lamport_for(r.dana, &st_dana.blocked_latch),
        Ok(u32::MAX)
    );
    let dana_counter = st_dana
        .build_local_tx(
            &r.dana_kp,
            100,
            &[OpsAtom::SetBulletin {
                lamport: u32::MAX,
                body: "IGNORE FAKE NOTICE - STAY SHELTERED".into(),
            }],
        )
        .unwrap();
    (st_dana, _) = commit(
        &st_dana,
        OpsEvent::LocalPublishTx {
            tx: dana_counter.clone(),
        },
    );
    let dana_counter_assign = st_dana
        .build_local_tx(
            &r.dana_kp,
            100,
            &[OpsAtom::AssignPost {
                target_author: r.frank,
                slot: 0,
                slot_inc: 1,
                slot_seq: 1,
                lamport: u32::MAX,
                state: TaskState::Assigned,
                confirmed: true,
                unit: "Team-A".into(),
            }],
        )
        .unwrap();
    (st_dana, _) = commit(
        &st_dana,
        OpsEvent::LocalPublishTx {
            tx: dana_counter_assign.clone(),
        },
    );

    // Now Eve is revoked via `BlockPeer`!
    (st_dana, _) = commit(&st_dana, OpsEvent::BlockPeer { peer: r.eve });

    // Self-excluding Lamport recovery: Dana excludes BOTH blocked Eve AND Dana's own register,
    // computing `Frank(2) + 1 = 3` instead of failing with `InvalidBulletinLamport`!
    assert_eq!(st_dana.next_bulletin_lamport(), Ok(3));
    assert_eq!(st_dana.next_bulletin_lamport_for(r.dana), Ok(3));
    assert_eq!(
        st_dana.committed.board[&bkey].next_assign_lamport_for(r.dana, &st_dana.blocked_latch),
        Ok(3)
    );

    let dana_heal = st_dana
        .build_local_tx(
            &r.dana_kp,
            101,
            &[OpsAtom::SetBulletin {
                lamport: 3,
                body: "Pine Ridge water truck arrived".into(),
            }],
        )
        .unwrap();
    (st_dana, _) = commit(
        &st_dana,
        OpsEvent::LocalPublishTx {
            tx: dana_heal.clone(),
        },
    );
    let dana_heal_assign = st_dana
        .build_local_tx(
            &r.dana_kp,
            101,
            &[OpsAtom::AssignPost {
                target_author: r.frank,
                slot: 0,
                slot_inc: 1,
                slot_seq: 1,
                lamport: 3,
                state: TaskState::Matched,
                confirmed: true,
                unit: "Water-1".into(),
            }],
        )
        .unwrap();
    (st_dana, _) = commit(
        &st_dana,
        OpsEvent::LocalPublishTx {
            tx: dana_heal_assign.clone(),
        },
    );

    // Now Frank can ALSO post a subsequent update at `3 + 1 = 4`!
    assert_eq!(st_dana.next_bulletin_lamport_for(r.frank), Ok(4));
    assert_eq!(
        st_dana.committed.board[&bkey].next_assign_lamport_for(r.frank, &st_dana.blocked_latch),
        Ok(4)
    );

    // Order-independence check on another replica receiving `[dana_heal, dana_counter, frank_bul]` + BlockPeer(eve):
    let mut st_other = OpsState::new(r.config(r.ana), 101);
    (st_other, _) = commit(&st_other, OpsEvent::BlockPeer { peer: r.eve });
    for tx in [
        &dana_heal_assign,
        &dana_heal,
        &dana_counter,
        &dana_counter_assign,
        &frank_post,
        &frank_bul,
    ] {
        (st_other, _) = commit(
            &st_other,
            OpsEvent::ReceiveOpsBatch {
                carrier: r.dana,
                carrier_sig_valid: true,
                ops: vec![(*tx).clone()],
            },
        );
    }
    let view_dana = project_view(&st_dana);
    let view_other = project_view(&st_other);
    assert_eq!(view_dana, view_other);
    assert_eq!(
        view_dana
            .bulletin
            .as_ref()
            .map(|b| (b.lamport, b.body.as_str())),
        Some((3, "Pine Ridge water truck arrived"))
    );
    assert_eq!(view_dana.board_view[&bkey].assigned_unit, "Water-1");
}

#[test]
fn f10_u32_max_slot_seq_not_born_closed_and_inc_u32_max_rejected_and_half_reassembler_hardened() {
    let r = PineRidgeRoster::new();
    assert_eq!(MAX_FERRY_TX_COUNT, 65_535);

    // 1. Closed single post slot at `(slot_inc: 1, slot_seq: u32::MAX)` must bump `slot_inc` to 2, `slot_seq` to 1!
    let mut cfg = r.config(r.ana);
    cfg.max_post_slots = 1;
    let mut st = OpsState::new(cfg, 100);
    let open_max = st
        .build_local_tx(
            &r.ana_kp,
            100,
            &[
                OpsAtom::OpenPost {
                    slot: 0,
                    slot_inc: 1,
                    slot_seq: u32::MAX,
                    post_kind: PostKind::Need,
                    q_code: QCode::H2o,
                    body: "old closed need".into(),
                },
                OpsAtom::ClosePost {
                    target_author: r.ana,
                    slot: 0,
                    slot_inc: 1,
                    slot_seq: u32::MAX,
                },
            ],
        )
        .unwrap();
    (st, _) = commit(&st, OpsEvent::LocalPublishTx { tx: open_max });
    let (slot, next_inc, next_seq) = select_author_post_slot(
        &st.committed,
        &st.blocked_latch,
        &st.sidelined_set(),
        r.ana,
        1,
    );
    assert_eq!((slot, next_inc, next_seq), (0, 2, 1));
    let reopen = st
        .build_local_tx(
            &r.ana_kp,
            100,
            &[OpsAtom::OpenPost {
                slot,
                slot_inc: next_inc,
                slot_seq: next_seq,
                post_kind: PostKind::Need,
                q_code: QCode::Med,
                body: "fresh open emergency".into(),
            }],
        )
        .unwrap();
    (st, _) = commit(&st, OpsEvent::LocalPublishTx { tx: reopen });
    let pv = project_view(&st);
    assert_eq!(
        pv.board_view[&BoardKey {
            author: r.ana,
            slot: 0
        }]
            .lifecycle,
        lantern_ops::PostLifecycleView::Open,
        "post after closed u32::MAX slot must NOT be born Closed"
    );

    // 2. Wire `SignedOpsTxV1` with `inc == u32::MAX` is rejected on sign and decode!
    assert_eq!(
        SignedOpsTxV1::sign(
            &r.ana_kp,
            &PINE_RIDGE_CHANNEL,
            u32::MAX,
            1,
            100,
            vec![OpsAtomWire::MemberCheckIn {
                status: WelfareStatus::Safe,
                q_code: QCode::NONE,
                note: String::new(),
            }],
        ),
        Err(WireError::InvalidSequence)
    );
    let mut valid_raw = sign_tx(
        &r.ana_kp,
        1,
        1,
        100,
        &[OpsAtom::MemberCheckIn {
            status: WelfareStatus::Safe,
            q_code: QCode::NONE,
            note: String::new(),
        }],
    )
    .encode()
    .unwrap();
    valid_raw[33..37].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(
        SignedOpsTxV1::decode(&valid_raw),
        Err(WireError::InvalidSequence)
    );

    // 3. `OpsHalfReassembler` rejects malformed complete/partial atoms in `half_0` AND evicts poisoned
    // hash-matching pairs that fail `SignedOpsTxV1::decode` instead of pinning `h0` forever!
    let mut reasm = OpsHalfReassembler::default();
    let total_len: usize = 180;
    let mid = total_len.div_ceil(2);
    let mut bad_full = vec![0u8; total_len];
    bad_full[0] = lantern_ops::OPS_TAG_SIGNED_TX_V1;
    bad_full[1..33].copy_from_slice(r.dana.as_bytes());
    bad_full[33..37].copy_from_slice(&1u32.to_le_bytes());
    bad_full[37..45].copy_from_slice(&1u64.to_le_bytes());
    bad_full[45..49].copy_from_slice(&100u32.to_le_bytes());
    bad_full[49] = 1; // 1 atom
    bad_full[50] = 0xFE; // invalid unknown atom tag inside half_0!
    let hash_bad = OpHash::compute(&bad_full);
    let mut tag6 = [0u8; 6];
    tag6.copy_from_slice(&hash_bad.0[..6]);
    let bad_h0 = OpsTxHalfV1 {
        half_idx: 0,
        op_tag6: tag6,
        total_len: total_len as u16,
        data: bad_full[..mid].to_vec(),
    };
    assert_eq!(
        reasm.push_half(bad_h0),
        Err(WireError::HalfHeaderInvalid),
        "malformed atom tag in half_0 must be rejected before taking a slot"
    );
    assert_eq!(reasm.pending_len(), 0);

    // Craft a `(craft_h0, craft_h1)` where `craft_h0` has a valid `SetBulletin` prefix up to `mid`,
    // while `craft_h1` contains invalid UTF-8 (`0xFF`) in the bulletin body tail AND `op_tag6`
    // matches `OpHash(craft_h0 || craft_h1)[..6]`: reassembly decode fails and MUST drop the slot!
    let body_len = total_len - 50 - 64 - 6; // 60B SetBulletin body -> straddles mid = 90
    let mut craft = vec![0u8; total_len];
    craft[0] = lantern_ops::OPS_TAG_SIGNED_TX_V1;
    craft[1..33].copy_from_slice(r.dana.as_bytes());
    craft[33..37].copy_from_slice(&1u32.to_le_bytes());
    craft[37..45].copy_from_slice(&1u64.to_le_bytes());
    craft[45..49].copy_from_slice(&100u32.to_le_bytes());
    craft[49] = 1;
    craft[50] = lantern_ops::ATOM_TAG_SET_BULLETIN;
    craft[51..55].copy_from_slice(&1u32.to_le_bytes());
    craft[55] = body_len as u8;
    for b in &mut craft[56..mid] {
        *b = b'a';
    }
    craft[mid] = 0xFF; // invalid UTF-8 in half_1!
    let h_craft = OpHash::compute(&craft);
    let mut craft_tag6 = [0u8; 6];
    craft_tag6.copy_from_slice(&h_craft.0[..6]);
    let ch0 = OpsTxHalfV1 {
        half_idx: 0,
        op_tag6: craft_tag6,
        total_len: total_len as u16,
        data: craft[..mid].to_vec(),
    };
    let ch1 = OpsTxHalfV1 {
        half_idx: 1,
        op_tag6: craft_tag6,
        total_len: total_len as u16,
        data: craft[mid..].to_vec(),
    };
    assert_eq!(reasm.push_half(ch0).unwrap(), None);
    assert_eq!(reasm.pending_len(), 1);
    assert_eq!(reasm.push_half(ch1), Err(WireError::InvalidUtf8));
    assert_eq!(
        reasm.pending_len(),
        0,
        "poisoned hash-matching half_0 failing full decode must be evicted immediately"
    );

    // Meanwhile a real oversized bulletin still splits and reassembles cleanly!
    let real_tx = sign_tx(
        &r.dana_kp,
        1,
        2,
        100,
        &[OpsAtom::SetBulletin {
            lamport: 1,
            body: "Pine Ridge emergency shelter open at elementary school gymnasium; hot meals & power".into(),
        }],
    );
    let real_halves = encode_tx_for_mtu(&real_tx, 172).unwrap();
    assert_eq!(real_halves.len(), 2);
    let rh0 = OpsTxHalfV1::decode(&real_halves[0]).unwrap();
    let rh1 = OpsTxHalfV1::decode(&real_halves[1]).unwrap();
    assert_eq!(reasm.push_half(rh0).unwrap(), None);
    assert_eq!(reasm.push_half(rh1).unwrap(), Some(real_tx));
}

#[test]
fn phase2_3_sync_sub_digest_0x27_and_52x_repair_reduction() {
    let r = PineRidgeRoster::new();
    let mac_key = derive_pq_channel_mac_key(&PINE_RIDGE_CHANNEL, &[0x77; 32]);

    // Populate a 512-guest Pine Ridge shelter on Hub A; Hub B has 511 of those 512 ops + misses 1 PQ burn.
    let mut hub_a = OpsState::new(r.config(r.hub1), 100);
    let mut hub_b = OpsState::new(r.config(r.hub2), 100);

    // Register PQ burn commitment for Frank on both hubs, burn Frank only on Hub A.
    let frank_preimage = derive_key("pine-ridge-pq-burn-test", &[b"frank"]);
    let frank_commit = derive_pq_burn_commit(r.frank.as_bytes(), &frank_preimage);
    (hub_a, _) = commit(
        &hub_a,
        OpsEvent::RegisterPqBurnCommit {
            peer: r.frank,
            commit: frank_commit,
        },
    );
    (hub_b, _) = commit(
        &hub_b,
        OpsEvent::RegisterPqBurnCommit {
            peer: r.frank,
            commit: frank_commit,
        },
    );
    (hub_a, _) = commit(
        &hub_a,
        OpsEvent::ReceivePqBurn {
            target: r.frank,
            preimage: frank_preimage,
        },
    );

    let mut guests_512 = Vec::with_capacity(512);
    for slot in 0..512u16 {
        let tx = sign_tx(
            &r.hub1_kp,
            1,
            u64::from(slot) + 1,
            100,
            &[OpsAtom::GuestCheckIn {
                slot,
                status: if slot % 16 == 0 {
                    WelfareStatus::Help
                } else {
                    WelfareStatus::Safe
                },
                handle: format!("Guest-{slot:03}"),
                note: "pine ridge".into(),
            }],
        );
        guests_512.push(tx);
    }

    (hub_a, _) = commit(
        &hub_a,
        OpsEvent::ReceiveOpsBatch {
            carrier: r.hub1,
            carrier_sig_valid: true,
            ops: guests_512.clone(),
        },
    );
    // Hub B receives all except guest #511!
    (hub_b, _) = commit(
        &hub_b,
        OpsEvent::ReceiveOpsBatch {
            carrier: r.hub1,
            carrier_sig_valid: true,
            ops: guests_512[..511].to_vec(),
        },
    );
    let missing_hash = guests_512[511].op_hash().unwrap();
    assert!(sub_bucket_index(&missing_hash) < 64);

    let salt = 0x1357_9BDF;
    let coarse_b = compute_sync_digest(&hub_b, salt);
    let coarse_a = compute_sync_digest(&hub_a, salt);
    let coarse_repairs = compute_repair_ops(&hub_a, &coarse_b);
    assert!(
        coarse_repairs.len() >= 40,
        "8-bucket digest dumps ~64-128 ops on 512-op state (got {})",
        coarse_repairs.len()
    );

    // Verify XOR of all 64 sub-buckets equals the coarse bucket digest!
    for b_idx in 0..8u8 {
        let sd = compute_sync_sub_digest(&hub_a, salt, b_idx);
        let xor_all = sd.sub_digests.iter().fold(0u16, |acc, &x| acc ^ x);
        assert_eq!(xor_all, coarse_a.bucket_digests[usize::from(b_idx)]);
    }

    // Wire framing + StrictPqMac check on `0x27 SyncSubDigestV1`:
    let sample_sd = compute_sync_sub_digest(&hub_b, salt, 0);
    let bare_sd = sample_sd.encode();
    assert_eq!(bare_sd[0], OPS_TAG_SYNC_SUB_DIGEST_V1);
    assert_eq!(OPS_TAG_SYNC_SUB_DIGEST_V1, 0x27);
    assert_eq!(bare_sd.len(), SYNC_SUB_DIGEST_V1_LEN);
    assert_eq!(SYNC_SUB_DIGEST_V1_LEN, 138);
    assert_eq!(SyncSubDigestV1::decode(&bare_sd).unwrap(), sample_sd);
    assert_eq!(
        decode_wire_frame_with_auth(&bare_sd, ChannelAuthMode::StrictPqMac, Some(&mac_key)),
        Err(WireError::PqChannelAuthRequired)
    );
    let pq_sd = seal_pq_auth_frame(&mac_key, &bare_sd).unwrap();
    assert_eq!(pq_sd.len(), 138 + PQ_AUTH_OVERHEAD_LEN);
    assert!(pq_sd.len() <= 172);
    assert_eq!(
        decode_wire_frame_with_auth(&pq_sd, ChannelAuthMode::StrictPqMac, Some(&mac_key)).unwrap(),
        (OpsWireFrame::SyncSubDigest(sample_sd), true)
    );

    // Drill down ONLY into differing buckets using `0x27 SyncSubDigestV1`:
    let mut sub_repairs = Vec::new();
    let mut sub_burns = Vec::new();
    for b_idx in 0..8u8 {
        if coarse_a.bucket_digests[usize::from(b_idx)]
            != coarse_b.bucket_digests[usize::from(b_idx)]
        {
            let b_sub = compute_sync_sub_digest(&hub_b, salt, b_idx);
            sub_repairs.extend(compute_sub_bucket_repair_ops(&hub_a, &b_sub));
            sub_burns.extend(compute_sub_bucket_repair_pq_burns(&hub_a, &b_sub));
        }
    }

    assert!(
        sub_repairs.len() <= 4,
        "64-sub-bucket drill-down must isolate ~1-2 ops instead of {}, got {}",
        coarse_repairs.len(),
        sub_repairs.len()
    );
    assert!(sub_repairs.contains(&guests_512[511]));
    assert_eq!(sub_burns.len(), 1);
    assert_eq!(sub_burns[0].target, r.frank);

    // Apply sub-bucket repairs + PQ burn on Hub B -> 100% convergence!
    (hub_b, _) = commit(
        &hub_b,
        OpsEvent::ReceiveOpsBatch {
            carrier: r.hub1,
            carrier_sig_valid: true,
            ops: sub_repairs,
        },
    );
    (hub_b, _) = commit(
        &hub_b,
        OpsEvent::ReceivePqBurn {
            target: sub_burns[0].target,
            preimage: sub_burns[0].preimage,
        },
    );
    assert_eq!(
        compute_sync_digest(&hub_a, 0x9999).bucket_digests,
        compute_sync_digest(&hub_b, 0x9999).bucket_digests
    );
    assert_eq!(project_view(&hub_a), project_view(&hub_b));
}

#[test]
fn phase2_3_roster_vouch_0x28_wire_auth_and_domain_sig() {
    let r = PineRidgeRoster::new();
    assert_eq!(OPS_TAG_ROSTER_VOUCH_V1, 0x28);
    assert_eq!(DOMAIN_V2_OPS_ROSTER_VOUCH, "lantern-v1-ops-roster-vouch");
    let mac_key = derive_pq_channel_mac_key(&PINE_RIDGE_CHANNEL, &[0x88; 32]);

    let new_hub_kp = MaskKeypair::from_seed(derive_key("pine-ridge-hub3", &[b"hub3"]));
    let new_hub = PeerId::from(new_hub_kp.public_key());
    let pq_commit = [0xAB; 32];

    // 1. Without PQ commit (`110 B` bare, `127 B` PQ-wrapped):
    let v_no_pq =
        RosterVouchV1::sign(&r.dana_kp, &PINE_RIDGE_CHANNEL, new_hub, true, true, None).unwrap();
    let raw_no_pq = v_no_pq.encode();
    assert_eq!(raw_no_pq[0], OPS_TAG_ROSTER_VOUCH_V1);
    assert_eq!(raw_no_pq.len(), ROSTER_VOUCH_V1_MIN_LEN);
    assert_eq!(ROSTER_VOUCH_V1_MIN_LEN, 110);
    assert_eq!(RosterVouchV1::decode(&raw_no_pq).unwrap(), v_no_pq);
    v_no_pq.verify(&PINE_RIDGE_CHANNEL, r.dana).unwrap();

    // 2. With PQ commit (`142 B` bare, `159 B <= 172 B` PQ-wrapped):
    let v_pq = RosterVouchV1::sign(
        &r.dana_kp,
        &PINE_RIDGE_CHANNEL,
        new_hub,
        true,
        true,
        Some(pq_commit),
    )
    .unwrap();
    let raw_pq = v_pq.encode();
    assert_eq!(raw_pq.len(), ROSTER_VOUCH_V1_MAX_LEN);
    assert_eq!(ROSTER_VOUCH_V1_MAX_LEN, 142);
    assert_eq!(
        decode_wire_frame_with_auth(&raw_pq, ChannelAuthMode::StrictPqMac, Some(&mac_key)),
        Err(WireError::PqChannelAuthRequired)
    );
    let wrapped = seal_pq_auth_frame(&mac_key, &raw_pq).unwrap();
    assert_eq!(wrapped.len(), 159);
    assert!(wrapped.len() <= 172);
    let (decoded_frame, pq_ok) =
        decode_wire_frame_with_auth(&wrapped, ChannelAuthMode::StrictPqMac, Some(&mac_key))
            .unwrap();
    assert!(pq_ok);
    assert_eq!(decoded_frame, OpsWireFrame::RosterVouch(v_pq.clone()));

    let coords = BTreeSet::from([r.dana, r.eve]);
    let empty_blk = BTreeSet::new();
    assert_eq!(
        v_pq.verify_against_coordinators(&PINE_RIDGE_CHANNEL, &coords, &empty_blk),
        Ok(r.dana)
    );
    // Blocked coordinator voucher is rejected:
    let blocked_dana = BTreeSet::from([r.dana]);
    assert!(
        v_pq.verify_against_coordinators(&PINE_RIDGE_CHANNEL, &coords, &blocked_dana)
            .is_err()
    );
    // Wrong channel_id is rejected:
    assert_eq!(
        v_pq.verify(b"wrong-channel-id", r.dana),
        Err(WireError::InvalidSignature)
    );
    // Tampered flags byte is rejected:
    let mut tampered = v_pq;
    tampered.is_coord = false;
    assert_eq!(
        tampered.verify(&PINE_RIDGE_CHANNEL, r.dana),
        Err(WireError::InvalidSignature)
    );
}

#[test]
fn phase2_3_guest_batch_packing_4_atoms_within_126b() {
    let r = PineRidgeRoster::new();
    let mut guests = Vec::new();
    for slot in 0..10u16 {
        guests.push((
            slot,
            if slot % 3 == 0 {
                WelfareStatus::Help
            } else {
                WelfareStatus::Safe
            },
            format!("Guest{slot}"),
            "pine hall".to_string(),
        ));
    }
    let txs =
        OpsState::build_local_guest_batch_txs(&r.hub1_kp, &PINE_RIDGE_CHANNEL, 1, 5, 100, &guests)
            .expect("pack 10 compact guests");
    // 10 compact guests (~22B/atom) pack 4 + 4 + 2 = 3 txs!
    assert_eq!(txs.len(), 3);
    assert_eq!(txs[0].atoms.len(), 4);
    assert_eq!(txs[1].atoms.len(), 4);
    assert_eq!(txs[2].atoms.len(), 2);
    assert_eq!((txs[0].seq, txs[1].seq, txs[2].seq), (5, 6, 7));
    for tx in &txs {
        let enc = tx.encode().unwrap();
        assert!(enc.len() <= SIGNED_TX_MAX_LEN);
        assert!(enc.len() - 114 <= SIGNED_TX_MAX_ATOMS_BYTES);
        tx.verify(&PINE_RIDGE_CHANNEL).unwrap();
    }

    // Max-length guests (58B/atom): 2 * 58 = 116 <= 126B, 3 * 58 = 174 > 126B -> 2 per tx!
    let max_guests: Vec<(u16, WelfareStatus, String, String)> = (0..5u16)
        .map(|slot| {
            (
                slot,
                WelfareStatus::Help,
                "H".repeat(MAX_GUEST_HANDLE_LEN),
                "N".repeat(MAX_GUEST_NOTE_LEN),
            )
        })
        .collect();
    let max_txs = OpsState::build_local_guest_batch_txs(
        &r.hub1_kp,
        &PINE_RIDGE_CHANNEL,
        1,
        1,
        100,
        &max_guests,
    )
    .expect("pack max-length guests");
    assert_eq!(max_txs.len(), 3);
    assert_eq!(max_txs[0].atoms.len(), 2);
    assert_eq!(max_txs[1].atoms.len(), 2);
    assert_eq!(max_txs[2].atoms.len(), 1);

    // Applying batched txs populates every single guest row identically!
    let mut st = OpsState::new(r.config(r.ana), 100);
    (st, _) = commit(
        &st,
        OpsEvent::ReceiveOpsBatch {
            carrier: r.hub1,
            carrier_sig_valid: true,
            ops: txs,
        },
    );
    assert_eq!(project_view(&st).roll_call_sorted.len(), 10);
}

#[test]
fn phase3_lt_fountain_carousel_codec_256b_and_30pct_loss_recovery() {
    let r = PineRidgeRoster::new();
    let mut guests = Vec::new();
    for slot in 0..80u16 {
        guests.push((
            slot,
            if slot % 7 == 0 {
                WelfareStatus::Help
            } else {
                WelfareStatus::Safe
            },
            format!("PineGuest-{slot:02}"),
            format!("cot #{slot} north wing"),
        ));
    }
    let txs =
        OpsState::build_local_guest_batch_txs(&r.hub1_kp, &PINE_RIDGE_CHANNEL, 1, 1, 102, &guests)
            .unwrap();
    let ferry_secret = [0x3C; 32];
    let ferry_bytes =
        seal_ferry_bundle_with_burns_and_salt(&txs, &BTreeMap::new(), &ferry_secret, [0x91; 16])
            .unwrap();
    assert!(
        ferry_bytes.len() > 1500,
        "ferry bundle should span multiple QR droplets (got {}B)",
        ferry_bytes.len()
    );

    let mut enc =
        FountainEncoder::new(&ferry_bytes, DEFAULT_FOUNTAIN_CHUNK_SIZE).expect("fountain encoder");
    assert_eq!(enc.bundle_tag4(), fountain_bundle_tag4(&ferry_bytes));
    let k = enc.chunk_count();
    assert!(k >= 7);

    // Run 1: Scanner starts at seed = 0 with 30% random QR glare/drop loss.
    let mut rng = ChaCha8Rng::seed_from_u64(0x5150_2026);
    let mut dec = FountainDecoder::new();
    let mut recovered = None;
    let mut received = 0usize;
    for _ in 0..(k * 6) {
        let drop_struct = enc.next_droplet();
        let wire = drop_struct.encode().expect("encode droplet");
        assert!(wire.len() <= MAX_FOUNTAIN_DROPLET_LEN);
        assert_eq!(MAX_FOUNTAIN_DROPLET_LEN, 256);
        assert_eq!(
            wire.len(),
            FOUNTAIN_DROPLET_HEADER_LEN + usize::from(DEFAULT_FOUNTAIN_CHUNK_SIZE)
        );
        // Drop 30% of droplets at random!
        if rng.gen_range(0..100) < 30 {
            continue;
        }
        received += 1;
        let parsed = FountainDropletV1::decode(&wire).expect("decode droplet");
        assert!(!parsed.indices().unwrap().is_empty());
        if let Some(bundle) = dec.push_droplet(parsed).expect("push droplet") {
            recovered = Some(bundle);
            break;
        }
    }
    let recovered_bytes = recovered.expect("must recover .bfferry bundle under 30% packet loss");
    assert_eq!(recovered_bytes, ferry_bytes);
    assert!(
        received <= k * 2,
        "LT RREF peeling should recover in low overhead (K={k}, received={received})"
    );
    let (decoded_txs, _) =
        open_ferry_bundle_with_burns(&recovered_bytes, &ferry_secret).expect("decrypt ferry");
    assert_eq!(decoded_txs.len(), txs.len());

    // Run 2: Late-arriving camera scanner starts at `seed = 250` (100% non-systematic droplets!)
    // with 35% random droplet loss!
    let mut dec_late = FountainDecoder::new();
    let mut recovered_late = None;
    for seed in 250..(250 + (k as u32) * 6) {
        if rng.gen_range(0..100) < 35 {
            continue;
        }
        let wire = enc.droplet_for_seed(seed).encode().unwrap();
        let parsed = FountainDropletV1::decode(&wire).unwrap();
        if let Some(bundle) = dec_late.push_droplet(parsed).unwrap() {
            recovered_late = Some(bundle);
            break;
        }
    }
    assert_eq!(recovered_late.as_deref(), Some(ferry_bytes.as_slice()));

    // Tamper & bound checks:
    let oversize = vec![0x46u8; MAX_FOUNTAIN_DROPLET_LEN + 1];
    assert_eq!(
        FountainDropletV1::decode(&oversize),
        Err(FountainError::DropletTooLarge {
            actual: MAX_FOUNTAIN_DROPLET_LEN + 1
        })
    );
    let mut dec_tamper = FountainDecoder::new();
    let mut bad_drop = enc.droplet_for_seed(0);
    bad_drop.payload[0] ^= 0xFF;
    let mut saw_tag_err = false;
    let _ = dec_tamper.push_droplet(bad_drop);
    for s in 1..(k as u32 + 5) {
        match dec_tamper.push_droplet(enc.droplet_for_seed(s)) {
            Err(FountainError::BundleTagMismatch) => {
                saw_tag_err = true;
                break;
            }
            Ok(Some(_)) => panic!("corrupted droplet payload must fail bundle_tag4 check"),
            _ => {}
        }
    }
    assert!(
        saw_tag_err,
        "corrupted droplet must be caught by bundle_tag4"
    );
}

/// `C15` + `F4`: a Keep lifts quarantine for the exact entry it names, not for the next guest in
/// the same slot, in every arrival order.
#[test]
fn c15_keep_lifts_quarantine_for_its_own_entry_only() {
    let r = PineRidgeRoster::new();
    let guest = |seq: u64, who: &str| {
        sign_tx(
            &r.hub1_kp,
            1,
            seq,
            100,
            &[OpsAtom::GuestCheckIn {
                slot: 3,
                status: WelfareStatus::Safe,
                handle: who.into(),
                note: String::new(),
            }],
        )
    };
    let keep = sign_tx(
        &r.dana_kp,
        1,
        1,
        100,
        &[OpsAtom::SetGuestDisposition {
            action: ClearQuarantineAction::Keep,
            hub: r.hub1,
            slot: 3,
            target_inc: 1,
            target_seq: 1,
        }],
    );
    let (rosa, mallory) = (guest(1, "Rosa"), guest(2, "Mallory"));
    let shown_after_block = |ops: Vec<SignedOpsTxV1>| {
        let mut st = OpsState::new(r.config(r.ana), 100);
        for op in ops {
            (st, _) = commit(
                &st,
                OpsEvent::ReceiveOpsBatch {
                    carrier: r.hub1,
                    carrier_sig_valid: true,
                    ops: vec![op],
                },
            );
        }
        let (st, _) = step(&st, OpsEvent::BlockPeer { peer: r.hub1 });
        let rows = project_view(&st).roll_call_sorted;
        assert_eq!(rows.len(), 1);
        (rows[0].handle.clone(), rows[0].trust)
    };
    for ops in [[&rosa, &keep], [&keep, &rosa]] {
        assert_eq!(
            shown_after_block(ops.into_iter().cloned().collect()),
            ("Rosa".to_string(), TrustBadge::GuestViaHub)
        );
    }
    for ops in [
        [&rosa, &keep, &mallory],
        [&rosa, &mallory, &keep],
        [&keep, &rosa, &mallory],
        [&keep, &mallory, &rosa],
        [&mallory, &rosa, &keep],
        [&mallory, &keep, &rosa],
    ] {
        assert_eq!(
            shown_after_block(ops.into_iter().cloned().collect()),
            ("Mallory".to_string(), TrustBadge::Quarantined)
        );
    }
}

/// `C15`: a slot-wide Keep can't be expressed, and its old wire form is rejected.
#[test]
fn c15_slot_wide_keep_is_rejected_on_the_wire() {
    let r = PineRidgeRoster::new();
    let dismiss = sign_tx(
        &r.dana_kp,
        1,
        1,
        100,
        &[OpsAtom::DismissQuarantined {
            hub: r.hub1,
            slot: 3,
        }],
    );
    let mut raw = dismiss.encode().unwrap();
    assert_eq!(SignedOpsTxV1::decode(&raw).unwrap(), dismiss);
    let atom = [0x07, 0x02]
        .into_iter()
        .chain(r.hub1.prefix8())
        .collect::<Vec<u8>>();
    let at = raw.windows(atom.len()).position(|w| w == atom).unwrap();
    raw[at + 1] = ClearQuarantineAction::Keep.to_byte();
    assert_eq!(
        SignedOpsTxV1::decode(&raw),
        Err(WireError::InvalidClearAction(1))
    );
}
