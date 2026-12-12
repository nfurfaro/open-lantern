//! Comprehensive unit and property tests for `lantern-ops` (Spine 5: `P1`–`P7`, `C1`–`C7`, `F1`–`F2`).

use std::collections::BTreeSet;

use lantern_crypto::{MaskKeypair, derive_key};
use lantern_ops::{
    BlobHash, BoardKey, ClearQuarantineAction, ClockBadge, DEFAULT_MAX_POST_SLOTS, FlockTag,
    MAX_BULLETIN_LEN, MAX_WIRE_POST_SLOT, OpsAlarmReason, OpsAtom, OpsAtomWire, OpsConfig,
    OpsEffect, OpsEvent, OpsState, OpsWireFrame, PeerId, PostKind, PostLifecycleView, QCode,
    SIGNED_TX_MAX_LEN, SNAPSHOT_MAGIC, SYNC_DIGEST_V1_LEN, SignedOpsTxV1, SnapshotError,
    SubjectKey, SyncDigestV1, TrustBadge, WelfareStatus, WireError, compute_repair_ops,
    compute_sync_digest, open_ferry_bundle, open_snapshot, project_clock, project_view,
    seal_ferry_bundle, seal_ferry_bundle_with_salt, seal_pending_snapshot, step,
};
use rand::SeedableRng;
use rand::seq::SliceRandom;
use rand_chacha::ChaCha20Rng;

const TEST_CHANNEL_ID: [u8; 16] = *b"bf-ops-test-chan";
const TEST_FERRY_SECRET: [u8; 32] = [0x42u8; 32];
const TEST_VAULT_SECRET: [u8; 32] = [0x99u8; 32];

struct TestRoster {
    ana_kp: MaskKeypair,
    bo_kp: MaskKeypair,
    carol_kp: MaskKeypair,
    dana_kp: MaskKeypair, // coordinator
    hub1_kp: MaskKeypair,
    hub2_kp: MaskKeypair,
    mallory_kp: MaskKeypair, // outsider
    ana: PeerId,
    bo: PeerId,
    carol: PeerId,
    dana: PeerId,
    hub1: PeerId,
    hub2: PeerId,
    mallory: PeerId,
}

impl TestRoster {
    fn new() -> Self {
        let kp = |label: &str| {
            let seed = derive_key("blackfeather-v2-ops-unit-kp", &[label.as_bytes()]);
            MaskKeypair::from_seed(seed)
        };
        let ana_kp = kp("ana");
        let bo_kp = kp("bo");
        let carol_kp = kp("carol");
        let dana_kp = kp("dana");
        let hub1_kp = kp("hub1");
        let hub2_kp = kp("hub2");
        let mallory_kp = kp("mallory");

        Self {
            ana: PeerId::from(ana_kp.public_key()),
            bo: PeerId::from(bo_kp.public_key()),
            carol: PeerId::from(carol_kp.public_key()),
            dana: PeerId::from(dana_kp.public_key()),
            hub1: PeerId::from(hub1_kp.public_key()),
            hub2: PeerId::from(hub2_kp.public_key()),
            mallory: PeerId::from(mallory_kp.public_key()),
            ana_kp,
            bo_kp,
            carol_kp,
            dana_kp,
            hub1_kp,
            hub2_kp,
            mallory_kp,
        }
    }

    fn config(&self, self_id: PeerId) -> OpsConfig {
        let members = BTreeSet::from([self.ana, self.bo, self.carol, self.dana]);
        let coordinators = BTreeSet::from([self.dana]);
        let hub_relays = BTreeSet::from([self.hub1, self.hub2]);
        OpsConfig::production(self_id, TEST_CHANNEL_ID, members, coordinators, hub_relays)
    }

    fn quint_config(&self, self_id: PeerId) -> OpsConfig {
        let members = BTreeSet::from([self.ana, self.bo, self.carol, self.dana]);
        let coordinators = BTreeSet::from([self.dana]);
        let hub_relays = BTreeSet::from([self.hub1, self.hub2]);
        OpsConfig::quint_spine5(self_id, TEST_CHANNEL_ID, members, coordinators, hub_relays)
    }
}

fn commit_event(state: &OpsState, event: OpsEvent) -> (OpsState, Vec<OpsEffect>) {
    let (s1, eff1) = step(state, event);
    if eff1.contains(&OpsEffect::PersistOpsDelta) {
        let (s2, eff2) = step(&s1, OpsEvent::DiskCommitOk);
        (s2, eff2)
    } else {
        (s1, eff1)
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
    SignedOpsTxV1::sign(kp, &TEST_CHANNEL_ID, inc, seq, epoch_day, wire_atoms).unwrap()
}

// ============================================================================
// Wire Codecs, QCode (F1), 32B SyncDigestV1, <=240B SignedOpsTxV1, .bfferry
// ============================================================================

#[test]
fn qcode_lossless_roundtrip_and_f1_unknown_preservation() {
    for b in 0u8..=255 {
        let q = QCode::from_byte(b);
        assert_eq!(q.to_byte(), b);
    }
    assert_eq!(QCode::from_mnemonic("med"), Some(QCode::Med));
    assert_eq!(QCode::from_mnemonic("SAR"), Some(QCode::Sar));
    assert_eq!(QCode::from_mnemonic("0xfe"), Some(QCode::Custom(0xFE)));
    assert_eq!(QCode::Custom(0xFE).to_string(), "Q0xFE");
}

#[test]
fn post_slot_atoms_roundtrip_across_full_slot_range_and_reject_out_of_bounds() {
    assert_eq!(MAX_WIRE_POST_SLOT, DEFAULT_MAX_POST_SLOTS - 1);
    let prefix = [0xA5u8; 8];
    for slot in 0..=MAX_WIRE_POST_SLOT {
        for post_kind in [PostKind::Need, PostKind::Offer] {
            let atoms = [
                OpsAtomWire::OpenPost {
                    post_kind,
                    slot,
                    slot_inc: 1,
                    slot_seq: u32::from(slot) + 1,
                    q_code: QCode::H2o,
                    body: "x".into(),
                },
                OpsAtomWire::MarkAnswered {
                    target_author_prefix: prefix,
                    slot,
                    slot_inc: 1,
                    slot_seq: 2,
                },
                OpsAtomWire::ClosePost {
                    target_author_prefix: prefix,
                    slot,
                    slot_inc: 1,
                    slot_seq: 3,
                },
            ];
            for atom in atoms {
                let mut buf = Vec::new();
                atom.encode_into(&mut buf).unwrap();
                let mut cursor = 0;
                let back = OpsAtomWire::decode_from(&buf, &mut cursor).unwrap();
                assert_eq!(back, atom, "slot {slot} did not round-trip");
                assert_eq!(cursor, buf.len());
            }
        }
    }
    let over = MAX_WIRE_POST_SLOT + 1;
    let bad = OpsAtomWire::OpenPost {
        post_kind: PostKind::Need,
        slot: over,
        slot_inc: 1,
        slot_seq: 1,
        q_code: QCode::Med,
        body: String::new(),
    };
    assert_eq!(
        bad.encode_into(&mut Vec::new()),
        Err(WireError::SlotOutOfBounds {
            slot: u16::from(over),
            max: u16::from(MAX_WIRE_POST_SLOT)
        })
    );
    // A hand-built MarkAnswered frame carrying slot 128 (> MAX_WIRE_POST_SLOT) must be rejected on decode.
    let mut raw = Vec::new();
    OpsAtomWire::MarkAnswered {
        target_author_prefix: [0xAA; 8],
        slot: 0,
        slot_inc: 1,
        slot_seq: 1,
    }
    .encode_into(&mut raw)
    .unwrap();
    raw[9] = over;
    assert_eq!(
        OpsAtomWire::decode_from(&raw, &mut 0),
        Err(WireError::SlotOutOfBounds {
            slot: u16::from(over),
            max: u16::from(MAX_WIRE_POST_SLOT)
        })
    );
}

#[test]
fn sync_digest_v1_exact_32_byte_wire_roundtrip() {
    let d = SyncDigestV1 {
        flock_tag: FlockTag::derive(&TEST_CHANNEL_ID),
        salt_nonce: 0xDEAD_BEEF,
        sender_inc: 7,
        sender_seq_lo24: 0x12_3456,
        bucket_digests: [1, 2, 3, 4, 0xAAAA, 0xBBBB, 0xCCCC, 0xDDDD],
    };
    let raw = d.encode();
    assert_eq!(raw.len(), SYNC_DIGEST_V1_LEN);
    assert_eq!(raw.len(), 32);
    assert_eq!(raw[0], 0x20);
    let decoded = SyncDigestV1::decode(&raw).unwrap();
    assert_eq!(decoded, d);
    assert_eq!(
        OpsWireFrame::decode(&raw).unwrap(),
        OpsWireFrame::SyncDigest(d)
    );
}

#[test]
fn signed_ops_tx_all_atom_variants_roundtrip_and_240b_cap() {
    let r = TestRoster::new();
    let blob = BlobHash::hash_bytes(b"region-offline-map.pmtiles");

    let tx1 = sign_tx(
        &r.ana_kp,
        1,
        1,
        104,
        &[
            OpsAtom::MemberCheckIn {
                status: WelfareStatus::Help,
                q_code: QCode::Custom(0xFE), // F1 unknown code
                note: "42 Oak St roof leak".into(),
            },
            OpsAtom::OpenPost {
                slot: 0,
                slot_inc: 1,
                slot_seq: 1,
                post_kind: PostKind::Need,
                q_code: QCode::Med,
                body: "Insulin needed".into(),
            },
        ],
    );
    let raw1 = tx1.encode().unwrap();
    assert!(raw1.len() <= SIGNED_TX_MAX_LEN);
    let dec1 = SignedOpsTxV1::decode(&raw1).unwrap();
    assert_eq!(dec1, tx1);
    dec1.verify(&TEST_CHANNEL_ID).unwrap();

    // Wrong channel_id must fail signature verification (`C3`).
    assert_eq!(
        dec1.verify(b"wrong-channel-id"),
        Err(WireError::InvalidSignature)
    );

    // Remaining atom types: GuestCheckIn, MarkAnswered, ClosePost, PinBlob, ClearQuarantine
    let tx2 = sign_tx(
        &r.hub1_kp,
        1,
        1,
        104,
        &[OpsAtom::GuestCheckIn {
            slot: 3,
            status: WelfareStatus::Safe,
            handle: "Mrs. Lin".into(),
            note: "Gym cot 12".into(),
        }],
    );
    let dec2 = SignedOpsTxV1::decode(&tx2.encode().unwrap()).unwrap();
    assert_eq!(dec2, tx2);
    dec2.verify(&TEST_CHANNEL_ID).unwrap();

    let tx3 = sign_tx(
        &r.dana_kp,
        1,
        1,
        104,
        &[
            OpsAtom::MarkAnswered {
                target_author: r.ana,
                slot: 0,
                slot_inc: 1,
                slot_seq: 1,
            },
            OpsAtom::ClosePost {
                target_author: r.ana,
                slot: 0,
                slot_inc: 1,
                slot_seq: 1,
            },
            OpsAtom::PinBlob {
                blob_hash: blob,
                size: 1_234_567,
                kind: 1,
                filename: "region.pmtiles".into(),
            },
            OpsAtom::ClearQuarantine {
                action: ClearQuarantineAction::Dismiss,
                hub: r.hub1,
                slot: 3,
            },
        ],
    );
    let raw3 = tx3.encode().unwrap();
    assert!(raw3.len() <= SIGNED_TX_MAX_LEN);
    assert_eq!(SignedOpsTxV1::decode(&raw3).unwrap(), tx3);

    // Oversized > 240B tx (two 64B OpenPost atoms -> > 126B atoms_bytes) must be rejected.
    let big_body = "x".repeat(64);
    let too_big = SignedOpsTxV1::sign(
        &r.ana_kp,
        &TEST_CHANNEL_ID,
        1,
        2,
        104,
        vec![
            OpsAtomWire::OpenPost {
                post_kind: PostKind::Need,
                slot: 0,
                slot_inc: 1,
                slot_seq: 1,
                q_code: QCode::Med,
                body: big_body.clone(),
            },
            OpsAtomWire::OpenPost {
                post_kind: PostKind::Offer,
                slot: 1,
                slot_inc: 1,
                slot_seq: 1,
                q_code: QCode::H2o,
                body: big_body,
            },
        ],
    );
    assert!(matches!(too_big, Err(WireError::TxTooLarge { .. })));
}

#[test]
fn ferry_bundle_white_noise_roundtrip_and_tamper_rejection() {
    let r = TestRoster::new();
    let tx1 = sign_tx(
        &r.ana_kp,
        1,
        1,
        100,
        &[OpsAtom::MemberCheckIn {
            status: WelfareStatus::Help,
            q_code: QCode::Sar,
            note: "42 Oak St secret location".into(),
        }],
    );
    let tx2 = sign_tx(
        &r.bo_kp,
        1,
        1,
        100,
        &[OpsAtom::MemberCheckIn {
            status: WelfareStatus::Safe,
            q_code: QCode::NONE,
            note: "At shelter".into(),
        }],
    );

    let mut rng = ChaCha20Rng::from_seed([11u8; 32]);
    let sealed = seal_ferry_bundle(
        &[tx1.clone(), tx2.clone(), tx1.clone()],
        &TEST_FERRY_SECRET,
        &mut rng,
    )
    .unwrap();

    // Zero cleartext & zero magic header on wire!
    assert!(!sealed.windows(6).any(|w| w == b"BFOPS1" || w == b"BFFRY1"));
    assert!(!sealed.windows(6).any(|w| w == b"Oak St"));

    let opened = open_ferry_bundle(&sealed, &TEST_FERRY_SECRET).unwrap();
    assert_eq!(opened.len(), 2); // deduplicated canonically

    // Wrong key fails authentication.
    let wrong_secret = [0x11u8; 32];
    assert_eq!(
        open_ferry_bundle(&sealed, &wrong_secret),
        Err(WireError::FerryAuthFailed)
    );

    // Flipping any byte fails authentication.
    let mut tampered = sealed.clone();
    tampered[20] ^= 0x01;
    assert_eq!(
        open_ferry_bundle(&tampered, &TEST_FERRY_SECRET),
        Err(WireError::FerryAuthFailed)
    );

    // Deterministic salt produces identical ciphertext regardless of input ordering.
    let salt = [0x5Au8; 16];
    let b1 =
        seal_ferry_bundle_with_salt(&[tx1.clone(), tx2.clone()], &TEST_FERRY_SECRET, salt).unwrap();
    let b2 = seal_ferry_bundle_with_salt(&[tx2, tx1], &TEST_FERRY_SECRET, salt).unwrap();
    assert_eq!(b1, b2);
}

// ============================================================================
// P1: Order-Independent Convergence (Property-Sampled Permutations)
// ============================================================================

#[test]
fn p1_order_independent_convergence_across_random_permutations() {
    let r = TestRoster::new();
    let blob = BlobHash::from_label("map_v1");

    let ops = vec![
        sign_tx(
            &r.ana_kp,
            1,
            1,
            100,
            &[OpsAtom::MemberCheckIn {
                status: WelfareStatus::Safe,
                q_code: QCode::NONE,
                note: "morning".into(),
            }],
        ),
        sign_tx(
            &r.ana_kp,
            2,
            1,
            0, // dead RTC SOS
            &[OpsAtom::MemberCheckIn {
                status: WelfareStatus::Help,
                q_code: QCode::Sar,
                note: "spare tablet SOS".into(),
            }],
        ),
        sign_tx(
            &r.ana_kp,
            1,
            2,
            100,
            &[OpsAtom::OpenPost {
                slot: 0,
                slot_inc: 1,
                slot_seq: 1,
                post_kind: PostKind::Need,
                q_code: QCode::Med,
                body: "Insulin".into(),
            }],
        ),
        sign_tx(
            &r.bo_kp,
            1,
            1,
            100,
            &[
                OpsAtom::MarkAnswered {
                    target_author: r.ana,
                    slot: 0,
                    slot_inc: 1,
                    slot_seq: 1,
                },
                OpsAtom::PinBlob {
                    blob_hash: blob,
                    size: 5000,
                    kind: 1,
                    filename: "map.pmtiles".into(),
                },
            ],
        ),
        sign_tx(
            &r.dana_kp,
            1,
            1,
            101,
            &[OpsAtom::ClosePost {
                target_author: r.ana,
                slot: 0,
                slot_inc: 1,
                slot_seq: 1,
            }],
        ),
        sign_tx(
            &r.hub1_kp,
            1,
            1,
            100,
            &[OpsAtom::GuestCheckIn {
                slot: 0,
                status: WelfareStatus::Help,
                handle: "Guest A".into(),
                note: "Wheelchair".into(),
            }],
        ),
    ];

    let apply_seq = |ordered: &[SignedOpsTxV1]| {
        let mut st = OpsState::new(r.config(r.carol), 104);
        for op in ordered {
            let (next, _) = commit_event(
                &st,
                OpsEvent::ReceiveOpsBatch {
                    carrier: r.bo,
                    carrier_sig_valid: true,
                    ops: vec![op.clone()],
                },
            );
            st = next;
        }
        project_view(&st)
    };

    let baseline = apply_seq(&ops);
    let mut rng = ChaCha20Rng::from_seed([77u8; 32]);
    for _ in 0..32 {
        let mut perm = ops.clone();
        // Also duplicate one random op to verify idempotence.
        perm.push(ops[2].clone());
        perm.shuffle(&mut rng);
        assert_eq!(apply_seq(&perm), baseline);
    }
}

// ============================================================================
// P2 / C3: Self-Authenticating Author Signatures & Guest Isolation
// ============================================================================

#[test]
fn p2_c3_forged_relay_rejected_and_hub_cannot_spoof_member() {
    let r = TestRoster::new();
    let st = OpsState::new(r.config(r.bo), 104);

    let authentic_help = sign_tx(
        &r.ana_kp,
        2,
        1,
        0,
        &[OpsAtom::MemberCheckIn {
            status: WelfareStatus::Help,
            q_code: QCode::Sar,
            note: "East ridge SOS".into(),
        }],
    );

    // Compromised carrier tampers a higher-(inc, seq) Safe override for Ana.
    let mut forged_safe = sign_tx(
        &r.ana_kp,
        9,
        9,
        104,
        &[OpsAtom::MemberCheckIn {
            status: WelfareStatus::Safe,
            q_code: QCode::NONE,
            note: "Forged safe".into(),
        }],
    );
    forged_safe.author_sig[0] ^= 0xFF;

    // Hub1 attempts to publish a MemberCheckIn atom (forbidden!).
    let hub_spoof = sign_tx(
        &r.hub1_kp,
        1,
        1,
        104,
        &[OpsAtom::MemberCheckIn {
            status: WelfareStatus::Safe,
            q_code: QCode::NONE,
            note: "Hub spoof".into(),
        }],
    );

    // Outsider Mallory's validly signed tx must still be silently dropped (`P2`).
    let mallory_tx = sign_tx(
        &r.mallory_kp,
        1,
        1,
        104,
        &[OpsAtom::MemberCheckIn {
            status: WelfareStatus::Help,
            q_code: QCode::Sar,
            note: "Outsider".into(),
        }],
    );

    // Hub2 guest row is isolated from Hub1 and Member rows (`C2`).
    let hub2_guest = sign_tx(
        &r.hub2_kp,
        1,
        1,
        104,
        &[OpsAtom::GuestCheckIn {
            slot: 0,
            status: WelfareStatus::Safe,
            handle: "Hub2 Guest".into(),
            note: "Gym".into(),
        }],
    );

    let (st, _) = commit_event(
        &st,
        OpsEvent::ReceiveOpsBatch {
            carrier: r.carol,
            carrier_sig_valid: true,
            ops: vec![
                authentic_help,
                forged_safe,
                hub_spoof,
                mallory_tx,
                hub2_guest,
            ],
        },
    );

    let view = project_view(&st);
    let ana_row = &view.roll_call_view[&SubjectKey::Member(r.ana)];
    assert_eq!(ana_row.status, WelfareStatus::Help);
    assert_eq!(ana_row.trust, TrustBadge::Verified);
    assert!(
        !view
            .roll_call_view
            .contains_key(&SubjectKey::Member(r.hub1))
    );
    assert!(
        !view
            .roll_call_view
            .contains_key(&SubjectKey::Member(r.mallory))
    );
    assert_eq!(
        view.roll_call_view[&SubjectKey::Guest {
            hub: r.hub2,
            slot: 0
        }]
            .trust,
        TrustBadge::GuestViaHub
    );
}

// ============================================================================
// P3 / C4 / C7: Clockless Ordering, Spare-Device Recovery, Auto-Bump, Age Badges
// ============================================================================

#[test]
fn p3_c4_c7_restore_incarnation_autobump_and_dead_clock_sos() {
    let r = TestRoster::new();
    let mut ana = OpsState::new(r.config(r.ana), 100);

    // Ana checks in Safe at (1, 1) on Monday (day 100).
    let tx1 = ana
        .build_local_tx(
            &r.ana_kp,
            100,
            &[OpsAtom::MemberCheckIn {
                status: WelfareStatus::Safe,
                q_code: QCode::NONE,
                note: "Mon safe".into(),
            }],
        )
        .unwrap();
    let (s, eff) = commit_event(&ana, OpsEvent::LocalPublishTx { tx: tx1 });
    assert!(matches!(eff.as_slice(), [OpsEffect::BroadcastOpsFrame(_)]));
    ana = s;

    // Spare-device backup restore -> RecoverIncarnation bumps inc to 2, seq to 0.
    let (s, _) = commit_event(&ana, OpsEvent::RecoverIncarnation);
    assert_eq!(s.committed.local_inc, 2);
    assert_eq!(s.committed.local_seq, 0);
    ana = s;

    // Dead-RTC tablet sends Help at (inc=2, seq=1, epoch_day=0).
    let tx_sos = ana
        .build_local_tx(
            &r.ana_kp,
            0,
            &[OpsAtom::MemberCheckIn {
                status: WelfareStatus::Help,
                q_code: QCode::Med,
                note: "dead RTC SOS".into(),
            }],
        )
        .unwrap();
    let (s, _) = commit_event(&ana, OpsEvent::LocalPublishTx { tx: tx_sos.clone() });
    ana = s;

    // Advance epoch to Friday (day 104); Bo's Monday Safe shows AgeDays(4), Ana's SOS is ClockUnverified & pinned top!
    let (s, _) = commit_event(
        &ana,
        OpsEvent::AdvanceEpoch {
            observed_epoch: 104,
        },
    );
    ana = s;
    let bo_mon = sign_tx(
        &r.bo_kp,
        1,
        1,
        100,
        &[OpsAtom::MemberCheckIn {
            status: WelfareStatus::Safe,
            q_code: QCode::NONE,
            note: "Mon".into(),
        }],
    );
    let (s, _) = commit_event(
        &ana,
        OpsEvent::ReceiveOpsBatch {
            carrier: r.bo,
            carrier_sig_valid: true,
            ops: vec![bo_mon],
        },
    );
    ana = s;

    let view = project_view(&ana);
    assert_eq!(view.roll_call_sorted[0].subject, SubjectKey::Member(r.ana));
    assert!(view.roll_call_sorted[0].help_pinned_top);
    assert_eq!(view.roll_call_sorted[0].clock, ClockBadge::Unverified);
    assert_eq!(
        view.roll_call_view[&SubjectKey::Member(r.bo)].clock,
        ClockBadge::AgeDays(4)
    );

    // +31d epoch jump must quarantine with EpochSpikeQuarantined until ConfirmEpochJump.
    let (s_spike, eff_spike) = step(
        &ana,
        OpsEvent::AdvanceEpoch {
            observed_epoch: 135,
        },
    );
    assert_eq!(s_spike.committed.epoch_floor, 104);
    assert_eq!(
        eff_spike,
        vec![OpsEffect::EmitOpsAlarm(
            OpsAlarmReason::EpochSpikeQuarantined
        )]
    );
    let (s_conf, _) = commit_event(
        &ana,
        OpsEvent::ConfirmEpochJump {
            confirmed_epoch: 135,
        },
    );
    assert_eq!(s_conf.committed.epoch_floor, 135);
    assert_eq!(project_clock(137, 135), ClockBadge::Unverified);

    // Remote high-water auto-bump (`C4`) on a restored spare node still at (inc=1, seq=0).
    let spare = OpsState::new(r.config(r.ana), 104);
    let (spare, eff_bump) = commit_event(
        &spare,
        OpsEvent::ReceiveOpsBatch {
            carrier: r.bo,
            carrier_sig_valid: true,
            ops: vec![tx_sos],
        },
    );
    assert_eq!(spare.committed.local_inc, 3);
    assert_eq!(spare.committed.local_seq, 0);
    assert_eq!(
        eff_bump,
        vec![OpsEffect::EmitOpsAlarm(
            OpsAlarmReason::IncarnationAutoBumped
        )]
    );
}

// ============================================================================
// P4 / F2: Atomic Multi-Op Batches & WAL Gate
// ============================================================================

#[test]
fn p4_f2_all_or_nothing_tx_and_wal_gate_and_disk_fail() {
    let r = TestRoster::new();
    let st = OpsState::new(r.config(r.bo), 100);

    // Carol combines a valid MemberCheckIn with an unauthorized ClosePost on Ana's slot -> ENTIRE tx rejected!
    let bad_mixed = sign_tx(
        &r.carol_kp,
        1,
        1,
        100,
        &[
            OpsAtom::MemberCheckIn {
                status: WelfareStatus::Help,
                q_code: QCode::Sar,
                note: "Should NOT apply".into(),
            },
            OpsAtom::ClosePost {
                target_author: r.ana,
                slot: 0,
                slot_inc: 1,
                slot_seq: 1,
            },
        ],
    );
    let (st, eff) = step(
        &st,
        OpsEvent::ReceiveOpsBatch {
            carrier: r.carol,
            carrier_sig_valid: true,
            ops: vec![bad_mixed],
        },
    );
    assert!(eff.is_empty());
    assert!(
        !st.committed
            .roll_call
            .contains_key(&SubjectKey::Member(r.carol))
    );

    // WAL gate: LocalPublishTx emits ONLY PersistOpsDelta; DiskCommitFail aborts without BroadcastOpsFrame!
    let tx = st
        .build_local_tx(
            &r.bo_kp,
            100,
            &[OpsAtom::MemberCheckIn {
                status: WelfareStatus::Safe,
                q_code: QCode::NONE,
                note: "ok".into(),
            }],
        )
        .unwrap();
    let (st_staged, eff_stage) = step(&st, OpsEvent::LocalPublishTx { tx });
    assert_eq!(eff_stage, vec![OpsEffect::PersistOpsDelta]);
    assert!(st_staged.staged.is_some());

    // F2: BlockPeer preempts immediately while staged and survives DiskCommitFail!
    let (st_blk, _) = step(&st_staged, OpsEvent::BlockPeer { peer: r.carol });
    assert!(st_blk.blocked_latch.contains(&r.carol));

    let (st_fail, eff_fail) = step(&st_blk, OpsEvent::DiskCommitFail);
    assert_eq!(
        eff_fail,
        vec![OpsEffect::EmitOpsAlarm(OpsAlarmReason::DiskCommitFailed)]
    );
    assert!(st_fail.staged.is_none());
    assert!(st_fail.blocked_latch.contains(&r.carol));
    assert_eq!(st_fail.committed.local_seq, 0);
}

// ============================================================================
// C2 / P5: Per-Hub Guest Cap Protecting Help + Hub Compromise Quarantine
// ============================================================================

#[test]
fn c2_hub_guest_cap_protects_help_and_quarantines_on_block() {
    let r = TestRoster::new();
    let mut st = OpsState::new(r.quint_config(r.dana), 100); // 2 guest slots per hub

    let g0_help = sign_tx(
        &r.hub1_kp,
        1,
        1,
        100,
        &[OpsAtom::GuestCheckIn {
            slot: 0,
            status: WelfareStatus::Help,
            handle: "Trapped Guest".into(),
            note: "3rd floor".into(),
        }],
    );
    let g1_safe = sign_tx(
        &r.hub1_kp,
        1,
        2,
        100,
        &[OpsAtom::GuestCheckIn {
            slot: 1,
            status: WelfareStatus::Safe,
            handle: "Safe Guest".into(),
            note: "Lobby".into(),
        }],
    );
    let (s, _) = commit_event(
        &st,
        OpsEvent::ReceiveOpsBatch {
            carrier: r.hub1,
            carrier_sig_valid: true,
            ops: vec![g0_help, g1_safe],
        },
    );
    st = s;

    // Next guest slot MUST pick slot 1 (Safe), NEVER evicting slot 0 (Help)!
    assert_eq!(st.select_guest_slot(r.hub1), 1);

    // Block hub1 -> both guest rows immediately badge Quarantined.
    let (s, _) = step(&st, OpsEvent::BlockPeer { peer: r.hub1 });
    st = s;
    let view = project_view(&st);
    assert_eq!(
        view.roll_call_view[&SubjectKey::Guest {
            hub: r.hub1,
            slot: 0
        }]
            .trust,
        TrustBadge::Quarantined
    );
    assert!(
        !view.roll_call_view[&SubjectKey::Guest {
            hub: r.hub1,
            slot: 0
        }]
            .help_pinned_top
    );

    // Coordinator Dana keeps slot 0 and dismisses slot 1!
    let clear_tx = st
        .build_local_tx(
            &r.dana_kp,
            100,
            &[
                OpsAtom::ClearQuarantine {
                    action: ClearQuarantineAction::Keep,
                    hub: r.hub1,
                    slot: 0,
                },
                OpsAtom::ClearQuarantine {
                    action: ClearQuarantineAction::Dismiss,
                    hub: r.hub1,
                    slot: 1,
                },
            ],
        )
        .unwrap();
    let (s, _) = commit_event(&st, OpsEvent::LocalPublishTx { tx: clear_tx });
    st = s;

    let view2 = project_view(&st);
    assert_eq!(
        view2.roll_call_view[&SubjectKey::Guest {
            hub: r.hub1,
            slot: 0
        }]
            .trust,
        TrustBadge::GuestViaHub
    );
    assert!(!view2.roll_call_view.contains_key(&SubjectKey::Guest {
        hub: r.hub1,
        slot: 1
    }));
}

// ============================================================================
// C1 / C5 / C6 / P6: Board Lifecycle, Slot Reuse, Anti-Zombie, Vouch Stripping
// ============================================================================

#[test]
fn c1_c5_c6_board_lifecycle_slot_reuse_anti_zombie_and_vouch_strip() {
    let r = TestRoster::new();
    let mut st = OpsState::new(r.quint_config(r.ana), 100); // 2 post slots per author
    let blob1 = BlobHash::from_label("map_v1");
    let blob2 = BlobHash::from_label("fw_v2");

    // Out-of-order: Bo marks Ana's slot 0 Answered AND pins blob1 & blob2 BEFORE Ana's OpenPost arrives!
    let bo_ans = sign_tx(
        &r.bo_kp,
        1,
        1,
        100,
        &[
            OpsAtom::MarkAnswered {
                target_author: r.ana,
                slot: 0,
                slot_inc: 1,
                slot_seq: 1,
            },
            OpsAtom::PinBlob {
                blob_hash: blob1,
                size: 1000,
                kind: 1,
                filename: "map.pmtiles".into(),
            },
            OpsAtom::PinBlob {
                blob_hash: blob2,
                size: 2000,
                kind: 2,
                filename: "fw.uf2".into(),
            },
        ],
    );
    let dana_cosign_blob2 = sign_tx(
        &r.dana_kp,
        1,
        1,
        100,
        &[OpsAtom::PinBlob {
            blob_hash: blob2,
            size: 2000,
            kind: 2,
            filename: "fw.uf2".into(),
        }],
    );
    let ana_open_need = sign_tx(
        &r.ana_kp,
        1,
        1,
        100,
        &[OpsAtom::OpenPost {
            slot: 0,
            slot_inc: 1,
            slot_seq: 1,
            post_kind: PostKind::Need,
            q_code: QCode::Med,
            body: "Insulin".into(),
        }],
    );
    let ana_open_offer = sign_tx(
        &r.ana_kp,
        1,
        2,
        100,
        &[OpsAtom::OpenPost {
            slot: 1,
            slot_inc: 1,
            slot_seq: 1,
            post_kind: PostKind::Offer,
            q_code: QCode::Pwr,
            body: "Generator".into(),
        }],
    );

    let (s, _) = commit_event(
        &st,
        OpsEvent::ReceiveOpsBatch {
            carrier: r.bo,
            carrier_sig_valid: true,
            ops: vec![
                bo_ans,
                dana_cosign_blob2,
                ana_open_need.clone(),
                ana_open_offer,
            ],
        },
    );
    st = s;

    let k0 = BoardKey {
        author: r.ana,
        slot: 0,
    };
    let v1 = project_view(&st);
    assert_eq!(
        v1.board_view[&k0].lifecycle,
        PostLifecycleView::Answered(BTreeSet::from([r.bo]))
    );
    assert_eq!(v1.blob_view[&blob1].trust, TrustBadge::Verified);
    assert_eq!(v1.blob_view[&blob2].trust, TrustBadge::Verified);

    // C6: BlockPeer(Bo) immediately reverts solo-answered Need back to Open,
    // quarantines solo-pinned blob1, while co-signed blob2 stays Verified!
    let (s, _) = step(&st, OpsEvent::BlockPeer { peer: r.bo });
    st = s;
    let v2 = project_view(&st);
    assert_eq!(v2.board_view[&k0].lifecycle, PostLifecycleView::Open);
    assert!(v2.board_view[&k0].unanswered_need_top);
    assert_eq!(v2.blob_view[&blob1].trust, TrustBadge::Quarantined);
    assert_eq!(v2.blob_view[&blob2].trust, TrustBadge::Verified);

    // C5: With slot 0 = Open Need and slot 1 = Open Offer, slot allocator MUST pick slot 1 (Offer)!
    let (chosen_slot, _, _) = st.select_post_slot(r.ana);
    assert_eq!(chosen_slot, 1);

    // Dana (Coordinator) closes Ana's slot 0 -> Closed; replaying old OpenPost cannot resurrect it!
    let dana_close = sign_tx(
        &r.dana_kp,
        1,
        2,
        101,
        &[OpsAtom::ClosePost {
            target_author: r.ana,
            slot: 0,
            slot_inc: 1,
            slot_seq: 1,
        }],
    );
    let (s, _) = commit_event(
        &st,
        OpsEvent::ReceiveOpsBatch {
            carrier: r.dana,
            carrier_sig_valid: true,
            ops: vec![dana_close, ana_open_need],
        },
    );
    st = s;
    assert_eq!(
        project_view(&st).board_view[&k0].lifecycle,
        PostLifecycleView::Closed
    );
}

// ============================================================================
// P7 + P5: Salted 8-Bucket Sync Repair & Bounded op_log Compaction
// ============================================================================

#[test]
fn p7_p5_two_island_salted_digest_sync_and_op_log_compaction() {
    let r = TestRoster::new();
    let mut east = OpsState::new(r.config(r.ana), 100);
    let mut west = OpsState::new(r.config(r.bo), 100);

    // East publishes 5 sequential check-ins; op_log compaction keeps ONLY the winning check-in!
    for seq in 1..=5u64 {
        let tx = east
            .build_local_tx(
                &r.ana_kp,
                100,
                &[OpsAtom::MemberCheckIn {
                    status: if seq == 5 {
                        WelfareStatus::Help
                    } else {
                        WelfareStatus::Safe
                    },
                    q_code: QCode::Sar,
                    note: format!("check-in #{seq}"),
                }],
            )
            .unwrap();
        let (s, _) = commit_event(&east, OpsEvent::LocalPublishTx { tx });
        east = s;
    }
    assert_eq!(east.committed.op_log.len(), 1);

    // West publishes its own check-in.
    let bo_tx = west
        .build_local_tx(
            &r.bo_kp,
            100,
            &[OpsAtom::MemberCheckIn {
                status: WelfareStatus::Safe,
                q_code: QCode::NONE,
                note: "West safe".into(),
            }],
        )
        .unwrap();
    let (s, _) = commit_event(&west, OpsEvent::LocalPublishTx { tx: bo_tx });
    west = s;

    // West sends 32B SyncDigestV1 to East -> East emits SendRepairBatch with Ana's winning op!
    let west_digest = compute_sync_digest(&west, 0x1234_5678);
    let (_, east_eff) = step(
        &east,
        OpsEvent::ReceiveSyncDigest {
            peer: r.bo,
            digest: west_digest,
        },
    );
    let repair_to_west = match east_eff.as_slice() {
        [
            OpsEffect::SendRepairBatch {
                to_peer,
                missing_ops,
            },
        ] => {
            assert_eq!(*to_peer, r.bo);
            missing_ops.clone()
        }
        other => panic!("expected SendRepairBatch, got {other:?}"),
    };
    assert_eq!(repair_to_west.len(), 1);

    let (west, _) = commit_event(
        &west,
        OpsEvent::ReceiveOpsBatch {
            carrier: r.ana,
            carrier_sig_valid: true,
            ops: repair_to_west,
        },
    );

    // East sends SyncDigestV1 to West -> West repairs East!
    let east_digest = compute_sync_digest(&east, 0x8765_4321);
    let repair_to_east = compute_repair_ops(&west, &east_digest);
    assert!(!repair_to_east.is_empty());
    let (east, _) = commit_event(
        &east,
        OpsEvent::ReceiveOpsBatch {
            carrier: r.bo,
            carrier_sig_valid: true,
            ops: repair_to_east,
        },
    );

    // Both islands now converge to identical ProjectedView AND identical SyncDigestV1!
    assert_eq!(project_view(&east), project_view(&west));
    assert_eq!(
        compute_sync_digest(&east, 0xABCD).bucket_digests,
        compute_sync_digest(&west, 0xABCD).bucket_digests
    );
}

// ============================================================================
// WAL Snapshot MAC (`BFOPS1`)
// ============================================================================

#[test]
fn snapshot_bfops1_roundtrip_and_mac_tamper_rejection() {
    let r = TestRoster::new();
    let mut st = OpsState::new(r.config(r.ana), 104);
    let tx = st
        .build_local_tx(
            &r.ana_kp,
            104,
            &[OpsAtom::MemberCheckIn {
                status: WelfareStatus::Help,
                q_code: QCode::Med,
                note: "Need inhaler".into(),
            }],
        )
        .unwrap();
    let (s, _) = step(&st, OpsEvent::LocalPublishTx { tx });
    let (s, _) = step(&s, OpsEvent::BlockPeer { peer: r.mallory });

    let sealed = seal_pending_snapshot(&s, &TEST_VAULT_SECRET).unwrap();
    assert_eq!(&sealed[..6], SNAPSHOT_MAGIC);

    let restored = open_snapshot(&sealed, &TEST_VAULT_SECRET, r.config(r.ana)).unwrap();
    assert!(restored.staged.is_none());
    assert!(restored.blocked_latch.contains(&r.mallory));
    assert_eq!(restored.committed.local_seq, 1);
    assert_eq!(
        restored.committed.roll_call[&SubjectKey::Member(r.ana)].status,
        WelfareStatus::Help
    );

    // Wrong vault secret rejected.
    assert_eq!(
        open_snapshot(&sealed, &[0x01u8; 32], r.config(r.ana)),
        Err(SnapshotError::MacMismatch)
    );

    // Tampered payload byte rejected.
    let mut bad = sealed.clone();
    bad[15] ^= 0x01;
    assert_eq!(
        open_snapshot(&bad, &TEST_VAULT_SECRET, r.config(r.ana)),
        Err(SnapshotError::MacMismatch)
    );

    // Commit on original state and verify identical view.
    let (s_ok, _) = step(&s, OpsEvent::DiskCommitOk);
    st = s_ok;
    assert_eq!(project_view(&st), project_view(&restored));
}

// ============================================================================
// C8: Pinned coordinator bulletin (per-coordinator register + Lamport newest-wins)
// ============================================================================

/// Roster with TWO coordinators (`bo`, `dana`) so bulletins can race.
fn bulletin_config(r: &TestRoster, self_id: PeerId) -> OpsConfig {
    let members = BTreeSet::from([r.ana, r.bo, r.carol, r.dana]);
    let coordinators = BTreeSet::from([r.bo, r.dana]);
    let hub_relays = BTreeSet::from([r.hub1, r.hub2]);
    OpsConfig::production(self_id, TEST_CHANNEL_ID, members, coordinators, hub_relays)
}

fn bulletin_tx(kp: &MaskKeypair, inc: u32, seq: u64, lamport: u32, body: &str) -> SignedOpsTxV1 {
    sign_tx(
        kp,
        inc,
        seq,
        100,
        &[OpsAtom::SetBulletin {
            lamport,
            body: body.into(),
        }],
    )
}

fn receive(state: &OpsState, carrier: PeerId, txs: Vec<SignedOpsTxV1>) -> OpsState {
    commit_event(
        state,
        OpsEvent::ReceiveOpsBatch {
            carrier,
            carrier_sig_valid: true,
            ops: txs,
        },
    )
    .0
}

fn pinned(state: &OpsState) -> Option<(PeerId, u32, String)> {
    project_view(state)
        .bulletin
        .map(|b| (b.author, b.lamport, b.body))
}

#[test]
fn c8_bulletin_registers_converge_in_every_arrival_order() {
    let r = TestRoster::new();
    // dana: pin (L1) then clear (L3); bo: pin (L2) then re-pin at L3 (ties dana's clear).
    let txs = [
        bulletin_tx(&r.dana_kp, 1, 1, 1, "Water pickup at Lions Arena 2-6 pm"),
        bulletin_tx(&r.dana_kp, 1, 2, 3, ""),
        bulletin_tx(&r.bo_kp, 1, 1, 2, "Boil-water notice"),
        bulletin_tx(&r.bo_kp, 1, 2, 3, "Shelter full; go to Legion hall"),
    ];
    // Equal Lamport counters break by PeerId byte order: the larger PeerId wins.
    let expected = if r.bo > r.dana {
        Some((r.bo, 3, "Shelter full; go to Legion hall".to_string()))
    } else {
        None // dana's clear wins the tie and hides everything (no fallback).
    };

    let mut idx: Vec<usize> = (0..txs.len()).collect();
    let mut perms = 0;
    // Heap's algorithm over all 24 orders, one tx per batch.
    let mut c = vec![0usize; idx.len()];
    let run = |order: &[usize]| {
        let mut st = OpsState::new(bulletin_config(&r, r.ana), 100);
        for &i in order {
            st = receive(&st, r.ana, vec![txs[i].clone()]);
        }
        let regs = &st.committed.bulletins;
        assert_eq!(regs.len(), 2);
        assert_eq!(
            (regs[&r.dana].inc, regs[&r.dana].seq),
            (1, 2),
            "stale dana op overwrote register"
        );
        assert_eq!(
            (regs[&r.bo].inc, regs[&r.bo].seq),
            (1, 2),
            "stale bo op overwrote register"
        );
        assert_eq!(pinned(&st), expected, "order {order:?}");
    };
    run(&idx);
    perms += 1;
    let mut i = 0;
    while i < idx.len() {
        if c[i] < i {
            if i % 2 == 0 {
                idx.swap(0, i);
            } else {
                idx.swap(c[i], i);
            }
            run(&idx);
            perms += 1;
            c[i] += 1;
            i = 0;
        } else {
            c[i] = 0;
            i += 1;
        }
    }
    assert_eq!(perms, 24);
}

#[test]
fn c8_newest_wins_block_falls_back_and_non_coordinator_rejected() {
    let r = TestRoster::new();
    let st0 = OpsState::new(bulletin_config(&r, r.ana), 100);
    assert_eq!(st0.next_bulletin_lamport(), Ok(1));

    let st1 = receive(
        &st0,
        r.ana,
        vec![bulletin_tx(&r.dana_kp, 1, 1, 1, "Water at arena")],
    );
    let st2 = receive(
        &st1,
        r.ana,
        vec![bulletin_tx(&r.bo_kp, 1, 1, 2, "Boil water")],
    );
    assert_eq!(pinned(&st2), Some((r.bo, 2, "Boil water".into())));
    assert_eq!(st2.next_bulletin_lamport(), Ok(3));

    // A plain member (carol) cannot pin: the whole tx drops and nothing changes (P2, P4).
    let forged = receive(&st2, r.ana, vec![bulletin_tx(&r.carol_kp, 1, 1, 9, "fake")]);
    assert_eq!(forged.committed, st2.committed);

    // Blocking the winning coordinator falls back to the next live bulletin (P6), and the next
    // local counter ignores the blocked register.
    let (st3, _) = step(&st2, OpsEvent::BlockPeer { peer: r.bo });
    assert_eq!(pinned(&st3), Some((r.dana, 1, "Water at arena".into())));
    assert_eq!(st3.next_bulletin_lamport(), Ok(2));

    // A coordinator's locally built bulletin supersedes everything it has seen.
    let dana_node = receive(
        &OpsState::new(bulletin_config(&r, r.dana), 100),
        r.ana,
        vec![
            bulletin_tx(&r.dana_kp, 1, 1, 1, "Water at arena"),
            bulletin_tx(&r.bo_kp, 1, 1, 2, "Boil water"),
        ],
    );
    let tx = dana_node
        .build_local_bulletin_tx(&r.dana_kp, 100, "Curfew 10 pm".into())
        .unwrap();
    let (published, _) = commit_event(&dana_node, OpsEvent::LocalPublishTx { tx });
    assert_eq!(pinned(&published), Some((r.dana, 3, "Curfew 10 pm".into())));
}

#[test]
fn c8_equivocating_bulletins_at_equal_inc_seq_join_deterministically() {
    let r = TestRoster::new();
    let a = bulletin_tx(&r.dana_kp, 1, 1, 4, "aaa");
    let b = bulletin_tx(&r.dana_kp, 1, 1, 4, "bbb");
    let base = OpsState::new(bulletin_config(&r, r.ana), 100);
    let ab = receive(
        &receive(&base, r.ana, vec![a.clone()]),
        r.ana,
        vec![b.clone()],
    );
    let ba = receive(&receive(&base, r.ana, vec![b]), r.ana, vec![a]);
    assert_eq!(ab.committed.bulletins, ba.committed.bulletins);
    assert_eq!(pinned(&ab), Some((r.dana, 4, "bbb".into())));
}

#[test]
fn c8_set_bulletin_wire_bounds_and_pre_c8_snapshot_compat() {
    let max_body = "x".repeat(MAX_BULLETIN_LEN);
    for (lamport, body) in [(1u32, String::new()), (u32::MAX, max_body.clone())] {
        let atom = OpsAtomWire::SetBulletin { lamport, body };
        let mut buf = Vec::new();
        atom.encode_into(&mut buf).unwrap();
        assert_eq!(OpsAtomWire::decode_from(&buf, &mut 0).unwrap(), atom);
    }
    // A max-length bulletin still fits one signed tx (<= 240B).
    let r = TestRoster::new();
    let tx = bulletin_tx(&r.dana_kp, 1, 1, 1, &max_body);
    assert!(tx.encode().unwrap().len() <= SIGNED_TX_MAX_LEN);

    let too_long = OpsAtomWire::SetBulletin {
        lamport: 1,
        body: "x".repeat(MAX_BULLETIN_LEN + 1),
    };
    assert_eq!(
        too_long.encode_into(&mut Vec::new()),
        Err(WireError::StringLengthInvalid)
    );
    let zero = OpsAtomWire::SetBulletin {
        lamport: 0,
        body: "x".into(),
    };
    assert_eq!(
        zero.encode_into(&mut Vec::new()),
        Err(WireError::InvalidBulletinLamport)
    );
    // Hand-built zero-Lamport and over-length frames are rejected on decode.
    let mut raw = Vec::new();
    OpsAtomWire::SetBulletin {
        lamport: 7,
        body: "ok".into(),
    }
    .encode_into(&mut raw)
    .unwrap();
    let mut zero_raw = raw.clone();
    zero_raw[1..5].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(
        OpsAtomWire::decode_from(&zero_raw, &mut 0),
        Err(WireError::InvalidBulletinLamport)
    );
    let mut long_raw = raw;
    long_raw[5] = (MAX_BULLETIN_LEN + 1) as u8;
    assert_eq!(
        OpsAtomWire::decode_from(&long_raw, &mut 0),
        Err(WireError::StringLengthInvalid)
    );

    // Snapshots written before C8 (no `bulletins` key) load with an empty register map.
    let st = OpsState::new(bulletin_config(&r, r.ana), 100);
    let mut json = serde_json::to_value(&st.committed).unwrap();
    json.as_object_mut().unwrap().remove("bulletins").unwrap();
    let restored: lantern_ops::CommittedOpsStore = serde_json::from_value(json).unwrap();
    assert!(restored.bulletins.is_empty());
    assert_eq!(restored, st.committed);
}

#[test]
fn tx_half_0x22_out_of_order_reassembly_tamper_rejection_and_pre_hardening_snapshot_compat() {
    use lantern_ops::{OpsHalfReassembler, OpsTxHalfV1, OpsWireFrame, encode_tx_for_mtu};

    let r = TestRoster::new();
    let max_bulletin = bulletin_tx(&r.dana_kp, 1, 1, 1, &"W".repeat(MAX_BULLETIN_LEN));
    let full_len = max_bulletin.encode().unwrap().len();
    assert!(full_len > 172 && full_len <= SIGNED_TX_MAX_LEN);

    // 172B MTU splits `max_bulletin` (232B) into 2 stateless `0x22` halves (`<= 130B` each).
    let chunks = encode_tx_for_mtu(&max_bulletin, 172).unwrap();
    assert_eq!(chunks.len(), 2);
    assert!(chunks[0].len() <= 130 && chunks[1].len() <= 130);

    let OpsWireFrame::TxHalf(h0) = OpsWireFrame::decode(&chunks[0]).unwrap() else {
        panic!("expected TxHalf 0");
    };
    let OpsWireFrame::TxHalf(h1) = OpsWireFrame::decode(&chunks[1]).unwrap() else {
        panic!("expected TxHalf 1");
    };

    // Reverse arrival `[h1, h0]` reassembles bit-for-bit!
    let mut reasm = OpsHalfReassembler::new(2);
    assert!(reasm.push_half(h1.clone()).unwrap().is_none());
    let rebuilt = reasm.push_half(h0.clone()).unwrap().expect("reassembled");
    assert_eq!(rebuilt, max_bulletin);

    // Corrupted byte fails closed with `HalfHashMismatch`!
    let mut bad_h1 = h1;
    bad_h1.data[0] ^= 0x80;
    assert!(reasm.push_half(h0).unwrap().is_none());
    assert_eq!(reasm.push_half(bad_h1), Err(WireError::HalfHashMismatch));

    // Invalid half_idx >= 2 rejected at decode boundary.
    let mut bad_raw = chunks[0].clone();
    bad_raw[1] = 2;
    assert_eq!(
        OpsTxHalfV1::decode(&bad_raw),
        Err(WireError::InvalidHalfIndex(2))
    );

    // Pre-hardening `CheckInRecord` & `BlobPinRecord` JSON (without `cleared_by`, `dismissed_by`,
    // or `pinner_entries`) deserializes cleanly via `#[serde(default)]`!
    let st = OpsState::new(bulletin_config(&r, r.ana), 100);
    let tx = st
        .build_local_tx(
            &r.ana_kp,
            100,
            &[
                OpsAtom::MemberCheckIn {
                    status: WelfareStatus::Safe,
                    q_code: QCode::NONE,
                    note: "ok".into(),
                },
                OpsAtom::PinBlob {
                    blob_hash: BlobHash::from_label("legacy_pin"),
                    size: 42,
                    kind: 1,
                    filename: "a.txt".into(),
                },
            ],
        )
        .unwrap();
    let (st, _) = commit_event(&st, OpsEvent::LocalPublishTx { tx });
    let mut json = serde_json::to_value(&st.committed).unwrap();
    for pair in json["roll_call"].as_array_mut().unwrap() {
        let v = pair[1].as_object_mut().unwrap();
        v.remove("cleared_by");
        v.remove("dismissed_by");
    }
    for (_, v) in json["blob_pins"].as_object_mut().unwrap().iter_mut() {
        v.as_object_mut().unwrap().remove("pinner_entries");
    }
    let legacy_loaded: lantern_ops::CommittedOpsStore = serde_json::from_value(json).unwrap();
    assert_eq!(legacy_loaded.roll_call.len(), 1);
    assert_eq!(legacy_loaded.blob_pins.len(), 1);
}

// ============================================================================
// WP1: Additive Hub Redesign Atoms (0x09 OpenPostV2, 0x0A AssignPost, 0x0B TeamCheckIn)
// ============================================================================

#[test]
fn wp1_wire_roundtrip_and_mtu_fit() {
    use lantern_ops::{
        GeoPoint, MAX_ASSIGNED_UNIT_LEN, MAX_POST_BODY_LEN, MAX_POST_PLACE_LEN,
        MAX_TEAM_CALLSIGN_LEN, MAX_TEAM_SECTOR_LEN, SIGNED_TX_MAX_LEN, TaskState, Urgency,
    };

    let r = TestRoster::new();
    let geo = GeoPoint::new(49_51234, -117_29456).expect("valid BC coord");

    let open_v2 = sign_tx(
        &r.bo_kp,
        1,
        1,
        200,
        &[OpsAtom::OpenPostV2 {
            slot: 3,
            slot_inc: 1,
            slot_seq: 1,
            post_kind: PostKind::Need,
            q_code: QCode::Sar,
            urgency: Urgency::Emergency,
            confirmed: true,
            geo: Some(geo),
            place: "H".repeat(MAX_POST_PLACE_LEN),
            body: "B".repeat(MAX_POST_BODY_LEN),
            contact: "C".repeat(lantern_ops::MAX_POST_CONTACT_LEN),
        }],
    );
    let raw_open = open_v2.encode().expect("encode max OpenPostV2");
    assert!(
        raw_open.len() <= SIGNED_TX_MAX_LEN,
        "got {}",
        raw_open.len()
    );
    let dec_open = SignedOpsTxV1::decode(&raw_open).expect("decode OpenPostV2");
    assert_eq!(dec_open, open_v2);
    dec_open.verify(&TEST_CHANNEL_ID).expect("sig valid");

    let assign = sign_tx(
        &r.bo_kp,
        1,
        2,
        200,
        &[OpsAtom::AssignPost {
            target_author: r.ana,
            slot: 3,
            slot_inc: 1,
            slot_seq: 1,
            lamport: 7,
            state: TaskState::Assigned,
            confirmed: true,
            unit: "E".repeat(MAX_ASSIGNED_UNIT_LEN),
        }],
    );
    let raw_assign = assign.encode().expect("encode max AssignPost");
    assert!(
        raw_assign.len() <= 172,
        "AssignPost must fit 1 MeshCore 172B frame, got {}",
        raw_assign.len()
    );
    let dec_assign = SignedOpsTxV1::decode(&raw_assign).expect("decode AssignPost");
    assert_eq!(dec_assign, assign);
    dec_assign.verify(&TEST_CHANNEL_ID).expect("sig valid");

    let team = sign_tx(
        &r.hub1_kp,
        1,
        1,
        200,
        &[OpsAtom::TeamCheckIn {
            slot: 2,
            status: WelfareStatus::Safe,
            active_in_field: true,
            headcount: 4,
            interval_mins: 30,
            geo: Some(geo),
            callsign: "T".repeat(MAX_TEAM_CALLSIGN_LEN),
            sector: "S".repeat(MAX_TEAM_SECTOR_LEN),
        }],
    );
    let raw_team = team.encode().expect("encode max TeamCheckIn");
    assert!(
        raw_team.len() <= 172,
        "TeamCheckIn must fit 1 MeshCore 172B frame, got {}",
        raw_team.len()
    );
    let dec_team = SignedOpsTxV1::decode(&raw_team).expect("decode TeamCheckIn");
    assert_eq!(dec_team, team);
    dec_team.verify(&TEST_CHANNEL_ID).expect("sig valid");
}

#[test]
fn wp1_open_post_v2_urgency_ordering_and_coord_confirm() {
    use lantern_ops::{GeoPoint, Urgency};

    let r = TestRoster::new();
    let st = OpsState::new(r.config(r.carol), 200);

    // Ana (non-coordinator) posts Standard + attempts confirmed=true (must be stripped to false).
    let std_tx = sign_tx(
        &r.ana_kp,
        1,
        1,
        200,
        &[OpsAtom::OpenPostV2 {
            slot: 0,
            slot_inc: 1,
            slot_seq: 1,
            post_kind: PostKind::Need,
            q_code: QCode::H2o,
            urgency: Urgency::Standard,
            confirmed: true,
            geo: None,
            place: "Rec Centre".into(),
            body: "200L water jugs".into(),
            contact: String::new(),
        }],
    );
    // Dana (coordinator) posts Emergency with confirmed=true and geo pin.
    let emerg_tx = sign_tx(
        &r.dana_kp,
        1,
        1,
        200,
        &[OpsAtom::OpenPostV2 {
            slot: 0,
            slot_inc: 1,
            slot_seq: 1,
            post_kind: PostKind::Need,
            q_code: QCode::Sar,
            urgency: Urgency::Emergency,
            confirmed: true,
            geo: GeoPoint::new(49_51234, -117_29456),
            place: "Hwy 97 Bridge 3".into(),
            body: "Vehicle trapped by washout".into(),
            contact: String::new(),
        }],
    );
    // Ana posts Urgent.
    let urg_tx = sign_tx(
        &r.ana_kp,
        1,
        2,
        200,
        &[OpsAtom::OpenPostV2 {
            slot: 1,
            slot_inc: 1,
            slot_seq: 1,
            post_kind: PostKind::Need,
            q_code: QCode::Haz,
            urgency: Urgency::Urgent,
            confirmed: false,
            geo: None,
            place: "Kootenay Rd km 4".into(),
            body: "Downed power lines".into(),
            contact: String::new(),
        }],
    );

    let (st, _) = commit_event(
        &st,
        OpsEvent::ReceiveOpsBatch {
            carrier: r.bo,
            carrier_sig_valid: true,
            ops: vec![std_tx, emerg_tx, urg_tx],
        },
    );
    let view = project_view(&st);
    assert_eq!(view.board_sorted.len(), 3);
    assert_eq!(view.board_sorted[0].urgency, Urgency::Emergency);
    assert!(view.board_sorted[0].confirmed);
    assert_eq!(view.board_sorted[0].place, "Hwy 97 Bridge 3");
    assert_eq!(view.board_sorted[1].urgency, Urgency::Urgent);
    assert_eq!(view.board_sorted[2].urgency, Urgency::Standard);
    assert!(
        !view.board_sorted[2].confirmed,
        "non-coordinator must not self-certify confirmed=true"
    );
}

#[test]
fn wp1_assign_post_out_of_order_convergence_and_block_revocation() {
    use lantern_ops::{TaskState, Urgency};

    let r = TestRoster::new();
    let open_tx = sign_tx(
        &r.ana_kp,
        1,
        1,
        200,
        &[OpsAtom::OpenPostV2 {
            slot: 0,
            slot_inc: 1,
            slot_seq: 1,
            post_kind: PostKind::Need,
            q_code: QCode::Med,
            urgency: Urgency::Emergency,
            confirmed: false,
            geo: None,
            place: "Rec Centre Bay 2".into(),
            body: "Insulin + cold pack".into(),
            contact: String::new(),
        }],
    );
    let assign_tx = sign_tx(
        &r.dana_kp,
        1,
        1,
        200,
        &[OpsAtom::AssignPost {
            target_author: r.ana,
            slot: 0,
            slot_inc: 1,
            slot_seq: 1,
            lamport: 1,
            state: TaskState::Assigned,
            confirmed: true,
            unit: "Engine 1".into(),
        }],
    );

    // Order A: open then assign.
    let st_a = OpsState::new(r.config(r.carol), 200);
    let (st_a, _) = commit_event(
        &st_a,
        OpsEvent::ReceiveOpsBatch {
            carrier: r.bo,
            carrier_sig_valid: true,
            ops: vec![open_tx.clone()],
        },
    );
    let (st_a, _) = commit_event(
        &st_a,
        OpsEvent::ReceiveOpsBatch {
            carrier: r.bo,
            carrier_sig_valid: true,
            ops: vec![assign_tx.clone()],
        },
    );

    // Order B: assign BEFORE open.
    let st_b = OpsState::new(r.config(r.carol), 200);
    let (st_b, _) = commit_event(
        &st_b,
        OpsEvent::ReceiveOpsBatch {
            carrier: r.bo,
            carrier_sig_valid: true,
            ops: vec![assign_tx],
        },
    );
    let (st_b, _) = commit_event(
        &st_b,
        OpsEvent::ReceiveOpsBatch {
            carrier: r.bo,
            carrier_sig_valid: true,
            ops: vec![open_tx],
        },
    );

    let view_a = project_view(&st_a);
    let view_b = project_view(&st_b);
    assert_eq!(view_a, view_b);
    assert_eq!(view_a.board_sorted[0].task_state, TaskState::Assigned);
    assert_eq!(view_a.board_sorted[0].assigned_unit, "Engine 1");
    assert!(view_a.board_sorted[0].confirmed);

    // Blocking coordinator Dana immediately revokes Dana's assignment & confirmation.
    let (st_revoked, _) = step(&st_a, OpsEvent::BlockPeer { peer: r.dana });
    let view_revoked = project_view(&st_revoked);
    assert_eq!(
        view_revoked.board_sorted[0].task_state,
        TaskState::Unassigned
    );
    assert_eq!(view_revoked.board_sorted[0].assigned_unit, "");
    assert!(!view_revoked.board_sorted[0].confirmed);
}

#[test]
fn wp1_team_checkin_crdt_and_overdue_helper() {
    use lantern_ops::{GeoPoint, TeamKey, team_overdue_minutes};

    let r = TestRoster::new();
    let st = OpsState::new(r.config(r.carol), 200);

    let t1 = sign_tx(
        &r.hub1_kp,
        1,
        1,
        200,
        &[OpsAtom::TeamCheckIn {
            slot: 0,
            status: WelfareStatus::Safe,
            active_in_field: true,
            headcount: 4,
            interval_mins: 30,
            geo: GeoPoint::new(49_52000, -117_28000),
            callsign: "SAR Team 2".into(),
            sector: "North Creek".into(),
        }],
    );
    let t2 = sign_tx(
        &r.hub1_kp,
        1,
        2,
        200,
        &[OpsAtom::TeamCheckIn {
            slot: 0,
            status: WelfareStatus::Help,
            active_in_field: true,
            headcount: 4,
            interval_mins: 30,
            geo: GeoPoint::new(49_52100, -117_28100),
            callsign: "SAR Team 2".into(),
            sector: "North Creek B2".into(),
        }],
    );

    let (st, _) = commit_event(
        &st,
        OpsEvent::ReceiveOpsBatch {
            carrier: r.hub1,
            carrier_sig_valid: true,
            ops: vec![t1, t2],
        },
    );
    let view = project_view(&st);
    let key = TeamKey {
        hub: r.hub1,
        slot: 0,
    };
    let team = &view.teams_view[&key];
    assert_eq!(team.status, WelfareStatus::Help);
    assert_eq!(team.sector, "North Creek B2");
    assert_eq!(team.headcount, 4);
    assert_eq!(team.interval_mins, 30);
    // Compaction keeps only the winning seq=2 tx for this team slot.
    assert_eq!(st.committed.op_log.len(), 1);

    // Pure overdue timer math (zero wall-clock calls).
    assert_eq!(team_overdue_minutes(false, 30, 1000, 9000), None);
    assert_eq!(team_overdue_minutes(true, 0, 1000, 9000), None);
    assert_eq!(team_overdue_minutes(true, 30, 1000, 1000 + 1800), None);
    assert_eq!(team_overdue_minutes(true, 30, 1000, 1000 + 1801), Some(1));
    assert_eq!(
        team_overdue_minutes(true, 30, 1000, 1000 + 44 * 60),
        Some(14)
    );
}

#[test]
fn wp1_2_h4_half_reassembler_survives_forged_half1_sabotage() {
    use lantern_ops::{OpsHalfReassembler, OpsTxHalfV1, WireError, encode_tx_for_mtu};

    let r = TestRoster::new();
    let tx = sign_tx(
        &r.dana_kp,
        1,
        1,
        200,
        &[OpsAtom::SetBulletin {
            lamport: 5,
            body: "EVACUATE NORTH CREEK ROAD IMMEDIATELY — BRIDGE WASHED OUT AT MILE 4 — SHELTER OPEN AT PINE RIDGE ARENA".into(),
        }],
    );
    let halves_raw = encode_tx_for_mtu(&tx, 172).unwrap();
    assert_eq!(
        halves_raw.len(),
        2,
        "long bulletin must split into 2 halves"
    );
    let h0 = OpsTxHalfV1::decode(&halves_raw[0]).unwrap();
    let h1 = OpsTxHalfV1::decode(&halves_raw[1]).unwrap();

    let mut reasm = OpsHalfReassembler::default();
    let auth = |p: &PeerId| *p == r.dana;

    // 1. Legitimate half_0 arrives and passes signer check.
    assert_eq!(reasm.push_half_authorized(h0.clone(), auth).unwrap(), None);

    // 2. Attacker injects a wrong-total_len forged half_1 with matching op_tag6.
    let mut forged_wrong_len = h1.clone();
    forged_wrong_len.total_len = h1.total_len.saturating_add(1);
    assert_eq!(
        reasm.push_half_authorized(forged_wrong_len, auth),
        Err(WireError::HalfHeaderInvalid)
    );

    // 3. Attacker injects a right-total_len garbage half_1 with matching op_tag6.
    let mut forged_garbage = h1.clone();
    for b in &mut forged_garbage.data {
        *b ^= 0xA5;
    }
    assert_eq!(
        reasm.push_half_authorized(forged_garbage, auth),
        Err(WireError::HalfHashMismatch)
    );

    // 4. Legitimate half_1 arrives -> reassembly MUST STILL SUCCEED!
    let assembled = reasm
        .push_half_authorized(h1, auth)
        .unwrap()
        .expect("real half_1 must reassemble with preserved half_0");
    assert_eq!(assembled, tx);
}

#[test]
fn wp1_2_h5_noop_pruned_tx_replay_emits_zero_persist_effects() {
    let r = TestRoster::new();
    let st = OpsState::new(r.config(r.ana), 100);
    let tx1 = sign_tx(
        &r.bo_kp,
        1,
        1,
        100,
        &[OpsAtom::MemberCheckIn {
            status: WelfareStatus::Safe,
            q_code: QCode::NONE,
            note: "older".into(),
        }],
    );
    let tx2 = sign_tx(
        &r.bo_kp,
        1,
        2,
        100,
        &[OpsAtom::MemberCheckIn {
            status: WelfareStatus::Help,
            q_code: QCode::Med,
            note: "newer".into(),
        }],
    );
    let (st, _) = commit_event(
        &st,
        OpsEvent::ReceiveOpsBatch {
            carrier: r.bo,
            carrier_sig_valid: true,
            ops: vec![tx2.clone()],
        },
    );

    // Replaying an already-committed tx OR an already-superseded/pruned older tx MUST NOT stage
    // or emit `PersistOpsDelta`.
    for stale in [tx2, tx1] {
        let (next, eff) = step(
            &st,
            OpsEvent::ReceiveOpsBatch {
                carrier: r.bo,
                carrier_sig_valid: true,
                ops: vec![stale],
            },
        );
        assert!(
            eff.is_empty(),
            "no-op replay must emit zero effects: {eff:?}"
        );
        assert!(
            next.staged.is_none(),
            "no-op replay must not stage a WAL delta"
        );
        assert_eq!(next, st);
    }
}

#[test]
fn wp2_1_u16_guest_slot_1024_roundtrip_and_172b_single_frame_fit() {
    use lantern_ops::{
        DEFAULT_MAX_GUESTS_PER_HUB, MAX_GUEST_HANDLE_LEN, MAX_GUEST_NOTE_LEN, MAX_WIRE_GUEST_SLOT,
    };

    assert_eq!(DEFAULT_MAX_GUESTS_PER_HUB, 1024);
    let r = TestRoster::new();
    let tx = sign_tx(
        &r.hub1_kp,
        1,
        1,
        200,
        &[OpsAtom::GuestCheckIn {
            slot: 1023,
            status: WelfareStatus::Help,
            handle: "H".repeat(MAX_GUEST_HANDLE_LEN),
            note: "N".repeat(MAX_GUEST_NOTE_LEN),
        }],
    );
    let raw = tx.encode().expect("encode max-length u16 GuestCheckIn");
    assert_eq!(
        raw.len(),
        172,
        "max-length GuestCheckIn with u16 slot must fit single 172B LoRa frame"
    );
    let dec = SignedOpsTxV1::decode(&raw).expect("decode u16 GuestCheckIn");
    assert_eq!(dec, tx);
    dec.verify(&TEST_CHANNEL_ID).expect("sig valid");

    // ClearQuarantine with u16 slot roundtrips and rejects > MAX_WIRE_GUEST_SLOT.
    let cq = sign_tx(
        &r.dana_kp,
        1,
        1,
        200,
        &[OpsAtom::ClearQuarantine {
            action: ClearQuarantineAction::Keep,
            hub: r.hub1,
            slot: 1023,
        }],
    );
    let cq_raw = cq.encode().expect("encode u16 ClearQuarantine");
    assert_eq!(SignedOpsTxV1::decode(&cq_raw).unwrap(), cq);

    let bad = OpsAtomWire::GuestCheckIn {
        slot: MAX_WIRE_GUEST_SLOT + 1,
        status: WelfareStatus::Safe,
        handle: "ok".into(),
        note: String::new(),
    };
    assert_eq!(
        bad.encode_into(&mut Vec::new()),
        Err(WireError::SlotOutOfBounds {
            slot: MAX_WIRE_GUEST_SLOT + 1,
            max: MAX_WIRE_GUEST_SLOT
        })
    );
}

#[test]
fn wp2_1_open_post_v2_contact_zero_overhead_when_empty_and_239b_max_fit() {
    use lantern_ops::{
        GeoPoint, MAX_POST_BODY_LEN, MAX_POST_CONTACT_LEN, MAX_POST_PLACE_LEN, SIGNED_TX_MAX_LEN,
        Urgency,
    };

    let r = TestRoster::new();
    let geo = GeoPoint::new(49_51234, -117_29456).unwrap();
    let no_contact = sign_tx(
        &r.ana_kp,
        1,
        1,
        200,
        &[OpsAtom::OpenPostV2 {
            slot: 127,
            slot_inc: 1,
            slot_seq: 1,
            post_kind: PostKind::Need,
            q_code: QCode::Med,
            urgency: Urgency::Emergency,
            confirmed: false,
            geo: Some(geo),
            place: "P".repeat(MAX_POST_PLACE_LEN),
            body: "B".repeat(MAX_POST_BODY_LEN),
            contact: String::new(),
        }],
    );
    let raw_no_contact = no_contact.encode().unwrap();
    // 50 header + (1 + 1 + 4 + 4 + 1 + 1 + 8 + 1 + 20 + 1 + 64 = 106) + 64 sig = 220B (0 contact overhead)
    assert_eq!(raw_no_contact.len(), 220);

    let with_contact = sign_tx(
        &r.ana_kp,
        1,
        2,
        200,
        &[OpsAtom::OpenPostV2 {
            slot: 127,
            slot_inc: 1,
            slot_seq: 1,
            post_kind: PostKind::Need,
            q_code: QCode::Med,
            urgency: Urgency::Emergency,
            confirmed: false,
            geo: Some(geo),
            place: "P".repeat(MAX_POST_PLACE_LEN),
            body: "B".repeat(MAX_POST_BODY_LEN),
            contact: "C".repeat(MAX_POST_CONTACT_LEN),
        }],
    );
    let raw_with_contact = with_contact.encode().unwrap();
    assert_eq!(raw_with_contact.len(), 239);
    assert!(raw_with_contact.len() <= SIGNED_TX_MAX_LEN);
    let dec = SignedOpsTxV1::decode(&raw_with_contact).unwrap();
    assert_eq!(dec, with_contact);

    let mut st = OpsState::new(r.config(r.ana), 200);
    let (next, _) = commit_event(
        &st,
        OpsEvent::ReceiveOpsBatch {
            carrier: r.ana,
            carrier_sig_valid: true,
            ops: vec![dec],
        },
    );
    st = next;
    let view = project_view(&st);
    assert_eq!(view.board_sorted.len(), 1);
    assert_eq!(
        view.board_sorted[0].contact,
        "C".repeat(MAX_POST_CONTACT_LEN)
    );
}

#[test]
fn wp2_1_slot_reuse_priority_protects_confirmed_emergency_urgent_over_200_standard_needs() {
    use lantern_ops::{DEFAULT_MAX_POST_SLOTS, Urgency};

    assert_eq!(DEFAULT_MAX_POST_SLOTS, 128);
    let r = TestRoster::new();
    let mut cfg = r.config(r.dana);
    cfg.max_post_slots = 16;
    let mut st = OpsState::new(cfg, 200);

    // Seed 3 protected Needs on Dana (a Coordinator):
    // slot 0: Confirmed Standard Need (highest tier = 7)
    // slot 1: Unconfirmed Emergency Need (tier = 6)
    // slot 2: Unconfirmed Urgent Need (tier = 5)
    let protected = [
        (Urgency::Standard, true, "CONFIRMED-NEED"),
        (Urgency::Emergency, false, "EMERGENCY-NEED"),
        (Urgency::Urgent, false, "URGENT-NEED"),
    ];
    for (urg, conf, label) in protected {
        let (slot, sinc, sseq) = st.select_post_slot(r.dana);
        let tx = st
            .build_local_tx(
                &r.dana_kp,
                200,
                &[OpsAtom::OpenPostV2 {
                    slot,
                    slot_inc: sinc,
                    slot_seq: sseq,
                    post_kind: PostKind::Need,
                    q_code: QCode::Med,
                    urgency: urg,
                    confirmed: conf,
                    geo: None,
                    place: String::new(),
                    body: label.into(),
                    contact: String::new(),
                }],
            )
            .unwrap();
        let (next, _) = commit_event(&st, OpsEvent::LocalPublishTx { tx });
        st = next;
    }

    // Flood 200 unconfirmed Standard Needs: they must recycle only the 13 Standard slots,
    // never evicting the Confirmed, Emergency, or Urgent Needs!
    for i in 0..200u32 {
        let (slot, sinc, sseq) = st.select_post_slot(r.dana);
        let tx = st
            .build_local_tx(
                &r.dana_kp,
                200,
                &[OpsAtom::OpenPostV2 {
                    slot,
                    slot_inc: sinc,
                    slot_seq: sseq,
                    post_kind: PostKind::Need,
                    q_code: QCode::Tool,
                    urgency: Urgency::Standard,
                    confirmed: false,
                    geo: None,
                    place: String::new(),
                    body: format!("std-{i}"),
                    contact: String::new(),
                }],
            )
            .unwrap();
        let (next, _) = commit_event(&st, OpsEvent::LocalPublishTx { tx });
        st = next;
    }

    let view = project_view(&st);
    let bodies: BTreeSet<&str> = view.board_sorted.iter().map(|p| p.body.as_str()).collect();
    assert!(bodies.contains("CONFIRMED-NEED"), "confirmed need evicted!");
    assert!(bodies.contains("EMERGENCY-NEED"), "emergency need evicted!");
    assert!(bodies.contains("URGENT-NEED"), "urgent need evicted!");
}

#[test]
fn d14_pq_burn_wal_gate_idempotency_sync_and_ferry_replication() {
    use lantern_crypto::derive_pq_burn_commit;
    use lantern_ops::{
        OpsAlarmReason, PqBurnRevocationV1, compute_sync_digest, open_ferry_bundle_with_burns,
        seal_ferry_bundle_with_burns_and_salt,
    };

    let r = TestRoster::new();
    let preimage = [0x42u8; 32];
    let commit = derive_pq_burn_commit(r.hub1.as_bytes(), &preimage);
    let fake_commit = [0x99u8; 32];

    // Two hubs: Ana (receives burn) and Bo (offline island).
    let mut cfg_ana = r.config(r.ana);
    cfg_ana.pq_burn_commits.insert(r.hub1, commit);
    let mut cfg_bo = r.config(r.bo);
    cfg_bo.pq_burn_commits.insert(r.hub1, commit);

    let ana = OpsState::new(cfg_ana, 200);
    let bo = OpsState::new(cfg_bo, 200);

    // Write-once invariant: attempting to overwrite an existing burn commitment MUST be ignored.
    let (ana, _) = step(
        &ana,
        OpsEvent::RegisterPqBurnCommit {
            peer: r.hub1,
            commit: fake_commit,
        },
    );
    assert_eq!(ana.config.pq_burn_commits.get(&r.hub1), Some(&commit));

    // Wrong preimage MUST be rejected silently (zero state change, zero PersistOpsDelta).
    let mut bad_preimage = preimage;
    bad_preimage[7] ^= 0x01;
    let (ana_bad, bad_effs) = step(
        &ana,
        OpsEvent::ReceivePqBurn {
            target: r.hub1,
            preimage: bad_preimage,
        },
    );
    assert!(bad_effs.is_empty());
    assert!(!ana_bad.blocked_latch.contains(&r.hub1));

    // Valid preimage enforces P4 WAL gate: PersistOpsDelta FIRST, zero BroadcastPqBurn before DiskCommitOk!
    let (ana_staged, staged_effs) = step(
        &ana,
        OpsEvent::ReceivePqBurn {
            target: r.hub1,
            preimage,
        },
    );
    assert_eq!(staged_effs, vec![OpsEffect::PersistOpsDelta]);
    assert!(
        ana_staged.blocked_latch.contains(&r.hub1),
        "P6: blocked_latch must latch immediately even before DiskCommitOk"
    );

    // P6: Even if DiskCommitFail fires, blocked_latch persists!
    let (ana_fail, fail_effs) = step(&ana_staged, OpsEvent::DiskCommitFail);
    assert_eq!(
        fail_effs,
        vec![OpsEffect::EmitOpsAlarm(OpsAlarmReason::DiskCommitFailed)]
    );
    assert!(ana_fail.blocked_latch.contains(&r.hub1));
    assert!(ana_fail.committed.pq_burn_proofs.is_empty());

    // Re-applying after DiskCommitFail succeeds and emits BroadcastPqBurn ONLY on DiskCommitOk.
    let (ana_staged2, effs2) = step(
        &ana_fail,
        OpsEvent::ReceivePqBurn {
            target: r.hub1,
            preimage,
        },
    );
    assert_eq!(effs2, vec![OpsEffect::PersistOpsDelta]);
    let (ana_done, commit_effs) = step(&ana_staged2, OpsEvent::DiskCommitOk);
    assert_eq!(
        ana_done.committed.pq_burn_proofs.get(&r.hub1),
        Some(&preimage)
    );
    assert!(
        commit_effs
            .iter()
            .any(|e| matches!(e, OpsEffect::BroadcastPqBurn(_)))
    );
    assert!(commit_effs.contains(&OpsEffect::EmitOpsAlarm(OpsAlarmReason::PeerRevokedPq)));

    // Idempotent replay: already blocked + proof stored => zero PersistOpsDelta (zero fsyncs!).
    let (ana_idem, idem_effs) = step(
        &ana_done,
        OpsEvent::ReceivePqBurn {
            target: r.hub1,
            preimage,
        },
    );
    assert!(idem_effs.is_empty());
    assert_eq!(ana_idem, ana_done);

    // Anti-entropy SyncDigestV1 automatically detects missing PQ burn on offline island Bo!
    let bo_digest = compute_sync_digest(&bo, 0x1234_5678);
    let (_, repair_effs) = step(
        &ana_done,
        OpsEvent::ReceiveSyncDigest {
            peer: r.bo,
            digest: bo_digest,
        },
    );
    let repaired_burn = repair_effs.iter().find_map(|e| match e {
        OpsEffect::BroadcastPqBurn(b) => Some(*b),
        _ => None,
    });
    let burn_frame = repaired_burn.expect("SyncDigestV1 must repair missing PQ burn proof");
    assert_eq!(burn_frame.encode().len(), lantern_ops::PQ_BURN_V1_LEN);
    assert_eq!(
        PqBurnRevocationV1::decode(&burn_frame.encode()).unwrap(),
        burn_frame
    );

    // Apply repaired burn on Bo + verify .lantern-sync ferry roundtrip carries pq_burn_proofs.
    let (bo_burned, _) = commit_event(
        &bo,
        OpsEvent::ReceivePqBurn {
            target: burn_frame.target,
            preimage: burn_frame.preimage,
        },
    );
    assert!(bo_burned.blocked_latch.contains(&r.hub1));
    assert_eq!(
        bo_burned.committed.pq_burn_proofs,
        ana_done.committed.pq_burn_proofs
    );

    let secret = [0x77u8; 32];
    let salt = [0x55u8; 16];
    let bundle = seal_ferry_bundle_with_burns_and_salt(
        &[],
        &ana_done.committed.pq_burn_proofs,
        &secret,
        salt,
    )
    .unwrap();
    let (txs, burns) = open_ferry_bundle_with_burns(&bundle, &secret).unwrap();
    assert!(txs.is_empty());
    assert_eq!(burns.get(&r.hub1), Some(&preimage));
}

#[test]
fn d14_pq_channel_mac_172b_budget_and_strict_anti_downgrade() {
    use lantern_crypto::derive_pq_channel_mac_key;
    use lantern_ops::{
        ChannelAuthMode, OpsHalfReassembler, OpsWireFrame, PqBurnRevocationV1, Urgency, WireError,
        decode_wire_frame_with_auth, encode_tx_for_mtu_pq, seal_pq_auth_frame,
    };

    let r = TestRoster::new();
    let channel_id = r.config(r.ana).channel_id;
    let secret = [0x33u8; 32];
    let mac_key = derive_pq_channel_mac_key(&channel_id, &secret);

    // 1. Max-size 239B OpenPostV2 splits into two 0x22 halves, EACH wrapped in 0x26 <= 172B!
    let max_post = sign_tx(
        &r.ana_kp,
        1,
        1,
        200,
        &[OpsAtom::OpenPostV2 {
            slot: 127,
            slot_inc: 1,
            slot_seq: 1,
            post_kind: PostKind::Need,
            q_code: QCode::Med,
            urgency: Urgency::Emergency,
            confirmed: false,
            geo: lantern_ops::GeoPoint::new(49_51234, -117_29456),
            place: "P".repeat(20),
            body: "B".repeat(64),
            contact: "C".repeat(18),
        }],
    );
    let lora_frames = encode_tx_for_mtu_pq(&max_post, 172, Some(&mac_key)).unwrap();
    assert_eq!(lora_frames.len(), 2);
    let mut reasm = OpsHalfReassembler::new(lantern_ops::DEFAULT_MAX_HALF_SLOTS);
    let mut reassembled = None;
    for raw in &lora_frames {
        assert!(
            raw.len() <= 172,
            "wrapped 0x22 half exceeded 172B LoRa MTU: {}",
            raw.len()
        );
        // Tampered tag MUST fail before decoding.
        let mut tampered = raw.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert_eq!(
            decode_wire_frame_with_auth(&tampered, ChannelAuthMode::StrictPqMac, Some(&mac_key)),
            Err(WireError::PqChannelAuthFailed)
        );
        // Nested 0x26 MUST fail.
        assert_eq!(
            seal_pq_auth_frame(&mac_key, raw),
            Err(WireError::PqChannelAuthFailed)
        );

        let (frame, pq_ok) =
            decode_wire_frame_with_auth(raw, ChannelAuthMode::StrictPqMac, Some(&mac_key)).unwrap();
        assert!(pq_ok);
        if let OpsWireFrame::TxHalf(h) = frame {
            if let Some(tx) = reasm.push_half(h).unwrap() {
                reassembled = Some(tx);
            }
        } else {
            panic!("expected TxHalf");
        }
    }
    assert_eq!(reassembled, Some(max_post.clone()));

    // 2. Anti-downgrade (PQ-2): under StrictPqMac, bare 0x21 / 0x20 / 0x25 are REJECTED!
    let bare_tx = max_post.encode().unwrap();
    assert_eq!(
        decode_wire_frame_with_auth(&bare_tx, ChannelAuthMode::StrictPqMac, Some(&mac_key)),
        Err(WireError::PqChannelAuthRequired)
    );
    let burn = PqBurnRevocationV1::new(&channel_id, r.hub1, [0x11u8; 32]);
    let bare_burn = burn.encode();
    assert_eq!(
        decode_wire_frame_with_auth(&bare_burn, ChannelAuthMode::StrictPqMac, Some(&mac_key)),
        Err(WireError::PqChannelAuthRequired)
    );
    // Wrapped 0x25 PQ burn is 87B <= 172B and decodes cleanly under StrictPqMac.
    let wrapped_burn = seal_pq_auth_frame(&mac_key, &bare_burn).unwrap();
    assert_eq!(wrapped_burn.len(), 87);
    assert!(wrapped_burn.len() <= 172);
    let (decoded_burn, pq_ok) =
        decode_wire_frame_with_auth(&wrapped_burn, ChannelAuthMode::StrictPqMac, Some(&mac_key))
            .unwrap();
    assert!(pq_ok);
    assert_eq!(decoded_burn, OpsWireFrame::PqBurn(burn));

    // Under HybridOptional, legacy bare frames are accepted with pq_ok = false.
    let (decoded_bare, pq_ok_bare) =
        decode_wire_frame_with_auth(&bare_tx, ChannelAuthMode::HybridOptional, Some(&mac_key))
            .unwrap();
    assert!(!pq_ok_bare);
    assert_eq!(decoded_bare, OpsWireFrame::SignedTx(max_post));
}
