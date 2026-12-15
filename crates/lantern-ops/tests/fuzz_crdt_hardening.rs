//! Adversarial CRDT Equivocation + Compaction Fuzzer (`F-01`), Wire / `OpsHalfReassembler` /
//! `u32::MAX` Boundary Fuzzer (`F-10`), and Programmatic Lean Architecture Audit (`AGENTS.md`).
//!
//! Stage 1 of the Spine 5 CRDT Hardening Roadmap verification suite:
//! 1. `fuzz_f01_500_seeds_equivocation_and_interleaved_compaction_convergence`:
//!    520 deterministic `ChaCha8Rng` multi-island scenarios exercising same-`(inc, seq)` and
//!    same-`(slot_inc, slot_seq)` equivocation across `MemberCheckIn` (`Help` vs `Safe`),
//!    `GuestCheckIn`, `OpenPost` / `OpenPostV2` (`Need` vs `Offer`, mixed v1/v2, with concurrent
//!    `MarkAnswered`, `ClosePost`, `AssignPost`), `SetBulletin` (high vs low `lamport` + clear),
//!    `AssignPost`, `PinBlob` (with `top_K` eviction), `TeamCheckIn`, and multi-atom batches.
//!    Applies random permutations across partitioned islands with `compact_op_log` interleaved
//!    after EVERY step, syncs compacted state to fresh late-joining replicas (via `SyncDigestV1`
//!    and `.bfferry`), and asserts 100% `project_view` + `SyncDigestV1` equality (`P1`, `P3`, `P7`).
//! 2. `fuzz_f10_30k_adversarial_wire_frames_and_reassembler_hardening` +
//!    `fuzz_f10_spoofed_half0_flood_and_poisoned_slot_eviction` +
//!    `fuzz_f10_u32_max_slot_seq_not_born_closed_and_inc_u32_max_rejected`:
//!    30,000+ mutated/truncated/random frames across wire tags `0x20`..=`0x29`, nested `0x26`
//!    wrappers, `StrictPqMac` perimeter enforcement, spoofed-signer `half_0` floods, malformed
//!    `half_0` permanent-pin eviction, `slot_seq == u32::MAX` incarnation rollover (never born
//!    `Closed`), and `tx.inc == u32::MAX` wire & engine rejection.
//! 3. `audit_lean_architecture_and_pure_deterministic_core_invariants`:
//!    AST/lexer-level source & `Cargo.toml` audit across `lantern-ops`, `lantern-crypto`,
//!    `lantern-meshcore`, and `lantern-meshtastic` enforcing `AGENTS.md` invariants.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use lantern_crypto::{
    MaskKeypair, derive_key, derive_pq_burn_commit, derive_pq_channel_mac_key, sign_domain_v2,
};
use lantern_ops::{
    ATOM_TAG_MEMBER_CHECKIN, BlobHash, BoardKey, ChannelAuthMode, ClearQuarantineAction,
    DOMAIN_V2_OPS_TX_SIG, FlockTag, GeoPoint, HubBeaconV1, HubLinkGrantV1, MAX_TX_ATOMS,
    OPS_TAG_PQ_AUTH_V1, OPS_TAG_RAW_HALF_V1, OPS_TAG_SIGNED_TX_V1, OpHash, OpsAtom, OpsAtomWire,
    OpsConfig, OpsEffect, OpsEvent, OpsHalfReassembler, OpsState, OpsTxHalfV1, OpsWireFrame,
    PeerId, PostKind, PostLifecycleView, PostSlotRecord, PqBurnRevocationV1, QCode,
    RAW_HALF_HEADER_LEN, SIGNED_TX_HEADER_LEN, SIGNED_TX_MAX_LEN, SignedOpsTxV1, SubjectKey,
    SyncDigestV1, TaskState, TeamKey, Urgency, WelfareStatus, compact_op_log, compute_repair_ops,
    compute_sync_digest, decode_wire_frame_with_auth, encode_tx_for_mtu, encode_tx_for_mtu_pq,
    open_ferry_bundle, open_ferry_bundle_with_burns, open_snapshot, project_view,
    seal_committed_snapshot, seal_ferry_bundle_with_burns_and_salt, seal_ferry_bundle_with_salt,
    seal_pq_auth_frame, select_author_post_slot, step,
};
use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;

const FUZZ_CHANNEL_ID: [u8; 16] = *b"pine-ridge-fuzz1";
const FUZZ_FERRY_SECRET: [u8; 32] = [0x6B; 32];
const FUZZ_SNAPSHOT_SECRET: [u8; 32] = [0x9D; 32];
const BASE_EPOCH_DAY: u32 = 20_610;

// =============================================================================
// 1. F-01: 520-Seed Multi-Island Equivocation + Interleaved `compact_op_log` Fuzzer
// =============================================================================

struct EquivocationScenario {
    peers: Vec<PeerId>,
    members: BTreeSet<PeerId>,
    coordinators: BTreeSet<PeerId>,
    hubs: BTreeSet<PeerId>,
    tx_pool: Vec<SignedOpsTxV1>,
    revoked_peer: Option<PeerId>,
    /// Ground-truth assertions for `P3` safety priority under equivocation:
    expect_ana_help: bool,
    expect_hub1_slot0_help: bool,
    expect_ana_slot0_need: bool,
    expect_bo_high_lamport: u32,
}

impl EquivocationScenario {
    fn generate(seed: u64) -> Self {
        let mut rng = ChaCha8Rng::seed_from_u64(seed ^ 0x0F01_2026_5EED);
        // Principals:
        //   0: ana   (member)
        //   1: bo    (member + coordinator)
        //   2: carol (member)
        //   3: dana  (member + coordinator)
        //   4: hub1  (shelter hub)
        //   5: hub2  (shelter hub)
        let labels = ["ana", "bo", "carol", "dana", "hub1", "hub2"];
        let mut keypairs = Vec::with_capacity(labels.len());
        let mut peers = Vec::with_capacity(labels.len());
        for lbl in labels {
            let kp_seed = derive_key("pine-ridge-f01-kp", &[&seed.to_le_bytes(), lbl.as_bytes()]);
            let kp = MaskKeypair::from_seed(kp_seed);
            peers.push(PeerId::from(kp.public_key()));
            keypairs.push(kp);
        }

        let members: BTreeSet<PeerId> = [peers[0], peers[1], peers[2], peers[3]]
            .into_iter()
            .collect();
        let coordinators: BTreeSet<PeerId> = [peers[1], peers[3]].into_iter().collect();
        let hubs: BTreeSet<PeerId> = [peers[4], peers[5]].into_iter().collect();

        let mut tx_pool = Vec::new();

        // ---------------------------------------------------------------------
        // A. MemberCheckIn equivocation (`ana` at equal `(inc, seq)`):
        //    `Help` with short/lexicographically-small fields vs `Safe` / `Away`
        //    with lexicographically-larger `q_code`, `note`, and `epoch_day`!
        //    Previously produced Franken-record `{Help, Custom(0xFE), "zzz.."}`
        //    AND lost `Help` after `compact_op_log` whenever `op_hash(Safe) > op_hash(Help)`.
        // ---------------------------------------------------------------------
        let ana_inc = rng.gen_range(1..=3);
        let ana_seq = rng.gen_range(2..=5);
        // Lower version baseline that must be superseded cleanly:
        tx_pool.push(
            SignedOpsTxV1::sign(
                &keypairs[0],
                &FUZZ_CHANNEL_ID,
                ana_inc,
                ana_seq - 1,
                BASE_EPOCH_DAY - 1,
                vec![OpsAtomWire::MemberCheckIn {
                    status: WelfareStatus::Away,
                    q_code: QCode::NONE,
                    note: "old-baseline".into(),
                }],
            )
            .unwrap(),
        );
        let help_note = format!("sos-{}", rng.gen_range(0..100));
        let safe_note = format!("zzz-all-good-{}", rng.gen_range(0..100));
        tx_pool.push(
            SignedOpsTxV1::sign(
                &keypairs[0],
                &FUZZ_CHANNEL_ID,
                ana_inc,
                ana_seq,
                0, // dead-RTC 1970 clock on emergency device
                vec![OpsAtomWire::MemberCheckIn {
                    status: WelfareStatus::Help,
                    q_code: QCode::Med,
                    note: help_note,
                }],
            )
            .unwrap(),
        );
        tx_pool.push(
            SignedOpsTxV1::sign(
                &keypairs[0],
                &FUZZ_CHANNEL_ID,
                ana_inc,
                ana_seq,
                BASE_EPOCH_DAY + 1,
                vec![OpsAtomWire::MemberCheckIn {
                    status: WelfareStatus::Safe,
                    q_code: QCode::Custom(0xFE),
                    note: safe_note,
                }],
            )
            .unwrap(),
        );
        if rng.gen_bool(0.5) {
            // Third equivocation at the same `(inc, seq)` with a second `Help` variant!
            tx_pool.push(
                SignedOpsTxV1::sign(
                    &keypairs[0],
                    &FUZZ_CHANNEL_ID,
                    ana_inc,
                    ana_seq,
                    BASE_EPOCH_DAY,
                    vec![OpsAtomWire::MemberCheckIn {
                        status: WelfareStatus::Help,
                        q_code: QCode::Sar,
                        note: format!("med-evac-{}", rng.gen_range(0..100)),
                    }],
                )
                .unwrap(),
            );
        }

        // ---------------------------------------------------------------------
        // B. GuestCheckIn equivocation (`hub1` slot 0 at equal `(inc, seq)`):
        //    `Help` ("Ada", "cot 1") vs `Safe` ("Zoe", "zzz cot 99").
        // ---------------------------------------------------------------------
        let h1_inc = rng.gen_range(1..=2);
        let h1_seq = rng.gen_range(1..=4);
        tx_pool.push(
            SignedOpsTxV1::sign(
                &keypairs[4],
                &FUZZ_CHANNEL_ID,
                h1_inc,
                h1_seq,
                0,
                vec![OpsAtomWire::GuestCheckIn {
                    slot: 0,
                    status: WelfareStatus::Help,
                    handle: format!("Ada-{}", rng.gen_range(0..50)),
                    note: "insulin".into(),
                }],
            )
            .unwrap(),
        );
        tx_pool.push(
            SignedOpsTxV1::sign(
                &keypairs[4],
                &FUZZ_CHANNEL_ID,
                h1_inc,
                h1_seq,
                BASE_EPOCH_DAY,
                vec![OpsAtomWire::GuestCheckIn {
                    slot: 0,
                    status: WelfareStatus::Safe,
                    handle: format!("Zoe-{}", rng.gen_range(0..50)),
                    note: "zzz blankets ok".into(),
                }],
            )
            .unwrap(),
        );

        // ---------------------------------------------------------------------
        // C. OpenPost / OpenPostV2 equivocation (`ana` slot 0 at equal `(slot_inc, slot_seq)`):
        //    Test both equal `(tx.inc, tx.seq)` AND distinct `(tx.inc, tx.seq)` targeting the
        //    same `(slot_inc, slot_seq)`, plus mixed `OpenPost` vs `OpenPostV2`, AND interleaved
        //    `MarkAnswered` + `AssignPost` (+ optional `ClosePost`) that MUST be preserved!
        // ---------------------------------------------------------------------
        let p_slot_inc = 1u32;
        let p_slot_seq = rng.gen_range(1..=3);
        let post_tx_seq_a = ana_seq + 1;
        let post_tx_seq_b = if rng.gen_bool(0.6) {
            post_tx_seq_a
        } else {
            post_tx_seq_a + 1
        };
        let use_mixed_v1_v2 = rng.gen_bool(0.5);
        if use_mixed_v1_v2 {
            tx_pool.push(
                SignedOpsTxV1::sign(
                    &keypairs[0],
                    &FUZZ_CHANNEL_ID,
                    ana_inc,
                    post_tx_seq_a,
                    0,
                    vec![OpsAtomWire::OpenPost {
                        post_kind: PostKind::Need,
                        slot: 0,
                        slot_inc: p_slot_inc,
                        slot_seq: p_slot_seq,
                        q_code: QCode::H2o,
                        body: format!("need-water-{}", rng.gen_range(0..99)),
                    }],
                )
                .unwrap(),
            );
        } else {
            tx_pool.push(
                SignedOpsTxV1::sign(
                    &keypairs[0],
                    &FUZZ_CHANNEL_ID,
                    ana_inc,
                    post_tx_seq_a,
                    0,
                    vec![OpsAtomWire::OpenPostV2 {
                        post_kind: PostKind::Need,
                        slot: 0,
                        slot_inc: p_slot_inc,
                        slot_seq: p_slot_seq,
                        q_code: QCode::Med,
                        urgency: Urgency::Urgent,
                        confirmed: false,
                        geo: GeoPoint::new(49_51000, -117_29000),
                        place: "North Gym".into(),
                        body: format!("need-o2-{}", rng.gen_range(0..99)),
                        contact: "Desk 1".into(),
                    }],
                )
                .unwrap(),
            );
        }
        tx_pool.push(
            SignedOpsTxV1::sign(
                &keypairs[0],
                &FUZZ_CHANNEL_ID,
                ana_inc,
                post_tx_seq_b,
                BASE_EPOCH_DAY + 1,
                vec![OpsAtomWire::OpenPostV2 {
                    post_kind: PostKind::Offer,
                    slot: 0,
                    slot_inc: p_slot_inc,
                    slot_seq: p_slot_seq,
                    q_code: QCode::Custom(0xFD),
                    urgency: Urgency::Emergency,
                    confirmed: true, // `ana` is non-coordinator so effective confirmed = false!
                    geo: GeoPoint::new(49_99999, -117_00001),
                    place: "ZZZ Ridge Annex".into(),
                    body: format!("zzz-extra-tarps-{}", rng.gen_range(0..99)),
                    contact: "ZZZ Gate 9".into(),
                }],
            )
            .unwrap(),
        );

        // Secondary monotonic board atoms on `(ana, slot 0, p_slot_inc, p_slot_seq)`:
        // `carol` marks answered; `bo` equivocates on `AssignPost` at equal `(inc, seq)`.
        tx_pool.push(
            SignedOpsTxV1::sign(
                &keypairs[2],
                &FUZZ_CHANNEL_ID,
                1,
                1,
                BASE_EPOCH_DAY,
                vec![OpsAtomWire::MarkAnswered {
                    target_author_prefix: peers[0].prefix8(),
                    slot: 0,
                    slot_inc: p_slot_inc,
                    slot_seq: p_slot_seq,
                }],
            )
            .unwrap(),
        );

        // ---------------------------------------------------------------------
        // D. AssignPost equivocation (`bo` at equal `(inc=1, seq=1)`):
        //    High lamport (`Matched`, `"Engine-2"`) vs low lamport (`Done`, `"ZZZ-Unit-9"`).
        // ---------------------------------------------------------------------
        tx_pool.push(
            SignedOpsTxV1::sign(
                &keypairs[1],
                &FUZZ_CHANNEL_ID,
                1,
                1,
                BASE_EPOCH_DAY,
                vec![OpsAtomWire::AssignPost {
                    target_author_prefix: peers[0].prefix8(),
                    slot: 0,
                    slot_inc: p_slot_inc,
                    slot_seq: p_slot_seq,
                    lamport: 7,
                    state: TaskState::Matched,
                    confirmed: true,
                    unit: format!("Eng-{}", rng.gen_range(1..9)),
                }],
            )
            .unwrap(),
        );
        tx_pool.push(
            SignedOpsTxV1::sign(
                &keypairs[1],
                &FUZZ_CHANNEL_ID,
                1,
                1,
                BASE_EPOCH_DAY + 1,
                vec![OpsAtomWire::AssignPost {
                    target_author_prefix: peers[0].prefix8(),
                    slot: 0,
                    slot_inc: p_slot_inc,
                    slot_seq: p_slot_seq,
                    lamport: 2,
                    state: TaskState::Done,
                    confirmed: false,
                    unit: "ZZZ-Unit-99".into(),
                }],
            )
            .unwrap(),
        );

        // ---------------------------------------------------------------------
        // E. SetBulletin equivocation (`bo` at equal `(inc=1, seq=2)`):
        //    High lamport (`lamport = 12..20`) vs low lamport (`lamport = 1..5`).
        // ---------------------------------------------------------------------
        let high_lamport = rng.gen_range(12..=20);
        let low_lamport = rng.gen_range(1..=5);
        tx_pool.push(
            SignedOpsTxV1::sign(
                &keypairs[1],
                &FUZZ_CHANNEL_ID,
                1,
                2,
                0,
                vec![OpsAtomWire::SetBulletin {
                    lamport: high_lamport,
                    body: format!(" Boil water advisory #{}", rng.gen_range(0..99)),
                }],
            )
            .unwrap(),
        );
        tx_pool.push(
            SignedOpsTxV1::sign(
                &keypairs[1],
                &FUZZ_CHANNEL_ID,
                1,
                2,
                BASE_EPOCH_DAY,
                vec![OpsAtomWire::SetBulletin {
                    lamport: low_lamport,
                    body: format!("zzz stale notice #{}", rng.gen_range(0..99)),
                }],
            )
            .unwrap(),
        );

        // Second coordinator `dana` also equivocates on `SetBulletin` at lower lamport `(6 vs 3)`
        // (and on ~25% of seeds `dana` is revoked via `BlockPeer` to verify C8/C9 fallback!).
        tx_pool.push(
            SignedOpsTxV1::sign(
                &keypairs[3],
                &FUZZ_CHANNEL_ID,
                1,
                1,
                BASE_EPOCH_DAY,
                vec![OpsAtomWire::SetBulletin {
                    lamport: if rng.gen_bool(0.25) {
                        high_lamport + 5
                    } else {
                        6
                    },
                    body: "Dana notice".into(),
                }],
            )
            .unwrap(),
        );
        tx_pool.push(
            SignedOpsTxV1::sign(
                &keypairs[3],
                &FUZZ_CHANNEL_ID,
                1,
                1,
                BASE_EPOCH_DAY,
                vec![OpsAtomWire::SetBulletin {
                    lamport: 3,
                    body: "zzz Dana alt".into(),
                }],
            )
            .unwrap(),
        );

        // ---------------------------------------------------------------------
        // F. PinBlob equivocation + `top_K` (`max_blobs_per_member = 2`) eviction (`carol`):
        //    Equal `(inc=1, seq=2)` on `blob0` with differing `(size, kind, filename)` plus
        //    additional pins so `top_K(2)` eviction interacts with `compact_op_log`.
        // ---------------------------------------------------------------------
        let blob0 = BlobHash::from_label("pine-ridge-map-a");
        let blob1 = BlobHash::from_label("pine-ridge-map-b");
        let blob2 = BlobHash::from_label("pine-ridge-map-c");
        tx_pool.push(
            SignedOpsTxV1::sign(
                &keypairs[2],
                &FUZZ_CHANNEL_ID,
                1,
                2,
                BASE_EPOCH_DAY,
                vec![OpsAtomWire::PinBlob {
                    blob_hash: blob0,
                    size: 4096,
                    kind: 1,
                    filename: "a_map.pmtiles".into(),
                }],
            )
            .unwrap(),
        );
        tx_pool.push(
            SignedOpsTxV1::sign(
                &keypairs[2],
                &FUZZ_CHANNEL_ID,
                1,
                2,
                BASE_EPOCH_DAY,
                vec![OpsAtomWire::PinBlob {
                    blob_hash: blob0,
                    size: 8192,
                    kind: 2,
                    filename: "z_map.pmtiles".into(),
                }],
            )
            .unwrap(),
        );
        tx_pool.push(
            SignedOpsTxV1::sign(
                &keypairs[2],
                &FUZZ_CHANNEL_ID,
                1,
                3,
                BASE_EPOCH_DAY,
                vec![
                    OpsAtomWire::PinBlob {
                        blob_hash: blob1,
                        size: 2048,
                        kind: 1,
                        filename: "guide.pdf".into(),
                    },
                    OpsAtomWire::PinBlob {
                        blob_hash: blob2,
                        size: 1024,
                        kind: 1,
                        filename: "roster.txt".into(),
                    },
                ],
            )
            .unwrap(),
        );

        // ---------------------------------------------------------------------
        // G. TeamCheckIn equivocation (`hub2` slot 0 at equal `(inc=1, seq=1)`):
        //    `Help` (inactive, headcount=2, no geo, "SAR-1", "Creek") vs
        //    `Safe` (active, headcount=8, with geo, "ZZZ-9", "ZZZ-Ridge").
        // ---------------------------------------------------------------------
        tx_pool.push(
            SignedOpsTxV1::sign(
                &keypairs[5],
                &FUZZ_CHANNEL_ID,
                1,
                1,
                0,
                vec![OpsAtomWire::TeamCheckIn {
                    slot: 0,
                    status: WelfareStatus::Help,
                    active_in_field: false,
                    headcount: 2,
                    interval_mins: 15,
                    geo: None,
                    callsign: format!("SAR-{}", rng.gen_range(1..9)),
                    sector: "East Creek".into(),
                }],
            )
            .unwrap(),
        );
        tx_pool.push(
            SignedOpsTxV1::sign(
                &keypairs[5],
                &FUZZ_CHANNEL_ID,
                1,
                1,
                BASE_EPOCH_DAY,
                vec![OpsAtomWire::TeamCheckIn {
                    slot: 0,
                    status: WelfareStatus::Safe,
                    active_in_field: true,
                    headcount: 9,
                    interval_mins: 60,
                    geo: GeoPoint::new(49_55000, -117_25000),
                    callsign: "ZZZ-Team".into(),
                    sector: "ZZZ Summit".into(),
                }],
            )
            .unwrap(),
        );

        // Optional revocation of `dana` (`peers[3]`) on 30% of seeds so `bo`'s `high_lamport`
        // bulletin is deterministically the live winner across every seed!
        let dana_outbid = tx_pool.iter().any(|tx| {
            tx.signer == peers[3]
                && tx.atoms.iter().any(
                    |a| matches!(a, OpsAtomWire::SetBulletin { lamport, .. } if *lamport > high_lamport),
                )
        });
        let revoked_peer = if dana_outbid || rng.gen_bool(0.25) {
            Some(peers[3])
        } else {
            None
        };

        Self {
            peers,
            members,
            coordinators,
            hubs,
            tx_pool,
            revoked_peer,
            expect_ana_help: true,
            expect_hub1_slot0_help: true,
            expect_ana_slot0_need: true,
            expect_bo_high_lamport: high_lamport,
        }
    }

    fn make_node(&self, self_idx: usize) -> OpsState {
        let mut cfg = OpsConfig::production(
            self.peers[self_idx],
            FUZZ_CHANNEL_ID,
            self.members.clone(),
            self.coordinators.clone(),
            self.hubs.clone(),
        );
        cfg.max_guests_per_hub = 4;
        cfg.max_post_slots = 4;
        cfg.max_blobs_per_member = 2;
        cfg.max_teams_per_hub = 4;
        cfg.compact_op_log = true;
        OpsState::new(cfg, BASE_EPOCH_DAY)
    }
}

fn ingest_and_compact(node: &mut OpsState, carrier: PeerId, ops: Vec<SignedOpsTxV1>) {
    let (s1, effs) = step(
        node,
        OpsEvent::ReceiveOpsBatch {
            carrier,
            carrier_sig_valid: true,
            ops,
        },
    );
    *node = if effs.contains(&OpsEffect::PersistOpsDelta) {
        let (s2, _) = step(&s1, OpsEvent::DiskCommitOk);
        s2
    } else {
        s1
    };
    // Explicitly invoke `compact_op_log` after EVERY step (even no-op duplicate steps) to
    // stress idempotence and verify zero winning equivocation facts are ever pruned.
    compact_op_log(&mut node.committed, &node.blocked_latch, &node.config);
}

fn apply_block_and_compact(node: &mut OpsState, peer: PeerId) {
    let (s1, _) = step(node, OpsEvent::BlockPeer { peer });
    let (s2, _) = if s1.staged.is_some() {
        step(&s1, OpsEvent::DiskCommitOk)
    } else {
        (s1, Vec::new())
    };
    *node = s2;
    compact_op_log(&mut node.committed, &node.blocked_latch, &node.config);
}

fn sync_via_digests_to_quiescence(src: &mut OpsState, dst: &mut OpsState, rng: &mut ChaCha8Rng) {
    let src_id = src.config.self_id;
    let dst_id = dst.config.self_id;
    for round in 0..8u32 {
        let salt = rng.r#gen::<u32>() ^ round.wrapping_mul(0x9E37_79B9);
        let d_dst = compute_sync_digest(dst, salt);
        let (src_next, eff_a) = step(
            src,
            OpsEvent::ReceiveSyncDigest {
                peer: dst_id,
                digest: d_dst,
            },
        );
        *src = if src_next.staged.is_some() {
            step(&src_next, OpsEvent::DiskCommitOk).0
        } else {
            src_next
        };
        let mut any = false;
        for e in eff_a {
            if let OpsEffect::SendRepairBatch { missing_ops, .. } = e
                && !missing_ops.is_empty()
            {
                any = true;
                ingest_and_compact(dst, src_id, missing_ops);
            }
        }

        let d_src = compute_sync_digest(src, salt.rotate_left(7));
        let (dst_next, eff_b) = step(
            dst,
            OpsEvent::ReceiveSyncDigest {
                peer: src_id,
                digest: d_src,
            },
        );
        *dst = if dst_next.staged.is_some() {
            step(&dst_next, OpsEvent::DiskCommitOk).0
        } else {
            dst_next
        };
        for e in eff_b {
            if let OpsEffect::SendRepairBatch { missing_ops, .. } = e
                && !missing_ops.is_empty()
            {
                any = true;
                ingest_and_compact(src, dst_id, missing_ops);
            }
        }
        if !any && round >= 2 {
            break;
        }
    }
}

#[test]
fn fuzz_f01_500_seeds_equivocation_and_interleaved_compaction_convergence() {
    const SEEDS: u64 = 520;
    let mut non_vacuous_high_hash_losers = 0usize;

    for seed in 0..SEEDS {
        let scen = EquivocationScenario::generate(seed);
        let carrier = scen.peers[0]; // `ana` is always unblocked

        // Count seeds where the losing `Safe` check-in had a HIGHER `OpHash` than `Help`
        // (the exact trigger for the F-01 post-compaction split-brain!).
        let ana_checkins: Vec<(WelfareStatus, OpHash)> = scen
            .tx_pool
            .iter()
            .filter(|tx| tx.signer == scen.peers[0])
            .filter_map(|tx| match tx.atoms.first()? {
                OpsAtomWire::MemberCheckIn { status, .. }
                    if matches!(status, WelfareStatus::Help | WelfareStatus::Safe) =>
                {
                    Some((*status, tx.op_hash().unwrap()))
                }
                _ => None,
            })
            .collect();
        let max_help_hash = ana_checkins
            .iter()
            .filter(|(s, _)| *s == WelfareStatus::Help)
            .map(|(_, h)| *h)
            .max();
        let max_safe_hash = ana_checkins
            .iter()
            .filter(|(s, _)| *s == WelfareStatus::Safe)
            .map(|(_, h)| *h)
            .max();
        if let (Some(hh), Some(sh)) = (max_help_hash, max_safe_hash)
            && sh > hh
        {
            non_vacuous_high_hash_losers += 1;
        }

        let mut rng = ChaCha8Rng::seed_from_u64(seed ^ 0x000A_11CE_BEEF);

        // Island 0: Forward shuffled permutation, 1 tx at a time + `compact_op_log` every step.
        let mut island0 = scen.make_node(0);
        let mut perm0 = scen.tx_pool.clone();
        perm0.shuffle(&mut rng);
        for tx in perm0 {
            ingest_and_compact(&mut island0, carrier, vec![tx]);
        }

        // Island 1: Independent random permutation with 30% duplicates & mixed batch sizes (1..=3),
        // plus mid-stream `BlockPeer` when `revoked_peer.is_some()`.
        let mut island1 = scen.make_node(1);
        let mut perm1 = scen.tx_pool.clone();
        for tx in scen.tx_pool.iter().take(5) {
            perm1.push(tx.clone());
        }
        perm1.shuffle(&mut rng);
        let block_pos = rng.gen_range(0..=perm1.len());
        let mut idx = 0usize;
        let mut blocked_done = false;
        while idx < perm1.len() {
            if !blocked_done && idx >= block_pos {
                if let Some(p) = scen.revoked_peer {
                    apply_block_and_compact(&mut island1, p);
                }
                blocked_done = true;
            }
            let chunk_len = rng.gen_range(1..=3).min(perm1.len() - idx);
            let batch = perm1[idx..idx + chunk_len].to_vec();
            ingest_and_compact(&mut island1, carrier, batch);
            idx += chunk_len;
        }
        if !blocked_done && let Some(p) = scen.revoked_peer {
            apply_block_and_compact(&mut island1, p);
        }

        // Island 2: Split-partition node — sees ONLY a random 50% subset first, compacts,
        // and later heals via `SyncDigestV1` anti-entropy against compacted `island0` & `island1`!
        let mut island2 = scen.make_node(2);
        let mut perm2 = scen.tx_pool.clone();
        perm2.shuffle(&mut rng);
        for tx in perm2.into_iter().take(scen.tx_pool.len() / 2) {
            ingest_and_compact(&mut island2, carrier, vec![tx]);
        }

        // Synchronize revocation set across active islands before anti-entropy heal.
        if let Some(p) = scen.revoked_peer {
            apply_block_and_compact(&mut island0, p);
            apply_block_and_compact(&mut island2, p);
        }

        // Anti-entropy heal between `island0`, `island1`, and `island2`.
        sync_via_digests_to_quiescence(&mut island0, &mut island2, &mut rng);
        sync_via_digests_to_quiescence(&mut island1, &mut island2, &mut rng);
        sync_via_digests_to_quiescence(&mut island0, &mut island1, &mut rng);

        // Island 3 (Cold Late-Joiner via `SyncDigestV1` ONLY from compacted `island0`!):
        let mut late_digest_replica = scen.make_node(4);
        if let Some(p) = scen.revoked_peer {
            apply_block_and_compact(&mut late_digest_replica, p);
        }
        sync_via_digests_to_quiescence(&mut island0, &mut late_digest_replica, &mut rng);

        // Island 4 (Cold Late-Joiner via encrypted `.bfferry` bundle ONLY from compacted `island1`!):
        let mut late_ferry_replica = scen.make_node(5);
        if let Some(p) = scen.revoked_peer {
            apply_block_and_compact(&mut late_ferry_replica, p);
        }
        let mut salt16 = [0u8; 16];
        rng.fill(&mut salt16);
        let exported_ops: Vec<SignedOpsTxV1> = island1.committed.op_log.values().cloned().collect();
        let bundle =
            seal_ferry_bundle_with_salt(&exported_ops, &FUZZ_FERRY_SECRET, salt16).unwrap();
        let imported_ops = open_ferry_bundle(&bundle, &FUZZ_FERRY_SECRET).unwrap();
        ingest_and_compact(&mut late_ferry_replica, carrier, imported_ops);

        // Snapshot seal/open round-trip on `island0` must also preserve identical view & digests!
        let snap = seal_committed_snapshot(
            &island0.committed,
            &island0.blocked_latch,
            &FUZZ_SNAPSHOT_SECRET,
        )
        .unwrap();
        let restored = open_snapshot(&snap, &FUZZ_SNAPSHOT_SECRET, island0.config.clone()).unwrap();

        let replicas = [
            ("island0", &island0),
            ("island1", &island1),
            ("island2", &island2),
            ("late_digest_replica", &late_digest_replica),
            ("late_ferry_replica", &late_ferry_replica),
            ("snapshot_restored", &restored),
        ];

        let ref_view = project_view(&island0);

        // P3 Safety Priority assertions under equivocation:
        if scen.expect_ana_help {
            let ana_row = ref_view
                .roll_call_view
                .get(&SubjectKey::Member(scen.peers[0]))
                .expect("ana check-in must exist");
            assert_eq!(
                ana_row.status,
                WelfareStatus::Help,
                "seed {seed}: Help must beat Safe/Away under equal-(inc,seq) equivocation"
            );
            // Whole-atom integrity: `Help` tx never carried `Custom(0xFE)` or `"zzz-all-good-*"`!
            assert_ne!(
                ana_row.q_code,
                QCode::Custom(0xFE),
                "seed {seed}: Franken-record field tearing detected on MemberCheckIn q_code"
            );
            assert!(
                !ana_row.note.starts_with("zzz-all-good"),
                "seed {seed}: Franken-record field tearing detected on MemberCheckIn note"
            );
        }
        if scen.expect_hub1_slot0_help {
            let guest_row = ref_view
                .roll_call_view
                .get(&SubjectKey::Guest {
                    hub: scen.peers[4],
                    slot: 0,
                })
                .expect("hub1 guest slot 0 must exist");
            assert_eq!(
                guest_row.status,
                WelfareStatus::Help,
                "seed {seed}: GuestCheckIn Help must beat Safe under equivocation"
            );
            assert!(
                guest_row.handle.starts_with("Ada-"),
                "seed {seed}: Franken-record field tearing detected on GuestCheckIn handle ({})",
                guest_row.handle
            );
            assert_eq!(guest_row.note, "insulin");
        }
        if scen.expect_ana_slot0_need {
            let post = ref_view
                .board_view
                .get(&BoardKey {
                    author: scen.peers[0],
                    slot: 0,
                })
                .expect("ana post slot 0 must exist");
            assert_eq!(
                post.post_kind,
                PostKind::Need,
                "seed {seed}: OpenPost/V2 Need must beat Offer under equal-(slot_inc,slot_seq) equivocation"
            );
            assert!(
                !post.body.starts_with("zzz-extra-tarps"),
                "seed {seed}: Franken-record field tearing detected on OpenPost body ({})",
                post.body
            );
            assert!(
                !post.place.starts_with("ZZZ"),
                "seed {seed}: Franken-record field tearing detected on OpenPostV2 place ({})",
                post.place
            );
            // Monotonic `MarkAnswered` (`carol`) and `AssignPost` (`bo` high-lamport `Matched`) MUST survive!
            assert!(
                matches!(&post.lifecycle, PostLifecycleView::Answered(s) if s.contains(&scen.peers[2])),
                "seed {seed}: whole-atom OpenPost join must preserve responder set, got {:?}",
                post.lifecycle
            );
            assert_eq!(
                post.task_state,
                TaskState::Matched,
                "seed {seed}: high-lamport AssignPost (7, Matched) must beat low-lamport (2, Done)"
            );
            assert!(post.assigned_unit.starts_with("Eng-"));
        }
        assert_eq!(
            ref_view.bulletin.as_ref().map(|b| b.lamport),
            Some(scen.expect_bo_high_lamport),
            "seed {seed}: high-lamport SetBulletin must win equal-(inc,seq) equivocation & survive compaction"
        );
        let team_row = ref_view
            .teams_view
            .get(&TeamKey {
                hub: scen.peers[5],
                slot: 0,
            })
            .expect("hub2 team slot 0 must exist");
        assert_eq!(team_row.status, WelfareStatus::Help);
        assert!(
            team_row.callsign.starts_with("SAR-"),
            "seed {seed}: Franken-record field tearing detected on TeamCheckIn callsign ({})",
            team_row.callsign
        );

        // P1 & P7: Every island and late-joining replica must match `ref_view` AND `SyncDigestV1`!
        for salt in [0u32, 0x1234_5678, 0xDEAD_BEEF, seed as u32 ^ 0xCAFE_BABE] {
            let ref_digest = compute_sync_digest(&island0, salt);
            for (label, rep) in &replicas[1..] {
                let rep_view = project_view(rep);
                assert_eq!(
                    rep_view, ref_view,
                    "seed {seed}: P1 view divergence between island0 and {label} after equivocation + compact_op_log"
                );
                let rep_digest = compute_sync_digest(rep, salt);
                assert_eq!(
                    rep_digest.bucket_digests, ref_digest.bucket_digests,
                    "seed {seed} (salt {salt:#x}): P7 SyncDigestV1 bucket mismatch between island0 and {label}"
                );
                assert!(
                    compute_repair_ops(&island0, &rep_digest).is_empty(),
                    "seed {seed}: non-empty repair ops from island0 -> {label} at quiescence"
                );
                assert!(
                    compute_repair_ops(rep, &ref_digest).is_empty(),
                    "seed {seed}: non-empty repair ops from {label} -> island0 at quiescence"
                );
            }
        }
    }

    assert!(
        non_vacuous_high_hash_losers >= 150,
        "non-vacuity check: expected >=150 seeds where losing Safe op_hash > winning Help op_hash, got {non_vacuous_high_hash_losers}"
    );
}

// =============================================================================
// 2. F-10: 30,000+ Adversarial Byte Fuzzer Across Wire Tags `0x20`..=`0x29`,
//    `OpsHalfReassembler` Spoofed/Poisoned `half_0` Floods, & `u32::MAX` Bounds
// =============================================================================

fn build_seed_wire_corpus(rng: &mut ChaCha8Rng, mac_key: &[u8; 32]) -> Vec<Vec<u8>> {
    let kp_a = MaskKeypair::from_seed(rng.r#gen());
    let kp_b = MaskKeypair::from_seed(rng.r#gen());
    let pk_a = PeerId::from(kp_a.public_key());
    let pk_b = PeerId::from(kp_b.public_key());
    let flock_tag = FlockTag::derive(&FUZZ_CHANNEL_ID);

    let mut corpus = Vec::new();

    // 0x20 SyncDigestV1
    let digest = SyncDigestV1 {
        flock_tag,
        salt_nonce: 0x4242_1337,
        sender_inc: 2,
        sender_seq_lo24: 99,
        bucket_digests: [1, 2, 3, 4, 5, 6, 7, 8],
    };
    corpus.push(digest.encode().to_vec());

    // 0x21 SignedOpsTxV1 samples spanning all wire atom tags 0x01..=0x0B
    let atom_samples = vec![
        vec![OpsAtomWire::MemberCheckIn {
            status: WelfareStatus::Help,
            q_code: QCode::Med,
            note: "pine ridge check".into(),
        }],
        vec![OpsAtomWire::GuestCheckIn {
            slot: 7,
            status: WelfareStatus::Safe,
            handle: "Lin".into(),
            note: "bay 3".into(),
        }],
        vec![OpsAtomWire::OpenPost {
            post_kind: PostKind::Need,
            slot: 1,
            slot_inc: 1,
            slot_seq: 1,
            q_code: QCode::Pwr,
            body: "need lantern battery".into(),
        }],
        vec![
            OpsAtomWire::MarkAnswered {
                target_author_prefix: pk_b.prefix8(),
                slot: 1,
                slot_inc: 1,
                slot_seq: 1,
            },
            OpsAtomWire::ClosePost {
                target_author_prefix: pk_a.prefix8(),
                slot: 1,
                slot_inc: 1,
                slot_seq: 1,
            },
        ],
        vec![OpsAtomWire::PinBlob {
            blob_hash: BlobHash::from_label("map"),
            size: 16_384,
            kind: 1,
            filename: "pine-ridge.pmtiles".into(),
        }],
        vec![OpsAtomWire::ClearQuarantine {
            action: ClearQuarantineAction::Keep,
            hub_prefix: pk_b.prefix8(),
            slot: 0,
        }],
        vec![OpsAtomWire::SetBulletin {
            lamport: 5,
            body: "Shelter open at Pine Ridge Gym".into(),
        }],
        vec![OpsAtomWire::OpenPostV2 {
            post_kind: PostKind::Need,
            slot: 2,
            slot_inc: 1,
            slot_seq: 2,
            q_code: QCode::Med,
            urgency: Urgency::Emergency,
            confirmed: true,
            geo: GeoPoint::new(49_51234, -117_29456),
            place: "Pine Ridge Hall #02!".into(),
            body: "Max-size post payload exercising 2-half 0x22 split across 172B!!".into(),
            contact: "Lead 02, gym door!".into(),
        }],
        vec![OpsAtomWire::AssignPost {
            target_author_prefix: pk_a.prefix8(),
            slot: 2,
            slot_inc: 1,
            slot_seq: 2,
            lamport: 3,
            state: TaskState::Assigned,
            confirmed: true,
            unit: "SAR-2".into(),
        }],
        vec![OpsAtomWire::TeamCheckIn {
            slot: 0,
            status: WelfareStatus::Safe,
            active_in_field: true,
            headcount: 4,
            interval_mins: 30,
            geo: GeoPoint::new(49_50000, -117_30000),
            callsign: "Ridge-1".into(),
            sector: "North Creek".into(),
        }],
    ];

    for (idx, atoms) in atom_samples.into_iter().enumerate() {
        let tx = SignedOpsTxV1::sign(
            &kp_a,
            &FUZZ_CHANNEL_ID,
            1,
            (idx as u64) + 1,
            BASE_EPOCH_DAY,
            atoms,
        )
        .unwrap();
        let raw = tx.encode().unwrap();
        corpus.push(raw);
        for h in encode_tx_for_mtu(&tx, 140).unwrap() {
            corpus.push(h);
        }
        for pq_h in encode_tx_for_mtu_pq(&tx, 172, Some(mac_key)).unwrap() {
            corpus.push(pq_h);
        }
    }

    // 0x23 HubBeaconV1
    let beacon =
        HubBeaconV1::sign(&kp_a, flock_tag, true, "Pine Ridge".into(), 0x1122_3344).unwrap();
    corpus.push(beacon.encode().unwrap());

    // 0x24 HubLinkGrantV1
    let grant =
        HubLinkGrantV1::seal(&kp_a, pk_b, FUZZ_CHANNEL_ID, FUZZ_FERRY_SECRET, [7u8; 8]).unwrap();
    corpus.push(grant.encode().to_vec());

    // 0x25 PqBurnRevocationV1
    let burn = PqBurnRevocationV1::new(&FUZZ_CHANNEL_ID, pk_b, [0xAA; 32]);
    corpus.push(burn.encode().to_vec());

    // 0x26-wrapped variants + synthetic 0x27 / 0x28 / 0x29 candidate frames (bare & 0x26-wrapped)
    let base_snap = corpus.clone();
    for f in base_snap {
        if f.first() != Some(&OPS_TAG_PQ_AUTH_V1) {
            corpus.push(seal_pq_auth_frame(mac_key, &f).unwrap());
        }
    }
    for ext_tag in [0x27u8, 0x28, 0x29] {
        for len in [1usize, 10, 25, 110, 138, 142, 172] {
            let mut buf = vec![0u8; len];
            rng.fill(&mut buf[..]);
            buf[0] = ext_tag;
            if buf.len() >= 5 {
                buf[1..5].copy_from_slice(flock_tag.as_bytes());
            }
            let wrapped = seal_pq_auth_frame(mac_key, &buf).unwrap();
            corpus.push(buf);
            corpus.push(wrapped);
        }
    }

    corpus
}

fn mutate_wire_frame(corpus: &[Vec<u8>], rng: &mut ChaCha8Rng, mac_key: &[u8; 32]) -> Vec<u8> {
    let strategy = rng.gen_range(0..10);
    match strategy {
        0 => {
            // Pure random bytes with focus on tags 0x20..=0x29 (and occasional arbitrary tags)
            let len = rng.gen_range(0..=300);
            let mut out = vec![0u8; len];
            rng.fill(&mut out[..]);
            if !out.is_empty() && rng.gen_bool(0.85) {
                out[0] = rng.gen_range(0x20..=0x29);
            }
            out
        }
        1 => {
            // Truncation at every possible prefix boundary
            let base = &corpus[rng.gen_range(0..corpus.len())];
            let cut = rng.gen_range(0..=base.len());
            base[..cut].to_vec()
        }
        2 => {
            // Bit flips (1..=6 random bits)
            let mut out = corpus[rng.gen_range(0..corpus.len())].clone();
            if !out.is_empty() {
                for _ in 0..rng.gen_range(1..=6) {
                    let idx = rng.gen_range(0..out.len());
                    out[idx] ^= 1u8 << rng.gen_range(0..8);
                }
            }
            out
        }
        3 => {
            // Boundary integer injection (0, 1, 0x7F, 0x80, 0xFF, u16::MAX, u32::MAX, i32::MIN)
            let mut out = corpus[rng.gen_range(0..corpus.len())].clone();
            if out.len() >= 8 {
                let pos = rng.gen_range(1..out.len() - 4);
                let pat: [u8; 4] = match rng.gen_range(0..5) {
                    0 => [0, 0, 0, 0],
                    1 => [0xFF, 0xFF, 0xFF, 0xFF],
                    2 => [0xFF, 0xFF, 0xFF, 0x7F],
                    3 => [0x00, 0x00, 0x00, 0x80],
                    _ => [0x01, 0x86, 0x9F, 0x01], // out-of-range lat/lon e5
                };
                out[pos..pos + 4].copy_from_slice(&pat);
            }
            // Re-seal in 0x26 half the time so inner parser is reached past constant-time MAC check!
            if !out.is_empty() && out[0] != OPS_TAG_PQ_AUTH_V1 && rng.gen_bool(0.5) {
                seal_pq_auth_frame(mac_key, &out).unwrap_or(out)
            } else {
                out
            }
        }
        4 => {
            // Trailing garbage / oversize extension
            let mut out = corpus[rng.gen_range(0..corpus.len())].clone();
            let extra = rng.gen_range(1..=80);
            for _ in 0..extra {
                out.push(rng.r#gen());
            }
            out
        }
        5 => {
            // Nested 0x26-inside-0x26 attack (must ALWAYS be rejected!)
            let base = &corpus[rng.gen_range(0..corpus.len())];
            let mut fake_nested = Vec::with_capacity(base.len() + 34);
            fake_nested.push(OPS_TAG_PQ_AUTH_V1);
            fake_nested.extend_from_slice(base);
            fake_nested.extend_from_slice(&[0xAB; 16]);
            // Manually compute outer 0x26 tag over inner 0x26 payload
            let tag = lantern_crypto::compute_pq_channel_tag16(mac_key, &fake_nested);
            let mut outer = Vec::with_capacity(1 + fake_nested.len() + 16);
            outer.push(OPS_TAG_PQ_AUTH_V1);
            outer.extend_from_slice(&fake_nested);
            outer.extend_from_slice(&tag);
            outer
        }
        6 => {
            // Splice two corpus frames together + optional valid 0x26 MAC
            let a = &corpus[rng.gen_range(0..corpus.len())];
            let b = &corpus[rng.gen_range(0..corpus.len())];
            let ca = rng.gen_range(0..=a.len());
            let cb = rng.gen_range(0..=b.len());
            let mut out = Vec::with_capacity(ca + cb);
            out.extend_from_slice(&a[..ca]);
            out.extend_from_slice(&b[..cb]);
            if !out.is_empty() && out[0] != OPS_TAG_PQ_AUTH_V1 && rng.gen_bool(0.5) {
                seal_pq_auth_frame(mac_key, &out).unwrap_or(out)
            } else {
                out
            }
        }
        7 => {
            // Crafted 0x21 SignedOpsTxV1 with mutated atom_count / atom tags / invalid UTF-8
            let mut out = vec![0u8; rng.gen_range(115..=245)];
            rng.fill(&mut out[..]);
            out[0] = OPS_TAG_SIGNED_TX_V1;
            // non-zero inc & seq so parser reaches atom decoder
            let inc: u32 = if rng.gen_bool(0.15) {
                u32::MAX
            } else {
                rng.gen_range(1..=10)
            };
            out[33..37].copy_from_slice(&inc.to_le_bytes());
            out[37..45].copy_from_slice(&1u64.to_le_bytes());
            out[49] = rng.gen_range(0..=6);
            if out.len() > 50 && rng.gen_bool(0.7) {
                out[50] = rng.gen_range(0x00..=0x10);
            }
            if rng.gen_bool(0.5) {
                seal_pq_auth_frame(mac_key, &out).unwrap_or(out)
            } else {
                out
            }
        }
        8 => {
            // Crafted 0x22 OpsTxHalfV1 with adversarial half_idx / total_len / header fields
            let total_len: u16 = rng.gen_range(110..=250);
            let half_idx: u8 = rng.gen_range(0..=2);
            let expected_data =
                OpsTxHalfV1::expected_half_len(usize::from(total_len), half_idx.min(1));
            let actual_data = if rng.gen_bool(0.75) {
                expected_data
            } else {
                rng.gen_range(0..=140)
            };
            let mut out = vec![0u8; RAW_HALF_HEADER_LEN + actual_data];
            rng.fill(&mut out[..]);
            out[0] = OPS_TAG_RAW_HALF_V1;
            out[1] = half_idx;
            out[8..10].copy_from_slice(&total_len.to_le_bytes());
            if half_idx == 0 && actual_data >= SIGNED_TX_HEADER_LEN && rng.gen_bool(0.7) {
                out[RAW_HALF_HEADER_LEN] = OPS_TAG_SIGNED_TX_V1;
                out[RAW_HALF_HEADER_LEN + 33..RAW_HALF_HEADER_LEN + 37]
                    .copy_from_slice(&1u32.to_le_bytes());
                out[RAW_HALF_HEADER_LEN + 37..RAW_HALF_HEADER_LEN + 45]
                    .copy_from_slice(&1u64.to_le_bytes());
                out[RAW_HALF_HEADER_LEN + 49] = rng.gen_range(1..=4);
            }
            if rng.gen_bool(0.5) {
                seal_pq_auth_frame(mac_key, &out).unwrap_or(out)
            } else {
                out
            }
        }
        _ => {
            // Wrong MAC key on 0x26 frame
            let wrong_key = [0xEEu8; 32];
            let base = &corpus[rng.gen_range(0..corpus.len())];
            if !base.is_empty() && base[0] != OPS_TAG_PQ_AUTH_V1 {
                seal_pq_auth_frame(&wrong_key, base).unwrap()
            } else {
                base.clone()
            }
        }
    }
}

#[test]
fn fuzz_f10_30k_adversarial_wire_frames_and_reassembler_hardening() {
    const ITERATIONS: usize = 30_000;
    let mut rng = ChaCha8Rng::seed_from_u64(0xF103_0000_BEEF);
    let mac_key = derive_pq_channel_mac_key(&FUZZ_CHANNEL_ID, &FUZZ_FERRY_SECRET);
    let corpus = build_seed_wire_corpus(&mut rng, &mac_key);

    let auth_kp = MaskKeypair::from_seed([0x33; 32]);
    let auth_peer = PeerId::from(auth_kp.public_key());
    let mut members = BTreeSet::new();
    members.insert(auth_peer);
    let cfg = OpsConfig::production(
        auth_peer,
        FUZZ_CHANNEL_ID,
        members.clone(),
        members.clone(),
        members,
    );
    let base_state = OpsState::new(cfg.clone(), BASE_EPOCH_DAY);
    let valid_ferry = {
        let tx = base_state
            .build_local_tx(
                &auth_kp,
                BASE_EPOCH_DAY,
                &[OpsAtom::MemberCheckIn {
                    status: WelfareStatus::Safe,
                    q_code: QCode::NONE,
                    note: "seed".into(),
                }],
            )
            .unwrap();
        let mut burns = BTreeMap::new();
        burns.insert(auth_peer, [0x55; 32]);
        seal_ferry_bundle_with_burns_and_salt(&[tx], &burns, &FUZZ_FERRY_SECRET, [0x11; 16])
            .unwrap()
    };
    let valid_snap = seal_committed_snapshot(
        &base_state.committed,
        &base_state.blocked_latch,
        &FUZZ_SNAPSHOT_SECRET,
    )
    .unwrap();

    let mut reassembler = OpsHalfReassembler::new(32);
    let mut decoded_ok = 0usize;
    let mut pq_auth_ok = 0usize;
    let mut u32_max_inc_accepted = 0usize;

    for i in 0..ITERATIONS {
        let frame_bytes = mutate_wire_frame(&corpus, &mut rng, &mac_key);

        // 1. StrictPqMac with `None` key MUST reject every `0x26` and every non-discovery frame!
        let res_no_key =
            decode_wire_frame_with_auth(&frame_bytes, ChannelAuthMode::StrictPqMac, None);
        if let Ok((ref f, pq)) = res_no_key {
            assert!(!pq, "cannot return pq_authenticated=true when mac_key=None");
            assert!(
                matches!(
                    f,
                    OpsWireFrame::HubBeacon(_) | OpsWireFrame::HubLinkGrant(_)
                ),
                "StrictPqMac without key accepted non-discovery frame: {f:?}"
            );
        }

        // 2. StrictPqMac with valid `mac_key`:
        let res_strict =
            decode_wire_frame_with_auth(&frame_bytes, ChannelAuthMode::StrictPqMac, Some(&mac_key));
        if let Ok((ref f, pq)) = res_strict {
            if pq {
                pq_auth_ok += 1;
                assert_eq!(frame_bytes.first().copied(), Some(OPS_TAG_PQ_AUTH_V1));
                // Nested 0x26 must NEVER slip through!
                assert_ne!(frame_bytes.get(1).copied(), Some(OPS_TAG_PQ_AUTH_V1));
            } else {
                assert!(
                    matches!(
                        f,
                        OpsWireFrame::HubBeacon(_) | OpsWireFrame::HubLinkGrant(_)
                    ),
                    "StrictPqMac accepted bare non-discovery frame: {f:?}"
                );
            }
        }

        // 3. HybridOptional decode + reassembler + canonical round-trip check:
        if let Ok((frame, _pq)) = decode_wire_frame_with_auth(
            &frame_bytes,
            ChannelAuthMode::HybridOptional,
            Some(&mac_key),
        ) {
            decoded_ok += 1;
            let reencoded = frame
                .encode()
                .expect("any decoded OpsWireFrame must canonically re-encode");
            let reparsed =
                OpsWireFrame::decode(&reencoded).expect("canonically encoded frame must decode");
            assert_eq!(reparsed, frame);

            match frame {
                OpsWireFrame::SignedTx(tx) => {
                    assert!(tx.inc >= 1, "wire SignedOpsTxV1 decoded zero inc");
                    if tx.inc == u32::MAX {
                        u32_max_inc_accepted += 1;
                    }
                    assert!(tx.seq >= 1);
                    assert!((1..=MAX_TX_ATOMS).contains(&tx.atoms.len()));
                    // Engine must never panic on arbitrary decoded wire transactions
                    let _ = step(
                        &base_state,
                        OpsEvent::ReceiveOpsBatch {
                            carrier: auth_peer,
                            carrier_sig_valid: true,
                            ops: vec![tx],
                        },
                    );
                }
                OpsWireFrame::TxHalf(half) => {
                    let _ = reassembler
                        .push_half_authorized(half.clone(), |p| *p == auth_peer || p.0[0] & 1 == 0);
                    assert!(reassembler.pending_len() <= 32);
                }
                OpsWireFrame::HubBeacon(b) => {
                    let _ = b.verify();
                }
                OpsWireFrame::HubLinkGrant(g) => {
                    let _ = g.open(auth_peer, &auth_kp);
                }
                OpsWireFrame::SyncDigest(d) => {
                    let _ = step(
                        &base_state,
                        OpsEvent::ReceiveSyncDigest {
                            peer: auth_peer,
                            digest: d,
                        },
                    );
                }
                OpsWireFrame::PqBurn(b) => {
                    let _ = step(
                        &base_state,
                        OpsEvent::ReceivePqBurn {
                            target: b.target,
                            preimage: b.preimage,
                        },
                    );
                }
                OpsWireFrame::SyncSubDigest(sd) => {
                    let _ = lantern_ops::compute_sub_bucket_repair_ops(&base_state, &sd);
                    let _ = lantern_ops::compute_sub_bucket_repair_pq_burns(&base_state, &sd);
                }
                OpsWireFrame::RosterVouch(v) => {
                    let _ = v.verify_against_coordinators(
                        &base_state.config.channel_id,
                        &base_state.config.coordinators,
                        &base_state.blocked_latch,
                    );
                }
            }
        }

        // 4. Periodically fuzz `.bfferry` and WAL snapshot decoders with mutated bytes too
        if i % 10 == 0 {
            let mut mutated_ferry = if rng.gen_bool(0.5) {
                valid_ferry.clone()
            } else {
                frame_bytes.clone()
            };
            if !mutated_ferry.is_empty() {
                let idx = rng.gen_range(0..mutated_ferry.len());
                mutated_ferry[idx] ^= 0x5A;
            }
            let _ = open_ferry_bundle_with_burns(&mutated_ferry, &FUZZ_FERRY_SECRET);

            let mut mutated_snap = if rng.gen_bool(0.5) {
                valid_snap.clone()
            } else {
                frame_bytes
            };
            if !mutated_snap.is_empty() {
                let idx = rng.gen_range(0..mutated_snap.len());
                mutated_snap[idx] ^= 0xA5;
            }
            let _ = open_snapshot(&mutated_snap, &FUZZ_SNAPSHOT_SECRET, cfg.clone());
        }
    }

    assert!(
        decoded_ok > 500 && pq_auth_ok > 200,
        "fuzzer corpus must exercise both valid inner parsers ({decoded_ok}) and 0x26 MAC paths ({pq_auth_ok})"
    );
    assert_eq!(
        u32_max_inc_accepted, 0,
        "F-10 regression: wire SignedOpsTxV1 decoded forbidden inc == u32::MAX ({u32_max_inc_accepted} times across {ITERATIONS} frames)"
    );
}

#[test]
fn fuzz_f10_spoofed_half0_flood_and_poisoned_slot_eviction() {
    let mut rng = ChaCha8Rng::seed_from_u64(0x0F10_DEAD_4A1F);
    let coords: Vec<MaskKeypair> = (0..4)
        .map(|_| MaskKeypair::from_seed(rng.r#gen()))
        .collect();
    let coord_ids: BTreeSet<PeerId> = coords
        .iter()
        .map(|kp| PeerId::from(kp.public_key()))
        .collect();

    let mut reassembler = OpsHalfReassembler::default();

    // 1. Stage 4 legitimate pending `half_0` frames for Coordinator 0 (`MAX_HALF_SLOTS_PER_SIGNER = 4`)
    //    and 2 for Coordinator 1.
    let mut c0_second_halves = Vec::new();
    let mut c1_second_halves = Vec::new();

    for slot in 0..4u8 {
        let tx = SignedOpsTxV1::sign(
            &coords[0],
            &FUZZ_CHANNEL_ID,
            1,
            u64::from(slot) + 1,
            BASE_EPOCH_DAY,
            vec![OpsAtomWire::OpenPostV2 {
                post_kind: PostKind::Need,
                slot,
                slot_inc: 1,
                slot_seq: 1,
                q_code: QCode::Med,
                urgency: Urgency::Emergency,
                confirmed: true,
                geo: GeoPoint::new(49_51234, -117_29456),
                place: format!("Pine Ridge Gym #{slot:02}!!"),
                body: format!(
                    "Coord0 emergency post #{slot}: need oxygen concentrator & backup battery!"
                )
                .chars()
                .take(64)
                .collect(),
                contact: format!("Nurse {slot}, Desk #01!"),
            }],
        )
        .unwrap();
        let chunks = encode_tx_for_mtu(&tx, 172).unwrap();
        assert_eq!(chunks.len(), 2);
        let h0 = OpsTxHalfV1::decode(&chunks[0]).unwrap();
        let h1 = OpsTxHalfV1::decode(&chunks[1]).unwrap();
        assert_eq!(
            reassembler
                .push_half_authorized(h0, |p| coord_ids.contains(p))
                .unwrap(),
            None
        );
        c0_second_halves.push((tx, h1));
    }

    for slot in 0..2u8 {
        let tx = SignedOpsTxV1::sign(
            &coords[1],
            &FUZZ_CHANNEL_ID,
            1,
            u64::from(slot) + 1,
            BASE_EPOCH_DAY,
            vec![OpsAtomWire::OpenPostV2 {
                post_kind: PostKind::Need,
                slot,
                slot_inc: 1,
                slot_seq: 1,
                q_code: QCode::H2o,
                urgency: Urgency::Urgent,
                confirmed: true,
                geo: GeoPoint::new(49_52000, -117_28000),
                place: format!("Oak School Annex {slot:02}!"),
                body: format!(
                    "Coord1 water distribution post #{slot}: need 50gal potable bladders now!"
                )
                .chars()
                .take(64)
                .collect(),
                contact: format!("Lead {slot}, South Bay!"),
            }],
        )
        .unwrap();
        let chunks = encode_tx_for_mtu(&tx, 172).unwrap();
        let h0 = OpsTxHalfV1::decode(&chunks[0]).unwrap();
        let h1 = OpsTxHalfV1::decode(&chunks[1]).unwrap();
        assert_eq!(
            reassembler
                .push_half_authorized(h0, |p| coord_ids.contains(p))
                .unwrap(),
            None
        );
        c1_second_halves.push((tx, h1));
    }

    // 2. Flood 2,000 unauthorized stranger `half_0` frames, 2,000 orphan `half_1` frames,
    //    AND wrong-`total_len` / bad-hash `half_1` saboteurs targeting Coord 0 & Coord 1's exact `op_tag6`!
    for k in 0..2_000u32 {
        let mut stranger_raw = vec![0u8; 200];
        rng.fill(&mut stranger_raw[..]);
        stranger_raw[0] = OPS_TAG_SIGNED_TX_V1;
        stranger_raw[33..37].copy_from_slice(&1u32.to_le_bytes());
        stranger_raw[37..45].copy_from_slice(&(u64::from(k) + 1).to_le_bytes());
        stranger_raw[49] = 1;
        let mut tag6 = [0u8; 6];
        tag6.copy_from_slice(&OpHash::compute(&stranger_raw).0[..6]);
        let h0 = OpsTxHalfV1 {
            half_idx: 0,
            op_tag6: tag6,
            total_len: 200,
            data: stranger_raw[..100].to_vec(),
        };
        assert!(
            reassembler
                .push_half_authorized(h0, |p| coord_ids.contains(p))
                .is_err()
        );

        let orphan_h1 = OpsTxHalfV1 {
            half_idx: 1,
            op_tag6: (k as u64).to_le_bytes()[..6].try_into().unwrap(),
            total_len: 200,
            data: stranger_raw[100..].to_vec(),
        };
        let _ = reassembler.push_half_authorized(orphan_h1, |p| coord_ids.contains(p));
    }

    for (_, real_h1) in c0_second_halves.iter().chain(c1_second_halves.iter()) {
        // Forged `half_1` with wrong `total_len` AND forged `half_1` with corrupted byte (`HalfHashMismatch`)
        let wrong_len_h1 = OpsTxHalfV1 {
            half_idx: 1,
            op_tag6: real_h1.op_tag6,
            total_len: 180,
            data: vec![0xAA; 90],
        };
        assert!(
            reassembler
                .push_half_authorized(wrong_len_h1, |p| coord_ids.contains(p))
                .is_err()
        );
        let mut bad_data = real_h1.data.clone();
        bad_data[0] ^= 0xFF;
        let bad_hash_h1 = OpsTxHalfV1 {
            half_idx: 1,
            op_tag6: real_h1.op_tag6,
            total_len: real_h1.total_len,
            data: bad_data,
        };
        assert!(
            reassembler
                .push_half_authorized(bad_hash_h1, |p| coord_ids.contains(p))
                .is_err()
        );
    }

    // All 4 Coord 0 + 2 Coord 1 legitimate txs MUST still reassemble intact!
    for (expected_tx, h1) in c0_second_halves.into_iter().chain(c1_second_halves) {
        let got = reassembler
            .push_half_authorized(h1, |p| coord_ids.contains(p))
            .expect("legitimate half_1 must succeed after flood")
            .expect("legitimate tx must complete reassembly");
        assert_eq!(got, expected_tx);
    }

    // 3. F-10 Poisoned `half_0` permanent-pin audit:
    //    Feed 1,000 malformed `(h0, h1)` pairs naming authorized `coords[2]` where `OpHash(h0 || h1)[..6] == op_tag6`!
    //    Covers:
    //      - Mode 0: invalid atom tag `0xFF` at byte 50 (inside `half_0`)
    //      - Mode 1: valid complete atom 1 inside `half_0`, followed by invalid UTF-8 complete atom 2 inside `half_0`
    //      - Mode 2: `OpenPost` body straddling `mid` with invalid UTF-8 / trailing garbage so `SignedOpsTxV1::decode` fails on reassembly
    let mut clean_reasm = OpsHalfReassembler::default();
    let victim_pk = PeerId::from(coords[2].public_key());

    for case_idx in 0..1_000u32 {
        let total_len: usize = 200;
        let mid = total_len.div_ceil(2);
        let mut raw = vec![0u8; total_len];
        rng.fill(&mut raw[..]);
        raw[0] = OPS_TAG_SIGNED_TX_V1;
        raw[1..33].copy_from_slice(victim_pk.as_bytes());
        let inc: u32 = if case_idx % 10 == 9 { u32::MAX } else { 1 };
        raw[33..37].copy_from_slice(&inc.to_le_bytes());
        raw[37..45].copy_from_slice(&(u64::from(case_idx) + 1).to_le_bytes());
        raw[45..49].copy_from_slice(&BASE_EPOCH_DAY.to_le_bytes());

        match case_idx % 3 {
            0 => {
                // Invalid atom tag `0xFF` immediately at byte 50
                raw[49] = 1;
                raw[50] = 0xFF;
            }
            1 => {
                // Atom 1 valid complete `MemberCheckIn` (6B: 50..56), Atom 2 invalid UTF-8 complete inside `half_0` (56..64)
                raw[49] = 2;
                raw[50..56].copy_from_slice(&[ATOM_TAG_MEMBER_CHECKIN, 1, 0, 2, b'o', b'k']);
                raw[56..64].copy_from_slice(&[
                    ATOM_TAG_MEMBER_CHECKIN,
                    1,
                    0,
                    4,
                    0xFF,
                    0xFE,
                    0xFD,
                    0xFC,
                ]);
            }
            _ => {
                // Atom 1 `OpenPost` straddling `mid` (`50..115`) with invalid UTF-8 at `mid - 2`, plus trailing bytes before sig (`115..136`)
                raw[49] = 1;
                raw[50] = 0x03; // ATOM_TAG_OPEN_POST
                raw[51] = 0; // Need, slot 0
                raw[52..56].copy_from_slice(&1u32.to_le_bytes());
                raw[56..60].copy_from_slice(&1u32.to_le_bytes());
                raw[60] = 0;
                raw[61] = 52; // body len 52 -> ends at 114, leaving trailing bytes before sig_offset=136 AND invalid UTF-8!
                for b in &mut raw[62..114] {
                    *b = b'a';
                }
                raw[mid - 2] = 0xFF;
                raw[mid - 1] = 0xFE;
            }
        }

        let op_hash = OpHash::compute(&raw);
        let mut op_tag6 = [0u8; 6];
        op_tag6.copy_from_slice(&op_hash.0[..6]);

        let h0 = OpsTxHalfV1 {
            half_idx: 0,
            op_tag6,
            total_len: total_len as u16,
            data: raw[..mid].to_vec(),
        };
        let h1 = OpsTxHalfV1 {
            half_idx: 1,
            op_tag6,
            total_len: total_len as u16,
            data: raw[mid..].to_vec(),
        };

        let r0 = clean_reasm.push_half_authorized(h0, |p| coord_ids.contains(p));
        if r0.is_ok() {
            let r1 = clean_reasm.push_half_authorized(h1, |p| coord_ids.contains(p));
            assert!(
                r1.is_err(),
                "case {case_idx}: malformed SignedOpsTxV1 must never decode Ok"
            );
        }
        assert_eq!(
            clean_reasm.pending_len(),
            0,
            "case {case_idx} (mode {}): poisoned half_0 remained permanently pinned in OpsHalfReassembler!",
            case_idx % 3
        );
    }
}

#[test]
fn fuzz_f10_u32_max_slot_seq_not_born_closed_and_inc_u32_max_rejected() {
    let kp = MaskKeypair::from_seed([0x7A; 32]);
    let author = PeerId::from(kp.public_key());
    let peers: BTreeSet<PeerId> = [author].into_iter().collect();

    let mut cfg = OpsConfig::production(
        author,
        FUZZ_CHANNEL_ID,
        peers.clone(),
        peers.clone(),
        BTreeSet::new(),
    );
    cfg.max_post_slots = 2;
    let mut state = OpsState::new(cfg, BASE_EPOCH_DAY);

    // -------------------------------------------------------------------------
    // Part A: `slot_seq == u32::MAX` on a Closed slot while `local_inc == 1`
    //         MUST roll `next_inc` to `2` (`next_seq = 1`) and NEVER produce a born-Closed post!
    // -------------------------------------------------------------------------
    for slot in 0..2u8 {
        state.committed.board.insert(
            BoardKey { author, slot },
            PostSlotRecord {
                slot_inc: 1,
                slot_seq: u32::MAX,
                has_open_body: true,
                post_kind: PostKind::Need,
                q_code: QCode::Pwr,
                body: "retired-at-u32-max".into(),
                epoch_day: BASE_EPOCH_DAY,
                responders: BTreeSet::new(),
                author_closed: true,
                coord_closers: BTreeSet::new(),
                urgency: Urgency::Standard,
                confirmed: false,
                place: String::new(),
                contact: String::new(),
                geo: None,
                assignments: BTreeMap::new(),
            },
        );
    }

    let (chosen_slot, next_inc, next_seq) = select_author_post_slot(
        &state.committed,
        &state.blocked_latch,
        author,
        state.config.max_post_slots,
    );
    assert!(
        (next_inc, next_seq) > (1, u32::MAX),
        "select_author_post_slot saturated at (1, u32::MAX) instead of advancing incarnation: got ({next_inc}, {next_seq})"
    );
    assert_eq!((next_inc, next_seq), (2, 1));

    let open_tx = state
        .build_local_tx(
            &kp,
            BASE_EPOCH_DAY,
            &[OpsAtom::OpenPost {
                slot: chosen_slot,
                slot_inc: next_inc,
                slot_seq: next_seq,
                post_kind: PostKind::Need,
                q_code: QCode::Med,
                body: "fresh post after u32::MAX rollover".into(),
            }],
        )
        .unwrap();
    let (s1, eff1) = step(&state, OpsEvent::LocalPublishTx { tx: open_tx });
    assert!(eff1.contains(&OpsEffect::PersistOpsDelta));
    let (s2, _) = step(&s1, OpsEvent::DiskCommitOk);
    let view = project_view(&s2);
    let post_view = view
        .board_view
        .get(&BoardKey {
            author,
            slot: chosen_slot,
        })
        .expect("fresh post must exist");
    assert_eq!(
        post_view.lifecycle,
        PostLifecycleView::Open,
        "F-10 regression: new post after slot_seq == u32::MAX was born Closed!"
    );
    assert_eq!(post_view.body, "fresh post after u32::MAX rollover");

    // -------------------------------------------------------------------------
    // Part B: Wire `SignedOpsTxV1` with `tx.inc == u32::MAX` MUST be rejected cleanly!
    // -------------------------------------------------------------------------
    let atom = OpsAtomWire::MemberCheckIn {
        status: WelfareStatus::Help,
        q_code: QCode::Med,
        note: "u32-max-inc".into(),
    };
    let mut unsigned = Vec::with_capacity(SIGNED_TX_HEADER_LEN + 16);
    unsigned.push(OPS_TAG_SIGNED_TX_V1);
    unsigned.extend_from_slice(author.as_bytes());
    unsigned.extend_from_slice(&u32::MAX.to_le_bytes()); // forbidden wire inc == u32::MAX!
    unsigned.extend_from_slice(&1u64.to_le_bytes());
    unsigned.extend_from_slice(&BASE_EPOCH_DAY.to_le_bytes());
    unsigned.push(1u8);
    atom.encode_into(&mut unsigned).unwrap();
    assert!(unsigned.len() + 64 <= SIGNED_TX_MAX_LEN);

    let mut sig_msg = Vec::with_capacity(16 + unsigned.len());
    sig_msg.extend_from_slice(&FUZZ_CHANNEL_ID);
    sig_msg.extend_from_slice(&unsigned);
    let author_sig = sign_domain_v2(&kp, DOMAIN_V2_OPS_TX_SIG, &sig_msg);

    let mut raw_u32_max = unsigned;
    raw_u32_max.extend_from_slice(&author_sig);

    assert!(
        SignedOpsTxV1::decode(&raw_u32_max).is_err(),
        "F-10 regression: SignedOpsTxV1::decode accepted wire tx with inc == u32::MAX"
    );
    assert!(
        decode_wire_frame_with_auth(&raw_u32_max, ChannelAuthMode::HybridOptional, None).is_err(),
        "F-10 regression: decode_wire_frame_with_auth accepted wire tx with inc == u32::MAX"
    );

    // Even if constructed directly as a Rust struct bypassing `decode`, engine `step` MUST reject it!
    let forged_struct_tx = SignedOpsTxV1 {
        signer: author,
        inc: u32::MAX,
        seq: 1,
        epoch_day: BASE_EPOCH_DAY,
        atoms: vec![atom],
        author_sig,
    };
    let (after_batch, batch_effs) = step(
        &s2,
        OpsEvent::ReceiveOpsBatch {
            carrier: author,
            carrier_sig_valid: true,
            ops: vec![forged_struct_tx],
        },
    );
    assert_eq!(
        after_batch, s2,
        "engine accepted tx with inc == u32::MAX and mutated local_inc/store"
    );
    assert!(batch_effs.is_empty());

    // Sanity check D14 helper still links cleanly
    let commit = derive_pq_burn_commit(author.as_bytes(), &[0x44; 32]);
    assert_ne!(commit, [0u8; 32]);
}

// =============================================================================
// 3. Lean Architecture & Pure Deterministic Core Invariant Audit (`AGENTS.md`)
// =============================================================================

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).unwrap_or_else(|e| panic!("failed to read {dir:?}: {e}"));
    let mut paths: Vec<PathBuf> = entries.map(|e| e.unwrap().path()).collect();
    paths.sort();
    for p in paths {
        if p.is_dir() {
            collect_rs_files(&p, out);
        } else if p.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(p);
        }
    }
}

/// Strip Rust line comments (`//`), nested block comments (`/* ... */`), raw strings (`r#"..."#`),
/// normal strings (`"..."`), and char literals, returning only active Rust source characters
/// (preserving newlines for accurate `file:line` diagnostics). Also strips `#[cfg(test)] mod tests { ... }`
/// at the tail of pure-core modules when `strip_cfg_test_tail == true` so unit tests using
/// deterministic `ChaCha20Rng` don't mask or confuse production code tokens.
fn strip_comments_and_literals(src: &str, strip_cfg_test_tail: bool) -> String {
    let effective_src = if strip_cfg_test_tail && let Some(idx) = src.find("\n#[cfg(test)]") {
        &src[..idx]
    } else {
        src
    };

    let bytes = effective_src.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0usize;

    while i < bytes.len() {
        // Line comment `//...`
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Nested block comment `/* ... */`
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            let mut depth = 1usize;
            i += 2;
            while i < bytes.len() && depth > 0 {
                if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    if bytes[i] == b'\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
            }
            out.push(' ');
            continue;
        }
        // Raw string literal `r#"..."#` / `br#"..."#`
        let raw_start = if bytes[i] == b'r' {
            Some(i + 1)
        } else if i + 1 < bytes.len() && bytes[i] == b'b' && bytes[i + 1] == b'r' {
            Some(i + 2)
        } else {
            None
        };
        if let Some(mut j) = raw_start {
            let mut hashes = 0usize;
            while j < bytes.len() && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'"' && (hashes > 0 || bytes[i] == b'r') {
                i = j + 1;
                'raw_end: while i < bytes.len() {
                    if bytes[i] == b'\n' {
                        out.push('\n');
                    }
                    if bytes[i] == b'"'
                        && i + hashes < bytes.len()
                        && bytes[i + 1..=i + hashes].iter().all(|&b| b == b'#')
                    {
                        i += 1 + hashes;
                        break 'raw_end;
                    }
                    i += 1;
                }
                out.push(' ');
                continue;
            }
        }
        // Normal string literal `"..."`
        if bytes[i] == b'"' {
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            out.push(' ');
            continue;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn extract_ident_tokens_with_lines(cleaned: &str) -> Vec<(usize, &str)> {
    let mut tokens = Vec::new();
    for (line_idx, line) in cleaned.lines().enumerate() {
        let mut start: Option<usize> = None;
        for (idx, ch) in line.char_indices() {
            if ch.is_ascii_alphanumeric() || ch == '_' {
                if start.is_none() {
                    start = Some(idx);
                }
            } else if let Some(s) = start.take() {
                tokens.push((line_idx + 1, &line[s..idx]));
            }
        }
        if let Some(s) = start {
            tokens.push((line_idx + 1, &line[s..]));
        }
    }
    tokens
}

/// Extract key names inside the `[dependencies]` table of a `Cargo.toml` file
/// (ignoring comments and stopping at the next `[section]`).
fn parse_cargo_runtime_dependencies(cargo_toml: &str) -> Vec<(String, String)> {
    let mut in_deps = false;
    let mut deps = Vec::new();
    for raw_line in cargo_toml.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_deps = line == "[dependencies]";
            continue;
        }
        if in_deps && let Some((k, v)) = line.split_once('=') {
            let dep_name = k.trim().split('.').next().unwrap_or("").trim().to_string();
            deps.push((dep_name, v.trim().to_string()));
        }
    }
    deps
}

#[test]
fn audit_lean_architecture_and_pure_deterministic_core_invariants() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("workspace root");

    // -------------------------------------------------------------------------
    // 1. Pure Deterministic Core (`lantern-ops/src`, `lantern-crypto/src`):
    //    - `#![forbid(unsafe_code)]` at crate root and ZERO `unsafe` tokens
    //    - ZERO `HashMap` / `HashSet` / `RandomState`
    //    - ZERO wall-clock (`SystemTime`, `Instant`, `UNIX_EPOCH`)
    //    - ZERO ambient RNG (`OsRng`, `ThreadRng`, `thread_rng`)
    // -------------------------------------------------------------------------
    let forbidden_core_tokens = [
        "HashMap",
        "HashSet",
        "RandomState",
        "SystemTime",
        "Instant",
        "UNIX_EPOCH",
        "OsRng",
        "ThreadRng",
        "thread_rng",
        "unsafe",
    ];

    for crate_name in ["lantern-ops", "lantern-crypto"] {
        let src_dir = workspace_root.join("crates").join(crate_name).join("src");
        let lib_rs = fs::read_to_string(src_dir.join("lib.rs")).unwrap();
        assert!(
            lib_rs.contains("#![forbid(unsafe_code)]"),
            "{crate_name}/src/lib.rs MUST declare #![forbid(unsafe_code)]"
        );

        let mut rs_files = Vec::new();
        collect_rs_files(&src_dir, &mut rs_files);
        assert!(
            rs_files.len() >= 4,
            "expected >=4 source files in {crate_name}/src, found {}",
            rs_files.len()
        );

        for file in rs_files {
            let raw = fs::read_to_string(&file).unwrap();
            // Scan BOTH production source and in-file `#[cfg(test)]` modules!
            let cleaned = strip_comments_and_literals(&raw, false);
            for (line_no, tok) in extract_ident_tokens_with_lines(&cleaned) {
                assert!(
                    !forbidden_core_tokens.contains(&tok),
                    "AGENTS.md Pure Deterministic Core violation in {}:{line_no}: forbidden identifier `{tok}`",
                    file.display()
                );
            }
        }
    }

    // -------------------------------------------------------------------------
    // 2. Lean Workspace Dependency Boundary (`Cargo.toml`):
    //    - `lantern-ops` depends ONLY on `lantern-crypto` within workspace (no `rand`, `tokio`, etc.)
    //    - `lantern-crypto` has ZERO workspace dependencies
    //    - `lantern-meshcore` & `lantern-meshtastic` have ZERO workspace dependencies and
    //      ONLY `libc` + `thiserror` in `[dependencies]`!
    // -------------------------------------------------------------------------
    let ops_toml =
        fs::read_to_string(workspace_root.join("crates/lantern-ops/Cargo.toml")).unwrap();
    let ops_deps = parse_cargo_runtime_dependencies(&ops_toml);
    let ops_path_deps: Vec<&str> = ops_deps
        .iter()
        .filter(|(name, spec)| spec.contains("path") || name.starts_with("lantern"))
        .map(|(name, _)| name.as_str())
        .collect();
    assert_eq!(
        ops_path_deps,
        vec!["lantern-crypto"],
        "lantern-ops MUST depend only on lantern-crypto within workspace, got {ops_path_deps:?}"
    );
    for (dep, _) in &ops_deps {
        assert!(
            !matches!(
                dep.as_str(),
                "tokio" | "rand" | "rand_chacha" | "getrandom" | "hyper" | "libc"
            ),
            "forbidden non-deterministic or IO runtime dependency `{dep}` in lantern-ops"
        );
    }

    let crypto_toml =
        fs::read_to_string(workspace_root.join("crates/lantern-crypto/Cargo.toml")).unwrap();
    let crypto_deps = parse_cargo_runtime_dependencies(&crypto_toml);
    for (dep, spec) in &crypto_deps {
        assert!(
            !spec.contains("path") && !dep.starts_with("lantern"),
            "lantern-crypto MUST have zero workspace crate dependencies, found `{dep} = {spec}`"
        );
        assert!(
            !matches!(dep.as_str(), "tokio" | "rand" | "getrandom" | "libc"),
            "forbidden ambient RNG or IO dependency `{dep}` in lantern-crypto"
        );
    }

    for radio_crate in ["lantern-meshcore", "lantern-meshtastic"] {
        let toml_path = workspace_root
            .join("crates")
            .join(radio_crate)
            .join("Cargo.toml");
        let toml_raw = fs::read_to_string(&toml_path).unwrap();
        let deps = parse_cargo_runtime_dependencies(&toml_raw);
        let mut dep_names: Vec<&str> = deps.iter().map(|(n, _)| n.as_str()).collect();
        dep_names.sort_unstable();

        for (dep, spec) in &deps {
            assert!(
                !spec.contains("path") && !dep.starts_with("lantern"),
                "{radio_crate} MUST have zero workspace crate dependencies (`AGENTS.md`), found `{dep} = {spec}`"
            );
        }
        assert_eq!(
            dep_names,
            vec!["libc", "thiserror"],
            "{radio_crate} lean dependency boundary violated (`AGENTS.md`: only `libc` and `thiserror` allowed), got {dep_names:?}"
        );

        // Also verify USB serial security discipline (`O_NOFOLLOW`, `S_IFCHR`, `isatty`) in `src/serial.rs`!
        let serial_rs = fs::read_to_string(
            workspace_root
                .join("crates")
                .join(radio_crate)
                .join("src/serial.rs"),
        )
        .unwrap();
        let cleaned_serial = strip_comments_and_literals(&serial_rs, true);
        let serial_tokens: BTreeSet<&str> = extract_ident_tokens_with_lines(&cleaned_serial)
            .into_iter()
            .map(|(_, t)| t)
            .collect();
        for required_guard in ["O_NOFOLLOW", "S_IFCHR", "isatty"] {
            assert!(
                serial_tokens.contains(required_guard),
                "{radio_crate}/src/serial.rs MUST enforce `{required_guard}` (`AGENTS.md` USB serial discipline)"
            );
        }

        // Verify zero `HashMap`/`HashSet` in radio driver crates as well for deterministic framing!
        let mut radio_rs = Vec::new();
        collect_rs_files(
            &workspace_root.join("crates").join(radio_crate).join("src"),
            &mut radio_rs,
        );
        for file in radio_rs {
            let cleaned = strip_comments_and_literals(&fs::read_to_string(&file).unwrap(), false);
            for (line_no, tok) in extract_ident_tokens_with_lines(&cleaned) {
                assert!(
                    !matches!(tok, "HashMap" | "HashSet"),
                    "{radio_crate} {}:{} should use deterministic maps/sets, found `{tok}`",
                    file.display(),
                    line_no
                );
            }
        }
    }
}
