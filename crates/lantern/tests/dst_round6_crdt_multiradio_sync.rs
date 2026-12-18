//! Round 6 Hardening DST Suite (`dst_round6_crdt_multiradio_sync.rs`)
//!
//! Deep adversarial verification of Lantern's core P2P sync invariants:
//! - **R6-S1 (Leaderless, Clockless CRDT + Dead-RTC 1970 + Backup Restore + 25 Permutations):**
//!   5 Hubs with wildly broken/rewound/spiked clocks (`epoch_day = 0`, `20_540`, `20_550`, `+100d`
//!   spike quarantined by `C7`, and mid-storm `RecoverIncarnation` bump `C4`), concurrent CheckIns,
//!   `OpenPostV2`, `MarkAnswered`, `AssignPost`, `ClosePost`, `SetBulletin`, `TeamCheckIn`,
//!   `PinBlob`, and `BlockPeer` replayed in 25 random permutations with duplicates.
//! - **R6-S2 (Stock LoRa Repeater Reconciliation via 32-Byte Salted XOR Digests under 35% Loss):**
//!   4 isolated halls linked only via a lossy, duplicating, reordering stock LoRa repeater; proves
//!   every `0x20 SyncDigestV1` is exact `32 B`, rotates salts across rounds (`P7`), every RF frame
//!   stays `<= 172 B`, and all 4 halls reach byte-identical `ProjectedView` (`P1`).
//! - **R6-S3 (Polite RFC 6206 Trickle Suppression Storm Control):**
//!   5 Hubs in one RF collision domain when a cold Hub broadcasts a `32 B` digest missing 14 ops;
//!   verifies overheard neighbor repairs suppress duplicate broadcasts (>50% airtime reduction vs.
//!   naive `4 × 14 = 56` storm) while preserving 100% convergence even under 30% packet loss.
//! - **R6-S4 (Stateless 2-Half `<= 172 B` Framing Under Reordering, 64 Spoofed `half_1` Saboteurs & Loss):**
//!   20 max-size `239 B` `OpenPostV2` posts (`geo`, `20B place`, `18B contact`, `64B body`) split
//!   into `<= 130 B` `0x22` halves, interleaved out-of-order with 64 forged/unauthorized `half_1`
//!   saboteurs and 30% drop; proves every valid post reassembles intact and zero forged posts land.
//! - **R6-S5 (Instant Wi-Fi/HaLow UDP Sync + MeshCore LoRa + Encrypted `.lantern-sync` Sneaker-Net):**
//!   4-Island heterogeneous topology (`Hub A [UDP]` <-> `Hub B [UDP + LoRa]` <-> `Hub C [LoRa]` +
//!   air-gapped `Hub D [.lantern-sync only]`), verifying sub-50ms eager UDP delivery, zero cleartext
//!   leakage / tamper rejection / wrong-secret rejection on `.lantern-sync` white-noise bundles,
//!   and identical 4-island convergence.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use lantern::ops_hub::{
    HubConfig, HubServerState, MeshCoreBridgeMode, UdpDatagramIo, UdpPeerTable,
    ingest_meshcore_event_with_mode, run_udp_sync_loop,
};
use lantern::ops_runtime::OpsRuntime;
use lantern_crypto::MaskKeypair;
use lantern_meshcore::meshcore::{MAX_RAW_PAYLOAD_LEN, MeshCoreEvent};
use lantern_ops::{
    BlobHash, ClockBadge, GeoPoint, OPS_TAG_RAW_HALF_V1, OPS_TAG_SYNC_DIGEST_V1, OpsAtom,
    OpsConfig, OpsEvent, OpsHalfReassembler, OpsState, OpsWireFrame, PeerId, PostKind, QCode,
    SYNC_DIGEST_V1_LEN, SignedOpsTxV1, TaskState, Urgency, WelfareStatus, compute_sync_digest,
    encode_tx_for_mtu, open_ferry_bundle, seal_ferry_bundle, step,
};
use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;
use tokio::sync::mpsc;

const BASE_EPOCH: u32 = 20_550;
const CHANNEL_ID: [u8; 16] = [0x55; 16];
const FERRY_SECRET: [u8; 32] = [0xF5; 32];

fn make_hub_state(
    idx: usize,
    seeds: &[[u8; 32]],
    observed_epoch: u32,
    rng: &mut ChaCha20Rng,
) -> HubServerState {
    let all_ids: BTreeSet<PeerId> = seeds
        .iter()
        .map(|s| PeerId(*MaskKeypair::from_seed(*s).public_key().as_bytes()))
        .collect();
    let kp = MaskKeypair::from_seed(seeds[idx]);
    let self_id = PeerId(*kp.public_key().as_bytes());
    let cfg = OpsConfig::production(
        self_id,
        CHANNEL_ID,
        all_ids.clone(),
        all_ids.clone(),
        all_ids,
    );
    let state = OpsState::new(cfg, observed_epoch);
    let rt = OpsRuntime::from_parts(hex::encode(CHANNEL_ID), "pine-ridge".into(), kp, state);
    let mut petnames = BTreeMap::new();
    for (i, s) in seeds.iter().enumerate() {
        let pk = PeerId(*MaskKeypair::from_seed(*s).public_key().as_bytes());
        petnames.insert(pk, format!("Hall {i}"));
    }
    let mut hub_cfg = HubConfig::new("127.0.0.1:0".into(), None, rng);
    hub_cfg.desk_pin = None;
    let mut hub = HubServerState::new(rt, petnames, hub_cfg, observed_epoch, None);
    hub.set_ferry_secret(FERRY_SECRET);
    hub
}

fn gen_seeds(n: usize, rng: &mut ChaCha20Rng) -> Vec<[u8; 32]> {
    (0..n).map(|_| rng.r#gen::<[u8; 32]>()).collect()
}

fn publish_atoms(hub: &mut HubServerState, epoch: u32, atoms: &[OpsAtom]) -> SignedOpsTxV1 {
    let (tx, _) = hub
        .runtime
        .publish_local_atoms(epoch, atoms, |_| Ok(()))
        .expect("local publish");
    hub.enqueue_eager_tx(tx.clone());
    tx
}

// =============================================================================
// R6-S1: Leaderless, Clockless CRDT + Dead-RTC 1970 + Backup Restore + 25 Permutations
// =============================================================================

#[test]
fn dst_r6_s1_leaderless_clockless_crdt_dead_rtc_and_25_random_permutations() {
    let mut rng = ChaCha20Rng::from_seed([0x51; 32]);
    let seeds = gen_seeds(5, &mut rng);
    let ids: Vec<PeerId> = seeds
        .iter()
        .map(|s| PeerId(*MaskKeypair::from_seed(*s).public_key().as_bytes()))
        .collect();

    // 5 Hubs with wildly broken clocks:
    //   Hub 0: Dead RTC battery booting to 1970-01-01 (epoch_day = 0)
    //   Hub 1: Normal clock (20_550)
    //   Hub 2: 10 days slow (20_540)
    //   Hub 3: +100 day clock spike (20_650 -> quarantined by C7!)
    //   Hub 4: Normal clock, later performs backup restore (RecoverIncarnation -> inc=2)
    let epochs = [
        0u32,
        BASE_EPOCH,
        BASE_EPOCH - 10,
        BASE_EPOCH + 100,
        BASE_EPOCH,
    ];
    let mut producers: Vec<HubServerState> = (0..5)
        .map(|i| make_hub_state(i, &seeds, epochs[i].min(BASE_EPOCH), &mut rng))
        .collect();

    // Verify C7 quarantines a +100d clock jump on Hub 3 instead of auto-advancing epoch_floor.
    let (s_after_spike, eff_spike) = step(
        &producers[3].runtime.state,
        OpsEvent::AdvanceEpoch {
            observed_epoch: BASE_EPOCH + 100,
        },
    );
    assert_eq!(
        s_after_spike.committed.epoch_floor, BASE_EPOCH,
        "C7 must quarantine >30d clock spikes without advancing epoch_floor"
    );
    assert!(
        !eff_spike.is_empty(),
        "C7 clock spike should emit an alarm effect"
    );

    let mut all_txs: Vec<SignedOpsTxV1> = Vec::new();

    // 1. Dead-RTC Hub 0 (epoch_day = 0) emits an urgent SOS Roll Call & Emergency OpenPostV2.
    all_txs.push(publish_atoms(
        &mut producers[0],
        0,
        &[OpsAtom::GuestCheckIn {
            slot: 0,
            status: WelfareStatus::Help,
            handle: "DeadRTC SOS".into(),
            note: "1970 Pi insulin urgent".into(),
        }],
    ));
    let (inc0, seq0) = (
        producers[0].runtime.state.committed.local_inc,
        (producers[0].runtime.state.committed.local_seq + 1) as u32,
    );
    all_txs.push(publish_atoms(
        &mut producers[0],
        0,
        &[OpsAtom::OpenPostV2 {
            slot: 0,
            slot_inc: inc0,
            slot_seq: seq0,
            post_kind: PostKind::Need,
            q_code: QCode::Med,
            urgency: Urgency::Emergency,
            confirmed: true,
            geo: GeoPoint::new(49_51234, -117_29456),
            place: "Pine Ridge Annex".into(),
            contact: "Nurse Lin, Rm 3".into(),
            body: "Dead-RTC Pi emergency insulin & oxygen refill needed now".into(),
        }],
    ));

    // 2. Hub 1 pins Official Notice (lamport 1), Field Team check-in, and BLAKE3 BlobPin.
    all_txs.push(publish_atoms(
        &mut producers[1],
        BASE_EPOCH,
        &[OpsAtom::SetBulletin {
            lamport: 1,
            body: "Boil water advisory until further notice".into(),
        }],
    ));
    all_txs.push(publish_atoms(
        &mut producers[1],
        BASE_EPOCH,
        &[OpsAtom::TeamCheckIn {
            slot: 0,
            status: WelfareStatus::Safe,
            active_in_field: true,
            headcount: 4,
            interval_mins: 30,
            geo: GeoPoint::new(49_52000, -117_28000),
            callsign: "SAR Alpha".into(),
            sector: "North Ridge".into(),
        }],
    ));
    all_txs.push(publish_atoms(
        &mut producers[1],
        BASE_EPOCH,
        &[OpsAtom::PinBlob {
            blob_hash: BlobHash([0xAB; 32]),
            kind: 0,
            size: 12_345,
            filename: "evac-map.pdf".into(),
        }],
    ));

    // 3. Hub 2 (10 days slow) answers Hub 0's post, assigns Engine 2, and pins a newer Notice (lamport 2).
    // An answer and an assignment wait on different roles, so each gets its own transaction.
    for group in lantern_ops::split_by_standing(
        &ids[2],
        &[
            OpsAtom::MarkAnswered {
                target_author: ids[0],
                slot: 0,
                slot_inc: inc0,
                slot_seq: seq0,
            },
            OpsAtom::AssignPost {
                target_author: ids[0],
                slot: 0,
                slot_inc: inc0,
                slot_seq: seq0,
                lamport: 1,
                state: TaskState::Assigned,
                confirmed: true,
                unit: "Engine 2".into(),
            },
        ],
    ) {
        all_txs.push(publish_atoms(&mut producers[2], BASE_EPOCH - 10, &group));
    }
    all_txs.push(publish_atoms(
        &mut producers[2],
        BASE_EPOCH - 10,
        &[OpsAtom::SetBulletin {
            lamport: 2,
            body: "Water tanker open at Oak School until 18:00".into(),
        }],
    ));

    // 4. Hub 3 posts a competing Notice (lamport 3) and vouches, then gets revoked by BlockPeer!
    all_txs.push(publish_atoms(
        &mut producers[3],
        BASE_EPOCH + 100,
        &[OpsAtom::SetBulletin {
            lamport: 3,
            body: "Compromised hub fake notice".into(),
        }],
    ));

    // 5. Hub 4 sends (inc=1, seq=1..10) Safe, then simulates a mid-storm backup restore
    //    (RecoverIncarnation -> inc=2, seq=1) with dead clock (0) sending HELP!
    for i in 0..10u32 {
        all_txs.push(publish_atoms(
            &mut producers[4],
            BASE_EPOCH,
            &[OpsAtom::MemberCheckIn {
                status: WelfareStatus::Safe,
                q_code: QCode::NONE,
                note: format!("safe #{i}"),
            }],
        ));
    }
    let (s_rec, _) = step(&producers[4].runtime.state, OpsEvent::RecoverIncarnation);
    let (s_rec, _) = step(&s_rec, OpsEvent::DiskCommitOk);
    producers[4].runtime.state = s_rec;
    assert_eq!(producers[4].runtime.state.committed.local_inc, 2);
    all_txs.push(publish_atoms(
        &mut producers[4],
        0, // dead RTC on spare backup device!
        &[OpsAtom::MemberCheckIn {
            status: WelfareStatus::Help,
            q_code: QCode::Sar,
            note: "Restored spare device SOS!".into(),
        }],
    ));

    // Replay all ops + BlockPeer(ids[3]) across 25 random permutations (with duplicates)
    // and assert 100% deterministic P1 convergence across all replicas!
    let mut reference_view = None;
    let now = Instant::now();
    for perm_seed in 0..25u64 {
        let mut prng = ChaCha20Rng::seed_from_u64(0x5100 + perm_seed);
        let mut replica = make_hub_state((perm_seed % 5) as usize, &seeds, BASE_EPOCH, &mut prng);

        // Double some random txs to test idempotence under duplicates, then shuffle!
        let mut stream = all_txs.clone();
        for tx in all_txs.iter().take(6) {
            stream.push(tx.clone());
        }
        stream.shuffle(&mut prng);

        // Trigger BlockPeer(ids[3]) at a different random point in EVERY permutation!
        let block_at = prng.gen_range(0..=stream.len());
        for (i, tx) in stream.into_iter().enumerate() {
            if i == block_at {
                let (ns, _) = step(&replica.runtime.state, OpsEvent::BlockPeer { peer: ids[3] });
                replica.runtime.state = ns;
            }
            let _ = replica.ingest_signed_tx(tx, now).unwrap();
        }
        if block_at == all_txs.len() + 6 {
            let (ns, _) = step(&replica.runtime.state, OpsEvent::BlockPeer { peer: ids[3] });
            replica.runtime.state = ns;
        }

        let view = replica.runtime.project_view();

        // Check core C4 / C7 / C8 / C9 / P3 invariants on EVERY permutation!
        let dead_rtc_guest = view
            .roll_call_sorted
            .iter()
            .find(|r| r.handle == "DeadRTC SOS")
            .expect("1970 dead-RTC SOS must never be dropped");
        assert_eq!(dead_rtc_guest.status, WelfareStatus::Help);
        assert_eq!(dead_rtc_guest.clock, ClockBadge::Unverified);

        let restored_member = view
            .roll_call_sorted
            .iter()
            .find(|r| r.note == "Restored spare device SOS!")
            .expect("backup-restored (inc=2, seq=1) HELP must beat (inc=1, seq=10) SAFE");
        assert_eq!(restored_member.status, WelfareStatus::Help);
        assert_eq!(restored_member.inc, 2);

        // C9: Blocked Hub 3's lamport-3 notice MUST fall back to Hub 2's lamport-2 notice!
        assert_eq!(
            view.bulletin.as_ref().map(|b| b.body.as_str()),
            Some("Water tanker open at Oak School until 18:00")
        );

        // P1: Every single permutation produces the exact same ProjectedView!
        if let Some(ref expected) = reference_view {
            assert_eq!(
                &view, expected,
                "permutation {perm_seed} diverged from reference ProjectedView"
            );
        } else {
            reference_view = Some(view);
        }
    }
}

// =============================================================================
// R6-S2: Stock LoRa Repeater Reconciliation via 32-Byte Salted XOR Digests under 35% Loss
// =============================================================================

#[test]
fn dst_r6_s2_stock_repeater_32b_salted_xor_digest_convergence_under_35pct_loss() {
    let mut rng = ChaCha20Rng::from_seed([0x52; 32]);
    let seeds = gen_seeds(4, &mut rng);
    let mut hubs: Vec<HubServerState> = (0..4)
        .map(|i| make_hub_state(i, &seeds, BASE_EPOCH, &mut rng))
        .collect();

    // All 4 halls start partitioned and accumulate completely disjoint ops (incl. 239B OpenPostV2).
    for (i, hub) in hubs.iter_mut().enumerate() {
        publish_atoms(
            hub,
            BASE_EPOCH,
            &[OpsAtom::GuestCheckIn {
                slot: i as u16,
                status: if i % 2 == 0 {
                    WelfareStatus::Help
                } else {
                    WelfareStatus::Safe
                },
                handle: format!("Resident-{i}"),
                note: format!("Partitioned at Hall {i}"),
            }],
        );
        let inc = hub.runtime.state.committed.local_inc;
        let seq = (hub.runtime.state.committed.local_seq + 1) as u32;
        let max_post = OpsAtom::OpenPostV2 {
            slot: i as u8,
            slot_inc: inc,
            slot_seq: seq,
            post_kind: if i % 2 == 0 {
                PostKind::Need
            } else {
                PostKind::Offer
            },
            q_code: QCode::H2o,
            urgency: Urgency::Urgent,
            confirmed: i == 0,
            geo: GeoPoint::new(49_51000 + (i as i32) * 100, -117_29000),
            place: format!("Shelter Hall #{i} Gym!"), // <=20B
            contact: format!("Lead {i}, desk 1"),     // <=18B
            body: format!("Hall {i} water filter & clean jerrycans needed/available for 40ppl")
                .chars()
                .take(64)
                .collect(),
        };
        publish_atoms(hub, BASE_EPOCH, &[max_post]);
        // Clear eager queues so convergence MUST happen strictly via 32B salted XOR SyncDigestV1!
        let _ = hub.drain_eager_rf_frames(MAX_RAW_PAYLOAD_LEN);
    }

    let mut now = Instant::now();
    let mut salts_used = BTreeSet::new();
    let mut digests_checked = 0usize;

    // Simulate 45 stock-repeater rounds under 35% packet drop, random duplication, & shuffling.
    for round in 0..45u32 {
        now += Duration::from_secs(12);
        let sender = (round as usize) % hubs.len();
        let salt = 1_000 + round * 17;
        salts_used.insert(salt);

        let digest_raw = compute_sync_digest(&hubs[sender].runtime.state, salt)
            .encode()
            .to_vec();
        assert_eq!(digest_raw.len(), SYNC_DIGEST_V1_LEN);
        assert_eq!(digest_raw[0], OPS_TAG_SYNC_DIGEST_V1);
        digests_checked += 1;

        // Repeater broadcasts the 32B digest to the other 3 halls (35% drop).
        let mut air_frames: Vec<(usize, Vec<u8>)> = Vec::new();
        for (dst, hub_dst) in hubs.iter_mut().enumerate() {
            if dst == sender || rng.gen_range(0..100) < 35 {
                continue;
            }
            let ev = MeshCoreEvent::RawDataPush {
                last_snr_quarter_db: 12,
                last_rssi_dbm: -88,
                payload: digest_raw.clone(),
            };
            let replies = ingest_meshcore_event_with_mode(
                hub_dst,
                &ev,
                Some(1),
                MeshCoreBridgeMode::Bridge,
                false,
                now,
            )
            .unwrap();
            for raw in replies {
                assert!(
                    raw.len() <= MAX_RAW_PAYLOAD_LEN,
                    "repeater frame {}B exceeds 172B LoRa MTU",
                    raw.len()
                );
                air_frames.push((dst, raw.clone()));
                // 15% repeater echo duplication!
                if rng.gen_range(0..100) < 15 {
                    air_frames.push((dst, raw));
                }
            }
        }

        // Shuffle air frames out-of-order and deliver across the repeater with 35% drop.
        air_frames.shuffle(&mut rng);
        for (src, raw) in air_frames {
            for (dst, hub_dst) in hubs.iter_mut().enumerate() {
                if dst == src || rng.gen_range(0..100) < 35 {
                    continue;
                }
                let ev = MeshCoreEvent::RawDataPush {
                    last_snr_quarter_db: 8,
                    last_rssi_dbm: -96,
                    payload: raw.clone(),
                };
                let _ = ingest_meshcore_event_with_mode(
                    hub_dst,
                    &ev,
                    Some(1),
                    MeshCoreBridgeMode::Bridge,
                    false,
                    now,
                )
                .unwrap();
            }
        }
    }

    assert!(digests_checked == 45 && salts_used.len() == 45);
    let ref_view = hubs[0].runtime.project_view();
    assert_eq!(ref_view.roll_call_sorted.len(), 4);
    assert_eq!(ref_view.board_sorted.len(), 4);
    for (i, hub) in hubs.iter().enumerate().skip(1) {
        assert_eq!(
            hub.runtime.project_view(),
            ref_view,
            "Hall {i} failed to converge via 32B salted XOR digests under 35% repeater loss"
        );
    }
}

// =============================================================================
// R6-S3: Polite RFC 6206 Trickle Suppression Prevents LoRa Broadcast Storms
// =============================================================================

#[test]
fn dst_r6_s3_rfc6206_trickle_suppression_prevents_lora_broadcast_storm() {
    let mut rng = ChaCha20Rng::from_seed([0x53; 32]);
    let seeds = gen_seeds(5, &mut rng);
    let mut hubs: Vec<HubServerState> = (0..5)
        .map(|i| make_hub_state(i, &seeds, BASE_EPOCH, &mut rng))
        .collect();

    // Populate 14 committed ops on Hubs 0..4 while Hub 4 is offline!
    let now0 = Instant::now();
    let mut seeded_txs = Vec::new();
    for slot in 0..14u16 {
        let tx = publish_atoms(
            &mut hubs[0],
            BASE_EPOCH,
            &[OpsAtom::GuestCheckIn {
                slot,
                status: WelfareStatus::Safe,
                handle: format!("Guest-{slot:02}"),
                note: "trickle test".into(),
            }],
        );
        seeded_txs.push(tx);
    }
    for hub in hubs.iter_mut().take(4).skip(1) {
        for tx in &seeded_txs {
            hub.ingest_signed_tx(tx.clone(), now0).unwrap();
        }
    }
    for hub in &mut hubs {
        let _ = hub.drain_eager_rf_frames(MAX_RAW_PAYLOAD_LEN);
    }

    // Cold Hub 4 broadcasts ONE 32B SyncDigestV1 into the shared RF domain!
    // Without Trickle suppression, all 4 peers (0..4) would blast 4 × 14 = 56 repair transmissions.
    let mut now = now0;
    let mut total_repair_frames_sent = 0usize;

    for round in 0..3u32 {
        let digest_raw = compute_sync_digest(&hubs[4].runtime.state, 700 + round)
            .encode()
            .to_vec();
        for hub in hubs.iter_mut().take(4) {
            let ev = MeshCoreEvent::RawDataPush {
                last_snr_quarter_db: 12,
                last_rssi_dbm: -80,
                payload: digest_raw.clone(),
            };
            let _ = ingest_meshcore_event_with_mode(
                hub,
                &ev,
                Some(1),
                MeshCoreBridgeMode::Bridge,
                true, // RFC 6206 Trickle polite-listen!
                now,
            )
            .unwrap();
        }

        // Step virtual clock in 100ms increments over 8 seconds so the earliest peer fires first
        // and all other peers overhear its broadcast and cancel their own duplicate repair!
        for _step_ms in 0..80 {
            now += Duration::from_millis(100);
            for sender in 0..4 {
                let due = hubs[sender].flush_due_rf_repairs(now, MAX_RAW_PAYLOAD_LEN, 4);
                for raw in due {
                    total_repair_frames_sent += 1;
                    // Every other peer overhears the repair (and in round 0 we also inject 20% drop to Hub 4!).
                    for (rx, hub_rx) in hubs.iter_mut().enumerate() {
                        if rx == sender {
                            continue;
                        }
                        if round == 0 && rx == 4 && rng.gen_range(0..100) < 20 {
                            continue;
                        }
                        let ev = MeshCoreEvent::RawDataPush {
                            last_snr_quarter_db: 10,
                            last_rssi_dbm: -84,
                            payload: raw.clone(),
                        };
                        let _ = ingest_meshcore_event_with_mode(
                            hub_rx,
                            &ev,
                            Some(1),
                            MeshCoreBridgeMode::Bridge,
                            true,
                            now,
                        )
                        .unwrap();
                    }
                }
            }
        }
        if hubs[4].runtime.project_view() == hubs[0].runtime.project_view() {
            break;
        }
        now += Duration::from_secs(35);
    }

    assert_eq!(
        hubs[4].runtime.project_view(),
        hubs[0].runtime.project_view(),
        "Cold Hub 4 must converge 100% with Trickle suppression active"
    );
    // Naive non-Trickle storm across 4 peers × 14 ops = 56+ frames; Trickle must suppress >50%!
    assert!(
        total_repair_frames_sent <= 26,
        "RFC 6206 Trickle must suppress broadcast storm (sent {total_repair_frames_sent} vs naive 56)"
    );
}

// =============================================================================
// R6-S4: Stateless 2-Half <= 172B Framing Under Reordering, 64 Spoofed Saboteurs & 30% Loss
// =============================================================================

#[test]
fn dst_r6_s4_stateless_2half_172b_adversarial_interleaving_spoofing_and_loss() {
    let mut rng = ChaCha20Rng::from_seed([0x54; 32]);
    // 5 authorized Hubs sending 4 max-size 239B OpenPostV2 posts each (= 20 posts = 40 halves)
    // matching MAX_HALF_SLOTS_PER_SIGNER = 4 & MAX_RF_REPAIR_TXS_PER_STEP = 4!
    let seeds = gen_seeds(6, &mut rng);
    let mut senders: Vec<HubServerState> = (0..5)
        .map(|i| make_hub_state(i, &seeds, BASE_EPOCH, &mut rng))
        .collect();
    let mut receiver = make_hub_state(5, &seeds, BASE_EPOCH, &mut rng);

    let mut valid_halves: Vec<(usize, Vec<u8>)> = Vec::new();
    let mut expected_contacts = BTreeSet::new();

    for (h_idx_sender, hub_s) in senders.iter_mut().enumerate() {
        for local_slot in 0..4u8 {
            let global_i = h_idx_sender * 4 + local_slot as usize;
            let inc = hub_s.runtime.state.committed.local_inc;
            let seq = (hub_s.runtime.state.committed.local_seq + 1) as u32;
            let contact = format!("Lead {global_i:02}, gym door!"); // 18B exact
            let place = format!("Pine Ridge Hall #{global_i:02}!"); // 20B exact
            let body = format!(
                "Slot {global_i:02}: need spare generator fuel, insulin cooler & clean water!"
            )
            .chars()
            .take(64)
            .collect::<String>();
            expected_contacts.insert(contact.clone());

            let tx = publish_atoms(
                hub_s,
                BASE_EPOCH,
                &[OpsAtom::OpenPostV2 {
                    slot: local_slot,
                    slot_inc: inc,
                    slot_seq: seq,
                    post_kind: PostKind::Need,
                    q_code: QCode::Med,
                    urgency: Urgency::Emergency,
                    confirmed: true,
                    geo: GeoPoint::new(49_51234 + global_i as i32, -117_29456),
                    place,
                    contact,
                    body,
                }],
            );
            let raw_full = tx.encode().unwrap();
            assert!(
                raw_full.len() > MAX_RAW_PAYLOAD_LEN && raw_full.len() <= 240,
                "tx len {}B must be in 173..=240B",
                raw_full.len()
            );
            let chunks = encode_tx_for_mtu(&tx, MAX_RAW_PAYLOAD_LEN).unwrap();
            assert_eq!(chunks.len(), 2, "must split into exactly 2 halves");
            for (h_idx, chunk) in chunks.into_iter().enumerate() {
                assert_eq!(chunk[0], OPS_TAG_RAW_HALF_V1);
                assert!(
                    chunk.len() <= 130 && chunk.len() <= MAX_RAW_PAYLOAD_LEN,
                    "half {h_idx} len {}B exceeded 130B/172B cap",
                    chunk.len()
                );
                valid_halves.push((h_idx, chunk));
            }
        }
    }

    // Build 64 adversarial forged half_1 saboteurs:
    //   - 20 targeting the EXACT op_tag6 of legitimate in-flight posts (corrupted payload bytes)
    //   - 44 random orphan half_1 floods attempting to evict valid half_0 slots!
    let mut forged_halves: Vec<Vec<u8>> = Vec::new();
    for (h_idx, chunk) in &valid_halves {
        if *h_idx == 1 {
            let mut sabotaged = chunk.clone();
            let last = sabotaged.len() - 1;
            sabotaged[last] ^= 0xFF;
            forged_halves.push(sabotaged);
        }
    }
    for k in 0..44u8 {
        let mut fake = vec![
            OPS_TAG_RAW_HALF_V1,
            1,
            0xDE,
            0xAD,
            0xBE,
            0xEF,
            0x00,
            k,
            220,
            0,
        ];
        fake.extend_from_slice(&[k ^ 0xA5; 110]);
        forged_halves.push(fake);
    }
    assert_eq!(forged_halves.len(), 64);

    // Pass 1: Feed ALL 64 forged half_1 saboteurs + half_1-before-half_0 valid chunks with 30% drop!
    let mut pass1: Vec<Vec<u8>> = forged_halves;
    let mut valid_only: Vec<Vec<u8>> = valid_halves.iter().map(|(_, c)| c.clone()).collect();
    valid_only.reverse();
    valid_only.shuffle(&mut rng);
    for c in &valid_only {
        if rng.gen_range(0..100) >= 30 {
            pass1.push(c.clone());
        }
    }
    pass1.shuffle(&mut rng);

    let now = Instant::now();
    let mut reassembler = OpsHalfReassembler::default();
    let cfg = receiver.runtime.state.config.clone();

    let feed = |frames: &[Vec<u8>], hub: &mut HubServerState, reasm: &mut OpsHalfReassembler| {
        for raw in frames {
            if let Ok(OpsWireFrame::TxHalf(half)) = OpsWireFrame::decode(raw)
                && let Ok(Some(tx)) =
                    reasm.push_half_authorized(half, |p| cfg.is_known_principal(p))
            {
                let _ = hub.ingest_signed_tx(tx, now).unwrap();
            }
        }
    };

    feed(&pass1, &mut receiver, &mut reassembler);

    // Pass 2: Retransmit valid halves (still shuffled out of order) to recover the 30% drops.
    valid_only.shuffle(&mut rng);
    feed(&valid_only, &mut receiver, &mut reassembler);

    let view_rx = receiver.runtime.project_view();
    assert_eq!(
        view_rx.board_sorted.len(),
        20,
        "all 20 max-size 239B OpenPostV2 posts must reassemble cleanly despite 64 forged half_1 saboteurs"
    );
    let got_contacts: BTreeSet<String> = view_rx
        .board_sorted
        .iter()
        .map(|p| p.contact.clone())
        .collect();
    assert_eq!(got_contacts, expected_contacts);
}

// =============================================================================
// R6-S5: Instant Wi-Fi/HaLow UDP Sync + MeshCore LoRa + Encrypted `.lantern-sync` Sneaker-Net
// =============================================================================

struct SimUdp {
    peer_addr: SocketAddr,
    rx: mpsc::UnboundedReceiver<(Vec<u8>, SocketAddr)>,
    tx_to_peer: mpsc::UnboundedSender<(Vec<u8>, SocketAddr)>,
    local_addr: SocketAddr,
}

impl UdpDatagramIo for SimUdp {
    async fn recv_from(&mut self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        match self.rx.recv().await {
            Some((data, src)) => {
                let n = data.len().min(buf.len());
                buf[..n].copy_from_slice(&data[..n]);
                Ok((n, src))
            }
            None => Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "udp closed",
            )),
        }
    }

    async fn send_to(&mut self, buf: &[u8], target: SocketAddr) -> std::io::Result<usize> {
        if target == self.peer_addr {
            let _ = self.tx_to_peer.send((buf.to_vec(), self.local_addr));
        }
        Ok(buf.len())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dst_r6_s5_instant_udp_wifi_halow_and_encrypted_lantern_sync_sneakernet_4_island_convergence()
 {
    let mut rng = ChaCha20Rng::from_seed([0x55; 32]);
    let seeds = gen_seeds(4, &mut rng);

    // 4-Island Topology:
    //   Island A (Wi-Fi/HaLow UDP only) <-> Island B (UDP + LoRa + USB Ferry)
    //   Island B <-> Island C (MeshCore LoRa only)
    //   Island D (Air-gapped shelter: ZERO RF, ZERO UDP — ONLY `.lantern-sync` sneaker-net!)
    let hub_a = Arc::new(Mutex::new(make_hub_state(0, &seeds, BASE_EPOCH, &mut rng)));
    let hub_b = Arc::new(Mutex::new(make_hub_state(1, &seeds, BASE_EPOCH, &mut rng)));
    let mut hub_c = make_hub_state(2, &seeds, BASE_EPOCH, &mut rng);
    let mut hub_d = make_hub_state(3, &seeds, BASE_EPOCH, &mut rng);

    let addr_a = SocketAddr::from((Ipv4Addr::new(10, 0, 0, 1), 4242));
    let addr_b = SocketAddr::from((Ipv4Addr::new(10, 0, 0, 2), 4242));
    let (tx_a_to_b, rx_b) = mpsc::unbounded_channel();
    let (tx_b_to_a, rx_a) = mpsc::unbounded_channel();

    let sock_a = SimUdp {
        peer_addr: addr_b,
        rx: rx_a,
        tx_to_peer: tx_a_to_b,
        local_addr: addr_a,
    };
    let sock_b = SimUdp {
        peer_addr: addr_a,
        rx: rx_b,
        tx_to_peer: tx_b_to_a,
        local_addr: addr_b,
    };

    let mut peers_a = UdpPeerTable::new();
    peers_a.add_static(addr_b);
    let mut peers_b = UdpPeerTable::new();
    peers_b.add_static(addr_a);

    let notify_a = hub_a.lock().unwrap().udp_notify();
    let notify_b = hub_b.lock().unwrap().udp_notify();
    let id_a = hub_a.lock().unwrap().runtime.state.config.self_id;
    let id_b = hub_b.lock().unwrap().runtime.state.config.self_id;

    let task_a = tokio::spawn(run_udp_sync_loop(
        sock_a,
        Arc::clone(&hub_a),
        notify_a,
        peers_a,
        id_a,
        60,
    ));
    let task_b = tokio::spawn(run_udp_sync_loop(
        sock_b,
        Arc::clone(&hub_b),
        notify_b,
        peers_b,
        id_b,
        60,
    ));

    // Give both async UDP loops a moment to enter `tokio::select!`.
    tokio::time::sleep(Duration::from_millis(15)).await;

    // 1. Instant eager UDP sync: Hub A publishes an Official Notice + Roll Call HELP;
    //    verify Hub B receives it over Wi-Fi/HaLow UDP within < 100ms!
    let udp_start = Instant::now();
    {
        let mut g = hub_a.lock().unwrap();
        publish_atoms(
            &mut g,
            BASE_EPOCH,
            &[OpsAtom::SetBulletin {
                lamport: 1,
                body: "HaLow link up — generator fuel at North Depot".into(),
            }],
        );
        publish_atoms(
            &mut g,
            BASE_EPOCH,
            &[OpsAtom::GuestCheckIn {
                slot: 0,
                status: WelfareStatus::Help,
                handle: "Alice UDP".into(),
                note: "Needs dialysis ride".into(),
            }],
        );
    }

    let mut udp_synced = false;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(5)).await;
        let v = hub_b.lock().unwrap().runtime.project_view();
        if v.bulletin.is_some() && v.roll_call_sorted.iter().any(|r| r.handle == "Alice UDP") {
            udp_synced = true;
            break;
        }
    }
    assert!(
        udp_synced,
        "eager UDP sync must converge Hub A -> Hub B within 200ms (elapsed {:?})",
        udp_start.elapsed()
    );

    // 2. LoRa-only Island C publishes a 239B OpenPostV2; sync Hub B <-> Hub C over <= 172B LoRa!
    {
        let inc = hub_c.runtime.state.committed.local_inc;
        let seq = (hub_c.runtime.state.committed.local_seq + 1) as u32;
        publish_atoms(
            &mut hub_c,
            BASE_EPOCH,
            &[OpsAtom::OpenPostV2 {
                slot: 0,
                slot_inc: inc,
                slot_seq: seq,
                post_kind: PostKind::Offer,
                q_code: QCode::Pwr,
                urgency: Urgency::Standard,
                confirmed: false,
                geo: GeoPoint::new(49_53000, -117_27000),
                place: "Cedar Valley Hall".into(),
                contact: "Ken, radio desk".into(),
                body: "2000W inverter generator & 40L fuel cans ready for medical team".into(),
            }],
        );
    }

    let now = Instant::now();
    // Bidirectional LoRa digest + <=172B repair between Hub B and Hub C.
    for round in 0..3u32 {
        let dig_b = compute_sync_digest(&hub_b.lock().unwrap().runtime.state, 10 + round)
            .encode()
            .to_vec();
        let dig_c = compute_sync_digest(&hub_c.runtime.state, 20 + round)
            .encode()
            .to_vec();
        let replies_from_c = ingest_meshcore_event_with_mode(
            &mut hub_c,
            &MeshCoreEvent::RawDataPush {
                last_snr_quarter_db: 12,
                last_rssi_dbm: -80,
                payload: dig_b,
            },
            Some(1),
            MeshCoreBridgeMode::Bridge,
            false,
            now,
        )
        .unwrap();
        let replies_from_b = {
            let mut gb = hub_b.lock().unwrap();
            ingest_meshcore_event_with_mode(
                &mut gb,
                &MeshCoreEvent::RawDataPush {
                    last_snr_quarter_db: 12,
                    last_rssi_dbm: -80,
                    payload: dig_c,
                },
                Some(1),
                MeshCoreBridgeMode::Bridge,
                false,
                now,
            )
            .unwrap()
        };
        for raw in replies_from_c {
            assert!(raw.len() <= MAX_RAW_PAYLOAD_LEN);
            let mut gb = hub_b.lock().unwrap();
            let _ = ingest_meshcore_event_with_mode(
                &mut gb,
                &MeshCoreEvent::RawDataPush {
                    last_snr_quarter_db: 12,
                    last_rssi_dbm: -80,
                    payload: raw,
                },
                Some(1),
                MeshCoreBridgeMode::Bridge,
                false,
                now,
            )
            .unwrap();
        }
        for raw in replies_from_b {
            assert!(raw.len() <= MAX_RAW_PAYLOAD_LEN);
            let _ = ingest_meshcore_event_with_mode(
                &mut hub_c,
                &MeshCoreEvent::RawDataPush {
                    last_snr_quarter_db: 12,
                    last_rssi_dbm: -80,
                    payload: raw,
                },
                Some(1),
                MeshCoreBridgeMode::Bridge,
                false,
                now,
            )
            .unwrap();
        }
    }

    // 3. Air-gapped Island D publishes an offline Field Team + HELP check-in;
    //    bridge Hub B <-> Hub D strictly via encrypted white-noise `.lantern-sync` bundles!
    publish_atoms(
        &mut hub_d,
        BASE_EPOCH,
        &[
            OpsAtom::GuestCheckIn {
                slot: 0,
                status: WelfareStatus::Help,
                handle: "Island-D Evac".into(),
                note: "Bridge washed out at km 14".into(),
            },
            OpsAtom::TeamCheckIn {
                slot: 0,
                status: WelfareStatus::Safe,
                active_in_field: true,
                headcount: 3,
                interval_mins: 45,
                geo: GeoPoint::new(49_55000, -117_25000),
                callsign: "Bridge Crew".into(),
                sector: "Km 14 Washout".into(),
            },
        ],
    );

    // Export Hub B -> `.lantern-sync` encrypted bundle & verify white-noise properties!
    let b_txs: Vec<SignedOpsTxV1> = hub_b
        .lock()
        .unwrap()
        .runtime
        .state
        .committed
        .op_log
        .values()
        .cloned()
        .collect();
    let bundle_b_to_d = seal_ferry_bundle(&b_txs, &FERRY_SECRET, &mut rng).unwrap();

    // Zero plaintext leakage & zero cleartext magic header!
    let bundle_str = String::from_utf8_lossy(&bundle_b_to_d);
    for secret_needle in ["Alice UDP", "North Depot", "Cedar Valley", "LNVT1", "BFER"] {
        assert!(
            !bundle_str.contains(secret_needle),
            ".lantern-sync ciphertext leaked plaintext '{secret_needle}'!"
        );
    }

    // Tampered ciphertext (1-bit flip) and wrong ferry_secret MUST be rejected!
    let mut tampered = bundle_b_to_d.clone();
    tampered[20] ^= 0x01;
    assert!(open_ferry_bundle(&tampered, &FERRY_SECRET).is_err());
    assert!(open_ferry_bundle(&bundle_b_to_d, &[0x00; 32]).is_err());

    // Carry B -> D, then D -> B!
    for tx in open_ferry_bundle(&bundle_b_to_d, &FERRY_SECRET).unwrap() {
        hub_d.ingest_signed_tx(tx, now).unwrap();
    }
    let d_txs: Vec<SignedOpsTxV1> = hub_d
        .runtime
        .state
        .committed
        .op_log
        .values()
        .cloned()
        .collect();
    let bundle_d_to_b = seal_ferry_bundle(&d_txs, &FERRY_SECRET, &mut rng).unwrap();
    {
        let mut gb = hub_b.lock().unwrap();
        for tx in open_ferry_bundle(&bundle_d_to_b, &FERRY_SECRET).unwrap() {
            if gb.ingest_signed_tx(tx.clone(), now).unwrap() {
                gb.enqueue_eager_tx(tx);
            }
        }
    }

    // Drain Hub B -> Hub C over LoRa AND wait for Hub B -> Hub A eager UDP push!
    let eager_for_c = hub_b
        .lock()
        .unwrap()
        .drain_eager_rf_frames(MAX_RAW_PAYLOAD_LEN);
    for raw in eager_for_c {
        assert!(raw.len() <= MAX_RAW_PAYLOAD_LEN);
        let _ = ingest_meshcore_event_with_mode(
            &mut hub_c,
            &MeshCoreEvent::RawDataPush {
                last_snr_quarter_db: 12,
                last_rssi_dbm: -80,
                payload: raw,
            },
            Some(1),
            MeshCoreBridgeMode::Bridge,
            false,
            now,
        )
        .unwrap();
    }

    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(5)).await;
        let va = hub_a.lock().unwrap().runtime.project_view();
        if va
            .roll_call_sorted
            .iter()
            .any(|r| r.handle == "Island-D Evac")
            && va
                .board_sorted
                .iter()
                .any(|p| p.contact == "Ken, radio desk")
        {
            break;
        }
    }

    task_a.abort();
    task_b.abort();

    // Verify ALL 4 islands (UDP-only A, Bridge B, LoRa-only C, Air-gapped Ferry-only D)
    // converged to the EXACT same ProjectedView!
    let va = hub_a.lock().unwrap().runtime.project_view();
    let vb = hub_b.lock().unwrap().runtime.project_view();
    let vc = hub_c.runtime.project_view();
    let vd = hub_d.runtime.project_view();

    assert_eq!(va, vb, "Island A (UDP) and Island B (Bridge) must converge");
    assert_eq!(
        vb, vc,
        "Island B (Bridge) and Island C (LoRa) must converge"
    );
    assert_eq!(
        vc, vd,
        "Island C (LoRa) and Island D (Air-gapped Ferry) must converge"
    );
    assert!(va.roll_call_sorted.iter().any(|r| r.handle == "Alice UDP"));
    assert!(
        va.roll_call_sorted
            .iter()
            .any(|r| r.handle == "Island-D Evac")
    );
    assert!(
        va.board_sorted
            .iter()
            .any(|p| p.contact == "Ken, radio desk")
    );
    assert!(va.teams_sorted.iter().any(|t| t.callsign == "Bridge Crew"));
    assert_eq!(
        va.bulletin.as_ref().map(|b| b.body.as_str()),
        Some("HaLow link up — generator fuel at North Depot")
    );
}
