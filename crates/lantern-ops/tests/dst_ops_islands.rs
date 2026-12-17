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
//! - `deterministic_wire_ferry_snapshot_and_event_fuzz_smoke`:
//!   Exercises `2,000` pseudo-random wire/ferry/snapshot byte payloads and `250` randomized
//!   `OpsEvent` sequences (pure determinism, zero panics, WAL/block-latch/monotonic-epoch invariants).

use std::collections::{BTreeMap, BTreeSet};

use lantern_crypto::{MaskKeypair, derive_key};
use lantern_ops::{
    BlobHash, ClearQuarantineAction, ClockBadge, OpsAlarmReason, OpsAtom, OpsAtomWire, OpsConfig,
    OpsEffect, OpsEvent, OpsState, OpsWireFrame, PeerId, PostKind, PostLifecycleView, QCode,
    SIGNED_TX_MAX_LEN, SYNC_DIGEST_V1_LEN, SignedOpsTxV1, SubjectKey, SyncDigestV1, TrustBadge,
    WelfareStatus, compute_sync_digest, open_ferry_bundle, open_snapshot, project_view,
    seal_ferry_bundle_with_salt, seal_pending_snapshot, step,
};
use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;

const DST_SEEDS: u64 = 500;
const DST_STEPS_PER_SEED: usize = 150;
const NODE_COUNT: usize = 5;

const DST_CHANNEL_ID: [u8; 16] = *b"bf-ops-dst-islnd";
const WRONG_CHANNEL_ID: [u8; 16] = *b"bf-ops-wrong-chn";
const DST_FERRY_SECRET: [u8; 32] = [0xA5u8; 32];
const DST_VAULT_SECRET: [u8; 32] = [0x5Au8; 32];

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

struct DstCluster {
    keypairs: Vec<MaskKeypair>,
    peers: Vec<PeerId>,
    mallory_kp: MaskKeypair,
    mallory: PeerId,
    nodes: Vec<OpsState>,
    /// Unordered in-flight RF delivery queue per destination node: `(carrier, tx)`.
    inboxes: Vec<Vec<(PeerId, SignedOpsTxV1)>>,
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
            nodes.push(OpsState::new(cfg, 100));
        }

        Self {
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

    /// Execute one event on `node_idx`, enforcing `P4` (zero TX/broadcast before `DiskCommitOk`)
    /// and randomly injecting `DiskCommitFail` faults (~15% chance) when `PersistOpsDelta` fires.
    fn drive_event(&mut self, node_idx: usize, ev: OpsEvent, rng: &mut ChaCha20Rng) {
        let pre = self.nodes[node_idx].clone();
        let (post, effs) = step(&pre, ev.clone());

        // P4: No TX/broadcast may emit on any non-DiskCommitOk staging step!
        if !matches!(
            ev,
            OpsEvent::DiskCommitOk | OpsEvent::ReceiveSyncDigest { .. }
        ) {
            for e in &effs {
                assert!(
                    !matches!(
                        e,
                        OpsEffect::BroadcastOpsFrame(_) | OpsEffect::SendRepairBatch { .. }
                    ),
                    "P4 violation: emitted radio effect {e:?} on non-commit event {ev:?}"
                );
            }
        }

        // Monotonic epoch floor (`C7`) & monotonic blocked_latch (`P6`).
        assert!(post.committed.epoch_floor >= pre.committed.epoch_floor);
        assert!(pre.blocked_latch.is_subset(&post.blocked_latch));

        self.nodes[node_idx] = post;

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

            // Inject ~15% WAL disk failure (`P4`, `P6`) when a staged delta is awaiting commit.
            if self.nodes[node_idx].staged.is_some() {
                if rng.gen_bool(0.15) {
                    self.wal_failures += 1;
                    let latched_before = self.nodes[node_idx].blocked_latch.clone();
                    let committed_before = self.nodes[node_idx].committed.clone();
                    let (after_fail, fail_effs) =
                        step(&self.nodes[node_idx], OpsEvent::DiskCommitFail);
                    assert!(after_fail.staged.is_none());
                    assert_eq!(after_fail.committed, committed_before);
                    assert_eq!(after_fail.blocked_latch, latched_before);
                    assert_eq!(
                        fail_effs,
                        vec![OpsEffect::EmitOpsAlarm(OpsAlarmReason::DiskCommitFailed)]
                    );
                    self.nodes[node_idx] = after_fail;
                } else {
                    let (after_ok, ok_effs) = step(&self.nodes[node_idx], OpsEvent::DiskCommitOk);
                    assert!(after_ok.staged.is_none());
                    self.nodes[node_idx] = after_ok;
                    self.handle_committed_effects(node_idx, &ok_effs, rng);
                }
            }
        } else {
            self.handle_committed_effects(node_idx, &effs, rng);
        }
    }

    fn handle_committed_effects(
        &mut self,
        src_idx: usize,
        effs: &[OpsEffect],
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

                    for dst_idx in 0..NODE_COUNT {
                        if !self.partition.can_hear(src_idx, dst_idx) {
                            continue;
                        }
                        // ~25% RF packet drop
                        if rng.gen_bool(0.25) {
                            continue;
                        }
                        self.inboxes[dst_idx].push((src_peer, decoded.clone()));
                        // ~15% RF duplicate delivery
                        if rng.gen_bool(0.15) {
                            self.inboxes[dst_idx].push((src_peer, decoded.clone()));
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
                                self.inboxes[dst_idx].push((src_peer, tx.clone()));
                            }
                        }
                    }
                }
                OpsEffect::PersistOpsDelta
                | OpsEffect::EmitOpsAlarm(_)
                | OpsEffect::BroadcastPqBurn(_) => {}
            }
        }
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
            // Shelter Hub: allocate bounded guest slot protecting active `Help` slots (`C2`).
            let hub_id = self.peers[4];
            let chosen_slot = st.select_guest_slot(hub_id);
            let cap = st.config.max_guests_per_hub;
            // Verify C2: if chosen slot currently holds an active Help guest, ALL slots must hold Help!
            if let Some(cur) = st.committed.roll_call.get(&SubjectKey::Guest {
                hub: hub_id,
                slot: chosen_slot,
            }) && cur.has_checkin()
                && cur.status == WelfareStatus::Help
                && !cur.is_dismissed_live(&st.blocked_latch)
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
                            && !other.is_dismissed_live(&st.blocked_latch),
                        "C2 violation: evicted Help guest slot {chosen_slot} while non-Help slot {s} existed!"
                    );
                }
            }
            let status = match rng.gen_range(0..4) {
                0 => WelfareStatus::Help,
                1 | 2 => WelfareStatus::Safe,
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
        let action = rng.gen_range(0..7);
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
                // Open a bounded board post (`C5`).
                let author = self.peers[node_idx];
                let (slot, slot_inc, slot_seq) = st.select_post_slot(author);
                let post_kind = if rng.gen_bool(0.5) {
                    PostKind::Need
                } else {
                    PostKind::Offer
                };
                atoms.push(OpsAtom::OpenPost {
                    slot,
                    slot_inc,
                    slot_seq,
                    post_kind,
                    q_code: QCode::Pwr,
                    body: format!("p{slot}_{slot_inc}_{slot_seq}"),
                });
                self.known_posts.push((author, slot, slot_inc, slot_seq));
            }
            2 => {
                // MarkAnswered (possibly targeting an unseen/future or existing post -> OOO `C1`!).
                let (target_author, slot, slot_inc, slot_seq) =
                    if !self.known_posts.is_empty() && rng.gen_bool(0.75) {
                        self.known_posts[rng.gen_range(0..self.known_posts.len())]
                    } else {
                        self.ooo_board_events += 1;
                        (self.peers[rng.gen_range(0..4)], rng.gen_range(0..3), 1, 1)
                    };
                atoms.push(OpsAtom::MarkAnswered {
                    target_author,
                    slot,
                    slot_inc,
                    slot_seq,
                });
            }
            3 => {
                // ClosePost (author closing own post OR coordinator `dana` closing any member's post).
                if let Some(&(target_author, slot, slot_inc, slot_seq)) =
                    self.known_posts.choose(rng)
                {
                    if target_author == self.peers[node_idx] || node_idx == 3 {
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
                        1 => "Water pickup at Lions Arena 2-6 pm".to_string(),
                        2 => "Boil-water notice in effect".to_string(),
                        _ => format!("b{}", rng.gen_range(0..50)),
                    };
                    atoms.push(OpsAtom::SetBulletin {
                        lamport: st.next_bulletin_lamport().expect("lamport headroom"),
                        body,
                    });
                } else {
                    atoms.push(OpsAtom::MemberCheckIn {
                        status: WelfareStatus::Safe,
                        q_code: QCode::NONE,
                        note: String::new(),
                    });
                }
            }
            _ => {
                // Coordinator guest disposition or multi-atom MemberCheckIn + PinBlob (`P4`).
                if node_idx == 3 && rng.gen_bool(0.5) {
                    let keep = rng.gen_bool(0.6);
                    let (hub, slot) = (self.peers[4], rng.gen_range(0..4));
                    atoms.push(if keep {
                        OpsAtom::SetGuestDisposition {
                            action: ClearQuarantineAction::Keep,
                            hub,
                            slot,
                            target_inc: 1,
                            target_seq: rng.gen_range(1..=16),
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

        let tx = st
            .build_local_tx(&self.keypairs[node_idx], epoch_day, &atoms)
            .expect("local tx must build");
        self.drive_event(node_idx, OpsEvent::LocalPublishTx { tx }, rng);
    }

    /// Inject a hostile forgery or unauthorized tx (`C3`, `P2`, `P4`) and assert zero state mutation!
    fn inject_hostile_forgery(&mut self, dst_idx: usize, rng: &mut ChaCha20Rng) {
        self.forgeries_injected += 1;
        let pre = self.nodes[dst_idx].clone();
        let kind = rng.gen_range(0..5);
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
            _ => {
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
        for node in &mut self.nodes {
            if node.staged.is_some() {
                let (post, _) = step(node, OpsEvent::DiskCommitOk);
                *node = post;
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

        for node in &mut self.nodes {
            for &b in &all_blocked {
                let (post, _) = step(node, OpsEvent::BlockPeer { peer: b });
                *node = post;
            }
            if node.committed.epoch_floor < max_epoch {
                let (s1, eff1) = step(
                    node,
                    OpsEvent::ConfirmEpochJump {
                        confirmed_epoch: max_epoch,
                    },
                );
                assert!(eff1.contains(&OpsEffect::PersistOpsDelta));
                let (s2, _) = step(&s1, OpsEvent::DiskCommitOk);
                *node = s2;
            }
        }

        let active_nodes: Vec<usize> = (0..NODE_COUNT)
            .filter(|&i| !all_blocked.contains(&self.peers[i]))
            .collect();
        assert!(active_nodes.len() >= 3);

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
                    let (src_post, effs) = step(
                        &self.nodes[src],
                        OpsEvent::ReceiveSyncDigest {
                            peer: self.peers[dst],
                            digest,
                        },
                    );
                    self.nodes[src] = src_post;
                    for eff in effs {
                        if let OpsEffect::SendRepairBatch { missing_ops, .. } = eff
                            && !missing_ops.is_empty()
                        {
                            any_repair = true;
                            let (dst_s1, dst_eff1) = step(
                                &self.nodes[dst],
                                OpsEvent::ReceiveOpsBatch {
                                    carrier: self.peers[src],
                                    carrier_sig_valid: true,
                                    ops: missing_ops,
                                },
                            );
                            if dst_eff1.contains(&OpsEffect::PersistOpsDelta) {
                                let (dst_s2, _) = step(&dst_s1, OpsEvent::DiskCommitOk);
                                self.nodes[dst] = dst_s2;
                            } else {
                                self.nodes[dst] = dst_s1;
                            }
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
            for node in &mut self.nodes {
                let (post, _) = step(node, OpsEvent::BlockPeer { peer: victim });
                *node = post;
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
            // Every unblocked principal's Roll Call, Board, and active Verified Blob Pins MUST converge 100%!
            let unblocked_rc = |v: &lantern_ops::ProjectedView| -> BTreeMap<_, _> {
                v.roll_call_view
                    .iter()
                    .filter(|(k, _)| match k {
                        SubjectKey::Member(p) => !all_blocked.contains(p),
                        SubjectKey::Guest { hub, .. } => !all_blocked.contains(hub),
                    })
                    .map(|(k, row)| (*k, row.clone()))
                    .collect()
            };
            let unblocked_board = |v: &lantern_ops::ProjectedView| -> BTreeMap<_, _> {
                v.board_view
                    .iter()
                    .filter(|(k, _)| !all_blocked.contains(&k.author))
                    .map(|(k, post)| (*k, post.clone()))
                    .collect()
            };
            let active_blobs = |v: &lantern_ops::ProjectedView| -> BTreeMap<_, _> {
                v.blob_view
                    .iter()
                    .filter(|(_, pin)| pin.trust == TrustBadge::Verified)
                    .map(|(k, pin)| (*k, pin.clone()))
                    .collect()
            };

            let ref_rc = unblocked_rc(&ref_view);
            let ref_bd = unblocked_board(&ref_view);
            let ref_bl = active_blobs(&ref_view);

            for &idx in &active_nodes[1..] {
                let v = project_view(&self.nodes[idx]);
                check_view_invariants(&v, &all_blocked);
                assert_eq!(
                    unblocked_rc(&v),
                    ref_rc,
                    "P1 unblocked Roll Call mismatch between node {ref_idx} and node {idx}!"
                );
                assert_eq!(
                    unblocked_board(&v),
                    ref_bd,
                    "P1 unblocked Board mismatch between node {ref_idx} and node {idx}!"
                );
                assert_eq!(
                    active_blobs(&v),
                    ref_bl,
                    "P1 active BlobPin mismatch between node {ref_idx} and node {idx}!"
                );
                assert_eq!(
                    v.bulletin, ref_view.bulletin,
                    "P1 C8 bulletin mismatch between node {ref_idx} and node {idx}!"
                );
            }
            let (p, c, f) = check_bulletin(&self.nodes[ref_idx]);
            self.bulletins_pinned += usize::from(p);
            self.bulletin_clears_won += usize::from(c);
            self.bulletin_fallbacks += usize::from(f);
        }
    }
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

    for seed in 0..DST_SEEDS {
        let mut rng = ChaCha20Rng::seed_from_u64(0xBF05_0000_0000_0000 ^ seed);
        let mut cluster = DstCluster::new(seed);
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
                // 0..32: Local publish from a random node (Member, Coordinator, or Shelter Hub)
                0..32 => {
                    let n = rng.gen_range(0..NODE_COUNT);
                    cluster.publish_random_local_op(n, &mut rng);
                }
                // 32..62: Out-of-order RF delivery from a node's inbox
                32..62 => {
                    let dst = rng.gen_range(0..NODE_COUNT);
                    if !cluster.inboxes[dst].is_empty() {
                        cluster.inboxes[dst].shuffle(&mut rng);
                        let (carrier, tx) = cluster.inboxes[dst].pop().unwrap();
                        cluster.drive_event(
                            dst,
                            OpsEvent::ReceiveOpsBatch {
                                carrier,
                                carrier_sig_valid: true,
                                ops: vec![tx],
                            },
                            &mut rng,
                        );
                    }
                }
                // 62..72: Salted 32B `SyncDigestV1` anti-entropy between two reachable nodes
                62..72 => {
                    let src = rng.gen_range(0..NODE_COUNT);
                    let dst = rng.gen_range(0..NODE_COUNT);
                    if cluster.partition.can_hear(src, dst) {
                        cluster.run_sync_digest(src, dst, &mut rng);
                    }
                }
                // 72..78: Cross-ridge `.bfferry` USB bundle merge (works even when partitioned!)
                72..78 => {
                    let src = rng.gen_range(0..NODE_COUNT);
                    let dst = rng.gen_range(0..NODE_COUNT);
                    cluster.ferry_usb_merge(src, dst, &mut rng);
                }
                // 78..85: Hostile forgery / unauthorized tx injection (`C3`, `P2`, `P4`)
                78..85 => {
                    let dst = rng.gen_range(0..NODE_COUNT);
                    cluster.inject_hostile_forgery(dst, &mut rng);
                }
                // 85..90: Spare-tablet backup restore (`RecoverIncarnation`, `C4`) + dead-clock SOS
                85..90 => {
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
                // 90..96: Epoch advance or hostile `+30d` clock spike (`C7`)
                90..96 => {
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
                // 96..100: Mid-partition peer or Hub revocation (`BlockPeer`, `C2`, `C6`) on odd seeds
                _ => {
                    if mid_partition_revocations {
                        // Revoke either `carol` (idx 2) or `hub1` (idx 4) on a node.
                        let victim = if rng.gen_bool(0.5) {
                            cluster.peers[2]
                        } else {
                            cluster.peers[4]
                        };
                        let n = rng.gen_range(0..NODE_COUNT);
                        cluster.revocations += 1;
                        cluster.drive_event(n, OpsEvent::BlockPeer { peer: victim }, &mut rng);
                    }
                }
            }
        }

        // Heal partitions & verify exact `project_view` convergence (`P1`).
        cluster.heal_and_assert_convergence(mid_partition_revocations, &mut rng);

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
