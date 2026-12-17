//! **Round 8 DST — Fleet Management, Runtime Join, Heterogeneous Caps & Scale Stress**
//!
//! Deterministic simulation tests verifying leaderless clockless CRDT sync and multi-hub fleet
//! management across all 5 Round 8 scenarios:
//!
//! - **`R8-S1` (`FAQ-009` — Runtime Fleet Join & `deterministic_link_winner` Split-Brain):**
//!   3-hall `--init-fleet` (`A`, `B`, `C`, `StrictPqMac`) where Hub A has 0 committed ops and
//!   1-tap links a solo newcomer Hub D that already has committed ops (tested across multiple
//!   seeds covering both `D.pk > A.pk` and `D.pk < A.pk`, and both desk-tap orders). Verifies
//!   `HubBeaconV1.peer_count` + `deterministic_link_winner_with_peers` always pick Hub A, so A
//!   never splits off from B/C, D adopts & merges into the fleet channel preserving all local ops,
//!   and all 4 hubs converge cleanly.
//! - **`R8-S2` (`FAQ-002` — Heterogeneous `--max-guests` Across Synced Halls):**
//!   3-hall fleet configured with mismatched `--max-guests` (`128`, `1024`, `256`) under heavy
//!   guest churn past `320` slots, pinned `HELP` rows in high slots (`130`, `200`, `305`),
//!   high-slot `ClearQuarantine`, and anti-entropy repair syncs — verifies zero dropped `HELP`
//!   rows, bounded convergence, and zero endless digest flapping.
//! - **`R8-S3` (Mid-Flight `Adopt & Merge` + Concurrent Revocation / PQ Burn + 30% Loss + WAL Faults):**
//!   Two islands independently accumulating check-ins, Needs/Offers, and Official Notices, then
//!   1-tap linking while WAL write faults (`inject_disk_fail_next`) strike `adopt_and_merge_channel`
//!   and inbound frames, and while a third hub's `0x25` PQ burn & `BlockPeer` revocation arrive
//!   out of order under 30% deterministic packet loss.
//! - **`R8-S4` (Asymmetric Multi-Hop Valley Chain + Mixed `bridge`/`dm-only`/`sync-only` + `.bfferry`):**
//!   9-hub valley chain (`H0 ↔ H1 ↔ ... ↔ H8`) where hubs only hear immediate neighbors and a
//!   mountain-pass partition between `H4` and `H5` is crossed only by `.bfferry` sneakernet
//!   bundles, with mixed `Bridge` / `DmOnly` / `SyncOnly` radio modes — verifies mode filtering,
//!   Trickle suppression, full 9-hub convergence, and zero echo amplification.
//! - **`R8-S5` (Fleet Scale Stress — 32 Hubs, Full Roster):**
//!   Full 32-hall `--init-fleet` under rolling power cuts (vault reload from disk), dead-RTC
//!   `1970` (`epoch_day = 0`) reboots publishing `HELP` rows, 25% packet loss, and slot/bulletin
//!   churn — verifies 32-hub convergence, `op_log` compaction stability, and bounded WAL snapshots.

use std::collections::BTreeSet;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use lantern::lantern_vault::{
    LanternVaultPersistence, generate_fleet_kits, load_lantern_vault_with_session_key,
};
use lantern::ops_hub::{
    HubConfig, HubServerState, LinkOutcome, MeshCoreBridgeMode, UdpPeerTable,
    ingest_meshcore_event_with_mode, ingest_udp_datagram, trickle_listen_delay,
};
use lantern::ops_runtime::OpsRuntimeError;
use lantern_meshcore::meshcore::{MAX_RAW_PAYLOAD_LEN, MeshCoreEvent};
use lantern_ops::{
    ChannelAuthMode, ClearQuarantineAction, ClockBadge, GeoPoint, HubBeaconV1, HubLinkGrantV1,
    MAX_SNAPSHOT_PAYLOAD_LEN, OpsAtom, OpsEvent, OpsWireFrame, PeerId, PostKind, QCode, TrustBadge,
    Urgency, WelfareStatus, compute_sync_digest, decode_wire_frame_with_auth,
    deterministic_link_winner_with_peers, encode_tx_for_mtu_pq, project_view,
    seal_committed_snapshot,
};
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;

const EPOCH_DAY: u32 = 20_650;

struct FleetHub {
    hub_id: PeerId,
    preimage: [u8; 32],
    vault_path: PathBuf,
    key_hex: String,
    state: HubServerState,
    udp_addr: SocketAddr,
    udp_peers: UdpPeerTable,
}

fn build_fleet(test_tag: &str, halls: &[&str], seed: u64) -> (PathBuf, Vec<FleetHub>) {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let tmp = std::env::temp_dir().join(format!(
        "lantern_r8_{test_tag}_{}_{seed}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&tmp);
    let hall_strings: Vec<String> = halls.iter().map(|s| (*s).to_string()).collect();
    let kits = generate_fleet_kits(&tmp, "pine-ridge", &hall_strings, &mut rng).unwrap();
    assert_eq!(kits.len(), halls.len());

    let mut out = Vec::with_capacity(kits.len());
    for (idx, kit) in kits.into_iter().enumerate() {
        let vault_path = kit.dir.join("lantern.enc");
        let key_hex = fs::read_to_string(kit.dir.join("lantern.enc.key"))
            .unwrap()
            .trim()
            .to_string();
        let (vault, sk) = load_lantern_vault_with_session_key(&vault_path, &key_hex).unwrap();
        let ferry_secret = vault.channel_ferry_secret("pine-ridge").unwrap();
        let names = vault.build_petname_map();
        let rt = vault.load_ops_runtime("pine-ridge", EPOCH_DAY).unwrap();
        assert_eq!(
            rt.state.config.channel_auth_mode,
            ChannelAuthMode::StrictPqMac
        );
        let cfg = HubConfig::new("127.0.0.1:0".into(), None, &mut rng);
        let p = LanternVaultPersistence {
            vault,
            vault_path: vault_path.clone(),
            session_key: sk,
        };
        let mut hs = HubServerState::new(rt, names, cfg, EPOCH_DAY, Some(Box::new(p)));
        hs.set_ferry_secret(ferry_secret);
        let preimage: [u8; 32] = hex::decode(&kit.pq_burn_preimage_hex)
            .unwrap()
            .try_into()
            .unwrap();
        let udp_addr: SocketAddr = format!("10.88.0.{}:4980", idx + 1).parse().unwrap();
        out.push(FleetHub {
            hub_id: kit.hub_id,
            preimage,
            vault_path,
            key_hex,
            state: hs,
            udp_addr,
            udp_peers: UdpPeerTable::new(),
        });
    }
    (tmp, out)
}

fn build_solo_hub(
    dir: &std::path::Path,
    hall_name: &str,
    channel_slug: &str,
    udp_ip_last: u8,
    seed: u64,
) -> FleetHub {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let _ = fs::remove_dir_all(dir);
    let kits = generate_fleet_kits(dir, channel_slug, &[hall_name.to_string()], &mut rng).unwrap();
    let kit = kits.into_iter().next().unwrap();
    let vault_path = kit.dir.join("lantern.enc");
    let key_hex = fs::read_to_string(kit.dir.join("lantern.enc.key"))
        .unwrap()
        .trim()
        .to_string();
    let (vault, sk) = load_lantern_vault_with_session_key(&vault_path, &key_hex).unwrap();
    let ferry_secret = vault.channel_ferry_secret(channel_slug).unwrap();
    let names = vault.build_petname_map();
    let rt = vault.load_ops_runtime(channel_slug, EPOCH_DAY).unwrap();
    let cfg = HubConfig::new("127.0.0.1:0".into(), None, &mut rng);
    let p = LanternVaultPersistence {
        vault,
        vault_path: vault_path.clone(),
        session_key: sk,
    };
    let mut hs = HubServerState::new(rt, names, cfg, EPOCH_DAY, Some(Box::new(p)));
    hs.set_ferry_secret(ferry_secret);
    let preimage: [u8; 32] = hex::decode(&kit.pq_burn_preimage_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let udp_addr: SocketAddr = format!("10.88.1.{udp_ip_last}:4980").parse().unwrap();
    FleetHub {
        hub_id: kit.hub_id,
        preimage,
        vault_path,
        key_hex,
        state: hs,
        udp_addr,
        udp_peers: UdpPeerTable::new(),
    }
}

fn reload_hub_from_disk(hub: &mut FleetHub, epoch_day: u32, seed: u64) {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let (vault, sk) = load_lantern_vault_with_session_key(&hub.vault_path, &hub.key_hex).unwrap();
    let fid = hub.state.runtime.flock_id_hex.clone();
    let ferry_secret = vault.channel_ferry_secret(&fid).unwrap();
    let names = vault.build_petname_map();
    let rt = vault.load_ops_runtime(&fid, epoch_day).unwrap();
    let cfg = HubConfig::new("127.0.0.1:0".into(), None, &mut rng);
    let p = LanternVaultPersistence {
        vault,
        vault_path: hub.vault_path.clone(),
        session_key: sk,
    };
    let mut hs = HubServerState::new(rt, names, cfg, epoch_day, Some(Box::new(p)));
    hs.set_ferry_secret(ferry_secret);
    hub.state = hs;
}

fn publish_local(
    hub: &mut FleetHub,
    epoch_day: u32,
    atoms: &[OpsAtom],
) -> Result<Vec<Vec<u8>>, OpsRuntimeError> {
    let fid = hub.state.runtime.flock_id_hex.clone();
    let persistence = &mut hub.state.persistence;
    let (_tx, out_txs) = hub
        .state
        .runtime
        .publish_local_atoms(epoch_day, atoms, |pending| {
            if let Some(p) = persistence.as_mut() {
                p.save_pending_ops(&fid, pending)?;
            }
            Ok(())
        })?;
    let mac_key = hub.state.pq_channel_mac_key();
    let mut frames = Vec::new();
    for tx in out_txs {
        frames.extend(encode_tx_for_mtu_pq(
            &tx,
            MAX_RAW_PAYLOAD_LEN,
            mac_key.as_ref(),
        )?);
    }
    Ok(frames)
}

fn publish_guest_slot(
    hub: &mut FleetHub,
    epoch_day: u32,
    slot: u16,
    status: WelfareStatus,
    handle: &str,
    note: &str,
) -> Result<Vec<Vec<u8>>, OpsRuntimeError> {
    publish_local(
        hub,
        epoch_day,
        &[OpsAtom::GuestCheckIn {
            slot,
            status,
            handle: handle.to_string(),
            note: note.to_string(),
        }],
    )
}

fn publish_auto_guest(
    hub: &mut FleetHub,
    epoch_day: u32,
    status: WelfareStatus,
    handle: &str,
    note: &str,
) -> Result<(u16, Vec<Vec<u8>>), OpsRuntimeError> {
    let slot = hub.state.runtime.state.select_guest_slot(hub.hub_id);
    let frames = publish_guest_slot(hub, epoch_day, slot, status, handle, note)?;
    Ok((slot, frames))
}

fn deliver_rf_frame(
    hub: &mut FleetHub,
    raw: &[u8],
    mode: MeshCoreBridgeMode,
    use_trickle: bool,
    now: Instant,
) -> Result<Vec<Vec<u8>>, OpsRuntimeError> {
    let ev = MeshCoreEvent::RawDataPush {
        last_snr_quarter_db: 24,
        last_rssi_dbm: -82,
        payload: raw.to_vec(),
    };
    ingest_meshcore_event_with_mode(&mut hub.state, &ev, Some(0), mode, use_trickle, now)
}

fn run_pairwise_udp_anti_entropy(
    hubs: &mut [FleetHub],
    i: usize,
    j: usize,
    salt: u32,
    now: Instant,
) -> usize {
    let mut frames_sent = 0usize;
    let digest_i = hubs[i].state.encode_sync_digest(salt);
    let addr_i = hubs[i].udp_addr;
    let addr_j = hubs[j].udp_addr;
    let replies_j = ingest_udp_datagram(
        &mut hubs[j].state,
        &mut hubs[j].udp_peers,
        addr_i,
        &digest_i,
        salt.wrapping_add(3),
        now,
    )
    .unwrap();
    for (_dest, payload) in replies_j {
        frames_sent += 1;
        if let Ok(follow_i) = ingest_udp_datagram(
            &mut hubs[i].state,
            &mut hubs[i].udp_peers,
            addr_j,
            &payload,
            salt.wrapping_add(5),
            now,
        ) {
            for (_dest2, payload2) in follow_i {
                frames_sent += 1;
                if let Ok(follow_j) = ingest_udp_datagram(
                    &mut hubs[j].state,
                    &mut hubs[j].udp_peers,
                    addr_i,
                    &payload2,
                    salt.wrapping_add(7),
                    now,
                ) {
                    for (_dest3, payload3) in follow_j {
                        frames_sent += 1;
                        let _ = ingest_udp_datagram(
                            &mut hubs[i].state,
                            &mut hubs[i].udp_peers,
                            addr_j,
                            &payload3,
                            salt.wrapping_add(11),
                            now,
                        );
                    }
                }
            }
        }
    }
    let digest_j = hubs[j].state.encode_sync_digest(salt.wrapping_add(17));
    let replies_i = ingest_udp_datagram(
        &mut hubs[i].state,
        &mut hubs[i].udp_peers,
        addr_j,
        &digest_j,
        salt.wrapping_add(19),
        now,
    )
    .unwrap();
    for (_dest, payload) in replies_i {
        frames_sent += 1;
        if let Ok(follow_j) = ingest_udp_datagram(
            &mut hubs[j].state,
            &mut hubs[j].udp_peers,
            addr_i,
            &payload,
            salt.wrapping_add(23),
            now,
        ) {
            for (_dest2, payload2) in follow_j {
                frames_sent += 1;
                if let Ok(follow_i) = ingest_udp_datagram(
                    &mut hubs[i].state,
                    &mut hubs[i].udp_peers,
                    addr_j,
                    &payload2,
                    salt.wrapping_add(29),
                    now,
                ) {
                    for (_dest3, payload3) in follow_i {
                        frames_sent += 1;
                        let _ = ingest_udp_datagram(
                            &mut hubs[j].state,
                            &mut hubs[j].udp_peers,
                            addr_i,
                            &payload3,
                            salt.wrapping_add(31),
                            now,
                        );
                    }
                }
            }
        }
    }
    frames_sent
}

// ============================================================================
// R8-S1 (FAQ-009): Runtime Fleet Join & deterministic_link_winner Split-Brain
// ============================================================================

#[test]
fn dst_r8_s1_runtime_fleet_join_and_deterministic_link_winner_no_split_brain() {
    // Run across seeds covering both `D.pk > A.pk` and `D.pk < A.pk`, and both desk-tap orders!
    let mut saw_d_gt_a = false;
    let mut saw_d_lt_a = false;

    for (run_idx, seed) in [0x8101u64, 0x8102, 0x8103, 0x8104, 0x8105, 0x8106]
        .into_iter()
        .enumerate()
    {
        let (tmp, mut fleet) = build_fleet(
            &format!("s1_run{run_idx}"),
            &["Pine Ridge", "Oak School", "River Hall"],
            seed,
        );
        let solo_dir = tmp.join("newcomer_hilltop");
        let mut hub_d = build_solo_hub(&solo_dir, "Hilltop", "hilltop-solo", 99, seed ^ 0x5555);
        let now = Instant::now();

        let pk_a = fleet[0].hub_id;
        let pk_b = fleet[1].hub_id;
        let pk_c = fleet[2].hub_id;
        let pk_d = hub_d.hub_id;
        if pk_d > pk_a {
            saw_d_gt_a = true;
        } else {
            saw_d_lt_a = true;
        }

        let original_fleet_cid = fleet[0].state.runtime.state.config.channel_id;
        let original_fleet_ferry = fleet[0].state.ferry_secret.unwrap();

        // Hub A (in 3-hall fleet) has ZERO ops!
        assert!(fleet[0].state.runtime.state.committed.op_log.is_empty());

        // Newcomer Hub D (solo, peer_count == 0) ALREADY has committed ops!
        publish_guest_slot(
            &mut hub_d,
            EPOCH_DAY,
            0,
            WelfareStatus::Help,
            "Hilltop Nurse",
            "generator low fuel",
        )
        .unwrap();
        publish_local(
            &mut hub_d,
            EPOCH_DAY,
            &[OpsAtom::OpenPostV2 {
                slot: 0,
                slot_inc: 1,
                slot_seq: 1,
                post_kind: PostKind::Need,
                q_code: QCode::Pwr,
                urgency: Urgency::Urgent,
                confirmed: true,
                geo: Some(GeoPoint::new(4_420_000, -12_150_000).unwrap()),
                place: "Hilltop Gym".into(),
                body: "Need 20L diesel for backup gen".into(),
                contact: "CH 4".into(),
            }],
        )
        .unwrap();
        let bul_tx = hub_d
            .state
            .runtime
            .state
            .build_local_bulletin_tx(
                &hub_d.state.runtime.local_kp,
                EPOCH_DAY,
                "Hilltop open".into(),
            )
            .unwrap();
        let fid_d = hub_d.state.runtime.flock_id_hex.clone();
        let p_d = &mut hub_d.state.persistence;
        hub_d
            .state
            .runtime
            .drive_event_with_persist(OpsEvent::LocalPublishTx { tx: bul_tx }, |pending| {
                if let Some(p) = p_d.as_mut() {
                    p.save_pending_ops(&fid_d, pending)?;
                }
                Ok(())
            })
            .unwrap();
        assert!(!hub_d.state.runtime.state.committed.op_log.is_empty());

        // Exchange 0x23 HubBeaconV1 between A and D (must fit single 172B LoRa frame).
        let beacon_a_raw = fleet[0].state.build_hub_beacon().unwrap().encode().unwrap();
        let beacon_d_raw = hub_d.state.build_hub_beacon().unwrap().encode().unwrap();
        assert!(beacon_a_raw.len() <= MAX_RAW_PAYLOAD_LEN);
        assert!(beacon_d_raw.len() <= MAX_RAW_PAYLOAD_LEN);

        let dec_a = HubBeaconV1::decode(&beacon_a_raw).unwrap();
        let dec_d = HubBeaconV1::decode(&beacon_d_raw).unwrap();
        assert!(!dec_a.has_ops);
        assert_eq!(
            dec_a.peer_count, 2,
            "fleet hub A must advertise 2 paired peers"
        );
        assert!(dec_d.has_ops);
        assert_eq!(
            dec_d.peer_count, 0,
            "solo newcomer D must advertise 0 paired peers"
        );
        assert_eq!(
            deterministic_link_winner_with_peers(
                dec_a.peer_count,
                dec_a.has_ops,
                pk_a,
                dec_d.peer_count,
                dec_d.has_ops,
                pk_d,
            ),
            pk_a,
            "established fleet hub A must ALWAYS beat solo newcomer D even when A has 0 ops"
        );

        // Both hubs hear each other's beacons over RF.
        deliver_rf_frame(
            &mut fleet[0],
            &beacon_d_raw,
            MeshCoreBridgeMode::Bridge,
            false,
            now,
        )
        .unwrap();
        deliver_rf_frame(
            &mut hub_d,
            &beacon_a_raw,
            MeshCoreBridgeMode::Bridge,
            false,
            now,
        )
        .unwrap();

        // Alternate desk-tap order across runs: even runs A taps first, odd runs D taps first.
        if run_idx % 2 == 0 {
            let out_a = fleet[0]
                .state
                .approve_discovered_hub_link(pk_d, now)
                .unwrap();
            assert_eq!(out_a, LinkOutcome::LinkedAndSynced);
            let rf_a = fleet[0].state.drain_rf_control_frames();
            // Deliver A's grant to D before D taps -> D buffers grant until local approval.
            for f in &rf_a {
                deliver_rf_frame(&mut hub_d, f, MeshCoreBridgeMode::Bridge, false, now).unwrap();
            }
            let out_d = hub_d.state.approve_discovered_hub_link(pk_a, now).unwrap();
            assert_eq!(out_d, LinkOutcome::LinkedAndSynced);
        } else {
            let out_d = hub_d.state.approve_discovered_hub_link(pk_a, now).unwrap();
            assert_eq!(out_d, LinkOutcome::WaitingForPeer);
            let out_a = fleet[0]
                .state
                .approve_discovered_hub_link(pk_d, now)
                .unwrap();
            assert_eq!(out_a, LinkOutcome::LinkedAndSynced);
            let rf_a = fleet[0].state.drain_rf_control_frames();
            for f in &rf_a {
                let replies =
                    deliver_rf_frame(&mut hub_d, f, MeshCoreBridgeMode::Bridge, false, now)
                        .unwrap();
                for r in replies {
                    deliver_rf_frame(&mut fleet[0], &r, MeshCoreBridgeMode::Bridge, false, now)
                        .unwrap();
                }
            }
        }

        // CRITICAL INVARIANT (FAQ-009): Hub A MUST NOT split off from B and C!
        assert_eq!(
            fleet[0].state.runtime.state.config.channel_id, original_fleet_cid,
            "Hub A must stay on original fleet channel_id"
        );
        assert_eq!(
            fleet[0].state.ferry_secret,
            Some(original_fleet_ferry),
            "Hub A must keep original fleet ferry_secret"
        );
        assert!(fleet[0].state.runtime.state.config.members.contains(&pk_b));
        assert!(fleet[0].state.runtime.state.config.members.contains(&pk_c));
        assert!(fleet[0].state.runtime.state.config.members.contains(&pk_d));

        // Newcomer Hub D MUST have adopted the fleet channel and re-signed all 3 local ops!
        assert_eq!(
            hub_d.state.runtime.state.config.channel_id,
            original_fleet_cid
        );
        assert_eq!(hub_d.state.ferry_secret, Some(original_fleet_ferry));
        assert_eq!(
            hub_d.state.runtime.state.committed.op_log.len(),
            3,
            "D must preserve guest HELP, Need post, and Official Notice after Adopt & Merge"
        );

        // Drain D's eager frames to A (0x26-wrapped, accepted by StrictPqMac Hub A!).
        let eager_d = hub_d.state.drain_eager_rf_frames(MAX_RAW_PAYLOAD_LEN);
        for f in eager_d {
            deliver_rf_frame(&mut fleet[0], &f, MeshCoreBridgeMode::Bridge, false, now).unwrap();
        }
        // Hub B and C still sync normally with A on the original fleet channel.
        let b_frames = publish_guest_slot(
            &mut fleet[1],
            EPOCH_DAY,
            0,
            WelfareStatus::Safe,
            "Oak Parent",
            "at gym",
        )
        .unwrap();
        for f in &b_frames {
            deliver_rf_frame(&mut fleet[0], f, MeshCoreBridgeMode::Bridge, false, now).unwrap();
            deliver_rf_frame(&mut fleet[2], f, MeshCoreBridgeMode::Bridge, false, now).unwrap();
        }

        // Now B and C also 1-tap link D via beacons so the full 4-hub fleet shares all ops.
        let beacon_d_fleet = hub_d.state.build_hub_beacon().unwrap().encode().unwrap();
        for b_or_c in [1usize, 2] {
            let beacon_peer = fleet[b_or_c]
                .state
                .build_hub_beacon()
                .unwrap()
                .encode()
                .unwrap();
            deliver_rf_frame(
                &mut fleet[b_or_c],
                &beacon_d_fleet,
                MeshCoreBridgeMode::Bridge,
                false,
                now,
            )
            .unwrap();
            deliver_rf_frame(
                &mut hub_d,
                &beacon_peer,
                MeshCoreBridgeMode::Bridge,
                false,
                now,
            )
            .unwrap();
            let _ = fleet[b_or_c]
                .state
                .approve_discovered_hub_link(pk_d, now)
                .unwrap();
            // Authorize B/C on D as well (already on same channel_id; no channel switch needed).
            let mut members = hub_d.state.runtime.state.config.members.clone();
            let mut coords = hub_d.state.runtime.state.config.coordinators.clone();
            let mut relays = hub_d.state.runtime.state.config.hub_relays.clone();
            let pid = fleet[b_or_c].hub_id;
            members.insert(pid);
            coords.insert(pid);
            relays.insert(pid);
            hub_d
                .state
                .runtime
                .drive_event_with_persist(
                    OpsEvent::ConfigureRoster {
                        members,
                        coordinators: coords,
                        hub_relays: relays,
                    },
                    |_| Ok(()),
                )
                .unwrap();
        }

        // Anti-entropy sync across all 4 hubs -> 100% convergence!
        fleet.push(hub_d);
        for round in 0..4u32 {
            for i in 0..fleet.len() {
                for j in (i + 1)..fleet.len() {
                    run_pairwise_udp_anti_entropy(
                        &mut fleet,
                        i,
                        j,
                        100 + round * 31 + i as u32,
                        now,
                    );
                }
            }
        }

        let v0 = project_view(&fleet[0].state.runtime.state);
        let d0 = compute_sync_digest(&fleet[0].state.runtime.state, 777).bucket_digests;
        assert!(
            v0.roll_call_sorted
                .iter()
                .any(|c| c.handle == "Hilltop Nurse" && c.status == WelfareStatus::Help)
        );
        assert!(v0.roll_call_sorted.iter().any(|c| c.handle == "Oak Parent"));
        assert!(
            v0.board_sorted
                .iter()
                .any(|p| p.body.contains("20L diesel"))
        );
        for h in &fleet[1..] {
            assert_eq!(
                project_view(&h.state.runtime.state),
                v0,
                "all 4 hubs must converge after runtime fleet join"
            );
            assert_eq!(
                compute_sync_digest(&h.state.runtime.state, 777).bucket_digests,
                d0,
                "all 4 hubs must have identical SyncDigestV1 bucket_digests"
            );
        }

        let _ = fs::remove_dir_all(&tmp);
    }

    assert!(
        saw_d_gt_a && saw_d_lt_a,
        "must exercise both D.pk > A.pk and D.pk < A.pk"
    );
}

// ============================================================================
// R8-S2 (FAQ-002): Heterogeneous --max-guests Across Synced Halls
// ============================================================================

#[test]
fn dst_r8_s2_heterogeneous_max_guests_churn_pinned_help_no_flapping() {
    let (tmp, mut hubs) = build_fleet(
        "s2_hetero_guests",
        &["Pine Ridge", "Oak School", "River Hall"],
        0x8201,
    );
    let now = Instant::now();

    // Configure mismatched `--max-guests`: 128 vs 1024 vs 256!
    // Detach per-tx disk fsync during the 740+ op churn burst so CI stays fast (disk WAL +
    // power-cut reload are already hammered in S1, S3, S4, and S5).
    for h in &mut hubs {
        h.state.persistence = None;
    }
    hubs[0].state.runtime.state.config.max_guests_per_hub = 128;
    hubs[1].state.runtime.state.config.max_guests_per_hub = 1024;
    hubs[2].state.runtime.state.config.max_guests_per_hub = 256;

    // 1. Heavy guest churn on Hub 0 (cap 128): 160 check-ins including 10 pinned HELP rows.
    let mut hub0_help_slots = BTreeSet::new();
    for i in 0..160u16 {
        let is_help = i < 10;
        let status = if is_help {
            WelfareStatus::Help
        } else {
            WelfareStatus::Safe
        };
        let (slot, _frames) = publish_auto_guest(
            &mut hubs[0],
            EPOCH_DAY,
            status,
            &format!("PR-Guest-{i}"),
            if is_help { "needs insulin" } else { "ok" },
        )
        .unwrap();
        assert!(
            slot < 128,
            "Hub 0 local slot allocation must stay strictly within its local --max-guests=128"
        );
        if is_help {
            hub0_help_slots.insert(slot);
        }
    }

    // 2. Heavy guest churn on Hub 1 (cap 1024): 320 guests well past Hub 0's 128 and Hub 2's 256!
    // Include pinned HELP rows at low and high slots: 5, 130, 200, 305.
    let high_help_slots = [5u16, 130, 200, 305];
    for slot in 0..320u16 {
        let is_help = high_help_slots.contains(&slot);
        let status = if is_help {
            WelfareStatus::Help
        } else if slot % 3 == 0 {
            WelfareStatus::Away
        } else {
            WelfareStatus::Safe
        };
        publish_guest_slot(
            &mut hubs[1],
            EPOCH_DAY,
            slot,
            status,
            &format!("Oak-Guest-{slot}"),
            if is_help {
                "SOS high slot"
            } else {
                "checked in"
            },
        )
        .unwrap();
    }

    // 3. Churn on Hub 2 (cap 256): 265 check-ins including a HELP row at slot 250.
    for slot in 0..256u16 {
        let is_help = slot == 250;
        publish_guest_slot(
            &mut hubs[2],
            EPOCH_DAY,
            slot,
            if is_help {
                WelfareStatus::Help
            } else {
                WelfareStatus::Safe
            },
            &format!("River-Guest-{slot}"),
            if is_help { "SOS river 250" } else { "ok" },
        )
        .unwrap();
    }
    // 10 more check-ins on Hub 2 to trigger local slot recycling without evicting slot 250 HELP!
    for extra in 0..10u16 {
        let (slot, _) = publish_auto_guest(
            &mut hubs[2],
            EPOCH_DAY,
            WelfareStatus::Safe,
            &format!("River-Extra-{extra}"),
            "ok",
        )
        .unwrap();
        assert!(slot < 256);
        assert_ne!(slot, 250, "Hub 2 must never evict active HELP slot 250");
    }

    // Also test a coordinator ClearQuarantine on a high slot (305 > 128) on Hub 1.
    let hub1_id = hubs[1].hub_id;
    publish_local(
        &mut hubs[1],
        EPOCH_DAY,
        &[OpsAtom::ClearQuarantine {
            action: ClearQuarantineAction::Keep,
            hub: hub1_id,
            slot: 305,
        }],
    )
    .unwrap();

    // 4. Anti-entropy repair syncs across all 3 hubs over UDP + RF.
    let mut converged_round = None;
    for round in 0..8u32 {
        let salt = 500 + round * 13;
        let mut sent = 0usize;
        sent += run_pairwise_udp_anti_entropy(&mut hubs, 0, 1, salt, now);
        sent += run_pairwise_udp_anti_entropy(&mut hubs, 1, 2, salt + 1, now);
        sent += run_pairwise_udp_anti_entropy(&mut hubs, 0, 2, salt + 2, now);
        let d0 = compute_sync_digest(&hubs[0].state.runtime.state, 999).bucket_digests;
        let d1 = compute_sync_digest(&hubs[1].state.runtime.state, 999).bucket_digests;
        let d2 = compute_sync_digest(&hubs[2].state.runtime.state, 999).bucket_digests;
        if d0 == d1 && d1 == d2 && sent == 0 {
            converged_round = Some(round);
            break;
        }
    }
    assert!(
        converged_round.is_some(),
        "heterogeneous --max-guests fleet must converge in bounded rounds with zero flapping"
    );

    // 5. Verify zero dropped HELP rows on Hub 0 (cap 128), Hub 1 (cap 1024), and Hub 2 (cap 256)!
    let view0 = project_view(&hubs[0].state.runtime.state);
    let view1 = project_view(&hubs[1].state.runtime.state);
    let view2 = project_view(&hubs[2].state.runtime.state);
    assert_eq!(view0, view1);
    assert_eq!(view1, view2);

    // Every high-slot HELP row from Hub 1 (including 130, 200, 305 > 128) must be live on Hub 0!
    for &slot in &high_help_slots {
        let name = format!("Oak-Guest-{slot}");
        assert!(
            view0
                .roll_call_sorted
                .iter()
                .any(|r| r.handle == name && r.status == WelfareStatus::Help),
            "Hub 0 (--max-guests=128) must retain Hub 1's HELP guest in slot {slot}"
        );
    }
    // Hub 2's HELP row in slot 250 (> 128) must be live on Hub 0!
    assert!(
        view0
            .roll_call_sorted
            .iter()
            .any(|r| r.handle == "River-Guest-250" && r.status == WelfareStatus::Help)
    );
    // All 10 of Hub 0's pinned HELP rows must survive Hub 0's local churn!
    let pr_helps = view0
        .roll_call_sorted
        .iter()
        .filter(|r| r.handle.starts_with("PR-Guest-") && r.status == WelfareStatus::Help)
        .count();
    assert_eq!(pr_helps, hub0_help_slots.len());

    // 6. Verify ZERO endless digest flapping: fresh-salt digests produce 0 repair frames!
    let later = now + Duration::from_secs(700);
    for round in 0..3u32 {
        let sent = run_pairwise_udp_anti_entropy(&mut hubs, 0, 1, 9000 + round, later)
            + run_pairwise_udp_anti_entropy(&mut hubs, 1, 2, 9100 + round, later)
            + run_pairwise_udp_anti_entropy(&mut hubs, 0, 2, 9200 + round, later);
        assert_eq!(
            sent, 0,
            "converged heterogeneous fleet must emit 0 repair frames (no digest flapping)"
        );
    }

    let _ = fs::remove_dir_all(&tmp);
}

// ============================================================================
// R8-S3: Mid-Flight Adopt & Merge + Concurrent Revocation / PQ Burn + 30% Loss + WAL Faults
// ============================================================================

#[test]
fn dst_r8_s3_mid_flight_adopt_merge_concurrent_revocation_pq_burn_loss_and_wal_faults() {
    let mut rng = ChaCha20Rng::seed_from_u64(0x8301);
    let (tmp, mut island1) = build_fleet("s3_merge_burn", &["Pine Ridge", "River Hall"], 0x8301);
    let solo_dir = tmp.join("island2_oak");
    let mut hub_b = build_solo_hub(&solo_dir, "Oak School", "oak-island", 55, 0x8302);
    let now = Instant::now();

    let pk_a = island1[0].hub_id;
    let pk_c = island1[1].hub_id;
    let pk_b = hub_b.hub_id;
    let burn_preimage_c = island1[1].preimage;

    // 1. Both islands independently accumulate check-ins, Needs/Offers, and Official Notices.
    let a_f1 = publish_guest_slot(
        &mut island1[0],
        EPOCH_DAY,
        0,
        WelfareStatus::Help,
        "PR Elder",
        "oxygen tank",
    )
    .unwrap();
    let a_f2 = publish_local(
        &mut island1[0],
        EPOCH_DAY,
        &[OpsAtom::OpenPostV2 {
            slot: 0,
            slot_inc: 1,
            slot_seq: 1,
            post_kind: PostKind::Offer,
            q_code: QCode::H2o,
            urgency: Urgency::Standard,
            confirmed: true,
            geo: None,
            place: "Pine Ridge Hall".into(),
            body: "500L potable water available".into(),
            contact: "Front desk".into(),
        }],
    )
    .unwrap();
    let a_bul = island1[0]
        .state
        .runtime
        .state
        .build_local_bulletin_tx(
            &island1[0].state.runtime.local_kp,
            EPOCH_DAY,
            "Bridge closed; use North road".into(),
        )
        .unwrap();
    let fid_a = island1[0].state.runtime.flock_id_hex.clone();
    {
        let h = &mut island1[0];
        let p_a = &mut h.state.persistence;
        h.state
            .runtime
            .drive_event_with_persist(OpsEvent::LocalPublishTx { tx: a_bul }, |pending| {
                if let Some(p) = p_a.as_mut() {
                    p.save_pending_ops(&fid_a, pending)?;
                }
                Ok(())
            })
            .unwrap();
    }

    // Hub C (later compromised) also publishes a guest check-in and bulletin on Island 1.
    let c_f1 = publish_guest_slot(
        &mut island1[1],
        EPOCH_DAY,
        0,
        WelfareStatus::Safe,
        "River Guest 1",
        "arrived",
    )
    .unwrap();
    let c_bul = island1[1]
        .state
        .runtime
        .state
        .build_local_bulletin_tx(
            &island1[1].state.runtime.local_kp,
            EPOCH_DAY,
            "River Hall notice (will be burned)".into(),
        )
        .unwrap();
    let fid_c = island1[1].state.runtime.flock_id_hex.clone();
    {
        let h = &mut island1[1];
        let p_c = &mut h.state.persistence;
        h.state
            .runtime
            .drive_event_with_persist(OpsEvent::LocalPublishTx { tx: c_bul.clone() }, |pending| {
                if let Some(p) = p_c.as_mut() {
                    p.save_pending_ops(&fid_c, pending)?;
                }
                Ok(())
            })
            .unwrap();
    }
    let mac_key_1 = island1[1].state.pq_channel_mac_key();
    let c_bul_frames =
        encode_tx_for_mtu_pq(&c_bul, MAX_RAW_PAYLOAD_LEN, mac_key_1.as_ref()).unwrap();
    for f in c_f1.iter().chain(c_bul_frames.iter()) {
        deliver_rf_frame(&mut island1[0], f, MeshCoreBridgeMode::Bridge, false, now).unwrap();
    }
    for f in a_f1.iter().chain(a_f2.iter()) {
        deliver_rf_frame(&mut island1[1], f, MeshCoreBridgeMode::Bridge, false, now).unwrap();
    }

    // Island 2 (Hub B) accumulates its own guest check-in, Need post, and Official Notice.
    publish_guest_slot(
        &mut hub_b,
        EPOCH_DAY,
        0,
        WelfareStatus::Help,
        "Oak Child",
        "asthma inhaler",
    )
    .unwrap();
    publish_local(
        &mut hub_b,
        EPOCH_DAY,
        &[OpsAtom::OpenPostV2 {
            slot: 0,
            slot_inc: 1,
            slot_seq: 1,
            post_kind: PostKind::Need,
            q_code: QCode::Med,
            urgency: Urgency::Emergency,
            confirmed: true,
            geo: None,
            place: "Oak School Nurse".into(),
            body: "Albuterol inhaler needed".into(),
            contact: "Desk".into(),
        }],
    )
    .unwrap();
    let b_bul = hub_b
        .state
        .runtime
        .state
        .build_local_bulletin_tx(
            &hub_b.state.runtime.local_kp,
            EPOCH_DAY,
            "Oak School triage open".into(),
        )
        .unwrap();
    let fid_b = hub_b.state.runtime.flock_id_hex.clone();
    {
        let p_b = &mut hub_b.state.persistence;
        hub_b
            .state
            .runtime
            .drive_event_with_persist(OpsEvent::LocalPublishTx { tx: b_bul }, |pending| {
                if let Some(p) = p_b.as_mut() {
                    p.save_pending_ops(&fid_b, pending)?;
                }
                Ok(())
            })
            .unwrap();
    }

    // 2. Discover & approve 1-tap link between Hub A (fleet) and Hub B (solo).
    let beacon_a = island1[0]
        .state
        .build_hub_beacon()
        .unwrap()
        .encode()
        .unwrap();
    let beacon_b = hub_b.state.build_hub_beacon().unwrap().encode().unwrap();
    deliver_rf_frame(
        &mut island1[0],
        &beacon_b,
        MeshCoreBridgeMode::Bridge,
        false,
        now,
    )
    .unwrap();
    deliver_rf_frame(
        &mut hub_b,
        &beacon_a,
        MeshCoreBridgeMode::Bridge,
        false,
        now,
    )
    .unwrap();

    assert_eq!(
        hub_b.state.approve_discovered_hub_link(pk_a, now).unwrap(),
        LinkOutcome::WaitingForPeer
    );
    assert_eq!(
        island1[0]
            .state
            .approve_discovered_hub_link(pk_b, now)
            .unwrap(),
        LinkOutcome::LinkedAndSynced
    );
    let grant_frames = island1[0].state.drain_rf_control_frames();
    let grant_frame = grant_frames
        .iter()
        .find(|f| HubLinkGrantV1::decode(f).is_ok())
        .expect("Hub A must emit HubLinkGrantV1")
        .clone();

    // 3. Inject a WAL write fault DURING Hub B's first Adopt & Merge!
    let pre_merge_cid = hub_b.state.runtime.state.config.channel_id;
    let pre_merge_ops = hub_b.state.runtime.state.committed.op_log.len();
    hub_b.state.runtime.inject_disk_fail_next = true;
    let err = deliver_rf_frame(
        &mut hub_b,
        &grant_frame,
        MeshCoreBridgeMode::Bridge,
        false,
        now,
    );
    assert!(
        err.is_err(),
        "injected WAL write fault must fail adopt_and_merge_channel cleanly"
    );
    assert_eq!(
        hub_b.state.runtime.state.config.channel_id, pre_merge_cid,
        "P4: failed adopt_and_merge must roll back channel_id atomically"
    );
    assert_eq!(
        hub_b.state.runtime.state.committed.op_log.len(),
        pre_merge_ops,
        "P4: failed adopt_and_merge must preserve pre-migration op_log"
    );
    assert!(
        hub_b
            .state
            .drain_eager_rf_frames(MAX_RAW_PAYLOAD_LEN)
            .is_empty(),
        "P4: failed adopt_and_merge must emit zero premature RF frames"
    );

    // 4. Concurrently: Hub C is compromised! Hub A triggers 0x25 PQ Burn for C, while C keeps
    //    injecting post-burn malicious ops AND Hub B retries Adopt & Merge under 30% packet loss!
    assert!(matches!(
        island1[0]
            .state
            .trigger_local_pq_burn(pk_c, burn_preimage_c, now),
        lantern::ops_hub::PqBurnOutcome::Applied(_)
    ));
    assert!(island1[0].state.runtime.state.blocked_latch.contains(&pk_c));

    // Stolen Hub C emits post-burn forged/stolen-key check-ins & bulletin.
    let c_post_burn = publish_guest_slot(
        &mut island1[1],
        EPOCH_DAY,
        9,
        WelfareStatus::Help,
        "SPOOFED SOS",
        "stolen hub C post-burn",
    )
    .unwrap();

    // Retry Hub B's Adopt & Merge (succeeds now that disk recovered!).
    let b_adopt_replies = deliver_rf_frame(
        &mut hub_b,
        &grant_frame,
        MeshCoreBridgeMode::Bridge,
        false,
        now,
    )
    .unwrap();
    assert_eq!(
        hub_b.state.runtime.state.config.channel_id,
        island1[0].state.runtime.state.config.channel_id
    );
    // Hub B also blocks C via local BlockPeer (simulating out-of-order coordinator revocation).
    let fid_b2 = hub_b.state.runtime.flock_id_hex.clone();
    {
        let p_b = &mut hub_b.state.persistence;
        hub_b
            .state
            .runtime
            .drive_event_with_persist(OpsEvent::BlockPeer { peer: pk_c }, |pending| {
                if let Some(p) = p_b.as_mut() {
                    p.save_pending_ops(&fid_b2, pending)?;
                }
                Ok(())
            })
            .unwrap();
    }

    // 5. Simulate hostile RF/UDP exchange between A, B, and stolen C under 30% packet loss + WAL faults!
    let mut in_flight: Vec<(usize, Vec<u8>)> = Vec::new();
    for f in b_adopt_replies {
        in_flight.push((0, f));
    }
    for f in hub_b.state.drain_eager_rf_frames(MAX_RAW_PAYLOAD_LEN) {
        in_flight.push((0, f));
    }
    for f in &c_post_burn {
        in_flight.push((0, f.clone()));
        in_flight.push((1, f.clone()));
    }

    // Deliver initial burst with 30% loss and occasional WAL write fault on receiver.
    let mut injected_rx_faults = 0usize;
    for (dest, frame) in in_flight {
        if rng.gen_bool(0.30) {
            continue;
        }
        let target = if dest == 0 {
            &mut island1[0]
        } else {
            &mut hub_b
        };
        if injected_rx_faults < 2 && rng.gen_bool(0.25) {
            target.state.runtime.inject_disk_fail_next = true;
            injected_rx_faults += 1;
        }
        let _ = deliver_rf_frame(target, &frame, MeshCoreBridgeMode::Bridge, false, now);
    }

    // Run anti-entropy repair rounds between A and B under 30% packet loss until convergence.
    let mut pair = [island1.remove(0), hub_b];
    for round in 0..24u32 {
        let salt = 3000 + round * 7;
        for (src, dst) in [(0usize, 1usize), (1, 0)] {
            let dig = pair[src].state.encode_sync_digest(salt + src as u32);
            if rng.gen_bool(0.30) {
                continue;
            }
            let src_addr = pair[src].udp_addr;
            let dst_addr = pair[dst].udp_addr;
            let replies = {
                let hd = &mut pair[dst];
                ingest_udp_datagram(
                    &mut hd.state,
                    &mut hd.udp_peers,
                    src_addr,
                    &dig,
                    salt + 100 + dst as u32,
                    now,
                )
            };
            if let Ok(replies) = replies {
                for (_dest, payload) in replies {
                    if !rng.gen_bool(0.30) {
                        let follow = {
                            let hs = &mut pair[src];
                            ingest_udp_datagram(
                                &mut hs.state,
                                &mut hs.udp_peers,
                                dst_addr,
                                &payload,
                                salt + 200 + src as u32,
                                now,
                            )
                        };
                        if let Ok(follow) = follow {
                            for (_dest2, payload2) in follow {
                                if !rng.gen_bool(0.30) {
                                    let follow2 = {
                                        let hd = &mut pair[dst];
                                        ingest_udp_datagram(
                                            &mut hd.state,
                                            &mut hd.udp_peers,
                                            src_addr,
                                            &payload2,
                                            salt + 300 + dst as u32,
                                            now,
                                        )
                                    };
                                    if let Ok(follow2) = follow2 {
                                        for (_dest3, payload3) in follow2 {
                                            if !rng.gen_bool(0.30) {
                                                let hs = &mut pair[src];
                                                let _ = ingest_udp_datagram(
                                                    &mut hs.state,
                                                    &mut hs.udp_peers,
                                                    dst_addr,
                                                    &payload3,
                                                    salt + 400 + src as u32,
                                                    now,
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        // Also keep injecting stolen Hub C's post-burn frames!
        for f in &c_post_burn {
            let _ = deliver_rf_frame(&mut pair[0], f, MeshCoreBridgeMode::Bridge, false, now);
            let _ = deliver_rf_frame(&mut pair[1], f, MeshCoreBridgeMode::Bridge, false, now);
        }
        if project_view(&pair[0].state.runtime.state) == project_view(&pair[1].state.runtime.state)
        {
            break;
        }
    }

    // Verify full convergence of A and B on live data, plus complete containment of burned C!
    let va = project_view(&pair[0].state.runtime.state);
    let vb = project_view(&pair[1].state.runtime.state);
    // Both A and B have PR Elder (HELP), Oak Child (HELP), 500L water Offer, Albuterol Need!
    for (label, v) in [("Hub A", &va), ("Hub B", &vb)] {
        assert!(
            v.roll_call_sorted
                .iter()
                .any(|c| c.handle == "PR Elder" && c.status == WelfareStatus::Help),
            "{label} missing PR Elder"
        );
        assert!(
            v.roll_call_sorted
                .iter()
                .any(|c| c.handle == "Oak Child" && c.status == WelfareStatus::Help),
            "{label} missing Oak Child"
        );
        assert!(
            v.board_sorted
                .iter()
                .any(|p| p.body.contains("500L potable water")),
            "{label} missing Offer post"
        );
        assert!(
            v.board_sorted
                .iter()
                .any(|p| p.body.contains("Albuterol inhaler")),
            "{label} missing Need post"
        );
        // Zero post-burn ops from stolen Hub C!
        assert!(
            !v.roll_call_sorted.iter().any(|c| c.handle == "SPOOFED SOS"),
            "{label} must reject post-burn ops from C"
        );
        // Burned Hub C's bulletin must NOT win!
        if let Some(ref b) = v.bulletin {
            assert!(
                !b.body.contains("will be burned"),
                "{label} must fall back from burned Hub C's bulletin"
            );
        }
    }
    // On Hub A (which had C's pre-burn guest), C's prior guest row is quarantined (`C2`).
    let river_guest = va
        .roll_call_sorted
        .iter()
        .find(|c| c.handle == "River Guest 1")
        .expect("prior guest row stays visible as Quarantined");
    assert_eq!(river_guest.trust, TrustBadge::Quarantined);

    // Power-cut reload verification on both A and B (`P4`).
    reload_hub_from_disk(&mut pair[0], EPOCH_DAY, 0x8390);
    reload_hub_from_disk(&mut pair[1], EPOCH_DAY, 0x8391);
    assert!(pair[0].state.runtime.state.blocked_latch.contains(&pk_c));
    assert!(pair[1].state.runtime.state.blocked_latch.contains(&pk_c));
    assert_eq!(project_view(&pair[0].state.runtime.state), va);
    assert_eq!(project_view(&pair[1].state.runtime.state), vb);

    let _ = fs::remove_dir_all(&tmp);
}

// ============================================================================
// R8-S4: Asymmetric Multi-Hop Valley Chain + Mixed Modes + Trickle + .bfferry
// ============================================================================

#[test]
fn dst_r8_s4_asymmetric_multihop_valley_chain_mixed_modes_trickle_and_bfferry() {
    let mut rng = ChaCha20Rng::seed_from_u64(0x8401);
    let halls = [
        "Valley-0", "Valley-1", "Valley-2", "Valley-3", "Valley-4", "Valley-5", "Valley-6",
        "Valley-7", "Valley-8",
    ];
    let (tmp, mut hubs) = build_fleet("s4_valley_chain", &halls, 0x8401);
    let modes = [
        MeshCoreBridgeMode::Bridge,   // H0
        MeshCoreBridgeMode::DmOnly,   // H1
        MeshCoreBridgeMode::SyncOnly, // H2
        MeshCoreBridgeMode::Bridge,   // H3
        MeshCoreBridgeMode::DmOnly,   // H4 (west side of mountain pass)
        MeshCoreBridgeMode::SyncOnly, // H5 (east side of mountain pass)
        MeshCoreBridgeMode::Bridge,   // H6
        MeshCoreBridgeMode::DmOnly,   // H7
        MeshCoreBridgeMode::SyncOnly, // H8
    ];
    let mut now = Instant::now();

    // 1. Verify mixed radio mode filtering (`Bridge` vs `DmOnly` vs `SyncOnly`)!
    let ch_msg = MeshCoreEvent::ChannelMsgRecv {
        channel_idx: 0,
        path_len: 0,
        txt_type: 0,
        timestamp: 1000,
        text: "Alice: HELP water at Creek".into(),
    };
    let dm_msg = MeshCoreEvent::ContactMsgRecv {
        pubkey_prefix: [0xAB, 0xCD, 0xEF, 0x11, 0x22, 0x33],
        path_len: 0,
        txt_type: 0,
        timestamp: 1001,
        text: "SAFE at ridge".into(),
    };
    // H0 (Bridge): accepts both ChannelMsgRecv and ContactMsgRecv
    ingest_meshcore_event_with_mode(&mut hubs[0].state, &ch_msg, Some(0), modes[0], true, now)
        .unwrap();
    ingest_meshcore_event_with_mode(&mut hubs[0].state, &dm_msg, Some(0), modes[0], true, now)
        .unwrap();
    assert_eq!(hubs[0].state.runtime.state.committed.op_log.len(), 2);

    // H1 (DmOnly): ignores ChannelMsgRecv, accepts ContactMsgRecv
    ingest_meshcore_event_with_mode(&mut hubs[1].state, &ch_msg, Some(0), modes[1], true, now)
        .unwrap();
    assert_eq!(hubs[1].state.runtime.state.committed.op_log.len(), 0);
    ingest_meshcore_event_with_mode(&mut hubs[1].state, &dm_msg, Some(0), modes[1], true, now)
        .unwrap();
    assert_eq!(hubs[1].state.runtime.state.committed.op_log.len(), 1);

    // H2 (SyncOnly): ignores BOTH plain-text ChannelMsgRecv and ContactMsgRecv (binary ops only!)
    ingest_meshcore_event_with_mode(&mut hubs[2].state, &ch_msg, Some(0), modes[2], true, now)
        .unwrap();
    ingest_meshcore_event_with_mode(&mut hubs[2].state, &dm_msg, Some(0), modes[2], true, now)
        .unwrap();
    assert_eq!(hubs[2].state.runtime.state.committed.op_log.len(), 0);

    // 2. Seed additional ops at both ends of the 9-hub valley chain (H0, H4, H5, H8).
    publish_guest_slot(
        &mut hubs[0],
        EPOCH_DAY,
        5,
        WelfareStatus::Help,
        "West End SOS",
        "H0 landslide",
    )
    .unwrap();
    publish_guest_slot(
        &mut hubs[4],
        EPOCH_DAY,
        0,
        WelfareStatus::Safe,
        "Pass West Scout",
        "H4 ok",
    )
    .unwrap();
    publish_guest_slot(
        &mut hubs[5],
        EPOCH_DAY,
        0,
        WelfareStatus::Safe,
        "Pass East Scout",
        "H5 ok",
    )
    .unwrap();
    publish_guest_slot(
        &mut hubs[8],
        EPOCH_DAY,
        0,
        WelfareStatus::Help,
        "East End SOS",
        "H8 bridge out",
    )
    .unwrap();

    // 3. Verify Trickle suppression explicitly!
    //    Sync H0's ops into both H1 and H3 (so H1 and H3 both hold H0's ops), while H2 lacks them.
    //    When H2 broadcasts a SyncDigestV1, BOTH H1 and H3 schedule Trickle repairs.
    //    Whichever of {H1, H3} has the shorter `trickle_listen_delay` fires first; when the other
    //    overhears those frames, its duplicate repairs are suppressed!
    let h0_ops: Vec<Vec<u8>> = hubs[0]
        .state
        .runtime
        .state
        .committed
        .op_log
        .values()
        .flat_map(|tx| {
            encode_tx_for_mtu_pq(
                tx,
                MAX_RAW_PAYLOAD_LEN,
                hubs[0].state.pq_channel_mac_key().as_ref(),
            )
            .unwrap()
        })
        .collect();
    for f in &h0_ops {
        deliver_rf_frame(&mut hubs[1], f, modes[1], true, now).unwrap();
        deliver_rf_frame(&mut hubs[3], f, modes[3], true, now).unwrap();
    }
    // Advance past the 15s `TRICKLE_OVERHEARD_TTL` so H1 and H3 are eligible to answer H2's digest.
    now += Duration::from_secs(20);
    let trickle_salt = 4242u32;
    let d1 = trickle_listen_delay(hubs[1].hub_id, trickle_salt);
    let d3 = trickle_listen_delay(hubs[3].hub_id, trickle_salt);
    let (first_idx, second_idx, first_delay, second_delay) = if d1 <= d3 {
        (1usize, 3usize, d1, d3)
    } else {
        (3usize, 1usize, d3, d1)
    };
    let h2_digest = hubs[2].state.encode_sync_digest(trickle_salt);
    deliver_rf_frame(
        &mut hubs[first_idx],
        &h2_digest,
        modes[first_idx],
        true,
        now,
    )
    .unwrap();
    deliver_rf_frame(
        &mut hubs[second_idx],
        &h2_digest,
        modes[second_idx],
        true,
        now,
    )
    .unwrap();

    // Advance to first_delay -> first_idx transmits repairs; H2 AND second_idx overhear them!
    let t_first = now + first_delay + Duration::from_millis(1);
    let first_frames = hubs[first_idx]
        .state
        .flush_due_rf_repairs(t_first, MAX_RAW_PAYLOAD_LEN, 16);
    assert!(
        !first_frames.is_empty(),
        "earlier Trickle neighbor must transmit repairs"
    );
    for f in &first_frames {
        deliver_rf_frame(&mut hubs[2], f, modes[2], true, t_first).unwrap();
        deliver_rf_frame(&mut hubs[second_idx], f, modes[second_idx], true, t_first).unwrap();
    }
    // Advance past second_delay -> second_idx must have SUPPRESSED all overheard ops!
    let t_second = now + second_delay + Duration::from_millis(50);
    let second_frames =
        hubs[second_idx]
            .state
            .flush_due_rf_repairs(t_second, MAX_RAW_PAYLOAD_LEN, 16);
    assert!(
        second_frames.len() < first_frames.len(),
        "Trickle polite-listen must suppress overheard repairs (first={}, second={})",
        first_frames.len(),
        second_frames.len()
    );
    now = t_second + Duration::from_secs(20);

    // 4. Multi-hop valley chain propagation:
    //    - West chain: H0 <-> H1 <-> H2 <-> H3 <-> H4 (RF neighbors only, |i - j| == 1)
    //    - Mountain pass gap between H4 and H5: NO RF! Bridged ONLY by `.bfferry` sneakernet courier!
    //    - East chain: H5 <-> H6 <-> H7 <-> H8 (RF neighbors only, |i - j| == 1)
    let rf_edges: [(usize, usize); 7] = [(0, 1), (1, 2), (2, 3), (3, 4), (5, 6), (6, 7), (7, 8)];

    for phase in 0..3u32 {
        // Propagate along each side of the valley via multi-hop RF digests + Trickle flushes.
        for hop_round in 0..6u32 {
            now += Duration::from_secs(25);
            let salt = 6000 + phase * 100 + hop_round * 11;
            for &(a, b) in &rf_edges {
                for (src, dst) in [(a, b), (b, a)] {
                    let dig = hubs[src].state.encode_sync_digest(salt + src as u32);
                    let imm =
                        deliver_rf_frame(&mut hubs[dst], &dig, modes[dst], true, now).unwrap();
                    for f in imm {
                        deliver_rf_frame(&mut hubs[src], &f, modes[src], true, now).unwrap();
                    }
                    let flush_t = now + Duration::from_secs(10);
                    let rep =
                        hubs[dst]
                            .state
                            .flush_due_rf_repairs(flush_t, MAX_RAW_PAYLOAD_LEN, 32);
                    for f in rep {
                        // Broadcast to dst's immediate radio neighbors only!
                        for &(x, y) in &rf_edges {
                            if x == dst {
                                deliver_rf_frame(&mut hubs[y], &f, modes[y], true, flush_t)
                                    .unwrap();
                            } else if y == dst {
                                deliver_rf_frame(&mut hubs[x], &f, modes[x], true, flush_t)
                                    .unwrap();
                            }
                        }
                    }
                }
            }
        }

        // Sneakernet courier carries `.bfferry` bundle across the H4 <-> H5 mountain pass!
        let secret = hubs[4].state.ferry_secret.unwrap();
        let west_to_east = hubs[4]
            .state
            .runtime
            .export_ferry_bundle(&secret, &mut rng)
            .unwrap();
        let fid5 = hubs[5].state.runtime.flock_id_hex.clone();
        {
            let h5 = &mut hubs[5];
            let p5 = &mut h5.state.persistence;
            h5.state
                .runtime
                .import_ferry_bundle(&west_to_east, &secret, |pending| {
                    if let Some(p) = p5.as_mut() {
                        p.save_pending_ops(&fid5, pending)?;
                    }
                    Ok(())
                })
                .unwrap();
        }
        let east_to_west = hubs[5]
            .state
            .runtime
            .export_ferry_bundle(&secret, &mut rng)
            .unwrap();
        let fid4 = hubs[4].state.runtime.flock_id_hex.clone();
        {
            let h4 = &mut hubs[4];
            let p4 = &mut h4.state.persistence;
            h4.state
                .runtime
                .import_ferry_bundle(&east_to_west, &secret, |pending| {
                    if let Some(p) = p4.as_mut() {
                        p.save_pending_ops(&fid4, pending)?;
                    }
                    Ok(())
                })
                .unwrap();
        }
    }

    // 5. Verify full 9-hub convergence from Valley-0 to Valley-8!
    let v0 = project_view(&hubs[0].state.runtime.state);
    let d0 = compute_sync_digest(&hubs[0].state.runtime.state, 8888).bucket_digests;
    assert!(
        v0.roll_call_sorted
            .iter()
            .any(|c| c.handle == "West End SOS" && c.status == WelfareStatus::Help)
    );
    assert!(
        v0.roll_call_sorted
            .iter()
            .any(|c| c.handle == "East End SOS" && c.status == WelfareStatus::Help)
    );
    assert!(
        v0.roll_call_sorted
            .iter()
            .any(|c| c.handle == "Pass West Scout")
    );
    assert!(
        v0.roll_call_sorted
            .iter()
            .any(|c| c.handle == "Pass East Scout")
    );
    for (idx, h) in hubs.iter().enumerate() {
        assert_eq!(
            project_view(&h.state.runtime.state),
            v0,
            "Valley-{idx} must converge with Valley-0"
        );
        assert_eq!(
            compute_sync_digest(&h.state.runtime.state, 8888).bucket_digests,
            d0,
            "Valley-{idx} SyncDigestV1 bucket_digests must match Valley-0"
        );
    }

    // 6. Verify ZERO echo amplification once converged!
    now += Duration::from_secs(200);
    let mut post_conv_frames = 0usize;
    for &(a, b) in &rf_edges {
        for (src, dst) in [(a, b), (b, a)] {
            let dig = hubs[src].state.encode_sync_digest(9991 + src as u32);
            let imm = deliver_rf_frame(&mut hubs[dst], &dig, modes[dst], true, now).unwrap();
            post_conv_frames += imm.len();
            let rep = hubs[dst].state.flush_due_rf_repairs(
                now + Duration::from_secs(15),
                MAX_RAW_PAYLOAD_LEN,
                32,
            );
            post_conv_frames += rep.len();
        }
    }
    assert_eq!(
        post_conv_frames, 0,
        "converged 9-hub chain must emit 0 repair frames (zero echo amplification)"
    );

    let _ = fs::remove_dir_all(&tmp);
}

// ============================================================================
// R8-S5: Fleet Scale Stress (32 Hubs, Full Roster, Power Cuts, Dead-RTC 1970)
// ============================================================================

#[test]
fn dst_r8_s5_fleet_scale_stress_32_hubs_power_cuts_dead_rtc_and_compaction() {
    let mut rng = ChaCha20Rng::seed_from_u64(0x8501);
    let hall_names: Vec<String> = (1..=32).map(|i| format!("Hall-{i:02}")).collect();
    let hall_refs: Vec<&str> = hall_names.iter().map(String::as_str).collect();
    let (tmp, mut hubs) = build_fleet("s5_32hub_scale", &hall_refs, 0x8501);
    assert_eq!(hubs.len(), 32);
    let now = Instant::now();

    // 1. Every hub publishes initial check-ins + repeated overwrites on slot 0 to exercise
    //    `op_log` compaction, while hubs 0, 8, 16, 24 reboot with dead RTC (`epoch_day = 0`, 1970)!
    let dead_rtc_hubs = [0usize, 8, 16, 24];
    let mut total_emitted_ops = 0usize;

    for (idx, hub) in hubs.iter_mut().enumerate() {
        // 3 sequential overwrites on slot 0 (compaction should keep only the latest!)
        for rev in 0..3u32 {
            publish_guest_slot(
                hub,
                EPOCH_DAY,
                0,
                WelfareStatus::Safe,
                &format!("H{idx:02}-S0-r{rev}"),
                "update",
            )
            .unwrap();
            total_emitted_ops += 1;
        }
        // Slot 1: distinct guest per hub
        publish_guest_slot(
            hub,
            EPOCH_DAY,
            1,
            WelfareStatus::Away,
            &format!("H{idx:02}-Scout"),
            "patrol",
        )
        .unwrap();
        total_emitted_ops += 1;
    }

    // 2. Rolling power cuts + dead-RTC 1970 reboots!
    for &idx in &dead_rtc_hubs {
        // Simulate sudden power cut & reboot with dead RTC (1970-01-01 -> epoch_day = 0).
        reload_hub_from_disk(&mut hubs[idx], 0, 0x8550 + idx as u64);
        publish_guest_slot(
            &mut hubs[idx],
            0, // dead RTC 1970!
            2,
            WelfareStatus::Help,
            &format!("H{idx:02}-1970-SOS"),
            "dead RTC reboot HELP",
        )
        .unwrap();
        total_emitted_ops += 1;
    }
    // Also power-cut reload 4 healthy hubs mid-flight.
    for idx in [3usize, 11, 19, 27] {
        reload_hub_from_disk(&mut hubs[idx], EPOCH_DAY, 0x8580 + idx as u64);
    }

    // 3. Sparse gossip anti-entropy across all 32 hubs under 25% deterministic packet loss
    //    (ring + chord edges: each hub talks to +1, +5, +13 mod 32).
    let offsets = [1usize, 5, 13];
    let mut converged_round = None;
    for round in 0..36u32 {
        let salt = 12_000 + round * 37;
        for i in 0..32usize {
            let off = offsets[(round as usize + i) % offsets.len()];
            let j = (i + off) % 32;
            if rng.gen_bool(0.25) {
                continue;
            }
            let dig = hubs[i].state.encode_sync_digest(salt + i as u32);
            let addr_i = hubs[i].udp_addr;
            let mut queue: Vec<(usize, usize, SocketAddr, Vec<u8>, u32)> =
                vec![(i, j, addr_i, dig, salt + 100 + j as u32)];
            for leg in 0..6u32 {
                if queue.is_empty() {
                    break;
                }
                let batch = std::mem::take(&mut queue);
                for (sender_idx, recv_idx, sender_addr, pkt, r_salt) in batch {
                    if leg > 0 && rng.gen_bool(0.25) {
                        continue;
                    }
                    let replies = {
                        let hr = &mut hubs[recv_idx];
                        ingest_udp_datagram(
                            &mut hr.state,
                            &mut hr.udp_peers,
                            sender_addr,
                            &pkt,
                            r_salt,
                            now,
                        )
                    };
                    if let Ok(replies) = replies {
                        let recv_addr = hubs[recv_idx].udp_addr;
                        for (dest, reply_pkt) in replies {
                            if dest == hubs[sender_idx].udp_addr {
                                queue.push((
                                    recv_idx,
                                    sender_idx,
                                    recv_addr,
                                    reply_pkt,
                                    r_salt.wrapping_add(100 + leg * 17),
                                ));
                            }
                        }
                    }
                }
            }
        }
        // Check if all 32 hubs have identical SyncDigestV1 bucket_digests!
        let d0 = compute_sync_digest(&hubs[0].state.runtime.state, 44_444).bucket_digests;
        if hubs[1..]
            .iter()
            .all(|h| compute_sync_digest(&h.state.runtime.state, 44_444).bucket_digests == d0)
        {
            converged_round = Some(round);
            break;
        }
    }

    assert!(
        converged_round.is_some(),
        "32-hub fleet must converge under 25% packet loss and rolling power cuts"
    );

    // 4. Verify 32-hub convergence, dead-RTC 1970 HELP survival, op_log compaction, & WAL bounds!
    let v0 = project_view(&hubs[0].state.runtime.state);
    // 32 hubs * 2 slots (0, 1) + 4 dead-RTC HELP slots (2) = 68 live guest rows.
    assert_eq!(v0.roll_call_sorted.len(), 68);
    // Every dead-RTC 1970 HELP row must survive with ClockBadge::Unverified!
    for &idx in &dead_rtc_hubs {
        let handle = format!("H{idx:02}-1970-SOS");
        let row = v0
            .roll_call_sorted
            .iter()
            .find(|r| r.handle == handle)
            .expect("dead-RTC 1970 HELP row must survive across all 32 hubs");
        assert_eq!(row.status, WelfareStatus::Help);
        assert_eq!(row.clock, ClockBadge::Unverified);
    }

    // Verify op_log compaction pruned superseded slot-0 revisions!
    // Total emitted ops = 32*4 + 4 = 132, but only 68 live ops should remain in op_log!
    assert_eq!(total_emitted_ops, 132);
    let expected_live_ops = 68usize;
    let mac_key = hubs[0].state.pq_channel_mac_key().unwrap();
    for (idx, h) in hubs.iter().enumerate() {
        assert_eq!(
            project_view(&h.state.runtime.state),
            v0,
            "Hall-{:02} view diverged",
            idx + 1
        );
        assert_eq!(
            h.state.runtime.state.committed.op_log.len(),
            expected_live_ops,
            "Hall-{:02} op_log must be compacted to exact live set ({expected_live_ops} < {total_emitted_ops})",
            idx + 1
        );
        // Verify snapshot stays far below MAX_SNAPSHOT_PAYLOAD_LEN (4 MiB).
        let snap = seal_committed_snapshot(
            &h.state.runtime.state.committed,
            &h.state.runtime.state.blocked_latch,
            &mac_key,
        )
        .unwrap();
        assert!(
            snap.len() < MAX_SNAPSHOT_PAYLOAD_LEN / 16,
            "Hall-{:02} WAL snapshot unexpectedly large: {} bytes",
            idx + 1,
            snap.len()
        );
    }

    // Also verify wire auth invariant: every frame in Hub 0's digest is 0x26-wrapped.
    let dig0 = hubs[0].state.encode_sync_digest(12345);
    let (frame, pq_auth) = decode_wire_frame_with_auth(
        &dig0,
        ChannelAuthMode::StrictPqMac,
        hubs[0].state.pq_channel_mac_key().as_ref(),
    )
    .unwrap();
    assert!(pq_auth);
    assert!(matches!(frame, OpsWireFrame::SyncDigest(_)));

    let _ = fs::remove_dir_all(&tmp);
}
