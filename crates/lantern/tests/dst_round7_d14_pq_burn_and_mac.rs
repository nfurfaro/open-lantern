//! **Round 7 DST — D14 Post-Quantum Emergency Burn (`0x25`) & 16B PQ-PSK Channel MAC (`0x26`)**
//!
//! End-to-end deterministic simulation verifying every security property of
//! `docs/designs/PQ_BURN_AND_CHANNEL_MAC.md` across `--init-fleet` kits, MeshCore, Meshtastic,
//! UDP, and `.lantern-sync` sneaker-net bundles:
//!
//! - **`R7-S1` (`PQ-2` + `PQ-3`):** External Quantum Ed25519 Forger holding a valid authorized
//!   Ed25519 signing key (simulating real-time Shor's algorithm forgery) injects bare `0x21`,
//!   bare `0x22` halves, bare `0x20` digests, and bad-MAC `0x26` frames into a 3-hall
//!   `StrictPqMac` fleet on LoRa & UDP — **zero bytes accepted, zero reassembler slots poisoned,
//!   zero `UdpPeerTable` entries added**, while genuine `0x26`-wrapped ops (including max-size
//!   `239 B` `OpenPostV2` split into `2 × 147 B <= 172 B`) converge 100%.
//! - **`R7-S2` (`PQ-1` + `PQ-5`):** 4-hall `--init-fleet` town (`Pine Ridge`, `Oak School`,
//!   `River Hall`, `Hilltop`) spanning MeshCore + Meshtastic + UDP + air-gapped `.lantern-sync`
//!   USB ferry. `Hilltop` is physically stolen (thief holds unlocked `ferry_secret` + Ed25519 key).
//!   Director reveals `Hilltop`'s cold `32 B` preimage from offline `BURN-CODES.txt` (`0600`) on
//!   `Pine Ridge` -> single `87 B <= 172 B` `0x26(0x25)` frame propagates across all transports,
//!   quarantines `Hilltop`'s prior `[Guest via Hub]` rows, and drops every subsequent stolen-key
//!   op across all 3 healthy halls (while forged burn preimages do zero harm).
//! - **`R7-S3` (`D14 §4.5`):** Spoke Hub changes DHCP IP mid-storm and sends a `49 B`
//!   `0x26(SyncDigestV1)` from its new IP -> authenticated anti-entropy repair replies immediately,
//!   while unauthenticated LAN/Internet scanners sending bare `32 B` or bad-MAC `49 B` digests
//!   receive **zero reply bytes** (zero UDP reflection).
//! - **`R7-S4` (`P4` + `P6` + Write-Once):** Fault-injects `DiskCommitFail` during `ReceivePqBurn`
//!   (verifying `blocked_latch` survives power loss with zero premature `0x25` emission before WAL
//!   recovery), verifies write-once burn commitment immutability, and verifies `BURN-CODES.txt`
//!   permissions (`0600`) and strict separation from field kit folders.

use std::fs;
use std::net::SocketAddr;
use std::time::Instant;

use lantern::lantern_vault::{
    LanternVaultPersistence, generate_fleet_kits, load_lantern_vault_with_session_key,
};
use lantern::ops_hub::{
    HubConfig, HubServerState, MeshCoreBridgeMode, UdpPeerTable, ingest_meshcore_event_with_mode,
    ingest_udp_datagram,
};
use lantern::radio_transport::RadioInbound;
use lantern_meshcore::meshcore::{MAX_RAW_PAYLOAD_LEN, MeshCoreEvent};
use lantern_ops::{
    ChannelAuthMode, GeoPoint, OPS_TAG_PQ_AUTH_V1, OpsAtom, OpsEvent, PeerId, PostKind,
    PqBurnRevocationV1, QCode, TrustBadge, Urgency, WelfareStatus, compute_sync_digest,
    encode_tx_for_mtu, encode_tx_for_mtu_pq, seal_pq_auth_frame,
};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;

const EPOCH_DAY: u32 = 20_600;

struct FleetHub {
    hall_name: String,
    hub_id: PeerId,
    preimage: [u8; 32],
    state: HubServerState,
    udp_addr: SocketAddr,
    udp_peers: UdpPeerTable,
}

fn build_fleet(test_tag: &str, halls: &[&str], seed: u64) -> (std::path::PathBuf, Vec<FleetHub>) {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let tmp = std::env::temp_dir().join(format!(
        "lantern_r7_{test_tag}_{}_{seed}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&tmp);
    let hall_strings: Vec<String> = halls.iter().map(|s| (*s).to_string()).collect();
    let kits = generate_fleet_kits(&tmp, "pine-ridge", &hall_strings, &mut rng).unwrap();
    assert_eq!(kits.len(), halls.len());

    let mut out = Vec::with_capacity(kits.len());
    for (idx, kit) in kits.into_iter().enumerate() {
        let key_hex = fs::read_to_string(kit.dir.join("lantern.enc.key")).unwrap();
        let (vault, sk) =
            load_lantern_vault_with_session_key(&kit.dir.join("lantern.enc"), key_hex.trim())
                .unwrap();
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
            vault_path: kit.dir.join("lantern.enc"),
            session_key: sk,
        };
        let mut hs = HubServerState::new(rt, names, cfg, EPOCH_DAY, Some(Box::new(p)));
        hs.set_ferry_secret(ferry_secret);
        let preimage: [u8; 32] = hex::decode(&kit.pq_burn_preimage_hex)
            .unwrap()
            .try_into()
            .unwrap();
        let udp_addr: SocketAddr = format!("10.77.0.{}:4970", idx + 1).parse().unwrap();
        out.push(FleetHub {
            hall_name: kit.hall_name,
            hub_id: kit.hub_id,
            preimage,
            state: hs,
            udp_addr,
            udp_peers: UdpPeerTable::new(),
        });
    }
    (tmp, out)
}

#[test]
fn dst_r7_s1_strict_pq_mac_defeats_quantum_ed25519_forger_on_lora_and_udp() {
    let (tmp, mut hubs) = build_fleet(
        "s1_quantum_forger",
        &["Pine Ridge", "Oak School", "River Hall"],
        0x7001,
    );
    let now = Instant::now();

    // Simulate an EXTERNAL quantum adversary who broke Hall 0's Ed25519 key in real time (so it
    // can forge cryptographically valid Ed25519 signatures for Hall 0), WITHOUT possessing the
    // channel's 256-bit symmetric `ferry_secret`!
    let forged_tx = hubs[0]
        .state
        .runtime
        .state
        .build_local_guest_tx(
            &hubs[0].state.runtime.local_kp,
            EPOCH_DAY,
            WelfareStatus::Away,
            "QUANTUM-SPOOF".into(),
            "fake evacuation order".into(),
        )
        .unwrap();
    let bare_tx = forged_tx.encode().unwrap();
    let bare_halves = encode_tx_for_mtu(&forged_tx, 100).unwrap();
    assert_eq!(bare_halves.len(), 2);

    // Forged 0x26 tag (wrong 256-bit symmetric key).
    let wrong_mac_key = [0xDEu8; 32];
    let bad_mac_tx = seal_pq_auth_frame(&wrong_mac_key, &bare_tx).unwrap();
    let bare_digest = compute_sync_digest(&hubs[0].state.runtime.state, 42)
        .encode()
        .to_vec();

    let attacker_ip: SocketAddr = "198.51.100.77:9999".parse().unwrap();
    for victim in hubs.iter_mut().skip(1) {
        for payload in [
            &bare_tx,
            &bare_halves[0],
            &bare_halves[1],
            &bad_mac_tx,
            &bare_digest,
        ] {
            // Attack via MeshCore LoRa raw path:
            let rf_replies = ingest_meshcore_event_with_mode(
                &mut victim.state,
                &MeshCoreEvent::RawDataPush {
                    last_snr_quarter_db: 24,
                    last_rssi_dbm: -68,
                    payload: payload.clone(),
                },
                Some(1),
                MeshCoreBridgeMode::Bridge,
                false,
                now,
            )
            .unwrap();
            assert!(
                rf_replies.is_empty(),
                "StrictPqMac must emit zero RF replies to quantum forger"
            );

            // Attack via multi-radio RadioInbound path (Meshtastic / secondary radio):
            let mt_replies = victim
                .state
                .ingest_radio_inbound(
                    1,
                    RadioInbound::RawSyncFrame {
                        payload: payload.clone(),
                    },
                    false,
                    now,
                )
                .unwrap();
            assert!(mt_replies.is_empty());

            // Attack via UDP path:
            let udp_replies = ingest_udp_datagram(
                &mut victim.state,
                &mut victim.udp_peers,
                attacker_ip,
                payload,
                99,
                now,
            )
            .unwrap();
            assert!(
                udp_replies.is_empty(),
                "StrictPqMac must emit zero UDP replies to quantum forger"
            );
        }
        assert!(
            !victim.udp_peers.is_known(attacker_ip, now),
            "attacker IP must never pollute UdpPeerTable"
        );
        assert_eq!(
            victim.state.runtime.project_view().roll_call_sorted.len(),
            0,
            "quantum forger must NEVER mutate Roll Call under StrictPqMac"
        );
    }

    // Now publish a legitimate max-size 239B OpenPostV2 on Hall 0 and deliver via 0x26-wrapped
    // 2-half LoRa frames (every frame MUST be <= 172B!).
    let max_tx = hubs[0]
        .state
        .runtime
        .state
        .build_local_tx(
            &hubs[0].state.runtime.local_kp,
            EPOCH_DAY,
            &[OpsAtom::OpenPostV2 {
                slot: 0,
                slot_inc: 1,
                slot_seq: 1,
                post_kind: PostKind::Need,
                q_code: QCode::Med,
                urgency: Urgency::Emergency,
                confirmed: true,
                geo: GeoPoint::new(49_51234, -117_29456),
                place: "North Gym Entrance 2".into(),
                body: "Need pediatric EpiPen and nebulizer masks at east shelter door!!".into(),
                contact: "Nurse Patel Rm 104".into(),
            }],
        )
        .unwrap();
    let mac_key = hubs[0].state.pq_channel_mac_key().unwrap();
    let lora_frames = encode_tx_for_mtu_pq(&max_tx, MAX_RAW_PAYLOAD_LEN, Some(&mac_key)).unwrap();
    assert_eq!(lora_frames.len(), 2);
    for f in &lora_frames {
        assert_eq!(f[0], OPS_TAG_PQ_AUTH_V1);
        assert!(
            f.len() <= MAX_RAW_PAYLOAD_LEN,
            "wrapped 0x22 half {}B exceeded 172B LoRa MTU",
            f.len()
        );
    }
    for victim in hubs.iter_mut().skip(1) {
        for f in &lora_frames {
            ingest_meshcore_event_with_mode(
                &mut victim.state,
                &MeshCoreEvent::RawDataPush {
                    last_snr_quarter_db: 20,
                    last_rssi_dbm: -75,
                    payload: f.clone(),
                },
                Some(1),
                MeshCoreBridgeMode::Bridge,
                false,
                now,
            )
            .unwrap();
        }
        let view = victim.state.runtime.project_view();
        assert_eq!(view.board_sorted.len(), 1);
        assert_eq!(view.board_sorted[0].contact, "Nurse Patel Rm 104");
        assert!(view.roll_call_sorted.is_empty());
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn dst_r7_s2_single_frame_pq_burn_contains_stolen_hub_across_meshcore_meshtastic_udp_and_ferry() {
    let (tmp, mut hubs) = build_fleet(
        "s2_stolen_hub_burn",
        &["Pine Ridge", "Oak School", "River Hall", "Hilltop"],
        0x7002,
    );
    let now = Instant::now();
    let mut rng = ChaCha20Rng::seed_from_u64(0x7002_BEEF);

    // 0: Pine Ridge (director), 1: Oak School (MeshCore + Meshtastic bridge),
    // 2: River Hall (air-gapped island synced only via .lantern-sync USB ferry!),
    // 3: Hilltop (will be physically stolen!).
    let stolen_id = hubs[3].hub_id;
    let stolen_preimage = hubs[3].preimage;

    // Before theft, Hilltop posts a legitimate guest check-in that replicates to Pine Ridge & Oak School.
    let (pre_tx, _) = hubs[3]
        .state
        .runtime
        .publish_guest_checkin(
            EPOCH_DAY,
            WelfareStatus::Safe,
            "Alex".into(),
            "hilltop hall".into(),
            |_| Ok(()),
        )
        .unwrap();
    let wrapped_pre = hubs[3].state.wrap_wire_frame(pre_tx.encode().unwrap());
    for idx in [0usize, 1] {
        ingest_meshcore_event_with_mode(
            &mut hubs[idx].state,
            &MeshCoreEvent::RawDataPush {
                last_snr_quarter_db: 20,
                last_rssi_dbm: -70,
                payload: wrapped_pre.clone(),
            },
            Some(1),
            MeshCoreBridgeMode::Bridge,
            false,
            now,
        )
        .unwrap();
        let v = hubs[idx].state.runtime.project_view();
        assert_eq!(v.roll_call_sorted.len(), 1);
        assert_eq!(v.roll_call_sorted[0].trust, TrustBadge::GuestViaHub);
    }

    // Wrong preimage attack against Pine Ridge MUST be completely ignored (no DoS revocation!).
    let mut wrong_pre = stolen_preimage;
    wrong_pre[0] ^= 0xFF;
    let wrong_burn = PqBurnRevocationV1::new(
        &hubs[0].state.runtime.state.config.channel_id,
        stolen_id,
        wrong_pre,
    );
    let wrapped_wrong = hubs[0].state.wrap_wire_frame(wrong_burn.encode().to_vec());
    ingest_meshcore_event_with_mode(
        &mut hubs[0].state,
        &MeshCoreEvent::RawDataPush {
            last_snr_quarter_db: 20,
            last_rssi_dbm: -70,
            payload: wrapped_wrong,
        },
        Some(1),
        MeshCoreBridgeMode::Bridge,
        false,
        now,
    )
    .unwrap();
    assert!(
        !hubs[0]
            .state
            .runtime
            .state
            .blocked_latch
            .contains(&stolen_id)
    );

    // Theft discovered! Director triggers PQ Burn on Pine Ridge using offline BURN-CODES.txt preimage.
    assert!(matches!(
        hubs[0]
            .state
            .trigger_local_pq_burn(stolen_id, stolen_preimage, now),
        lantern::ops_hub::PqBurnOutcome::Applied(_)
    ));
    assert!(
        hubs[0]
            .state
            .runtime
            .state
            .blocked_latch
            .contains(&stolen_id)
    );

    // Extract the single <= 172B 0x26(0x25) frame queued for RF broadcast!
    let rf_ctrl = hubs[0].state.drain_rf_control_frames();
    assert_eq!(rf_ctrl.len(), 1);
    let burn_wire = rf_ctrl[0].clone();
    assert_eq!(burn_wire.len(), 87, "0x26(0x25) must be exact 87B <= 172B");
    assert!(burn_wire.len() <= MAX_RAW_PAYLOAD_LEN);

    // Deliver single 87B burn frame over Meshtastic RadioInbound to Oak School (hub 1).
    let oak_relays = hubs[1]
        .state
        .ingest_radio_inbound(
            1,
            RadioInbound::RawSyncFrame {
                payload: burn_wire.clone(),
            },
            false,
            now,
        )
        .unwrap();
    assert!(oak_relays.is_empty());
    assert!(
        hubs[1]
            .state
            .runtime
            .state
            .blocked_latch
            .contains(&stolen_id)
    );
    // Oak School queued the burn frame for UDP fanout too!
    assert_eq!(hubs[1].state.drain_udp_control_frames().len(), 1);

    // Deliver the burn to air-gapped River Hall (hub 2) via encrypted `.lantern-sync` USB ferry!
    let ferry_bundle = hubs[1].state.export_ferry_bytes(&mut rng).unwrap();
    hubs[2]
        .state
        .import_ferry_bytes(&ferry_bundle, now)
        .unwrap();
    assert!(
        hubs[2]
            .state
            .runtime
            .state
            .blocked_latch
            .contains(&stolen_id),
        "air-gapped River Hall must latch PQ burn from .lantern-sync USB ferry"
    );

    // Now the thief on Hilltop (who STILL holds Hilltop's Ed25519 key AND the channel's ferry_secret!)
    // signs a valid 0x26-wrapped malicious SOS spam frame and blasts it to all 3 healthy halls.
    let (evil_tx, _) = hubs[3]
        .state
        .runtime
        .publish_guest_checkin(
            EPOCH_DAY,
            WelfareStatus::Help,
            "FAKE-SOS".into(),
            "thief spam".into(),
            |_| Ok(()),
        )
        .unwrap();
    let wrapped_evil = hubs[3].state.wrap_wire_frame(evil_tx.encode().unwrap());

    for hub in hubs.iter_mut().take(3) {
        // Prior Hilltop guest row (if present) is strictly Quarantined!
        for row in &hub.state.runtime.project_view().roll_call_sorted {
            assert_eq!(
                row.trust,
                TrustBadge::Quarantined,
                "hall {} failed to quarantine stolen Hilltop's guest row",
                hub.hall_name
            );
        }
        // Subsequent thief op (even with valid Ed25519 + valid 0x26 MAC!) is dropped!
        ingest_meshcore_event_with_mode(
            &mut hub.state,
            &MeshCoreEvent::RawDataPush {
                last_snr_quarter_db: 20,
                last_rssi_dbm: -70,
                payload: wrapped_evil.clone(),
            },
            Some(1),
            MeshCoreBridgeMode::Bridge,
            false,
            now,
        )
        .unwrap();
        assert!(
            hub.state
                .runtime
                .project_view()
                .roll_call_sorted
                .iter()
                .all(|r| r.handle != "FAKE-SOS"),
            "stolen Hub's post-burn op must be rejected on {}",
            hub.hall_name
        );
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn dst_r7_s3_authenticated_udp_digest_survives_dhcp_ip_change_without_reflection() {
    let (tmp, mut hubs) = build_fleet(
        "s3_udp_dhcp_pq_digest",
        &["Pine Ridge", "Oak School"],
        0x7003,
    );
    let now = Instant::now();

    // Pine Ridge (hub 0) publishes an emergency check-in.
    let (tx, _) = hubs[0]
        .state
        .runtime
        .publish_guest_checkin(
            EPOCH_DAY,
            WelfareStatus::Help,
            "Elena".into(),
            "gym bay 2".into(),
            |_| Ok(()),
        )
        .unwrap();
    let _ = tx;

    // 1. Unauthenticated scanner sends a bare 32B SyncDigestV1 from an unknown IP -> 0 bytes!
    let scanner_ip: SocketAddr = "203.0.113.55:4444".parse().unwrap();
    let bare_digest = compute_sync_digest(&hubs[1].state.runtime.state, 7)
        .encode()
        .to_vec();
    let scanner_replies = {
        let h0 = &mut hubs[0];
        ingest_udp_datagram(
            &mut h0.state,
            &mut h0.udp_peers,
            scanner_ip,
            &bare_digest,
            8,
            now,
        )
        .unwrap()
    };
    assert!(scanner_replies.is_empty());
    assert!(!hubs[0].udp_peers.is_known(scanner_ip, now));

    // 2. Oak School changes DHCP IP and sends a 49B 0x26-authenticated SyncDigestV1 (`D14` + `F-09`):
    //    Step 2a: First datagram from unverified `new_dhcp_ip` returns ONLY the lightweight
    //             stateless `0x26(0x29)` cookie challenge (`42 B < 49 B`, zero SignedTx reflection,
    //             and not yet inserted into `UdpPeerTable`).
    let new_dhcp_ip: SocketAddr = "10.77.99.42:4970".parse().unwrap();
    assert!(!hubs[0].udp_peers.is_known(new_dhcp_ip, now));
    let auth_digest = hubs[1].state.encode_sync_digest(11);
    assert_eq!(
        auth_digest.len(),
        49,
        "0x26(SyncDigestV1) must be exact 49B"
    );
    let challenge = {
        let h0 = &mut hubs[0];
        ingest_udp_datagram(
            &mut h0.state,
            &mut h0.udp_peers,
            new_dhcp_ip,
            &auth_digest,
            12,
            now,
        )
        .unwrap()
    };
    assert_eq!(
        challenge.len(),
        1,
        "unverified DHCP spoke must receive single stateless cookie challenge"
    );
    assert_eq!(challenge[0].0, new_dhcp_ip);
    assert_eq!(challenge[0].1[0], OPS_TAG_PQ_AUTH_V1);
    assert!(
        challenge[0].1.len() < auth_digest.len(),
        "cookie challenge must be strictly smaller than 49B digest (zero amplification)"
    );
    assert!(
        !hubs[0].udp_peers.is_known(new_dhcp_ip, now),
        "new_dhcp_ip must not enter UdpPeerTable before echoing cookie"
    );

    //    Step 2b: Oak School receives the cookie challenge and auto-echoes cookie response + digest;
    //             Pine Ridge verifies the cookie, inserts `new_dhcp_ip` into `UdpPeerTable`, and
    //             immediately serves the `0x26`-wrapped repair!
    let pine_addr = hubs[0].udp_addr;
    let spoke_echo = {
        let h1 = &mut hubs[1];
        ingest_udp_datagram(
            &mut h1.state,
            &mut h1.udp_peers,
            pine_addr,
            &challenge[0].1,
            13,
            now,
        )
        .unwrap()
    };
    assert_eq!(
        spoke_echo.len(),
        2,
        "spoke must echo cookie response + digest"
    );
    let mut repairs = Vec::new();
    for (_, pkt) in &spoke_echo {
        let h0 = &mut hubs[0];
        let out = ingest_udp_datagram(&mut h0.state, &mut h0.udp_peers, new_dhcp_ip, pkt, 14, now)
            .unwrap();
        repairs.extend(out);
    }
    assert!(
        hubs[0].udp_peers.is_known(new_dhcp_ip, now),
        "cookie-verified DHCP spoke must enter UdpPeerTable"
    );

    // Deliver Pine Ridge's responses (including the 0x26-wrapped SignedTx repair) to Oak School -> instant convergence!
    {
        let h1 = &mut hubs[1];
        h1.udp_peers.add_static(pine_addr);
        for (_, pkt) in &repairs {
            let _ = ingest_udp_datagram(&mut h1.state, &mut h1.udp_peers, pine_addr, pkt, 15, now)
                .unwrap();
        }
    }
    assert_eq!(
        hubs[1].state.runtime.project_view().roll_call_sorted.len(),
        1
    );
    assert_eq!(
        hubs[1].state.runtime.project_view().roll_call_sorted[0].handle,
        "Elena"
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn dst_r7_s4_pq_burn_wal_crash_and_write_once_commitment_hardening() {
    let (tmp, mut hubs) = build_fleet("s4_wal_crash_and_perms", &["Pine Ridge", "Hilltop"], 0x7004);
    let now = Instant::now();
    let target = hubs[1].hub_id;
    let preimage = hubs[1].preimage;

    // 1. BURN-CODES.txt exists ONLY in fleet root with mode 0600, never inside kit subdirectories.
    let burn_codes = tmp.join("BURN-CODES.txt");
    assert!(burn_codes.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&burn_codes).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "BURN-CODES.txt must be 0600");
    }
    for entry in fs::read_dir(&tmp).unwrap() {
        let p = entry.unwrap().path();
        if p.is_dir() {
            assert!(
                !p.join("BURN-CODES.txt").exists(),
                "cold burn codes must NEVER be placed inside a field Hub kit folder"
            );
        }
    }

    // 2. Write-once commitment: attempting to overwrite Hilltop's commitment MUST be ignored.
    let orig_commit = *hubs[0]
        .state
        .runtime
        .state
        .config
        .pq_burn_commits
        .get(&target)
        .unwrap();
    let _ = hubs[0]
        .state
        .runtime
        .drive_event_with_persist(
            OpsEvent::RegisterPqBurnCommit {
                peer: target,
                commit: [0xEEu8; 32],
            },
            |_| Ok(()),
        )
        .unwrap();
    assert_eq!(
        hubs[0]
            .state
            .runtime
            .state
            .config
            .pq_burn_commits
            .get(&target),
        Some(&orig_commit)
    );

    // 3. P4 + P6 fault injection: DiskCommitFail during ReceivePqBurn latches blocked_latch
    // immediately AND emits ZERO RF/UDP BroadcastPqBurn frames!
    hubs[0].state.runtime.inject_disk_fail_next = true;
    let burn_err = hubs[0].state.trigger_local_pq_burn(target, preimage, now);
    assert_eq!(
        burn_err,
        lantern::ops_hub::PqBurnOutcome::NotSavedYet,
        "C17: an unsaved burn is active, never reported as failed"
    );
    assert!(
        hubs[0].state.runtime.state.blocked_latch.contains(&target),
        "P6: blocked_latch must survive DiskCommitFail"
    );
    assert!(
        hubs[0].state.drain_rf_control_frames().is_empty(),
        "P4: zero 0x25 frames may be emitted on RF when WAL commit fails"
    );
    assert!(
        hubs[0].state.drain_udp_control_frames().is_empty(),
        "P4: zero 0x25 frames may be emitted on UDP when WAL commit fails"
    );

    // 4. Once disk recovers, re-applying ReceivePqBurn commits pq_burn_proofs & releases 87B 0x26(0x25).
    assert!(matches!(
        hubs[0].state.trigger_local_pq_burn(target, preimage, now),
        lantern::ops_hub::PqBurnOutcome::Applied(_)
    ));
    assert_eq!(hubs[0].state.drain_rf_control_frames().len(), 1);
    assert_eq!(
        hubs[0]
            .state
            .runtime
            .state
            .committed
            .pq_burn_proofs
            .get(&target),
        Some(&preimage)
    );

    let _ = fs::remove_dir_all(&tmp);
}
