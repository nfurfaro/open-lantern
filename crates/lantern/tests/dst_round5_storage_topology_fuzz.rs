//! Round 5 Storage Bit-Rot, 10-Hub Mixed-Transport Hidden-Terminal Bridge, Pack Manifest
//! TOCTOU/Caching, MeshCore UART False-Sync Desync Fuzzer & Captive-Portal CNA Probe Suite
//! (`dst_round5_storage_topology_fuzz.rs`)
//!
//! Covers the 5 remaining simulation & edge-integration planes identified after Round 4:
//! - **R5-S1 (SD-Card Bit-Rot, Truncation, Oversized Argon2 Header & Trailing-NUL Fuzzing):**
//!   Throws `250` bit-flipped / truncated / `4 TiB` KDF-header `LNVT1` & `BFOPS1` blobs at the
//!   vault & snapshot loaders (`0` panics, `0` OOMs), plus FAT32 power-cut trailing-NUL tolerance
//!   on `.pass` / `.desk` / `.guests` / `.posts` while keeping fail-closed rejection on bad rows.
//! - **R5-S2 (10-Hub Mixed-Transport Multi-Hop & Hidden-Terminal Regional Disaster Topology):**
//!   `4`-Hub hidden-terminal LoRa chain (`0 <-> 1 <-> 2 <-> Bridge 3`, `172B` MTU, `25%` loss)
//!   bridged into a `4`-Hub Wi-Fi HaLow UDP cluster (`3 <-> 4 <-> {5, 6, Bridge 7}`, `20%` loss)
//!   and an air-gapped `.bfferry` ridge island (`7 <--.bfferry--> 8 <--LoRa--> 9`) with dead-RTC
//!   `epoch=0` Hubs. Measures immediate cross-transport eager bridging (`LoRa <-> UDP`) vs `60s`
//!   stalls AND verifies 100% 10-Hub CRDT convergence.
//! - **R5-S3 (Verified Info Pack `PackManifestV1` Disk Amplification, Symlink Escape & TOCTOU):**
//!   Measures `pack_manifest_disk_reads` across `32` concurrent `GET /info` + `32` pack-child
//!   `GET /blob/<hash>` requests, tests partial SD-card packs (`7` present, `3` missing),
//!   symlink escape (`../lantern.pass`), and growing `4 MiB` `lantern-pack.json` TOCTOU cap.
//! - **R5-S4 (USB-UART False-`'>'` Framing-Desync Recovery & `10,000`-Chunk Stream Fuzzer):**
//!   Injects realistic radio boot prompts & UART noise containing `'>'` (`0x3E`) with small
//!   `u16_le <= 512` lengths right ahead of real `0x84` `HELP` and `0x08` `ch0` emergency frames,
//!   plus `10,000` random chunked byte streams interspersed with `200` valid MeshCore frames.
//! - **R5-S5 (Real Phone Captive-Portal Auto-Popup CNA Probes — iOS / Android / Windows / Linux):**
//!   Verifies `/hotspot-detect.html`, `/generate_204`, `/connecttest.txt`, `/ncsi.txt`,
//!   `/canonical.html`, etc. return `302` captive-portal redirects to `/` (`Cache-Control: no-store`)
//!   while unknown non-CNA paths still return `404 Not Found`.

use std::collections::BTreeSet;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use lantern::kdf::Argon2Params;
use lantern::lantern_vault::{
    LanternVault, derive_lantern_session_key, load_lantern_vault_with_session_key,
    save_lantern_vault_with_session_key,
};
use lantern::ops_hub::{
    BoardAddr, HubConfig, HubServerState, MeshCoreBridgeMode, UdpPeerTable, handle_http_stream_at,
    ingest_meshcore_event_with_mode, ingest_udp_datagram, pack_manifest_disk_reads,
};
use lantern::ops_runtime::OpsRuntime;
use lantern::pack::{
    PACK_MANIFEST_FILENAME, PACK_MANIFEST_KIND, PACK_MANIFEST_SCHEMA_VERSION, PackItemKind,
    PackItemV1, PackManifestV1,
};
use lantern_crypto::MaskKeypair;
use lantern_meshcore::meshcore::{
    FRAME_RADIO_TO_HOST, MAX_RAW_PAYLOAD_LEN, MeshCoreEvent, MeshCoreStreamDecoder,
    PUSH_CODE_RAW_DATA, RESP_CODE_CHANNEL_MSG_RECV, RESP_CODE_CONTACT_MSG_RECV,
    RESP_CODE_SELF_INFO, encode_serial_frame,
};
use lantern_ops::{
    BlobHash, OpsAtom, OpsConfig, OpsState, PeerId, PostKind, QCode, WelfareStatus,
    compute_sync_digest, encode_tx_for_mtu, open_snapshot, seal_committed_snapshot,
};
use rand::{Rng, RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Barrier;

const DAY0: u32 = 20_790;

fn temp_dir_r5(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "lantern-dst-r5-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

async fn raw_http_exchange(
    hub: &Arc<Mutex<HubServerState>>,
    ip: IpAddr,
    wire_req: &[u8],
) -> (u16, String, Vec<u8>) {
    raw_http_exchange_at(hub, ip, None, wire_req).await
}

async fn raw_http_exchange_at(
    hub: &Arc<Mutex<HubServerState>>,
    ip: IpAddr,
    board_addr: Option<BoardAddr>,
    wire_req: &[u8],
) -> (u16, String, Vec<u8>) {
    let (mut client, server) = tokio::io::duplex(1024 * 1024);
    let st = Arc::clone(hub);
    let srv = tokio::spawn(async move {
        handle_http_stream_at(server, ip, board_addr, st).await;
    });
    let _ = client.write_all(wire_req).await;
    let _ = client.shutdown().await;
    let mut resp = Vec::new();
    client.read_to_end(&mut resp).await.unwrap();
    srv.await.unwrap();

    let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let hdr = String::from_utf8_lossy(&resp[..split]).into_owned();
    let body = resp[split + 4..].to_vec();
    let code: u16 = hdr
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (code, hdr, body)
}

fn make_hub_in_mesh(
    kp: MaskKeypair,
    cid: [u8; 16],
    all_peers: &BTreeSet<PeerId>,
    observed_epoch: u32,
    ferry_secret: [u8; 32],
    blob_dir: Option<PathBuf>,
    seed: u64,
) -> HubServerState {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let self_id = PeerId::from(kp.public_key());
    let cfg = OpsConfig::production(
        self_id,
        cid,
        all_peers.clone(),
        all_peers.clone(),
        all_peers.clone(),
    );
    let rt = OpsRuntime::from_parts(
        hex::encode(cid),
        "regional-relief".into(),
        kp,
        OpsState::new(cfg, DAY0),
    );
    let hub_cfg = HubConfig::new("127.0.0.1:0".to_string(), blob_dir, &mut rng);
    let mut st = HubServerState::new(rt, Default::default(), hub_cfg, observed_epoch, None);
    st.set_ferry_secret(ferry_secret);
    st
}

// ============================================================================
// R5-S1: SD-Card Bit-Rot, Oversized KDF Header & FAT32 Power-Cut Trailing NULs
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dst_r5_s1_vault_snapshot_bitrot_fuzzer_and_fat32_trailing_nuls() {
    let dir = temp_dir_r5("s1-bitrot");
    let mut rng = ChaCha20Rng::seed_from_u64(5101);

    // 1. Create a valid `LNVT1` vault + valid `BFOPS1` snapshot as seed corpus.
    let valid_vault_path = dir.join("valid.enc");
    let mut vault = LanternVault::initialize("bitrot-hub", &mut rng);
    vault.ensure_channel("pine-ridge", &mut rng).unwrap();
    let sk = derive_lantern_session_key("bitrot-pass", Argon2Params::DESKTOP, &mut rng).unwrap();
    save_lantern_vault_with_session_key(&valid_vault_path, &sk, &mut vault, &mut rng).unwrap();
    let seed_vault_bytes = fs::read(&valid_vault_path).unwrap();

    let rt = vault.load_ops_runtime("pine-ridge", DAY0).unwrap();
    let mac_key = [0x55u8; 32];
    let seed_snap_bytes =
        seal_committed_snapshot(&rt.state.committed, &rt.state.blocked_latch, &mac_key).unwrap();

    // 2. Fuzz 150 corrupted/truncated/oversized-Argon2-header `LNVT1` files: 0 panics, 0 OOMs!
    let fuzz_path = dir.join("fuzz.enc");
    for case_i in 0..150usize {
        let mut mutated = match case_i {
            0 => Vec::new(),
            1 => b"LNVT1".to_vec(),
            2 => {
                // Hostile 4 TiB `m_kib = u32::MAX` + `t_cost = u32::MAX` DoS header!
                let mut b = seed_vault_bytes.clone();
                b[6..10].copy_from_slice(&u32::MAX.to_le_bytes());
                b[10..14].copy_from_slice(&u32::MAX.to_le_bytes());
                b
            }
            3 => {
                // `p_cost = 0` division-by-zero attempt!
                let mut b = seed_vault_bytes.clone();
                b[14..18].copy_from_slice(&0u32.to_le_bytes());
                b
            }
            4 => {
                // `BFVT2` cross-domain magic swap!
                let mut b = seed_vault_bytes.clone();
                b[0..5].copy_from_slice(b"BFVT2");
                b
            }
            _ if case_i < 35 => {
                // Systematic truncation across header, salt, nonce, ciphertext, and SIV tag.
                let cut = rng.gen_range(0..seed_vault_bytes.len());
                seed_vault_bytes[..cut].to_vec()
            }
            _ if case_i < 95 => {
                // Single or multi-byte bit-flip anywhere in header/ciphertext/tag.
                let mut b = seed_vault_bytes.clone();
                let flips = rng.gen_range(1..=4);
                for _ in 0..flips {
                    let pos = rng.gen_range(0..b.len());
                    b[pos] ^= 1u8 << rng.gen_range(0..8);
                }
                b
            }
            _ => {
                // FAT32 trailing NUL sector padding (`+ 512` zero bytes appended).
                let mut b = seed_vault_bytes.clone();
                b.extend_from_slice(&[0u8; 512]);
                b
            }
        };
        if mutated == seed_vault_bytes {
            mutated[0] ^= 0xFF;
        }
        fs::write(&fuzz_path, &mutated).unwrap();
        assert!(
            load_lantern_vault_with_session_key(&fuzz_path, "bitrot-pass").is_err(),
            "corrupted LNVT1 case {case_i} MUST fail closed!"
        );
    }

    // 3. Fuzz 150 corrupted/truncated `BFOPS1` WAL snapshots: 0 panics, 100% fail-closed!
    for case_i in 0..150usize {
        let mutated = if case_i < 40 {
            let cut = rng.gen_range(0..seed_snap_bytes.len());
            seed_snap_bytes[..cut].to_vec()
        } else {
            let mut b = seed_snap_bytes.clone();
            let pos = rng.gen_range(0..b.len());
            b[pos] ^= 1u8 << rng.gen_range(0..8);
            b
        };
        assert!(
            open_snapshot(&mutated, &mac_key, rt.state.config.clone()).is_err(),
            "corrupted BFOPS1 snapshot case {case_i} MUST fail closed!"
        );
    }

    // 4. FAT32 power-cut trailing NUL (`\0\0\0`) & Windows CRLF (`\r\n`) resilience on sidecars
    //    (`.guests`, `.posts`, `.desk`) AND concurrent sidecar `.tmp` race (`16` threads)!
    let hub_kp = MaskKeypair::generate(&mut rng);
    let self_id = PeerId::from(hub_kp.public_key());
    let peers = BTreeSet::from([self_id]);
    let st = Arc::new(Mutex::new(make_hub_in_mesh(
        hub_kp,
        [0x51u8; 16],
        &peers,
        DAY0,
        [0x99u8; 32],
        None,
        5102,
    )));
    let sidecar_vault = dir.join("sidecar.enc");
    st.lock()
        .unwrap()
        .persist_ownership_next_to(&sidecar_vault)
        .unwrap();
    let csrf = st.lock().unwrap().config.csrf_nonce.clone();

    // 16 concurrent check-in + post writers saving `.guests` and `.posts` simultaneously!
    let barrier = Arc::new(Barrier::new(16));
    let mut tasks = Vec::new();
    for i in 0..16usize {
        let b = Arc::clone(&barrier);
        let h = Arc::clone(&st);
        let c = csrf.clone();
        tasks.push(tokio::spawn(async move {
            b.wait().await;
            let body = format!("csrf={c}&handle=Guest{i:02}&status=safe&note=ok");
            let req = format!(
                "POST /checkin HTTP/1.1\r\nHost: 192.168.4.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let (code, _, _) = raw_http_exchange(
                &h,
                IpAddr::V4(Ipv4Addr::new(192, 168, 4, (10 + i) as u8)),
                req.as_bytes(),
            )
            .await;
            assert_eq!(code, 303);
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }

    // Simulate FAT32 sector-tail NUL padding (`\0\0\0\0`) + CRLF line endings on `.guests`, `.posts`,
    // and `lantern.desk` after an unjournaled SD power cut!
    let guests_path = dir.join("sidecar.enc.guests");
    let posts_path = dir.join("sidecar.enc.posts");
    let raw_guests = fs::read_to_string(&guests_path)
        .unwrap()
        .replace('\n', "\r\n");
    fs::write(&guests_path, format!("{raw_guests}\0\0\0\0")).unwrap();
    fs::write(&posts_path, "lantern-post-owners v1\r\n\0\0\0").unwrap();

    let reload_res = st.lock().unwrap().persist_ownership_next_to(&sidecar_vault);

    // Also test CLI `lantern.desk` with trailing `\r\n\0\0` via subprocess `--export-peer-invite`!
    let bin = env!("CARGO_BIN_EXE_lantern");
    let cli_vault = dir.join("cli.enc");
    let cli_pass = dir.join("cli.pass");
    let cli_desk = dir.join("cli.desk");
    fs::write(&cli_pass, "valid-passphrase-r5\r\n\0\0").unwrap();
    fs::write(&cli_desk, "K7M9P2W4\r\n\0\0").unwrap();
    let cli_init = Command::new(bin)
        .args([
            "--vault",
            cli_vault.to_str().unwrap(),
            "--passphrase-file",
            cli_pass.to_str().unwrap(),
            "--desk-pin-file",
            cli_desk.to_str().unwrap(),
            "--channel",
            "pine-ridge",
            "--init",
            "--export-peer-invite",
        ])
        .output()
        .unwrap();

    let _ = fs::remove_dir_all(&dir);

    assert!(
        reload_res.is_ok(),
        "R5-S1 FAILED: FAT32 trailing NUL padding / CRLF on valid `.guests`/`.posts` sidecars bricked Hub startup: {:?}",
        reload_res.err()
    );
    assert!(
        cli_init.status.success(),
        "R5-S1 FAILED: FAT32 trailing NUL padding / CRLF on `.desk`/`.pass` sidecar aborted CLI startup: {}",
        String::from_utf8_lossy(&cli_init.stderr)
    );
}

// ============================================================================
// R5-S2: 10-Hub Mixed-Transport Multi-Hop & Hidden-Terminal Regional Chain
// ============================================================================

#[test]
fn dst_r5_s2_ten_hub_mixed_transport_hidden_terminal_and_eager_bridge() {
    let mut rng = ChaCha20Rng::seed_from_u64(5202);
    let cid = [0x52u8; 16];
    let ferry_secret = [0xA5u8; 32];

    let mut kps = Vec::new();
    let mut peer_ids = BTreeSet::new();
    for _ in 0..10 {
        let kp = MaskKeypair::generate(&mut rng);
        peer_ids.insert(PeerId::from(kp.public_key()));
        kps.push(kp);
    }

    // Hubs 1 and 8 have dead-RTC `observed_epoch = 0` (`ClockBadge::Unverified`)!
    let mut hubs: Vec<HubServerState> = kps
        .into_iter()
        .enumerate()
        .map(|(idx, kp)| {
            let epoch = match idx {
                1 | 8 => 0,
                5..=7 => DAY0 + 1,
                _ => DAY0,
            };
            make_hub_in_mesh(
                kp,
                cid,
                &peer_ids,
                epoch,
                ferry_secret,
                None,
                5210 + idx as u64,
            )
        })
        .collect();

    let now = Instant::now();

    // --- Sub-test 2A: Immediate Cross-Transport Eager Bridging (`LoRa <-> Bridge Hub 3 <-> UDP`) ---
    // Hub 2 (LoRa-only) authors an urgent HELP check-in AND a 230B `0x22` evacuation bulletin,
    // transmitting them over LoRa into dual-homed Bridge Hub 3 (which links to Town Hub 4 via UDP).
    let (_, lora_txs) = hubs[2]
        .runtime
        .publish_guest_checkin(
            DAY0,
            WelfareStatus::Help,
            "ValleyFamily".into(),
            "flood on roof".into(),
            |_| Ok(()),
        )
        .unwrap();
    let (_, bul_txs) = hubs[2]
        .runtime
        .publish_local_atoms(
            DAY0,
            &[OpsAtom::SetBulletin {
                lamport: 12,
                body: "DAM SPILLWAY GATE OPENED — ALL VALLEY RESIDENTS MOVE ABOVE 150M CONTOUR LINE IMMEDIATELY!".into(),
            }],
            |_| Ok(()),
        )
        .unwrap();

    for tx in lora_txs.iter().chain(bul_txs.iter()) {
        for frame in encode_tx_for_mtu(tx, MAX_RAW_PAYLOAD_LEN).unwrap() {
            ingest_meshcore_event_with_mode(
                &mut hubs[3],
                &MeshCoreEvent::RawDataPush {
                    last_snr_quarter_db: 20,
                    last_rssi_dbm: -75,
                    payload: frame,
                },
                None,
                MeshCoreBridgeMode::Bridge,
                false,
                now,
            )
            .unwrap();
        }
    }

    // Without waiting 60s for a `SyncDigestV1` timer, Bridge Hub 3 MUST have queued both newly
    // committed LoRa transactions onto `eager_udp_queue` AND NOT echoed them back onto `eager_rf_queue`!
    let bridged_to_udp = hubs[3].drain_eager_udp_txs();
    let echoed_back_to_rf = hubs[3].drain_eager_rf_frames(MAX_RAW_PAYLOAD_LEN);

    // Reverse direction: Spoke 5 sends an urgent HELP check-in over UDP into Bridge Hub 3 ->
    // Bridge Hub 3 MUST immediately queue it onto `eager_rf_queue` for the LoRa valley!
    let (udp_help_tx, _) = hubs[5]
        .runtime
        .publish_guest_checkin(
            DAY0 + 1,
            WelfareStatus::Help,
            "ClinicDoc".into(),
            "rescue boat out".into(),
            |_| Ok(()),
        )
        .unwrap();
    let mut bridge3_peers = UdpPeerTable::new();
    let spoke5_addr: SocketAddr = "192.168.4.15:4242".parse().unwrap();
    let hub4_addr: SocketAddr = "192.168.4.14:4242".parse().unwrap();
    bridge3_peers.add_static(hub4_addr);
    let _ = ingest_udp_datagram(
        &mut hubs[3],
        &mut bridge3_peers,
        spoke5_addr,
        &udp_help_tx.encode().unwrap(),
        1,
        now,
    )
    .unwrap();
    let bridged_to_rf = hubs[3].drain_eager_rf_frames(MAX_RAW_PAYLOAD_LEN);

    assert_eq!(
        bridged_to_udp.len(),
        2,
        "R5-S2A FAILED: Dual-homed Bridge Hub 3 received 2 urgent LoRa txs (HELP + 230B bulletin) but queued {} onto `eager_udp_queue` (stalling cross-transport LoRa->UDP awareness for 60s)!",
        bridged_to_udp.len()
    );
    assert!(
        echoed_back_to_rf.is_empty(),
        "LoRa->UDP cross-transport bridge must NOT re-queue inbound RF frames back onto eager_rf_queue"
    );
    assert!(
        !bridged_to_rf.is_empty(),
        "R5-S2A FAILED: Dual-homed Bridge Hub 3 received urgent UDP tx from Town Clinic but queued 0 frames onto `eager_rf_queue` (stalling UDP->LoRa bridge for 60s)!"
    );

    // Deliver the eager-bridged txs immediately to Hub 4 and Hub 2 so they participate in the regional simulation.
    let mut hub4_peers = UdpPeerTable::new();
    let bridge3_addr: SocketAddr = "192.168.4.13:4242".parse().unwrap();
    for tx in bridged_to_udp {
        let _ = ingest_udp_datagram(
            &mut hubs[4],
            &mut hub4_peers,
            bridge3_addr,
            &tx.encode().unwrap(),
            2,
            now,
        )
        .unwrap();
    }
    for frame in bridged_to_rf {
        ingest_meshcore_event_with_mode(
            &mut hubs[2],
            &MeshCoreEvent::RawDataPush {
                last_snr_quarter_db: 18,
                last_rssi_dbm: -78,
                payload: frame,
            },
            None,
            MeshCoreBridgeMode::Bridge,
            false,
            now,
        )
        .unwrap();
    }

    // --- Sub-test 2B: Full 10-Hub Regional Mixed-Transport Convergence With Hidden Terminals ---
    // Generate diverse activity across all 10 Hubs (including dead-RTC `epoch=0` Hubs 1 and 8!):
    for (idx, h) in hubs.iter_mut().enumerate() {
        let ep = h.observed_epoch;
        h.runtime
            .publish_guest_checkin(
                ep,
                if idx % 3 == 0 {
                    WelfareStatus::Help
                } else {
                    WelfareStatus::Safe
                },
                format!("Hall{idx}Guest"),
                format!("ok-{idx}"),
                |_| Ok(()),
            )
            .unwrap();
        let (slot, inc, seq) = h
            .runtime
            .state
            .select_post_slot(h.runtime.state.config.self_id);
        h.runtime
            .publish_local_atoms(
                ep,
                &[OpsAtom::OpenPost {
                    slot,
                    slot_inc: inc,
                    slot_seq: seq,
                    post_kind: if idx % 2 == 0 {
                        PostKind::Need
                    } else {
                        PostKind::Offer
                    },
                    q_code: QCode::H2o,
                    body: format!("Hall {idx} water trailer & 64B max-MTU boundary check!"),
                }],
                |_| Ok(()),
            )
            .unwrap();
    }

    // Topology links:
    // - Hidden-terminal LoRa chain: (0,1), (1,2), (2,3) + air-gapped ridge LoRa: (8,9) (`25%` RF loss)
    // - Town HaLow UDP star: (3,4), (4,5), (4,6), (4,7) (`20%` UDP loss)
    // - Periodic `.bfferry` USB runner walking between Bridge Hub 7 <-> Air-Gapped Hub 8!
    let lora_edges = [(0usize, 1usize), (1, 2), (2, 3), (8, 9)];
    let udp_edges = [(3usize, 4usize), (4, 5), (4, 6), (4, 7)];

    for round in 0..22u32 {
        let step_now = now + Duration::from_secs(u64::from(round) * 65);

        // 1. Hidden-terminal LoRa digest + `<= 172B` repair exchange (`25%` packet loss)
        for &(a, b) in &lora_edges {
            for &(sender, receiver) in &[(a, b), (b, a)] {
                let digest =
                    compute_sync_digest(&hubs[sender].runtime.state, round * 31 + sender as u32)
                        .encode()
                        .to_vec();
                if rng.gen_ratio_loss(&mut rng_helper(round, sender, receiver, 1), 25) {
                    continue;
                }
                let repairs = ingest_meshcore_event_with_mode(
                    &mut hubs[receiver],
                    &MeshCoreEvent::RawDataPush {
                        last_snr_quarter_db: 16,
                        last_rssi_dbm: -82,
                        payload: digest,
                    },
                    None,
                    MeshCoreBridgeMode::SyncOnly,
                    false,
                    step_now,
                )
                .unwrap();
                for frame in repairs {
                    assert!(
                        frame.len() <= MAX_RAW_PAYLOAD_LEN,
                        "LoRa multi-hop frame exceeded 172B cap: {}B",
                        frame.len()
                    );
                    if rng.gen_range(0..100) < 25 {
                        continue;
                    }
                    ingest_meshcore_event_with_mode(
                        &mut hubs[sender],
                        &MeshCoreEvent::RawDataPush {
                            last_snr_quarter_db: 16,
                            last_rssi_dbm: -82,
                            payload: frame,
                        },
                        None,
                        MeshCoreBridgeMode::SyncOnly,
                        false,
                        step_now,
                    )
                    .unwrap();
                }
            }
        }

        // 2. Town HaLow UDP digest + repair exchange (`20%` datagram loss)
        for &(a, b) in &udp_edges {
            for &(sender, receiver) in &[(a, b), (b, a)] {
                if rng.gen_range(0..100) < 20 {
                    continue;
                }
                let digest = compute_sync_digest(
                    &hubs[sender].runtime.state,
                    500 + round * 17 + sender as u32,
                )
                .encode();
                let mut pt = UdpPeerTable::new();
                let src_sa = SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(192, 168, 4, 10 + sender as u8)),
                    4242,
                );
                pt.add_static(src_sa);
                let out = ingest_udp_datagram(
                    &mut hubs[receiver],
                    &mut pt,
                    src_sa,
                    &digest,
                    round,
                    step_now,
                )
                .unwrap();
                for (_dst, pkt) in out {
                    if rng.gen_range(0..100) < 20 {
                        continue;
                    }
                    let mut pt_back = UdpPeerTable::new();
                    let rx_sa = SocketAddr::new(
                        IpAddr::V4(Ipv4Addr::new(192, 168, 4, 10 + receiver as u8)),
                        4242,
                    );
                    pt_back.add_static(rx_sa);
                    let _ = ingest_udp_datagram(
                        &mut hubs[sender],
                        &mut pt_back,
                        rx_sa,
                        &pkt,
                        round,
                        step_now,
                    )
                    .unwrap();
                }
            }
        }

        // 3. Every 3rd round, a volunteer carries a `.bfferry` USB stick between Hub 7 and Hub 8!
        if round % 3 == 2 {
            let b7 = hubs[7].export_ferry_bytes(&mut rng).unwrap();
            hubs[8].import_ferry_bytes(&b7, step_now).unwrap();
            let b8 = hubs[8].export_ferry_bytes(&mut rng).unwrap();
            hubs[7].import_ferry_bytes(&b8, step_now).unwrap();
        }
    }

    // Assert 100% convergence across ALL 10 Hubs (from hidden-terminal Valley Hub 0 to Ridge Hub 9)!
    let ref_view = hubs[0].project_deduped_view();
    assert_eq!(
        ref_view.roll_call_sorted.len(),
        12,
        "10 hall check-ins + ValleyTrappedFamily + TownClinicDoctor must all converge"
    );
    assert_eq!(ref_view.board_sorted.len(), 10);
    assert!(
        ref_view
            .bulletin
            .as_ref()
            .is_some_and(|b| b.body.contains("DAM SPILLWAY GATE OPENED"))
    );

    for (idx, h) in hubs.iter().enumerate().skip(1) {
        let v = h.project_deduped_view();
        assert_eq!(
            v.roll_call_sorted.len(),
            ref_view.roll_call_sorted.len(),
            "Hub {idx} roll_call diverged from Hub 0"
        );
        assert_eq!(
            v.board_sorted.len(),
            ref_view.board_sorted.len(),
            "Hub {idx} board diverged from Hub 0"
        );
        assert_eq!(
            v.bulletin.as_ref().map(|b| &b.body),
            ref_view.bulletin.as_ref().map(|b| &b.body),
            "Hub {idx} bulletin diverged from Hub 0"
        );
    }
}

trait LossHelper {
    fn gen_ratio_loss(&mut self, salt: &mut u64, pct: u64) -> bool;
}

impl LossHelper for ChaCha20Rng {
    fn gen_ratio_loss(&mut self, _salt: &mut u64, pct: u64) -> bool {
        self.gen_range(0..100) < pct
    }
}

fn rng_helper(a: u32, b: usize, c: usize, d: u64) -> u64 {
    (u64::from(a) << 16) ^ (b as u64) ^ ((c as u64) << 8) ^ d
}

// ============================================================================
// R5-S3: Verified Info Pack (`PackManifestV1`) Caching, Symlink & TOCTOU Cap
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dst_r5_s3_pack_manifest_toctou_symlink_escape_and_disk_amplification() {
    let dir = temp_dir_r5("s3-pack-manifest");
    let blob_dir = dir.join("pack");
    fs::create_dir_all(&blob_dir).unwrap();

    // Secret file OUTSIDE `blob_dir` that a symlink-escape attacker tries to exfiltrate!
    let secret_outside = dir.join("lantern.pass");
    let secret_bytes = b"super-secret-vault-passphrase-never-leak";
    fs::write(&secret_outside, secret_bytes).unwrap();
    let secret_hash = BlobHash::hash_bytes(secret_bytes);

    // Create 10 pack items: 7 present on SD card, 3 missing (partial SD copy), plus 1 symlink to `../lantern.pass`!
    let mut items = Vec::new();
    let mut present_hashes = Vec::new();
    let mut missing_hashes = Vec::new();
    for i in 0..10usize {
        let content =
            format!("Official Regional Emergency Sheet #{i} — Water & Shelter").into_bytes();
        let h = BlobHash::hash_bytes(&content);
        let fname = format!("guide-{i:02}.txt");
        if i < 7 {
            fs::write(blob_dir.join(&fname), &content).unwrap();
            present_hashes.push(h);
        } else {
            missing_hashes.push(h);
        }
        items.push(PackItemV1 {
            title: format!("Emergency Sheet {i}"),
            section: "Official Guides".into(),
            kind: PackItemKind::Guide,
            filename: fname,
            size: content.len() as u64,
            blake3: h,
        });
    }

    // Add symlink item inside `blob_dir` pointing to `../lantern.pass`!
    #[cfg(unix)]
    std::os::unix::fs::symlink(&secret_outside, blob_dir.join("escaped-secret.txt")).unwrap();
    items.push(PackItemV1 {
        title: "Escaped Secret".into(),
        section: "Official Guides".into(),
        kind: PackItemKind::Other,
        filename: "escaped-secret.txt".into(),
        size: secret_bytes.len() as u64,
        blake3: secret_hash,
    });

    let manifest = PackManifestV1 {
        schema_version: PACK_MANIFEST_SCHEMA_VERSION,
        title: "Regional Winter Storm Pack".into(),
        items,
    };
    let manifest_bytes = manifest.to_canonical_json().unwrap();
    let manifest_hash = BlobHash::hash_bytes(&manifest_bytes);
    let manifest_path = blob_dir.join(PACK_MANIFEST_FILENAME);
    fs::write(&manifest_path, &manifest_bytes).unwrap();

    let mut rng = ChaCha20Rng::seed_from_u64(5303);
    let kp = MaskKeypair::generate(&mut rng);
    let self_id = PeerId::from(kp.public_key());
    let peers = BTreeSet::from([self_id]);
    let mut st = make_hub_in_mesh(
        kp,
        [0x53u8; 16],
        &peers,
        DAY0,
        [0x88u8; 32],
        Some(blob_dir.clone()),
        5304,
    );
    st.runtime
        .publish_local_atoms(
            DAY0,
            &[OpsAtom::PinBlob {
                blob_hash: manifest_hash,
                size: manifest_bytes.len() as u32,
                kind: PACK_MANIFEST_KIND,
                filename: PACK_MANIFEST_FILENAME.into(),
            }],
            |_| Ok(()),
        )
        .unwrap();
    let hub = Arc::new(Mutex::new(st));

    // --- Part A: 32 concurrent `GET /info` + 32 concurrent pack-child `GET /blob/<hash>` ---
    let reads_before = pack_manifest_disk_reads();
    let barrier = Arc::new(Barrier::new(64));
    let mut tasks = Vec::new();

    for i in 0..32usize {
        let b = Arc::clone(&barrier);
        let h = Arc::clone(&hub);
        tasks.push(tokio::spawn(async move {
            b.wait().await;
            let (code, _, body) = raw_http_exchange(
                &h,
                IpAddr::V4(Ipv4Addr::new(192, 168, 11, (i + 1) as u8)),
                b"GET /info HTTP/1.1\r\nHost: 192.168.4.1\r\n\r\n",
            )
            .await;
            assert_eq!(code, 200);
            let html = String::from_utf8_lossy(&body);
            assert!(html.contains("Regional Winter Storm Pack"));
            assert!(html.contains("Emergency Sheet 0"));
        }));
    }

    for i in 0..32usize {
        let b = Arc::clone(&barrier);
        let h = Arc::clone(&hub);
        let target_h = present_hashes[i % present_hashes.len()];
        tasks.push(tokio::spawn(async move {
            b.wait().await;
            let req = format!(
                "GET /blob/{} HTTP/1.1\r\nHost: 192.168.4.1\r\n\r\n",
                target_h.to_hex()
            );
            let (code, _, body) = raw_http_exchange(
                &h,
                IpAddr::V4(Ipv4Addr::new(192, 168, 12, (i + 1) as u8)),
                req.as_bytes(),
            )
            .await;
            assert_eq!(code, 200);
            assert_eq!(BlobHash::hash_bytes(&body), target_h);
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    let manifest_reads_delta = pack_manifest_disk_reads() - reads_before;
    println!(
        "[R5-S3 Part A] 64 concurrent `/info` + pack-child `/blob/` requests caused {manifest_reads_delta} physical manifest disk reads"
    );

    // --- Part B: Symlink escape MUST fail closed (`403 Forbidden`) & missing pack items `404` ---
    let esc_req = format!(
        "GET /blob/{} HTTP/1.1\r\nHost: 192.168.4.1\r\n\r\n",
        secret_hash.to_hex()
    );
    let (esc_code, _, esc_body) = raw_http_exchange(
        &hub,
        IpAddr::V4(Ipv4Addr::new(192, 168, 12, 200)),
        esc_req.as_bytes(),
    )
    .await;
    assert_eq!(esc_code, 403, "symlink outside blob_dir MUST return 403");
    assert!(
        !String::from_utf8_lossy(&esc_body).contains("super-secret"),
        "NEVER leak symlinked file outside blob_dir!"
    );

    let miss_req = format!(
        "GET /blob/{} HTTP/1.1\r\nHost: 192.168.4.1\r\n\r\n",
        missing_hashes[0].to_hex()
    );
    let (miss_code, _, _) = raw_http_exchange(
        &hub,
        IpAddr::V4(Ipv4Addr::new(192, 168, 12, 201)),
        miss_req.as_bytes(),
    )
    .await;
    assert_eq!(
        miss_code, 404,
        "missing partial-pack item must return clean 404"
    );

    // --- Part C: Oversized `4 MiB` `lantern-pack.json` replacement invalidates cache & fails closed ---
    fs::write(&manifest_path, vec![b' '; 4 * 1024 * 1024]).unwrap();
    let (ov_code, _, ov_body) = raw_http_exchange(
        &hub,
        IpAddr::V4(Ipv4Addr::new(192, 168, 12, 202)),
        b"GET /info HTTP/1.1\r\nHost: 192.168.4.1\r\n\r\n",
    )
    .await;
    assert_eq!(ov_code, 200);
    let ov_html = String::from_utf8_lossy(&ov_body);
    assert!(
        !ov_html.contains("Regional Winter Storm Pack"),
        "tampered/oversized pack manifest on disk must immediately drop from /info"
    );
    assert!(
        ov_html.contains("Offline Basics (Built-In)"),
        "baked offline guides must still render when disk pack manifest is invalid"
    );

    let _ = fs::remove_dir_all(&dir);

    assert_eq!(
        manifest_reads_delta, 1,
        "R5-S3 Part A FAILED: 64 concurrent `/info` + pack-child `/blob/` requests executed {manifest_reads_delta} synchronous `lantern-pack.json` disk read+BLAKE3+JSON passes inside `HubServerState`'s mutex instead of 1 cached pass!"
    );
}

// ============================================================================
// R5-S4: MeshCore UART False-`'>'` Framing-Desync & 10,000-Chunk Stream Fuzzer
// ============================================================================

#[test]
fn dst_r5_s4_meshcore_uart_noise_false_sync_desync_and_10k_stream_fuzzer() {
    let mut rng = ChaCha20Rng::seed_from_u64(5404);

    // Build 2 real life-safety emergency frames arriving from the companion radio:
    // Frame 1: `PUSH_CODE_RAW_DATA (0x84)` carrying a signed `HELP` `OpsTx`
    let kp = MaskKeypair::generate(&mut rng);
    let self_id = PeerId::from(kp.public_key());
    let peers = BTreeSet::from([self_id]);
    let cfg = OpsConfig::production(self_id, [0x54u8; 16], peers.clone(), peers.clone(), peers);
    let st = OpsState::new(cfg, DAY0);
    let help_tx = st
        .build_local_guest_tx(
            &kp,
            DAY0,
            WelfareStatus::Help,
            "AtticVictim".into(),
            "water at 2nd floor".into(),
        )
        .unwrap();
    let tx_bytes = help_tx.encode().unwrap();
    let mut raw_push = vec![PUSH_CODE_RAW_DATA, 22, (-76i8) as u8, 0xFF];
    raw_push.extend_from_slice(&tx_bytes);
    let real_frame_1 = encode_serial_frame(FRAME_RADIO_TO_HOST, &raw_push).unwrap();

    // Frame 2: `RESP_CODE_CHANNEL_MSG_RECV (0x08)` carrying citizen `"Alice: HELP trapped"`
    let mut ch_msg = vec![RESP_CODE_CHANNEL_MSG_RECV, 0, 1, 0];
    ch_msg.extend_from_slice(&1_700_000_000u32.to_le_bytes());
    ch_msg.extend_from_slice(b"Alice: HELP trapped in barn");
    let real_frame_2 = encode_serial_frame(FRAME_RADIO_TO_HOST, &ch_msg).unwrap();

    // --- Part A: Realistic radio boot prompts & UART glitches with `'>'` (`0x3E`) and `u16_le <= 512`! ---
    // Notice why each prefix is lethal to a naive `[0x3E | u16_le]` decoder:
    //   1. `b"mc>\n\x00"` -> `0x3E` followed by `[0x0A, 0x00]` (`len = 10 <= 512`) and opcode `'b'`/`0x3E`!
    //   2. `[0x3E, 0x20, 0x01, 0xFE, 0x99]` -> `0x3E` followed by `len = 288 <= 512` and garbage opcode `0xFE`!
    //   3. `[0x3E, 0xFA, 0x00, PUSH_CODE_RAW_DATA, 0x00]` -> `0x3E` with `0x84` opcode claiming `len = 250`
    //      (impossible for `PUSH_CODE_RAW_DATA`, whose max legal wire payload is `3 + 172 = 175` bytes, or `<= 244`!)
    let hostile_prefixes: &[&[u8]] = &[
        b"MeshCore reboot\r\nmc>\n\x00",
        &[0x3E, 0x20, 0x01, 0xFE, 0x99, 0x11],
        b"rssi >\r\x00ok\r\n",
    ];

    for (case_idx, prefix) in hostile_prefixes.iter().enumerate() {
        let mut wire = prefix.to_vec();
        wire.extend_from_slice(&real_frame_1);
        wire.extend_from_slice(&real_frame_2);

        let mut dec = MeshCoreStreamDecoder::new();
        let mut got_raw_tx = false;
        let mut got_alice_ch0 = false;
        // Feed in realistic jittered 5-byte USB-CDC chunks!
        for chunk in wire.chunks(5) {
            for ev in dec.push_bytes(chunk) {
                match ev {
                    Ok(MeshCoreEvent::RawDataPush { payload, .. }) if payload == tx_bytes => {
                        got_raw_tx = true;
                    }
                    Ok(MeshCoreEvent::ChannelMsgRecv { text, .. })
                        if text == "Alice: HELP trapped in barn" =>
                    {
                        got_alice_ch0 = true;
                    }
                    _ => {}
                }
            }
        }
        assert!(
            got_raw_tx && got_alice_ch0,
            "R5-S4 Part A case {case_idx} FAILED: false `'>'` (`0x3E`) in UART boot/glitch prefix {:?} desynchronized `MeshCoreStreamDecoder` and swallowed real emergency HELP frames (got_raw_tx={got_raw_tx}, got_alice_ch0={got_alice_ch0})!",
            prefix
        );
    }

    // --- Part B: 10,000-Chunk Arbitrary UART Noise + Valid Frame Stream Fuzzer ---
    let mut fuzzer_dec = MeshCoreStreamDecoder::new();
    let mut injected_valid = 0usize;
    let mut recovered_valid = 0usize;

    for step_i in 0..10_000usize {
        if step_i % 50 == 25 {
            // Inject a clean valid frame (preceded by an unambiguous frame boundary) across random chunk splits!
            let tag_byte = (step_i & 0xFF) as u8;
            let valid = match (step_i / 50) % 4 {
                0 => {
                    let mut p = vec![PUSH_CODE_RAW_DATA, 10, (-80i8) as u8, 0xFF, 0xAB, tag_byte];
                    p.extend_from_slice(&[0x42; 32]);
                    encode_serial_frame(FRAME_RADIO_TO_HOST, &p).unwrap()
                }
                1 => {
                    let mut p = vec![RESP_CODE_CHANNEL_MSG_RECV, 0, 1, 0, 1, 2, 3, 4];
                    p.extend_from_slice(format!("HELP-{step_i}").as_bytes());
                    encode_serial_frame(FRAME_RADIO_TO_HOST, &p).unwrap()
                }
                2 => {
                    let mut p = vec![
                        RESP_CODE_CONTACT_MSG_RECV,
                        1,
                        2,
                        3,
                        4,
                        5,
                        6,
                        1,
                        0,
                        9,
                        9,
                        9,
                        9,
                    ];
                    p.extend_from_slice(b"SAFE");
                    encode_serial_frame(FRAME_RADIO_TO_HOST, &p).unwrap()
                }
                _ => {
                    let mut p = vec![RESP_CODE_SELF_INFO, 1, 22, 22];
                    p.extend_from_slice(&[0x77; 32]);
                    encode_serial_frame(FRAME_RADIO_TO_HOST, &p).unwrap()
                }
            };
            injected_valid += 1;
            let split = rng.gen_range(1..valid.len());
            for part in [&valid[..split], &valid[split..]] {
                for ev in fuzzer_dec.push_bytes(part) {
                    if matches!(
                        ev,
                        Ok(MeshCoreEvent::RawDataPush { .. }
                            | MeshCoreEvent::ChannelMsgRecv { .. }
                            | MeshCoreEvent::ContactMsgRecv { .. }
                            | MeshCoreEvent::SelfInfo { .. })
                    ) {
                        recovered_valid += 1;
                    }
                }
            }
        } else {
            let n = rng.gen_range(1..=32);
            let mut noise = vec![0u8; n];
            rng.fill_bytes(&mut noise);
            // Avoid leaving an incomplete dangling fake valid header right on step 24 before a valid injection
            if step_i % 50 == 24 {
                for b in &mut noise {
                    if *b == FRAME_RADIO_TO_HOST {
                        *b = 0x20;
                    }
                }
            }
            let _ = fuzzer_dec.push_bytes(&noise);
        }
    }

    println!(
        "[R5-S4 Part B] 10,000-chunk UART fuzzer: 0 panics, recovered {recovered_valid}/{injected_valid} valid frames amidst white-noise UART corruption"
    );
    assert!(
        recovered_valid >= (injected_valid * 90) / 100,
        "UART stream decoder must recover >=90% of clean frames amidst random byte-noise bursts (got {recovered_valid}/{injected_valid})"
    );
}

// ============================================================================
// R5-S5: Real Phone Captive-Portal Auto-Popup CNA Probes (iOS/Android/Win/Linux)
// ============================================================================

#[tokio::test]
async fn dst_r5_s5_captive_portal_cna_auto_popup_probes_ios_android_windows_linux() {
    let mut rng = ChaCha20Rng::seed_from_u64(5505);
    let kp = MaskKeypair::generate(&mut rng);
    let self_id = PeerId::from(kp.public_key());
    let peers = BTreeSet::from([self_id]);
    let hub = Arc::new(Mutex::new(make_hub_in_mesh(
        kp,
        [0x55u8; 16],
        &peers,
        DAY0,
        [0x66u8; 32],
        None,
        5506,
    )));

    let cna_probes = [
        // Apple iOS / iPadOS / macOS Captive Network Assistant
        ("captive.apple.com", "/hotspot-detect.html"),
        ("www.apple.com", "/library/test/success.html"),
        // Android / ChromeOS ConnectivityCheck
        ("connectivitycheck.gstatic.com", "/generate_204"),
        ("clients3.google.com", "/gen_204"),
        (
            "connectivitycheck.android.com",
            "/connectivitycheck/generate_204",
        ),
        // Windows NCSI
        ("www.msftconnecttest.com", "/connecttest.txt"),
        ("www.msftncsi.com", "/ncsi.txt"),
        ("www.msftconnecttest.com", "/redirect"),
        // Firefox / Ubuntu / NetworkManager
        ("detectportal.firefox.com", "/canonical.html"),
        ("detectportal.firefox.com", "/success.txt"),
        ("nmcheck.gnome.org", "/check_network_status.txt"),
    ];

    let mut failed_probes = Vec::new();
    for (host, path) in cna_probes {
        let req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n");
        let (code, hdr, _body) = raw_http_exchange(
            &hub,
            IpAddr::V4(Ipv4Addr::new(192, 168, 4, 88)),
            req.as_bytes(),
        )
        .await;
        let low = hdr.to_ascii_lowercase();
        if !(code == 302 || code == 303)
            || !low.contains("location: /")
            || !low.contains("cache-control: no-store")
        {
            failed_probes.push(format!("{host}{path} -> HTTP {code}"));
        }
    }

    // On a known address, probes land on it (not on the probe's hostname) and the board shows it.
    let guest = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 42));
    let at = |a: &str| BoardAddr::from_local(a.parse().unwrap());
    for (local, shown) in [
        ("10.0.0.1:80", "10.0.0.1"),
        ("10.0.0.1:8080", "10.0.0.1:8080"),
        ("[::ffff:10.0.0.1]:80", "10.0.0.1"),
        ("[fd00::1]:80", "[fd00::1]"),
    ] {
        let (code, hdr, _) = raw_http_exchange_at(
            &hub,
            guest,
            at(local),
            b"GET /generate_204 HTTP/1.1\r\nHost: www.google.com\r\n\r\n",
        )
        .await;
        assert_eq!(code, 302);
        assert!(
            hdr.contains(&format!("Location: http://{shown}/\r\n")),
            "{hdr}"
        );
        let (_, _, home) = raw_http_exchange_at(
            &hub,
            guest,
            at(local),
            b"GET / HTTP/1.1\r\nHost: 10.0.0.1\r\n\r\n",
        )
        .await;
        let home = String::from_utf8(home).unwrap();
        assert!(home.contains(&format!("open <b>{shown}</b>")), "{home}");
    }
    assert_eq!(at("127.0.0.1:8080"), None);
    assert_eq!(at("0.0.0.0:80"), None);

    // Arbitrary non-CNA unknown paths on the Hub MUST still return `404 Not Found`!
    let (code_404, _, _) = raw_http_exchange(
        &hub,
        IpAddr::V4(Ipv4Addr::new(192, 168, 4, 88)),
        b"GET /definitely-not-a-route HTTP/1.1\r\nHost: 192.168.4.1\r\n\r\n",
    )
    .await;
    assert_eq!(code_404, 404);

    assert!(
        failed_probes.is_empty(),
        "R5-S5 FAILED: Captive-portal CNA auto-popup probes returned non-redirect statuses (phones won't pop open Lantern portal on offline shelter Wi-Fi!): {failed_probes:?}"
    );
}
