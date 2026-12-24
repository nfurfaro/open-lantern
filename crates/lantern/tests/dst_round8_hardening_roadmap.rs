//! **Round 8 Hardening Roadmap DST Suite (`dst_round8_hardening_roadmap.rs`)**
//!
//! End-to-end deterministic multi-island simulation & adversarial byte-stream verification
//! covering Phases 1–3 of the Spine 5 CRDT Protocol Review & Hardening Roadmap (`F-01`..`F-11`):
//!
//! - **`R8-S1` (`F-02` + `F-07` + `F-08` — Multi-Hop MeshCore Repeater `out_path` Routing,
//!   SX126x Time-on-Air Token-Bucket Pacing, RFC 6206 Trickle `[I_min, I_max]`, & Triage-Priority Repairs):**
//!   `Pine Ridge` (holding `1` `PqBurn` of `Hilltop`, `1` Official `Bulletin`, `2` urgent `HELP`
//!   check-ins, `1` `Emergency` `OpenPostV2(Need)` + `AssignPost`, `1` `TeamCheckIn`, and `212`
//!   `Safe` guest check-ins) syncs to `Oak School` across a 2-hop MeshCore Repeater (`[0xA1, 0xB2]`)
//!   that drops **100%** of 0-hop raw frames and drops **25%** of directed repeater frames.
//!   Proves: (1) learned `out_path` enables multi-hop binary CRDT sync (`<= 172 B`), (2) rapid
//!   `25 ms` `poll_once` ticks never burst `> 2` background repair frames into the radio `txQueue`
//!   while eager local `HELP` writes bypass token exhaustion immediately, (3) `Tier 0 PqBurn`,
//!   `Tier 1 Bulletin`, and `Tier 2 HELP` arrive on `Oak School` in the first repair wave ahead of
//!   the 212 `Safe` backlog, and (4) quiet post-convergence rounds double Trickle `I` toward `I_max`.
//!
//! - **`R8-S2` (`F-03` + `F-04` + `F-05` + `F-11` — Transitive 4-Hub 1-Tap Pairing via `0x28`,
//!   `StrictPqMac` No-Downgrade, `LNTI\x03`, 4-Atom Batching, Active-Hub `0x0C` Dismiss, & Live `POST /desk/pq-burn`):**
//!   4 standalone vaults (`Pine North`, `Pine South`, `Pine East`, `Pine West`) link in a non-clique
//!   chain (`North <-> South`, `North <-> East`, `East <-> West`) under 20% RF packet loss.
//!   Proves: 4-atom guest batching on channel adoption, transitive `0x28 RosterVouchV1` convergence
//!   (including `pq_burn_commits`!), `StrictPqMac` preservation + `LNTI\x03` invite export, zero
//!   steady-state repair storms, active-Hub `POST /desk/resolve-guest` dismissal without slot
//!   poisoning, and live zero-downtime HTTP `POST /desk/pq-burn` (`< 16 KB` zero-JS `/desk`) on
//!   `Pine North` revoking stolen `Pine West` across all 3 surviving Halls!
//!
//! - **`R8-S3` (`F-07` + `F-09` — 512-Guest `0x27 SyncSubDigestV1` Repair Reduction & 128-IP
//!   Stateless `0x29` UDP Cookie Anti-Replay / Anti-Reflection Flood):**
//!   Floods 128 spoofed UDP `SocketAddr`s replaying a genuine `49 B` `0x26(SyncDigestV1)` against
//!   a 512-guest `Pine Ridge` Hub holding 64 active dynamic `UdpPeerTable` spokes (proving `0`
//!   spoke evictions and `0` `SignedTx` reflections), then reconciles a 1-op diff on `River Hall`
//!   (from a new DHCP IP via 2-way `0x29` cookie echo + `0x27 SyncSubDigestV1` drill-down) with
//!   **>30x–60x fewer repair transactions** than an 8-bucket dump!
//!
//! - **`R8-S4` (Air-Gapped LT `FountainEncoder`/`FountainDecoder` QR Carousel Under 35% Glare Loss
//!   & 25,000-Iteration Shell/Driver Byte-Stream Fuzzer):**
//!   Transfers an encrypted `.lantern-sync` bundle (with `pq_burn_proofs`) across an air-gapped QR
//!   carousel (`<= 256 B` droplets, mid-carousel start, 35% random droplet loss), and fuzzes
//!   `25,000` adversarial byte inputs across `MeshCoreStreamDecoder` (`out_path` Companion v3),
//!   `MeshtasticStreamDecoder`, `FountainDecoder`, `decode_wire_frame_with_auth`, and `ingest_udp_datagram`.

use std::collections::{BTreeSet, VecDeque};
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use lantern::hub_access::{DeskAccess, DeskPin};
use lantern::lantern_vault::{
    LANTERN_INVITE_MAGIC_V3, LanternPeerInvite, LanternVault, LanternVaultPersistence,
    derive_lantern_session_key_for_test, generate_fleet_kits, load_lantern_vault_with_session_key,
    load_lantern_vault_with_session_key_for_test, save_lantern_vault_with_session_key,
};
use lantern::ops_hub::{
    FIRST_LOAD_BUDGET_BYTES, HubConfig, HubServerState, MeshCoreBridgeMode, MeshSerialIo,
    RadioLink, UdpPeerTable, handle_http_stream, ingest_meshcore_event_with_mode,
    ingest_udp_datagram,
};
use lantern::radio_transport::{
    MeshCoreTransport, RADIO_SYNC_MTU, RadioBridgeParams, RadioBridgeSession,
};
use lantern_crypto::{derive_key, derive_pq_burn_commit};
use lantern_meshcore::meshcore::{
    CMD_SEND_RAW_DATA, FRAME_HOST_TO_RADIO, FRAME_RADIO_TO_HOST, MAX_RAW_PAYLOAD_LEN,
    MeshCoreEvent, MeshCoreStreamDecoder, PUSH_CODE_NEW_ADVERT, PUSH_CODE_RAW_DATA,
    RESP_CODE_CONTACT, RESP_CODE_SELF_INFO, encode_serial_frame,
};
use lantern_meshtastic::MeshtasticStreamDecoder;
use lantern_ops::{
    ChannelAuthMode, DEFAULT_FOUNTAIN_CHUNK_SIZE, FOUNTAIN_DROPLET_TAG_V1, FountainDecoder,
    FountainDropletV1, FountainEncoder, GeoPoint, MAX_FOUNTAIN_DROPLET_LEN, OPS_TAG_PQ_AUTH_V1,
    OpsAtom, OpsEvent, OpsState, OpsWireFrame, PeerId, PostKind, QCode, SubjectKey, TaskState,
    TrustBadge, Urgency, WelfareStatus, compute_repair_ops, compute_sync_digest,
    decode_wire_frame_with_auth,
};
use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const EPOCH_DAY: u32 = 20_620;

// =============================================================================
// Shared Deterministic Serial & HTTP Helpers
// =============================================================================

#[derive(Default)]
struct SimMeshSerial {
    rx: VecDeque<u8>,
    tx: Vec<u8>,
}

impl SimMeshSerial {
    fn push_rx(&mut self, bytes: &[u8]) {
        self.rx.extend(bytes);
    }

    fn take_tx(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.tx)
    }
}

impl MeshSerialIo for SimMeshSerial {
    fn read_chunk(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.rx.is_empty() {
            return Ok(0);
        }
        let n = buf.len().min(self.rx.len());
        for b in &mut buf[..n] {
            *b = self.rx.pop_front().unwrap();
        }
        Ok(n)
    }

    fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        self.tx.extend_from_slice(data);
        Ok(())
    }

    fn is_healthy(&self) -> bool {
        true
    }
}

fn parse_mc_host_frames(raw: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 3 <= raw.len() {
        if raw[i] != FRAME_HOST_TO_RADIO {
            i += 1;
            continue;
        }
        let len = u16::from_le_bytes([raw[i + 1], raw[i + 2]]) as usize;
        if i + 3 + len > raw.len() {
            break;
        }
        out.push(raw[i + 3..i + 3 + len].to_vec());
        i += 3 + len;
    }
    out
}

fn build_v3_contact_frame(
    opcode: u8,
    pk: [u8; 32],
    out_path_len_byte: u8,
    path_bytes: &[u8],
    name: &str,
) -> Vec<u8> {
    let mut payload = vec![opcode];
    payload.extend_from_slice(&pk);
    payload.push(1); // node_type
    payload.push(0); // flags
    payload.push(out_path_len_byte);
    let mut path_buf = [0u8; 64];
    path_buf[..path_bytes.len()].copy_from_slice(path_bytes);
    payload.extend_from_slice(&path_buf);
    let mut name_buf = [0u8; 32];
    let nb = name.as_bytes();
    let copy_n = nb.len().min(31);
    name_buf[..copy_n].copy_from_slice(&nb[..copy_n]);
    payload.extend_from_slice(&name_buf);
    encode_serial_frame(FRAME_RADIO_TO_HOST, &payload).unwrap()
}

fn build_self_info_frame(pk: [u8; 32], bw_hz: u32, sf: u8, cr: u8, name: &str) -> Vec<u8> {
    let mut payload = vec![RESP_CODE_SELF_INFO, 1, 22, 22];
    payload.extend_from_slice(&pk);
    payload.extend_from_slice(&[0u8; 12]);
    payload.extend_from_slice(&910_525u32.to_le_bytes());
    payload.extend_from_slice(&bw_hz.to_le_bytes());
    payload.push(sf);
    payload.push(cr);
    payload.extend_from_slice(name.as_bytes());
    payload.push(0);
    encode_serial_frame(FRAME_RADIO_TO_HOST, &payload).unwrap()
}

async fn send_http(state: &Arc<Mutex<HubServerState>>, raw_req: &[u8]) -> (u16, String, Vec<u8>) {
    let (mut client, server) = tokio::io::duplex(32_768);
    let st = Arc::clone(state);
    let srv = tokio::spawn(async move {
        handle_http_stream(server, IpAddr::V4(Ipv4Addr::LOCALHOST), st).await;
    });
    client.write_all(raw_req).await.unwrap();
    client.shutdown().await.unwrap();
    let mut resp = Vec::new();
    client.read_to_end(&mut resp).await.unwrap();
    srv.await.unwrap();

    let split = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP header terminator");
    let hdrs = String::from_utf8_lossy(&resp[..split]).into_owned();
    let body = resp[split + 4..].to_vec();
    let code: u16 = hdrs
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (code, hdrs, body)
}

async fn http_get(
    state: &Arc<Mutex<HubServerState>>,
    path: &str,
    cookie: Option<&str>,
) -> (u16, String, String) {
    let cookie_hdr = cookie
        .map(|c| format!("Cookie: {c}\r\n"))
        .unwrap_or_default();
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n{cookie_hdr}\r\n");
    let (code, hdrs, body) = send_http(state, req.as_bytes()).await;
    (code, hdrs, String::from_utf8(body).unwrap())
}

async fn http_post_form(
    state: &Arc<Mutex<HubServerState>>,
    path: &str,
    form: &str,
    cookie: Option<&str>,
) -> (u16, String) {
    let cookie_hdr = cookie
        .map(|c| format!("Cookie: {c}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: localhost\r\n{cookie_hdr}Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{form}",
        form.len()
    );
    let (code, hdrs, _) = send_http(state, req.as_bytes()).await;
    (code, hdrs)
}

fn extract_cookie(headers: &str, name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    for line in headers.lines() {
        let lower = line.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("set-cookie:") {
            let trimmed = line[line.len() - rest.len()..].trim();
            if trimmed.starts_with(&prefix) {
                return trimmed.split(';').next().map(str::to_string);
            }
        }
    }
    None
}

fn extract_csrf(html: &str) -> String {
    html.split("name=csrf value=\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("csrf input in HTML")
        .to_string()
}

// =============================================================================
// R8-S1: Multi-Hop MeshCore Repeater `out_path` Sync + ToA Token-Bucket Pacing
//        + Triage-Priority Repairs + RFC 6206 Trickle Backoff (`F-02`/`F-07`/`F-08`)
// =============================================================================

#[test]
fn dst_r8_s1_multihop_meshcore_repeater_out_path_toa_pacing_and_triage_priority_sync() {
    let mut rng = ChaCha8Rng::seed_from_u64(0x0801_2026_F278);
    let tmp = std::env::temp_dir().join(format!("lantern_r8_s1_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);

    let halls = vec![
        "Pine Ridge".to_string(),
        "Oak School".to_string(),
        "Hilltop".to_string(),
    ];
    let kits = generate_fleet_kits(&tmp, "pine-ridge", &halls, &mut rng).unwrap();

    let load_hub = |idx: usize, rng: &mut ChaCha8Rng| -> (Arc<Mutex<HubServerState>>, PeerId) {
        let key = fs::read_to_string(kits[idx].dir.join("lantern.enc.key")).unwrap();
        let (v, _) =
            load_lantern_vault_with_session_key(&kits[idx].dir.join("lantern.enc"), key.trim())
                .unwrap();
        let ferry = v.channel_ferry_secret("pine-ridge").unwrap();
        let names = v.build_petname_map();
        let rt = v.load_ops_runtime("pine-ridge", EPOCH_DAY).unwrap();
        let self_id = rt.state.config.self_id;
        let cfg = HubConfig::new("127.0.0.1:0".into(), None, rng);
        let mut hs = HubServerState::new(rt, names, cfg, EPOCH_DAY, None);
        hs.set_ferry_secret(ferry);
        (Arc::new(Mutex::new(hs)), self_id)
    };

    let (pine_hub, pine_id) = load_hub(0, &mut rng);
    let (oak_hub, oak_id) = load_hub(1, &mut rng);
    let hilltop_id = kits[2].hub_id;
    let hilltop_preimage: [u8; 32] = hex::decode(&kits[2].pq_burn_preimage_hex)
        .unwrap()
        .try_into()
        .unwrap();

    let slot_pine = pine_hub
        .lock()
        .unwrap()
        .register_radio_transport(RadioLink::Starting);
    let slot_oak = oak_hub
        .lock()
        .unwrap()
        .register_radio_transport(RadioLink::Starting);

    let now0 = Instant::now();

    // Seed Pine Ridge with:
    //   - Tier 0: PQ Burn of stolen `Hilltop`
    //   - 212 `Safe` guests (200 packed 4-per-tx via `build_local_guest_batch_txs` = 50 txs + 12 single-atom txs)
    //   - Tier 4: 1 `TeamCheckIn` ("SAR-Alpha")
    //   - Tier 3: 1 `Emergency` `OpenPostV2(Need)` + 1 `AssignPost` ("Medic-1")
    //   - Tier 2: 2 urgent `HELP` guest check-ins ("Elena SOS", "Marcus SOS")
    //   - Tier 1: 1 Official `SetBulletin` ("Boil-water notice in Pine Ridge")
    {
        let mut g = pine_hub.lock().unwrap();
        assert!(matches!(
            g.trigger_local_pq_burn(hilltop_id, hilltop_preimage, now0),
            lantern::ops_hub::PqBurnOutcome::Applied(_)
        ));
        let _ = g.drain_rf_control_frames_for(slot_pine);

        let batched_guests: Vec<(u16, WelfareStatus, String, String)> = (0..200u16)
            .map(|s| {
                (
                    s,
                    WelfareStatus::Safe,
                    format!("SafeFam{s:03}"),
                    "gym cot".into(),
                )
            })
            .collect();
        let ch_id = g.runtime.state.config.channel_id;
        let start_inc = g.runtime.state.committed.local_inc;
        let start_seq = g.runtime.state.committed.local_seq + 1;
        let batch_txs = OpsState::build_local_guest_batch_txs(
            &g.runtime.local_kp,
            &ch_id,
            start_inc,
            start_seq,
            EPOCH_DAY,
            &batched_guests,
        )
        .unwrap();
        assert_eq!(
            batch_txs.len(),
            50,
            "200 compact Safe guests must pack 4-per-tx"
        );
        for tx in batch_txs {
            g.runtime
                .drive_event_with_persist(OpsEvent::LocalPublishTx { tx }, |_| Ok(()))
                .unwrap();
        }
        for s in 200..212u16 {
            g.runtime
                .publish_local_atoms(
                    EPOCH_DAY,
                    &[OpsAtom::GuestCheckIn {
                        slot: s,
                        status: WelfareStatus::Safe,
                        handle: format!("SafeFam{s:03}"),
                        note: "annex".into(),
                    }],
                    |_| Ok(()),
                )
                .unwrap();
        }
        g.runtime
            .publish_local_atoms(
                EPOCH_DAY,
                &[OpsAtom::TeamCheckIn {
                    slot: 0,
                    status: WelfareStatus::Safe,
                    active_in_field: true,
                    headcount: 5,
                    interval_mins: 30,
                    geo: GeoPoint::new(49_51500, -117_29500),
                    callsign: "SAR-Alpha".into(),
                    sector: "North Creek".into(),
                }],
                |_| Ok(()),
            )
            .unwrap();
        // A post and its assignment wait on different roles: one transaction each.
        for group in lantern_ops::split_by_standing(
            &pine_id,
            &[
                OpsAtom::OpenPostV2 {
                    slot: 0,
                    slot_inc: 1,
                    slot_seq: 1,
                    post_kind: PostKind::Need,
                    q_code: QCode::Med,
                    urgency: Urgency::Emergency,
                    confirmed: true,
                    geo: GeoPoint::new(49_51234, -117_29456),
                    place: "Pine Ridge Clinic".into(),
                    body: "Emergency pediatric oxygen & nebulizer needed".into(),
                    contact: "Dr. Lin".into(),
                },
                OpsAtom::AssignPost {
                    target_author: pine_id,
                    slot: 0,
                    slot_inc: 1,
                    slot_seq: 1,
                    lamport: 1,
                    state: TaskState::Assigned,
                    confirmed: true,
                    unit: "Medic-1".into(),
                },
            ],
        ) {
            g.runtime
                .publish_local_atoms(EPOCH_DAY, &group, |_| Ok(()))
                .unwrap();
        }
        for (slot, handle) in [(212u16, "Elena SOS"), (213u16, "Marcus SOS")] {
            g.runtime
                .publish_local_atoms(
                    EPOCH_DAY,
                    &[OpsAtom::GuestCheckIn {
                        slot,
                        status: WelfareStatus::Help,
                        handle: handle.into(),
                        note: "urgent medical".into(),
                    }],
                    |_| Ok(()),
                )
                .unwrap();
        }
        let bul_tx = g
            .runtime
            .state
            .build_local_bulletin_tx(
                &g.runtime.local_kp,
                EPOCH_DAY,
                "Boil-water notice in Pine Ridge".into(),
            )
            .unwrap();
        g.runtime
            .drive_event_with_persist(OpsEvent::LocalPublishTx { tx: bul_tx }, |_| Ok(()))
            .unwrap();

        // Drain eager queues so 100% of historical state MUST sync via anti-entropy across the repeater!
        let _ = g.drain_eager_rf_frames_for(slot_pine, RADIO_SYNC_MTU);
        assert_eq!(g.runtime.project_view().roll_call_sorted.len(), 214);
    }

    // Initialize MeshCore transports + RadioBridgeSessions on both Hubs.
    let mut tr_pine = MeshCoreTransport::connect_and_init(
        SimMeshSerial::default(),
        1,
        0,
        MeshCoreBridgeMode::SyncOnly,
    )
    .unwrap();
    let mut tr_oak = MeshCoreTransport::connect_and_init(
        SimMeshSerial::default(),
        1,
        0,
        MeshCoreBridgeMode::SyncOnly,
    )
    .unwrap();
    let _ = tr_pine.serial_mut().take_tx();
    let _ = tr_oak.serial_mut().take_tx();

    // Feed Companion `SelfInfo` (LongFast `SF11 / 250 kHz / CR 5`) AND 2-hop repeater contacts:
    //   Pine Ridge reaches Oak School via 2-hop repeater path `[0xA1, 0xB2]`;
    //   Oak School reaches Pine Ridge via reverse 2-hop repeater path `[0xB2, 0xA1]`.
    tr_pine
        .serial_mut()
        .push_rx(&build_self_info_frame(pine_id.0, 250_000, 11, 5, "PineMC"));
    tr_oak
        .serial_mut()
        .push_rx(&build_self_info_frame(oak_id.0, 250_000, 11, 5, "OakMC"));
    tr_pine.serial_mut().push_rx(&build_v3_contact_frame(
        PUSH_CODE_NEW_ADVERT,
        oak_id.0,
        2,
        &[0xA1, 0xB2],
        "Oak-Radio",
    ));
    tr_oak.serial_mut().push_rx(&build_v3_contact_frame(
        RESP_CODE_CONTACT,
        pine_id.0,
        2,
        &[0xB2, 0xA1],
        "Pine-Radio",
    ));

    let mut sess_pine = RadioBridgeSession::new(
        RadioBridgeParams::meshcore_default(
            slot_pine,
            pine_id,
            MeshCoreBridgeMode::SyncOnly,
            "Lantern".into(),
            0,
            20, // I_min = 20s, I_max = 300s
        ),
        10,
        now0,
    );
    let mut sess_oak = RadioBridgeSession::new(
        RadioBridgeParams::meshcore_default(
            slot_oak,
            oak_id,
            MeshCoreBridgeMode::SyncOnly,
            "Lantern".into(),
            0,
            20,
        ),
        200,
        now0,
    );
    assert_eq!(sess_pine.trickle_bounds_secs(), (20, 300));

    #[derive(Default)]
    struct RepeaterStats {
        zero_hop_dropped: usize,
        directed_forwarded: usize,
        directed_lost: usize,
    }
    let mut stats = RepeaterStats::default();

    // Simulated 2-hop MeshCore Repeater chain:
    //   - Drops 100% of `path_len == 0` raw custom packets (proving F-02 is strictly required!)
    //   - Forwards `expected_path` packets with `loss_pct` random packet loss, enforcing `<= 172B` MTU!
    fn forward_repeater(
        raw_tx: Vec<u8>,
        expected_path: &[u8],
        dst: &mut MeshCoreTransport<SimMeshSerial>,
        loss_pct: u32,
        rng: &mut ChaCha8Rng,
        stats: &mut RepeaterStats,
    ) -> usize {
        let mut emitted_directed = 0usize;
        for cmd in parse_mc_host_frames(&raw_tx) {
            if cmd.first() == Some(&CMD_SEND_RAW_DATA) && cmd.len() >= 2 {
                let plen = cmd[1] as usize;
                assert!(cmd.len() >= 2 + plen);
                let payload = &cmd[2 + plen..];
                assert!(
                    payload.len() <= MAX_RAW_PAYLOAD_LEN,
                    "repeater sync payload {}B exceeded 172B MeshCore MTU",
                    payload.len()
                );
                if plen == 0 {
                    stats.zero_hop_dropped += 1;
                    continue;
                }
                if &cmd[2..2 + plen] == expected_path {
                    emitted_directed += 1;
                    if rng.gen_range(0..100) < loss_pct {
                        stats.directed_lost += 1;
                        continue;
                    }
                    stats.directed_forwarded += 1;
                    let mut push = vec![PUSH_CODE_RAW_DATA, 16, (-86i8) as u8, 0xFF];
                    push.extend_from_slice(payload);
                    dst.serial_mut()
                        .push_rx(&encode_serial_frame(FRAME_RADIO_TO_HOST, &push).unwrap());
                }
            }
        }
        emitted_directed
    }

    // Phase 1 (0% loss for the initial digest + first burst check so we deterministically measure
    // exact F-08 token-bucket burst bound AND F-07 triage-priority wave order!):
    let mut now = now0 + Duration::from_millis(300);
    sess_pine.poll_once(&mut tr_pine, &pine_hub, |_| {}, now);
    sess_oak.poll_once(&mut tr_oak, &oak_hub, |_| {}, now);
    assert_eq!(
        tr_pine.learned_paths().get(&oak_id.0),
        Some(&vec![0xA1, 0xB2])
    );
    assert_eq!(
        tr_oak.learned_paths().get(&pine_id.0),
        Some(&vec![0xB2, 0xA1])
    );

    // Deliver Oak School's bootstrap SyncDigestV1 across the `[0xB2, 0xA1]` repeater to Pine Ridge!
    let _ = tr_pine.serial_mut().take_tx();
    let oak_boot_tx = tr_oak.serial_mut().take_tx();
    assert!(
        forward_repeater(
            oak_boot_tx,
            &[0xB2, 0xA1],
            &mut tr_pine,
            0,
            &mut rng,
            &mut stats
        ) >= 1
    );

    now += Duration::from_millis(50);
    sess_pine.poll_once(&mut tr_pine, &pine_hub, |_| {}, now);
    // Tier 0 (`PqBurn`) emits IMMEDIATELY as a high-priority control frame!
    let immediate_tx = tr_pine.serial_mut().take_tx();
    assert!(
        forward_repeater(
            immediate_tx,
            &[0xA1, 0xB2],
            &mut tr_oak,
            0,
            &mut rng,
            &mut stats
        ) >= 1
    );
    sess_oak.poll_once(
        &mut tr_oak,
        &oak_hub,
        |_| {},
        now + Duration::from_millis(20),
    );
    let _ = tr_oak.serial_mut().take_tx();
    assert!(
        oak_hub
            .lock()
            .unwrap()
            .runtime
            .state
            .blocked_latch
            .contains(&hilltop_id),
        "F-07 Tier 0: PqBurn must arrive on Oak School immediately ahead of 212 Safe guests"
    );

    // Advance past the ToA-scaled RF Trickle listen window (~4..9.7s on LongFast), then hammer
    // 40 rapid `25 ms` ticks (= 1.0s): ToA token-bucket pacer MUST cap burst to `1..=2` frames!
    now += Duration::from_secs(11);
    let mut burst_directed_frames = 0usize;
    for _ in 0..40 {
        now += Duration::from_millis(25);
        sess_pine.poll_once(&mut tr_pine, &pine_hub, |_| {}, now);
        let tx_bytes = tr_pine.serial_mut().take_tx();
        burst_directed_frames += forward_repeater(
            tx_bytes,
            &[0xA1, 0xB2],
            &mut tr_oak,
            0,
            &mut rng,
            &mut stats,
        );
    }
    assert!(
        (1..=2).contains(&burst_directed_frames),
        "F-08 ToA token-bucket pacer must cap 40x25ms repair burst to 1..=2 frames, got {burst_directed_frames}"
    );

    // While background repair tokens on Pine Ridge are completely exhausted, publish a brand-new
    // eager local `HELP` check-in ("LiveEagerSOS") -> MUST transmit on the very next 25ms tick!
    {
        let mut g = pine_hub.lock().unwrap();
        let (eager_tx, _) = g
            .runtime
            .publish_local_atoms(
                EPOCH_DAY,
                &[OpsAtom::GuestCheckIn {
                    slot: 214,
                    status: WelfareStatus::Help,
                    handle: "LiveEagerSOS".into(),
                    note: "smoke inhalation".into(),
                }],
                |_| Ok(()),
            )
            .unwrap();
        g.enqueue_eager_tx(eager_tx);
    }
    now += Duration::from_millis(25);
    sess_pine.poll_once(&mut tr_pine, &pine_hub, |_| {}, now);
    let eager_wire = tr_pine.serial_mut().take_tx();
    assert_eq!(
        forward_repeater(
            eager_wire,
            &[0xA1, 0xB2],
            &mut tr_oak,
            0,
            &mut rng,
            &mut stats
        ),
        1,
        "F-08: eager local HELP write must bypass background token starvation immediately"
    );

    // Deliver the first repair wave + eager SOS to Oak School (plus 12s more paced tokens = ~2 more frames)
    // and verify F-07 Triage Priority: Bulletin (Tier 1) + HELP rows (Tier 2) arrive while < 20 Safe rows exist!
    for _ in 0..6 {
        now += Duration::from_secs(4);
        sess_pine.poll_once(&mut tr_pine, &pine_hub, |_| {}, now);
        let p_tx = tr_pine.serial_mut().take_tx();
        forward_repeater(p_tx, &[0xA1, 0xB2], &mut tr_oak, 0, &mut rng, &mut stats);
        sess_oak.poll_once(&mut tr_oak, &oak_hub, |_| {}, now);
        let _ = tr_oak.serial_mut().take_tx();
    }
    {
        let oak_early = oak_hub.lock().unwrap().runtime.project_view();
        assert_eq!(
            oak_early.bulletin.as_ref().map(|b| b.body.as_str()),
            Some("Boil-water notice in Pine Ridge"),
            "F-07 Tier 1: Official Bulletin must arrive in the first repair wave ahead of 212 Safe guests"
        );
        let help_handles: BTreeSet<&str> = oak_early
            .roll_call_sorted
            .iter()
            .filter(|r| r.status == WelfareStatus::Help)
            .map(|r| r.handle.as_str())
            .collect();
        assert!(
            help_handles.contains("Elena SOS")
                && help_handles.contains("Marcus SOS")
                && help_handles.contains("LiveEagerSOS"),
            "F-07 Tier 2: all 3 HELP check-ins must arrive in the first repair wave, got {help_handles:?}"
        );
        let safe_arrived = oak_early
            .roll_call_sorted
            .iter()
            .filter(|r| r.status == WelfareStatus::Safe)
            .count();
        assert!(
            safe_arrived < 40,
            "priority proof non-vacuity: HELP/Bulletin arrived when only {safe_arrived}/212 Safe rows had transferred"
        );
    }

    // Phase 2: Radio operator / Companion `SelfInfo` switches to town `MediumFast` LoRa PHY
    // (`SF9 / 250_000 Hz / CR 5`, ~490ms ToA, recommended in Spine 5 review for >200-guest catch-up),
    // and we turn on **25% random packet loss** across the 2-hop MeshCore repeater in BOTH directions
    // until Oak School converges 100% of all 215 guests + emergency board + team + bulletin!
    tr_pine
        .serial_mut()
        .push_rx(&build_self_info_frame(pine_id.0, 250_000, 9, 5, "PineMC"));
    tr_oak
        .serial_mut()
        .push_rx(&build_self_info_frame(oak_id.0, 250_000, 9, 5, "OakMC"));

    let mut converged_at_step = None;
    for step_idx in 0..800usize {
        now += Duration::from_secs(4);
        // Apply 25% bidirectional repeater packet loss for the main storm (steps 0..600),
        // then 10% loss on the tail so multi-attempt cooldowns heal deterministically.
        let loss = if step_idx < 600 { 25 } else { 10 };
        sess_pine.poll_once(&mut tr_pine, &pine_hub, |_| {}, now);
        sess_oak.poll_once(&mut tr_oak, &oak_hub, |_| {}, now);
        let tx_p = tr_pine.serial_mut().take_tx();
        let tx_o = tr_oak.serial_mut().take_tx();
        forward_repeater(tx_p, &[0xA1, 0xB2], &mut tr_oak, loss, &mut rng, &mut stats);
        forward_repeater(
            tx_o,
            &[0xB2, 0xA1],
            &mut tr_pine,
            loss,
            &mut rng,
            &mut stats,
        );

        if step_idx % 10 == 9 {
            let vp = pine_hub.lock().unwrap().runtime.project_view();
            let vo = oak_hub.lock().unwrap().runtime.project_view();
            if vp == vo {
                converged_at_step = Some(step_idx);
                break;
            }
        }
    }

    assert!(
        converged_at_step.is_some(),
        "Oak School failed to converge all 215 guests + emergency board + bulletin across 2-hop repeater under 25% loss"
    );
    assert!(
        stats.zero_hop_dropped > 50 && stats.directed_forwarded > 60 && stats.directed_lost > 10,
        "non-vacuity: zero_hop_dropped={}, directed_forwarded={}, directed_lost={}",
        stats.zero_hop_dropped,
        stats.directed_forwarded,
        stats.directed_lost
    );
    assert_eq!(
        oak_hub
            .lock()
            .unwrap()
            .runtime
            .project_view()
            .roll_call_sorted
            .len(),
        215
    );

    // Phase 3 (F-08 RFC 6206 Trickle Backoff): Now that both Hubs are 100% converged and quiet,
    // stepping across quiet periodic intervals MUST double `trickle_interval_secs()` toward `I_max = 300s`!
    let i_before = sess_oak.trickle_interval_secs();
    for _ in 0..80 {
        now += Duration::from_secs(10);
        sess_pine.poll_once(&mut tr_pine, &pine_hub, |_| {}, now);
        sess_oak.poll_once(&mut tr_oak, &oak_hub, |_| {}, now);
        let tx_p = tr_pine.serial_mut().take_tx();
        let tx_o = tr_oak.serial_mut().take_tx();
        forward_repeater(tx_p, &[0xA1, 0xB2], &mut tr_oak, 0, &mut rng, &mut stats);
        forward_repeater(tx_o, &[0xB2, 0xA1], &mut tr_pine, 0, &mut rng, &mut stats);
    }
    let i_after = sess_oak.trickle_interval_secs();
    assert!(
        i_after >= 160 && i_after > i_before,
        "F-08 RFC 6206: quiet post-convergence rounds must double Trickle interval toward I_max=300s (before={i_before}s, after={i_after}s)"
    );

    let _ = fs::remove_dir_all(&tmp);
}

// =============================================================================
// R8-S2: Transitive 4-Hub 1-Tap Pairing + `StrictPqMac` No-Downgrade + `LNTI\x03`
//        + 4-Atom Batching + Active-Hub `0x0C` Dismiss + Live `POST /desk/pq-burn`
// =============================================================================

#[tokio::test]
async fn dst_r8_s2_transitive_4hub_1tap_strict_pq_mac_lnti_v3_and_live_http_desk_pq_burn() {
    let mut rng = ChaCha8Rng::seed_from_u64(0x0802_2026_F34B);
    let tmp = std::env::temp_dir().join(format!("lantern_r8_s2_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    let hall_names = ["Pine North", "Pine South", "Pine East", "Pine West"];
    let desk_pin = DeskPin::parse("7892-3456").unwrap();

    struct AdHocHall {
        id: PeerId,
        pq_preimage: [u8; 32],
        pq_commit: [u8; 32],
        vault_path: std::path::PathBuf,
        passphrase: String,
        state: Arc<Mutex<HubServerState>>,
        anon_csrf: String,
    }

    let mut halls: Vec<AdHocHall> = Vec::with_capacity(4);
    for (idx, &name) in hall_names.iter().enumerate() {
        let dir = tmp.join(format!("hall_{idx}"));
        fs::create_dir_all(&dir).unwrap();
        let vpath = dir.join("lantern.enc");
        let mut vault = LanternVault::initialize(name, &mut rng);
        vault.ensure_channel("pine-ridge", &mut rng).unwrap();

        let kp = vault.active_mask().unwrap();
        let self_id = PeerId::from(kp.public_key());
        let pq_preimage = derive_key("pine-ridge-r8-s2-burn", &[name.as_bytes()]);
        let pq_commit = derive_pq_burn_commit(self_id.as_bytes(), &pq_preimage);

        let mut rt = vault.load_ops_runtime("pine-ridge", EPOCH_DAY).unwrap();
        // Register each standalone Hub's own cold PQ burn commitment BEFORE any 1-tap linking!
        let fid = rt.flock_id_hex.clone();
        rt.drive_event_with_persist(
            OpsEvent::RegisterPqBurnCommit {
                peer: self_id,
                commit: pq_commit,
            },
            |pending| vault.save_pending_ops(&fid, pending),
        )
        .unwrap();
        vault.save_pending_ops(&fid, &rt.state).unwrap();

        let passphrase = format!("pine-ridge-test-pass-{idx}");
        let sk = derive_lantern_session_key_for_test(&passphrase, &mut rng).unwrap();
        save_lantern_vault_with_session_key(&vpath, &sk, &mut vault, &mut rng).unwrap();

        let petnames = vault.build_petname_map();
        let mut cfg = HubConfig::new("127.0.0.1:0".into(), None, &mut rng);
        cfg.rate_limit_burst = 500.0;
        cfg.rate_limit_refill_per_sec = 500.0;
        cfg.desk_pin = Some(desk_pin.clone());
        let anon_csrf = cfg.csrf_nonce.clone();
        let mut hs = HubServerState::new(
            rt,
            petnames,
            cfg,
            EPOCH_DAY,
            Some(Box::new(LanternVaultPersistence {
                vault,
                vault_path: vpath.clone(),
                session_key: sk,
            })),
        );
        hs.desk = DeskAccess::new(Some(desk_pin.clone()));

        halls.push(AdHocHall {
            id: self_id,
            pq_preimage,
            pq_commit,
            vault_path: vpath,
            passphrase,
            state: Arc::new(Mutex::new(hs)),
            anon_csrf,
        });
    }

    // Pre-link local activity:
    //   - `Pine North` (0): 2 households
    //   - `Pine South` (1): 2 households
    //   - `Pine East`  (2): 12 households -> when East joins established `{North, South}`, East
    //     is guaranteed to run `Adopt & Merge` and pack 12 guests into `3` 4-atom batched txs!
    //   - `Pine West`  (3): 2 households (West will later be stolen and PQ-burned!)
    let pre_counts = [2usize, 2, 12, 2];
    for (idx, &cnt) in pre_counts.iter().enumerate() {
        let mut g = halls[idx].state.lock().unwrap();
        for k in 0..cnt {
            g.runtime
                .publish_guest_checkin(
                    EPOCH_DAY,
                    if k == 0 && idx == 3 {
                        WelfareStatus::Help
                    } else {
                        WelfareStatus::Safe
                    },
                    format!("H{idx}Fam{k:02}"),
                    "shelter".into(),
                    |_| Ok(()),
                )
                .unwrap();
        }
        let _ = g.drain_eager_rf_frames(MAX_RAW_PAYLOAD_LEN);
    }

    let mut now = Instant::now();

    // Lossy shuffled RF broadcast mesh simulator (20% random packet drop on non-control rounds,
    // enforcing `<= 172B` LoRa MTU on every single emitted wire frame!).
    let pump_lossy_rf = |halls: &[AdHocHall],
                         now: &mut Instant,
                         rounds: usize,
                         drop_pct: u32,
                         rng: &mut ChaCha8Rng| {
        for r in 0..rounds {
            *now += Duration::from_secs(7);
            let mut air: Vec<(usize, Vec<u8>)> = Vec::new();
            for (src, h) in halls.iter().enumerate() {
                let mut g = h.state.lock().unwrap();
                for f in g.drain_rf_control_frames() {
                    assert!(f.len() <= MAX_RAW_PAYLOAD_LEN);
                    air.push((src, f));
                }
                for f in g.drain_eager_rf_frames(MAX_RAW_PAYLOAD_LEN) {
                    assert!(f.len() <= MAX_RAW_PAYLOAD_LEN);
                    air.push((src, f));
                }
                for f in g.flush_due_rf_repairs(*now, MAX_RAW_PAYLOAD_LEN, 8) {
                    assert!(f.len() <= MAX_RAW_PAYLOAD_LEN);
                    air.push((src, f));
                }
                if r % 2 == 1 {
                    let salt = 1_000 + (src as u32) * 53 + (r as u32);
                    air.push((src, g.encode_sync_digest(salt)));
                }
            }
            air.shuffle(rng);

            let mut wave = 0usize;
            while !air.is_empty() && wave < 6 {
                wave += 1;
                let batch = std::mem::take(&mut air);
                for (src, payload) in batch {
                    for (dst, h_dst) in halls.iter().enumerate() {
                        if dst == src || (drop_pct > 0 && rng.gen_range(0..100) < drop_pct) {
                            continue;
                        }
                        let mut g_dst = h_dst.state.lock().unwrap();
                        let replies = ingest_meshcore_event_with_mode(
                            &mut g_dst,
                            &MeshCoreEvent::RawDataPush {
                                last_snr_quarter_db: 18,
                                last_rssi_dbm: -78,
                                payload: payload.clone(),
                            },
                            Some(1),
                            MeshCoreBridgeMode::Bridge,
                            false,
                            *now,
                        )
                        .unwrap();
                        for rep in replies {
                            assert!(
                                rep.len() <= MAX_RAW_PAYLOAD_LEN,
                                "RF reply {}B exceeded 172B MTU",
                                rep.len()
                            );
                            air.push((dst, rep));
                        }
                    }
                }
                air.shuffle(rng);
            }
        }
    };

    // 1. Link `{North (0)} <-> {South (1)}` via 1-tap `HubLinkGrantV1`.
    for h in &halls {
        h.state.lock().unwrap().queue_hub_beacon();
    }
    pump_lossy_rf(&halls, &mut now, 2, 0, &mut rng);
    let id0 = halls[0].id;
    let id1 = halls[1].id;
    let id2 = halls[2].id;
    let id3 = halls[3].id;
    halls[0]
        .state
        .lock()
        .unwrap()
        .approve_discovered_hub_link(id1, now)
        .unwrap();
    halls[1]
        .state
        .lock()
        .unwrap()
        .approve_discovered_hub_link(id0, now)
        .unwrap();
    pump_lossy_rf(&halls, &mut now, 1, 0, &mut rng);
    pump_lossy_rf(&halls, &mut now, 5, 25, &mut rng);

    // 2. Link `{North (0)} <-> {East (2)}` ONLY (`South` never taps `East`!).
    //    `{North, South}` is now an established multi-Hub mesh -> `East` MUST adopt `{North, South}`
    //    and pack its 12 pre-link guests into `3` 4-atom batched `SignedOpsTxV1`s!
    for h in &halls {
        h.state.lock().unwrap().queue_hub_beacon();
    }
    pump_lossy_rf(&halls, &mut now, 2, 0, &mut rng);
    halls[0]
        .state
        .lock()
        .unwrap()
        .approve_discovered_hub_link(id2, now)
        .unwrap();
    halls[2]
        .state
        .lock()
        .unwrap()
        .approve_discovered_hub_link(id0, now)
        .unwrap();
    pump_lossy_rf(&halls, &mut now, 2, 0, &mut rng);
    {
        let east_signed_txs = halls[2]
            .state
            .lock()
            .unwrap()
            .runtime
            .state
            .committed
            .op_log
            .values()
            .filter(|tx| tx.signer == id2)
            .count();
        assert_eq!(
            east_signed_txs, 3,
            "12 adopted guests on Pine East must pack 4-per-tx into 3 batched SignedOpsTxV1s (got {east_signed_txs})"
        );
    }
    pump_lossy_rf(&halls, &mut now, 6, 20, &mut rng);

    // 3. Link `{East (2)} <-> {West (3)}` ONLY (`North` and `South` NEVER tap `West`!).
    for h in &halls {
        h.state.lock().unwrap().queue_hub_beacon();
    }
    pump_lossy_rf(&halls, &mut now, 2, 0, &mut rng);
    halls[2]
        .state
        .lock()
        .unwrap()
        .approve_discovered_hub_link(id3, now)
        .unwrap();
    halls[3]
        .state
        .lock()
        .unwrap()
        .approve_discovered_hub_link(id2, now)
        .unwrap();
    // Deliver 1-tap grant, then pump under 25% RF packet loss + 2 clean heal rounds so all 4 Halls
    // converge transitively via `0x28 RosterVouchV1`!
    pump_lossy_rf(&halls, &mut now, 1, 0, &mut rng);
    pump_lossy_rf(&halls, &mut now, 8, 25, &mut rng);
    pump_lossy_rf(&halls, &mut now, 3, 0, &mut rng);

    let expected_members = BTreeSet::from([id0, id1, id2, id3]);
    let expected_cid = halls[0]
        .state
        .lock()
        .unwrap()
        .runtime
        .state
        .config
        .channel_id;
    let ref_view = halls[0].state.lock().unwrap().runtime.project_view();
    assert_eq!(
        ref_view.roll_call_sorted.len(),
        18,
        "all 2+12+2+2 = 18 pre-link households must merge across 4 Halls"
    );

    for (idx, h) in halls.iter().enumerate() {
        let g = h.state.lock().unwrap();
        assert_eq!(g.runtime.state.config.channel_id, expected_cid);
        assert_eq!(
            g.runtime.state.config.channel_auth_mode,
            ChannelAuthMode::StrictPqMac,
            "F-03: Hall {idx} must preserve/promote StrictPqMac without downgrade"
        );
        // D15: transitively vouched Halls live in the effective roster, not the Desk anchors.
        assert_eq!(
            g.runtime.state.effective_roster().members,
            expected_members,
            "F-04: Hall {idx} failed transitive 4-Hub 0x28 RosterVouchV1 convergence"
        );
        // F-03 + F-04: `Pine West`'s `pq_burn_commit` MUST have propagated transitively via `0x28` to `Pine North`!
        assert_eq!(
            g.runtime.state.config.pq_burn_commits.get(&id3),
            Some(&halls[3].pq_commit),
            "Hall {idx} missing Pine West's pq_burn_commit after transitive 0x28 vouching"
        );
        assert_eq!(g.runtime.project_view(), ref_view);
    }

    // Verify F-03 `LNTI\x03` invite exported from persisted `Pine North` vault carries `StrictPqMac` + `pq_burn_commits`!
    {
        let (reloaded_north, _) = load_lantern_vault_with_session_key_for_test(
            &halls[0].vault_path,
            &halls[0].passphrase,
        )
        .unwrap();
        let (_, invite_tok) = reloaded_north.export_peer_invite("pine-ridge").unwrap();
        let raw_inv = hex::decode(invite_tok.strip_prefix("lantern1:").unwrap()).unwrap();
        assert_eq!(&raw_inv[..5], LANTERN_INVITE_MAGIC_V3);
        let parsed_inv = LanternPeerInvite::verify_and_decode(&invite_tok).unwrap();
        assert_eq!(parsed_inv.channel_auth_mode, ChannelAuthMode::StrictPqMac);
        assert_eq!(
            parsed_inv.pq_burn_commits.get(&id3),
            Some(&halls[3].pq_commit)
        );
    }

    // Verify zero perpetual repair storm on steady-state `SyncDigestV1`!
    let steady_digest = halls[0].state.lock().unwrap().encode_sync_digest(0x4444);
    for h in halls.iter().skip(1) {
        let mut g = h.state.lock().unwrap();
        let rep = ingest_meshcore_event_with_mode(
            &mut g,
            &MeshCoreEvent::RawDataPush {
                last_snr_quarter_db: 20,
                last_rssi_dbm: -70,
                payload: steady_digest.clone(),
            },
            Some(1),
            MeshCoreBridgeMode::Bridge,
            false,
            now + Duration::from_secs(30),
        )
        .unwrap();
        assert!(
            rep.is_empty(),
            "converged 4-Hub mesh must emit 0 repair storm frames"
        );
    }

    // 4. Sign into `/desk` over live HTTP on `Pine North` (Hall 0):
    //    - Verify `/desk` is zero-JS and strictly `< FIRST_LOAD_BUDGET_BYTES` (`16,384 B`).
    //    - Exercise `POST /desk/resolve-guest` (`0x0C SetGuestDisposition` `Dismiss`) on an ACTIVE
    //      `Pine East` guest row, verify it disappears across the mesh, and verify slot reuse on `Pine East` is NOT poisoned!
    //    - Execute live `POST /desk/pq-burn` pasting `<west_pk_hex>:<west_preimage_hex>` (`F-11`)
    //      to amputate stolen `Pine West` across all 3 surviving Halls without stopping the portal!
    let (code_login, hdrs_login) = http_post_form(
        &halls[0].state,
        "/desk/login",
        &format!(
            "csrf={}&name=Dana&pin={}",
            halls[0].anon_csrf,
            desk_pin.display()
        ),
        None,
    )
    .await;
    assert_eq!(code_login, 303);
    let desk_cookie = extract_cookie(&hdrs_login, "bf_desk").expect("bf_desk session cookie");

    let (code_desk, _, desk_html) = http_get(&halls[0].state, "/desk", Some(&desk_cookie)).await;
    assert_eq!(code_desk, 200);
    assert!(
        desk_html.len() < FIRST_LOAD_BUDGET_BYTES,
        "/desk HTML ({} B) exceeded 16 KiB FIRST_LOAD_BUDGET_BYTES",
        desk_html.len()
    );
    assert!(!desk_html.to_ascii_lowercase().contains("<script"));
    assert!(desk_html.contains("action=/desk/pq-burn"));
    let desk_csrf = extract_csrf(&desk_html);

    // Active-Hub `0x0C` dismissal of `H2Fam00` on `Pine East` (Hall 2) + slot reuse check (`F-05`):
    let (east_slot0, east_inc, east_seq) = {
        let g = halls[0].state.lock().unwrap();
        let row = g
            .runtime
            .project_view()
            .roll_call_sorted
            .into_iter()
            .find(|r| r.handle == "H2Fam00")
            .expect("H2Fam00 present");
        match row.subject {
            SubjectKey::Guest { hub, slot } => {
                assert_eq!(hub, id2);
                (slot, row.inc, row.seq)
            }
            _ => panic!("expected guest"),
        }
    };
    let (code_dis, _) = http_post_form(
        &halls[0].state,
        "/desk/resolve-guest",
        &format!(
            "csrf={desk_csrf}&hub={}&slot={east_slot0}&inc={east_inc}&seq={east_seq}&action=dismiss&redirect=/roll",
            id2.to_hex()
        ),
        Some(&desk_cookie),
    )
    .await;
    assert_eq!(code_dis, 303);
    pump_lossy_rf(&halls, &mut now, 3, 0, &mut rng);
    for h in &halls {
        assert!(
            h.state
                .lock()
                .unwrap()
                .runtime
                .project_view()
                .roll_call_sorted
                .iter()
                .all(|r| r.handle != "H2Fam00"),
            "F-05: active-Hub 0x0C dismissal must replicate across all 4 Halls"
        );
    }

    // Live `POST /desk/pq-burn` on `Pine North` revoking stolen `Pine West` (`id3`)!
    let burn_token_encoded = format!("{}%3A{}", id3.to_hex(), hex::encode(halls[3].pq_preimage));
    let (code_burn, hdrs_burn) = http_post_form(
        &halls[0].state,
        "/desk/pq-burn",
        &format!("csrf={desk_csrf}&token={burn_token_encoded}"),
        Some(&desk_cookie),
    )
    .await;
    assert_eq!(code_burn, 303);
    assert!(hdrs_burn.contains("/desk?ok=pq_burn"), "{hdrs_burn}");

    // Propagate the single 87B `0x26(0x25)` burn frame across RF to `Pine South` and `Pine East`!
    pump_lossy_rf(&halls[..3], &mut now, 2, 0, &mut rng);

    // Thief holding stolen `Pine West` (`id3` Ed25519 key + `StrictPqMac` `ferry_secret`!) blasts a
    // valid `0x26`-wrapped fake SOS to all 3 healthy Halls -> MUST be dropped everywhere!
    let wrapped_thief_tx = {
        let mut gw = halls[3].state.lock().unwrap();
        let (evil_tx, _) = gw
            .runtime
            .publish_guest_checkin(
                EPOCH_DAY,
                WelfareStatus::Help,
                "THIEF-FAKE-SOS".into(),
                "stolen hub".into(),
                |_| Ok(()),
            )
            .unwrap();
        gw.wrap_wire_frame(evil_tx.encode().unwrap())
    };

    for (idx, h) in halls.iter().take(3).enumerate() {
        let mut g = h.state.lock().unwrap();
        assert!(
            g.runtime.state.blocked_latch.contains(&id3),
            "Hall {idx} failed to latch live /desk/pq-burn revocation of Pine West"
        );
        let _ = ingest_meshcore_event_with_mode(
            &mut g,
            &MeshCoreEvent::RawDataPush {
                last_snr_quarter_db: 22,
                last_rssi_dbm: -68,
                payload: wrapped_thief_tx.clone(),
            },
            Some(1),
            MeshCoreBridgeMode::Bridge,
            false,
            now + Duration::from_secs(5),
        )
        .unwrap();
        let v = g.runtime.project_view();
        for row in &v.roll_call_sorted {
            assert_ne!(row.handle, "THIEF-FAKE-SOS");
            if matches!(row.subject, SubjectKey::Guest { hub, .. } if hub == id3) {
                assert_eq!(row.trust, TrustBadge::Quarantined);
            }
        }
    }

    let _ = fs::remove_dir_all(&tmp);
}

// =============================================================================
// R8-S3: 512-Guest `0x27 SyncSubDigestV1` >50x Repair Reduction + 128-IP
//        Stateless `0x29` UDP Cookie Replay & Reflection Defense (`F-07`/`F-09`)
// =============================================================================

#[test]
fn dst_r8_s3_512_guest_sub_digest_52x_reduction_and_128_ip_udp_cookie_replay_flood() {
    let mut rng = ChaCha8Rng::seed_from_u64(0x0803_2026_F790);
    let tmp = std::env::temp_dir().join(format!("lantern_r8_s3_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);

    let halls = vec!["Pine Ridge".to_string(), "River Hall".to_string()];
    let kits = generate_fleet_kits(&tmp, "pine-ridge", &halls, &mut rng).unwrap();

    let load_hub = |idx: usize, rng: &mut ChaCha8Rng| -> HubServerState {
        let key = fs::read_to_string(kits[idx].dir.join("lantern.enc.key")).unwrap();
        let (v, _) =
            load_lantern_vault_with_session_key(&kits[idx].dir.join("lantern.enc"), key.trim())
                .unwrap();
        let ferry = v.channel_ferry_secret("pine-ridge").unwrap();
        let names = v.build_petname_map();
        let rt = v.load_ops_runtime("pine-ridge", EPOCH_DAY).unwrap();
        let cfg = HubConfig::new("127.0.0.1:0".into(), None, rng);
        let mut hs = HubServerState::new(rt, names, cfg, EPOCH_DAY, None);
        hs.set_ferry_secret(ferry);
        hs
    };

    let mut pine = load_hub(0, &mut rng);
    let mut river = load_hub(1, &mut rng);
    let now = Instant::now();

    // Populate `Pine Ridge` with 512 guests (`Guest000`..`Guest511`), replicating 511 to `River Hall`
    // and dropping `Guest404` (`HELP`!) to model 1 lost packet in a 512-guest shelter.
    for i in 0..512usize {
        let (tx, _) = pine
            .runtime
            .publish_guest_checkin(
                EPOCH_DAY,
                if i == 404 {
                    WelfareStatus::Help
                } else {
                    WelfareStatus::Safe
                },
                format!("Guest{i:03}"),
                "pine gym".into(),
                |_| Ok(()),
            )
            .unwrap();
        if i != 404 {
            river.ingest_signed_tx(tx, now).unwrap();
        }
    }
    let _ = pine.drain_eager_rf_frames(MAX_RAW_PAYLOAD_LEN);
    let _ = river.drain_eager_rf_frames(MAX_RAW_PAYLOAD_LEN);
    let _ = pine.drain_eager_udp_txs();
    let _ = river.drain_eager_udp_txs();
    assert_eq!(river.runtime.project_view().roll_call_sorted.len(), 511);

    // -------------------------------------------------------------------------
    // Part A (`F-09`): Fill `Pine Ridge`'s `UdpPeerTable` with 64 legitimate dynamic spokes,
    //                  then replay a genuine `49B` `0x26(SyncDigestV1)` from **128 spoofed IPs**!
    // -------------------------------------------------------------------------
    let mut pine_udp_peers = UdpPeerTable::new();
    let mut legit_spokes = Vec::with_capacity(64);
    for k in 1..=64u8 {
        let sa: SocketAddr = format!("10.44.0.{k}:4970").parse().unwrap();
        assert!(pine_udp_peers.touch(sa, now));
        legit_spokes.push(sa);
    }
    assert_eq!(pine_udp_peers.active_addrs(now).len(), 64);

    let captured_49b = river.encode_sync_digest(0x7788);
    assert_eq!(captured_49b.len(), 49);
    let mac_key = pine.pq_channel_mac_key();

    for spoof_idx in 0..128u16 {
        let spoof_sa: SocketAddr = format!(
            "198.51.{}.{}:{}",
            (spoof_idx / 64) + 10,
            (spoof_idx % 64) + 1,
            9000 + spoof_idx
        )
        .parse()
        .unwrap();
        let replies = ingest_udp_datagram(
            &mut pine,
            &mut pine_udp_peers,
            spoof_sa,
            &captured_49b,
            1_000 + u32::from(spoof_idx),
            now,
        )
        .unwrap();

        assert!(
            !pine_udp_peers.is_known(spoof_sa, now),
            "F-09: spoofed replay IP {spoof_sa} must NEVER enter UdpPeerTable without echoing cookie"
        );
        assert!(replies.len() <= 1);
        for (_, pkt) in &replies {
            assert!(
                pkt.len() < captured_49b.len(),
                "F-09: cookie challenge ({} B) must be < 49B request (0x amplification)",
                pkt.len()
            );
            assert!(
                !matches!(
                    decode_wire_frame_with_auth(
                        pkt,
                        ChannelAuthMode::StrictPqMac,
                        mac_key.as_ref()
                    ),
                    Ok((
                        OpsWireFrame::SignedTx(_) | OpsWireFrame::SyncSubDigest(_),
                        _
                    ))
                ),
                "F-09: must NEVER reflect SignedTx or SyncSubDigest to unverified dynamic IP"
            );

            // Tampered cookie echo from attacker MUST also be rejected cleanly!
            let mut forged_cookie = pkt.clone();
            let flip_idx = forged_cookie.len() / 2;
            forged_cookie[flip_idx] ^= 0xFF;
            let forged_rep = ingest_udp_datagram(
                &mut pine,
                &mut pine_udp_peers,
                spoof_sa,
                &forged_cookie,
                2_000 + u32::from(spoof_idx),
                now,
            )
            .unwrap();
            assert!(forged_rep.is_empty());
            assert!(!pine_udp_peers.is_known(spoof_sa, now));
        }
    }

    // Every single one of the 64 legitimate dynamic spokes MUST still be in `UdpPeerTable`!
    for &sa in &legit_spokes {
        assert!(
            pine_udp_peers.is_known(sa, now),
            "F-09 regression: 128-IP replay flood evicted legitimate spoke {sa}!"
        );
    }

    // -------------------------------------------------------------------------
    // Part B (`F-07` + `F-09`): Reconcile the 1-op diff across 512 guests via `0x27 SyncSubDigestV1`
    //                           (comparing against naive 8-bucket repair tx count) AND verify 2-way
    //                           `0x29` UDP cookie echo from a new DHCP address!
    // -------------------------------------------------------------------------
    let salt = 0x5120_0404;
    let river_coarse_struct = compute_sync_digest(&river.runtime.state, salt);
    let naive_8bucket_repairs = compute_repair_ops(&pine.runtime.state, &river_coarse_struct);
    assert!(
        naive_8bucket_repairs.len() >= 48,
        "naive 8-bucket dump on 512 guests averages ~64 ops (got {})",
        naive_8bucket_repairs.len()
    );

    // 1. Over LoRa RF (`ingest_meshcore_event_with_mode`), `Pine Ridge` drills down with `0x27`:
    let river_digest_wire = river.encode_sync_digest(salt);
    let rf_step1 = ingest_meshcore_event_with_mode(
        &mut pine,
        &MeshCoreEvent::RawDataPush {
            last_snr_quarter_db: 20,
            last_rssi_dbm: -72,
            payload: river_digest_wire,
        },
        Some(1),
        MeshCoreBridgeMode::Bridge,
        true,
        now + Duration::from_secs(1),
    )
    .unwrap();
    assert_eq!(rf_step1.len(), 1);
    assert_eq!(rf_step1[0][0], OPS_TAG_PQ_AUTH_V1);
    assert_eq!(
        rf_step1[0].len(),
        155,
        "0x26(SyncSubDigestV1) == 155B <= 172B"
    );

    let rf_step2 = ingest_meshcore_event_with_mode(
        &mut river,
        &MeshCoreEvent::RawDataPush {
            last_snr_quarter_db: 20,
            last_rssi_dbm: -72,
            payload: rf_step1[0].clone(),
        },
        Some(1),
        MeshCoreBridgeMode::Bridge,
        true,
        now + Duration::from_secs(2),
    )
    .unwrap();
    assert_eq!(rf_step2.len(), 1);
    assert_eq!(rf_step2[0].len(), 155);

    let rf_step3 = ingest_meshcore_event_with_mode(
        &mut pine,
        &MeshCoreEvent::RawDataPush {
            last_snr_quarter_db: 20,
            last_rssi_dbm: -72,
            payload: rf_step2[0].clone(),
        },
        Some(1),
        MeshCoreBridgeMode::Bridge,
        true,
        now + Duration::from_secs(3),
    )
    .unwrap();
    assert!(rf_step3.is_empty(), "zero 3rd-leg sub-digest ping-pong");

    let sub_repair_frames =
        pine.flush_due_rf_repairs(now + Duration::from_secs(20), MAX_RAW_PAYLOAD_LEN, 64);
    assert!(
        !sub_repair_frames.is_empty() && sub_repair_frames.len() < 10,
        "0x27 drill-down must emit < 10 repair txs (in fact ~1-3), got {}",
        sub_repair_frames.len()
    );
    let reduction_factor = (naive_8bucket_repairs.len() as f64) / (sub_repair_frames.len() as f64);
    assert!(
        reduction_factor >= 20.0,
        "expected >=20x-64x repair tx reduction on 512-guest single loss, got {reduction_factor:.1}x ({} vs {})",
        naive_8bucket_repairs.len(),
        sub_repair_frames.len()
    );

    // Deliver the `< 10` RF sub-bucket repair frames to River Hall -> 512/512 convergence!
    for f in &sub_repair_frames {
        assert!(f.len() <= MAX_RAW_PAYLOAD_LEN);
        ingest_meshcore_event_with_mode(
            &mut river,
            &MeshCoreEvent::RawDataPush {
                last_snr_quarter_db: 20,
                last_rssi_dbm: -72,
                payload: f.clone(),
            },
            Some(1),
            MeshCoreBridgeMode::Bridge,
            true,
            now + Duration::from_secs(4),
        )
        .unwrap();
    }
    assert_eq!(river.runtime.project_view().roll_call_sorted.len(), 512);
    assert_eq!(river.runtime.project_view(), pine.runtime.project_view());

    // 2. Now publish 1 new emergency check-in (`Guest512`, 513th guest!) on Pine Ridge, change
    //    River Hall's DHCP IP to an unknown `SocketAddr`, verify the 2-way `0x29` stateless UDP
    //    cookie handshake admits `river_new_ip` into `UdpPeerTable`, AND verify explicit UDP
    //    `0x27 SyncSubDigestV1` drill-down reconciles the 1 missing op in `< 10` SignedTxs!
    let (tx_512, _) = pine
        .runtime
        .publish_guest_checkin(
            EPOCH_DAY,
            WelfareStatus::Help,
            "Guest512".into(),
            "dhcp spoke sos".into(),
            |_| Ok(()),
        )
        .unwrap();
    let _ = pine.drain_eager_udp_txs();
    let _ = pine.drain_eager_rf_frames(MAX_RAW_PAYLOAD_LEN);
    let b512 = lantern_ops::bucket_index(&tx_512.op_hash().unwrap()) as u8;

    let mut fresh_udp_table = UdpPeerTable::new();
    let pine_ip: SocketAddr = "10.44.0.254:4970".parse().unwrap();
    let river_new_ip: SocketAddr = "10.44.99.88:4970".parse().unwrap();
    let mut river_udp_table = UdpPeerTable::new();
    river_udp_table.add_static(pine_ip);

    // River sends a `0x26(0x27 SyncSubDigestV1)` from its unverified new DHCP IP -> Pine challenges with `0x29`!
    let river_sub_wire = river.wrap_wire_frame(
        lantern_ops::compute_sync_sub_digest(&river.runtime.state, 0x9090, b512)
            .encode()
            .to_vec(),
    );
    let step_cookie = ingest_udp_datagram(
        &mut pine,
        &mut fresh_udp_table,
        river_new_ip,
        &river_sub_wire,
        3_001,
        now + Duration::from_secs(25),
    )
    .unwrap();
    assert_eq!(
        step_cookie.len(),
        1,
        "Pine issues 42B 0x29 UDP cookie challenge before serving SyncSubDigest"
    );
    assert!(!fresh_udp_table.is_known(river_new_ip, now + Duration::from_secs(25)));

    // River echoes the `0x29` cookie response back to Pine (`river_echo[0]`) -> Pine verifies and
    // admits `river_new_ip` into `fresh_udp_table`!
    let river_echo = ingest_udp_datagram(
        &mut river,
        &mut river_udp_table,
        pine_ip,
        &step_cookie[0].1,
        3_002,
        now + Duration::from_secs(25),
    )
    .unwrap();
    assert!(!river_echo.is_empty());
    let _ = ingest_udp_datagram(
        &mut pine,
        &mut fresh_udp_table,
        river_new_ip,
        &river_echo[0].1,
        3_003,
        now + Duration::from_secs(26),
    )
    .unwrap();
    assert!(
        fresh_udp_table.is_known(river_new_ip, now + Duration::from_secs(26)),
        "legitimate DHCP spoke echoing 0x29 cookie must be admitted to UdpPeerTable"
    );

    // Now that `river_new_ip` is cookie-verified, its `0x27 SyncSubDigestV1` reconciles `Guest512` in `< 10` SignedTxs!
    let udp_sub_replies = ingest_udp_datagram(
        &mut pine,
        &mut fresh_udp_table,
        river_new_ip,
        &river_sub_wire,
        3_004,
        now + Duration::from_secs(26),
    )
    .unwrap();
    let mut udp_signed_tx_frames = 0usize;
    for (_, pkt) in &udp_sub_replies {
        if let Ok((OpsWireFrame::SignedTx(_), _)) =
            decode_wire_frame_with_auth(pkt, ChannelAuthMode::StrictPqMac, mac_key.as_ref())
        {
            udp_signed_tx_frames += 1;
        }
        let _ = ingest_udp_datagram(
            &mut river,
            &mut river_udp_table,
            pine_ip,
            pkt,
            3_005,
            now + Duration::from_secs(26),
        )
        .unwrap();
    }

    assert!(
        (1..10).contains(&udp_signed_tx_frames),
        "UDP 0x27 sub-digest must reconcile 513-guest single loss in < 10 SignedTxs, sent {udp_signed_tx_frames}"
    );
    assert_eq!(river.runtime.project_view().roll_call_sorted.len(), 513);
    assert_eq!(river.runtime.project_view(), pine.runtime.project_view());

    let _ = fs::remove_dir_all(&tmp);
}

// =============================================================================
// R8-S4: Air-Gapped LT `fountain` QR Carousel Recovery (35% Droplet Loss) +
//        25,000-Iteration Shell & Radio Stream Decoder Adversarial Byte Fuzzer
// =============================================================================

#[test]
fn dst_r8_s4_airgapped_qr_fountain_lossy_recovery_and_25k_driver_shell_byte_fuzzer() {
    let mut rng = ChaCha8Rng::seed_from_u64(0x0804_2026_F046);
    let tmp = std::env::temp_dir().join(format!("lantern_r8_s4_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);

    let halls = vec![
        "Pine Ridge".to_string(),
        "Mountain Annex".to_string(),
        "Hilltop".to_string(),
    ];
    let kits = generate_fleet_kits(&tmp, "pine-ridge", &halls, &mut rng).unwrap();

    let load_hub = |idx: usize, rng: &mut ChaCha8Rng| -> HubServerState {
        let key = fs::read_to_string(kits[idx].dir.join("lantern.enc.key")).unwrap();
        let (v, _) =
            load_lantern_vault_with_session_key(&kits[idx].dir.join("lantern.enc"), key.trim())
                .unwrap();
        let ferry = v.channel_ferry_secret("pine-ridge").unwrap();
        let names = v.build_petname_map();
        let rt = v.load_ops_runtime("pine-ridge", EPOCH_DAY).unwrap();
        let cfg = HubConfig::new("127.0.0.1:0".into(), None, rng);
        let mut hs = HubServerState::new(rt, names, cfg, EPOCH_DAY, None);
        hs.set_ferry_secret(ferry);
        hs
    };

    let mut pine = load_hub(0, &mut rng);
    let mut annex = load_hub(1, &mut rng);
    let hilltop_id = kits[2].hub_id;
    let hilltop_pre: [u8; 32] = hex::decode(&kits[2].pq_burn_preimage_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let now = Instant::now();

    // 1. Populate `Pine Ridge` with 60 guests, an emergency post, an Official Notice, AND a PQ burn
    //    of `Hilltop`, export `.lantern-sync` ferry bytes, stream through `FountainEncoder` (`<= 256B`
    //    QR droplets) starting mid-carousel (`seed = 77`) under **35% random droplet loss**, decode via
    //    `FountainDecoder`, and import into air-gapped `Mountain Annex`!
    assert!(matches!(
        pine.trigger_local_pq_burn(hilltop_id, hilltop_pre, now),
        lantern::ops_hub::PqBurnOutcome::Applied(_)
    ));
    for i in 0..60usize {
        pine.runtime
            .publish_guest_checkin(
                EPOCH_DAY,
                if i % 10 == 0 {
                    WelfareStatus::Help
                } else {
                    WelfareStatus::Safe
                },
                format!("RidgeFam{i:02}"),
                "north hall".into(),
                |_| Ok(()),
            )
            .unwrap();
    }
    let bul = pine
        .runtime
        .state
        .build_local_bulletin_tx(
            &pine.runtime.local_kp,
            EPOCH_DAY,
            "Air-gapped Mountain Annex resupply at 16:00".into(),
        )
        .unwrap();
    pine.runtime
        .drive_event_with_persist(OpsEvent::LocalPublishTx { tx: bul }, |_| Ok(()))
        .unwrap();

    let ferry_bytes = pine.export_ferry_bytes(&mut rng).unwrap();
    assert!(ferry_bytes.len() > 1_200);

    let enc = FountainEncoder::new(&ferry_bytes, DEFAULT_FOUNTAIN_CHUNK_SIZE).unwrap();
    let k = enc.chunk_count();
    let mut dec = FountainDecoder::new();
    let mut recovered_ferry = None;
    for seed in 77..(77 + (k as u32) * 8) {
        let wire = enc.droplet_for_seed(seed).encode().unwrap();
        assert!(wire.len() <= MAX_FOUNTAIN_DROPLET_LEN);
        if rng.gen_range(0..100) < 35 {
            continue; // 35% camera glare / frame drop
        }
        let droplet = FountainDropletV1::decode(&wire).unwrap();
        if let Some(done) = dec.push_droplet(droplet).unwrap() {
            recovered_ferry = Some(done);
            break;
        }
    }
    let recovered_ferry =
        recovered_ferry.expect("LT fountain QR carousel must recover under 35% loss");
    assert_eq!(recovered_ferry, ferry_bytes);

    annex.import_ferry_bytes(&recovered_ferry, now).unwrap();
    assert!(annex.runtime.state.blocked_latch.contains(&hilltop_id));
    assert_eq!(annex.runtime.project_view(), pine.runtime.project_view());

    // 2. 25,000-iteration adversarial byte-stream fuzzer across:
    //    - `MeshCoreStreamDecoder` & `MeshCoreEvent::from_frame_payload` (including Companion v3 `out_path` bounds!)
    //    - `MeshtasticStreamDecoder` (`0x94 0xC3` framing + minimal proto3)
    //    - `FountainDropletV1::decode` + `FountainDecoder`
    //    - `decode_wire_frame_with_auth` (`StrictPqMac` + `HybridOptional`)
    //    - `ingest_udp_datagram` (`0x29` UDP cookie + all wire tags)
    let mut mc_stream = MeshCoreStreamDecoder::new();
    let mut mt_stream = MeshtasticStreamDecoder::new();
    let mut ft_dec = FountainDecoder::new();
    let mut fuzz_udp_peers = UdpPeerTable::new();
    let mac_key = pine.pq_channel_mac_key();
    let fuzz_src: SocketAddr = "192.0.2.99:4970".parse().unwrap();

    for iter in 0..25_000usize {
        let len = rng.gen_range(0..=280);
        let mut buf = vec![0u8; len];
        rng.fill(&mut buf[..]);

        match iter % 5 {
            0 if buf.len() >= 4 => {
                // MeshCore `0x3E` radio-to-host frame (focusing on Contact `0x03`, Advert `0x8A`, RawData `0x84`)
                buf[0] = FRAME_RADIO_TO_HOST;
                let flen = (buf.len() - 3) as u16;
                buf[1..3].copy_from_slice(&flen.to_le_bytes());
                buf[3] = match rng.gen_range(0..5) {
                    0 => RESP_CODE_CONTACT,
                    1 => PUSH_CODE_NEW_ADVERT,
                    2 => PUSH_CODE_RAW_DATA,
                    3 => RESP_CODE_SELF_INFO,
                    _ => buf[3],
                };
                if buf.len() > 38 && rng.gen_bool(0.5) {
                    // Stress `out_path_len` boundary values: 0, 1, 64, 65, 128, 255!
                    buf[3 + 34] = *[0u8, 1, 32, 64, 65, 128, 255].choose(&mut rng).unwrap();
                }
            }
            1 if buf.len() >= 5 => {
                // Meshtastic `0x94 0xC3` big-endian length frame
                buf[0] = 0x94;
                buf[1] = 0xC3;
                let plen = (buf.len() - 4) as u16;
                buf[2..4].copy_from_slice(&plen.to_be_bytes());
            }
            2 if !buf.is_empty() => {
                buf[0] = FOUNTAIN_DROPLET_TAG_V1;
            }
            3 if !buf.is_empty() => {
                buf[0] = rng.gen_range(0x20..=0x29);
            }
            _ => {}
        }

        let _ = mc_stream.push_bytes(&buf);
        if !buf.is_empty() {
            let _ = MeshCoreEvent::from_payload(&buf);
        }
        let _ = mt_stream.push_bytes(&buf);
        if let Ok(d) = FountainDropletV1::decode(&buf) {
            let _ = ft_dec.push_droplet(d);
            if iter % 50 == 0 {
                ft_dec.reset();
            }
        }
        let _ = decode_wire_frame_with_auth(&buf, ChannelAuthMode::StrictPqMac, mac_key.as_ref());
        let _ =
            decode_wire_frame_with_auth(&buf, ChannelAuthMode::HybridOptional, mac_key.as_ref());
        let _ = ingest_udp_datagram(
            &mut annex,
            &mut fuzz_udp_peers,
            fuzz_src,
            &buf,
            iter as u32,
            now,
        );
    }

    assert!(!fuzz_udp_peers.is_known(fuzz_src, now));
    let _ = fs::remove_dir_all(&tmp);
}
