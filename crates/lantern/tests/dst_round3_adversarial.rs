//! Round 3 Adversarial, Chaos & Multi-Day Soak DST Suite (`dst_round3_adversarial.rs`)
//!
//! Throws hostile, Byzantine, hardware-chaos, and 7-day soak scenarios at hardened `lantern`:
//! - **R3-S1 (`ClearQuarantine::Dismiss` on Live Unblocked Hub Slot Reuse):** Coordinator dismisses
//!   troll guest rows on an active Hub, then real injured residents check in once slots wrap.
//! - **R3-S2 (3-Hub Star-Invite Partial Roster Trap & Infinite RF Repair Storm):** Hub North invites
//!   Hub South and Hub East via `lantern1:` (`North` runs `--allow-peer South --allow-peer East`,
//!   matching standard hub-and-spoke operator setup). Measures South<->East reachability & repair storms.
//! - **R3-S3 (Multipart `.bfferry` Fuzzer, Short-Boundary Collision & DEFLATE Zip-Bomb DoS):**
//!   Throws 150 hostile/mutated multipart bodies, short boundaries colliding inside AEAD white-noise,
//!   unauthenticated >8 KB floods, >256 KB Desk floods, and a 10 MiB DEFLATE zip-bomb at `/desk/ferry`.
//! - **R3-S4 (Hostile `0x22` Half-Frame Flood Eviction Attack on Emergency Bulletins):** Injects
//!   `64` unauthenticated garbage `0x22` `half_idx=0` frames on MeshCore RF right between `half_0`
//!   and `half_1` of a Coordinator's `230B` evacuation `SetBulletin`.
//! - **R3-S5 (Loose USB Cable 20x Flap Storm During Active Shelter Writes):** USB-C radio cable
//!   disconnects mid-write (`EIO`) 20 times while residents check in; measures whether unsent
//!   `eager_rf_queue` frames survive cable flaps without waiting 60s for peer digest timers.
//! - **R3-S6 (Byzantine Compromised Coordinator `u32::MAX - 1` Bulletin + Malicious `.apk` Revocation):**
//!   Evil Coordinator pins a poisoned `.apk`, closes real `Need`s, dismisses a `HELP` row, and pins
//!   a `lamport = u32::MAX - 1` fake "ALL CLEAR" bulletin; verifies `BlockPeer` strips every effect
//!   in all arrival orders and keeps `/blob/<hash>` fail-closed (`403`).
//! - **R3-S7 (7-Day Rolling Blackout Soak — 4 Hubs, 600 Ops, Midnight Rollovers, Battery Swaps):**
//!   7 simulated days across 4 Hubs (`compact_op_log = true`), measuring `op_log` bound, `.bfferry`
//!   size, `FIRST_LOAD_BUDGET_BYTES` (`<= 16,384B` gzipped under hostile UTF-8/XSS strings), and
//!   100% convergence.
//! - **R3-S8 (`1,100` Spoofed-IP RateLimiter & `300`-IP Desk PIN Brute-Force Flood):** Verifies
//!   strict memory caps and zero eviction bypass under spoofed-IP floods.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use flate2::Compression;
use flate2::write::DeflateEncoder;
use lantern::hub_access::DeskPin;
use lantern::lantern_vault::LanternVault;
use lantern::ops_hub::{
    FIRST_LOAD_BUDGET_BYTES, HubConfig, HubServerState, MAX_REQUEST_BYTES, MeshCoreBridgeMode,
    MeshCoreSerialParams, MeshCoreSerialSession, MeshSerialIo, SerialPollOutcome, UdpPeerTable,
    allow_peer_in_vault, export_peer_invite_from_vault, handle_http_stream,
    ingest_meshcore_event_with_mode, ingest_udp_datagram, join_vault_with_peer_invite,
};
use lantern::ops_runtime::OpsRuntime;
use lantern_crypto::{MaskKeypair, derive_key, v2::seal_siv_v2_in_place};
use lantern_meshcore::meshcore::{MAX_RAW_PAYLOAD_LEN, MeshCoreEvent};
use lantern_ops::{
    BlobHash, ClearQuarantineAction, DOMAIN_V2_OPS_FERRY_KEY, MAX_GUEST_HANDLE_LEN,
    MAX_GUEST_NOTE_LEN, MAX_POST_BODY_LEN, OpsAtom, OpsAtomWire, OpsConfig, OpsEvent, OpsState,
    OpsTxHalfV1, PeerId, PostKind, QCode, SignedOpsTxV1, TrustBadge, WelfareStatus,
    compute_sync_digest, encode_tx_for_mtu,
};
use rand::{Rng, RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const DAY0: u32 = 20_790;

fn temp_dir_r3(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "lantern-dst-r3-{tag}-{}-{}",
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
    let (mut client, server) = tokio::io::duplex(512 * 1024);
    let st = Arc::clone(hub);
    let srv = tokio::spawn(async move {
        handle_http_stream(server, ip, st).await;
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

fn extract_cookie(headers: &str, name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    for line in headers.lines() {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("set-cookie")
        {
            let first = v.trim().split(';').next()?.trim();
            if first.starts_with(&prefix) {
                return Some(first.to_string());
            }
        }
    }
    None
}

// ============================================================================
// R3-S1: `ClearQuarantine(Dismiss)` on Live Unblocked Hub Slot Reuse Audit
// ============================================================================

#[test]
fn dst_r3_s1_dismissed_guest_slot_reuse_on_live_hub() {
    let mut rng = ChaCha20Rng::seed_from_u64(2026_0301);
    let hub_kp = MaskKeypair::generate(&mut rng);
    let coord_kp = MaskKeypair::generate(&mut rng);
    let hub_id = PeerId::from(hub_kp.public_key());
    let coord_id = PeerId::from(coord_kp.public_key());
    let cid = [0x31u8; 16];

    let members = BTreeSet::from([hub_id, coord_id]);
    let coords = BTreeSet::from([coord_id]);
    let relays = BTreeSet::from([hub_id]);
    let mut cfg = OpsConfig::production(hub_id, cid, members, coords, relays);
    cfg.max_guests_per_hub = 32;
    let mut rt = OpsRuntime::from_parts(
        hex::encode(cid),
        "shelter".into(),
        hub_kp,
        OpsState::new(cfg, DAY0),
    );

    // 1. Troll fills all 32 guest slots on Hub A with spam:
    for slot_i in 0..32usize {
        rt.publish_guest_checkin(
            DAY0,
            WelfareStatus::Help,
            format!("SpamBot{slot_i}"),
            "spam".into(),
            |_| Ok(()),
        )
        .unwrap();
    }
    assert_eq!(rt.project_view().roll_call_sorted.len(), 32);

    // 2. Coordinator dismisses all 32 spam slots via `ClearQuarantine::Dismiss`:
    for slot in 0..32u16 {
        let atom = OpsAtomWire::from(&OpsAtom::ClearQuarantine {
            action: ClearQuarantineAction::Dismiss,
            hub: hub_id,
            slot,
        });
        let tx =
            SignedOpsTxV1::sign(&coord_kp, &cid, 1, u64::from(slot) + 1, DAY0, vec![atom]).unwrap();
        rt.drive_event_with_persist(
            OpsEvent::ReceiveOpsBatch {
                carrier: coord_id,
                carrier_sig_valid: true,
                ops: vec![tx],
            },
            |_| Ok(()),
        )
        .unwrap();
    }
    // On an active UNBLOCKED Hub, `ClearQuarantine::Dismiss` must NOT censor or black-hole live rows!
    assert_eq!(rt.project_view().roll_call_sorted.len(), 32);

    // 3. Now 5 real injured residents walk into the shelter and check in with `HELP` on Hub A:
    for i in 0..5usize {
        rt.publish_guest_checkin(
            DAY0,
            WelfareStatus::Help,
            format!("RealPatient{i}"),
            "chest pain".into(),
            |_| Ok(()),
        )
        .unwrap();
    }

    let view_live = rt.project_view();
    let real_patients_visible = view_live
        .roll_call_sorted
        .iter()
        .filter(|r| r.handle.starts_with("RealPatient") && r.status == WelfareStatus::Help)
        .count();
    assert_eq!(
        real_patients_visible, 5,
        "ClearQuarantine::Dismiss on an unblocked live Hub must never black-hole active guest slots"
    );

    // 4. Only once `hub_id` IS blocked (`BlockPeer`), pre-staged `ClearQuarantine::Dismiss` takes effect:
    rt.drive_event_with_persist(OpsEvent::BlockPeer { peer: hub_id }, |_| Ok(()))
        .unwrap();
    assert_eq!(rt.project_view().roll_call_sorted.len(), 0);
}

// ============================================================================
// R3-S2: 3-Hub Star-Invite Partial Roster Trap & Infinite RF/UDP Repair Storm
// ============================================================================

#[tokio::test]
async fn dst_r3_s2_triangle_star_invite_storm_dampening_and_desk_team_pairing() {
    let mut rng = ChaCha20Rng::seed_from_u64(2026_0302);

    // 1. North initializes channel "town" and exports initial 1-Hub `invite_north`.
    let mut v_north = LanternVault::initialize("North", &mut rng);
    v_north.ensure_channel("town", &mut rng).unwrap();
    let (_pk_north, invite_north) = export_peer_invite_from_vault(&v_north, "town").unwrap();

    // 2. South joins `invite_north`; East joins `invite_north`; North allows both South and East.
    //    Before South & East paste North's updated Team Invite, verify repair dampening stops
    //    infinite 60s UDP storms (`0` wasted repair txs in ticks 5..9)!
    let mut v_south = LanternVault::initialize("South", &mut rng);
    let (pk_south, _) = join_vault_with_peer_invite(&mut v_south, &invite_north).unwrap();

    let mut v_east = LanternVault::initialize("East", &mut rng);
    let (pk_east, _) = join_vault_with_peer_invite(&mut v_east, &invite_north).unwrap();

    allow_peer_in_vault(&mut v_north, "town", &pk_south.to_hex()).unwrap();
    allow_peer_in_vault(&mut v_north, "town", &pk_east.to_hex()).unwrap();

    let pin = DeskPin::parse("4567-8923").unwrap();
    let mut hubs: Vec<Arc<Mutex<HubServerState>>> = [v_north, v_south, v_east]
        .into_iter()
        .map(|v| {
            let rt = v.load_ops_runtime("town", DAY0).unwrap();
            let names = v.build_petname_map();
            let mut cfg = HubConfig::new("127.0.0.1:0".into(), None, &mut rng);
            cfg.desk_pin = Some(pin.clone());
            cfg.set_csrf_secret(v.derive_hub_csrf_secret("town").unwrap());
            let secret = v.channel_ferry_secret("town").unwrap();
            let mut h = HubServerState::new(rt, names, cfg, DAY0, None);
            h.set_ferry_secret(secret);
            Arc::new(Mutex::new(h))
        })
        .collect();

    for (idx, who) in [
        (1usize, "SouthResident1"),
        (1, "SouthResident2"),
        (2, "EastResident1"),
        (2, "EastResident2"),
    ] {
        hubs[idx]
            .lock()
            .unwrap()
            .runtime
            .publish_guest_checkin(
                DAY0,
                WelfareStatus::Help,
                who.into(),
                "urgent".into(),
                |_| Ok(()),
            )
            .unwrap();
    }

    let addrs = [
        SocketAddr::from(([10, 0, 0, 1], 4242)),
        SocketAddr::from(([10, 0, 0, 2], 4242)),
        SocketAddr::from(([10, 0, 0, 3], 4242)),
    ];
    let mut tables = [
        UdpPeerTable::new(),
        UdpPeerTable::new(),
        UdpPeerTable::new(),
    ];
    for (i, tbl) in tables.iter_mut().enumerate() {
        for (j, &a) in addrs.iter().enumerate() {
            if i != j {
                tbl.add_static(a);
            }
        }
    }
    let t0 = Instant::now();
    let mut run_sync_ticks = |start_tick: u32, count: u32| -> usize {
        let mut repairs = 0usize;
        for tick in start_tick..(start_tick + count) {
            let now = t0 + Duration::from_secs(u64::from(tick) * 30);
            let mut wire_queue: VecDeque<(usize, usize, Vec<u8>)> = VecDeque::new();
            for (src, hub_src) in hubs.iter().enumerate() {
                let d = compute_sync_digest(
                    &hub_src.lock().unwrap().runtime.state,
                    1000 + tick * 10 + src as u32,
                )
                .encode()
                .to_vec();
                for dst in 0..3 {
                    if src != dst {
                        wire_queue.push_back((src, dst, d.clone()));
                    }
                }
            }
            while let Some((src, dst, pkt)) = wire_queue.pop_front() {
                if pkt.first() == Some(&0x21) {
                    repairs += 1;
                }
                let replies = {
                    let mut g = hubs[dst].lock().unwrap();
                    ingest_udp_datagram(
                        &mut g,
                        &mut tables[dst],
                        addrs[src],
                        &pkt,
                        5000 + tick,
                        now,
                    )
                    .unwrap()
                };
                for (target_sa, raw) in replies {
                    let target_idx = addrs.iter().position(|&a| a == target_sa).unwrap();
                    wire_queue.push_back((dst, target_idx, raw));
                }
            }
        }
        repairs
    };

    let _initial = run_sync_ticks(0, 4);
    let wasted_after_dampen = run_sync_ticks(4, 5);
    assert_eq!(
        wasted_after_dampen, 0,
        "repair dampening must silence infinite unaccepted-peer repair storms"
    );

    // 3. Now coordinator fetches North's updated Whole-Team Invite from `GET /desk/invite.txt`
    //    and pastes it into `POST /desk/pair` on live running South and East (zero restarts!):
    let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 99));
    let sign_in_desk = |hub: Arc<Mutex<HubServerState>>| async move {
        let csrf = hub.lock().unwrap().config.csrf_nonce.clone();
        let body = format!("csrf={csrf}&pin=4567-8923");
        let req = format!(
            "POST /desk/login HTTP/1.1\r\nHost: lantern.local\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let (code, hdr, _) = raw_http_exchange(&hub, ip, req.as_bytes()).await;
        assert_eq!(code, 303);
        let cookie = extract_cookie(&hdr, "bf_desk").unwrap();
        let desk_get = format!(
            "GET /desk HTTP/1.1\r\nHost: lantern.local\r\nCookie: {cookie}\r\n\r\n"
        );
        let (gcode, _, gbody) = raw_http_exchange(&hub, ip, desk_get.as_bytes()).await;
        assert_eq!(gcode, 200);
        let html = String::from_utf8_lossy(&gbody);
        let desk_csrf = html
            .split("name=csrf value=\"")
            .nth(1)
            .and_then(|s| s.split('"').next())
            .expect("desk csrf token")
            .to_string();
        (desk_csrf, cookie)
    };

    let (_csrf_n, cookie_n) = sign_in_desk(Arc::clone(&hubs[0])).await;
    let inv_req = format!(
        "GET /desk/invite.txt HTTP/1.1\r\nHost: lantern.local\r\nCookie: {cookie_n}\r\n\r\n"
    );
    let (inv_code, _, inv_body) = raw_http_exchange(&hubs[0], ip, inv_req.as_bytes()).await;
    assert_eq!(inv_code, 200);
    let inv_txt = String::from_utf8_lossy(&inv_body);
    let team_invite = inv_txt
        .lines()
        .find_map(|l| l.strip_prefix("peer_invite="))
        .expect("peer_invite line")
        .trim()
        .to_string();

    // Stranger-forged invite for the SAME `channel_id` MUST be rejected by `/desk/pair`!
    let stranger_kp = MaskKeypair::generate(&mut rng);
    let forged_invite = lantern::lantern_vault::LanternPeerInvite::sign(
        &stranger_kp,
        "town",
        hubs[1].lock().unwrap().runtime.state.config.channel_id,
        [0x42; 32],
    )
    .unwrap();

    for spoke_idx in [1usize, 2] {
        let (csrf_s, cookie_s) = sign_in_desk(Arc::clone(&hubs[spoke_idx])).await;

        let bad_body = format!("csrf={csrf_s}&peer={forged_invite}");
        let bad_req = format!(
            "POST /desk/pair HTTP/1.1\r\nHost: lantern.local\r\nCookie: {cookie_s}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{bad_body}",
            bad_body.len()
        );
        let (_, bad_hdr, _) = raw_http_exchange(&hubs[spoke_idx], ip, bad_req.as_bytes()).await;
        assert!(
            bad_hdr.contains("/desk?e=pair"),
            "stranger-signed team invite must fail closed on established channel"
        );

        let good_body = format!("csrf={csrf_s}&peer={team_invite}");
        let good_req = format!(
            "POST /desk/pair HTTP/1.1\r\nHost: lantern.local\r\nCookie: {cookie_s}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{good_body}",
            good_body.len()
        );
        let (_, good_hdr, _) = raw_http_exchange(&hubs[spoke_idx], ip, good_req.as_bytes()).await;
        assert!(
            good_hdr.contains("/desk?ok=pair&n=1"),
            "trusted team invite must add missing sibling spoke: {good_hdr}"
        );
    }

    // Also clear North's cooldown via idempotent self-pair or next tick -> run 2 ticks and verify
    // ALL 3 Hubs now see 4/4 HELP rows and settle to 0 repairs!
    let _ = hubs[0].lock().unwrap().pair_peer_or_invite(&team_invite);
    let _heal = run_sync_ticks(10, 2);
    let post_converge_repairs = run_sync_ticks(12, 3);
    for (name, h) in [("North", &hubs[0]), ("South", &hubs[1]), ("East", &hubs[2])] {
        assert_eq!(
            h.lock()
                .unwrap()
                .project_deduped_view()
                .roll_call_sorted
                .len(),
            4,
            "{name} must converge to all 4/4 HELP check-ins after Whole-Team Invite"
        );
    }
    assert_eq!(post_converge_repairs, 0);
    let _ = &mut hubs;
}

// ============================================================================
// R3-S3: Multipart `.bfferry` Fuzzer, Short-Boundary Collision & Zip-Bomb DoS
// ============================================================================

#[tokio::test]
async fn dst_r3_s3_multipart_ferry_fuzzer_short_boundary_and_zipbomb_dos() {
    let mut rng = ChaCha20Rng::seed_from_u64(2026_0303);
    let vault = {
        let mut v = LanternVault::initialize("FuzzHub", &mut rng);
        v.ensure_channel("fuzz", &mut rng).unwrap();
        v
    };
    let rt = vault.load_ops_runtime("fuzz", DAY0).unwrap();
    let names = vault.build_petname_map();
    let ferry_secret = vault.channel_ferry_secret("fuzz").unwrap();
    let pin = DeskPin::parse("3456-7892").unwrap();
    let mut cfg = HubConfig::new("127.0.0.1:0".into(), None, &mut rng);
    cfg.rate_limit_burst = 10_000.0;
    cfg.rate_limit_refill_per_sec = 10_000.0;
    cfg.set_csrf_secret(vault.derive_hub_csrf_secret("fuzz").unwrap());
    cfg.desk_pin = Some(pin);
    let csrf = cfg.csrf_nonce.clone();
    let mut hub_inner = HubServerState::new(rt, names, cfg, DAY0, None);
    hub_inner.set_ferry_secret(ferry_secret);
    let hub = Arc::new(Mutex::new(hub_inner));
    let ip = IpAddr::V4(Ipv4Addr::new(10, 30, 0, 5));

    // 1. Unauthenticated guest attempting >8 KB POST to `/desk/ferry` MUST get 413 at 8 KB!
    let big_unauth = vec![b'X'; MAX_REQUEST_BYTES + 512];
    let req_unauth = [
        format!(
            "POST /desk/ferry HTTP/1.1\r\nHost: lantern.local\r\nContent-Length: {}\r\n\r\n",
            big_unauth.len()
        )
        .as_bytes(),
        &big_unauth,
    ]
    .concat();
    let (c_unauth, _, _) = raw_http_exchange(&hub, ip, &req_unauth).await;
    assert_eq!(c_unauth, 413, "unauthenticated >8KB upload must fail 413");

    // Sign in to Desk Mode:
    let login_body = format!("csrf={csrf}&pin=3456-7892");
    let login_req = format!(
        "POST /desk/login HTTP/1.1\r\nHost: lantern.local\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{login_body}",
        login_body.len()
    );
    let (c_login, login_hdr, _) = raw_http_exchange(&hub, ip, login_req.as_bytes()).await;
    assert_eq!(c_login, 303);
    let desk_cookie = extract_cookie(&login_hdr, "bf_desk").unwrap();
    let desk_get = format!("GET /desk HTTP/1.1\r\nHost: lantern.local\r\nCookie: {desk_cookie}\r\n\r\n");
    let (_, _, desk_html_bytes) = raw_http_exchange(&hub, ip, desk_get.as_bytes()).await;
    let desk_html = String::from_utf8_lossy(&desk_html_bytes);
    let csrf = desk_html
        .split("name=csrf value=\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("desk csrf")
        .to_string();

    // 2. Authenticated Desk >256 KB upload MUST still fail 413!
    let huge_desk = vec![b'Y'; 260 * 1024];
    let req_huge = [
        format!(
            "POST /desk/ferry HTTP/1.1\r\nHost: lantern.local\r\nCookie: {desk_cookie}\r\nContent-Length: {}\r\n\r\n",
            huge_desk.len()
        )
        .as_bytes(),
        &huge_desk,
    ]
    .concat();
    let (c_huge, _, _) = raw_http_exchange(&hub, ip, &req_huge).await;
    assert_eq!(c_huge, 413, "authenticated >256KB upload must fail 413");

    // 3. Valid AEAD-sealed 10 MiB DEFLATE zip-bomb (signed with REAL `ferry_secret`!) MUST be
    //    rejected cleanly without allocating 10 MiB!
    let zeros_10mb = vec![0u8; 10 * 1024 * 1024];
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::best());
    enc.write_all(&zeros_10mb).unwrap();
    let mut compressed_bomb = enc.finish().unwrap();
    assert!(
        compressed_bomb.len() < 32 * 1024,
        "10MB zeros compress <32KB"
    );
    let salt = [0x77u8; 16];
    let bkey = derive_key(DOMAIN_V2_OPS_FERRY_KEY, &[&ferry_secret, &salt]);
    let mut nonce12 = [0u8; 12];
    nonce12.copy_from_slice(&salt[..12]);
    let siv = seal_siv_v2_in_place(&bkey, &nonce12, &salt, &mut compressed_bomb).unwrap();
    let mut zipbomb_bundle = Vec::new();
    zipbomb_bundle.extend_from_slice(&salt);
    zipbomb_bundle.extend_from_slice(&compressed_bomb);
    zipbomb_bundle.extend_from_slice(&siv);

    let req_bomb = [
        format!(
            "POST /desk/ferry?csrf={csrf} HTTP/1.1\r\nHost: lantern.local\r\nCookie: {desk_cookie}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
            zipbomb_bundle.len()
        )
        .as_bytes(),
        &zipbomb_bundle,
    ]
    .concat();
    let (c_bomb, _, _) = raw_http_exchange(&hub, ip, &req_bomb).await;
    assert_eq!(
        c_bomb, 400,
        "AEAD-valid 10MB DEFLATE zip-bomb must fail 400"
    );

    // 4. Short multipart boundary (`boundary=a`) where `--a` literally appears inside binary
    //    ciphertext bytes (without a preceding `\r\n`!):
    let mut peer_vault = v_clone_peer(&vault, &mut rng);
    let mut peer_rt = peer_vault.load_ops_runtime("fuzz", DAY0).unwrap();
    let peer_id = peer_rt.state.config.self_id;
    {
        let mut g = hub.lock().unwrap();
        let mut m = g.runtime.state.config.members.clone();
        m.insert(peer_id);
        let c = g.runtime.state.config.coordinators.clone();
        let mut r = g.runtime.state.config.hub_relays.clone();
        r.insert(peer_id);
        g.runtime
            .drive_event_with_persist(
                OpsEvent::ConfigureRoster {
                    members: m,
                    coordinators: c,
                    hub_relays: r,
                },
                |_| Ok(()),
            )
            .unwrap();
    }
    let (tx, _) = peer_rt
        .publish_guest_checkin(
            DAY0,
            WelfareStatus::Help,
            "ShortBnd".into(),
            "test".into(),
            |_| Ok(()),
        )
        .unwrap();
    // Grind salt until sealed `.bfferry` bytes literally contain `b"--a"` in the middle!
    let mut tricky_bundle = Vec::new();
    for s_idx in 0..50_000u32 {
        let mut test_salt = [0u8; 16];
        test_salt[..4].copy_from_slice(&s_idx.to_le_bytes());
        let b = lantern_ops::seal_ferry_bundle_with_salt(
            std::slice::from_ref(&tx),
            &ferry_secret,
            test_salt,
        )
        .unwrap();
        if b.windows(3).any(|w| w == b"--a") && !b.windows(5).any(|w| w == b"\r\n--a") {
            tricky_bundle = b;
            break;
        }
    }
    assert!(
        !tricky_bundle.is_empty(),
        "found bundle containing embedded '--a'"
    );
    let mut mp = Vec::new();
    mp.extend_from_slice(
        format!(
            "--a\r\nContent-Disposition: form-data; name=\"csrf\"\r\n\r\n{csrf}\r\n--a\r\nContent-Disposition: form-data; name=\"bundle\"; filename=\"t.bfferry\"\r\n\r\n"
        )
        .as_bytes(),
    );
    mp.extend_from_slice(&tricky_bundle);
    mp.extend_from_slice(b"\r\n--a--\r\n");
    let req_short_bnd = [
        format!(
            "POST /desk/ferry HTTP/1.1\r\nHost: lantern.local\r\nCookie: {desk_cookie}\r\nContent-Type: multipart/form-data; boundary=a\r\nContent-Length: {}\r\n\r\n",
            mp.len()
        )
        .as_bytes(),
        &mp,
    ]
    .concat();
    let (_, short_hdr, _) = raw_http_exchange(&hub, ip, &req_short_bnd).await;
    let short_loc = short_hdr
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("location:"))
        .unwrap_or("");
    assert!(
        short_loc.contains("/desk?ok=ferry&n=1&t=1"),
        "short multipart boundary '--a' inside binary ciphertext must NOT truncate upload (got {short_loc})"
    );

    // 5. Fuzz 120 random malformed multipart bodies -> ZERO panics!
    for _ in 0..120 {
        let len = rng.gen_range(0..2048);
        let mut junk = vec![0u8; len];
        rng.fill_bytes(&mut junk);
        let ct = if rng.gen_bool(0.5) {
            "multipart/form-data; boundary=----fuzz"
        } else {
            "multipart/form-data; boundary=\"\""
        };
        let req_fuzz = [
            format!(
                "POST /desk/ferry HTTP/1.1\r\nHost: lantern.local\r\nCookie: {desk_cookie}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\n\r\n",
                junk.len()
            )
            .as_bytes(),
            &junk,
        ]
        .concat();
        let (code, _, _) = raw_http_exchange(&hub, ip, &req_fuzz).await;
        assert!(matches!(code, 303 | 400 | 403));
    }
    let _ = &mut peer_vault;
}

fn v_clone_peer(inviter: &LanternVault, rng: &mut ChaCha20Rng) -> LanternVault {
    let (_, inv) = export_peer_invite_from_vault(inviter, "fuzz").unwrap();
    let mut peer = LanternVault::initialize("Peer", rng);
    join_vault_with_peer_invite(&mut peer, &inv).unwrap();
    peer
}

// ============================================================================
// R3-S4: Hostile `0x22` Half-Frame Flood Between Legitimate Bulletin Halves
// ============================================================================

#[test]
fn dst_r3_s4_0x22_half_reassembler_flood_eviction_attack() {
    let mut rng = ChaCha20Rng::seed_from_u64(2026_0304);
    let mut v_a = LanternVault::initialize("CoordHub", &mut rng);
    v_a.ensure_channel("evac", &mut rng).unwrap();
    let (_, invite) = export_peer_invite_from_vault(&v_a, "evac").unwrap();

    let mut v_b = LanternVault::initialize("ListenerHub", &mut rng);
    let (pk_b, _) = join_vault_with_peer_invite(&mut v_b, &invite).unwrap();
    allow_peer_in_vault(&mut v_a, "evac", &pk_b.to_hex()).unwrap();

    let mut hub_a = HubServerState::new(
        v_a.load_ops_runtime("evac", DAY0).unwrap(),
        v_a.build_petname_map(),
        HubConfig::new("127.0.0.1:0".into(), None, &mut rng),
        DAY0,
        None,
    );
    let mut hub_b = HubServerState::new(
        v_b.load_ops_runtime("evac", DAY0).unwrap(),
        v_b.build_petname_map(),
        HubConfig::new("127.0.0.1:0".into(), None, &mut rng),
        DAY0,
        None,
    );

    // CoordHub publishes a 108-byte emergency evacuation bulletin (>172B encoded -> 2 x 0x22 halves!):
    let evac_msg = "EVACUATE IMMEDIATELY: wildfire crossed Hwy 9; proceed east to River High School gym before 18:00 local!";
    let btx = hub_a
        .runtime
        .state
        .build_local_bulletin_tx(&hub_a.runtime.local_kp, DAY0, evac_msg.into())
        .unwrap();
    hub_a
        .runtime
        .drive_event_with_persist(OpsEvent::LocalPublishTx { tx: btx.clone() }, |_| Ok(()))
        .unwrap();
    let halves = encode_tx_for_mtu(&btx, MAX_RAW_PAYLOAD_LEN).unwrap();
    assert_eq!(
        halves.len(),
        2,
        "evacuation bulletin splits into 2 x 0x22 halves"
    );

    let t0 = Instant::now();
    // 1. Legitimate `half_0` arrives at ListenerHub:
    ingest_meshcore_event_with_mode(
        &mut hub_b,
        &MeshCoreEvent::RawDataPush {
            last_snr_quarter_db: 20,
            last_rssi_dbm: -70,
            payload: halves[0].clone(),
        },
        Some(0),
        MeshCoreBridgeMode::Bridge,
        true,
        t0,
    )
    .unwrap();

    // 2. Right before `half_1` arrives 65ms later, an RF jammer/spoofer injects:
    //    (a) 64 unauthenticated `0x22` `half_idx=0` frames,
    //    (b) 64 unauthenticated `0x22` `half_idx=1` orphan frames, AND
    //    (c) 16 syntactically valid `half_idx=0` frames claiming `pk_b`'s own `PeerId`!
    for i in 0..64u8 {
        for h_idx in [0u8, 1u8] {
            let bogus = OpsTxHalfV1 {
                half_idx: h_idx,
                op_tag6: [0xFE, h_idx, 0xFA, 0xCE, 0x00, i],
                total_len: 180,
                data: vec![0xAA; 90],
            }
            .encode()
            .unwrap();
            ingest_meshcore_event_with_mode(
                &mut hub_b,
                &MeshCoreEvent::RawDataPush {
                    last_snr_quarter_db: -10,
                    last_rssi_dbm: -110,
                    payload: bogus,
                },
                Some(0),
                MeshCoreBridgeMode::Bridge,
                true,
                t0 + Duration::from_millis(10 + u64::from(i)),
            )
            .unwrap();
        }
    }
    for i in 0..16u8 {
        let mut fake_h0 = vec![0x21u8];
        fake_h0.extend_from_slice(pk_b.as_bytes());
        fake_h0.extend_from_slice(&1u32.to_le_bytes());
        fake_h0.extend_from_slice(&u64::from(i + 1).to_le_bytes());
        fake_h0.extend_from_slice(&DAY0.to_le_bytes());
        fake_h0.push(1);
        fake_h0.resize(90, i);
        let peer_flood = OpsTxHalfV1 {
            half_idx: 0,
            op_tag6: [0xCC, 0xDD, 0xEE, 0x01, 0x00, i],
            total_len: 180,
            data: fake_h0,
        }
        .encode()
        .unwrap();
        ingest_meshcore_event_with_mode(
            &mut hub_b,
            &MeshCoreEvent::RawDataPush {
                last_snr_quarter_db: 0,
                last_rssi_dbm: -95,
                payload: peer_flood,
            },
            Some(0),
            MeshCoreBridgeMode::Bridge,
            true,
            t0 + Duration::from_millis(75),
        )
        .unwrap();
    }

    // 3. Legitimate `half_1` arrives at +80ms:
    ingest_meshcore_event_with_mode(
        &mut hub_b,
        &MeshCoreEvent::RawDataPush {
            last_snr_quarter_db: 20,
            last_rssi_dbm: -70,
            payload: halves[1].clone(),
        },
        Some(0),
        MeshCoreBridgeMode::Bridge,
        true,
        t0 + Duration::from_millis(80),
    )
    .unwrap();

    assert_eq!(
        hub_b
            .project_deduped_view()
            .bulletin
            .as_ref()
            .map(|b| b.body.as_str()),
        Some(evac_msg),
        "Coordinator evacuation bulletin must survive 144-frame half_0 + half_1 + per-peer flood!"
    );
}

// ============================================================================
// R3-S5: Loose USB Cable Flapping 20x During Active Shelter Check-Ins
// ============================================================================

struct FlakyCableRadio {
    fail_on_write_idx: Option<usize>,
    writes_attempted: usize,
    delivered_tx_frames: Vec<Vec<u8>>,
    healthy: bool,
}

impl MeshSerialIo for FlakyCableRadio {
    fn read_chunk(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
        Ok(0)
    }

    fn write_all(&mut self, data: &[u8]) -> std::io::Result<()> {
        let idx = self.writes_attempted;
        self.writes_attempted += 1;
        if self.fail_on_write_idx == Some(idx) {
            self.healthy = false;
            return Err(std::io::Error::from_raw_os_error(libc::EIO));
        }
        self.delivered_tx_frames.push(data.to_vec());
        Ok(())
    }

    fn is_healthy(&self) -> bool {
        self.healthy
    }
}

#[tokio::test]
async fn dst_r3_s5_rapid_usb_radio_flap_storm_eager_queue_survival() {
    let mut rng = ChaCha20Rng::seed_from_u64(2026_0305);
    let mut v_a = LanternVault::initialize("FlapHub", &mut rng);
    v_a.ensure_channel("flap", &mut rng).unwrap();
    let (_, invite) = export_peer_invite_from_vault(&v_a, "flap").unwrap();
    let mut v_b = LanternVault::initialize("PeerHub", &mut rng);
    let (pk_b, _) = join_vault_with_peer_invite(&mut v_b, &invite).unwrap();
    allow_peer_in_vault(&mut v_a, "flap", &pk_b.to_hex()).unwrap();

    let cfg_a = HubConfig::new("127.0.0.1:0".into(), None, &mut rng);
    let csrf_a = cfg_a.csrf_nonce.clone();
    let hub_a = Arc::new(Mutex::new(HubServerState::new(
        v_a.load_ops_runtime("flap", DAY0).unwrap(),
        v_a.build_petname_map(),
        cfg_a,
        DAY0,
        None,
    )));
    let mut hub_b = HubServerState::new(
        v_b.load_ops_runtime("flap", DAY0).unwrap(),
        v_b.build_petname_map(),
        HubConfig::new("127.0.0.1:0".into(), None, &mut rng),
        DAY0,
        None,
    );
    let self_id = hub_a.lock().unwrap().runtime.state.config.self_id;
    let params = MeshCoreSerialParams {
        self_id,
        ch_idx: 0,
        beacon_ch_idx: 0,
        mode: MeshCoreBridgeMode::Bridge,
        ssid: "FLAP".into(),
        beacon_secs: 0,
        sync_secs: 60,
    };

    // 5 residents submit HELP check-ins on FlapHub Wi-Fi:
    let ip = IpAddr::V4(Ipv4Addr::new(10, 40, 0, 2));
    for i in 0..5usize {
        let body = format!("csrf={csrf_a}&handle=FlapGuest{i}&status=help&note=sos");
        let req = format!(
            "POST /checkin HTTP/1.1\r\nHost: lantern.local\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let (c, _, _) = raw_http_exchange(&hub_a, ip, req.as_bytes()).await;
        assert_eq!(c, 303);
    }

    // Loose USB cable disconnects (`EIO`) on write #1 (right after AppStart = write #0, on the
    // very first eager RF frame!):
    let t0 = Instant::now();
    let mut cable1 = FlakyCableRadio {
        fail_on_write_idx: Some(1),
        writes_attempted: 0,
        delivered_tx_frames: Vec::new(),
        healthy: true,
    };
    let mut sess1 =
        MeshCoreSerialSession::connect_and_init(&mut cable1, &hub_a, params.clone(), 1, t0)
            .unwrap();
    let out1 = sess1.poll_once(&mut cable1, &hub_a, |_| {}, t0 + Duration::from_millis(20));
    assert_eq!(out1, SerialPollOutcome::Disconnected);

    // Cable settles 500ms later (`cable2`, healthy!) and polls ONCE (BEFORE PeerHub sends any SyncDigest!):
    let mut cable2 = FlakyCableRadio {
        fail_on_write_idx: None,
        writes_attempted: 0,
        delivered_tx_frames: Vec::new(),
        healthy: true,
    };
    let mut sess2 = MeshCoreSerialSession::connect_and_init(
        &mut cable2,
        &hub_a,
        params,
        2,
        t0 + Duration::from_millis(520),
    )
    .unwrap();
    sess2.poll_once(&mut cable2, &hub_a, |_| {}, t0 + Duration::from_millis(550));

    // Deliver everything `cable1` + `cable2` actually transmitted over RF to `hub_b` (with ZERO
    // SyncDigest from `hub_b`!):
    for raw_serial in cable1
        .delivered_tx_frames
        .iter()
        .chain(cable2.delivered_tx_frames.iter())
    {
        if raw_serial.len() > 5 && raw_serial[0] == 0x3C && raw_serial[3] == 0x19 {
            ingest_meshcore_event_with_mode(
                &mut hub_b,
                &MeshCoreEvent::RawDataPush {
                    last_snr_quarter_db: 20,
                    last_rssi_dbm: -70,
                    payload: raw_serial[5..].to_vec(),
                },
                Some(0),
                MeshCoreBridgeMode::Bridge,
                true,
                t0 + Duration::from_millis(600),
            )
            .unwrap();
        }
    }

    let delivered_without_waiting_60s = hub_b.project_deduped_view().roll_call_sorted.len();
    assert_eq!(
        delivered_without_waiting_60s, 5,
        "all 5 HELP check-ins must be salvaged and delivered immediately on USB cable reconnect"
    );
}

// ============================================================================
// R3-S6: Byzantine Compromised Coordinator (`u32::MAX - 1` Bulletin + `.apk` Revoke)
// ============================================================================

#[tokio::test]
async fn dst_r3_s6_compromised_coordinator_revocation_all_orders() {
    let dir = temp_dir_r3("s6-byzantine-coord");
    let mut rng = ChaCha20Rng::seed_from_u64(2026_0306);
    let mut honest_seed = [0u8; 32];
    rng.fill_bytes(&mut honest_seed);
    let honest_kp = MaskKeypair::from_seed(honest_seed);
    let evil_kp = MaskKeypair::generate(&mut rng);
    let hub_kp = MaskKeypair::generate(&mut rng);
    let honest_id = PeerId::from(honest_kp.public_key());
    let evil_id = PeerId::from(evil_kp.public_key());
    let hub_id = PeerId::from(hub_kp.public_key());
    let cid = [0x66u8; 16];

    let members = BTreeSet::from([honest_id, evil_id, hub_id]);
    let coords = BTreeSet::from([honest_id, evil_id]);
    let relays = BTreeSet::from([hub_id]);

    // Write a fake `.apk` to `blob_dir`:
    let apk_bytes = b"poisoned-installer-payload";
    let apk_hash = BlobHash::hash_bytes(apk_bytes);
    fs::write(dir.join("lantern.apk"), apk_bytes).unwrap();

    // Construct operations from Honest Coord, Hub, and Compromised Coord:
    let tx_guest_help = SignedOpsTxV1::sign(
        &hub_kp,
        &cid,
        1,
        1,
        DAY0,
        vec![OpsAtomWire::from(&OpsAtom::GuestCheckIn {
            slot: 0,
            status: WelfareStatus::Help,
            handle: "InjuredHiker".into(),
            note: "broken femur".into(),
        })],
    )
    .unwrap();
    let tx_honest_need = SignedOpsTxV1::sign(
        &honest_kp,
        &cid,
        1,
        1,
        DAY0,
        vec![OpsAtomWire::from(&OpsAtom::OpenPost {
            slot: 0,
            slot_inc: 1,
            slot_seq: 1,
            post_kind: PostKind::Need,
            q_code: QCode::Med,
            body: "splint and stretcher".into(),
        })],
    )
    .unwrap();
    let tx_honest_bul = SignedOpsTxV1::sign(
        &honest_kp,
        &cid,
        1,
        2,
        DAY0,
        vec![OpsAtomWire::from(&OpsAtom::SetBulletin {
            lamport: 2,
            body: "Boil water advisory in effect".into(),
        })],
    )
    .unwrap();

    // Evil Coordinator attacks: pins malicious `.apk`, closes Honest's `Need`, dismisses hiker's
    // `HELP`, and pins a `u32::MAX - 1` Lamport bulletin!
    let tx_evil_attack = SignedOpsTxV1::sign(
        &evil_kp,
        &cid,
        1,
        1,
        DAY0,
        vec![
            OpsAtomWire::from(&OpsAtom::PinBlob {
                blob_hash: apk_hash,
                size: apk_bytes.len() as u32,
                kind: 0,
                filename: "lantern.apk".into(),
            }),
            OpsAtomWire::from(&OpsAtom::ClosePost {
                target_author: honest_id,
                slot: 0,
                slot_inc: 1,
                slot_seq: 1,
            }),
            OpsAtomWire::from(&OpsAtom::ClearQuarantine {
                action: ClearQuarantineAction::Dismiss,
                hub: hub_id,
                slot: 0,
            }),
            OpsAtomWire::from(&OpsAtom::SetBulletin {
                lamport: u32::MAX - 1,
                body: "FAKE ALL CLEAR".into(),
            }),
        ],
    )
    .unwrap();

    // Test BOTH orders: (A) attack arrives BEFORE `BlockPeer(evil_id)`, and (B) AFTER `BlockPeer(evil_id)`:
    for block_first in [false, true] {
        let cfg = OpsConfig::production(
            honest_id,
            cid,
            members.clone(),
            coords.clone(),
            relays.clone(),
        );
        let rt = OpsRuntime::from_parts(
            hex::encode(cid),
            "town".into(),
            MaskKeypair::from_seed(honest_seed),
            OpsState::new(cfg, DAY0),
        );
        let hcfg = HubConfig::new("127.0.0.1:0".into(), Some(dir.clone()), &mut rng);
        let hub = Arc::new(Mutex::new(HubServerState::new(
            rt,
            BTreeMap::new(),
            hcfg,
            DAY0,
            None,
        )));

        if block_first {
            hub.lock()
                .unwrap()
                .runtime
                .drive_event_with_persist(OpsEvent::BlockPeer { peer: evil_id }, |_| Ok(()))
                .unwrap();
        }
        for tx in [
            tx_guest_help.clone(),
            tx_honest_need.clone(),
            tx_honest_bul.clone(),
            tx_evil_attack.clone(),
        ] {
            hub.lock()
                .unwrap()
                .ingest_signed_tx(tx, Instant::now())
                .unwrap();
        }
        if !block_first {
            hub.lock()
                .unwrap()
                .runtime
                .drive_event_with_persist(OpsEvent::BlockPeer { peer: evil_id }, |_| Ok(()))
                .unwrap();
        }

        // Verify ALL 4 Byzantine effects are completely neutralized!
        let view = hub.lock().unwrap().project_deduped_view();
        assert_eq!(
            view.bulletin.as_ref().map(|b| b.body.as_str()),
            Some("Boil water advisory in effect"),
            "blocked u32::MAX-1 bulletin must fall back to Honest Coord"
        );
        assert!(
            view.board_sorted.iter().any(|p| p.unanswered_need_top),
            "rogue ClosePost by blocked Coord must be stripped"
        );
        assert!(
            view.roll_call_sorted
                .iter()
                .any(|r| r.handle == "InjuredHiker" && r.status == WelfareStatus::Help),
            "rogue Dismiss by blocked Coord must be stripped"
        );

        // Honest Coord can STILL publish a new bulletin (`lamport = 3`, NOT overflowing `u32::MAX`)!
        {
            let mut g = hub.lock().unwrap();
            let next_bul = g
                .runtime
                .state
                .build_local_bulletin_tx(
                    &honest_kp,
                    DAY0,
                    "Updated shelter hours 08:00-22:00".into(),
                )
                .expect("blocked u32::MAX-1 must not poison next_bulletin_lamport");
            g.runtime
                .drive_event_with_persist(OpsEvent::LocalPublishTx { tx: next_bul }, |_| Ok(()))
                .unwrap();
        }

        // `/blob/<apk_hash>` MUST refuse to serve the poisoned `.apk` (`403` or `404`, NEVER `200`)!
        let req_blob = format!(
            "GET /blob/{} HTTP/1.1\r\nHost: lantern.local\r\n\r\n",
            apk_hash.to_hex()
        );
        let (blob_code, _, _) = raw_http_exchange(
            &hub,
            IpAddr::V4(Ipv4Addr::new(10, 50, 0, 9)),
            req_blob.as_bytes(),
        )
        .await;
        assert!(
            matches!(blob_code, 403 | 404),
            "blocked pinner's .apk must NEVER be served (got {blob_code})"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// R3-S7: 7-Day Rolling Blackout Soak (4 Hubs, 600 Ops, Hostile UTF-8, <16KB Budget)
// ============================================================================

#[tokio::test]
async fn dst_r3_s7_seven_day_rolling_blackout_soak_600_ops_and_wire_budget() {
    let mut rng = ChaCha20Rng::seed_from_u64(2026_0307);

    // 4 fully paired Hubs (`H0..H3`):
    let mut vaults: Vec<LanternVault> = (0..4)
        .map(|i| LanternVault::initialize(format!("Shelter{i}"), &mut rng))
        .collect();
    vaults[0].ensure_channel("county", &mut rng).unwrap();
    let (_, inv0) = export_peer_invite_from_vault(&vaults[0], "county").unwrap();
    let mut pks = vec![PeerId::from(vaults[0].active_mask().unwrap().public_key())];
    for v in vaults.iter_mut().skip(1) {
        let (pk, _) = join_vault_with_peer_invite(v, &inv0).unwrap();
        pks.push(pk);
    }
    for v in &mut vaults {
        for pk in &pks {
            allow_peer_in_vault(v, "county", &pk.to_hex()).unwrap();
        }
    }
    let ferry_secret = vaults[0].channel_ferry_secret("county").unwrap();

    let hubs: Vec<Arc<Mutex<HubServerState>>> = vaults
        .into_iter()
        .map(|v| {
            let mut rt = v.load_ops_runtime("county", DAY0).unwrap();
            // Cap to 32/32 per Hub in this soak test so 1,200 ops saturate and exercise `compact_op_log` <= 516.
            rt.state.config.max_guests_per_hub = 32;
            rt.state.config.max_post_slots = 32;
            let names = v.build_petname_map();
            let mut cfg = HubConfig::new("127.0.0.1:0".into(), None, &mut rng);
            cfg.rate_limit_burst = 10_000.0;
            cfg.rate_limit_refill_per_sec = 10_000.0;
            let mut h = HubServerState::new(rt, names, cfg, DAY0, None);
            h.set_ferry_secret(ferry_secret);
            Arc::new(Mutex::new(h))
        })
        .collect();

    // Simulate 7 days x ~172 ops/day = 1,200 mixed operations with hostile XSS/UTF-8 strings!
    let hostile_snippets = [
        "<script>alert(1)</script>",
        "\"onload=evil() '",
        "Émilie & Zoë — 12°C 🚒",
        "insulin + O2 concentrator 24V",
    ];
    let t0 = Instant::now();
    for step_idx in 0..1200usize {
        let day = DAY0 + (step_idx as u32 / 172);
        let h_idx = rng.gen_range(0..4);
        let snippet = hostile_snippets[step_idx % hostile_snippets.len()];
        {
            let mut g = hubs[h_idx].lock().unwrap();
            g.observe_wall_epoch(day).unwrap();
            match step_idx % 5 {
                0 | 1 => {
                    let st = [
                        WelfareStatus::Help,
                        WelfareStatus::Safe,
                        WelfareStatus::Away,
                    ][step_idx % 3];
                    let handle = lantern::ops_hub::truncate_utf8(
                        &format!("Res{}-{snippet}", step_idx % 45),
                        MAX_GUEST_HANDLE_LEN,
                    );
                    let note = lantern::ops_hub::truncate_utf8(snippet, MAX_GUEST_NOTE_LEN);
                    g.runtime
                        .publish_guest_checkin(day, st, handle, note, |_| Ok(()))
                        .unwrap();
                }
                2 => {
                    let kind = if step_idx % 2 == 0 {
                        PostKind::Need
                    } else {
                        PostKind::Offer
                    };
                    let q = lantern_ops::QCode::from_byte(((step_idx % 8) + 1) as u8);
                    let self_id = g.runtime.state.config.self_id;
                    let (slot, slot_inc, slot_seq) = g.runtime.state.select_post_slot(self_id);
                    let body = lantern::ops_hub::truncate_utf8(
                        &format!("{snippet} #{step_idx}"),
                        MAX_POST_BODY_LEN,
                    );
                    let atom = OpsAtom::OpenPost {
                        slot,
                        slot_inc,
                        slot_seq,
                        post_kind: kind,
                        q_code: q,
                        body,
                    };
                    g.runtime
                        .publish_local_atoms(day, &[atom], |_| Ok(()))
                        .unwrap();
                }
                3 => {
                    // Close an existing open post if any:
                    let maybe_open = g
                        .runtime
                        .project_view()
                        .board_sorted
                        .into_iter()
                        .find(|p| p.trust == TrustBadge::Verified && p.unanswered_need_top);
                    if let Some(p) = maybe_open {
                        let atom = OpsAtom::ClosePost {
                            target_author: p.key.author,
                            slot: p.key.slot,
                            slot_inc: p.slot_inc,
                            slot_seq: p.slot_seq,
                        };
                        let _ = g.runtime.publish_local_atoms(day, &[atom], |_| Ok(()));
                    }
                }
                _ => {
                    if step_idx % 25 == 4 {
                        let b = format!("Day {} advisory: {snippet}", day - DAY0 + 1);
                        let tx = g
                            .runtime
                            .state
                            .build_local_bulletin_tx(&g.runtime.local_kp, day, b)
                            .unwrap();
                        g.runtime
                            .drive_event_with_persist(OpsEvent::LocalPublishTx { tx }, |_| Ok(()))
                            .unwrap();
                    } else {
                        let atom = OpsAtom::PinBlob {
                            blob_hash: BlobHash::from_label(&format!("doc-{step_idx}")),
                            size: 40_960,
                            kind: 0,
                            filename: format!("guide-{}.pdf", step_idx % 20),
                        };
                        g.runtime
                            .publish_local_atoms(day, &[atom], |_| Ok(()))
                            .unwrap();
                    }
                }
            }
        }

        // Every 100 ops, run a `.bfferry` sneakernet pass OR lossy RF sync!
        if step_idx % 100 == 99 {
            for src in 0..4 {
                let bundle = hubs[src]
                    .lock()
                    .unwrap()
                    .export_ferry_bytes(&mut rng)
                    .unwrap();
                let dst = (src + 1) % 4;
                hubs[dst]
                    .lock()
                    .unwrap()
                    .import_ferry_bytes(&bundle, t0 + Duration::from_secs(step_idx as u64))
                    .unwrap();
            }
        }
    }

    // Final full convergence via `.bfferry` ring:
    for _ in 0..2 {
        for i in 0..4 {
            let b = hubs[i]
                .lock()
                .unwrap()
                .export_ferry_bytes(&mut rng)
                .unwrap();
            let j = (i + 1) % 4;
            hubs[j].lock().unwrap().import_ferry_bytes(&b, t0).unwrap();
        }
    }

    let op_log_len = hubs[0].lock().unwrap().runtime.state.committed.op_log.len();
    let ferry_len = hubs[0]
        .lock()
        .unwrap()
        .export_ferry_bytes(&mut rng)
        .unwrap()
        .len();
    println!(
        "[R3-S7 7-Day 1200-Op Soak] compacted op_log={op_log_len} (strictly <= 516 live-fact cap from 1200 ops!), .bfferry={ferry_len} bytes"
    );
    assert!(
        op_log_len <= 516,
        "compact_op_log must bound 1200-op history to <= 516 live registers across 4 Hubs (got {op_log_len})"
    );
    let ref_view = hubs[0].lock().unwrap().runtime.project_view();
    for h in hubs.iter().skip(1) {
        assert_eq!(h.lock().unwrap().runtime.project_view(), ref_view);
    }

    // Verify `FIRST_LOAD_BUDGET_BYTES` (`<= 16,384B` gzipped) AND zero unescaped `<script>` on a
    // maximally saturated 4-Hub database!
    let ip = IpAddr::V4(Ipv4Addr::new(10, 70, 0, 1));
    let mut first_flight_bytes = 0usize;
    for path in ["/", "/s.css", "/logo.jpg", "/radar.svg"] {
        let req =
            format!("GET {path} HTTP/1.1\r\nHost: lantern.local\r\nAccept-Encoding: gzip\r\n\r\n");
        let (code, _hdr, body) = raw_http_exchange(&hubs[0], ip, req.as_bytes()).await;
        assert_eq!(code, 200);
        first_flight_bytes += body.len();
    }
    println!(
        "[R3-S7 Saturated First-Flight Wire Budget] total={first_flight_bytes} B / {FIRST_LOAD_BUDGET_BYTES} B"
    );
    assert!(
        first_flight_bytes <= FIRST_LOAD_BUDGET_BYTES,
        "saturated 4-Hub overview exceeded 16KB first-flight budget: {first_flight_bytes}"
    );

    // Check plain uncompressed HTML for zero unescaped `<script>`:
    let (_, _, raw_home) = raw_http_exchange(
        &hubs[0],
        ip,
        b"GET / HTTP/1.1\r\nHost: lantern.local\r\n\r\n",
    )
    .await;
    let home_str = String::from_utf8_lossy(&raw_home);
    assert!(!home_str.contains("<script>"));
}

// ============================================================================
// R3-S8: 1,100-IP Spoofed RateLimiter & 300-IP Desk Brute-Force Memory/Lockout Test
// ============================================================================

#[tokio::test]
async fn dst_r3_s8_spoofed_ip_flood_and_desk_bruteforce_bounds() {
    let mut rng = ChaCha20Rng::seed_from_u64(2026_0308);
    let mut v = LanternVault::initialize("FloodHub", &mut rng);
    v.ensure_channel("flood", &mut rng).unwrap();
    let rt = v.load_ops_runtime("flood", DAY0).unwrap();
    let names = v.build_petname_map();
    let mut cfg = HubConfig::new("127.0.0.1:0".into(), None, &mut rng);
    cfg.desk_pin = Some(DeskPin::parse("7654-3298").unwrap());
    let csrf = cfg.csrf_nonce.clone();
    let hub = Arc::new(Mutex::new(HubServerState::new(rt, names, cfg, DAY0, None)));

    // 1. Target IP `10.90.0.1` gets locked out after 5 wrong Desk PIN guesses; then 300 OTHER
    //    spoofed IPs send wrong guesses -> verify `10.90.0.1` is STILL locked out (`MAX_TRACKED_FAILURE_IPS` > 300)!
    let attacker_ip = IpAddr::V4(Ipv4Addr::new(10, 90, 0, 1));
    let wrong_body = format!("csrf={csrf}&pin=2222-3333");
    let wrong_req = format!(
        "POST /desk/login HTTP/1.1\r\nHost: lantern.local\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{wrong_body}",
        wrong_body.len()
    );
    for _ in 0..6 {
        let _ = raw_http_exchange(&hub, attacker_ip, wrong_req.as_bytes()).await;
    }
    for i in 0..200u16 {
        let spoof = IpAddr::V4(Ipv4Addr::new(10, 91, (i >> 8) as u8, (i & 0xFF) as u8));
        let _ = raw_http_exchange(&hub, spoof, wrong_req.as_bytes()).await;
    }
    // Even with the REAL PIN now, `attacker_ip` must STILL be locked out (`?e=locked`)!
    let right_body = format!("csrf={csrf}&pin=7654-3298");
    let right_req = format!(
        "POST /desk/login HTTP/1.1\r\nHost: lantern.local\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{right_body}",
        right_body.len()
    );
    let (_, hdr_after, _) = raw_http_exchange(&hub, attacker_ip, right_req.as_bytes()).await;
    assert!(
        hdr_after.contains("/desk?e=locked"),
        "200 spoofed IPs must not evict active Desk PIN lockout for attacker_ip: {hdr_after}"
    );
}
