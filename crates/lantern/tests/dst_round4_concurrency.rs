//! Round 4 Intra-Hub Concurrency, Slow-Socket & Cross-Process Race DST Suite
//! (`dst_round4_concurrency.rs`)
//!
//! Exercises multi-thread / multi-task concurrency across the live Lantern Hub shell:
//! - **R4-S1 (`tokio::sync::Notify` Lost-Wakeup Race on Eager UDP Sync):** Local HTTP/serial
//!   commits fire `enqueue_eager_tx` right before `run_udp_sync_loop` enters `select!` AND while
//!   it is suspended inside `sock.send_to(...).await`.
//! - **R4-S2 (4-Actor Mutex Contention & Slow SD-Card `fsync` Starvation):** Multi-worker Tokio
//!   runtime + dedicated OS serial thread + UDP loop + clock/compaction task under `20ms`
//!   simulated SD-card `fsync` stalls.
//! - **R4-S3 (Half-Dead Captive-Portal Wi-Fi Sockets — Write Timeouts & Connection Cap):**
//!   `128` stalled clients (`64` slowloris headers + `64` frozen-receive-window HTML/blob
//!   downloads) + `40`-socket burst while a healthy resident submits `HELP`.
//! - **R4-S4 (Cold-Cache `/blob/<hash>` Thundering Herd & Mid-Stream File Truncation):**
//!   `32` simultaneous cold-cache `.pmtiles` downloads (measuring single-flight BLAKE3 disk reads)
//!   plus mid-stream file truncation/corruption TOCTOU.
//! - **R4-S5 (Panicked Double-Tap & Dual-Tab Check-In / Post Race):** Cookie-less triple-tap
//!   `POST /checkin` and `POST /post` within milliseconds (before `Set-Cookie` arrives) plus
//!   same-`bf_id` dual-tab barrier races.
//! - **R4-S6 (Live `/desk/pair` + `/desk/ferry` + `BlockPeer` Racing In-Flight `0x22` Halves):**
//!   Concurrent roster mutation, `.bfferry` WAL import, and `BlockPeer` while an attacker's
//!   `half_0` is already buffered in `OpsHalfReassembler`.
//! - **R4-S7 (Parallel-Socket Desk PIN Brute-Force Barrier Race):** `32` simultaneous
//!   `POST /desk/login` guesses released at a `Barrier` from one IP (`<= 5` evaluated, `0` TOCTOU).
//! - **R4-S8 (Cross-Process `VaultFileLock` & Atomic-Rename Storm):** Live Hub committing rapid
//!   writes while `9` concurrent OS CLI subprocesses hammer `--import-ferry`, `--allow-peer`,
//!   `--init --channel second-valley`, and `--export-ferry`.

use std::collections::{BTreeSet, VecDeque};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use lantern::hub_access::DeskPin;
use lantern::kdf::Argon2Params;
use lantern::lantern_vault::{
    LanternVault, LanternVaultPersistence, derive_lantern_session_key,
    load_lantern_vault_with_session_key, save_lantern_vault_with_session_key,
};
use lantern::ops_hub::{
    HubConfig, HubServerState, MeshCoreBridgeMode, MeshCoreSerialParams, MeshCoreSerialSession,
    MeshSerialIo, SerialPollOutcome, UdpDatagramIo, UdpPeerTable, handle_http_stream,
    ingest_meshcore_event_with_mode, run_udp_sync_loop, serve_hub_channel,
};
use lantern::ops_runtime::{OpsPersistence, OpsRuntime, OpsRuntimeError};
use lantern::vault_container::VaultFileLock;
use lantern_crypto::MaskKeypair;
use lantern_meshcore::meshcore::{MAX_RAW_PAYLOAD_LEN, MeshCoreEvent};
use lantern_ops::{
    BlobHash, OpsAtom, OpsAtomWire, OpsConfig, OpsEvent, OpsState, OpsWireFrame, PeerId,
    WelfareStatus, compute_sync_digest, encode_tx_for_mtu,
};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Barrier, Notify, mpsc};

const DAY0: u32 = 20_790;

fn temp_dir_r4(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "lantern-dst-r4-{tag}-{}-{}",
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
    let (mut client, server) = tokio::io::duplex(1024 * 1024);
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

fn extract_cookie_kv(headers: &str, cookie_prefix: &str) -> Option<String> {
    for line in headers.lines() {
        let low = line.to_ascii_lowercase();
        if low.starts_with("set-cookie:") {
            let val = line.split_once(':')?.1.trim();
            let first = val.split(';').next()?.trim();
            if first.starts_with(cookie_prefix) {
                return Some(first.to_string());
            }
        }
    }
    None
}

fn url_encode_simple(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.') {
            out.push(b as char);
        } else if b == b' ' {
            out.push('+');
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn build_post_req(path: &str, cookie: Option<&str>, form_body: &str) -> Vec<u8> {
    let cookie_hdr = cookie
        .map(|c| format!("Cookie: {c}\r\n"))
        .unwrap_or_default();
    format!(
        "POST {path} HTTP/1.1\r\n\
         Host: 192.168.4.1:8080\r\n\
         Content-Type: application/x-www-form-urlencoded\r\n\
         {cookie_hdr}\
         Content-Length: {}\r\n\
         \r\n\
         {form_body}",
        form_body.len()
    )
    .into_bytes()
}

fn make_standalone_hub(
    seed: u64,
    blob_dir: Option<PathBuf>,
    desk_pin: Option<&str>,
) -> (Arc<Mutex<HubServerState>>, String, PeerId) {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let kp = MaskKeypair::generate(&mut rng);
    let self_id = PeerId::from(kp.public_key());
    let cid = [0x44u8; 16];
    let members = BTreeSet::from([self_id]);
    let cfg = OpsConfig::production(self_id, cid, members.clone(), members.clone(), members);

    let rt = OpsRuntime::from_parts(
        hex::encode(cid),
        "pine-ridge".into(),
        kp,
        OpsState::new(cfg, DAY0),
    );
    let mut hub_cfg = HubConfig::new("127.0.0.1:0".to_string(), blob_dir, &mut rng);
    if let Some(pin_s) = desk_pin {
        hub_cfg.desk_pin = Some(DeskPin::parse(pin_s).unwrap());
    }
    let csrf = hub_cfg.csrf_nonce.clone();
    let mut st = HubServerState::new(rt, Default::default(), hub_cfg, DAY0, None);
    st.set_ferry_secret([0x77u8; 32]);
    (Arc::new(Mutex::new(st)), csrf, self_id)
}

// ============================================================================
// R4-S1: `tokio::sync::Notify` Lost-Wakeup Race on Eager UDP Sync
// ============================================================================

struct ControlledUdpSocket {
    inbound_rx: mpsc::UnboundedReceiver<(Vec<u8>, SocketAddr)>,
    outbound_tx: mpsc::UnboundedSender<(Vec<u8>, SocketAddr)>,
    pause_next_send: Arc<AtomicBool>,
    entered_send_notify: Arc<Notify>,
    release_send_notify: Arc<Notify>,
}

impl UdpDatagramIo for ControlledUdpSocket {
    async fn recv_from(&mut self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        match self.inbound_rx.recv().await {
            Some((pkt, src)) => {
                let n = pkt.len().min(buf.len());
                buf[..n].copy_from_slice(&pkt[..n]);
                Ok((n, src))
            }
            None => std::future::pending().await,
        }
    }

    async fn send_to(&mut self, buf: &[u8], target: SocketAddr) -> std::io::Result<usize> {
        if self.pause_next_send.swap(false, Ordering::SeqCst) {
            self.entered_send_notify.notify_one();
            self.release_send_notify.notified().await;
        }
        let _ = self.outbound_tx.send((buf.to_vec(), target));
        Ok(buf.len())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dst_r4_s1_udp_notify_lost_wakeup_race() {
    let (hub, csrf, self_id) = make_standalone_hub(4101, None, None);
    let udp_notify = hub.lock().unwrap().udp_notify();

    let peer_addr: SocketAddr = "192.168.4.2:4242".parse().unwrap();
    let mut initial_peers = UdpPeerTable::new();
    initial_peers.add_static(peer_addr);

    let (in_tx, in_rx) = mpsc::unbounded_channel();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel();
    let pause_next_send = Arc::new(AtomicBool::new(false));
    let entered_send = Arc::new(Notify::new());
    let release_send = Arc::new(Notify::new());

    let sock = ControlledUdpSocket {
        inbound_rx: in_rx,
        outbound_tx: out_tx,
        pause_next_send: Arc::clone(&pause_next_send),
        entered_send_notify: Arc::clone(&entered_send),
        release_send_notify: Arc::clone(&release_send),
    };

    // --- Race Window A: HTTP HELP check-in commits BEFORE `run_udp_sync_loop` first polls `select!`! ---
    let req_a = build_post_req(
        "/checkin",
        None,
        &format!("csrf={csrf}&handle=StartupVictim&status=help&note=pre-poll-race"),
    );
    let (code_a, _, _) =
        raw_http_exchange(&hub, IpAddr::V4(Ipv4Addr::new(192, 168, 4, 10)), &req_a).await;
    assert_eq!(code_a, 303);

    // Spawn production UDP sync loop (`sync_secs = 60`, so ONLY eager wakeup can deliver <250ms!).
    let udp_task = tokio::spawn(run_udp_sync_loop(
        sock,
        Arc::clone(&hub),
        udp_notify,
        initial_peers,
        self_id,
        60,
    ));

    let mac_key = hub.lock().unwrap().pq_channel_mac_key();
    let win_a = tokio::time::timeout(Duration::from_millis(250), async {
        loop {
            let (pkt, dst) = out_rx.recv().await.unwrap();
            assert_eq!(dst, peer_addr);
            if matches!(
                lantern_ops::decode_wire_frame_with_auth(
                    &pkt,
                    lantern_ops::ChannelAuthMode::HybridOptional,
                    mac_key.as_ref(),
                ),
                Ok((OpsWireFrame::SignedTx(_), _))
            ) {
                return;
            }
        }
    })
    .await;

    if win_a.is_err() {
        udp_task.abort();
        panic!(
            "R4-S1 Window A FAILED: urgent HELP check-in committed right before UDP loop's first select! poll lost its Notify wakeup and was stranded for 60s!"
        );
    }

    // --- Race Window B: HTTP HELP check-in commits WHILE UDP loop is suspended inside `send_to().await`! ---
    pause_next_send.store(true, Ordering::SeqCst);
    let members = BTreeSet::from([self_id]);
    let empty_cfg = OpsConfig::production(
        self_id,
        [0x44u8; 16],
        members.clone(),
        members.clone(),
        members,
    );
    let empty_digest = compute_sync_digest(&OpsState::new(empty_cfg, DAY0), 777).encode();
    in_tx.send((empty_digest.to_vec(), peer_addr)).unwrap();

    // Wait until `run_udp_sync_loop` is suspended inside `sock.send_to(...).await` (0 `notified()` waiters!).
    tokio::time::timeout(Duration::from_secs(2), entered_send.notified())
        .await
        .expect("UDP loop should enter send_to for repair");

    // While UDP task is mid-`send_to().await`, a resident submits an urgent HELP check-in!
    let req_b = build_post_req(
        "/checkin",
        None,
        &format!("csrf={csrf}&handle=MidSendVictim&status=help&note=during-send-to"),
    );
    let (code_b, _, _) =
        raw_http_exchange(&hub, IpAddr::V4(Ipv4Addr::new(192, 168, 4, 11)), &req_b).await;
    assert_eq!(code_b, 303);

    // Release the paused `send_to().await` and verify `MidSendVictim` transmits eagerly (<250ms)!
    release_send.notify_one();

    let win_b = tokio::time::timeout(Duration::from_millis(250), async {
        loop {
            let (pkt, _dst) = out_rx.recv().await.unwrap();
            if let Ok((OpsWireFrame::SignedTx(tx), _)) = lantern_ops::decode_wire_frame_with_auth(
                &pkt,
                lantern_ops::ChannelAuthMode::HybridOptional,
                mac_key.as_ref(),
            ) && tx.atoms.iter().any(|a| {
                matches!(a, OpsAtomWire::GuestCheckIn { handle, .. } if handle == "MidSendVictim")
            }) {
                return;
            }
        }
    })
    .await;

    udp_task.abort();
    assert!(
        win_b.is_ok(),
        "R4-S1 Window B FAILED: urgent HELP check-in committed while UDP loop was suspended in send_to().await lost its Notify wakeup (`notify_waiters()` dropped permit) and sat marooned for 60s!"
    );
}

// ============================================================================
// R4-S2: 4-Actor Mutex Contention & Slow SD-Card `fsync` Starvation
// ============================================================================

struct SlowSdCardPersistence {
    inner: LanternVaultPersistence,
    delay: Duration,
    commits: Arc<AtomicUsize>,
}

impl OpsPersistence for SlowSdCardPersistence {
    fn save_pending_ops(
        &mut self,
        flock_id_hex: &str,
        pending: &OpsState,
    ) -> Result<(), OpsRuntimeError> {
        std::thread::sleep(self.delay);
        self.commits.fetch_add(1, Ordering::Relaxed);
        self.inner.save_pending_ops(flock_id_hex, pending)
    }

    fn sync_runtime(&mut self, runtime: &OpsRuntime) -> Result<(), OpsRuntimeError> {
        self.inner.sync_runtime(runtime)
    }

    fn load_ownership(&self, flock_id_hex: &str) -> Result<(String, String), OpsRuntimeError> {
        self.inner.load_ownership(flock_id_hex)
    }

    fn stage_ownership(
        &mut self,
        flock_id_hex: &str,
        guest_rows_text: Option<&str>,
        post_closers_text: Option<&str>,
    ) {
        self.inner
            .stage_ownership(flock_id_hex, guest_rows_text, post_closers_text);
    }

    fn flush_ownership(
        &mut self,
        flock_id_hex: &str,
        guest_rows_text: &str,
        post_closers_text: &str,
    ) -> Result<(), OpsRuntimeError> {
        self.inner
            .flush_ownership(flock_id_hex, guest_rows_text, post_closers_text)
    }
}

struct SharedMockSerial {
    rx_frames: Arc<Mutex<VecDeque<Vec<u8>>>>,
    tx_frames: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl MeshSerialIo for SharedMockSerial {
    fn read_chunk(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut q = self.rx_frames.lock().unwrap();
        if let Some(front) = q.pop_front() {
            let n = front.len().min(buf.len());
            buf[..n].copy_from_slice(&front[..n]);
            Ok(n)
        } else {
            Ok(0)
        }
    }

    fn write_all(&mut self, data: &[u8]) -> std::io::Result<()> {
        self.tx_frames.lock().unwrap().push(data.to_vec());
        Ok(())
    }

    fn is_healthy(&self) -> bool {
        true
    }
}

fn wrap_meshcore_rx_raw(payload: &[u8]) -> Vec<u8> {
    let body_len = 4 + payload.len();
    let mut out = Vec::with_capacity(3 + body_len);
    out.push(0x3E);
    out.extend_from_slice(&(body_len as u16).to_le_bytes());
    out.push(0x84);
    out.push(24);
    out.push((-72i8) as u8);
    out.push(0xFF);
    out.extend_from_slice(payload);
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dst_r4_s2_four_actor_slow_sd_fsync_contention() {
    let dir = temp_dir_r4("s2-contention");
    let vault_path = dir.join("hub.enc");
    let mut rng = ChaCha20Rng::seed_from_u64(4202);

    let mut vault = LanternVault::initialize("hub-s2", &mut rng);
    vault.ensure_channel("pine-ridge", &mut rng).unwrap();
    let peer_kp = MaskKeypair::generate(&mut rng);
    let peer_id = PeerId::from(peer_kp.public_key());
    lantern::ops_hub::allow_peer_in_vault(&mut vault, "pine-ridge", &peer_id.to_hex()).unwrap();

    let sk = derive_lantern_session_key("test-pass", Argon2Params::DESKTOP, &mut rng).unwrap();
    save_lantern_vault_with_session_key(&vault_path, &sk, &mut vault, &mut rng).unwrap();

    let rt = vault.load_ops_runtime("pine-ridge", DAY0).unwrap();
    let self_id = rt.state.config.self_id;
    let cid = rt.state.config.channel_id;
    let csrf_secret = vault.derive_hub_csrf_secret("pine-ridge").unwrap();
    let ferry_secret = vault.channel_ferry_secret("pine-ridge").unwrap();

    let commits = Arc::new(AtomicUsize::new(0));
    let persistence: Option<Box<dyn OpsPersistence>> = Some(Box::new(SlowSdCardPersistence {
        inner: LanternVaultPersistence {
            vault,
            vault_path: vault_path.clone(),
            session_key: sk,
        },
        delay: Duration::from_millis(20),
        commits: Arc::clone(&commits),
    }));

    let mut hub_cfg = HubConfig::new("127.0.0.1:0".to_string(), None, &mut rng);
    hub_cfg.set_csrf_secret(csrf_secret);
    let csrf = hub_cfg.csrf_nonce.clone();
    let mut st = HubServerState::new(rt, Default::default(), hub_cfg, DAY0, persistence);
    st.set_ferry_secret(ferry_secret);
    st.persist_ownership_next_to(&vault_path).unwrap();
    let udp_notify = st.udp_notify();
    let hub = Arc::new(Mutex::new(st));

    // Build peer transactions for serial `0x22` 2-half + UDP concurrent ingestion.
    let pset = BTreeSet::from([peer_id, self_id]);
    let peer_cfg = OpsConfig::production(peer_id, cid, pset.clone(), pset.clone(), pset);
    let mut peer_state = OpsState::new(peer_cfg, DAY0);

    let bulletin_tx = peer_state
        .build_local_tx(
            &peer_kp,
            DAY0,
            &[OpsAtom::SetBulletin {
                lamport: 7,
                body: "EVACUATE NORTH CREEK ROAD IMMEDIATELY — BRIDGE WASHED OUT AT MILE 4 — SHELTER OPEN AT HIGH SCHOOL GYM".into(),
            }],
        )
        .unwrap();
    let (next_ps, _) = lantern_ops::step(
        &peer_state,
        OpsEvent::LocalPublishTx {
            tx: bulletin_tx.clone(),
        },
    );
    let (next_ps, _) = lantern_ops::step(&next_ps, OpsEvent::DiskCommitOk);
    peer_state = next_ps;

    let serial_chunks = encode_tx_for_mtu(&bulletin_tx, MAX_RAW_PAYLOAD_LEN).unwrap();
    assert_eq!(
        serial_chunks.len(),
        2,
        "230B bulletin must split into 2 0x22 halves"
    );

    let udp_peer_tx = peer_state
        .build_local_guest_tx(
            &peer_kp,
            DAY0,
            WelfareStatus::Help,
            "UdpNeighbor".into(),
            "generator fire".into(),
        )
        .unwrap();

    // Actor 1: Dedicated OS serial thread polling `MeshCoreSerialSession`.
    let rx_q = Arc::new(Mutex::new(VecDeque::new()));
    let tx_q = Arc::new(Mutex::new(Vec::new()));
    for c in &serial_chunks {
        rx_q.lock().unwrap().push_back(wrap_meshcore_rx_raw(c));
    }
    let stop_serial = Arc::new(AtomicBool::new(false));
    let stop_serial_cl = Arc::clone(&stop_serial);
    let st_serial = Arc::clone(&hub);
    let rx_q_cl = Arc::clone(&rx_q);
    let tx_q_cl = Arc::clone(&tx_q);
    let serial_thread = std::thread::spawn(move || {
        let mut port = SharedMockSerial {
            rx_frames: rx_q_cl,
            tx_frames: tx_q_cl,
        };
        let mut sess = MeshCoreSerialSession::connect_and_init(
            &mut port,
            &st_serial,
            MeshCoreSerialParams {
                self_id,
                ch_idx: 0,
                beacon_ch_idx: 0,
                mode: MeshCoreBridgeMode::Bridge,
                ssid: "Lantern".into(),
                beacon_secs: 0,
                sync_secs: 60,
            },
            1,
            Instant::now(),
        )
        .unwrap();
        while !stop_serial_cl.load(Ordering::Relaxed) {
            match sess.poll_once(
                &mut port,
                &st_serial,
                |d| std::thread::sleep(d.min(Duration::from_millis(5))),
                Instant::now(),
            ) {
                SerialPollOutcome::ReadActive => {}
                SerialPollOutcome::IdleHealthy => std::thread::sleep(Duration::from_millis(5)),
                SerialPollOutcome::Disconnected => break,
            }
        }
    });

    // Actor 2: Async UDP sync loop task.
    let (udp_in_tx, udp_in_rx) = mpsc::unbounded_channel();
    let (udp_out_tx, _udp_out_rx) = mpsc::unbounded_channel();
    let mut udp_peers = UdpPeerTable::new();
    let peer_sa: SocketAddr = "192.168.4.9:4242".parse().unwrap();
    udp_peers.add_static(peer_sa);
    let udp_sock = ControlledUdpSocket {
        inbound_rx: udp_in_rx,
        outbound_tx: udp_out_tx,
        pause_next_send: Arc::new(AtomicBool::new(false)),
        entered_send_notify: Arc::new(Notify::new()),
        release_send_notify: Arc::new(Notify::new()),
    };
    let udp_task = tokio::spawn(run_udp_sync_loop(
        udp_sock,
        Arc::clone(&hub),
        udp_notify,
        udp_peers,
        self_id,
        60,
    ));
    udp_in_tx
        .send((udp_peer_tx.encode().unwrap(), peer_sa))
        .unwrap();

    // Actor 3: Rapid clock/compaction maintenance task.
    let st_clock = Arc::clone(&hub);
    let clock_task = tokio::spawn(async move {
        for i in 0..8u32 {
            tokio::time::sleep(Duration::from_millis(15)).await;
            let mut g = st_clock.lock().unwrap();
            let _ = g.observe_wall_epoch(DAY0 + (i % 2));
        }
    });

    // Actor 4: 8 concurrent HTTP writers + 16 concurrent HTTP readers released simultaneously!
    let barrier = Arc::new(Barrier::new(24));
    let mut handles = Vec::new();
    for w in 0..8usize {
        let b = Arc::clone(&barrier);
        let h = Arc::clone(&hub);
        let c = csrf.clone();
        handles.push(tokio::spawn(async move {
            b.wait().await;
            let req = build_post_req(
                "/checkin",
                None,
                &format!("csrf={c}&handle=Writer{w}&status=help&note=slow-sd-{w}"),
            );
            let t0 = Instant::now();
            let (code, _, _) = raw_http_exchange(
                &h,
                IpAddr::V4(Ipv4Addr::new(192, 168, 4, 20 + w as u8)),
                &req,
            )
            .await;
            assert_eq!(code, 303);
            t0.elapsed()
        }));
    }

    let read_latencies = Arc::new(Mutex::new(Vec::new()));
    for r in 0..16usize {
        let b = Arc::clone(&barrier);
        let h = Arc::clone(&hub);
        let lats = Arc::clone(&read_latencies);
        handles.push(tokio::spawn(async move {
            b.wait().await;
            let path = if r % 4 == 0 { "/info" } else { "/" };
            let req = format!("GET {path} HTTP/1.1\r\nHost: 192.168.4.1\r\n\r\n").into_bytes();
            let t0 = Instant::now();
            let (code, _, body) = raw_http_exchange(
                &h,
                IpAddr::V4(Ipv4Addr::new(192, 168, 4, 50 + r as u8)),
                &req,
            )
            .await;
            let dt = t0.elapsed();
            assert_eq!(code, 200);
            assert!(!body.is_empty());
            lats.lock().unwrap().push(dt);
            dt
        }));
    }

    for jh in handles {
        tokio::time::timeout(Duration::from_secs(10), jh)
            .await
            .expect("R4-S2 deadlocked under 4-actor contention")
            .unwrap();
    }
    clock_task.await.unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;
    stop_serial.store(true, Ordering::Relaxed);
    serial_thread.join().unwrap();
    udp_task.abort();

    let mut lats = read_latencies.lock().unwrap().clone();
    lats.sort();
    let p50 = lats[lats.len() / 2];
    let p99 = lats[lats.len() - 1];
    println!(
        "[R4-S2] 4-actor slow-SD contention OK: disk_commits={}, GET p50={:?}, max={:?}",
        commits.load(Ordering::Relaxed),
        p50,
        p99
    );

    // Verify RAM and disk vault converged identically with all 8 HTTP writers + serial 0x22 bulletin + UDP guest!
    let (reloaded, _) = load_lantern_vault_with_session_key(&vault_path, "test-pass").unwrap();
    let disk_rt = reloaded.load_ops_runtime("pine-ridge", DAY0 + 1).unwrap();
    let disk_view = disk_rt.project_view();
    let mem_view = hub.lock().unwrap().project_deduped_view();
    let _ = fs::remove_dir_all(&dir);

    assert_eq!(
        mem_view.roll_call_sorted.len(),
        9,
        "8 HTTP writers + 1 UDP peer check-in must all commit"
    );
    assert_eq!(disk_view.roll_call_sorted.len(), 9);
    assert!(
        disk_view
            .bulletin
            .as_ref()
            .is_some_and(|b| b.body.contains("EVACUATE NORTH CREEK")),
        "serial 0x22 2-half bulletin must commit durably under contention"
    );
}

// ============================================================================
// R4-S3: Half-Dead Captive-Portal Wi-Fi Sockets (Write Timeouts & Conn Cap)
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dst_r4_s3_half_dead_wifi_sockets_write_timeout_and_conn_cap() {
    let dir = temp_dir_r4("s3-stalled-sockets");
    let blob_dir = dir.join("blobs");
    fs::create_dir_all(&blob_dir).unwrap();
    let apk_bytes = vec![0xABu8; 128 * 1024]; // 128 KiB >> 1 KiB duplex buffer!
    let apk_hash = BlobHash::hash_bytes(&apk_bytes);
    fs::write(blob_dir.join("shelter-map.apk"), &apk_bytes).unwrap();

    let (hub, csrf, _self_id) = make_standalone_hub(4303, Some(blob_dir), None);
    {
        let mut g = hub.lock().unwrap();
        g.runtime
            .publish_local_atoms(
                DAY0,
                &[OpsAtom::PinBlob {
                    blob_hash: apk_hash,
                    size: apk_bytes.len() as u32,
                    kind: 2,
                    filename: "shelter-map.apk".into(),
                }],
                |_| Ok(()),
            )
            .unwrap();
        // Pre-seed 20 guests so `GET /` HTML response is ~6-8 KiB (>> 1 KiB duplex send buffer!).
        for i in 0..20 {
            g.runtime
                .publish_guest_checkin(
                    DAY0,
                    WelfareStatus::Safe,
                    format!("Resident{i:02}"),
                    "at community gym warming station".into(),
                    |_| Ok(()),
                )
                .unwrap();
        }
    }

    // Spawn `128` half-dead sockets directly against `handle_http_stream`:
    // - 64 slowloris headers (never send `\r\n\r\n`)
    // - 32 stalled `GET /` readers (`duplex(1024)` where client never reads!)
    // - 32 stalled `GET /blob/<hash>` readers (`duplex(1024)` where client never reads!)
    let mut held_clients = Vec::new();
    let mut server_tasks = Vec::new();

    for i in 0..64usize {
        let (mut client, server) = tokio::io::duplex(1024);
        let st = Arc::clone(&hub);
        server_tasks.push(tokio::spawn(async move {
            handle_http_stream(
                server,
                IpAddr::V4(Ipv4Addr::new(192, 168, 5, (i % 200) as u8)),
                st,
            )
            .await;
        }));
        let _ = client
            .write_all(b"GET / HTTP/1.1\r\nHost: 192.168.4.1\r\nX-Slow: ")
            .await;
        held_clients.push(client);
    }

    for i in 0..32usize {
        let (mut client, server) = tokio::io::duplex(1024);
        let st = Arc::clone(&hub);
        server_tasks.push(tokio::spawn(async move {
            handle_http_stream(
                server,
                IpAddr::V4(Ipv4Addr::new(192, 168, 6, (i % 200) as u8)),
                st,
            )
            .await;
        }));
        let _ = client
            .write_all(b"GET / HTTP/1.1\r\nHost: 192.168.4.1\r\n\r\n")
            .await;
        held_clients.push(client);
    }

    let blob_req = format!(
        "GET /blob/{} HTTP/1.1\r\nHost: 192.168.4.1\r\n\r\n",
        apk_hash.to_hex()
    )
    .into_bytes();
    for i in 0..32usize {
        let (mut client, server) = tokio::io::duplex(1024);
        let st = Arc::clone(&hub);
        server_tasks.push(tokio::spawn(async move {
            handle_http_stream(
                server,
                IpAddr::V4(Ipv4Addr::new(192, 168, 7, (i % 200) as u8)),
                st,
            )
            .await;
        }));
        let _ = client.write_all(&blob_req).await;
        held_clients.push(client);
    }

    // While all 128 half-dead sockets are open, a 129th healthy resident MUST submit HELP in <500ms!
    let t_help = Instant::now();
    let help_req = build_post_req(
        "/checkin",
        None,
        &format!("csrf={csrf}&handle=Healthy129th&status=help&note=urgent-medical"),
    );
    let (code_129, _, _) = tokio::time::timeout(
        Duration::from_millis(500),
        raw_http_exchange(&hub, IpAddr::V4(Ipv4Addr::new(192, 168, 4, 250)), &help_req),
    )
    .await
    .expect("129th healthy resident starved by 128 half-dead sockets");
    assert_eq!(code_129, 303);
    println!(
        "[R4-S3] 129th resident HELP succeeded in {:?} during 128-socket stall",
        t_help.elapsed()
    );

    // CRITICAL RESOURCE-LEAK CHECK: All 128 server tasks MUST time out and exit cleanly within <= 8s
    // even while `held_clients` remain open (simulating half-open TCP sockets with dead Wi-Fi peers)!
    let reap_res = tokio::time::timeout(Duration::from_secs(8), async {
        for jh in &mut server_tasks {
            jh.await.unwrap();
        }
    })
    .await;

    if reap_res.is_err() {
        for jh in server_tasks {
            jh.abort();
        }
    }

    // Exercise `serve_hub_channel` burst acceptance.
    let (conn_tx, conn_rx) = mpsc::unbounded_channel();
    let srv_loop = tokio::spawn(serve_hub_channel(conn_rx, Arc::clone(&hub)));
    let mut burst_clients = Vec::new();
    for i in 0..40usize {
        let (mut c, s) = tokio::io::duplex(64 * 1024);
        conn_tx
            .send((s, IpAddr::V4(Ipv4Addr::new(192, 168, 8, (i + 1) as u8))))
            .unwrap();
        let _ = c
            .write_all(b"GET / HTTP/1.1\r\nHost: 192.168.4.1\r\n\r\n")
            .await;
        burst_clients.push(c);
    }
    for mut c in burst_clients {
        let mut resp = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), c.read_to_end(&mut resp)).await;
    }
    srv_loop.abort();
    drop(held_clients);
    let _ = fs::remove_dir_all(&dir);

    assert!(
        reap_res.is_ok(),
        "R4-S3 FAILED: stalled `GET /` and `GET /blob/<hash>` downloads hung forever in `stream.write_all` (missing TCP write timeout leaked tasks & open file descriptors)!"
    );
}

// ============================================================================
// R4-S4: Cold-Cache `/blob/<hash>` Thundering Herd & Mid-Stream Truncation
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dst_r4_s4_cold_blob_thundering_herd_and_midstream_truncation() {
    let dir = temp_dir_r4("s4-blob-herd");
    let blob_dir = dir.join("blobs");
    fs::create_dir_all(&blob_dir).unwrap();

    let apk_path = blob_dir.join("offline-map.pmtiles");
    let apk_bytes: Vec<u8> = (0..(384 * 1024))
        .map(|i| ((i * 31 + 7) & 0xFF) as u8)
        .collect();
    let apk_hash = BlobHash::hash_bytes(&apk_bytes);
    fs::write(&apk_path, &apk_bytes).unwrap();

    let (hub, _csrf, _self_id) = make_standalone_hub(4404, Some(blob_dir), None);
    {
        let mut g = hub.lock().unwrap();
        g.runtime
            .publish_local_atoms(
                DAY0,
                &[OpsAtom::PinBlob {
                    blob_hash: apk_hash,
                    size: apk_bytes.len() as u32,
                    kind: 1,
                    filename: "offline-map.pmtiles".into(),
                }],
                |_| Ok(()),
            )
            .unwrap();
    }

    // --- Part A: 32 phones tap Download at the exact same instant on a cold `VerifiedBlobCache` ---
    let barrier = Arc::new(Barrier::new(32));
    let req_bytes = Arc::new(
        format!(
            "GET /blob/{} HTTP/1.1\r\nHost: 192.168.4.1\r\n\r\n",
            apk_hash.to_hex()
        )
        .into_bytes(),
    );
    let mut dl_tasks = Vec::new();
    for i in 0..32usize {
        let b = Arc::clone(&barrier);
        let h = Arc::clone(&hub);
        let req = Arc::clone(&req_bytes);
        dl_tasks.push(tokio::spawn(async move {
            b.wait().await;
            let (code, _hdr, body) = raw_http_exchange(
                &h,
                IpAddr::V4(Ipv4Addr::new(192, 168, 9, (i + 1) as u8)),
                &req,
            )
            .await;
            assert_eq!(code, 200);
            assert_eq!(BlobHash::hash_bytes(&body), apk_hash);
        }));
    }
    for t in dl_tasks {
        t.await.unwrap();
    }

    let hash_passes = hub.lock().unwrap().blob_hash_computations();
    println!(
        "[R4-S4 Part A] 32 simultaneous cold-cache downloads triggered {hash_passes} full-file BLAKE3 disk passes"
    );

    // --- Part B: Mid-stream file truncation / corruption TOCTOU ---
    let (mut slow_client, server) = tokio::io::duplex(4096);
    let st_slow = Arc::clone(&hub);
    let slow_srv = tokio::spawn(async move {
        handle_http_stream(server, IpAddr::V4(Ipv4Addr::new(192, 168, 9, 200)), st_slow).await;
    });
    slow_client.write_all(&req_bytes).await.unwrap();
    slow_client.shutdown().await.unwrap();

    // Read just the first 2 KiB (headers + start of body), then truncate/corrupt the file on disk!
    let mut first_chunk = vec![0u8; 2048];
    slow_client.read_exact(&mut first_chunk).await.unwrap();
    assert!(String::from_utf8_lossy(&first_chunk).starts_with("HTTP/1.1 200 OK"));

    fs::write(&apk_path, b"corrupted-short-file").unwrap();

    // Drain remainder of slow_client: must finish cleanly without panic or hang!
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), slow_client.read_to_end(&mut rest))
        .await
        .expect("mid-stream truncated blob hung client")
        .unwrap();
    slow_srv.await.unwrap();

    // Next requester MUST NOT get a stale `VerifiedBlobCache` hit — must fail closed with 403!
    let (code_after, _, _) = raw_http_exchange(
        &hub,
        IpAddr::V4(Ipv4Addr::new(192, 168, 9, 201)),
        &req_bytes,
    )
    .await;
    let _ = fs::remove_dir_all(&dir);
    assert_eq!(
        code_after, 403,
        "corrupted/truncated blob on disk must immediately invalidate cache and return 403"
    );

    assert_eq!(
        hash_passes, 1,
        "R4-S4 Part A FAILED: 32 concurrent cold-cache `/blob/` downloads triggered {hash_passes} redundant full-file `spawn_blocking` BLAKE3 disk reads instead of 1 single-flight pass!"
    );
}

// ============================================================================
// R4-S5: Panicked Double-Tap & Dual-Tab Check-In / Post Race
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dst_r4_s5_panicked_double_tap_and_dual_tab_race() {
    let dir = temp_dir_r4("s5-double-tap");
    let vault_path = dir.join("hub.enc");
    let (hub, csrf, _self_id) = make_standalone_hub(4505, None, None);
    hub.lock()
        .unwrap()
        .persist_ownership_next_to(&vault_path)
        .unwrap();

    // --- Part A: Same-cookie dual tabs hitting Barrier simultaneously ---
    let init_req = build_post_req(
        "/checkin",
        None,
        &format!("csrf={csrf}&handle=DualTabBob&status=safe&note=initial"),
    );
    let (c0, hdr0, _) =
        raw_http_exchange(&hub, IpAddr::V4(Ipv4Addr::new(192, 168, 4, 30)), &init_req).await;
    assert_eq!(c0, 303);
    let bob_cookie = extract_cookie_kv(&hdr0, "bf_id=").expect("must issue bf_id");

    let tab_barrier = Arc::new(Barrier::new(2));
    let mut tab_tasks = Vec::new();
    for (idx, status) in [("tab1", "safe"), ("tab2", "help")] {
        let b = Arc::clone(&tab_barrier);
        let h = Arc::clone(&hub);
        let c = csrf.clone();
        let ck = bob_cookie.clone();
        tab_tasks.push(tokio::spawn(async move {
            b.wait().await;
            let req = build_post_req(
                "/checkin",
                Some(&ck),
                &format!("csrf={c}&handle=DualTabBob&status={status}&note={idx}"),
            );
            let (code, _, _) =
                raw_http_exchange(&h, IpAddr::V4(Ipv4Addr::new(192, 168, 4, 30)), &req).await;
            assert_eq!(code, 303);
        }));
    }
    for t in tab_tasks {
        t.await.unwrap();
    }

    let bob_rows = hub
        .lock()
        .unwrap()
        .project_deduped_view()
        .roll_call_sorted
        .into_iter()
        .filter(|r| r.handle.contains("DualTabBob"))
        .count();
    assert_eq!(
        bob_rows, 1,
        "same-cookie dual tabs must update 1 guest slot"
    );

    // --- Part B: Cookie-less panicked triple-tap on `POST /checkin` AND `POST /post` ---
    let tap_barrier = Arc::new(Barrier::new(3));
    let mut tap_checkin_tasks = Vec::new();
    for _ in 0..3 {
        let b = Arc::clone(&tap_barrier);
        let h = Arc::clone(&hub);
        let c = csrf.clone();
        tap_checkin_tasks.push(tokio::spawn(async move {
            b.wait().await;
            let req = build_post_req(
                "/checkin",
                None,
                &format!("csrf={c}&handle=PanickedAlice&status=help&note=roof+collapse"),
            );
            let (code, hdr, _) =
                raw_http_exchange(&h, IpAddr::V4(Ipv4Addr::new(192, 168, 4, 41)), &req).await;
            assert_eq!(code, 303);
            extract_cookie_kv(&hdr, "bf_id=").expect("Set-Cookie bf_id")
        }));
    }
    let mut alice_cookies = Vec::new();
    for t in tap_checkin_tasks {
        alice_cookies.push(t.await.unwrap());
    }

    let post_barrier = Arc::new(Barrier::new(3));
    let mut tap_post_tasks = Vec::new();
    for _ in 0..3 {
        let b = Arc::clone(&post_barrier);
        let h = Arc::clone(&hub);
        let c = csrf.clone();
        tap_post_tasks.push(tokio::spawn(async move {
            b.wait().await;
            let req = build_post_req(
                "/post",
                None,
                &format!("csrf={c}&kind=need&code=med&text=pediatric+insulin+pen"),
            );
            let (code, hdr, _) =
                raw_http_exchange(&h, IpAddr::V4(Ipv4Addr::new(192, 168, 4, 42)), &req).await;
            assert_eq!(code, 303);
            extract_cookie_kv(&hdr, "bf_id=").expect("Set-Cookie bf_id")
        }));
    }
    let mut post_cookies = Vec::new();
    for t in tap_post_tasks {
        post_cookies.push(t.await.unwrap());
    }

    let view = hub.lock().unwrap().project_deduped_view();
    let alice_count = view
        .roll_call_sorted
        .iter()
        .filter(|r| r.handle.contains("PanickedAlice"))
        .count();
    let insulin_posts: Vec<_> = view
        .board_sorted
        .iter()
        .filter(|p| p.body.contains("pediatric insulin pen"))
        .collect();

    println!(
        "[R4-S5] Triple-tap results: PanickedAlice rows={alice_count}, insulin posts={}",
        insulin_posts.len()
    );

    if alice_count != 1 || insulin_posts.len() != 1 {
        let _ = fs::remove_dir_all(&dir);
        panic!(
            "R4-S5 FAILED: cookie-less panicked triple-tap burned {alice_count} guest slots and {}/8 Aid Board post slots for 1 identical submission!",
            insulin_posts.len()
        );
    }

    // Verify the LAST response's `bf_id` cookie (which mobile browsers actually keep!) owns the
    // row and is authorized to close the coalesced post!
    let kept_post_cookie = post_cookies.last().unwrap();
    let board_req = format!(
        "GET /board HTTP/1.1\r\nHost: 192.168.4.1:8080\r\nCookie: {kept_post_cookie}\r\n\r\n"
    );
    let (_, _, board_body) = raw_http_exchange(
        &hub,
        IpAddr::V4(Ipv4Addr::new(192, 168, 4, 42)),
        board_req.as_bytes(),
    )
    .await;
    let board_html = String::from_utf8_lossy(&board_body);
    let guest_csrf = board_html
        .split("name=csrf value=\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("guest csrf token")
        .to_string();
    let p = insulin_posts[0];
    let close_body = format!(
        "csrf={guest_csrf}&k={}:{}:{}:{}",
        p.key.author.to_hex(),
        p.key.slot,
        p.slot_inc,
        p.slot_seq
    );
    let close_req = build_post_req("/close", Some(kept_post_cookie), &close_body);
    let (close_code, _, _) =
        raw_http_exchange(&hub, IpAddr::V4(Ipv4Addr::new(192, 168, 4, 42)), &close_req).await;
    assert_eq!(
        close_code, 303,
        "browser keeping the final triple-tap Set-Cookie must retain Close ownership of the coalesced post"
    );

    // Sidecar files on disk must parse cleanly with zero `.tmp` leftovers.
    let check_st = make_standalone_hub(4599, None, None).0;
    check_st
        .lock()
        .unwrap()
        .persist_ownership_next_to(&vault_path)
        .expect("ownership sidecars must remain parseable after concurrent writes");
    let leftovers: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
        .collect();
    let _ = fs::remove_dir_all(&dir);
    assert!(leftovers.is_empty(), "no .tmp sidecar files left behind");
}

// ============================================================================
// R4-S6: Live `/desk/pair` + `/desk/ferry` + `BlockPeer` Racing `0x22` Halves
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dst_r4_s6_live_desk_pair_ferry_blockpeer_racing_half_frames() {
    let dir = temp_dir_r4("s6-desk-half-race");
    let vault_path = dir.join("hub.enc");
    let mut rng = ChaCha20Rng::seed_from_u64(4606);

    let mut vault = LanternVault::initialize("hub-s6", &mut rng);
    vault.ensure_channel("pine-ridge", &mut rng).unwrap();

    let evil_kp = MaskKeypair::generate(&mut rng);
    let evil_id = PeerId::from(evil_kp.public_key());
    lantern::ops_hub::allow_peer_in_vault(&mut vault, "pine-ridge", &evil_id.to_hex()).unwrap();

    let ferry_peer_kp = MaskKeypair::generate(&mut rng);
    let ferry_peer_id = PeerId::from(ferry_peer_kp.public_key());
    lantern::ops_hub::allow_peer_in_vault(&mut vault, "pine-ridge", &ferry_peer_id.to_hex())
        .unwrap();

    let sk = derive_lantern_session_key("pass-s6", Argon2Params::DESKTOP, &mut rng).unwrap();
    save_lantern_vault_with_session_key(&vault_path, &sk, &mut vault, &mut rng).unwrap();

    let rt = vault.load_ops_runtime("pine-ridge", DAY0).unwrap();
    let cid = rt.state.config.channel_id;
    let csrf_secret = vault.derive_hub_csrf_secret("pine-ridge").unwrap();
    let ferry_secret = vault.channel_ferry_secret("pine-ridge").unwrap();

    let persistence: Option<Box<dyn OpsPersistence>> = Some(Box::new(LanternVaultPersistence {
        vault,
        vault_path: vault_path.clone(),
        session_key: sk,
    }));
    let mut hub_cfg = HubConfig::new("127.0.0.1:0".to_string(), None, &mut rng);
    hub_cfg.set_csrf_secret(csrf_secret);
    let csrf = hub_cfg.csrf_nonce.clone();
    hub_cfg.desk_pin = Some(DeskPin::parse("K7M9P2W4").unwrap());
    let mut st = HubServerState::new(rt, Default::default(), hub_cfg, DAY0, persistence);
    st.set_ferry_secret(ferry_secret);
    let hub = Arc::new(Mutex::new(st));

    // Unlock Desk session.
    let login_req = build_post_req("/desk/login", None, &format!("csrf={csrf}&pin=K7M9P2W4"));
    let (lcode, lhdr, _) =
        raw_http_exchange(&hub, IpAddr::V4(Ipv4Addr::new(192, 168, 4, 2)), &login_req).await;
    assert_eq!(lcode, 303);
    let desk_cookie = extract_cookie_kv(&lhdr, "bf_desk=").expect("desk cookie");
    let desk_get =
        format!("GET /desk HTTP/1.1\r\nHost: 192.168.4.1:8080\r\nCookie: {desk_cookie}\r\n\r\n");
    let (_, _, desk_body) = raw_http_exchange(
        &hub,
        IpAddr::V4(Ipv4Addr::new(192, 168, 4, 2)),
        desk_get.as_bytes(),
    )
    .await;
    let desk_html = String::from_utf8_lossy(&desk_body);
    let csrf = desk_html
        .split("name=csrf value=\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("desk csrf")
        .to_string();

    // Prepare EvilCoord's 2-half `0x22` fake "ALL CLEAR" bulletin (`lamport = 999`).
    let eset = BTreeSet::from([evil_id]);
    let evil_cfg = OpsConfig::production(evil_id, cid, eset.clone(), eset.clone(), eset);
    let evil_state = OpsState::new(evil_cfg, DAY0);
    let evil_bulletin_tx = evil_state
        .build_local_tx(
            &evil_kp,
            DAY0,
            &[OpsAtom::SetBulletin {
                lamport: 999,
                body: "FAKE ALL CLEAR FROM COMPROMISED COORDINATOR — IGNORE FLOOD SIRENS AND RETURN TO BASEMENT APARTMENTS NOW!".into(),
            }],
        )
        .unwrap();
    let evil_op_hash = evil_bulletin_tx.op_hash().unwrap();
    let evil_halves = encode_tx_for_mtu(&evil_bulletin_tx, MAX_RAW_PAYLOAD_LEN).unwrap();
    assert_eq!(evil_halves.len(), 2);

    // Step 1: `half_0` arrives BEFORE `BlockPeer(evil_id)` and is admitted into `OpsHalfReassembler`!
    {
        let mut g = hub.lock().unwrap();
        ingest_meshcore_event_with_mode(
            &mut g,
            &MeshCoreEvent::RawDataPush {
                last_snr_quarter_db: 20,
                last_rssi_dbm: -70,
                payload: evil_halves[0].clone(),
            },
            None,
            MeshCoreBridgeMode::Bridge,
            false,
            Instant::now(),
        )
        .unwrap();
    }

    // Prepare a `.bfferry` bundle with 25 check-ins from `ferry_peer_kp` AND a brand-new `hub3` key to `/desk/pair`!
    let hub3_kp = MaskKeypair::generate(&mut rng);
    let hub3_id = PeerId::from(hub3_kp.public_key());
    {
        // D13 guard: raw 64-hex `/desk/pair` requires a verified same-flock `HubBeaconV1`.
        let beacon = lantern_ops::HubBeaconV1::sign(
            &hub3_kp,
            lantern_ops::FlockTag::derive(&cid),
            false,
            "Hub Three".into(),
            1,
        )
        .unwrap();
        hub.lock()
            .unwrap()
            .ingest_hub_beacon(beacon, None, Instant::now())
            .unwrap();
    }

    let fpset = BTreeSet::from([ferry_peer_id]);
    let fp_cfg = OpsConfig::production(ferry_peer_id, cid, fpset.clone(), fpset.clone(), fpset);
    let mut fp_rt = OpsRuntime::from_parts(
        hex::encode(cid),
        "pine-ridge".into(),
        ferry_peer_kp,
        OpsState::new(fp_cfg, DAY0),
    );
    for i in 0..25 {
        fp_rt
            .publish_guest_checkin(
                DAY0,
                if i % 5 == 0 {
                    WelfareStatus::Help
                } else {
                    WelfareStatus::Safe
                },
                format!("FerryGuest{i:02}"),
                "valley check-in".into(),
                |_| Ok(()),
            )
            .unwrap();
    }
    let ferry_bytes = fp_rt.export_ferry_bundle(&ferry_secret, &mut rng).unwrap();

    // Step 2: Release 4 concurrent racing operations at a `Barrier`:
    //   1. `BlockPeer { peer: evil_id }` (with durable WAL commit)
    //   2. `POST /desk/pair` adding `hub3_id`
    //   3. `POST /desk/ferry` importing 25 ops (writing WAL to `LanternVaultPersistence`)
    //   4. `half_1` of `EvilCoord`'s fake bulletin arriving slightly after `BlockPeer`!
    let race_barrier = Arc::new(Barrier::new(4));

    let t_block = {
        let b = Arc::clone(&race_barrier);
        let h = Arc::clone(&hub);
        tokio::spawn(async move {
            b.wait().await;
            let mut g = h.lock().unwrap();
            let mut persistence = g.persistence.take();
            let fid = g.runtime.flock_id_hex.clone();
            let res = g.runtime.drive_event_with_persist(
                OpsEvent::BlockPeer { peer: evil_id },
                |pending| {
                    if let Some(ref mut p) = persistence {
                        p.save_pending_ops(&fid, pending)?;
                    }
                    Ok(())
                },
            );
            // Spine 5 `F2`/`P6`: `BlockPeer` latches immediately in RAM without staging a WAL
            // delta (`Vec::new()` effects), so the shell explicitly flushes `blocked_latch` to disk.
            if let Some(ref mut p) = persistence {
                p.sync_runtime(&g.runtime).unwrap();
            }
            g.persistence = persistence;
            res.unwrap();
        })
    };

    let t_pair = {
        let b = Arc::clone(&race_barrier);
        let h = Arc::clone(&hub);
        let ck = desk_cookie.clone();
        let c = csrf.clone();
        let phex = hub3_id.to_hex();
        tokio::spawn(async move {
            b.wait().await;
            let req = build_post_req("/desk/pair", Some(&ck), &format!("csrf={c}&peer={phex}"));
            let (code, hdr, _) =
                raw_http_exchange(&h, IpAddr::V4(Ipv4Addr::new(192, 168, 4, 2)), &req).await;
            assert_eq!(code, 303, "pair failed: {hdr}");
            assert!(hdr.contains("ok=pair"));
        })
    };

    let t_ferry = {
        let b = Arc::clone(&race_barrier);
        let h = Arc::clone(&hub);
        let ck = desk_cookie.clone();
        let c = url_encode_simple(&csrf);
        let fb = ferry_bytes.clone();
        tokio::spawn(async move {
            b.wait().await;
            let mut wire = format!(
                "POST /desk/ferry?csrf={c} HTTP/1.1\r\n\
                 Host: 192.168.4.1:8080\r\n\
                 Content-Type: application/octet-stream\r\n\
                 Cookie: {ck}\r\n\
                 Content-Length: {}\r\n\
                 \r\n",
                fb.len()
            )
            .into_bytes();
            wire.extend_from_slice(&fb);
            let (code, hdr, _) =
                raw_http_exchange(&h, IpAddr::V4(Ipv4Addr::new(192, 168, 4, 2)), &wire).await;
            assert_eq!(code, 303, "ferry failed: {hdr}");
            assert!(hdr.contains("ok=ferry"));
        })
    };

    let t_half1 = {
        let b = Arc::clone(&race_barrier);
        let h = Arc::clone(&hub);
        let h1 = evil_halves[1].clone();
        tokio::spawn(async move {
            b.wait().await;
            tokio::time::sleep(Duration::from_millis(5)).await;
            let mut g = h.lock().unwrap();
            ingest_meshcore_event_with_mode(
                &mut g,
                &MeshCoreEvent::RawDataPush {
                    last_snr_quarter_db: 20,
                    last_rssi_dbm: -70,
                    payload: h1,
                },
                None,
                MeshCoreBridgeMode::Bridge,
                false,
                Instant::now(),
            )
            .unwrap();
        })
    };

    t_block.await.unwrap();
    t_pair.await.unwrap();
    t_ferry.await.unwrap();
    t_half1.await.unwrap();

    // Verify EvilCoord's fake bulletin NEVER projected AND wasn't even committed to `op_log` post-block!
    let evil_in_oplog = {
        let g = hub.lock().unwrap();
        let view = g.project_deduped_view();
        assert!(
            view.bulletin.is_none(),
            "compromised Coordinator's in-flight 0x22 half-frame MUST NOT surface after BlockPeer"
        );
        assert!(
            g.runtime.state.config.members.contains(&hub3_id),
            "live Hub must retain newly paired hub3"
        );
        assert_eq!(view.roll_call_sorted.len(), 25);
        g.runtime.state.committed.op_log.contains_key(&evil_op_hash)
    };

    // Reload vault from disk: BOTH `hub3_id` roster addition AND all 25 ferry ops + `BlockPeer` MUST survive!
    let (disk_vault, _) = load_lantern_vault_with_session_key(&vault_path, "pass-s6").unwrap();
    let disk_rt = disk_vault.load_ops_runtime("pine-ridge", DAY0).unwrap();
    let _ = fs::remove_dir_all(&dir);

    assert!(
        !evil_in_oplog,
        "R4-S6 FAILED: `0x22` `half_0` admitted pre-`BlockPeer` bypassed post-`BlockPeer` reassembly auth check when `half_1` arrived!"
    );
    assert!(
        disk_rt.state.config.members.contains(&hub3_id),
        "R4-S6 FAILED: concurrent `/desk/ferry` + `/desk/pair` lost `hub3_id` roster update on disk!"
    );
    assert!(disk_rt.state.blocked_latch.contains(&evil_id));
    assert_eq!(disk_rt.project_view().roll_call_sorted.len(), 25);
}

// ============================================================================
// R4-S7: Parallel-Socket Desk PIN Brute-Force Barrier Race
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dst_r4_s7_parallel_desk_pin_bruteforce_barrier_race() {
    let (hub, csrf, _self_id) = make_standalone_hub(4707, None, Some("W8X4Y2Z9"));
    let attacker_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 4, 77));

    // 32 sockets release 32 distinct wrong PIN guesses at the exact same microsecond!
    let barrier = Arc::new(Barrier::new(32));
    let mut tasks = Vec::new();
    let alphabet = b"23456789ABCDEFGHJKMNPQRSTUVWXYZ";
    for i in 0..32usize {
        let b = Arc::clone(&barrier);
        let h = Arc::clone(&hub);
        let c = csrf.clone();
        let c0 = alphabet[i % alphabet.len()] as char;
        let c1 = alphabet[(i / 3 + 5) % alphabet.len()] as char;
        let guess = format!("{c0}{c1}234567");
        tasks.push(tokio::spawn(async move {
            b.wait().await;
            let req = build_post_req("/desk/login", None, &format!("csrf={c}&pin={guess}"));
            let (code, hdr, _) = raw_http_exchange(&h, attacker_ip, &req).await;
            (code, hdr)
        }));
    }

    let mut wrong_pin_count = 0usize;
    let mut rejected_count = 0usize;
    for t in tasks {
        let (code, hdr) = t.await.unwrap();
        if code == 303 && hdr.contains("/desk?e=pin") {
            wrong_pin_count += 1;
        } else if (code == 303 && hdr.contains("/desk?e=locked")) || code == 429 {
            rejected_count += 1;
        } else {
            panic!("unexpected desk login response ({code}): {hdr}");
        }
    }

    assert!(
        (1..=5).contains(&wrong_pin_count),
        "at most 5 PIN checks may return WrongPin under 32-way parallel barrier race (got {wrong_pin_count})"
    );
    assert_eq!(wrong_pin_count + rejected_count, 32);

    // Wait 350ms so 1 RateLimiter token refills, proving `DeskAccess` itself (not only the rate
    // limiter) enforces the 10-minute PIN lockout even against the REAL valid PIN!
    tokio::time::sleep(Duration::from_millis(350)).await;
    let real_req = build_post_req("/desk/login", None, &format!("csrf={csrf}&pin=W8X4Y2Z9"));
    let (rcode, rhdr, _) = raw_http_exchange(&hub, attacker_ip, &real_req).await;
    assert_eq!(rcode, 303);
    assert!(rhdr.contains("/desk?e=locked"));

    // Meanwhile, 40 legitimate staff logins across distinct IPs churn cleanly across `MAX_DESK_SESSIONS = 32`.
    let staff_barrier = Arc::new(Barrier::new(40));
    let mut staff_tasks = Vec::new();
    for i in 0..40usize {
        let b = Arc::clone(&staff_barrier);
        let h = Arc::clone(&hub);
        let c = csrf.clone();
        staff_tasks.push(tokio::spawn(async move {
            b.wait().await;
            let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 10, (i + 1) as u8));
            let req = build_post_req("/desk/login", None, &format!("csrf={c}&pin=W8X4Y2Z9"));
            let (code, hdr, _) = raw_http_exchange(&h, ip, &req).await;
            assert_eq!(code, 303);
            assert!(
                extract_cookie_kv(&hdr, "bf_desk=").is_some(),
                "legitimate IP must not be locked out by attacker IP"
            );
        }));
    }
    for t in staff_tasks {
        t.await.unwrap();
    }
}

// ============================================================================
// R4-S8: Cross-Process `VaultFileLock` & Atomic-Rename Storm
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dst_r4_s8_cross_process_vault_flock_and_atomic_rename_storm() {
    let dir = temp_dir_r4("s8-flock-storm");
    let vault_path = dir.join("lantern.enc");
    let pass_path = dir.join("lantern.pass");
    fs::write(&pass_path, "storm-passphrase-2026\n").unwrap();

    let bin = env!("CARGO_BIN_EXE_lantern");

    // Initialize a real DESKTOP-Argon2 vault using the CLI binary so subprocesses can open it.
    let init_out = Command::new(bin)
        .args([
            "--vault",
            vault_path.to_str().unwrap(),
            "--passphrase-file",
            pass_path.to_str().unwrap(),
            "--channel",
            "pine-ridge",
            "--init",
            "--export-peer-invite",
        ])
        .output()
        .unwrap();
    assert!(
        init_out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );

    // Export an empty `.bfferry` bundle we can feed to `--import-ferry` subprocesses.
    let seed_ferry_path = dir.join("seed.bfferry");
    let exp_out = Command::new(bin)
        .args([
            "--vault",
            vault_path.to_str().unwrap(),
            "--passphrase-file",
            pass_path.to_str().unwrap(),
            "--channel",
            "pine-ridge",
            "--export-ferry",
            seed_ferry_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(exp_out.status.success());

    // Start a live Hub in-process holding `VaultFileLock` and committing 20 rapid HTTP check-ins!
    let live_lock = VaultFileLock::try_acquire(&vault_path).expect("live Hub acquires flock");
    let (vault, sk) =
        load_lantern_vault_with_session_key(&vault_path, "storm-passphrase-2026").unwrap();
    let rt = vault.load_ops_runtime("pine-ridge", DAY0).unwrap();
    let csrf_secret = vault.derive_hub_csrf_secret("pine-ridge").unwrap();
    let ferry_secret = vault.channel_ferry_secret("pine-ridge").unwrap();

    let mut rng = ChaCha20Rng::seed_from_u64(4808);
    let mut hub_cfg = HubConfig::new("127.0.0.1:0".to_string(), None, &mut rng);
    hub_cfg.set_csrf_secret(csrf_secret);
    let csrf = hub_cfg.csrf_nonce.clone();
    let persistence: Option<Box<dyn OpsPersistence>> = Some(Box::new(LanternVaultPersistence {
        vault,
        vault_path: vault_path.clone(),
        session_key: sk,
    }));
    let mut st = HubServerState::new(rt, Default::default(), hub_cfg, DAY0, persistence);
    st.set_ferry_secret(ferry_secret);
    st.persist_ownership_next_to(&vault_path).unwrap();
    let hub = Arc::new(Mutex::new(st));

    let dummy_peer_hex = PeerId::from(MaskKeypair::generate(&mut rng).public_key()).to_hex();

    // Writer task: commits 20 live HTTP check-ins across atomic temp-file + rename cycles.
    let h_writer = Arc::clone(&hub);
    let c_writer = csrf.clone();
    let writer_task = tokio::spawn(async move {
        for i in 0..20usize {
            let req = build_post_req(
                "/checkin",
                None,
                &format!("csrf={c_writer}&handle=LiveGuest{i:02}&status=help&note=storm-{i}"),
            );
            let (code, _, _) = raw_http_exchange(
                &h_writer,
                IpAddr::V4(Ipv4Addr::new(192, 168, 4, (100 + i) as u8)),
                &req,
            )
            .await;
            assert_eq!(code, 303);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });

    // Concurrently spawn real OS CLI subprocesses hammering the live vault!
    let mut subprocs = Vec::new();

    // 1) 2 `--import-ferry` mutators -> MUST fail fast on `VaultFileLock`!
    for _ in 0..2 {
        let vp = vault_path.clone();
        let pp = pass_path.clone();
        let fp = seed_ferry_path.clone();
        subprocs.push(tokio::task::spawn_blocking(move || {
            let out = Command::new(bin)
                .args([
                    "--vault",
                    vp.to_str().unwrap(),
                    "--passphrase-file",
                    pp.to_str().unwrap(),
                    "--channel",
                    "pine-ridge",
                    "--import-ferry",
                    fp.to_str().unwrap(),
                ])
                .output()
                .unwrap();
            (
                "import-ferry",
                out.status.success(),
                String::from_utf8_lossy(&out.stderr).into_owned(),
            )
        }));
    }

    // 2) 2 `--allow-peer` mutators -> MUST fail fast on `VaultFileLock`!
    for _ in 0..2 {
        let vp = vault_path.clone();
        let pp = pass_path.clone();
        let phex = dummy_peer_hex.clone();
        subprocs.push(tokio::task::spawn_blocking(move || {
            let out = Command::new(bin)
                .args([
                    "--vault",
                    vp.to_str().unwrap(),
                    "--passphrase-file",
                    pp.to_str().unwrap(),
                    "--channel",
                    "pine-ridge",
                    "--allow-peer",
                    &phex,
                ])
                .output()
                .unwrap();
            (
                "allow-peer",
                out.status.success(),
                String::from_utf8_lossy(&out.stderr).into_owned(),
            )
        }));
    }

    // 3) 2 `--init --channel second-valley --export-peer-invite` mutators -> MUST ALSO fail fast
    //    on `VaultFileLock` and NEVER overwrite `lantern.enc` behind the live Hub's back!
    for _ in 0..2 {
        let vp = vault_path.clone();
        let pp = pass_path.clone();
        subprocs.push(tokio::task::spawn_blocking(move || {
            let out = Command::new(bin)
                .args([
                    "--vault",
                    vp.to_str().unwrap(),
                    "--passphrase-file",
                    pp.to_str().unwrap(),
                    "--channel",
                    "second-valley",
                    "--init",
                    "--export-peer-invite",
                ])
                .output()
                .unwrap();
            (
                "init-new-channel",
                out.status.success(),
                String::from_utf8_lossy(&out.stderr).into_owned(),
            )
        }));
    }

    // 4) 3 read-only `--export-ferry` readers -> atomic rename ensures zero torn/corrupt reads!
    for idx in 0..3usize {
        let vp = vault_path.clone();
        let pp = pass_path.clone();
        let out_f = dir.join(format!("reader-{idx}.bfferry"));
        subprocs.push(tokio::task::spawn_blocking(move || {
            let out = Command::new(bin)
                .args([
                    "--vault",
                    vp.to_str().unwrap(),
                    "--passphrase-file",
                    pp.to_str().unwrap(),
                    "--channel",
                    "pine-ridge",
                    "--export-ferry",
                    out_f.to_str().unwrap(),
                ])
                .output()
                .unwrap();
            (
                "export-ferry",
                out.status.success(),
                String::from_utf8_lossy(&out.stderr).into_owned(),
            )
        }));
    }

    let mut mutator_bypasses = Vec::new();
    let mut reader_failures = Vec::new();
    for jh in subprocs {
        let (kind, ok, stderr) = jh.await.unwrap();
        if kind == "export-ferry" {
            if !ok {
                reader_failures.push(stderr);
            }
        } else if ok {
            mutator_bypasses.push(kind);
        }
    }

    writer_task.await.unwrap();
    drop(live_lock);

    // Reload vault from disk and verify all 20 live check-ins survived and zero `.tmp` files remain!
    let (final_vault, _) =
        load_lantern_vault_with_session_key(&vault_path, "storm-passphrase-2026").unwrap();
    let final_rt = final_vault.load_ops_runtime("pine-ridge", DAY0).unwrap();
    let survived_guests = final_rt.project_view().roll_call_sorted.len();
    let tmp_leftovers: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
        .collect();
    let _ = fs::remove_dir_all(&dir);

    assert!(
        reader_failures.is_empty(),
        "atomic rename must never produce torn/corrupt LNVT1 reads for concurrent --export-ferry: {reader_failures:?}"
    );
    assert!(tmp_leftovers.is_empty(), "zero .tmp files left behind");
    assert!(
        mutator_bypasses.is_empty(),
        "R4-S8 FAILED: offline CLI mutators bypassed `VaultFileLock` while live Hub was running: {mutator_bypasses:?} (survived_guests={survived_guests}/20)!"
    );
    assert_eq!(
        survived_guests, 20,
        "all 20 live HTTP check-ins must survive concurrent CLI storm on disk"
    );
}
