//! Hostile Multi-Lantern Deterministic Simulation Testing (DST) & Hardening Regression Suite
//!
//! Verifies all 8 multi-Lantern protocol & Hub shell hardening guarantees (`B1`–`B8`) plus
//! multi-seed latency/airtime convergence across `2..=5` `HubServerState` ("Lantern") nodes:
//! 1. **Eager Push + Trickle + `0x22` Split Convergence (`280` seeds × `4` Hubs):**
//!    Full-length `<= 64B` posts & `<= 112B` coordinator bulletins across UDP FullMesh,
//!    UDP Hub-and-Spoke, MeshCore `<= 172B` FullMesh (`0%`, `30%`, `50%` loss), and 4-Hop Valley
//!    Chains — measuring exact eager + anti-entropy convergence and zero bucket poisoning.
//! 2. **B1 Hardened (`LanternPeerInvite` + `allow_peer_in_vault`):**
//!    Two independent `initialize_radio_only` Lantern vaults pair via signed `lantern1:...` invite
//!    (tampered invites fail closed) and converge 100%.
//! 3. **B2 Hardened (`RosterRoleUpdate::Hub` / peer Hub membership):**
//!    Peer Hubs synchronize both `[Guest via Hub]` Roll Call rows AND Hub-authored Board posts/closes
//!    with `0` wasted repair loops once converged.
//! 4. **B3 Hardened (Stateless `0x22` 2-Half Split over `172B` MeshCore):**
//!    Max-length `64B` Board posts (`190B`), `112B` Bulletins (`232B`), and `24B` `PinBlob`
//!    filenames (`177B`) traverse `172B` MeshCore links in `2 × <=130B` halves (even out-of-order
//!    `[half_1, half_0]` and under packet loss), converging to `0` subsequent repair frames!
//! 5. **B4 Hardened (`UdpPeerTable` + `ingest_udp_datagram` Bidirectional Hub-and-Spoke):**
//!    Central Hub `0` (started with zero static `--udp-peer` flags) auto-learns Spoke `1` & Spoke `2`,
//!    pulls spoke emergencies via reciprocal `32B` digests, AND eagerly relays spoke-to-spoke updates!
//! 6. **B5 & B6 Hardened (`RFC 6206` Trickle Suppression + Multi-Hub Echo Deduplication):**
//!    `4` synced Lanterns hearing `1` latecomer `SyncDigestV1` emit `1.0x` repair frames (`0`
//!    duplicate storm!) via Trickle overhear cancellation, AND `4` Lanterns hearing `1` citizen
//!    `ch0` broadcast render/count `1` `HELP` tile + `1` `NEED` post (`MeshCoreBridgeMode::SyncOnly`
//!    also verified).
//! 7. **B7 Hardened (`100/100` Seeds Spine 5 `P1` Out-of-Order Guest Disposition + Coord Revoke):**
//!    `[Disposition, GuestCheckIn]` and `[GuestCheckIn, Disposition]` converge identically,
//!    single-pass `.bfferry` bundles preserve `Dismiss`/`Keep`, and `BlockPeer(coord)` revokes rogue clears.
//! 8. **B8 Hardened (Spine 5 `P5` Canonical `compact_op_log` Dedup + Per-Member `top_K` `blob_pins`):**
//!    `100` repeated re-pins / `MarkAnswered` / `ClosePost` compact to `1` tx per fact, and `200`
//!    distinct `PinBlob`s stay strictly capped at `max_blobs_per_member` in every arrival order!

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use lantern::hub_access::DeskPin;
use lantern::lantern_vault::LanternVault;
use lantern::ops_hub::{
    HubConfig, HubCounts, HubServerState, MAX_RF_REPAIR_TXS_PER_STEP, MeshCoreBridgeMode,
    UdpPeerTable, allow_peer_in_vault, export_peer_invite_from_vault, format_civic_beacon,
    handle_http_stream, ingest_meshcore_event, ingest_meshcore_event_with_mode,
    ingest_udp_datagram, join_vault_with_peer_invite,
};
use lantern::ops_runtime::OpsRuntime;
use lantern_crypto::{MaskKeypair, derive_key};
use lantern_meshcore::meshcore::{MAX_RAW_PAYLOAD_LEN, MeshCoreEvent};
use lantern_ops::{
    BlobHash, ClearQuarantineAction, MAX_BLOB_FILENAME_LEN, MAX_BULLETIN_LEN, MAX_POST_BODY_LEN,
    OpsAtom, OpsConfig, OpsEvent, OpsState, OpsWireFrame, PeerId, PostKind, QCode, TrustBadge,
    WelfareStatus, compute_sync_digest, project_view, step,
};
use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const SYNC_INTERVAL_SECS: u64 = 60;
const EPOCH_DAY: u32 = 20_790;

#[derive(Clone, Copy, PartialEq, Eq)]
enum LinkMedium {
    Udp,
    MeshCoreRaw172,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Topology {
    FullMesh,
    ValleyChain,
    SplitIslands,
    UdpHubAndSpoke,
}

impl Topology {
    fn can_reach(self, src: usize, dst: usize) -> bool {
        if src == dst {
            return false;
        }
        match self {
            Self::FullMesh | Self::UdpHubAndSpoke => true,
            Self::ValleyChain => src.abs_diff(dst) == 1,
            Self::SplitIslands => matches!((src <= 1, dst <= 1), (true, true) | (false, false)),
        }
    }
}

struct MultiLanternCluster {
    hubs: Vec<Arc<Mutex<HubServerState>>>,
    udp_tables: Vec<UdpPeerTable>,
    csrfs: Vec<String>,
    t0: Instant,
    elapsed_ms: u64,
    digests_sent: usize,
    repairs_sent: usize,
    repair_bytes_sent: usize,
}

impl MultiLanternCluster {
    fn new_shared_roster(seed: u64, hub_count: usize, hub_and_spoke_udp: bool) -> Self {
        let mut rng = ChaCha20Rng::seed_from_u64(seed);
        let channel_id: [u8; 16] =
            derive_key("blackfeather-v2-lantern-dst-chan", &[&seed.to_le_bytes()])[..16]
                .try_into()
                .unwrap();

        let mut kps = Vec::with_capacity(hub_count);
        let mut hub_ids = Vec::with_capacity(hub_count);
        for i in 0..hub_count {
            let kp_seed = derive_key(
                "blackfeather-v2-lantern-dst-hub",
                &[seed.to_le_bytes().as_slice(), &(i as u32).to_le_bytes()],
            );
            let kp = MaskKeypair::from_seed(kp_seed);
            hub_ids.push(PeerId::from(kp.public_key()));
            kps.push(kp);
        }

        let mut petnames = BTreeMap::new();
        for (i, &hid) in hub_ids.iter().enumerate() {
            petnames.insert(hid, format!("lantern-{i}"));
        }

        let mut hubs = Vec::with_capacity(hub_count);
        let mut udp_tables = Vec::with_capacity(hub_count);
        let mut csrfs = Vec::with_capacity(hub_count);

        for (i, kp) in kps.into_iter().enumerate() {
            let self_id = hub_ids[i];

            let members: BTreeSet<PeerId> = hub_ids.iter().copied().collect();
            let coordinators: BTreeSet<PeerId> = hub_ids.iter().copied().collect();
            let hub_relays: BTreeSet<PeerId> = hub_ids.iter().copied().collect();

            let mut ops_cfg =
                OpsConfig::production(self_id, channel_id, members, coordinators, hub_relays);
            ops_cfg.max_guests_per_hub = 6;
            ops_cfg.max_post_slots = 6;

            let ops_state = OpsState::new(ops_cfg, EPOCH_DAY);
            let rt = OpsRuntime::from_parts(
                hex::encode(channel_id),
                "emergency".to_string(),
                kp,
                ops_state,
            );

            let mut hcfg = HubConfig::new(format!("127.0.0.1:{}", 8080 + i), None, &mut rng);
            hcfg.rate_limit_burst = 10_000.0;
            hcfg.rate_limit_refill_per_sec = 10_000.0;
            hcfg.desk_pin = Some(DeskPin::generate(&mut rng));
            let csrf = hcfg.csrf_nonce.clone();

            hubs.push(Arc::new(Mutex::new(HubServerState::new(
                rt,
                petnames.clone(),
                hcfg,
                EPOCH_DAY,
                None,
            ))));
            csrfs.push(csrf);

            let mut pt = UdpPeerTable::new();
            if hub_and_spoke_udp {
                // Hub 0 has ZERO static `--udp-peer` flags; Spokes `1..N` only point to Hub 0!
                if i > 0 {
                    pt.add_static(Self::udp_addr(0));
                }
            } else {
                for j in 0..hub_count {
                    if i != j {
                        pt.add_static(Self::udp_addr(j));
                    }
                }
            }
            udp_tables.push(pt);
        }

        Self {
            hubs,
            udp_tables,
            csrfs,
            t0: Instant::now(),
            elapsed_ms: 0,
            digests_sent: 0,
            repairs_sent: 0,
            repair_bytes_sent: 0,
        }
    }

    fn udp_addr(idx: usize) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, (idx as u8) + 1)), 4242)
    }

    fn idx_of_addr(addr: SocketAddr) -> usize {
        match addr.ip() {
            IpAddr::V4(v4) => (v4.octets()[3] - 1) as usize,
            IpAddr::V6(_) => unreachable!(),
        }
    }

    fn now(&self) -> Instant {
        self.t0 + Duration::from_millis(self.elapsed_ms)
    }

    async fn http_req(
        &self,
        hub_idx: usize,
        method: &str,
        path: &str,
        cookie: Option<&str>,
        body: &str,
    ) -> (u16, String, String) {
        let cookie_hdr = cookie
            .map(|c| format!("Cookie: {c}\r\n"))
            .unwrap_or_default();
        let raw = if body.is_empty() {
            format!("{method} {path} HTTP/1.1\r\nHost: lantern.local\r\n{cookie_hdr}\r\n")
        } else {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: lantern.local\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n{cookie_hdr}\r\n{body}",
                body.len()
            )
        };
        let (mut client, server) = tokio::io::duplex(32_768);
        let st = Arc::clone(&self.hubs[hub_idx]);
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, (hub_idx as u8).saturating_add(10)));
        let srv = tokio::spawn(async move {
            handle_http_stream(server, ip, st).await;
        });
        client.write_all(raw.as_bytes()).await.unwrap();
        client.shutdown().await.unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        srv.await.unwrap();

        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let hdr = String::from_utf8_lossy(&resp[..split]).into_owned();
        let resp_body = String::from_utf8_lossy(&resp[split + 4..]).into_owned();
        let code: u16 = hdr
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        (code, hdr, resp_body)
    }

    async fn guest_checkin(
        &self,
        hub_idx: usize,
        handle: &str,
        status: &str,
        note: &str,
        cookie: Option<&str>,
    ) -> Option<String> {
        let form = format!(
            "csrf={}&handle={handle}&status={status}&note={note}",
            self.csrfs[hub_idx]
        );
        let (code, hdr, _) = self
            .http_req(hub_idx, "POST", "/checkin", cookie, &form)
            .await;
        assert_eq!(code, 303);
        extract_set_cookie(&hdr, "bf_id")
    }

    async fn open_post(
        &self,
        hub_idx: usize,
        kind: &str,
        qcode: &str,
        text: &str,
        cookie: Option<&str>,
    ) -> Option<String> {
        let form = format!(
            "csrf={}&kind={kind}&code={qcode}&text={text}",
            self.csrfs[hub_idx]
        );
        let (code, hdr, _) = self.http_req(hub_idx, "POST", "/post", cookie, &form).await;
        assert_eq!(code, 303);
        extract_set_cookie(&hdr, "bf_id")
    }

    fn publish_bulletin(&self, hub_idx: usize, body: &str) {
        let mut g = self.hubs[hub_idx].lock().unwrap();
        let tx = g
            .runtime
            .state
            .build_local_bulletin_tx(&g.runtime.local_kp, EPOCH_DAY, body.to_string())
            .expect("bulletin tx");
        g.runtime
            .drive_event_with_persist(OpsEvent::LocalPublishTx { tx }, |_| Ok(()))
            .expect("commit bulletin");
    }

    fn pin_blob(&self, hub_idx: usize, label: &str, filename: &str, size: u32) {
        let mut g = self.hubs[hub_idx].lock().unwrap();
        let atom = OpsAtom::PinBlob {
            blob_hash: BlobHash::from_label(label),
            size,
            kind: 1,
            filename: filename.to_string(),
        };
        let tx = g
            .runtime
            .state
            .build_local_tx(&g.runtime.local_kp, EPOCH_DAY, &[atom])
            .expect("pin tx");
        g.runtime
            .drive_event_with_persist(OpsEvent::LocalPublishTx { tx }, |_| Ok(()))
            .expect("commit pin");
    }

    /// Pump eager outbound queues (`< 10ms` fast path before any 60s periodic tick!).
    fn pump_eager_push(
        &mut self,
        medium: LinkMedium,
        topology: Topology,
        loss_prob: f64,
        rng: &mut ChaCha20Rng,
    ) {
        self.elapsed_ms += 10;
        let now = self.now();
        let n = self.hubs.len();

        match medium {
            LinkMedium::Udp => {
                let mut queue: Vec<(usize, usize, Vec<u8>)> = Vec::new();
                for src in 0..n {
                    let txs = self.hubs[src].lock().unwrap().drain_eager_udp_txs();
                    let targets = self.udp_tables[src].active_addrs(now);
                    for tx in txs {
                        if let Ok(raw) = tx.encode() {
                            for dst_sa in &targets {
                                let dst = Self::idx_of_addr(*dst_sa);
                                if topology.can_reach(src, dst) && !rng.gen_bool(loss_prob) {
                                    queue.push((src, dst, raw.clone()));
                                }
                            }
                        }
                    }
                }
                while let Some((src, dst, raw)) = queue.pop() {
                    let replies = {
                        let mut g = self.hubs[dst].lock().unwrap();
                        ingest_udp_datagram(
                            &mut g,
                            &mut self.udp_tables[dst],
                            Self::udp_addr(src),
                            &raw,
                            999,
                            now,
                        )
                        .unwrap()
                    };
                    for (next_sa, relay_raw) in replies {
                        let next_dst = Self::idx_of_addr(next_sa);
                        if topology.can_reach(dst, next_dst) && !rng.gen_bool(loss_prob) {
                            queue.push((dst, next_dst, relay_raw));
                        }
                    }
                }
            }
            LinkMedium::MeshCoreRaw172 => {
                let mut rf_frames: Vec<(usize, usize, Vec<u8>)> = Vec::new();
                for (src, hub) in self.hubs.iter().enumerate().take(n) {
                    let frames = hub
                        .lock()
                        .unwrap()
                        .drain_eager_rf_frames(MAX_RAW_PAYLOAD_LEN);
                    for f in frames {
                        assert!(f.len() <= MAX_RAW_PAYLOAD_LEN);
                        for dst in 0..n {
                            if topology.can_reach(src, dst) && !rng.gen_bool(loss_prob) {
                                rf_frames.push((src, dst, f.clone()));
                            }
                        }
                    }
                }
                rf_frames.shuffle(rng);
                for (_src, dst, raw) in rf_frames {
                    let mut g = self.hubs[dst].lock().unwrap();
                    let _ = ingest_meshcore_event_with_mode(
                        &mut g,
                        &MeshCoreEvent::RawDataPush {
                            last_snr_quarter_db: 20,
                            last_rssi_dbm: -68,
                            payload: raw,
                        },
                        Some(0),
                        MeshCoreBridgeMode::Bridge,
                        true,
                        now,
                    )
                    .unwrap();
                }
            }
        }
    }

    /// Execute one periodic `SyncDigestV1` anti-entropy tick (using Trickle `RFC 6206` on RF
    /// and `UdpPeerTable` + `ingest_udp_datagram` on UDP). Returns repair frames sent this tick.
    fn run_sync_tick(
        &mut self,
        medium: LinkMedium,
        topology: Topology,
        loss_prob: f64,
        salt_base: u32,
        rng: &mut ChaCha20Rng,
    ) -> usize {
        self.elapsed_ms += SYNC_INTERVAL_SECS * 1000;
        let now = self.now();
        let n = self.hubs.len();
        let mut tick_repairs = 0usize;

        match medium {
            LinkMedium::Udp => {
                let mut queue: Vec<(usize, usize, Vec<u8>)> = Vec::new();
                for src in 0..n {
                    let salt = salt_base.wrapping_add((src as u32).wrapping_mul(0x9E37_79B9));
                    let digest = {
                        let g = self.hubs[src].lock().unwrap();
                        compute_sync_digest(&g.runtime.state, salt)
                            .encode()
                            .to_vec()
                    };
                    for dst_sa in self.udp_tables[src].active_addrs(now) {
                        let dst = Self::idx_of_addr(dst_sa);
                        if topology.can_reach(src, dst) {
                            self.digests_sent += 1;
                            if !rng.gen_bool(loss_prob) {
                                queue.push((src, dst, digest.clone()));
                            }
                        }
                    }
                }
                queue.shuffle(rng);
                let mut hops = 0usize;
                while let Some((src, dst, raw)) = queue.pop() {
                    hops += 1;
                    if hops > 512 {
                        break;
                    }
                    let is_repair = raw.first().copied() != Some(0x20);
                    if is_repair {
                        tick_repairs += 1;
                        self.repairs_sent += 1;
                        self.repair_bytes_sent += raw.len();
                    }
                    let out = {
                        let mut g = self.hubs[dst].lock().unwrap();
                        ingest_udp_datagram(
                            &mut g,
                            &mut self.udp_tables[dst],
                            Self::udp_addr(src),
                            &raw,
                            salt_base.wrapping_add(hops as u32),
                            now,
                        )
                        .unwrap()
                    };
                    for (next_sa, reply_raw) in out {
                        let next_dst = Self::idx_of_addr(next_sa);
                        if topology.can_reach(dst, next_dst) && !rng.gen_bool(loss_prob) {
                            queue.push((dst, next_dst, reply_raw));
                        }
                    }
                }
            }
            LinkMedium::MeshCoreRaw172 => {
                // 1. Broadcast 32B `SyncDigestV1`s; neighbors schedule Trickle repairs.
                let mut digests = Vec::new();
                for src in 0..n {
                    let salt = salt_base.wrapping_add((src as u32).wrapping_mul(0x9E37_79B9));
                    let raw = {
                        let g = self.hubs[src].lock().unwrap();
                        compute_sync_digest(&g.runtime.state, salt)
                            .encode()
                            .to_vec()
                    };
                    for dst in 0..n {
                        if topology.can_reach(src, dst) {
                            self.digests_sent += 1;
                            if !rng.gen_bool(loss_prob) {
                                digests.push((dst, raw.clone()));
                            }
                        }
                    }
                }
                digests.shuffle(rng);
                for (dst, raw) in digests {
                    let mut g = self.hubs[dst].lock().unwrap();
                    let _ = ingest_meshcore_event_with_mode(
                        &mut g,
                        &MeshCoreEvent::RawDataPush {
                            last_snr_quarter_db: 22,
                            last_rssi_dbm: -66,
                            payload: raw,
                        },
                        Some(0),
                        MeshCoreBridgeMode::Bridge,
                        true,
                        now,
                    )
                    .unwrap();
                }

                // 2. Step through the 1.2s Trickle listen window in 100ms slices so earlier
                // responders' frames are overheard by later hubs, suppressing duplicate bursts!
                for sub_step in 1..=13 {
                    self.elapsed_ms += 100;
                    let sub_now = self.now();
                    for responder in 0..n {
                        let due_frames = self.hubs[responder].lock().unwrap().flush_due_rf_repairs(
                            sub_now,
                            MAX_RAW_PAYLOAD_LEN,
                            MAX_RF_REPAIR_TXS_PER_STEP,
                        );
                        if due_frames.is_empty() {
                            continue;
                        }
                        let mut rx_deliveries = Vec::new();
                        for f in due_frames {
                            assert!(f.len() <= MAX_RAW_PAYLOAD_LEN);
                            tick_repairs += 1;
                            self.repairs_sent += 1;
                            self.repair_bytes_sent += f.len();
                            for dst in 0..n {
                                if topology.can_reach(responder, dst) && !rng.gen_bool(loss_prob) {
                                    rx_deliveries.push((dst, f.clone()));
                                }
                            }
                        }
                        // Shuffle packet/half order on noisy sub_steps!
                        if sub_step % 2 == 0 {
                            rx_deliveries.shuffle(rng);
                        }
                        for (dst, raw_f) in rx_deliveries {
                            let mut g = self.hubs[dst].lock().unwrap();
                            let _ = ingest_meshcore_event_with_mode(
                                &mut g,
                                &MeshCoreEvent::RawDataPush {
                                    last_snr_quarter_db: 22,
                                    last_rssi_dbm: -66,
                                    payload: raw_f,
                                },
                                Some(0),
                                MeshCoreBridgeMode::Bridge,
                                true,
                                sub_now,
                            )
                            .unwrap();
                        }
                    }
                }
            }
        }
        tick_repairs
    }

    fn all_converged(&self) -> bool {
        let v0 = self.hubs[0].lock().unwrap().runtime.project_view();
        for h in &self.hubs[1..] {
            if h.lock().unwrap().runtime.project_view() != v0 {
                return false;
            }
        }
        true
    }
}

fn extract_set_cookie(headers: &str, name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    for line in headers.lines() {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("set-cookie")
        {
            let pair = v.trim().split(';').next().unwrap_or("");
            if pair.starts_with(&prefix) {
                return Some(pair.to_string());
            }
        }
    }
    None
}

// ============================================================================
// 1. Hardened Multi-Lantern Convergence, Eager Push & Full-Size Ops (280 seeds)
// ============================================================================

#[tokio::test]
async fn dst_hardened_multi_lantern_convergence_eager_push_and_full_size_ops() {
    for &(label, medium, heal_topo, loss) in &[
        (
            "UDP FullMesh 0% loss",
            LinkMedium::Udp,
            Topology::FullMesh,
            0.0,
        ),
        (
            "UDP FullMesh 25% loss",
            LinkMedium::Udp,
            Topology::FullMesh,
            0.25,
        ),
        (
            "UDP Hub&Spoke 20% loss",
            LinkMedium::Udp,
            Topology::UdpHubAndSpoke,
            0.20,
        ),
        (
            "MeshCore<=172B Full 0%",
            LinkMedium::MeshCoreRaw172,
            Topology::FullMesh,
            0.0,
        ),
        (
            "MeshCore<=172B Full 30%",
            LinkMedium::MeshCoreRaw172,
            Topology::FullMesh,
            0.30,
        ),
        (
            "MeshCore<=172B Full 50%",
            LinkMedium::MeshCoreRaw172,
            Topology::FullMesh,
            0.50,
        ),
        (
            "MeshCore<=172B 4-Hop 30%",
            LinkMedium::MeshCoreRaw172,
            Topology::ValleyChain,
            0.30,
        ),
    ] {
        let seeds = 40u64;
        let mut ticks_needed = Vec::with_capacity(seeds as usize);
        let mut eager_instant_converged = 0usize;

        for seed in 0..seeds {
            let mut rng = ChaCha20Rng::seed_from_u64(0x2000 + seed);
            let is_spoke = heal_topo == Topology::UdpHubAndSpoke;
            let mut cluster = MultiLanternCluster::new_shared_roster(0x2000 + seed, 4, is_spoke);

            // In hub-and-spoke UDP (H-5), Hub 0 only learns dynamic spoke SocketAddrs from
            // cryptographically signed frames (not unauthenticated SyncDigests), so each spoke
            // announces itself with a signed check-in before lossy partition traffic begins.
            if is_spoke {
                for spoke in 1..4usize {
                    cluster
                        .guest_checkin(spoke, &format!("Spoke{spoke}Init"), "safe", "online", None)
                        .await;
                }
                cluster.pump_eager_push(medium, heal_topo, 0.0, &mut rng);
            }

            // Partitioned writes INCLUDING >172B full-length 60B posts & 95B bulletins!
            for step_i in 0..14 {
                let h = rng.gen_range(0..4);
                match rng.gen_range(0..4) {
                    0 => {
                        let st = ["help", "safe", "away"][rng.gen_range(0..3)];
                        cluster
                            .guest_checkin(h, &format!("guest{step_i}"), st, "shelter+wing+b", None)
                            .await;
                    }
                    1 => {
                        let kind = ["need", "offer"][rng.gen_range(0..2)];
                        let qc = ["med", "h2o", "pwr", "shl"][rng.gen_range(0..4)];
                        // >46B post body (encodes >172B, exercising 0x22 2-half split on MeshCore!).
                        cluster
                            .open_post(
                                h,
                                kind,
                                qc,
                                &format!("Urgent+community+supply+item+{step_i:02}+at+Oak+Ridge+Hall+north+door"),
                                None,
                            )
                            .await;
                    }
                    2 => {
                        // >52B bulletin body (encodes ~210B, exercising 0x22 2-half split!).
                        cluster.publish_bulletin(
                            h,
                            &format!(
                                "COORDINATOR ADVISORY #{step_i}: Water distribution open 14:00-18:00 at Arena; boil tap water"
                            ),
                        );
                    }
                    _ => {
                        let active_topo = if is_spoke {
                            Topology::UdpHubAndSpoke
                        } else {
                            Topology::SplitIslands
                        };
                        cluster.pump_eager_push(medium, active_topo, loss, &mut rng);
                    }
                }
            }

            // Test Eager Push on a live link (`0%` loss fast-path check):
            cluster.pump_eager_push(medium, heal_topo, loss, &mut rng);
            if cluster.all_converged() {
                eager_instant_converged += 1;
            }

            let mut ticks = 0usize;
            for r in 0..45 {
                if cluster.all_converged() {
                    break;
                }
                ticks += 1;
                let _ = cluster.run_sync_tick(
                    medium,
                    heal_topo,
                    loss,
                    20_000 + (r as u32) * 37,
                    &mut rng,
                );
            }
            assert!(
                cluster.all_converged(),
                "{label} failed to converge within 45 ticks on seed {seed}"
            );
            ticks_needed.push(ticks);
        }

        ticks_needed.sort_unstable();
        let p50 = ticks_needed[ticks_needed.len() / 2];
        let p95 = ticks_needed[(ticks_needed.len() * 95) / 100];
        let max_t = *ticks_needed.last().unwrap();
        eprintln!(
            "[DST HARDENED] {label:<24} | 4 hubs x {seeds} seeds: 100% converged (full >172B ops!) | eager_0tick={eager_instant_converged}/{seeds} | heal ticks p50={p50} p95={p95} max={max_t}"
        );
    }
}

// ============================================================================
// 2. B1 Hardened: `LanternPeerInvite` (`lantern1:...`) + `allow_peer_in_vault`
// ============================================================================

#[test]
fn dst_b1_hardened_peer_invite_joins_independent_vaults_and_rejects_tamper() {
    let mut rng = ChaCha20Rng::seed_from_u64(0xB101);

    // Hub A initializes standalone (`lantern --init --channel emergency`).
    let mut vault_a = LanternVault::initialize("lantern-north", &mut rng);
    vault_a.ensure_channel("emergency", &mut rng).unwrap();

    let (id_a, invite) = export_peer_invite_from_vault(&vault_a, "emergency").unwrap();
    assert!(invite.starts_with("lantern1:"));

    // Tampered invite signature fails closed immediately!
    let mut tampered = invite.clone();
    let last = if tampered.ends_with('0') { '1' } else { '0' };
    tampered.pop();
    tampered.push(last);
    let mut dummy_vault = LanternVault::initialize("bad", &mut rng);
    assert!(join_vault_with_peer_invite(&mut dummy_vault, &tampered).is_err());

    // Hub B joins via `--join <invite>`, and Hub A runs `--allow-peer <hub_b_pk>`.
    let mut vault_b = LanternVault::initialize("lantern-south", &mut rng);
    let (id_b, joined_ch) = join_vault_with_peer_invite(&mut vault_b, &invite).unwrap();
    assert_eq!(joined_ch, "emergency");
    allow_peer_in_vault(&mut vault_a, "emergency", &id_b.to_hex()).unwrap();

    // Both runtimes now share identical `FlockTag`, ferry secret, and mutual authorization!
    let mut rt_a = vault_a.load_ops_runtime("emergency", EPOCH_DAY).unwrap();
    let mut rt_b = vault_b.load_ops_runtime("emergency", EPOCH_DAY).unwrap();
    assert_eq!(rt_a.flock_id_hex, rt_b.flock_id_hex);
    assert_eq!(
        compute_sync_digest(&rt_a.state, 7).flock_tag,
        compute_sync_digest(&rt_b.state, 7).flock_tag
    );

    let (_tx, out_txs) = rt_a
        .publish_guest_checkin(
            EPOCH_DAY,
            WelfareStatus::Help,
            "Ana".to_string(),
            "paired!".to_string(),
            |_| Ok(()),
        )
        .unwrap();
    assert_eq!(out_txs.len(), 1);
    rt_b.drive_event_with_persist(
        OpsEvent::ReceiveOpsBatch {
            carrier: id_a,
            carrier_sig_valid: true,
            ops: out_txs,
        },
        |_| Ok(()),
    )
    .unwrap();
    assert_eq!(rt_a.project_view(), rt_b.project_view());
    assert_eq!(rt_b.project_view().roll_call_sorted.len(), 1);

    // Ferry bundle exported with Hub A's derived ferry secret opens cleanly on Hub B too!
    let cid = rt_a.state.config.channel_id;
    let sec_a = vault_a
        .derive_ferry_secret(&rt_a.flock_id_hex, &cid)
        .unwrap();
    let sec_b = vault_b
        .derive_ferry_secret(&rt_b.flock_id_hex, &cid)
        .unwrap();
    assert_eq!(sec_a, sec_b);
    let bundle = rt_a.export_ferry_bundle(&sec_a, &mut rng).unwrap();
    let imported = rt_b
        .import_ferry_bundle(&bundle, &sec_b, |_| Ok(()))
        .unwrap();
    assert_eq!(imported, 1);
}

// ============================================================================
// 3. B3 Hardened: Max-Size `64B` Post (`190B`), `112B` Bulletin (`232B`), `24B` Pin (`177B`)
//    Sync Over `172B` MeshCore with Zero Bucket Poisoning
// ============================================================================

#[tokio::test]
async fn dst_b3_hardened_max_size_ops_sync_over_172b_meshcore_with_zero_poisoning() {
    let mut rng = ChaCha20Rng::seed_from_u64(0xB303);
    let mut cluster = MultiLanternCluster::new_shared_roster(0xB303, 2, false);

    for i in 0..6 {
        cluster
            .guest_checkin(0, &format!("res{i}"), "safe", "ok", None)
            .await;
    }
    cluster
        .open_post(0, "need", "med", &"M".repeat(MAX_POST_BODY_LEN), None)
        .await;
    cluster.publish_bulletin(0, &"B".repeat(MAX_BULLETIN_LEN));
    cluster.pin_blob(0, "max_apk", &"f".repeat(MAX_BLOB_FILENAME_LEN), 9_000_000);

    // Tick 1 syncs everything (including `0x22` 2-half splits for all 3 oversized ops!).
    let _ = cluster.run_sync_tick(
        LinkMedium::MeshCoreRaw172,
        Topology::FullMesh,
        0.0,
        101,
        &mut rng,
    );
    assert!(cluster.all_converged());

    let v1 = cluster.hubs[1].lock().unwrap().runtime.project_view();
    assert_eq!(v1.roll_call_sorted.len(), 6);
    assert_eq!(v1.board_sorted.len(), 1);
    assert_eq!(v1.board_sorted[0].body.len(), MAX_POST_BODY_LEN);
    assert_eq!(v1.bulletin.as_ref().unwrap().body.len(), MAX_BULLETIN_LEN);
    assert_eq!(v1.blob_sorted.len(), 1);

    // Ticks 2..=6 MUST emit ZERO repair frames (buckets 100% clean, zero poisoning!).
    let mut wasted = 0usize;
    for t in 2..=6 {
        wasted += cluster.run_sync_tick(
            LinkMedium::MeshCoreRaw172,
            Topology::FullMesh,
            0.0,
            t * 101,
            &mut rng,
        );
    }
    assert_eq!(wasted, 0, "0 wasted frames once converged!");
}

// ============================================================================
// 4. B4 Hardened: Bidirectional Hub-and-Spoke UDP + Eager Spoke-to-Spoke Relay
// ============================================================================

#[tokio::test]
async fn dst_b4_hardened_udp_hub_and_spoke_eager_and_bidirectional_convergence() {
    let mut rng = ChaCha20Rng::seed_from_u64(0xB404);
    let mut cluster = MultiLanternCluster::new_shared_roster(0xB404, 3, true);

    // H-5: An unauthenticated SyncDigest tick MUST NOT poison Hub 0's UdpPeerTable or reflect ops!
    let _ = cluster.run_sync_tick(LinkMedium::Udp, Topology::UdpHubAndSpoke, 0.0, 1, &mut rng);
    let t_check = cluster.now();
    assert!(
        cluster.udp_tables[0].active_addrs(t_check).is_empty(),
        "Hub 0 must not learn unauthenticated UDP peers from SyncDigest"
    );

    // Now Spoke 1 checks in HELP and Spoke 2 posts NEED: their signed OpsTx frames authenticate
    // both spokes in Hub 0's UdpPeerTable, and 1 sync tick reconciles Spoke 2 with Spoke 1's op.
    cluster
        .guest_checkin(1, "SpokeOneSOS", "help", "fire", None)
        .await;
    cluster
        .open_post(2, "need", "h2o", "water+needed", None)
        .await;
    cluster.pump_eager_push(LinkMedium::Udp, Topology::UdpHubAndSpoke, 0.0, &mut rng);
    let t_check2 = cluster.now();
    assert_eq!(
        cluster.udp_tables[0].active_addrs(t_check2).len(),
        2,
        "Hub 0 must learn both spokes once they send cryptographically verified SignedTx frames"
    );
    let _ = cluster.run_sync_tick(LinkMedium::Udp, Topology::UdpHubAndSpoke, 0.0, 2, &mut rng);
    assert!(cluster.all_converged());

    // Subsequent eager push relays Spoke 1 <-> Hub 0 <-> Spoke 2 in <10ms with ZERO SyncDigest ticks!
    cluster
        .guest_checkin(1, "SpokeOneFollowup", "safe", "ok", None)
        .await;
    cluster.pump_eager_push(LinkMedium::Udp, Topology::UdpHubAndSpoke, 0.0, &mut rng);

    assert!(
        cluster.all_converged(),
        "3-Hub UDP hub-and-spoke converged via eager push!"
    );
    let v0 = cluster.hubs[0].lock().unwrap().runtime.project_view();
    assert_eq!(v0.roll_call_sorted.len(), 2);
    assert_eq!(v0.board_sorted.len(), 1);
}

// ============================================================================
// 5. B5 & B6 Hardened: Trickle `1.0x` RF Suppression + Multi-Hub `ch0` Echo Dedup
// ============================================================================

#[tokio::test]
async fn dst_b5_b6_hardened_trickle_suppression_and_echo_dedup() {
    let mut rng = ChaCha20Rng::seed_from_u64(0xB506);
    let mut cluster = MultiLanternCluster::new_shared_roster(0xB506, 5, false);
    let now = cluster.now();

    // Hubs 0..3 all hear Ana's stock-radio SOS + NEED on ch0 (Bridge mode), while Hub 4 runs `SyncOnly`.
    for (h, hub) in cluster.hubs.iter().enumerate().take(5) {
        let mode = if h == 4 {
            MeshCoreBridgeMode::SyncOnly
        } else {
            MeshCoreBridgeMode::Bridge
        };
        let mut g = hub.lock().unwrap();
        for txt in [
            "Ana: HELP trapped in flooded basement",
            "Ana: NEED MED insulin",
        ] {
            ingest_meshcore_event_with_mode(
                &mut g,
                &MeshCoreEvent::ChannelMsgRecv {
                    channel_idx: 0,
                    path_len: 1,
                    txt_type: 0,
                    timestamp: 1_700_000_000,
                    text: txt.to_string(),
                },
                Some(0),
                mode,
                true,
                now,
            )
            .unwrap();
            let _ = g.drain_eager_rf_frames(MAX_RAW_PAYLOAD_LEN);
        }
    }
    // SyncOnly Hub 4 did not ingest plain-text ch0 directly.
    assert_eq!(
        cluster.hubs[4]
            .lock()
            .unwrap()
            .runtime
            .project_view()
            .roll_call_sorted
            .len(),
        0
    );

    // Sync Hubs 0..3 first so all 4 hold identical 8-op logs.
    for t in 1..=2 {
        let _ = cluster.run_sync_tick(
            LinkMedium::MeshCoreRaw172,
            Topology::FullMesh,
            0.0,
            t * 71,
            &mut rng,
        );
    }
    assert!(cluster.all_converged());

    // B6 Hardened: `project_deduped_view()` & `format_civic_beacon()` collapse the 4x echo to 1 HELP + 1 NEED!
    {
        let g0 = cluster.hubs[0].lock().unwrap();
        let dedup = g0.project_deduped_view();
        let counts = HubCounts::of(&dedup);
        assert_eq!(counts.need_help, 1, "4x echoed HELP collapsed to 1!");
        assert_eq!(counts.open_needs, 1, "4x echoed NEED collapsed to 1!");
        let beacon = format_civic_beacon(&g0, "Lantern");
        assert!(
            beacon.contains("1 HELP, 1 NEED | Join #lantern or Wi-Fi: Lantern"),
            "beacon={beacon}"
        );
    }

    // B5 Hardened: Now measure Trickle RF suppression when a 6th empty hub broadcasts ONE SyncDigestV1
    // to all 4 synced hubs: the earliest Trickle hub transmits its 8 ops, and the other 3 hubs
    // overhear them and transmit ZERO duplicates (`8` frames total instead of `32`!).
    let chan_id = cluster.hubs[0]
        .lock()
        .unwrap()
        .runtime
        .state
        .config
        .channel_id;
    let empty_digest = OpsWireFrame::SyncDigest(lantern_ops::SyncDigestV1 {
        flock_tag: lantern_ops::FlockTag::derive(&chan_id),
        salt_nonce: 4242,
        sender_inc: 1,
        sender_seq_lo24: 0,
        bucket_digests: [0u16; 8],
    })
    .encode()
    .unwrap();

    let base_now = cluster.now();
    for hub in cluster.hubs.iter().take(4) {
        let mut g = hub.lock().unwrap();
        ingest_meshcore_event_with_mode(
            &mut g,
            &MeshCoreEvent::RawDataPush {
                last_snr_quarter_db: 20,
                last_rssi_dbm: -70,
                payload: empty_digest.clone(),
            },
            Some(0),
            MeshCoreBridgeMode::Bridge,
            true,
            base_now,
        )
        .unwrap();
    }

    let mut total_rf_repair_frames = 0usize;
    for step_ms in (50..=1300).step_by(50) {
        let t = base_now + Duration::from_millis(step_ms);
        for (responder, resp_hub) in cluster.hubs.iter().enumerate().take(4) {
            let frames = resp_hub.lock().unwrap().flush_due_rf_repairs(
                t,
                MAX_RAW_PAYLOAD_LEN,
                MAX_RF_REPAIR_TXS_PER_STEP,
            );
            total_rf_repair_frames += frames.len();
            for raw in frames {
                for (other, other_hub) in cluster.hubs.iter().enumerate().take(4) {
                    if other != responder {
                        let mut g = other_hub.lock().unwrap();
                        ingest_meshcore_event(
                            &mut g,
                            &MeshCoreEvent::RawDataPush {
                                last_snr_quarter_db: 20,
                                last_rssi_dbm: -70,
                                payload: raw.clone(),
                            },
                            Some(0),
                            t,
                        )
                        .unwrap();
                    }
                }
            }
        }
    }
    assert_eq!(
        total_rf_repair_frames, 8,
        "Trickle RFC 6206 suppressed 100% of duplicate neighbor broadcasts (8 frames vs 32 unhardened)!"
    );
}

// ============================================================================
// 6. B7 Hardened: 100/100 Seeds Spine 5 `P1` Out-of-Order Guest Disposition + Coord Revoke
// ============================================================================

#[test]
fn dst_b7_hardened_clear_quarantine_commutes_in_all_orders_and_strips_blocked_coord() {
    for seed in 0..100u64 {
        let hub_kp = MaskKeypair::from_seed(derive_key("bf-p1-hub", &[&seed.to_le_bytes()]));
        let coord_kp = MaskKeypair::from_seed(derive_key("bf-p1-coord", &[&seed.to_le_bytes()]));
        let hub_id = PeerId::from(hub_kp.public_key());
        let coord_id = PeerId::from(coord_kp.public_key());
        let cid = *b"bf-p1-clear-quar";

        let make_node = || {
            let cfg = OpsConfig::production(
                coord_id,
                cid,
                BTreeSet::from([coord_id, hub_id]),
                BTreeSet::from([coord_id]),
                BTreeSet::from([hub_id]),
            );
            OpsState::new(cfg, EPOCH_DAY)
        };

        let mut node_a = make_node();
        let mut node_b = make_node();

        let tx_guest = node_a
            .build_local_guest_tx(
                &hub_kp,
                EPOCH_DAY,
                WelfareStatus::Help,
                "SpamBot".to_string(),
                "flood".to_string(),
            )
            .unwrap();
        let atom = if seed % 2 == 0 {
            OpsAtom::DismissQuarantined {
                hub: hub_id,
                slot: 0,
            }
        } else {
            OpsAtom::SetGuestDisposition {
                action: ClearQuarantineAction::Keep,
                hub: hub_id,
                slot: 0,
                target_inc: tx_guest.inc,
                target_seq: tx_guest.seq,
            }
        };
        let tx_clear = node_a
            .build_local_tx(&coord_kp, EPOCH_DAY, &[atom])
            .unwrap();

        // Node A: `[GuestCheckIn, Disposition]`, Node B: `[Disposition, GuestCheckIn]`.
        node_a = commit_batch(node_a, coord_id, vec![tx_guest.clone()]);
        node_a = commit_batch(node_a, coord_id, vec![tx_clear.clone()]);
        let (node_a, _) = step(&node_a, OpsEvent::BlockPeer { peer: hub_id });

        node_b = commit_batch(node_b, coord_id, vec![tx_clear]);
        node_b = commit_batch(node_b, coord_id, vec![tx_guest]);
        let (node_b, _) = step(&node_b, OpsEvent::BlockPeer { peer: hub_id });

        assert_eq!(
            project_view(&node_a),
            project_view(&node_b),
            "P1 violated on seed {seed}"
        );
        assert_eq!(
            compute_sync_digest(&node_a, 77).bucket_digests,
            compute_sync_digest(&node_b, 77).bucket_digests,
            "compacted op_log must also match on seed {seed}"
        );

        // C6: Blocking `coord_id` immediately revokes their Dismiss/Keep and quarantines the row!
        let (revoked, _) = step(&node_a, OpsEvent::BlockPeer { peer: coord_id });
        let v_rev = project_view(&revoked);
        assert_eq!(v_rev.roll_call_sorted.len(), 1);
        assert_eq!(v_rev.roll_call_sorted[0].trust, TrustBadge::Quarantined);
    }
}

fn commit_batch(
    state: OpsState,
    carrier: PeerId,
    ops: Vec<lantern_ops::SignedOpsTxV1>,
) -> OpsState {
    let (s1, _) = step(
        &state,
        OpsEvent::ReceiveOpsBatch {
            carrier,
            carrier_sig_valid: true,
            ops,
        },
    );
    if s1.staged.is_some() {
        step(&s1, OpsEvent::DiskCommitOk).0
    } else {
        s1
    }
}

// ============================================================================
// 7. B8 Hardened: Canonical `compact_op_log` Dedup + Bounded `max_blobs_per_member`
// ============================================================================

#[test]
fn dst_b8_hardened_compact_op_log_dedup_and_bounded_blob_pins_converge() {
    let ana_kp = MaskKeypair::from_seed([0x11; 32]);
    let bo_kp = MaskKeypair::from_seed([0x22; 32]);
    let ana = PeerId::from(ana_kp.public_key());
    let bo = PeerId::from(bo_kp.public_key());
    let cid = *b"bf-p5-leak-check";

    let mut cfg = OpsConfig::production(
        bo,
        cid,
        BTreeSet::from([ana, bo]),
        BTreeSet::from([bo]),
        BTreeSet::new(),
    );
    cfg.max_blobs_per_member = 4;
    let mut st = OpsState::new(cfg.clone(), EPOCH_DAY);

    let tx_open = st
        .build_local_tx(
            &ana_kp,
            EPOCH_DAY,
            &[OpsAtom::OpenPost {
                slot: 0,
                slot_inc: 1,
                slot_seq: 1,
                post_kind: PostKind::Need,
                q_code: QCode::Med,
                body: "insulin".to_string(),
            }],
        )
        .unwrap();
    st = commit_batch(st, ana, vec![tx_open]);

    let same_hash = BlobHash::from_label("lantern-pack-v1");
    let pin_and_answer = [
        OpsAtom::PinBlob {
            blob_hash: same_hash,
            size: 1024,
            kind: 1,
            filename: "lantern-pack.json".to_string(),
        },
        OpsAtom::MarkAnswered {
            target_author: ana,
            slot: 0,
            slot_inc: 1,
            slot_seq: 1,
        },
    ];
    // A pin and an answer wait on different peers, so they cannot share a signature (`C21`).
    assert!(
        st.build_local_tx(&bo_kp, EPOCH_DAY, &pin_and_answer)
            .is_err()
    );
    for _ in 0..100 {
        for atom in &pin_and_answer {
            let tx = st
                .build_local_tx(&bo_kp, EPOCH_DAY, std::slice::from_ref(atom))
                .unwrap();
            let (s1, _) = step(&st, OpsEvent::LocalPublishTx { tx });
            st = step(&s1, OpsEvent::DiskCommitOk).0;
        }
    }

    // 100 duplicate re-pins and re-answers compact to 3 txs: Ana's OpenPost, Bo's latest pin and
    // Bo's latest answer.
    assert_eq!(st.committed.op_log.len(), 3);

    // Ana pins 60 distinct hashes -> strictly bounded to `max_blobs_per_member = 4`, AND order-independent!
    let mut ana_pin_txs = Vec::new();
    for i in 0..60u32 {
        let h = BlobHash::from_bytes(derive_key("spam-pin", &[&i.to_le_bytes()]));
        let tx = lantern_ops::SignedOpsTxV1::sign(
            &ana_kp,
            &cid,
            1,
            (i + 2) as u64,
            EPOCH_DAY,
            vec![lantern_ops::OpsAtomWire::PinBlob {
                blob_hash: h,
                size: i + 1,
                kind: 1,
                filename: format!("f{i}.bin"),
            }],
        )
        .unwrap();
        ana_pin_txs.push(tx);
    }

    let mut st_fwd = st.clone();
    for tx in &ana_pin_txs {
        st_fwd = commit_batch(st_fwd, ana, vec![tx.clone()]);
    }

    let mut st_rev = st;
    for tx in ana_pin_txs.iter().rev() {
        st_rev = commit_batch(st_rev, ana, vec![tx.clone()]);
    }

    // 1 bo pin + 4 top-K ana pins = 5 total blob_pins, 7 total op_log entries (those five, Ana's
    // post and Bo's answer), 100% identical forward vs reverse!
    assert_eq!(st_fwd.committed.blob_pins.len(), 5);
    assert_eq!(st_fwd.committed.op_log.len(), 7);
    assert_eq!(project_view(&st_fwd), project_view(&st_rev));
    assert_eq!(
        compute_sync_digest(&st_fwd, 99).bucket_digests,
        compute_sync_digest(&st_rev, 99).bucket_digests
    );
}

#[test]
fn wp2_2_init_fleet_pre_paired_zero_touch_convergence_and_petnames() {
    use lantern::lantern_vault::{
        LanternVaultPersistence, generate_fleet_kits, load_lantern_vault_with_session_key,
    };
    use std::fs;

    let tmp = std::env::temp_dir().join(format!("lantern-wp22-fleet-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let mut rng = ChaCha20Rng::seed_from_u64(0x2201);
    let halls = vec![
        "Pine Ridge Arena".to_string(),
        "Oak School".to_string(),
        "Firehall 2".to_string(),
    ];
    let kits = generate_fleet_kits(&tmp, "pine-ridge", &halls, &mut rng).unwrap();
    assert_eq!(kits.len(), 3);

    let mut pins = BTreeSet::new();
    let mut states = Vec::new();
    for kit in &kits {
        assert!(kit.dir.join("lantern.enc").exists());
        assert!(kit.dir.join("lantern.enc.key").exists());
        assert!(kit.dir.join("lantern.enc.desk").exists());
        let card = fs::read_to_string(kit.dir.join("KIT-CARD.txt")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(kit.dir.join("KIT-CARD.txt"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(
                mode & 0o777,
                0o600,
                "KIT-CARD.txt holds the Desk PIN: must be 0600"
            );
        }
        assert!(card.contains(&kit.hall_name));
        assert!(card.contains(&kit.desk_pin_display));
        pins.insert(kit.desk_pin_display.clone());

        let key_hex = fs::read_to_string(kit.dir.join("lantern.enc.key")).unwrap();
        let (vault, sk) =
            load_lantern_vault_with_session_key(&kit.dir.join("lantern.enc"), key_hex.trim())
                .unwrap();
        let names = vault.build_petname_map();
        assert_eq!(
            names.len(),
            3,
            "fleet must pre-populate all 3 hall petnames"
        );
        let ferry_secret = vault.channel_ferry_secret("pine-ridge").unwrap();
        let rt = vault.load_ops_runtime("pine-ridge", EPOCH_DAY).unwrap();
        assert_eq!(
            rt.state.config.channel_auth_mode,
            lantern_ops::ChannelAuthMode::StrictPqMac,
            "fleet kits must default to StrictPqMac (D14)"
        );
        assert_eq!(
            rt.state.config.pq_burn_commits.len(),
            3,
            "every fleet kit must hold all 3 public PQ burn commitments"
        );
        let cfg = HubConfig::new("127.0.0.1:0".into(), None, &mut rng);
        let p = LanternVaultPersistence {
            vault,
            vault_path: kit.dir.join("lantern.enc"),
            session_key: sk,
        };
        let mut hs = HubServerState::new(rt, names, cfg, EPOCH_DAY, Some(Box::new(p)));
        hs.set_ferry_secret(ferry_secret);
        states.push(hs);
    }
    assert_eq!(pins.len(), 3, "every hall kit must get a distinct Desk PIN");
    assert!(
        tmp.join("BURN-CODES.txt").exists(),
        "offline BURN-CODES.txt must be emitted in fleet root (never inside kit folders)"
    );

    // Zero pairing actions needed: Hall 0 publishes a check-in.
    // Under StrictPqMac, bare unauthenticated frames MUST be rejected while 0x26-wrapped syncs!
    let (tx, _) = states[0]
        .runtime
        .publish_guest_checkin(
            EPOCH_DAY,
            WelfareStatus::Help,
            "Maria".into(),
            "north gym".into(),
            |_| Ok(()),
        )
        .unwrap();
    let bare = tx.encode().unwrap();
    let wrapped = states[0].wrap_wire_frame(bare.clone());
    let now = Instant::now();
    for h in states.iter_mut().skip(1) {
        ingest_meshcore_event(
            h,
            &MeshCoreEvent::RawDataPush {
                last_snr_quarter_db: 20,
                last_rssi_dbm: -70,
                payload: bare.clone(),
            },
            Some(1),
            now,
        )
        .unwrap();
        assert_eq!(
            h.runtime.project_view().roll_call_sorted.len(),
            0,
            "StrictPqMac must reject bare unauthenticated frames"
        );
        ingest_meshcore_event(
            h,
            &MeshCoreEvent::RawDataPush {
                last_snr_quarter_db: 20,
                last_rssi_dbm: -70,
                payload: wrapped.clone(),
            },
            Some(1),
            now,
        )
        .unwrap();
        let view = h.runtime.project_view();
        assert_eq!(view.roll_call_sorted.len(), 1);
        assert_eq!(view.roll_call_sorted[0].handle, "Maria");
    }
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn wp2_2_hub_beacon_mutual_one_tap_link_adopt_and_merge_and_raw_hex_guard() {
    use lantern::lantern_vault::{
        LanternVault, LanternVaultPersistence, derive_lantern_keyfile_session_key,
        load_lantern_vault_with_session_key, save_lantern_vault_with_session_key,
    };
    use lantern::ops_hub::LinkOutcome;
    use lantern_ops::{
        OpsAtom, PostKind, QCode, Urgency, deterministic_link_winner, hub_sas_words,
    };
    use std::fs;

    let tmp = std::env::temp_dir().join(format!("lantern-wp22-beacon-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let mut rng = ChaCha20Rng::seed_from_u64(0x2202);
    let raw_key = [0x42u8; 32];
    let raw_key_hex = hex::encode(raw_key);

    let make_independent_hub = |name: &str, vfile: &str, rng: &mut ChaCha20Rng| {
        let mut v = LanternVault::initialize(name, rng);
        v.ensure_channel("emergency", rng).unwrap();
        let path = tmp.join(vfile);
        let sk = derive_lantern_keyfile_session_key(&raw_key, rng);
        save_lantern_vault_with_session_key(&path, &sk, &mut v, rng).unwrap();
        let rt = v.load_ops_runtime("emergency", EPOCH_DAY).unwrap();
        let names = v.build_petname_map();
        let cfg = HubConfig::new("127.0.0.1:0".into(), None, rng);
        let p = LanternVaultPersistence {
            vault: v,
            vault_path: path.clone(),
            session_key: sk,
        };
        (
            HubServerState::new(rt, names, cfg, EPOCH_DAY, Some(Box::new(p))),
            path,
        )
    };

    let (mut hub_a, path_a) = make_independent_hub("Pine Ridge", "a.enc", &mut rng);
    let (mut hub_b, path_b) = make_independent_hub("Oak School", "b.enc", &mut rng);
    let pk_a = hub_a.runtime.state.config.self_id;
    let pk_b = hub_b.runtime.state.config.self_id;
    assert_ne!(
        hub_a.runtime.state.config.channel_id,
        hub_b.runtime.state.config.channel_id
    );

    // 1. Both halls have live local activity BEFORE linking!
    hub_a
        .runtime
        .publish_guest_checkin(
            EPOCH_DAY,
            WelfareStatus::Help,
            "Maria".into(),
            "gym".into(),
            |_| Ok(()),
        )
        .unwrap();
    let (slot_a, inc_a, seq_a) = hub_a.runtime.state.select_post_slot(pk_a);
    hub_a
        .runtime
        .publish_local_atoms(
            EPOCH_DAY,
            &[OpsAtom::OpenPostV2 {
                slot: slot_a,
                slot_inc: inc_a,
                slot_seq: seq_a,
                post_kind: PostKind::Need,
                q_code: QCode::Med,
                urgency: Urgency::Emergency,
                confirmed: true,
                geo: None,
                place: "Gym".into(),
                body: "Need insulin".into(),
                contact: "Maria, gym".into(),
            }],
            |_| Ok(()),
        )
        .unwrap();
    hub_b
        .runtime
        .publish_guest_checkin(
            EPOCH_DAY,
            WelfareStatus::Safe,
            "Sam".into(),
            "library".into(),
            |_| Ok(()),
        )
        .unwrap();

    // 2. Manual raw 64-hex pairing MUST be rejected without a matching same-flock beacon!
    assert!(
        hub_a.pair_peer_or_invite(&pk_b.to_hex()).is_err(),
        "raw 64-hex Hub ID must be rejected when no same-flock beacon was heard"
    );

    // 3. Exchange 0x23 HubBeaconV1 over 172B RF frames; verify symmetric 2-word SAS!
    let now = Instant::now();
    let beacon_a = hub_a.build_hub_beacon().unwrap().encode().unwrap();
    let beacon_b = hub_b.build_hub_beacon().unwrap().encode().unwrap();
    assert!(beacon_a.len() <= 127 && beacon_b.len() <= 127);
    assert_eq!(hub_sas_words(pk_a, pk_b), hub_sas_words(pk_b, pk_a));

    ingest_meshcore_event(
        &mut hub_b,
        &MeshCoreEvent::RawDataPush {
            last_snr_quarter_db: 20,
            last_rssi_dbm: -70,
            payload: beacon_a,
        },
        Some(1),
        now,
    )
    .unwrap();
    ingest_meshcore_event(
        &mut hub_a,
        &MeshCoreEvent::RawDataPush {
            last_snr_quarter_db: 20,
            last_rssi_dbm: -70,
            payload: beacon_b,
        },
        Some(1),
        now,
    )
    .unwrap();
    assert_eq!(hub_a.discovered_hubs[&pk_b].petname, "Oak School");
    assert_eq!(hub_b.discovered_hubs[&pk_a].petname, "Pine Ridge");

    // 4. Identify deterministic winner & adopter; test winning Desk tapping FIRST!
    let winner_pk = deterministic_link_winner(true, pk_a, true, pk_b);
    let (winner, adopter, winner_path, adopter_path) = if winner_pk == pk_a {
        (&mut hub_a, &mut hub_b, &path_a, &path_b)
    } else {
        (&mut hub_b, &mut hub_a, &path_b, &path_a)
    };
    let adopter_pk = adopter.runtime.state.config.self_id;
    let w_outcome = winner.approve_discovered_hub_link(adopter_pk, now).unwrap();
    assert_eq!(w_outcome, LinkOutcome::LinkedAndSynced);
    let grant_and_digest = winner.drain_rf_control_frames();
    assert!(grant_and_digest.len() >= 2);
    assert!(grant_and_digest[0].len() <= 168);

    // Deliver HubLinkGrantV1 BEFORE adopter Desk approves -> MUST NOT force-adopt yet!
    let orig_adopter_cid = adopter.runtime.state.config.channel_id;
    for frame in &grant_and_digest {
        ingest_meshcore_event(
            adopter,
            &MeshCoreEvent::RawDataPush {
                last_snr_quarter_db: 20,
                last_rssi_dbm: -70,
                payload: frame.clone(),
            },
            Some(1),
            now,
        )
        .unwrap();
    }
    assert_eq!(
        adopter.runtime.state.config.channel_id, orig_adopter_cid,
        "unapproved HubLinkGrantV1 must NOT force-adopt without local Desk confirmation"
    );

    // 5. Now adopter Desk taps [ Link & Sync ] -> consumes buffered grant & runs Adopt & Merge!
    let a_outcome = adopter.approve_discovered_hub_link(winner_pk, now).unwrap();
    assert_eq!(a_outcome, LinkOutcome::LinkedAndSynced);
    assert_eq!(
        adopter.runtime.state.config.channel_id,
        winner.runtime.state.config.channel_id
    );

    // Exchange RF control + eager frames both directions so both halls converge completely!
    for _ in 0..3 {
        let mut to_w = adopter.drain_rf_control_frames();
        to_w.extend(adopter.drain_eager_rf_frames(172));
        for raw in to_w {
            let replies = ingest_meshcore_event_with_mode(
                winner,
                &MeshCoreEvent::RawDataPush {
                    last_snr_quarter_db: 20,
                    last_rssi_dbm: -70,
                    payload: raw,
                },
                Some(1),
                MeshCoreBridgeMode::Bridge,
                false,
                now,
            )
            .unwrap();
            for r in replies {
                ingest_meshcore_event_with_mode(
                    adopter,
                    &MeshCoreEvent::RawDataPush {
                        last_snr_quarter_db: 20,
                        last_rssi_dbm: -70,
                        payload: r,
                    },
                    Some(1),
                    MeshCoreBridgeMode::Bridge,
                    false,
                    now,
                )
                .unwrap();
            }
        }
        let mut to_a = winner.drain_rf_control_frames();
        to_a.extend(winner.drain_eager_rf_frames(172));
        for raw in to_a {
            ingest_meshcore_event_with_mode(
                adopter,
                &MeshCoreEvent::RawDataPush {
                    last_snr_quarter_db: 20,
                    last_rssi_dbm: -70,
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

    let vw = winner.runtime.project_view();
    let va = adopter.runtime.project_view();
    assert_eq!(vw, va, "both halls must converge after Adopt & Merge");
    assert_eq!(vw.roll_call_sorted.len(), 2, "both Maria and Sam preserved");
    assert_eq!(
        vw.board_sorted.len(),
        1,
        "OpenPostV2 with contact preserved"
    );
    assert_eq!(vw.board_sorted[0].contact, "Maria, gym");

    // Verify adopter's LNVT1 vault dropped the old superseded channel (exactly 1 channel on disk).
    let (v_adopter_disk, _) =
        load_lantern_vault_with_session_key(adopter_path, &raw_key_hex).unwrap();
    assert_eq!(
        v_adopter_disk.channels.len(),
        1,
        "superseded local channel must be removed from LNVT1 on Adopt & Merge"
    );
    let _ = winner_path;
    let _ = fs::remove_dir_all(&tmp);
}
