//! Round 2 Field & Hardware-Fault Deterministic Simulation & Regression Suite (`dst_field_resilience.rs`)
//!
//! Verifies rural blackout & hardware-fault hardening across standalone `lantern`:
//! - **R2-S1 (Shared Single Rural Radio Proxy Check-Ins):** `5` rural neighbors + cabin host check
//!   in via one MeshCore radio (`@Name`, `FOR Name:`, `FOR Name`, `[Name]` on `ch0` + contact DM),
//!   each keeping an independent Roll Call slot that updates in-place across `.guests` restarts.
//! - **R2-S2 (Multi-Repeater `NEED`/`OFFER` Echo Dedup on Same Hub):** One citizen `NEED` echoed
//!   across `3` hilltop solar repeaters (`0s`, `1s`, `4s`, `9s`) opens `1` Board slot (not `4`),
//!   while genuine re-posts after `Close` still open cleanly.
//! - **R2-S3 (Hub Battery Death, Honest `500` WAL Brownout, `1x` Commit `fsync`, `0` Dup Writes & `C4`):**
//!   Verifies single-`fsync` commits, `500` error on `DiskCommitFail` (never silent `303`), `0`
//!   redundant SD-card `fsync`s on duplicate overheard packets, `C4` backup-restore auto-bump,
//!   and returning browser cookie survival.
//! - **R2-S4 (Dead-RTC Raspberry Pi Reboot + Midnight Rollover):** Off-grid Pi booting at stale
//!   image date (`20,209` vs `epoch_floor = 20,790`) stamps `ClockBadge::Unverified` (`Date unknown`)
//!   instead of fabricating `"581d ago"`, then heals via `observe_wall_epoch` once clock recovers.
//! - **R2-S5 (Open Phone Browser Tabs Across Battery Swap):** Vault-keyed CSRF token allows `10/10`
//!   open resident phone forms to submit cleanly after a Hub battery swap while rejecting bad nonces.
//! - **R2-S6 (USB Radio Hot-Unplug, Dead-Battery Boot & Mid-Frame Brownout Reconnect):** Drives
//!   production `MeshCoreSerialSession` over a simulated `MeshSerialIo` port through brownout +
//!   unplug (`!is_healthy()` -> `RadioLink::Down`) + clean reconnect (`AppStart` + `250ms` digest).
//! - **R2-S7 (Live Desk HTTP `.bfferry` Sync + `<vault>.lock` Clobber Guard):** Bidirectional
//!   `GET /desk/ferry.bfferry` + `multipart/form-data` `POST /desk/ferry` between live mountain Hubs
//!   (triggering eager RF + UDP relay on import) + `VaultFileLock` preventing offline clobbers.
//! - **R2-S8 (Rural Walk-Up Surge — 40 Neighbors vs 32 Guest Slots):** `16/16` `HELP` rows survive.

use std::collections::VecDeque;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use lantern::hub_access::DeskPin;
use lantern::lantern_vault::{
    LanternVault, LanternVaultPersistence, derive_lantern_session_key_for_test,
    load_lantern_vault_with_session_key_for_test, save_lantern_vault_with_session_key,
};
use lantern::ops_hub::{
    HubConfig, HubServerState, MeshCoreBridgeMode, MeshCoreSerialParams, MeshCoreSerialSession,
    MeshSerialIo, RadioLink, SerialPollOutcome, allow_peer_in_vault, export_peer_invite_from_vault,
    handle_http_stream, ingest_meshcore_event_with_mode, join_vault_with_peer_invite,
};
use lantern::ops_runtime::{OpsPersistence, OpsRuntime, OpsRuntimeError};
use lantern::vault_container::VaultFileLock;
use lantern_meshcore::meshcore::{MAX_RAW_PAYLOAD_LEN, MeshCoreEvent};
use lantern_ops::{
    ClockBadge, OpsAlarmReason, OpsAtom, OpsState, OpsWireFrame, PostKind, WelfareStatus,
    compute_repair_ops, compute_sync_digest,
};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const DAY_ACTIVE: u32 = 20_790;
const DAY_STALE_PI_IMAGE: u32 = 20_209; // ~581 days behind DAY_ACTIVE (no-RTC Pi image date)

struct CountingPersistence {
    inner: LanternVaultPersistence,
    pending_writes: Arc<Mutex<usize>>,
    sync_writes: Arc<Mutex<usize>>,
}

impl OpsPersistence for CountingPersistence {
    fn save_pending_ops(
        &mut self,
        flock_id_hex: &str,
        pending: &OpsState,
    ) -> Result<(), OpsRuntimeError> {
        *self.pending_writes.lock().unwrap() += 1;
        self.inner.save_pending_ops(flock_id_hex, pending)
    }

    fn sync_runtime(&mut self, runtime: &OpsRuntime) -> Result<(), OpsRuntimeError> {
        *self.sync_writes.lock().unwrap() += 1;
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

fn temp_test_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "lantern-dst-r2-{tag}-{}-{}",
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

type BootedHub = (
    Arc<Mutex<HubServerState>>,
    Arc<Mutex<usize>>,
    Arc<Mutex<usize>>,
);

fn boot_hub_from_disk(
    vault_path: &Path,
    passphrase: &str,
    channel: &str,
    observed_epoch: u32,
    desk_pin: Option<DeskPin>,
    rng: &mut ChaCha20Rng,
) -> BootedHub {
    let (vault, session_key) =
        load_lantern_vault_with_session_key_for_test(vault_path, passphrase).expect("load vault");
    let rt = vault
        .load_ops_runtime(channel, observed_epoch)
        .expect("load runtime");
    let petnames = vault.build_petname_map();
    let mut cfg = HubConfig::new("127.0.0.1:0".into(), None, rng);
    cfg.set_csrf_secret(vault.derive_hub_csrf_secret(channel).expect("derive csrf"));
    cfg.desk_pin = desk_pin;
    let ferry_secret = vault.channel_ferry_secret(channel).expect("ferry secret");
    let pending_writes = Arc::new(Mutex::new(0usize));
    let sync_writes = Arc::new(Mutex::new(0usize));
    let persistence: Box<dyn OpsPersistence> = Box::new(CountingPersistence {
        inner: LanternVaultPersistence {
            vault,
            vault_path: vault_path.to_path_buf(),
            session_key,
        },
        pending_writes: Arc::clone(&pending_writes),
        sync_writes: Arc::clone(&sync_writes),
    });
    let mut hub = HubServerState::new(rt, petnames, cfg, observed_epoch, Some(persistence));
    hub.set_ferry_secret(ferry_secret);
    hub.persist_ownership_next_to(vault_path)
        .expect("load ownership");
    (Arc::new(Mutex::new(hub)), pending_writes, sync_writes)
}

async fn send_http_raw(
    hub: &Arc<Mutex<HubServerState>>,
    client_ip_last_octet: u8,
    method: &str,
    path: &str,
    content_type: Option<&str>,
    cookie: Option<&str>,
    body: &[u8],
) -> (u16, String, Vec<u8>) {
    let cookie_hdr = cookie
        .map(|c| format!("Cookie: {c}\r\n"))
        .unwrap_or_default();
    let mut head = if body.is_empty() && content_type.is_none() {
        format!("{method} {path} HTTP/1.1\r\nHost: lantern.local\r\n{cookie_hdr}\r\n").into_bytes()
    } else {
        let ct = content_type.unwrap_or("application/x-www-form-urlencoded");
        format!(
            "{method} {path} HTTP/1.1\r\nHost: lantern.local\r\nContent-Type: {ct}\r\nContent-Length: {}\r\n{cookie_hdr}\r\n",
            body.len()
        )
        .into_bytes()
    };
    head.extend_from_slice(body);

    let (mut client, server) = tokio::io::duplex(256 * 1024);
    let st = Arc::clone(hub);
    let ip = IpAddr::V4(Ipv4Addr::new(10, 20, 0, client_ip_last_octet));
    let srv = tokio::spawn(async move {
        handle_http_stream(server, ip, st).await;
    });
    client.write_all(&head).await.unwrap();
    client.shutdown().await.unwrap();
    let mut resp = Vec::new();
    client.read_to_end(&mut resp).await.unwrap();
    srv.await.unwrap();

    let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let hdr = String::from_utf8_lossy(&resp[..split]).into_owned();
    let resp_body = resp[split + 4..].to_vec();
    let code: u16 = hdr
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (code, hdr, resp_body)
}

async fn send_http(
    hub: &Arc<Mutex<HubServerState>>,
    client_ip_last_octet: u8,
    method: &str,
    path: &str,
    cookie: Option<&str>,
    body: &str,
) -> (u16, String, String) {
    let ct = (!body.is_empty()).then_some("application/x-www-form-urlencoded");
    let (code, hdr, bytes) = send_http_raw(
        hub,
        client_ip_last_octet,
        method,
        path,
        ct,
        cookie,
        body.as_bytes(),
    )
    .await;
    (code, hdr, String::from_utf8_lossy(&bytes).into_owned())
}

fn extract_csrf_from_html(html: &str) -> String {
    let needle = "name=csrf value=\"";
    if let Some(idx) = html.find(needle) {
        let rest = &html[idx + needle.len()..];
        return rest.split('"').next().unwrap_or("").to_string();
    }
    let needle_unquoted = "name=csrf value=";
    if let Some(idx) = html.find(needle_unquoted) {
        let rest = &html[idx + needle_unquoted.len()..];
        return rest
            .split(|c: char| c.is_whitespace() || c == '>')
            .next()
            .unwrap_or("")
            .trim_matches('"')
            .to_string();
    }
    panic!("csrf hidden input not found in HTML");
}

fn extract_cookie_pair(headers: &str, name: &str) -> Option<String> {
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

fn extract_location(headers: &str) -> Option<String> {
    for line in headers.lines() {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("location")
        {
            return Some(v.trim().to_string());
        }
    }
    None
}

// ============================================================================
// R2-S1: Multiple Rural Neighbors Checking In via ONE Shared Radio
// ============================================================================

#[test]
fn dst_r2_s1_shared_single_radio_neighbor_walkups() {
    let dir = temp_test_dir("s1-shared-radio");
    let mut rng = ChaCha20Rng::seed_from_u64(2026_0201);
    let pass = "rural-hub-pass";
    let sk = derive_lantern_session_key_for_test(pass, &mut rng).unwrap();
    let mut vault = LanternVault::initialize("ValleyHub", &mut rng);
    vault.ensure_channel("valley", &mut rng).unwrap();
    let vpath = dir.join("lantern.enc");
    save_lantern_vault_with_session_key(&vpath, &sk, &mut vault, &mut rng).unwrap();

    let t0 = Instant::now();
    {
        let (hub, _, _) = boot_hub_from_disk(&vpath, pass, "valley", DAY_ACTIVE, None, &mut rng);

        // Cabin owner (`BobCabin`) checks in for himself AND 5 walk-up neighbors using all
        // supported natural proxy syntaxes (`FOR Name:`, `FOR Name`, `@Name`, `[Name]`):
        let walkup_msgs = [
            "BobCabin: SAFE for now, woodstove lit",
            "BobCabin: SAFE FOR Sam kids ok, generator running",
            "BobCabin: FOR Maria: HELP insulin running out tonight",
            "BobCabin: @Tom SAFE road clear to bridge",
            "BobCabin: HELP @Elena tree on roof, need tarp",
            "BobCabin: [Chen] AWAY heading to county shelter",
        ];

        {
            let mut g = hub.lock().unwrap();
            for (i, msg) in walkup_msgs.iter().enumerate() {
                ingest_meshcore_event_with_mode(
                    &mut g,
                    &MeshCoreEvent::ChannelMsgRecv {
                        channel_idx: 0,
                        path_len: 1,
                        txt_type: 0,
                        timestamp: 1_700_000_000 + i as u32,
                        text: (*msg).to_string(),
                    },
                    Some(0),
                    MeshCoreBridgeMode::Bridge,
                    true,
                    t0 + Duration::from_secs(i as u64 * 10),
                )
                .unwrap();
            }
        }

        let view = hub.lock().unwrap().project_deduped_view();
        let help_handles: Vec<&str> = view
            .roll_call_sorted
            .iter()
            .filter(|r| r.status == WelfareStatus::Help)
            .map(|r| r.handle.as_str())
            .collect();
        assert_eq!(
            view.roll_call_sorted.len(),
            6,
            "BobCabin + 5 walk-up neighbors must each hold an independent Roll Call row"
        );
        assert_eq!(
            help_handles.len(),
            2,
            "both Maria and Elena HELP emergencies must survive"
        );
        assert!(help_handles.contains(&"Maria"));
        assert!(help_handles.contains(&"Elena"));
        let bob_row = view
            .roll_call_sorted
            .iter()
            .find(|r| r.handle == "BobCabin")
            .expect("BobCabin own row");
        assert_eq!(bob_row.note, "for now, woodstove lit");

        // Also test direct ContactMsgRecv (DM from one shared radio for two relatives):
        {
            let mut g = hub.lock().unwrap();
            let pk_prefix = [0xAA, 0xBB, 0xCC, 0x11, 0x22, 0x33];
            for (i, dm) in [
                "HELP [Grandpa] O2 concentrator battery low",
                "SAFE [Auntie Rose] warm by woodstove",
            ]
            .iter()
            .enumerate()
            {
                ingest_meshcore_event_with_mode(
                    &mut g,
                    &MeshCoreEvent::ContactMsgRecv {
                        pubkey_prefix: pk_prefix,
                        path_len: 1,
                        txt_type: 0,
                        timestamp: 1_700_000_100 + i as u32,
                        text: (*dm).to_string(),
                    },
                    Some(0),
                    MeshCoreBridgeMode::Bridge,
                    true,
                    t0 + Duration::from_secs(100 + i as u64 * 10),
                )
                .unwrap();
            }
        }
        assert_eq!(
            hub.lock()
                .unwrap()
                .project_deduped_view()
                .roll_call_sorted
                .len(),
            8
        );
    }

    // Cold-reboot Hub from `.guests` on disk:
    // 1. Under D9 monotonic HELP protection, an unauthenticated `ChannelMsgRecv` `SAFE` for Maria
    //    MUST NOT overwrite Maria's active `HELP` row (it allocates a separate non-HELP row).
    // 2. A pubkey-authenticated `ContactMsgRecv` DM for Grandpa DOES resolve Grandpa `HELP -> SAFE`!
    let (hub_rebooted, _, _) =
        boot_hub_from_disk(&vpath, pass, "valley", DAY_ACTIVE, None, &mut rng);
    {
        let mut g = hub_rebooted.lock().unwrap();
        ingest_meshcore_event_with_mode(
            &mut g,
            &MeshCoreEvent::ChannelMsgRecv {
                channel_idx: 0,
                path_len: 1,
                txt_type: 0,
                timestamp: 1_700_000_500,
                text: "BobCabin: SAFE @Maria insulin delivered".to_string(),
            },
            Some(0),
            MeshCoreBridgeMode::Bridge,
            true,
            t0 + Duration::from_secs(600),
        )
        .unwrap();
        ingest_meshcore_event_with_mode(
            &mut g,
            &MeshCoreEvent::ContactMsgRecv {
                pubkey_prefix: [0xAA, 0xBB, 0xCC, 0x11, 0x22, 0x33],
                path_len: 1,
                txt_type: 0,
                timestamp: 1_700_000_510,
                text: "SAFE [Grandpa] spare O2 battery hooked up".to_string(),
            },
            Some(0),
            MeshCoreBridgeMode::Bridge,
            true,
            t0 + Duration::from_secs(610),
        )
        .unwrap();
    }
    let after_view = hub_rebooted.lock().unwrap().project_deduped_view();
    assert_eq!(after_view.roll_call_sorted.len(), 9);
    let maria_help = after_view
        .roll_call_sorted
        .iter()
        .find(|r| r.handle == "Maria" && r.status == WelfareStatus::Help)
        .expect("Maria HELP must remain protected against unauthenticated channel SAFE");
    assert_eq!(maria_help.note, "insulin running out tonight");
    let grandpa = after_view
        .roll_call_sorted
        .iter()
        .find(|r| r.handle == "Grandpa")
        .unwrap();
    assert_eq!(grandpa.status, WelfareStatus::Safe);
    assert_eq!(grandpa.note, "spare O2 battery hooked up");
    let remaining_help = after_view
        .roll_call_sorted
        .iter()
        .filter(|r| r.status == WelfareStatus::Help)
        .count();
    assert_eq!(remaining_help, 2, "Elena and Maria HELP rows stay intact");

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// R2-S2: Multi-Repeater Echo Storm of Stock-Radio `NEED` / `OFFER` on Same Hub
// ============================================================================

#[test]
fn dst_r2_s2_repeater_echo_duplicate_aid_posts_on_same_hub() {
    let dir = temp_test_dir("s2-repeater-echo");
    let mut rng = ChaCha20Rng::seed_from_u64(2026_0202);
    let pass = "repeater-pass";
    let sk = derive_lantern_session_key_for_test(pass, &mut rng).unwrap();
    let mut vault = LanternVault::initialize("RidgeHub", &mut rng);
    vault.ensure_channel("ridge", &mut rng).unwrap();
    let vpath = dir.join("lantern.enc");
    save_lantern_vault_with_session_key(&vpath, &sk, &mut vault, &mut rng).unwrap();

    let (hub, _, _) = boot_hub_from_disk(&vpath, pass, "ridge", DAY_ACTIVE, None, &mut rng);
    let t0 = Instant::now();

    // Ana transmits ONCE on ch0; direct path + 3 hilltop repeaters deliver the exact same ch0
    // message 0s, 1s, 4s, and 9s later.
    for (hop, delay_s) in [(0u8, 0u64), (1, 1), (2, 4), (3, 9)] {
        let mut g = hub.lock().unwrap();
        ingest_meshcore_event_with_mode(
            &mut g,
            &MeshCoreEvent::ChannelMsgRecv {
                channel_idx: 0,
                path_len: hop,
                txt_type: 0,
                timestamp: 1_700_000_500,
                text: "Ana: NEED MED pediatric amoxicillin".to_string(),
            },
            Some(0),
            MeshCoreBridgeMode::Bridge,
            true,
            t0 + Duration::from_secs(delay_s),
        )
        .unwrap();
    }

    let view = hub.lock().unwrap().project_deduped_view();
    let open_needs: Vec<_> = view
        .board_sorted
        .iter()
        .filter(|p| p.post_kind == PostKind::Need)
        .collect();
    assert_eq!(
        open_needs.len(),
        1,
        "repeater echoes of one citizen NEED must not duplicate Board slots on the same Hub"
    );

    // Close the post, then Ana genuinely re-posts 30s later -> must NOT be suppressed once closed!
    let target = open_needs[0].clone();
    {
        let mut g = hub.lock().unwrap();
        let close_atom = OpsAtom::ClosePost {
            target_author: target.key.author,
            slot: target.key.slot,
            slot_inc: target.slot_inc,
            slot_seq: target.slot_seq,
        };
        let (_, _) = g
            .runtime
            .publish_local_atoms(DAY_ACTIVE, &[close_atom], |_| Ok(()))
            .unwrap();
        let accepted = ingest_meshcore_event_with_mode(
            &mut g,
            &MeshCoreEvent::ChannelMsgRecv {
                channel_idx: 0,
                path_len: 1,
                txt_type: 0,
                timestamp: 1_700_000_530,
                text: "Ana: NEED MED pediatric amoxicillin".to_string(),
            },
            Some(0),
            MeshCoreBridgeMode::Bridge,
            true,
            t0 + Duration::from_secs(30),
        )
        .unwrap();
        let _ = accepted;
    }
    let reopened_view = hub.lock().unwrap().project_deduped_view();
    assert!(
        reopened_view
            .board_sorted
            .iter()
            .any(|p| p.unanswered_need_top && p.body.contains("amoxicillin")),
        "genuine re-post after Close must re-open cleanly"
    );

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// R2-S3: Hub Battery Death, Honest 500 WAL Brownout, 1x Commit Fsync & C4 Restore
// ============================================================================

#[tokio::test]
async fn dst_r2_s3_hub_battery_death_crash_points_and_c4_restore() {
    let dir = temp_test_dir("s3-battery-crash");
    let mut rng = ChaCha20Rng::seed_from_u64(2026_0203);
    let pass_a = "hub-a-pass";
    let pass_b = "hub-b-pass";
    let sk_a = derive_lantern_session_key_for_test(pass_a, &mut rng).unwrap();
    let sk_b = derive_lantern_session_key_for_test(pass_b, &mut rng).unwrap();

    let mut vault_a = LanternVault::initialize("HubA", &mut rng);
    vault_a.ensure_channel("shelter", &mut rng).unwrap();
    let (_pk_a, invite) = export_peer_invite_from_vault(&vault_a, "shelter").unwrap();

    let mut vault_b = LanternVault::initialize("HubB", &mut rng);
    let (pk_b, _) = join_vault_with_peer_invite(&mut vault_b, &invite).unwrap();
    allow_peer_in_vault(&mut vault_a, "shelter", &pk_b.to_hex()).unwrap();

    let vpath_a = dir.join("hub_a.enc");
    let vpath_b = dir.join("hub_b.enc");
    save_lantern_vault_with_session_key(&vpath_a, &sk_a, &mut vault_a, &mut rng).unwrap();
    save_lantern_vault_with_session_key(&vpath_b, &sk_b, &mut vault_b, &mut rng).unwrap();

    // 1. Boot Hub A, write 1 check-in + 1 post -> verify single-fsync per commit (0 redundant sync_writes).
    let (hub_a, pending_w, sync_w) =
        boot_hub_from_disk(&vpath_a, pass_a, "shelter", DAY_ACTIVE, None, &mut rng);
    let (_, _, home_html) = send_http(&hub_a, 11, "GET", "/", None, "").await;
    let csrf_a1 = extract_csrf_from_html(&home_html);

    let (code1, hdr1, _) = send_http(
        &hub_a,
        11,
        "POST",
        "/checkin",
        None,
        &format!("csrf={csrf_a1}&handle=Maya&status=help&note=wheelchair+battery"),
    )
    .await;
    assert_eq!(code1, 303);
    let maya_cookie = extract_cookie_pair(&hdr1, "bf_id").expect("bf_id cookie");

    let (code2, _, _) = send_http(
        &hub_a,
        11,
        "POST",
        "/post",
        Some(&maya_cookie),
        &format!("csrf={csrf_a1}&kind=need&code=pwr&text=12V+charger"),
    )
    .await;
    assert_eq!(code2, 303);

    assert_eq!(*pending_w.lock().unwrap(), 2, "each commit writes WAL once");
    assert_eq!(
        *sync_w.lock().unwrap(),
        0,
        "redundant back-to-back second vault fsync must be eliminated"
    );

    let backup_bytes = fs::read(&vpath_a).unwrap();

    // 2. Test P4 WAL `DiskCommitFail` (simulated battery voltage brownout / full SD card):
    // MUST roll back memory AND return HTTP 500 (never lie with 303 See Other!).
    {
        let mut g = hub_a.lock().unwrap();
        g.runtime.inject_disk_fail_next = true;
    }
    let (code_fail, _, body_fail) = send_http(
        &hub_a,
        12,
        "POST",
        "/checkin",
        None,
        &format!("csrf={csrf_a1}&handle=Ghost&status=safe&note=brownout"),
    )
    .await;
    assert_eq!(
        code_fail, 500,
        "WAL disk failure must return HTTP 500 rather than silent 303: {body_fail}"
    );
    assert!(
        !hub_a
            .lock()
            .unwrap()
            .project_deduped_view()
            .roll_call_sorted
            .iter()
            .any(|r| r.handle == "Ghost")
    );

    // 3. Advance Hub A to seq=4 and sync all ops to Hub B.
    for name in ["Noah", "Priya"] {
        let (c, _, _) = send_http(
            &hub_a,
            13,
            "POST",
            "/checkin",
            None,
            &format!("csrf={csrf_a1}&handle={name}&status=safe&note=ok"),
        )
        .await;
        assert_eq!(c, 303);
    }

    let (hub_b, b_pending_w, b_sync_w) =
        boot_hub_from_disk(&vpath_b, pass_b, "shelter", DAY_ACTIVE, None, &mut rng);
    let t0 = Instant::now();
    let ops_from_a: Vec<_> = hub_a
        .lock()
        .unwrap()
        .runtime
        .state
        .committed
        .op_log
        .values()
        .cloned()
        .collect();
    for tx in &ops_from_a {
        hub_b
            .lock()
            .unwrap()
            .ingest_signed_tx(tx.clone(), t0)
            .unwrap();
    }

    // Re-deliver duplicate overheard packets -> MUST cause ZERO disk writes!
    let before_dup_pending = *b_pending_w.lock().unwrap();
    let before_dup_sync = *b_sync_w.lock().unwrap();
    for tx in &ops_from_a {
        let added = hub_b
            .lock()
            .unwrap()
            .ingest_signed_tx(tx.clone(), t0)
            .unwrap();
        assert!(!added);
    }
    assert_eq!(
        *b_pending_w.lock().unwrap() - before_dup_pending,
        0,
        "duplicate overheard packets must perform zero WAL writes"
    );
    assert_eq!(
        *b_sync_w.lock().unwrap() - before_dup_sync,
        0,
        "duplicate overheard packets must perform zero vault sync writes"
    );

    // 4. Hard power-cut Hub A + restore older SD backup (`seq=2`) -> verify C4 recovery!
    drop(hub_a);
    fs::write(&vpath_a, &backup_bytes).unwrap();
    let (hub_a_restored, _, _) =
        boot_hub_from_disk(&vpath_a, pass_a, "shelter", DAY_ACTIVE, None, &mut rng);
    let digest_a = compute_sync_digest(&hub_a_restored.lock().unwrap().runtime.state, 77);
    let repairs_from_b = compute_repair_ops(&hub_b.lock().unwrap().runtime.state, &digest_a);
    for tx in repairs_from_b {
        hub_a_restored
            .lock()
            .unwrap()
            .ingest_signed_tx(tx, t0 + Duration::from_secs(5))
            .unwrap();
    }
    {
        let g = hub_a_restored.lock().unwrap();
        assert_eq!(g.runtime.state.committed.local_inc, 2);
        assert_eq!(g.runtime.state.committed.local_seq, 0);
        assert!(
            g.runtime
                .alarms
                .contains(&OpsAlarmReason::IncarnationAutoBumped)
        );
    }

    // Maya's browser cookie + pre-swap CSRF token BOTH survive across reboot!
    let (_, _, home_after) =
        send_http(&hub_a_restored, 11, "GET", "/", Some(&maya_cookie), "").await;
    assert!(home_after.contains("action=/close"));
    let (c_upd, _, _) = send_http(
        &hub_a_restored,
        11,
        "POST",
        "/checkin",
        Some(&maya_cookie),
        &format!("csrf={csrf_a1}&handle=Maya&status=safe&note=charged+up"),
    )
    .await;
    assert_eq!(c_upd, 303);

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// R2-S4: Dead-RTC Raspberry Pi Reboot + Dynamic Clock Healing Across Midnight
// ============================================================================

#[tokio::test]
async fn dst_r2_s4_dead_rtc_raspberry_pi_reboot_clock_regress() {
    let dir = temp_test_dir("s4-dead-rtc");
    let mut rng = ChaCha20Rng::seed_from_u64(2026_0204);
    let pass = "pi-rtc-pass";
    let sk = derive_lantern_session_key_for_test(pass, &mut rng).unwrap();
    let mut vault = LanternVault::initialize("PiShelter", &mut rng);
    vault.ensure_channel("camp", &mut rng).unwrap();
    let vpath = dir.join("pi.enc");
    save_lantern_vault_with_session_key(&vpath, &sk, &mut vault, &mut rng).unwrap();

    // Boot 1: Pi has known date DAY_ACTIVE (20,790), writes an initial check-in, then battery dies.
    {
        let (hub1, _, _) = boot_hub_from_disk(&vpath, pass, "camp", DAY_ACTIVE, None, &mut rng);
        let (_, _, html) = send_http(&hub1, 21, "GET", "/", None, "").await;
        let csrf = extract_csrf_from_html(&html);
        let (code, _, _) = send_http(
            &hub1,
            21,
            "POST",
            "/checkin",
            None,
            &format!("csrf={csrf}&handle=BeforeSwap&status=safe&note=day1"),
        )
        .await;
        assert_eq!(code, 303);
    }

    // Boot 2: Battery swapped off-grid -> Linux boots at stale SD image date (20,209 < 20,790).
    let (hub2, _, _) = boot_hub_from_disk(&vpath, pass, "camp", DAY_STALE_PI_IMAGE, None, &mut rng);
    assert_eq!(
        hub2.lock().unwrap().observed_epoch,
        0,
        "rewound Pi clock must sanitize observed_epoch to 0 (Unverified)"
    );
    let (_, _, html2) = send_http(&hub2, 22, "GET", "/", None, "").await;
    let csrf2 = extract_csrf_from_html(&html2);
    let (code, _, _) = send_http(
        &hub2,
        22,
        "POST",
        "/checkin",
        None,
        &format!("csrf={csrf2}&handle=UrgentAfterSwap&status=help&note=chest+pain"),
    )
    .await;
    assert_eq!(code, 303);

    let view = hub2.lock().unwrap().project_deduped_view();
    let urgent = view
        .roll_call_sorted
        .iter()
        .find(|r| r.handle == "UrgentAfterSwap")
        .expect("UrgentAfterSwap row");
    assert_eq!(
        urgent.clock,
        ClockBadge::Unverified,
        "post-swap check-in on dead-RTC Pi must report ClockBadge::Unverified, never '581d ago'"
    );

    // Later, NTP or a coordinator restores wall clock on the next day (`DAY_ACTIVE + 1`):
    hub2.lock()
        .unwrap()
        .observe_wall_epoch(DAY_ACTIVE + 1)
        .unwrap();
    assert_eq!(
        hub2.lock().unwrap().runtime.state.committed.epoch_floor,
        DAY_ACTIVE + 1
    );
    let (code3, _, _) = send_http(
        &hub2,
        23,
        "POST",
        "/checkin",
        None,
        &format!("csrf={csrf2}&handle=AfterClockHeal&status=safe&note=day2"),
    )
    .await;
    assert_eq!(code3, 303);
    let healed_view = hub2.lock().unwrap().project_deduped_view();
    let healed = healed_view
        .roll_call_sorted
        .iter()
        .find(|r| r.handle == "AfterClockHeal")
        .unwrap();
    assert_eq!(healed.clock, ClockBadge::AgeDays(0));

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// R2-S5: Open Phone Browser Tabs Submitting Forms Across a Hub Battery Swap
// ============================================================================

#[tokio::test]
async fn dst_r2_s5_phone_browser_csrf_across_battery_swap() {
    let dir = temp_test_dir("s5-csrf-reboot");
    let mut rng = ChaCha20Rng::seed_from_u64(2026_0205);
    let pass = "csrf-pass";
    let sk = derive_lantern_session_key_for_test(pass, &mut rng).unwrap();
    let mut vault = LanternVault::initialize("GymHub", &mut rng);
    vault.ensure_channel("gym", &mut rng).unwrap();
    let vpath = dir.join("gym.enc");
    save_lantern_vault_with_session_key(&vpath, &sk, &mut vault, &mut rng).unwrap();

    let csrf_before_swap = {
        let (hub1, _, _) = boot_hub_from_disk(&vpath, pass, "gym", DAY_ACTIVE, None, &mut rng);
        let (_, _, html) = send_http(&hub1, 30, "GET", "/", None, "").await;
        extract_csrf_from_html(&html)
    };

    // Hub battery swapped -> cold boot on Battery #2:
    let (hub2, _, _) = boot_hub_from_disk(&vpath, pass, "gym", DAY_ACTIVE, None, &mut rng);

    for i in 0..10u8 {
        let (code, _, _) = send_http(
            &hub2,
            40 + i,
            "POST",
            "/checkin",
            None,
            &format!("csrf={csrf_before_swap}&handle=Resident{i}&status=safe&note=here"),
        )
        .await;
        assert_eq!(
            code, 303,
            "open phone tab #{i} must succeed across Hub battery swap without 403"
        );
    }

    // Forged / missing CSRF still fails closed with 403!
    let (forged_code, _, _) = send_http(
        &hub2,
        99,
        "POST",
        "/checkin",
        None,
        "csrf=00000000000000000000000000000000&handle=Mallory&status=safe&note=bad",
    )
    .await;
    assert_eq!(forged_code, 403);

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// R2-S6: USB Radio Hot-Unplug, Mid-Frame Brownout & Auto-Reconnect State Machine
// ============================================================================

struct SimulatedUsbRadio {
    rx_chunks: VecDeque<std::io::Result<Vec<u8>>>,
    tx_frames: Vec<Vec<u8>>,
    healthy: bool,
    fail_writes: bool,
}

impl SimulatedUsbRadio {
    fn new() -> Self {
        Self {
            rx_chunks: VecDeque::new(),
            tx_frames: Vec::new(),
            healthy: true,
            fail_writes: false,
        }
    }
}

impl MeshSerialIo for SimulatedUsbRadio {
    fn read_chunk(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self.rx_chunks.pop_front() {
            Some(Ok(bytes)) => {
                let n = bytes.len().min(buf.len());
                buf[..n].copy_from_slice(&bytes[..n]);
                Ok(n)
            }
            Some(Err(e)) => Err(e),
            None => Ok(0),
        }
    }

    fn write_all(&mut self, data: &[u8]) -> std::io::Result<()> {
        if self.fail_writes {
            return Err(std::io::Error::from_raw_os_error(libc::EIO));
        }
        self.tx_frames.push(data.to_vec());
        Ok(())
    }

    fn is_healthy(&self) -> bool {
        self.healthy
    }
}

fn wrap_meshcore_rx_frame(code_and_body: &[u8]) -> Vec<u8> {
    let len = (code_and_body.len() as u16).to_le_bytes();
    let mut out = Vec::with_capacity(3 + code_and_body.len());
    out.push(0x3E);
    out.push(len[0]);
    out.push(len[1]);
    out.extend_from_slice(code_and_body);
    out
}

#[test]
fn dst_r2_s6_usb_radio_hot_unplug_and_auto_reconnect_state_machine() {
    let dir = temp_test_dir("s6-usb-reconnect");
    let mut rng = ChaCha20Rng::seed_from_u64(2026_0206);
    let pass = "usb-radio-pass";
    let sk = derive_lantern_session_key_for_test(pass, &mut rng).unwrap();
    let mut vault = LanternVault::initialize("RadioHub", &mut rng);
    vault.ensure_channel("radio", &mut rng).unwrap();
    let vpath = dir.join("radio.enc");
    save_lantern_vault_with_session_key(&vpath, &sk, &mut vault, &mut rng).unwrap();

    let (hub, _, _) = boot_hub_from_disk(&vpath, pass, "radio", DAY_ACTIVE, None, &mut rng);
    let self_id = hub.lock().unwrap().runtime.state.config.self_id;
    let t0 = Instant::now();

    // 1. Radio connects on Battery #1 -> sends AppStart, transitions Starting -> Up on first RX!
    let params = MeshCoreSerialParams {
        self_id,
        ch_idx: 0,
        beacon_ch_idx: 0,
        mode: MeshCoreBridgeMode::Bridge,
        ssid: "LANTERN".into(),
        beacon_secs: 0,
        sync_secs: 60,
    };
    let mut radio1 = SimulatedUsbRadio::new();
    let mut session1 =
        MeshCoreSerialSession::connect_and_init(&mut radio1, &hub, params.clone(), 1, t0).unwrap();
    assert_eq!(hub.lock().unwrap().link.view(t0).radio, RadioLink::Starting);
    assert_eq!(radio1.tx_frames.len(), 1, "AppStart frame sent on connect");

    // Feed a valid PushCodeOk/SelfInfo or RawDataPush -> transitions to RadioLink::Up:
    let dummy_digest = compute_sync_digest(&hub.lock().unwrap().runtime.state, 9).encode();
    let mut raw_push = vec![0x84u8, 0x08, 0xEC, 0xFF];
    raw_push.extend_from_slice(&dummy_digest);
    radio1
        .rx_chunks
        .push_back(Ok(wrap_meshcore_rx_frame(&raw_push)));

    let out1 = session1.poll_once(&mut radio1, &hub, |_| {}, t0 + Duration::from_millis(50));
    assert_eq!(out1, SerialPollOutcome::ReadActive);
    assert_eq!(hub.lock().unwrap().link.view(t0).radio, RadioLink::Up);

    // 2. Radio battery browns out mid-frame (`0x3E`, declared len=40, only 4 payload bytes!),
    //    then USB-CDC hangs up (`Ok(0)` + `healthy = false`):
    radio1
        .rx_chunks
        .push_back(Ok(vec![0x3E, 40, 0x00, 0x88, 0x01, 0x02, 0x03]));
    assert_eq!(
        session1.poll_once(&mut radio1, &hub, |_| {}, t0 + Duration::from_millis(100)),
        SerialPollOutcome::ReadActive
    );
    radio1.healthy = false;
    let disconnect_out =
        session1.poll_once(&mut radio1, &hub, |_| {}, t0 + Duration::from_millis(120));
    assert_eq!(disconnect_out, SerialPollOutcome::Disconnected);
    assert_eq!(
        hub.lock().unwrap().link.view(t0).radio,
        RadioLink::Down,
        "unplugged idle USB radio must immediately drop to RadioLink::Down (never false-green Up!)"
    );
    drop(radio1);

    // 3. Volunteer swaps radio battery and plugs radio back in (`radio2`):
    //    Fresh `MeshCoreSerialSession` resets decoder (so brownout bytes don't swallow first packet!)
    //    AND fires catch-up `SyncDigestV1` within 250ms!
    let mut radio2 = SimulatedUsbRadio::new();
    let mut session2 = MeshCoreSerialSession::connect_and_init(
        &mut radio2,
        &hub,
        params,
        session1.current_salt().wrapping_add(1),
        t0 + Duration::from_secs(10),
    )
    .unwrap();

    // First packet after battery swap is an urgent `ch0` check-in (`0x08` ChannelMsgRecv:
    // `[0x08, channel_idx=0, path_len=1, txt_type=0, ts(4B), text...]`):
    let mut ch_msg = vec![0x08u8, 0, 1, 0, 1, 0, 0, 0];
    ch_msg.extend_from_slice(b"Ranger: HELP hikers stranded at creek");
    radio2
        .rx_chunks
        .push_back(Ok(wrap_meshcore_rx_frame(&ch_msg)));

    let out2 = session2.poll_once(
        &mut radio2,
        &hub,
        |_| {},
        t0 + Duration::from_secs(10) + Duration::from_millis(300),
    );
    assert_eq!(out2, SerialPollOutcome::ReadActive);
    assert_eq!(
        hub.lock()
            .unwrap()
            .link
            .view(t0 + Duration::from_secs(11))
            .radio,
        RadioLink::Up
    );
    assert!(
        hub.lock()
            .unwrap()
            .project_deduped_view()
            .roll_call_sorted
            .iter()
            .any(|r| r.handle == "Ranger" && r.status == WelfareStatus::Help),
        "first packet after radio battery swap must decode cleanly without being swallowed"
    );
    // Verify catch-up SyncDigestV1 (bare or 0x26 PQ-MAC wrapped) was transmitted at +300ms:
    let mac_key = hub.lock().unwrap().pq_channel_mac_key();
    let sent_catchup_digest = radio2.tx_frames.iter().any(|frame| {
        frame.len() > 5
            && frame[0] == 0x3C
            && frame[3] == 0x19
            && matches!(
                lantern_ops::decode_wire_frame_with_auth(
                    &frame[5..],
                    lantern_ops::ChannelAuthMode::HybridOptional,
                    mac_key.as_ref(),
                ),
                Ok((OpsWireFrame::SyncDigest(_), _))
            )
    });
    assert!(
        sent_catchup_digest,
        "reconnected radio session must emit immediate catch-up SyncDigestV1"
    );

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// R2-S7: Live Desk HTTP `.bfferry` Sync + `<vault>.lock` Offline Clobber Guard
// ============================================================================

#[tokio::test]
async fn dst_r2_s7_usb_ferry_sneakernet_live_desk_http_and_vault_lock() {
    let dir = temp_test_dir("s7-usb-ferry");
    let mut rng = ChaCha20Rng::seed_from_u64(2026_0207);
    let pass_a = "ferry-a";
    let pass_b = "ferry-b";
    let sk_a = derive_lantern_session_key_for_test(pass_a, &mut rng).unwrap();
    let sk_b = derive_lantern_session_key_for_test(pass_b, &mut rng).unwrap();

    let mut vault_a = LanternVault::initialize("CreekHub", &mut rng);
    vault_a.ensure_channel("mountain", &mut rng).unwrap();
    let (_, invite) = export_peer_invite_from_vault(&vault_a, "mountain").unwrap();

    let mut vault_b = LanternVault::initialize("SummitHub", &mut rng);
    let (pk_b, _) = join_vault_with_peer_invite(&mut vault_b, &invite).unwrap();
    allow_peer_in_vault(&mut vault_a, "mountain", &pk_b.to_hex()).unwrap();

    let vpath_a = dir.join("creek.enc");
    let vpath_b = dir.join("summit.enc");
    save_lantern_vault_with_session_key(&vpath_a, &sk_a, &mut vault_a, &mut rng).unwrap();
    save_lantern_vault_with_session_key(&vpath_b, &sk_b, &mut vault_b, &mut rng).unwrap();

    // 1. Verify `VaultFileLock` blocks concurrent offline CLI mutation while a Hub holds `.lock`:
    {
        let _live_lock = VaultFileLock::try_acquire(&vpath_b).expect("acquire live hub lock");
        let second = VaultFileLock::try_acquire(&vpath_b);
        assert!(
            second.is_err() && second.err().unwrap().kind() == std::io::ErrorKind::WouldBlock,
            "concurrent offline CLI must fail fast with WouldBlock instead of clobbering live Hub"
        );
    }

    let pin_a = DeskPin::parse("2345-6789").unwrap();
    let pin_b = DeskPin::parse("9876-5432").unwrap();
    let (hub_a, _, _) = boot_hub_from_disk(
        &vpath_a,
        pass_a,
        "mountain",
        DAY_ACTIVE,
        Some(pin_a),
        &mut rng,
    );
    let (hub_b, _, _) = boot_hub_from_disk(
        &vpath_b,
        pass_b,
        "mountain",
        DAY_ACTIVE,
        Some(pin_b),
        &mut rng,
    );

    // Residents check in on CreekHub (A) and SummitHub (B) with 0% RF / 0% Wi-Fi between them:
    for (hub, handle, status, note) in [
        (&hub_a, "Liam", "help", "stranded+at+mile+4"),
        (&hub_b, "Zoe", "safe", "shelter+open+20+cots"),
    ] {
        let (_, _, html) = send_http(hub, 51, "GET", "/", None, "").await;
        let csrf = extract_csrf_from_html(&html);
        let (code, _, _) = send_http(
            hub,
            51,
            "POST",
            "/checkin",
            None,
            &format!("csrf={csrf}&handle={handle}&status={status}&note={note}"),
        )
        .await;
        assert_eq!(code, 303);
    }
    // Drain initial local eager queues so we can verify `.bfferry` import queues newly merged ops!
    let _ = hub_b
        .lock()
        .unwrap()
        .drain_eager_rf_frames(MAX_RAW_PAYLOAD_LEN);
    let _ = hub_b.lock().unwrap().drain_eager_udp_txs();

    // Unauthenticated guest cannot download or upload `/desk/ferry*`:
    let (unauth_get, _, _) = send_http(&hub_a, 55, "GET", "/desk/ferry.bfferry", None, "").await;
    assert_eq!(unauth_get, 403);

    // Sign in to Desk Mode on both Hubs:
    let (_, _, desk_html_a) = send_http(&hub_a, 51, "GET", "/desk", None, "").await;
    let csrf_a = extract_csrf_from_html(&desk_html_a);
    let (login_a, hdr_a, _) = send_http(
        &hub_a,
        51,
        "POST",
        "/desk/login",
        None,
        &format!("csrf={csrf_a}&pin=2345-6789"),
    )
    .await;
    assert_eq!(login_a, 303);
    let desk_cookie_a = extract_cookie_pair(&hdr_a, "bf_desk").expect("desk cookie A");
    let (_, _, desk_authed_a) =
        send_http(&hub_a, 51, "GET", "/desk", Some(&desk_cookie_a), "").await;
    let desk_csrf_a = extract_csrf_from_html(&desk_authed_a);

    let (_, _, desk_html_b) = send_http(&hub_b, 52, "GET", "/desk", None, "").await;
    let csrf_b = extract_csrf_from_html(&desk_html_b);
    let (login_b, hdr_b, _) = send_http(
        &hub_b,
        52,
        "POST",
        "/desk/login",
        None,
        &format!("csrf={csrf_b}&pin=9876-5432"),
    )
    .await;
    assert_eq!(login_b, 303);
    let desk_cookie_b = extract_cookie_pair(&hdr_b, "bf_desk").expect("desk cookie B");
    let (_, _, desk_authed_b) =
        send_http(&hub_b, 52, "GET", "/desk", Some(&desk_cookie_b), "").await;
    let desk_csrf_b = extract_csrf_from_html(&desk_authed_b);

    // 2. Volunteer downloads `.bfferry` bundle from CreekHub (A) over HTTP:
    let (dl_code, _dl_hdr, ferry_ab_bytes) = send_http_raw(
        &hub_a,
        51,
        "GET",
        "/desk/ferry.bfferry",
        None,
        Some(&desk_cookie_a),
        b"",
    )
    .await;
    assert_eq!(dl_code, 200);
    assert!(!ferry_ab_bytes.is_empty());

    // 3. Volunteer uploads `.bfferry` to live running SummitHub (B) via browser `multipart/form-data`:
    let boundary = "----LanternUsbFerryBoundary77";
    let mut multipart = Vec::new();
    multipart.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"csrf\"\r\n\r\n{desk_csrf_b}\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"bundle\"; filename=\"creek.bfferry\"\r\nContent-Type: application/octet-stream\r\n\r\n"
        )
        .as_bytes(),
    );
    multipart.extend_from_slice(&ferry_ab_bytes);
    multipart.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

    let (up_code, up_hdr, _) = send_http_raw(
        &hub_b,
        52,
        "POST",
        "/desk/ferry",
        Some(&format!("multipart/form-data; boundary={boundary}")),
        Some(&desk_cookie_b),
        &multipart,
    )
    .await;
    assert_eq!(up_code, 303);
    assert_eq!(
        extract_location(&up_hdr).as_deref(),
        Some("/desk?ok=ferry&n=1&t=1")
    );

    // Verify SummitHub (B) immediately queued Liam's imported HELP for local RF + UDP relay!
    assert_eq!(
        hub_b.lock().unwrap().drain_eager_udp_txs().len(),
        1,
        "imported .bfferry emergency must be queued for immediate UDP relay"
    );
    assert!(
        !hub_b
            .lock()
            .unwrap()
            .drain_eager_rf_frames(MAX_RAW_PAYLOAD_LEN)
            .is_empty(),
        "imported .bfferry emergency must be queued for immediate LoRa RF relay"
    );

    // 4. Volunteer now downloads combined `.bfferry` from SummitHub (B) and uploads back to CreekHub (A),
    //    PLUS a local resident checks in on SummitHub (B) afterwards -> verify ZERO clobbering on disk!
    let (_, _, ferry_ba_bytes) = send_http_raw(
        &hub_b,
        52,
        "GET",
        "/desk/ferry.bfferry",
        None,
        Some(&desk_cookie_b),
        b"",
    )
    .await;
    let (up_a_code, _, _) = send_http_raw(
        &hub_a,
        51,
        "POST",
        &format!("/desk/ferry?csrf={desk_csrf_a}"),
        Some("application/octet-stream"),
        Some(&desk_cookie_a),
        &ferry_ba_bytes,
    )
    .await;
    assert_eq!(up_a_code, 303);

    send_http(
        &hub_b,
        53,
        "POST",
        "/checkin",
        None,
        &format!("csrf={csrf_b}&handle=LocalAfterUsb&status=safe&note=still+running"),
    )
    .await;

    // Reload SummitHub (B) cold from `summit.enc` -> Liam, Zoe, AND LocalAfterUsb ALL survived!
    drop(hub_b);
    let (reloaded_v, _) = load_lantern_vault_with_session_key_for_test(&vpath_b, pass_b).unwrap();
    let reloaded_view = reloaded_v
        .load_ops_runtime("mountain", DAY_ACTIVE)
        .unwrap()
        .project_view();
    for expected in ["Liam", "Zoe", "LocalAfterUsb"] {
        assert!(
            reloaded_view
                .roll_call_sorted
                .iter()
                .any(|r| r.handle == expected),
            "'{expected}' must persist durably on disk after live Desk .bfferry sync"
        );
    }
    assert_eq!(
        hub_a
            .lock()
            .unwrap()
            .project_deduped_view()
            .roll_call_sorted
            .len(),
        2,
        "CreekHub (A) converged with both Liam and Zoe"
    );

    // 5. Also verify CLI `--import-ferry` + `--export-ferry` end-to-end on a real production
    //    `Argon2Params::DESKTOP` Hub C (`valley_c.enc`):
    drop(hub_a);
    let bin = env!("CARGO_BIN_EXE_lantern");
    let vpath_c = dir.join("valley_c.enc");
    let pass_file_c = dir.join("valley_c.pass");
    let usb_file = dir.join("usb_stick.bfferry");
    let roundtrip_file = dir.join("roundtrip.bfferry");
    fs::write(&usb_file, &ferry_ba_bytes).unwrap();

    let imp_out = std::process::Command::new(bin)
        .args([
            "--init",
            "--vault",
            vpath_c.to_str().unwrap(),
            "--passphrase-file",
            pass_file_c.to_str().unwrap(),
            "--join",
            &invite,
            "--allow-peer",
            &pk_b.to_hex(),
            "--import-ferry",
            usb_file.to_str().unwrap(),
        ])
        .output()
        .expect("run --import-ferry");
    assert!(
        imp_out.status.success(),
        "--import-ferry failed: {}",
        String::from_utf8_lossy(&imp_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&imp_out.stdout).contains("newly_committed=2"),
        "expected Liam + Zoe imported from ferry_ba_bytes, got: {}",
        String::from_utf8_lossy(&imp_out.stdout)
    );

    let exp_out = std::process::Command::new(bin)
        .args([
            "--vault",
            vpath_c.to_str().unwrap(),
            "--passphrase-file",
            pass_file_c.to_str().unwrap(),
            "--channel",
            "mountain",
            "--export-ferry",
            roundtrip_file.to_str().unwrap(),
        ])
        .output()
        .expect("run --export-ferry");
    assert!(
        exp_out.status.success(),
        "--export-ferry failed: {}",
        String::from_utf8_lossy(&exp_out.stderr)
    );
    assert!(String::from_utf8_lossy(&exp_out.stdout).contains("ops=2"));
    assert!(roundtrip_file.exists());

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// R2-S8: Rural Walk-Up Surge — 40 Neighbors vs 32 Guest Slots (`C2` HELP Protection)
// ============================================================================

#[tokio::test]
async fn dst_r2_s8_guest_slot_saturation_help_protection() {
    let dir = temp_test_dir("s8-slot-saturation");
    let mut rng = ChaCha20Rng::seed_from_u64(2026_0208);
    let pass = "surge-pass";
    let sk = derive_lantern_session_key_for_test(pass, &mut rng).unwrap();
    let mut vault = LanternVault::initialize("SurgeHub", &mut rng);
    vault.ensure_channel("surge", &mut rng).unwrap();
    let vpath = dir.join("surge.enc");
    save_lantern_vault_with_session_key(&vpath, &sk, &mut vault, &mut rng).unwrap();

    let (hub, _, _) = boot_hub_from_disk(&vpath, pass, "surge", DAY_ACTIVE, None, &mut rng);
    hub.lock().unwrap().runtime.state.config.max_guests_per_hub = 32;
    let (_, _, html) = send_http(&hub, 60, "GET", "/", None, "").await;
    let csrf = extract_csrf_from_html(&html);

    for i in 0..16usize {
        let (code, _, _) = send_http(
            &hub,
            (61 + (i % 100)) as u8,
            "POST",
            "/checkin",
            None,
            &format!("csrf={csrf}&handle=HelpNeighbor{i}&status=help&note=urgent+{i}"),
        )
        .await;
        assert_eq!(code, 303);
    }
    for i in 0..24usize {
        let status = if i % 5 == 0 { "away" } else { "safe" };
        let (code, _, _) = send_http(
            &hub,
            (100 + (i % 100)) as u8,
            "POST",
            "/checkin",
            None,
            &format!("csrf={csrf}&handle=SafeNeighbor{i}&status={status}&note=ok"),
        )
        .await;
        assert_eq!(code, 303);
    }

    let view = hub.lock().unwrap().project_deduped_view();
    let help_count = view
        .roll_call_sorted
        .iter()
        .filter(|r| r.status == WelfareStatus::Help)
        .count();
    assert_eq!(view.roll_call_sorted.len(), 32);
    assert_eq!(
        help_count, 16,
        "C2 invariant: ZERO HELP rows may be evicted while SAFE/AWAY slots exist"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hybrid_lantern_hashtag_channel_auto_provisions_and_beacons_on_public() {
    use lantern_meshcore::meshcore::{
        CMD_APP_START, CMD_SEND_CHANNEL_TXT_MSG, CMD_SET_CHANNEL, LANTERN_HASHTAG_SECRET,
    };
    let dir = temp_test_dir("hybrid-ch1");
    let mut rng = ChaCha20Rng::seed_from_u64(2026_1208);
    let pass = "hybrid-ch1-pass";
    let sk = derive_lantern_session_key_for_test(pass, &mut rng).unwrap();
    let mut vault = LanternVault::initialize("PineRidgeHub", &mut rng);
    vault.ensure_channel("pine-ridge-demo", &mut rng).unwrap();
    let vpath = dir.join("pine.enc");
    save_lantern_vault_with_session_key(&vpath, &sk, &mut vault, &mut rng).unwrap();
    let (hub, _, _) =
        boot_hub_from_disk(&vpath, pass, "pine-ridge-demo", DAY_ACTIVE, None, &mut rng);
    let self_id = hub.lock().unwrap().runtime.state.config.self_id;
    let t0 = Instant::now();

    let params = MeshCoreSerialParams {
        self_id,
        ch_idx: 1,
        beacon_ch_idx: 0,
        mode: MeshCoreBridgeMode::Bridge,
        ssid: "Lantern".into(),
        beacon_secs: 30,
        sync_secs: 60,
    };
    let mut radio = SimulatedUsbRadio::new();
    let mut sess =
        MeshCoreSerialSession::connect_and_init(&mut radio, &hub, params, 1, t0).unwrap();

    // Connect sends AppStart (0x01) + SetChannel (0x20) provisioning slot 1 = #lantern.
    assert_eq!(
        radio.tx_frames.len(),
        2,
        "AppStart + SetChannel sent on connect"
    );
    assert_eq!(radio.tx_frames[0][3], CMD_APP_START);
    let set_ch = &radio.tx_frames[1][3..];
    assert_eq!(set_ch.len(), 50);
    assert_eq!(set_ch[0], CMD_SET_CHANNEL);
    assert_eq!(set_ch[1], 1);
    assert_eq!(&set_ch[2..10], b"#lantern");
    assert_eq!(&set_ch[34..50], &LANTERN_HASHTAG_SECRET);

    // Advance past beacon_secs -> discovery beacon goes out on beacon_ch_idx = 0 (Public).
    let _ = sess.poll_once(&mut radio, &hub, |_| {}, t0 + Duration::from_secs(31));
    let beacon_frame = radio
        .tx_frames
        .iter()
        .find(|f| f.len() > 4 && f[3] == CMD_SEND_CHANNEL_TXT_MSG)
        .expect("discovery beacon frame emitted");
    assert_eq!(
        beacon_frame[5], 0,
        "discovery beacon must target Public (ch0)"
    );
    let beacon_txt = std::str::from_utf8(&beacon_frame[10..]).unwrap();
    assert_eq!(
        beacon_txt,
        "Lantern Hub [pine-ridge-demo]: 0 HELP, 0 NEED | Join #lantern or Wi-Fi: Lantern"
    );

    let _ = fs::remove_dir_all(&dir);
}
