//! `C17`: a block that can't be written to disk is active at once, is shown at the Desk as
//! "blocked, not saved yet", and is retried until it is saved.
//!
//! Runs the real Hub shell over HTTP with an `LNVT1` vault on disk, whose directory is replaced
//! by a plain file to make every write fail.

use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use lantern::hub_access::DeskPin;
use lantern::lantern_vault::{
    LanternVaultPersistence, generate_fleet_kits, load_lantern_vault_with_session_key,
};
use lantern::ops_hub::{
    BlockOutcome, HubConfig, HubServerState, handle_http_stream, run_block_retry_loop,
};
use lantern_ops::PeerId;
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const EPOCH_DAY: u32 = 20_650;
const CHANNEL: &str = "pine-ridge";
const PIN: &str = "K7M9P2W4";
const NOT_SAVED: &str = "not saved yet";

fn load(vault_path: &Path, key_hex: &str, seed: u64) -> HubServerState {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let (vault, session_key) = load_lantern_vault_with_session_key(vault_path, key_hex).unwrap();
    let ferry = vault.channel_ferry_secret(CHANNEL).unwrap();
    let names = vault.build_petname_map();
    let rt = vault.load_ops_runtime(CHANNEL, EPOCH_DAY).unwrap();
    let mut cfg = HubConfig::new("127.0.0.1:0".into(), None, &mut rng);
    cfg.desk_pin = Some(DeskPin::parse(PIN).unwrap());
    let p = LanternVaultPersistence {
        vault,
        vault_path: vault_path.to_path_buf(),
        session_key,
    };
    let mut hs = HubServerState::new(rt, names, cfg, EPOCH_DAY, Some(Box::new(p)));
    hs.set_ferry_secret(ferry);
    hs
}

struct World {
    root: PathBuf,
    kit_dir: PathBuf,
    key: String,
    north: Arc<Mutex<HubServerState>>,
    east: PeerId,
    east_burn_code: String,
    cookie: String,
    csrf: String,
}

impl World {
    async fn new(tag: &str, seed: u64) -> Self {
        let root =
            std::env::temp_dir().join(format!("lantern_c17_{tag}_{}_{seed}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let mut rng = ChaCha20Rng::seed_from_u64(seed);
        let halls = ["Pine North", "Pine East"].map(String::from);
        let kits = generate_fleet_kits(&root, CHANNEL, &halls, &mut rng).unwrap();
        let key_of = |i: usize| {
            let k = fs::read_to_string(kits[i].dir.join("lantern.enc.key")).unwrap();
            k.trim().to_string()
        };
        let key = key_of(0);
        let kit_dir = kits[0].dir.clone();
        let east_hub = load(&kits[1].dir.join("lantern.enc"), &key_of(1), seed + 1);
        let north = load(&kit_dir.join("lantern.enc"), &key, seed);
        let mut w = Self {
            root,
            kit_dir,
            key,
            north: Arc::new(Mutex::new(north)),
            east: east_hub.runtime.state.config.self_id,
            east_burn_code: kits[1].pq_burn_preimage_hex.clone(),
            cookie: String::new(),
            csrf: String::new(),
        };
        let csrf = csrf_of(&w.http("GET", "/desk", "").await);
        let resp = w
            .http("POST", "/desk/login", &format!("csrf={csrf}&pin={PIN}"))
            .await;
        w.cookie = resp
            .lines()
            .filter_map(|l| l.strip_prefix("Set-Cookie: "))
            .find(|v| v.starts_with("bf_desk="))
            .and_then(|v| v.split(';').next())
            .expect("desk session")
            .to_string();
        w.csrf = csrf_of(&w.desk().await);
        w
    }

    async fn http(&self, method: &str, path: &str, form: &str) -> String {
        let (mut client, server) = tokio::io::duplex(65_536);
        let st = Arc::clone(&self.north);
        let srv = tokio::spawn(async move {
            handle_http_stream(server, IpAddr::V4(Ipv4Addr::LOCALHOST), st).await;
        });
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nCookie: {}\r\nContent-Length: {}\r\n\r\n{form}",
            self.cookie,
            form.len()
        );
        client.write_all(req.as_bytes()).await.unwrap();
        client.shutdown().await.unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        srv.await.unwrap();
        String::from_utf8(resp).unwrap()
    }

    async fn desk(&self) -> String {
        self.http("GET", "/desk", "").await
    }

    /// Submit a Desk form and return the page the browser lands on.
    async fn submit(&self, path: &str, fields: &str) -> String {
        let resp = self
            .http("POST", path, &format!("csrf={}&{fields}", self.csrf))
            .await;
        let to = resp
            .lines()
            .find_map(|l| l.strip_prefix("Location: "))
            .expect("redirect")
            .to_string();
        self.http("GET", &to, "").await
    }

    async fn block_east(&self) -> String {
        self.submit("/desk/block-peer", &format!("peer={}", self.east.to_hex()))
            .await
    }

    async fn burn_east(&self) -> String {
        let token = format!("{}%3A{}", self.east.to_hex(), self.east_burn_code);
        self.submit("/desk/pq-burn", &format!("token={token}"))
            .await
    }

    fn retry(&self) -> usize {
        let mut g = self.north.lock().unwrap();
        g.retry_unsaved_blocks(Instant::now())
    }

    /// Queued radio and UDP control frames, emptied by the call.
    fn sent(&self) -> (usize, usize) {
        let mut g = self.north.lock().unwrap();
        (
            g.drain_rf_control_frames().len(),
            g.drain_udp_control_frames().len(),
        )
    }

    fn parked(&self) -> PathBuf {
        self.root.join("parked")
    }

    fn break_storage(&self) {
        fs::rename(&self.kit_dir, self.parked()).unwrap();
        fs::write(&self.kit_dir, b"not a directory").unwrap();
    }

    fn repair_storage(&self) {
        fs::remove_file(&self.kit_dir).unwrap();
        fs::rename(self.parked(), &self.kit_dir).unwrap();
    }

    fn east_is_blocked(&self) -> bool {
        let g = self.north.lock().unwrap();
        g.runtime.state.blocked_latch.contains(&self.east)
    }

    /// What a restart would know: is East blocked in the vault on disk?
    fn east_is_blocked_after_restart(&self) -> bool {
        let hs = load(&self.kit_dir.join("lantern.enc"), &self.key, 0xC17F);
        hs.runtime.state.blocked_latch.contains(&self.east)
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn csrf_of(html: &str) -> String {
    html.split("name=csrf value=\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("csrf input")
        .to_string()
}

#[tokio::test]
async fn c17_unsaved_block_is_reported_as_blocked_not_as_failed() {
    let w = World::new("desk", 0xC170).await;
    w.break_storage();
    let page = w.block_east().await;
    assert!(w.east_is_blocked(), "the block is active immediately");
    assert!(
        !page.contains("Could not revoke"),
        "an active block must never be reported as failed"
    );
    assert!(page.contains(NOT_SAVED), "the Desk must warn staff");
}

#[tokio::test]
async fn c17_block_is_retried_until_saved_and_then_survives_a_restart() {
    let w = World::new("retry", 0xC171).await;
    w.break_storage();
    w.block_east().await;
    for _ in 0..3 {
        assert_eq!(w.retry(), 1, "storage is still broken");
        assert!(w.desk().await.contains(NOT_SAVED), "the warning stays up");
    }
    w.repair_storage();
    assert!(
        !w.east_is_blocked_after_restart(),
        "the one permitted loss: a restart before the first save"
    );
    assert_eq!(w.retry(), 0);
    assert!(!w.desk().await.contains(NOT_SAVED));
    assert!(w.east_is_blocked_after_restart());
}

#[tokio::test]
async fn c17_unsaved_burn_is_sent_only_after_a_retry_saves_it() {
    let w = World::new("burn", 0xC172).await;
    w.sent();
    w.break_storage();
    let page = w.burn_east().await;
    assert!(w.east_is_blocked());
    assert!(page.contains(NOT_SAVED));
    assert!(
        !page.contains("Emergency revoke sent"),
        "nothing was sent yet"
    );
    assert_eq!(w.retry(), 1);
    assert_eq!(w.sent(), (0, 0), "P4: no burn frame before it is durable");

    w.repair_storage();
    assert_eq!(w.retry(), 0);
    assert_eq!(w.sent(), (1, 1), "other halls are told once it is saved");
    assert!(!w.desk().await.contains(NOT_SAVED));
    assert!(w.east_is_blocked_after_restart());
    assert_eq!(w.retry(), 0);
    assert_eq!(w.sent(), (0, 0), "a saved burn is not sent again");
}

#[tokio::test]
async fn c17_plain_block_does_not_hide_an_unsaved_burn() {
    let w = World::new("both", 0xC173).await;
    w.break_storage();
    w.burn_east().await;
    let page = w.block_east().await;
    assert!(!page.contains("Hub revoked"), "nothing was saved");
    w.repair_storage();
    w.sent();
    w.block_east().await;
    assert!(
        w.east_is_blocked_after_restart(),
        "the block itself is saved"
    );
    assert!(
        w.desk().await.contains(NOT_SAVED),
        "the revoke has still not been saved or sent"
    );
    assert_eq!(w.retry(), 0);
    assert_eq!(w.sent(), (1, 1));
}

#[tokio::test]
async fn c17_reblocking_a_saved_peer_is_not_reported_as_unsaved() {
    let w = World::new("again", 0xC174).await;
    assert!(w.block_east().await.contains("Hub revoked"));
    w.break_storage();
    let outcome = w.north.lock().unwrap().block_peer(w.east).unwrap();
    assert_eq!(outcome, BlockOutcome::Saved);
    assert!(!w.desk().await.contains(NOT_SAVED));
}

#[tokio::test]
async fn c17_background_loop_saves_the_block_without_staff_action() {
    let w = World::new("loop", 0xC175).await;
    w.break_storage();
    w.block_east().await;
    let task = tokio::spawn(run_block_retry_loop(
        Arc::clone(&w.north),
        Duration::from_millis(5),
    ));
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(w.desk().await.contains(NOT_SAVED));
    w.repair_storage();
    let mut saved = false;
    for _ in 0..400 {
        tokio::time::sleep(Duration::from_millis(5)).await;
        saved = w.north.lock().unwrap().runtime.unsaved_blocks().is_empty();
        if saved {
            break;
        }
    }
    task.abort();
    assert!(saved);
    assert!(w.east_is_blocked_after_restart());
}
