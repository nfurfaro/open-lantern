//! `C4` / `H5`: a Hub restored from a backup is detected where possible, and takes no new entries
//! until a neighbour confirms it has everything or staff open it anyway. Without that, its first
//! check-in reuses the slot of someone checked in after the backup and can erase their "Help".
//!
//! Runs the real Hub shell over HTTP and the UDP / radio ingest paths with `LNVT1` vaults on disk.

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use lantern::hub_access::DeskPin;
use lantern::lantern_vault::{
    LanternVaultPersistence, generate_fleet_kits, last_save_path,
    load_lantern_vault_with_session_key, read_last_save, save_lantern_vault_with_session_key,
};
use lantern::ops_hub::{
    HubConfig, HubServerState, UdpPeerTable, handle_http_stream, ingest_udp_datagram,
};
use lantern::ops_runtime::OpsRuntimeError;
use lantern::radio_transport::RadioInbound;
use lantern_ops::{WelfareStatus, project_view};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const EPOCH_DAY: u32 = 20_650;
const CHANNEL: &str = "pine-ridge";
const PIN: &str = "K7M9P2W4";
const HOLDING: &str = "still catching up";

type Hub = Arc<Mutex<HubServerState>>;

/// Start a Hub the way `main` does, including the restored-backup check.
fn start(vault_path: &Path, key: &str) -> Result<Hub, OpsRuntimeError> {
    let last = read_last_save(vault_path)?;
    let (vault, session_key) = load_lantern_vault_with_session_key(vault_path, key).unwrap();
    vault.check_is_latest(last.as_ref())?;
    let mut rng = ChaCha20Rng::seed_from_u64(0xC4);
    let ferry = vault.channel_ferry_secret(CHANNEL)?;
    let names = vault.build_petname_map();
    let rt = vault.load_ops_runtime(CHANNEL, EPOCH_DAY)?;
    let mut cfg = HubConfig::new("127.0.0.1:0".into(), None, &mut rng);
    cfg.desk_pin = Some(DeskPin::parse(PIN).unwrap());
    let p = LanternVaultPersistence {
        vault,
        vault_path: vault_path.to_path_buf(),
        session_key,
    };
    let mut hs = HubServerState::new(rt, names, cfg, EPOCH_DAY, Some(Box::new(p)));
    hs.set_ferry_secret(ferry);
    Ok(Arc::new(Mutex::new(hs)))
}

/// `lantern --restored`, in process.
fn mark_restored(vault_path: &Path, key: &str) {
    let last = read_last_save(vault_path).unwrap();
    let (mut vault, sk) = load_lantern_vault_with_session_key(vault_path, key).unwrap();
    vault.mark_restored(last.as_ref(), EPOCH_DAY).unwrap();
    let mut rng = ChaCha20Rng::seed_from_u64(0xC4C4);
    save_lantern_vault_with_session_key(vault_path, &sk, &mut vault, &mut rng).unwrap();
}

async fn http(hub: &Hub, method: &str, path: &str, cookie: &str, form: &str) -> String {
    let (mut client, server) = tokio::io::duplex(65_536);
    let st = Arc::clone(hub);
    let srv = tokio::spawn(async move {
        handle_http_stream(server, IpAddr::V4(Ipv4Addr::LOCALHOST), st).await;
    });
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nCookie: {cookie}\r\nContent-Length: {}\r\n\r\n{form}",
        form.len()
    );
    client.write_all(req.as_bytes()).await.unwrap();
    client.shutdown().await.unwrap();
    let mut resp = Vec::new();
    client.read_to_end(&mut resp).await.unwrap();
    srv.await.unwrap();
    String::from_utf8(resp).unwrap()
}

fn csrf_of(html: &str) -> String {
    html.split("name=csrf value=\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("csrf input")
        .to_string()
}

async fn check_in(hub: &Hub, name: &str, status: &str) -> String {
    let csrf = csrf_of(&http(hub, "GET", "/checkin", "", "").await);
    let form = format!("csrf={csrf}&status={status}&handle={name}&note=");
    http(hub, "POST", "/checkin", "", &form).await
}

/// Sign in at the Desk and return `(cookie, csrf)`.
async fn desk(hub: &Hub) -> (String, String) {
    let csrf = csrf_of(&http(hub, "GET", "/desk", "", "").await);
    let form = format!("csrf={csrf}&pin={PIN}");
    let resp = http(hub, "POST", "/desk/login", "", &form).await;
    let cookie = resp
        .lines()
        .filter_map(|l| l.strip_prefix("Set-Cookie: "))
        .find(|v| v.starts_with("bf_desk="))
        .and_then(|v| v.split(';').next())
        .expect("desk session")
        .to_string();
    let csrf = csrf_of(&http(hub, "GET", "/desk", &cookie, "").await);
    (cookie, csrf)
}

fn holding(hub: &Hub) -> bool {
    hub.lock().unwrap().is_catching_up()
}

/// Names and statuses on this Hub's Roll Call, sorted.
fn people(hub: &Hub) -> Vec<(String, WelfareStatus)> {
    let g = hub.lock().unwrap();
    let mut out: Vec<_> = project_view(&g.runtime.state)
        .roll_call_view
        .values()
        .map(|r| (r.handle.clone(), r.status))
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn who(names: &[(&str, WelfareStatus)]) -> Vec<(String, WelfareStatus)> {
    names.iter().map(|(n, s)| (n.to_string(), *s)).collect()
}

/// Exchange digests and repairs over the UDP path until it goes quiet, `rounds` times.
fn sync(a: &Hub, b: &Hub, rounds: u32) {
    let hubs = [a, b];
    let addr = |i: usize| SocketAddr::from(([10, 0, 0, i as u8 + 1], 4242));
    let mut tables = [UdpPeerTable::new(), UdpPeerTable::new()];
    tables[0].add_static(addr(1));
    tables[1].add_static(addr(0));
    for round in 0..rounds {
        let mut air: Vec<(usize, Vec<u8>)> = (0..2)
            .map(|i| {
                let g = hubs[i].lock().unwrap();
                (i, g.encode_sync_digest(0x4000 + round * 2 + i as u32))
            })
            .collect();
        for _ in 0..8 {
            for (from, frame) in std::mem::take(&mut air) {
                let to = 1 - from;
                let mut g = hubs[to].lock().unwrap();
                let replies = ingest_udp_datagram(
                    &mut g,
                    &mut tables[to],
                    addr(from),
                    &frame,
                    0x9000 + round,
                    Instant::now(),
                )
                .unwrap();
                air.extend(replies.into_iter().map(|(_, f)| (to, f)));
            }
        }
    }
}

struct World {
    root: PathBuf,
    vaults: Vec<PathBuf>,
    keys: Vec<String>,
}

impl World {
    fn new(tag: &str, seed: u64) -> Self {
        let root = std::env::temp_dir().join(format!("lantern_c4_{tag}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let mut rng = ChaCha20Rng::seed_from_u64(seed);
        let halls = ["Pine North", "Pine East"].map(String::from);
        let kits = generate_fleet_kits(&root, CHANNEL, &halls, &mut rng).unwrap();
        let vaults: Vec<PathBuf> = kits.iter().map(|k| k.dir.join("lantern.enc")).collect();
        let keys = kits
            .iter()
            .map(|k| fs::read_to_string(k.dir.join("lantern.enc.key")).unwrap())
            .map(|k| k.trim().to_string())
            .collect();
        Self { root, vaults, keys }
    }

    fn start(&self, i: usize) -> Result<Hub, OpsRuntimeError> {
        start(&self.vaults[i], &self.keys[i])
    }

    /// Kim checks in at North, North is backed up, Sam asks for help there, East hears both, and
    /// North's storage is replaced by the backup.
    async fn after_crash(&self) -> Hub {
        let (north, east) = (self.start(0).unwrap(), self.start(1).unwrap());
        assert!(check_in(&north, "Kim", "safe").await.contains("303"));
        let backup = fs::read(&self.vaults[0]).unwrap();
        assert!(check_in(&north, "Sam", "help").await.contains("303"));
        sync(&north, &east, 4);
        assert_eq!(people(&east), self.before_crash());
        fs::write(&self.vaults[0], backup).unwrap();
        east
    }

    fn before_crash(&self) -> Vec<(String, WelfareStatus)> {
        who(&[("Kim", WelfareStatus::Safe), ("Sam", WelfareStatus::Help)])
    }

    fn restored_north(&self) -> Hub {
        mark_restored(&self.vaults[0], &self.keys[0]);
        self.start(0).unwrap()
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[tokio::test]
async fn c4_restored_hub_catches_up_before_taking_entries_and_loses_nobody() {
    let w = World::new("catch_up", 0xC40);
    let east = w.after_crash().await;
    let err = w.start(0).err().expect("an older vault must be refused");
    assert!(err.to_string().contains("--restored"), "{err}");

    let north = w.restored_north();
    assert!(holding(&north));
    let refused = check_in(&north, "Ana", "safe").await;
    assert!(refused.contains("503") && refused.contains(HOLDING));
    assert_eq!(people(&north), who(&[("Kim", WelfareStatus::Safe)]));
    assert!(
        http(&north, "GET", "/", "", "").await.contains(HOLDING),
        "guests must be told before they fill in a form"
    );

    sync(&north, &east, 4);
    assert!(!holding(&north), "East confirmed North has everything");
    assert_eq!(people(&north), w.before_crash(), "Sam is back");
    assert!(check_in(&north, "Ana", "safe").await.contains("303"));
    sync(&north, &east, 4);
    let everyone = who(&[
        ("Ana", WelfareStatus::Safe),
        ("Kim", WelfareStatus::Safe),
        ("Sam", WelfareStatus::Help),
    ]);
    assert_eq!(people(&north), everyone);
    assert_eq!(people(&east), everyone);

    drop(north);
    assert!(!holding(&w.start(0).unwrap()), "caught up is saved");
}

#[tokio::test]
async fn c4_restoring_the_same_backup_again_still_loses_nobody() {
    let w = World::new("twice", 0xC41);
    let east = w.after_crash().await;
    let backup = fs::read(&w.vaults[0]).unwrap();
    for name in ["Ana", "Bo"] {
        fs::write(&w.vaults[0], &backup).unwrap();
        let north = w.restored_north();
        sync(&north, &east, 4);
        assert!(check_in(&north, name, "safe").await.contains("303"));
        sync(&north, &east, 4);
    }
    let names: Vec<String> = people(&east).into_iter().map(|p| p.0).collect();
    assert_eq!(names, ["Ana", "Bo", "Kim", "Sam"]);
}

#[tokio::test]
async fn c4_holding_survives_a_restart_and_staff_can_open_anyway() {
    let w = World::new("override", 0xC42);
    let _east = w.after_crash().await;
    drop(w.restored_north());
    let north = w.start(0).unwrap();
    assert!(holding(&north), "a restart must not skip catching up");

    let anon = http(&north, "POST", "/desk/finish-catch-up", "", "csrf=x").await;
    assert!(anon.contains("403") && holding(&north), "staff only");
    let (cookie, csrf) = desk(&north).await;
    let no_csrf = http(&north, "POST", "/desk/finish-catch-up", &cookie, "csrf=x").await;
    assert!(!no_csrf.contains("303") && holding(&north));
    let form = format!("csrf={csrf}");

    // Storage is broken: the Hub keeps holding rather than forget the decision on a restart.
    let dir = w.vaults[0].parent().unwrap();
    let parked = w.root.join("parked");
    fs::rename(dir, &parked).unwrap();
    fs::write(dir, b"not a directory").unwrap();
    let resp = http(&north, "POST", "/desk/finish-catch-up", &cookie, &form).await;
    assert!(resp.contains("/desk?e=opened") && holding(&north));
    fs::remove_file(dir).unwrap();
    fs::rename(&parked, dir).unwrap();

    let resp = http(&north, "POST", "/desk/finish-catch-up", &cookie, &form).await;
    assert!(resp.contains("/desk?ok=opened") && !holding(&north));
    assert!(check_in(&north, "Ana", "safe").await.contains("303"));
    drop(north);
    assert!(!holding(&w.start(0).unwrap()));
}

#[tokio::test]
async fn c4_a_neighbour_that_knows_more_does_not_end_the_hold() {
    let w = World::new("behind", 0xC48);
    let east = w.after_crash().await;
    let north = w.restored_north();
    // East still holds Sam. Its digest arrives, but the entries themselves are lost on the way.
    let payload = east.lock().unwrap().encode_sync_digest(11);
    let mut g = north.lock().unwrap();
    let ev = RadioInbound::RawSyncFrame {
        payload: payload.clone(),
    };
    g.ingest_radio_inbound_with_ack(0, ev, false, Instant::now())
        .unwrap();
    assert!(g.is_catching_up(), "over radio");
    let mut peers = UdpPeerTable::new();
    let src = SocketAddr::from(([10, 0, 0, 2], 4242));
    peers.add_static(src);
    ingest_udp_datagram(&mut g, &mut peers, src, &payload, 12, Instant::now()).unwrap();
    assert!(g.is_catching_up(), "over UDP");
}

#[tokio::test]
async fn c4_own_echo_or_an_empty_neighbour_does_not_end_the_hold() {
    let w = World::new("echo", 0xC43);
    let _east = w.after_crash().await;
    let north = w.restored_north();
    let mut g = north.lock().unwrap();
    let echo = RadioInbound::RawSyncFrame {
        payload: g.encode_sync_digest(7),
    };
    g.ingest_radio_inbound_with_ack(0, echo, false, Instant::now())
        .unwrap();
    assert!(g.is_catching_up(), "a repeater echoed our own digest");
    drop(g);

    // Both Hubs empty: they agree, but East never heard anything, so it can't vouch for that.
    let w = World::new("empty", 0xC44);
    let (north, east) = (w.restored_north(), w.start(1).unwrap());
    sync(&north, &east, 3);
    assert!(holding(&north));
}

#[tokio::test]
async fn c4_radio_is_told_not_logged_and_a_radio_digest_ends_the_hold() {
    let w = World::new("radio", 0xC45);
    let east = w.after_crash().await;
    let north = w.restored_north();
    let dm = || RadioInbound::HumanText {
        handle: "Ana".into(),
        origin_key: Some("pk:a1b2c3d4e5f6".into()),
        text: "HELP".into(),
        monotonic_only_on_help: false,
    };
    let send = |ev| {
        let mut g = north.lock().unwrap();
        g.ingest_radio_inbound_with_ack(0, ev, false, Instant::now())
            .unwrap()
    };
    let (_, reply) = send(dm());
    assert!(reply.unwrap().1.starts_with("NOT LOGGED"));
    assert_eq!(people(&north), who(&[("Kim", WelfareStatus::Safe)]));

    // Radio only, both ways.
    for salt in 0..4u32 {
        let mine = north.lock().unwrap().encode_sync_digest(100 + salt);
        let mut g = east.lock().unwrap();
        let ev = RadioInbound::RawSyncFrame { payload: mine };
        let (frames, _) = g
            .ingest_radio_inbound_with_ack(0, ev, false, Instant::now())
            .unwrap();
        let theirs = g.encode_sync_digest(200 + salt);
        drop(g);
        for payload in frames.into_iter().chain([theirs]) {
            send(RadioInbound::RawSyncFrame { payload });
        }
    }
    assert!(!holding(&north));
    let (_, reply) = send(dm());
    assert!(reply.unwrap().1.starts_with("OK: logged"));
    assert_eq!(people(&north).len(), 3, "Ana, Kim and Sam");
}

#[tokio::test]
async fn h5_only_the_latest_vault_on_this_device_starts_without_restored() {
    let w = World::new("detect", 0xC46);
    let record = last_save_path(&w.vaults[0]);
    fs::remove_file(&record).ok();
    assert!(w.start(0).is_ok(), "a kit that never ran has no history");

    let north = w.start(0).unwrap();
    check_in(&north, "Kim", "safe").await;
    drop(north);
    assert!(w.start(0).is_ok(), "a normal restart");
    let good = fs::read(&record).unwrap();
    let older = format!(
        "{} 1\n",
        String::from_utf8(good.clone())
            .unwrap()
            .split(' ')
            .next()
            .unwrap()
    );
    fs::write(&record, older).unwrap();
    assert!(
        w.start(0).is_ok(),
        "power cut between saving the vault and its record"
    );

    let other_hub = fs::read(last_save_path(&w.vaults[1])).unwrap();
    for (bad, why) in [(b"garbage".to_vec(), "malformed"), (other_hub, "other Hub")] {
        fs::write(&record, bad).unwrap();
        assert!(w.start(0).is_err(), "{why} record");
    }
    fs::remove_file(&record).unwrap();
    assert!(w.start(0).is_err(), "a spare device has no record");

    // Known limit: a copy of the whole folder brings its record along.
    fs::write(&record, good).unwrap();
    assert!(w.start(0).is_ok());
}

fn cli(vault: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_lantern"))
        .args(["--vault", vault.to_str().unwrap(), "--channel", CHANNEL])
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn h5_cli_refuses_a_restored_vault_until_restored_is_passed() {
    let w = World::new("cli", 0xC47);
    let v = &w.vaults[0];
    assert!(cli(v, &["--set-bulletin", "Water at 5"]).status.success());
    let backup = fs::read(v).unwrap();
    assert!(cli(v, &["--set-bulletin", "Water at 6"]).status.success());
    fs::write(v, backup).unwrap();

    for args in [
        &["--set-bulletin", "Water at 7"][..],
        &["--init", "--export-peer-invite"],
    ] {
        let out = cli(v, args);
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("--restored"));
    }
    assert!(cli(v, &["--restored"]).status.success());
    assert!(cli(v, &["--export-peer-invite"]).status.success());
    let out = cli(v, &["--set-bulletin", "Water at 7"]);
    assert!(!out.status.success(), "notices are entries too");
    assert!(String::from_utf8_lossy(&out.stderr).contains(HOLDING));
}
