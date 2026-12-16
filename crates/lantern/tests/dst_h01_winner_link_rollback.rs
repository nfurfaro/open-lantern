//! `H-01` (docs/plans/03-protocol-hardening.md): `P4` rollback symmetry on the *winner/granter*
//! side of a `D13` 1-tap Hub link.
//!
//! The adopter path (`adopt_and_merge_channel_with_pq`) already snapshots and restores on a failed
//! `LNVT1` write. These tests pin the same guarantee on the two winner paths
//! (`approve_discovered_hub_link` and the `ingest_hub_beacon` retry) and on the vault adapter:
//!
//! 1. A failed commit leaves zero in-RAM roster / `ferry_secret` / auth-mode / petname mutation.
//! 2. A failed commit emits zero `0x24 HubLinkGrantV1` / `0x28 RosterVouchV1` / digest frames.
//! 3. A real on-disk write failure leaves nothing staged in the adapter's in-memory vault that a
//!    later, unrelated successful save could flush (reload-from-disk shows no half-applied link).
//! 4. After the fault clears, the same link succeeds and emits the grant.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Instant;

use lantern::lantern_vault::{
    LanternVaultPersistence, generate_fleet_kits, load_lantern_vault_with_session_key,
};
use lantern::ops_hub::{
    HubConfig, HubServerState, LinkOutcome, MeshCoreBridgeMode, ingest_meshcore_event_with_mode,
};
use lantern::ops_runtime::OpsRuntimeError;
use lantern_meshcore::meshcore::MeshCoreEvent;
use lantern_ops::{ChannelAuthMode, HubLinkGrantV1, OpsAtom, PeerId, WelfareStatus};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;

const EPOCH_DAY: u32 = 20_650;

struct Hub {
    id: PeerId,
    vault_path: PathBuf,
    key_hex: String,
    state: HubServerState,
}

fn build_solo_hub(dir: &Path, hall: &str, slug: &str, seed: u64) -> Hub {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let _ = fs::remove_dir_all(dir);
    let kit = generate_fleet_kits(dir, slug, &[hall.to_string()], &mut rng)
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
    let vault_path = kit.dir.join("lantern.enc");
    let key_hex = fs::read_to_string(kit.dir.join("lantern.enc.key"))
        .unwrap()
        .trim()
        .to_string();
    let state = load_hub_state(&vault_path, &key_hex, slug, seed);
    Hub {
        id: kit.hub_id,
        vault_path,
        key_hex,
        state,
    }
}

fn load_hub_state(vault_path: &Path, key_hex: &str, channel: &str, seed: u64) -> HubServerState {
    let mut rng = ChaCha20Rng::seed_from_u64(seed ^ 0x5eed);
    let (vault, sk) = load_lantern_vault_with_session_key(vault_path, key_hex).unwrap();
    let ferry = vault.channel_ferry_secret(channel).unwrap();
    let names = vault.build_petname_map();
    let rt = vault.load_ops_runtime(channel, EPOCH_DAY).unwrap();
    let cfg = HubConfig::new("127.0.0.1:0".into(), None, &mut rng);
    let p = LanternVaultPersistence {
        vault,
        vault_path: vault_path.to_path_buf(),
        session_key: sk,
    };
    let mut hs = HubServerState::new(rt, names, cfg, EPOCH_DAY, Some(Box::new(p)));
    hs.set_ferry_secret(ferry);
    hs
}

fn reload_from_disk(hub: &Hub, seed: u64) -> HubServerState {
    let fid = hub.state.runtime.flock_id_hex.clone();
    load_hub_state(&hub.vault_path, &hub.key_hex, &fid, seed)
}

fn deliver_rf(hub: &mut Hub, raw: &[u8], now: Instant) -> Result<Vec<Vec<u8>>, OpsRuntimeError> {
    let ev = MeshCoreEvent::RawDataPush {
        last_snr_quarter_db: 24,
        last_rssi_dbm: -82,
        payload: raw.to_vec(),
    };
    ingest_meshcore_event_with_mode(
        &mut hub.state,
        &ev,
        Some(0),
        MeshCoreBridgeMode::Bridge,
        false,
        now,
    )
}

/// Everything the winner commit is allowed to touch, for exact before/after comparison.
#[derive(Debug, PartialEq)]
struct LinkSurface {
    members: Vec<PeerId>,
    coordinators: Vec<PeerId>,
    hub_relays: Vec<PeerId>,
    auth_mode: ChannelAuthMode,
    ferry_secret: Option<[u8; 32]>,
    petnames: Vec<(PeerId, String)>,
}

fn surface(hs: &HubServerState) -> LinkSurface {
    let cfg = &hs.runtime.state.config;
    LinkSurface {
        members: cfg.members.iter().copied().collect(),
        coordinators: cfg.coordinators.iter().copied().collect(),
        hub_relays: cfg.hub_relays.iter().copied().collect(),
        auth_mode: cfg.channel_auth_mode,
        ferry_secret: hs.ferry_secret,
        petnames: hs.petnames.iter().map(|(k, v)| (*k, v.clone())).collect(),
    }
}

fn assert_no_frames_emitted(hs: &mut HubServerState, ctx: &str) {
    assert!(
        hs.drain_rf_control_frames().is_empty(),
        "{ctx}: failed winner commit must emit zero RF control frames"
    );
    assert!(
        hs.drain_udp_control_frames().is_empty(),
        "{ctx}: failed winner commit must emit zero UDP control frames"
    );
}

/// Two solo Hubs that have heard each other's beacons. Returns `(winner, loser)` per
/// `deterministic_link_winner_with_peers` (both empty: highest `PeerId` wins).
fn discovered_pair(tag: &str, seed: u64) -> (PathBuf, Hub, Hub) {
    let root =
        std::env::temp_dir().join(format!("lantern_h01_{tag}_{}_{seed}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let mut a = build_solo_hub(&root.join("a"), "Pine Ridge Hall", "pine-ridge", seed);
    let mut b = build_solo_hub(
        &root.join("b"),
        "Cedar Hollow Hall",
        "cedar-hollow",
        seed + 1,
    );
    let now = Instant::now();
    let beacon_a = a.state.build_hub_beacon().unwrap().encode().unwrap();
    let beacon_b = b.state.build_hub_beacon().unwrap().encode().unwrap();
    deliver_rf(&mut a, &beacon_b, now).unwrap();
    deliver_rf(&mut b, &beacon_a, now).unwrap();
    let _ = a.state.drain_rf_control_frames();
    let _ = a.state.drain_udp_control_frames();
    let _ = b.state.drain_rf_control_frames();
    let _ = b.state.drain_udp_control_frames();
    let (winner, loser) = if a.id > b.id { (a, b) } else { (b, a) };
    (root, winner, loser)
}

#[test]
fn h01_approve_path_disk_fault_rolls_back_and_emits_nothing() {
    let (root, mut w, l) = discovered_pair("approve", 0xA101);
    let now = Instant::now();
    let before = surface(&w.state);
    assert!(!before.members.contains(&l.id));

    w.state.runtime.inject_disk_fail_next = true;
    let err = w.state.approve_discovered_hub_link(l.id, now);
    assert!(
        matches!(err, Err(OpsRuntimeError::Persistence(_))),
        "injected WAL fault must surface as Err(Persistence), got {err:?}"
    );
    assert_eq!(
        surface(&w.state),
        before,
        "H-01: failed winner commit must restore roster, ferry_secret, auth mode, and petnames"
    );
    assert!(
        w.state.discovered_hubs.contains_key(&l.id),
        "H-01: failed winner commit must keep the peer in discovery so Desk can retry"
    );
    assert_no_frames_emitted(&mut w.state, "approve");

    let reloaded = reload_from_disk(&w, 0xA101);
    assert_eq!(
        surface(&reloaded),
        before,
        "H-01: vault on disk must hold no trace of the failed link"
    );

    // Fault clears: the same Desk tap now commits and emits the grant.
    assert_eq!(
        w.state.approve_discovered_hub_link(l.id, now).unwrap(),
        LinkOutcome::LinkedAndSynced
    );
    assert!(w.state.runtime.state.config.members.contains(&l.id));
    assert!(
        w.state
            .drain_rf_control_frames()
            .iter()
            .any(|f| HubLinkGrantV1::decode(f).is_ok()),
        "successful winner commit must emit HubLinkGrantV1"
    );
    let reloaded = reload_from_disk(&w, 0xA102);
    assert!(
        reloaded.runtime.state.config.members.contains(&l.id),
        "successful winner commit must be durable across reboot"
    );
    let _ = fs::remove_dir_all(root);
}

#[test]
fn h01_beacon_retry_path_disk_fault_rolls_back_and_emits_nothing() {
    let (root, mut w, mut l) = discovered_pair("beacon", 0xB101);
    let now = Instant::now();
    let before = surface(&w.state);

    // First Desk approval fails on disk, leaving the approval pending.
    w.state.runtime.inject_disk_fail_next = true;
    assert!(w.state.approve_discovered_hub_link(l.id, now).is_err());
    assert_no_frames_emitted(&mut w.state, "approve");

    // Loser's next beacon re-enters the winner commit via `ingest_hub_beacon`; fault it again.
    let beacon_l = l.state.build_hub_beacon().unwrap().encode().unwrap();
    w.state.runtime.inject_disk_fail_next = true;
    let res = deliver_rf(&mut w, &beacon_l, now);
    assert!(
        matches!(res, Err(OpsRuntimeError::Persistence(_))),
        "beacon-path WAL fault must surface as Err(Persistence), got {res:?}"
    );
    assert_eq!(
        surface(&w.state),
        before,
        "H-01: failed beacon-path winner commit must restore all link state"
    );
    assert_no_frames_emitted(&mut w.state, "beacon");
    assert_eq!(surface(&reload_from_disk(&w, 0xB101)), before);

    // Fault clears: the next beacon commits and replies with the grant.
    let replies = deliver_rf(&mut w, &beacon_l, now).unwrap();
    let mut all = replies;
    all.extend(w.state.drain_rf_control_frames());
    assert!(
        all.iter().any(|f| HubLinkGrantV1::decode(f).is_ok()),
        "successful beacon-path commit must emit HubLinkGrantV1"
    );
    assert!(w.state.runtime.state.config.members.contains(&l.id));
    assert!(
        reload_from_disk(&w, 0xB102)
            .runtime
            .state
            .config
            .members
            .contains(&l.id)
    );
    let _ = l.state.drain_rf_control_frames();
    let _ = fs::remove_dir_all(root);
}

/// Real filesystem fault (read-only vault directory) rather than the RAM test hook: proves the
/// `LanternVaultPersistence` adapter does not keep the failed link staged in its in-memory vault,
/// where the next unrelated successful save would silently flush it to disk.
#[test]
fn h01_real_disk_fault_leaves_nothing_staged_for_next_save() {
    let (root, mut w, l) = discovered_pair("realdisk", 0xC101);
    let now = Instant::now();
    let before = surface(&w.state);
    let vault_dir = w.vault_path.parent().unwrap().to_path_buf();
    let orig_mode = fs::metadata(&vault_dir).unwrap().permissions().mode();

    fs::set_permissions(&vault_dir, fs::Permissions::from_mode(0o500)).unwrap();
    let probe = vault_dir.join("h01-write-probe");
    assert!(
        fs::write(&probe, b"x").is_err(),
        "test precondition: a 0500 directory must reject writes (are tests running as root?)"
    );
    let res = w.state.approve_discovered_hub_link(l.id, now);
    fs::set_permissions(&vault_dir, fs::Permissions::from_mode(orig_mode)).unwrap();

    assert!(
        matches!(res, Err(OpsRuntimeError::Persistence(_))),
        "read-only vault dir must surface as Err(Persistence), got {res:?}"
    );
    assert_eq!(surface(&w.state), before);
    assert_no_frames_emitted(&mut w.state, "real-disk");

    // An unrelated, successful save after the disk recovers must not smuggle the link out.
    let fid = w.state.runtime.flock_id_hex.clone();
    let persistence = &mut w.state.persistence;
    w.state
        .runtime
        .publish_local_atoms(
            EPOCH_DAY,
            &[OpsAtom::GuestCheckIn {
                slot: 0,
                status: WelfareStatus::Safe,
                handle: "Ana".into(),
                note: String::new(),
            }],
            |pending| {
                if let Some(p) = persistence.as_mut() {
                    p.save_pending_ops(&fid, pending)?;
                }
                Ok(())
            },
        )
        .unwrap();

    let reloaded = reload_from_disk(&w, 0xC102);
    assert_eq!(
        surface(&reloaded),
        before,
        "H-01: failed link must not leak into the vault via a later unrelated save"
    );
    assert_eq!(reloaded.runtime.state.committed.op_log.len(), 1);
    let _ = fs::remove_dir_all(root);
}
