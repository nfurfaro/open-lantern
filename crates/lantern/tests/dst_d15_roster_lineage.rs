//! `D15` / `D16` through the Hub shell with a real `LNVT1` vault on disk:
//!
//! 1. An inbound `0x28` vouch is stored in the WAL-gated core edge set, not in the anchors.
//! 2. It is relayed byte-for-byte with its original signature; this Hub never re-signs a vouch
//!    for a peer it does not anchor.
//! 3. The edge survives a reboot (vault reload), so the Hub still knows and can relay it (`C13`).
//! 4. Blocking the voucher after the reboot revokes the sockpuppet it alone vouched for.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use lantern::lantern_vault::{
    LanternVaultPersistence, generate_fleet_kits, load_lantern_vault_with_session_key,
};
use lantern::ops_hub::{
    HubConfig, HubServerState, LinkOutcome, MeshCoreBridgeMode, RosterVouchOutcome,
    block_peer_durable, ingest_meshcore_event_with_mode,
};
use lantern_crypto::{MaskKeypair, derive_key};
use lantern_meshcore::meshcore::MeshCoreEvent;
use lantern_ops::{PeerId, RosterVouchV1};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;

const EPOCH_DAY: u32 = 20_650;

struct Hub {
    id: PeerId,
    vault_path: PathBuf,
    key_hex: String,
    state: HubServerState,
}

fn load_hub_state(vault_path: &Path, key_hex: &str, channel: &str, seed: u64) -> HubServerState {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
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

fn deliver_rf(hub: &mut Hub, raw: &[u8], now: Instant) {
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
    .unwrap();
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Link two solo Hubs; returns `(root, winner, loser)` with the loser adopted into the winner's
/// channel and each anchoring the other.
fn linked_pair(tag: &str, seed: u64) -> (PathBuf, Hub, Hub) {
    let root =
        std::env::temp_dir().join(format!("lantern_d15_{tag}_{}_{seed}", std::process::id()));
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
    deliver_rf(&mut a, &beacon_b, now);
    deliver_rf(&mut b, &beacon_a, now);
    let (mut w, mut l) = if a.id > b.id { (a, b) } else { (b, a) };
    assert_eq!(
        l.state.approve_discovered_hub_link(w.id, now).unwrap(),
        LinkOutcome::WaitingForPeer
    );
    assert_eq!(
        w.state.approve_discovered_hub_link(l.id, now).unwrap(),
        LinkOutcome::LinkedAndSynced
    );
    for f in w.state.drain_rf_control_frames() {
        let ev = MeshCoreEvent::RawDataPush {
            last_snr_quarter_db: 24,
            last_rssi_dbm: -82,
            payload: f,
        };
        let _ = ingest_meshcore_event_with_mode(
            &mut l.state,
            &ev,
            Some(0),
            MeshCoreBridgeMode::Bridge,
            false,
            now,
        );
    }
    assert_eq!(
        l.state.runtime.state.config.channel_id, w.state.runtime.state.config.channel_id,
        "loser must have adopted the winner's channel"
    );
    let _ = w.state.drain_rf_control_frames();
    let _ = w.state.drain_udp_control_frames();
    (root, w, l)
}

#[test]
fn d15_d16_vouch_is_durable_relayed_verbatim_and_revoked_with_its_voucher() {
    let (root, mut w, l) = linked_pair("durable", 0xD150);
    let now = Instant::now();
    let cid = w.state.runtime.state.config.channel_id;
    let anchors_before = w.state.runtime.state.config.clone();

    // A stolen `l` mints a sockpuppet coordinator.
    let mallory_kp = MaskKeypair::from_seed(derive_key("pine-ridge-d15", &[b"mallory"]));
    let mallory = PeerId::from(mallory_kp.public_key());
    let vouch =
        RosterVouchV1::sign(&l.state.runtime.local_kp, &cid, mallory, true, true, None).unwrap();
    let original = vouch.encode();

    // 1. Stored in the core edge set; anchors untouched.
    let outcome = w.state.ingest_roster_vouch(vouch.clone(), now).unwrap();
    let RosterVouchOutcome::NewlyApplied(relay) = outcome else {
        panic!("expected NewlyApplied, got {outcome:?}");
    };
    assert_eq!(
        w.state.runtime.state.config, anchors_before,
        "D15: anchors are never mutated by a vouch"
    );
    assert!(
        w.state
            .runtime
            .state
            .effective_roster()
            .is_live_principal(&mallory)
    );
    assert!(
        matches!(
            w.state.ingest_roster_vouch(vouch.clone(), now).unwrap(),
            RosterVouchOutcome::AlreadyKnownVerified
        ),
        "duplicate vouch is idempotent"
    );

    // 2. Relayed byte-for-byte; never re-signed under `w`'s key.
    assert!(
        contains(&relay, &original),
        "relay must carry the original signed bytes"
    );
    let w_resigned =
        RosterVouchV1::sign(&w.state.runtime.local_kp, &cid, mallory, true, true, None)
            .unwrap()
            .encode();
    let frames = w.state.build_roster_vouch_frames();
    assert!(frames.iter().any(|f| contains(f, &original)));
    assert!(
        frames.iter().all(|f| !contains(f, &w_resigned)),
        "D15: a Hub must never re-sign a vouch for a peer it does not anchor"
    );

    // 3. Reboot: the edge comes back from the vault (D16 / C13).
    let fid = w.state.runtime.flock_id_hex.clone();
    w.state = load_hub_state(&w.vault_path, &w.key_hex, &fid, 0xD151);
    assert_eq!(
        w.state.runtime.state.committed.roster_vouches[&l.id][&mallory], vouch,
        "D16: verified vouch edge must survive reboot"
    );
    assert!(
        w.state
            .runtime
            .state
            .effective_roster()
            .is_live_principal(&mallory)
    );
    assert!(
        w.state
            .build_roster_vouch_frames()
            .iter()
            .any(|f| contains(f, &original)),
        "rebooted Hub must still relay the original vouch"
    );

    // 4. Blocking the voucher revokes the sockpuppet it alone vouched for, durably.
    block_peer_durable(&mut w.state, l.id).unwrap();
    let eff = w.state.runtime.state.effective_roster();
    assert!(eff.revoked.contains(&mallory));
    assert!(
        w.state
            .build_roster_vouch_frames()
            .iter()
            .all(|f| !contains(f, &original)),
        "a revoked lineage must no longer be relayed"
    );
    let reloaded = load_hub_state(&w.vault_path, &w.key_hex, &fid, 0xD152);
    assert!(
        reloaded
            .runtime
            .state
            .effective_roster()
            .revoked
            .contains(&mallory)
    );
    let _ = fs::remove_dir_all(root);
}
