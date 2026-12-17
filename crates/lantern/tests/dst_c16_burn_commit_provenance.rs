//! `C16`: a peer's PQ burn commitment comes only from that peer's own signature or the local Desk.
//!
//! Pine North anchors East and West. South is introduced only over the air. A stolen East tries
//! to plant a forged commitment for South, in every arrival order, through the real Hub shell and
//! an `LNVT1` vault on disk.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use lantern::lantern_vault::{
    LanternVaultPersistence, generate_fleet_kits, load_lantern_vault_with_session_key,
};
use lantern::ops_hub::{HubConfig, HubServerState, block_peer_durable};
use lantern_crypto::{MaskKeypair, derive_key, derive_pq_burn_commit};
use lantern_ops::{PeerId, RosterVouchV1};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;

const EPOCH_DAY: u32 = 20_650;
const CHANNEL: &str = "pine-ridge";
const GENUINE: [u8; 32] = [0x51; 32];
const FORGED: [u8; 32] = [0xE7; 32];

fn load(vault_path: &Path, key_hex: &str, seed: u64) -> HubServerState {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let (vault, session_key) = load_lantern_vault_with_session_key(vault_path, key_hex).unwrap();
    let ferry = vault.channel_ferry_secret(CHANNEL).unwrap();
    let names = vault.build_petname_map();
    let rt = vault.load_ops_runtime(CHANNEL, EPOCH_DAY).unwrap();
    let cfg = HubConfig::new("127.0.0.1:0".into(), None, &mut rng);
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
    north: HubServerState,
    north_vault: PathBuf,
    north_key: String,
    east: HubServerState,
    west: HubServerState,
    south_kp: MaskKeypair,
    south: PeerId,
}

impl World {
    fn new(tag: &str, seed: u64) -> Self {
        let root =
            std::env::temp_dir().join(format!("lantern_c16_{tag}_{}_{seed}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let mut rng = ChaCha20Rng::seed_from_u64(seed);
        let halls = ["Pine North", "Pine East", "Pine West"].map(String::from);
        let kits = generate_fleet_kits(&root, CHANNEL, &halls, &mut rng).unwrap();
        let mut loaded = Vec::new();
        for (i, kit) in kits.iter().enumerate() {
            let vault = kit.dir.join("lantern.enc");
            let key = fs::read_to_string(kit.dir.join("lantern.enc.key")).unwrap();
            let key = key.trim().to_string();
            loaded.push((load(&vault, &key, seed + i as u64), vault, key));
        }
        let west = loaded.pop().unwrap().0;
        let east = loaded.pop().unwrap().0;
        let (north, north_vault, north_key) = loaded.pop().unwrap();
        let south_kp = MaskKeypair::from_seed(derive_key("pine-ridge-c16", &[b"south"]));
        let south = PeerId::from(south_kp.public_key());
        Self {
            root,
            north,
            north_vault,
            north_key,
            east,
            west,
            south_kp,
            south,
        }
    }

    fn vouch(&self, voucher: &MaskKeypair, preimage: &[u8; 32]) -> RosterVouchV1 {
        let cid = self.north.runtime.state.config.channel_id;
        let commit = derive_pq_burn_commit(self.south.as_bytes(), preimage);
        RosterVouchV1::sign(voucher, &cid, self.south, true, true, Some(commit)).unwrap()
    }

    fn deliver(&mut self, vouch: RosterVouchV1) {
        self.north
            .ingest_roster_vouch(vouch, Instant::now())
            .unwrap();
    }

    /// Reveal `preimage` for South at North; true when South ends up latched.
    fn burn(&mut self, preimage: [u8; 32]) -> bool {
        let _ = self
            .north
            .trigger_local_pq_burn(self.south, preimage, Instant::now());
        self.north.runtime.state.blocked_latch.contains(&self.south)
    }

    fn reboot_north(&mut self) {
        self.north = load(&self.north_vault, &self.north_key, 0xC16F);
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn c16_stolen_voucher_cannot_disable_the_genuine_burn_code() {
    let mut w = World::new("genuine", 0xC160);
    let forged = w.vouch(&w.east.runtime.local_kp, &FORGED);
    let west = w.vouch(&w.west.runtime.local_kp, &GENUINE);
    let own = w.vouch(&w.south_kp, &GENUINE);
    w.deliver(forged);
    w.deliver(west);
    w.deliver(own);
    let east_id = w.east.runtime.state.config.self_id;
    block_peer_durable(&mut w.north, east_id).unwrap();
    w.reboot_north();
    assert!(
        w.burn(GENUINE),
        "South's genuine burn code must work although East spoke first"
    );
}

#[test]
fn c16_stolen_voucher_cannot_burn_another_hall_with_a_forged_code() {
    let mut w = World::new("forged", 0xC161);
    let forged = w.vouch(&w.east.runtime.local_kp, &FORGED);
    w.deliver(forged);
    assert!(
        !w.burn(FORGED),
        "a commitment relayed by another hall must never be honored"
    );
}
