//! Standalone `lantern` binary — offline `<4 KB` zero-JS Community Hub,
//! stock MeshCore Companion bridge (`0x02`/`0x03`/`0x07`/`0x08` text + `0x19`/`0x84`
//! raw repeater sync), verified `.apk`/`.uf2`/guide shelf, and Wi-Fi / HaLow UDP sync.
//!
//! Powered by Spine 5 (`lantern-ops`) + `lantern-meshcore` with zero forked logic.

use std::path::{Path, PathBuf};

use clap::Parser;
use lantern::current_utc_day_epoch;
use lantern::hub_access::DeskPin;
use lantern::kdf::Argon2Params;
use lantern::lantern_vault::{
    LanternVault, derive_lantern_keyfile_session_key, derive_lantern_session_key,
    generate_fleet_kits, humanize_channel_name, load_lantern_vault_with_session_key,
    read_last_save, save_lantern_vault_with_session_key, truncate_petname,
};
use lantern::ops_hub::{
    MeshCoreBridgeMode, MeshCoreCivicConfig, allow_peer_in_vault, export_peer_invite_from_vault,
    join_vault_with_peer_invite, run_meshcore_civic_hub,
};
use lantern::vault_container::{VaultFileLock, VaultSessionKey, write_atomic_0600};
use rand::RngCore;
use rand::rngs::OsRng;
use zeroize::{Zeroize, Zeroizing};

#[derive(Parser, Debug)]
#[command(
    name = "lantern",
    about = "Offline zero-JS Community Hub & Mutual-Aid Board for Wi-Fi, MeshCore, and HaLow"
)]
struct Cli {
    /// Path to encrypted hub vault file.
    #[arg(long, default_value = "lantern.enc")]
    vault: PathBuf,

    /// Read (or auto-create on --init) a 0600 vault passphrase file (avoids secrets in argv).
    #[arg(long)]
    passphrase_file: Option<PathBuf>,

    /// Desk PIN file unlocking desk mode in the browser (default: <vault>.desk; created by
    /// --init). Without it, desk mode is off and nobody can close other people's posts.
    #[arg(long)]
    desk_pin_file: Option<PathBuf>,

    /// Explicit insecure dev passphrase for throwaway local tests only.
    #[arg(long)]
    insecure_dev_pass: bool,

    /// Auto-initialize vault, passphrase file, channel, and hub roster on first run if missing.
    #[arg(long)]
    init: bool,

    /// Community / hall channel name (e.g. "pine-ridge" or "emergency").
    #[arg(long, default_value = "emergency")]
    channel: String,

    /// Human-readable display name for this hall (<= 20 UTF-8 bytes, e.g. "Pine Ridge Arena").
    #[arg(long)]
    hall_name: Option<String>,

    /// Pre-storm fleet generator: create one pre-paired kit folder per hall under <OUT_DIR> and exit.
    #[arg(long)]
    init_fleet: Option<PathBuf>,

    /// Comma-separated list of hall names for --init-fleet (e.g. "Pine Ridge Arena,Oak School,Firehall 2").
    #[arg(long)]
    halls: Option<String>,

    /// Maximum isolated guest check-in slots retained per Hub (`1..=4096`, default `1024`).
    #[arg(long, default_value_t = lantern_ops::DEFAULT_MAX_GUESTS_PER_HUB)]
    max_guests: u16,

    /// HTTP bind address for the zero-JS Lantern Hub web portal.
    #[arg(long, default_value = "127.0.0.1:8080")]
    listen: String,

    /// Directory of verified offline files (.apk, .uf2, regional maps, guides) served at /blob/<blake3>.
    #[arg(long)]
    blob_dir: Option<PathBuf>,

    /// Optional directory of offline {z}/{x}/{y}.png raster map tiles (+ optional center.txt) for /map.
    #[arg(long)]
    map_tiles: Option<PathBuf>,

    /// List candidate USB serial radio ports (/dev/ttyACM*, /dev/ttyUSB*, /dev/cu.usb*) and exit.
    #[arg(long)]
    list_ports: bool,

    /// Optional USB serial port of a stock MeshCore Companion radio (e.g. /dev/ttyACM0).
    #[arg(long)]
    meshcore_port: Option<PathBuf>,

    /// MeshCore radio role: `bridge` (chN + DMs + sync), `dm-only` (private DMs + sync), or `sync-only`.
    #[arg(long, default_value = "bridge")]
    meshcore_mode: MeshCoreBridgeMode,

    /// Optional USB serial port of a stock Meshtastic radio (e.g. /dev/ttyUSB0, D12).
    #[arg(long)]
    meshtastic_port: Option<PathBuf>,

    /// Meshtastic radio role: `bridge` (chN + DMs + sync), `dm-only` (private DMs + sync), or `sync-only`.
    #[arg(long, default_value = "bridge")]
    meshtastic_mode: MeshCoreBridgeMode,

    /// Meshtastic secondary channel index for Lantern text & PRIVATE_APP sync (default 1 = "lantern").
    #[arg(long, default_value_t = lantern_meshtastic::LANTERN_MESHTASTIC_CHANNEL_IDX)]
    meshtastic_channel_idx: u8,

    /// Auto-provision Meshtastic secondary channel "lantern" if absent during config handshake.
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    meshtastic_provision_channel: bool,

    /// Meshtastic LoRa hop limit for PRIVATE_APP CRDT sync broadcasts (`1..=7`, default `3`).
    #[arg(long, default_value_t = 3, value_parser = clap::value_parser!(u8).range(1..=7))]
    meshtastic_hop_limit: u8,

    /// Seconds between Meshtastic "DM this node to check in" beacons on the primary channel
    /// (0 = off, otherwise 900..=86400). The first goes out 2 minutes after the radio connects.
    #[arg(
        long,
        default_value_t = lantern::radio_transport::DEFAULT_MESHTASTIC_BEACON_SECS,
        value_parser = parse_meshtastic_beacon_secs
    )]
    meshtastic_beacon_interval_secs: u64,

    /// Rename the Meshtastic radio to "Lantern <hall>" (short name LNTN) so people can find it
    /// to send a direct message.
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    meshtastic_name_radio: bool,

    /// MeshCore channel index for structured radio ops (default 1 = auto-provisioned `#lantern`; use 0 for Public).
    #[arg(long, default_value_t = 1)]
    channel_idx: u8,

    /// MeshCore channel index for optional discovery beacons (default 0 = Public).
    #[arg(long, default_value_t = 0)]
    beacon_channel_idx: u8,

    /// Local Wi-Fi SSID announced in optional civic beacons.
    #[arg(long, default_value = "Lantern")]
    wifi_ssid: String,

    /// Civic beacon interval in seconds (0 = disabled).
    #[arg(long, default_value_t = 0)]
    beacon_interval_secs: u64,

    /// Optional local UDP bind address for multi-Lantern Wi-Fi / HaLow sync (e.g. 0.0.0.0:4242).
    #[arg(long)]
    udp: Option<String>,

    /// Optional peer Lantern UDP address (repeatable, e.g. --udp-peer 192.168.4.2:4242).
    #[arg(long = "udp-peer")]
    udp_peers: Vec<String>,

    /// Anti-entropy 32B SyncDigestV1 interval in seconds (default 60, jittered ±25%).
    #[arg(long, default_value_t = 60)]
    sync_interval_secs: u64,

    /// Print a signed `lantern1:...` peer invite token (and this Hub's public key) to stdout and exit.
    #[arg(long)]
    export_peer_invite: bool,

    /// Join an existing Lantern network using a signed `lantern1:...` peer invite token.
    #[arg(long)]
    join: Option<String>,

    /// Authorize a peer Lantern Hub's 64-hex Ed25519 public key into this Hub's roster (repeatable).
    #[arg(long = "allow-peer")]
    allow_peers: Vec<String>,

    /// Permanently revoke a compromised peer Hub or member's 64-hex public key and exit (repeatable).
    #[arg(long = "block-peer")]
    block_peers: Vec<String>,

    /// Pin an Official Coordinator Notice (<= 112 UTF-8 bytes) for this channel and exit.
    #[arg(long)]
    set_bulletin: Option<String>,

    /// Clear the active Official Coordinator Notice for this channel and exit.
    #[arg(long)]
    clear_bulletin: bool,

    /// Export encrypted `.bfferry` sync bundle for USB/phone sneakernet transport and exit.
    #[arg(long)]
    export_ferry: Option<PathBuf>,

    /// Import an encrypted `.bfferry` sync bundle into the Hub vault (when Hub is stopped) and exit.
    #[arg(long)]
    import_ferry: Option<PathBuf>,

    /// Run once after restoring this Hub from a backup, SD card copy or kit folder, then exit.
    /// Until it has caught up with a neighbour, the restored Hub takes no new entries.
    #[arg(long)]
    restored: bool,

    /// Enforce strict 16-byte PQ-PSK channel MAC (`0x26`) on all sync frames (no bare downgrade, D14).
    #[arg(long)]
    strict_pq_mac: bool,

    /// Apply a 32-byte post-quantum emergency burn revocation (`<target_pk_64hex>:<preimage_64hex>`, D14) and exit.
    #[arg(long = "pq-burn")]
    pq_burns: Vec<String>,
}

/// `--meshtastic-beacon-interval-secs`: `0` (off) or `900..=86400`. The primary channel is
/// shared with every Meshtastic user in range, so a short interval is refused, not clamped.
fn parse_meshtastic_beacon_secs(raw: &str) -> Result<u64, String> {
    use lantern::radio_transport::MIN_MESHTASTIC_BEACON_SECS;
    let secs: u64 = raw
        .trim()
        .parse()
        .map_err(|_| format!("'{raw}' is not a whole number of seconds"))?;
    if secs == 0 || (MIN_MESHTASTIC_BEACON_SECS..=86_400).contains(&secs) {
        Ok(secs)
    } else {
        Err(format!(
            "must be 0 (off) or {MIN_MESHTASTIC_BEACON_SECS}..=86400 seconds, got {secs}"
        ))
    }
}

fn append_extension(vault: &Path, suffix: &str) -> PathBuf {
    let mut os = vault.as_os_str().to_owned();
    os.push(suffix);
    PathBuf::from(os)
}

fn legacy_sidecar_path(vault: &Path, ext: &str) -> PathBuf {
    let mut p = vault.to_path_buf();
    p.set_extension(ext);
    p
}

fn read_secret_line(path: &Path) -> Result<Zeroizing<String>, Box<dyn std::error::Error>> {
    let raw = Zeroizing::new(std::fs::read_to_string(path)?);
    let line = raw
        .trim_end_matches('\0')
        .lines()
        .next()
        .unwrap_or("")
        .trim_end_matches('\0')
        .trim()
        .to_string();
    if line.is_empty() {
        return Err(format!("secret file '{}' is empty", path.display()).into());
    }
    Ok(Zeroizing::new(line))
}

enum VaultCredential {
    /// Explicit passphrase mode (`KDF_ID_ARGON2ID_V13 = 0x01`): never writes a sidecar keyfile.
    Passphrase(Zeroizing<String>),
    /// Appliance keyfile mode (`KDF_ID_RAW_KEYFILE_V1 = 0x02`): 32-byte raw secret in `<vault>.key`.
    RawKeyfile {
        raw_key: [u8; 32],
        hex_str: Zeroizing<String>,
    },
}

impl Drop for VaultCredential {
    fn drop(&mut self) {
        if let Self::RawKeyfile { raw_key, .. } = self {
            raw_key.zeroize();
        }
    }
}

impl VaultCredential {
    fn as_open_secret(&self) -> &str {
        match self {
            Self::Passphrase(p) => p.as_str(),
            Self::RawKeyfile { hex_str, .. } => hex_str.as_str(),
        }
    }

    fn derive_new_session_key(
        &self,
        rng: &mut OsRng,
    ) -> Result<VaultSessionKey, Box<dyn std::error::Error>> {
        match self {
            Self::Passphrase(p) => Ok(derive_lantern_session_key(
                p.as_str(),
                Argon2Params::DESKTOP,
                rng,
            )?),
            Self::RawKeyfile { raw_key, .. } => {
                Ok(derive_lantern_keyfile_session_key(raw_key, rng))
            }
        }
    }
}

fn resolve_vault_credential(
    cli: &Cli,
    rng: &mut OsRng,
) -> Result<VaultCredential, Box<dyn std::error::Error>> {
    if let Some(ref p) = cli.passphrase_file {
        if p.exists() {
            return Ok(VaultCredential::Passphrase(read_secret_line(p)?));
        }
        if cli.init {
            let mut secret = [0u8; 24];
            rng.fill_bytes(&mut secret);
            let pass = Zeroizing::new(hex::encode(secret));
            secret.zeroize();
            let content = Zeroizing::new(format!("{}\n", pass.as_str()));
            write_atomic_0600(p, content.as_bytes(), rng)?;
            eprintln!("Created 0600 passphrase file at {}", p.display());
            return Ok(VaultCredential::Passphrase(pass));
        }
        return Err(format!(
            "passphrase file '{}' does not exist (pass --init to auto-create it)",
            p.display()
        )
        .into());
    }
    if let Ok(env_p) = std::env::var("LANTERN_PASSPHRASE")
        && !env_p.is_empty()
    {
        return Ok(VaultCredential::Passphrase(Zeroizing::new(env_p)));
    }
    if let Ok(env_p) = std::env::var("BLACKFEATHER_PASSPHRASE")
        && !env_p.is_empty()
    {
        return Ok(VaultCredential::Passphrase(Zeroizing::new(env_p)));
    }
    if cli.insecure_dev_pass {
        eprintln!(
            "WARNING: using insecure dev passphrase (--insecure-dev-pass). Do NOT use in production!"
        );
        return Ok(VaultCredential::Passphrase(Zeroizing::new(
            "blackfeather-dev-pass".to_string(),
        )));
    }

    // Default appliance mode (`D10`): `<vault>.key` raw 32-byte keyfile, falling back on read to
    // legacy `<vault-stem>.pass` if an older vault already exists on disk.
    let keyfile_path = append_extension(&cli.vault, ".key");
    if keyfile_path.exists() {
        let hex_str = read_secret_line(&keyfile_path)?;
        let mut decoded = hex::decode(hex_str.as_str())
            .map_err(|_| format!("keyfile '{}' is not valid 64-hex", keyfile_path.display()))?;
        if decoded.len() != 32 {
            decoded.zeroize();
            return Err(format!(
                "keyfile '{}' must contain 32 bytes (64 hex chars)",
                keyfile_path.display()
            )
            .into());
        }
        let mut raw_key = [0u8; 32];
        raw_key.copy_from_slice(&decoded);
        decoded.zeroize();
        return Ok(VaultCredential::RawKeyfile { raw_key, hex_str });
    }
    let legacy_pass = legacy_sidecar_path(&cli.vault, "pass");
    if legacy_pass.exists() {
        return Ok(VaultCredential::Passphrase(read_secret_line(&legacy_pass)?));
    }
    if cli.init {
        let mut raw_key = [0u8; 32];
        rng.fill_bytes(&mut raw_key);
        let hex_str = Zeroizing::new(hex::encode(raw_key));
        let content = Zeroizing::new(format!("{}\n", hex_str.as_str()));
        write_atomic_0600(&keyfile_path, content.as_bytes(), rng)?;
        eprintln!(
            "Created 0600 appliance keyfile at {} (zero-Argon2id fast boot; see SECURITY.md)",
            keyfile_path.display()
        );
        return Ok(VaultCredential::RawKeyfile { raw_key, hex_str });
    }
    Err(format!(
        "vault keyfile '{}' not found (pass --init on first run, or set LANTERN_PASSPHRASE / --passphrase-file)",
        keyfile_path.display()
    )
    .into())
}

/// Load the desk PIN, creating it atomically (`0600`) on `--init`. Prefers appended `<vault>.desk`
/// and falls back on read to legacy `<vault-stem>.desk`.
fn resolve_desk_pin(
    cli: &Cli,
    rng: &mut OsRng,
) -> Result<Option<DeskPin>, Box<dyn std::error::Error>> {
    let preferred = cli
        .desk_pin_file
        .clone()
        .unwrap_or_else(|| append_extension(&cli.vault, ".desk"));
    let legacy = legacy_sidecar_path(&cli.vault, "desk");
    let existing = if preferred.exists() {
        Some(preferred.clone())
    } else if cli.desk_pin_file.is_none() && legacy.exists() {
        Some(legacy)
    } else {
        None
    };
    if let Some(path) = existing {
        let first_line = read_secret_line(&path)?;
        let pin = DeskPin::parse(first_line.as_str())
            .map_err(|e| format!("desk PIN file '{}': {e}", path.display()))?;
        eprintln!("Desk mode on (PIN in {})", path.display());
        return Ok(Some(pin));
    }
    if cli.init {
        let pin = DeskPin::generate(rng);
        let shown = pin.display();
        let content = Zeroizing::new(format!("{shown}\n"));
        write_atomic_0600(&preferred, content.as_bytes(), rng)?;
        eprintln!(
            "\n+------------------------------------------------------------+\n\
             |  LANTERN DESK PIN (write this on a card inside the kit)   |\n\
             |                                                            |\n\
             |                    {shown}                         |\n\
             |                                                            |\n\
             |  Saved (0600): {}                                          \n\
             |  Staff sign in at /desk · Never post this PIN publicly.   |\n\
             +------------------------------------------------------------+\n",
            preferred.display()
        );
        return Ok(Some(pin));
    }
    eprintln!(
        "Desk mode off: no desk PIN file at {} (run once with --init to create one)",
        preferred.display()
    );
    Ok(None)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    if cli.list_ports {
        let ports = lantern_meshcore::serial::list_serial_ports();
        if ports.is_empty() {
            println!("No USB serial radio ports found under /dev.");
            println!(
                "Plug in your MeshCore or Meshtastic radio with a data-capable USB cable and re-run."
            );
        } else {
            println!("Detected USB serial radio port(s):");
            for p in &ports {
                println!("  {}", p.display());
            }
            println!(
                "\nPass a direct path above to --meshcore-port or --meshtastic-port (symlinks are rejected, except the appliance's /dev/ttyLANTERN_*)."
            );
        }
        return Ok(());
    }
    let mut rng = OsRng;

    if let Some(ref fleet_dir) = cli.init_fleet {
        let raw_halls = cli.halls.as_deref().unwrap_or("");
        let halls: Vec<String> = raw_halls
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let kits = generate_fleet_kits(fleet_dir, &cli.channel, &halls, &mut rng)?;
        println!(
            "Generated {} pre-paired Lantern hall kit(s) in {} (network '{}'):",
            kits.len(),
            fleet_dir.display(),
            cli.channel
        );
        for kit in &kits {
            println!(
                "  - {} -> {} (Desk PIN: {}, Hub ID: {}..)",
                kit.hall_name,
                kit.dir.display(),
                kit.desk_pin_display,
                &kit.hub_id.to_hex()[..12]
            );
        }
        println!(
            "Offline PQ emergency burn sheet written (0600): {} (KEEP OFFLINE!)",
            fleet_dir.join("BURN-CODES.txt").display()
        );
        return Ok(());
    }
    let cred = resolve_vault_credential(&cli, &mut rng)?;
    let desk_pin = resolve_desk_pin(&cli, &mut rng)?;

    let will_mutate_offline = cli.init
        || cli.restored
        || cli.join.is_some()
        || !cli.allow_peers.is_empty()
        || !cli.block_peers.is_empty()
        || !cli.pq_burns.is_empty()
        || cli.strict_pq_mac
        || cli.set_bulletin.is_some()
        || cli.clear_bulletin
        || cli.import_ferry.is_some();
    let mut offline_lock = if will_mutate_offline {
        Some(VaultFileLock::try_acquire(&cli.vault)?)
    } else {
        None
    };

    // Read before the vault: see `LanternVault::check_is_latest`.
    let last_save = read_last_save(&cli.vault)?;
    let (mut vault, session_key): (LanternVault, VaultSessionKey) = if cli.vault.exists() {
        let (mut vault, session_key) =
            load_lantern_vault_with_session_key(&cli.vault, cred.as_open_secret())?;
        if cli.restored {
            vault.mark_restored(last_save.as_ref(), current_utc_day_epoch())?;
            save_lantern_vault_with_session_key(&cli.vault, &session_key, &mut vault, &mut rng)?;
            println!(
                "Marked as restored. Start the Hub again without --restored. It takes new entries once a neighbour confirms it has everything, or when staff open it at /desk."
            );
            return Ok(());
        }
        vault.check_is_latest(last_save.as_ref())?;
        (vault, session_key)
    } else if cli.init && !cli.restored {
        if let Some(parent) = cli.vault.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let petname = cli
            .hall_name
            .as_deref()
            .map(truncate_petname)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| humanize_channel_name(&cli.channel));
        let mut v = LanternVault::initialize(petname, &mut rng);
        v.ensure_channel(&cli.channel, &mut rng)?;
        let sk = cred.derive_new_session_key(&mut rng)?;
        save_lantern_vault_with_session_key(&cli.vault, &sk, &mut v, &mut rng)?;
        (v, sk)
    } else {
        return Err(format!(
            "vault '{}' does not exist (pass --init to create a Lantern Hub vault on first run)",
            cli.vault.display()
        )
        .into());
    };
    drop(cred);

    let mut active_channel = cli.channel.clone();
    let mut vault_dirty = false;

    if let Some(ref invite_token) = cli.join {
        let (self_id, joined_name) = join_vault_with_peer_invite(&mut vault, invite_token)?;
        active_channel = joined_name;
        vault_dirty = true;
        eprintln!(
            "Joined channel '{}' via verified peer invite (this Hub's pubkey: {})",
            active_channel,
            self_id.to_hex()
        );
    }

    // Ensure the requested channel exists (if reusing an existing vault with a new channel name).
    if vault.resolve_channel(&active_channel).is_err() {
        if !cli.init {
            let known: Vec<String> = vault
                .channels
                .values()
                .map(|c| format!("'{}'", c.name))
                .collect();
            return Err(format!(
                "channel '{}' not found in vault, which has {} (pass --init to add a new one)",
                active_channel,
                known.join(", ")
            )
            .into());
        }
        vault.ensure_channel(&active_channel, &mut rng)?;
        vault_dirty = true;
    }

    for peer_hex in &cli.allow_peers {
        let allowed = allow_peer_in_vault(&mut vault, &active_channel, peer_hex)?;
        vault_dirty = true;
        eprintln!(
            "Authorized peer Hub {} on channel '{}'",
            allowed.to_hex(),
            active_channel
        );
    }

    if cli.strict_pq_mac {
        let fid_hex = vault.resolve_channel(&active_channel)?.flock_id_hex.clone();
        if let Some(ch) = vault.channels.get_mut(&fid_hex)
            && ch.channel_auth_mode != lantern_ops::ChannelAuthMode::StrictPqMac
        {
            ch.channel_auth_mode = lantern_ops::ChannelAuthMode::StrictPqMac;
            vault_dirty = true;
            eprintln!(
                "Enabled StrictPqMac (0x26 16B PQ-PSK channel MAC) on channel '{active_channel}'"
            );
        }
    }

    let mut exit_after_offline_op = false;
    if !cli.block_peers.is_empty()
        || !cli.pq_burns.is_empty()
        || cli.set_bulletin.is_some()
        || cli.clear_bulletin
    {
        let observed = current_utc_day_epoch();
        if vault.resolve_channel(&active_channel)?.catching_up
            && (cli.clear_bulletin || cli.set_bulletin.is_some())
        {
            return Err(lantern::ops_runtime::OpsRuntimeError::CatchingUp
                .to_string()
                .into());
        }
        let mut rt = vault.load_ops_runtime(&active_channel, observed)?;
        let fid = rt.flock_id_hex.clone();
        for peer_hex in &cli.block_peers {
            let peer = lantern_ops::PeerId::from_hex(peer_hex.trim())
                .map_err(|e| format!("invalid --block-peer hex '{peer_hex}': {e}"))?;
            if peer == rt.state.config.self_id {
                return Err("cannot block this Hub's own key".into());
            }
            rt.drive_event_with_persist(lantern_ops::OpsEvent::BlockPeer { peer }, |pending| {
                vault.save_pending_ops(&fid, pending)
            })?;
            vault_dirty = true;
            eprintln!(
                "Revoked peer {} on channel '{}'",
                peer.to_hex(),
                active_channel
            );
        }
        for spec in &cli.pq_burns {
            let (pk_hex, pre_hex) = spec.trim().split_once(':').ok_or_else(|| {
                format!("invalid --pq-burn '{spec}' (expected <target_pk_64hex>:<preimage_64hex>)")
            })?;
            let target = lantern_ops::PeerId::from_hex(pk_hex.trim())
                .map_err(|e| format!("invalid --pq-burn target pubkey: {e}"))?;
            let pre_raw = hex::decode(pre_hex.trim())
                .map_err(|e| format!("invalid --pq-burn preimage hex: {e}"))?;
            let preimage: [u8; 32] = pre_raw
                .try_into()
                .map_err(|_| "invalid --pq-burn preimage (must be exactly 32 bytes / 64 hex)")?;
            rt.drive_event_with_persist(
                lantern_ops::OpsEvent::ReceivePqBurn { target, preimage },
                |pending| vault.save_pending_ops(&fid, pending),
            )?;
            if !rt.state.blocked_latch.contains(&target) {
                return Err(format!(
                    "PQ burn preimage did not match registered commitment for {}",
                    target.to_hex()
                )
                .into());
            }
            vault_dirty = true;
            eprintln!(
                "PQ-burned peer {} on channel '{}' (latched & queued for sync)",
                target.to_hex(),
                active_channel
            );
        }
        if cli.clear_bulletin || cli.set_bulletin.is_some() {
            let body = if cli.clear_bulletin {
                String::new()
            } else {
                cli.set_bulletin.clone().unwrap_or_default()
            };
            let tx = rt
                .state
                .build_local_bulletin_tx(&rt.local_kp, observed, body.clone())?;
            rt.drive_event_with_persist(lantern_ops::OpsEvent::LocalPublishTx { tx }, |pending| {
                vault.save_pending_ops(&fid, pending)
            })?;
            vault_dirty = true;
            if body.is_empty() {
                eprintln!("Cleared Official Notice on channel '{active_channel}'");
            } else {
                eprintln!("Pinned Official Notice on channel '{active_channel}': {body}");
            }
        }
        exit_after_offline_op = true;
    }

    if let Some(ref ferry_in_path) = cli.import_ferry {
        let bundle_bytes = std::fs::read(ferry_in_path)?;
        let ferry_secret = vault.channel_ferry_secret(&active_channel)?;
        let mut rt = vault.load_ops_runtime(&active_channel, current_utc_day_epoch())?;
        let before = rt.state.committed.op_log.len();
        let fid = rt.flock_id_hex.clone();
        let decoded = rt.import_ferry_bundle(&bundle_bytes, &ferry_secret, |pending| {
            vault.save_pending_ops(&fid, pending)
        })?;
        let added = rt.state.committed.op_log.len().saturating_sub(before);
        vault_dirty = false;
        save_lantern_vault_with_session_key(&cli.vault, &session_key, &mut vault, &mut rng)?;
        let _ = offline_lock.take();
        println!(
            "ferry_imported={} decoded={decoded} newly_committed={added}",
            ferry_in_path.display()
        );
        if cli.export_ferry.is_none() && !cli.export_peer_invite {
            return Ok(());
        }
    }

    if vault_dirty {
        save_lantern_vault_with_session_key(&cli.vault, &session_key, &mut vault, &mut rng)?;
    }
    let _ = offline_lock.take();

    if exit_after_offline_op && cli.export_ferry.is_none() && !cli.export_peer_invite {
        return Ok(());
    }

    if let Some(ref ferry_out_path) = cli.export_ferry {
        let ferry_secret = vault.channel_ferry_secret(&active_channel)?;
        let rt = vault.load_ops_runtime(&active_channel, current_utc_day_epoch())?;
        let bundle = rt.export_ferry_bundle(&ferry_secret, &mut rng)?;
        let op_count = rt.state.committed.op_log.len();
        write_atomic_0600(ferry_out_path, &bundle, &mut rng)?;
        println!(
            "ferry_exported={} ops={op_count} bytes={}",
            ferry_out_path.display(),
            bundle.len()
        );
        if !cli.export_peer_invite {
            return Ok(());
        }
    }

    if cli.export_peer_invite {
        let (self_id, invite) = export_peer_invite_from_vault(&vault, &active_channel)?;
        println!("hub_pubkey={}", self_id.to_hex());
        println!("peer_invite={invite}");
        return Ok(());
    }

    let max_guests_per_hub = if cli.max_guests == 0 || cli.max_guests > 4096 {
        return Err("--max-guests must be between 1 and 4096".into());
    } else {
        cli.max_guests
    };

    let cfg = MeshCoreCivicConfig {
        meshcore_port: cli.meshcore_port,
        meshcore_mode: cli.meshcore_mode,
        channel_idx: cli.channel_idx,
        beacon_channel_idx: cli.beacon_channel_idx,
        wifi_ssid: cli.wifi_ssid,
        beacon_interval_secs: cli.beacon_interval_secs,
        udp_bind: cli.udp,
        udp_peers: cli.udp_peers,
        sync_interval_secs: cli.sync_interval_secs,
        desk_pin,
        map_tiles_dir: cli.map_tiles,
        max_guests_per_hub,
        meshtastic_port: cli.meshtastic_port,
        meshtastic_mode: cli.meshtastic_mode,
        meshtastic_channel_idx: cli.meshtastic_channel_idx,
        meshtastic_provision_channel: cli.meshtastic_provision_channel,
        meshtastic_hop_limit: cli.meshtastic_hop_limit,
        meshtastic_beacon_interval_secs: cli.meshtastic_beacon_interval_secs,
        meshtastic_name_radio: cli.meshtastic_name_radio,
    };

    run_meshcore_civic_hub(
        &active_channel,
        &cli.listen,
        cli.blob_dir,
        cfg,
        vault,
        &cli.vault,
        session_key,
        &mut rng,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_meshtastic_hop_limit_defaults_to_3_and_enforces_1_to_7() {
        let default_cli = Cli::try_parse_from(["lantern"]).expect("default cli");
        assert_eq!(default_cli.meshtastic_hop_limit, 3);

        for valid in 1u8..=7u8 {
            let parsed =
                Cli::try_parse_from(["lantern", "--meshtastic-hop-limit", &valid.to_string()])
                    .expect("valid hop limit");
            assert_eq!(parsed.meshtastic_hop_limit, valid);
        }

        for invalid in ["0", "8", "255"] {
            assert!(
                Cli::try_parse_from(["lantern", "--meshtastic-hop-limit", invalid]).is_err(),
                "--meshtastic-hop-limit {invalid} must be rejected"
            );
        }
    }

    #[test]
    fn cli_meshtastic_beacon_defaults_hourly_and_refuses_short_intervals() {
        let default_cli = Cli::try_parse_from(["lantern"]).expect("default cli");
        assert_eq!(default_cli.meshtastic_beacon_interval_secs, 3600);
        assert!(default_cli.meshtastic_name_radio);

        for valid in ["0", "900", "3600", "86400"] {
            let parsed =
                Cli::try_parse_from(["lantern", "--meshtastic-beacon-interval-secs", valid])
                    .expect("valid beacon interval");
            assert_eq!(parsed.meshtastic_beacon_interval_secs.to_string(), valid);
        }
        for invalid in ["1", "60", "899", "86401", "-5", "hourly"] {
            assert!(
                Cli::try_parse_from(["lantern", "--meshtastic-beacon-interval-secs", invalid])
                    .is_err(),
                "--meshtastic-beacon-interval-secs {invalid} must be rejected"
            );
        }

        let off = Cli::try_parse_from(["lantern", "--meshtastic-name-radio", "false"])
            .expect("name-radio false");
        assert!(!off.meshtastic_name_radio);
    }
}
