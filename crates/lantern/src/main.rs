//! Standalone `lantern` binary — offline `<4 KB` zero-JS Community Hub,
//! stock MeshCore Companion bridge (`0x02`/`0x03`/`0x07`/`0x08` text + `0x19`/`0x84`
//! raw repeater sync), verified `.apk`/`.uf2`/guide shelf, and Wi-Fi / HaLow UDP sync.
//!
//! Powered by Spine 5 (`lantern-ops`) + `lantern-meshcore` with zero forked logic.

use std::io::Write;
use std::path::{Path, PathBuf};

use clap::Parser;
use lantern::current_utc_day_epoch;
use lantern::hub_access::DeskPin;
use lantern::kdf::Argon2Params;
use lantern::lantern_vault::{
    LanternVault, derive_lantern_session_key, load_lantern_vault_with_session_key,
    save_lantern_vault_with_session_key,
};
use lantern::ops_hub::{
    MeshCoreBridgeMode, MeshCoreCivicConfig, allow_peer_in_vault, export_peer_invite_from_vault,
    join_vault_with_peer_invite, run_meshcore_civic_hub,
};
use lantern::vault_container::{VaultFileLock, VaultSessionKey, write_atomic_0600};
use rand::RngCore;
use rand::rngs::OsRng;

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

    /// Community / hall channel name (e.g. "oak-ridge" or "emergency").
    #[arg(long, default_value = "emergency")]
    channel: String,

    /// HTTP bind address for the zero-JS Lantern Hub web portal.
    #[arg(long, default_value = "127.0.0.1:8080")]
    listen: String,

    /// Directory of verified offline files (.apk, .uf2, regional maps, guides) served at /blob/<blake3>.
    #[arg(long)]
    blob_dir: Option<PathBuf>,

    /// Optional directory of offline {z}/{x}/{y}.png raster map tiles (+ optional center.txt) for /map.
    #[arg(long)]
    map_tiles: Option<PathBuf>,

    /// Optional USB serial port of a stock MeshCore Companion radio (e.g. /dev/ttyACM0).
    #[arg(long)]
    meshcore_port: Option<PathBuf>,

    /// MeshCore radio role: `bridge` (ingest chN text + sync raw ops) or `sync-only` (raw sync only).
    #[arg(long, default_value = "bridge")]
    meshcore_mode: MeshCoreBridgeMode,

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

    /// Export encrypted `.bfferry` sync bundle for USB/phone sneakernet transport and exit.
    #[arg(long)]
    export_ferry: Option<PathBuf>,

    /// Import an encrypted `.bfferry` sync bundle into the Hub vault (when Hub is stopped) and exit.
    #[arg(long)]
    import_ferry: Option<PathBuf>,
}

fn default_passphrase_path(vault: &Path) -> PathBuf {
    let mut p = vault.to_path_buf();
    p.set_extension("pass");
    p
}

fn write_passphrase_file_0600(
    path: &Path,
    passphrase: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?
    };
    #[cfg(not(unix))]
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    writeln!(file, "{passphrase}")?;
    file.sync_all()?;
    Ok(())
}

fn read_passphrase_file(path: &Path) -> Result<String, Box<dyn std::error::Error>> {
    let raw = std::fs::read_to_string(path)?;
    let line = raw
        .trim_end_matches('\0')
        .lines()
        .next()
        .unwrap_or("")
        .trim_end_matches('\0')
        .trim()
        .to_string();
    if line.is_empty() {
        return Err(format!("passphrase file '{}' is empty", path.display()).into());
    }
    Ok(line)
}

fn resolve_passphrase(cli: &Cli, rng: &mut OsRng) -> Result<String, Box<dyn std::error::Error>> {
    if let Some(ref p) = cli.passphrase_file {
        if p.exists() {
            return read_passphrase_file(p);
        }
        if cli.init {
            let mut secret = [0u8; 24];
            rng.fill_bytes(&mut secret);
            let pass = hex::encode(secret);
            write_passphrase_file_0600(p, &pass)?;
            eprintln!("Created 0600 passphrase file at {}", p.display());
            return Ok(pass);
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
        return Ok(env_p);
    }
    if let Ok(env_p) = std::env::var("BLACKFEATHER_PASSPHRASE")
        && !env_p.is_empty()
    {
        return Ok(env_p);
    }
    if cli.insecure_dev_pass {
        eprintln!(
            "WARNING: using insecure dev passphrase (--insecure-dev-pass). Do NOT use in production!"
        );
        return Ok("blackfeather-dev-pass".to_string());
    }
    let default_pass = default_passphrase_path(&cli.vault);
    if default_pass.exists() {
        return read_passphrase_file(&default_pass);
    }
    if cli.init {
        let mut secret = [0u8; 24];
        rng.fill_bytes(&mut secret);
        let pass = hex::encode(secret);
        write_passphrase_file_0600(&default_pass, &pass)?;
        eprintln!("Created 0600 passphrase file at {}", default_pass.display());
        return Ok(pass);
    }
    Err(format!(
        "passphrase file '{}' not found (pass --init on first run, or --passphrase-file <0600-path>)",
        default_pass.display()
    )
    .into())
}

/// Load the desk PIN, creating it on `--init`. A missing file without `--init` disables desk
/// mode; an unreadable or malformed file is a hard error (never silently run without it).
fn resolve_desk_pin(
    cli: &Cli,
    rng: &mut OsRng,
) -> Result<Option<DeskPin>, Box<dyn std::error::Error>> {
    let path = cli.desk_pin_file.clone().unwrap_or_else(|| {
        let mut p = cli.vault.clone();
        p.set_extension("desk");
        p
    });
    if path.exists() {
        let raw = std::fs::read_to_string(&path)?;
        let first_line = raw
            .trim_end_matches('\0')
            .lines()
            .next()
            .unwrap_or("")
            .trim_end_matches('\0')
            .trim();
        let pin = DeskPin::parse(first_line)
            .map_err(|e| format!("desk PIN file '{}': {e}", path.display()))?;
        eprintln!("Desk mode on (PIN in {})", path.display());
        return Ok(Some(pin));
    }
    if cli.init {
        let pin = DeskPin::generate(rng);
        write_passphrase_file_0600(&path, &pin.display())?;
        eprintln!(
            "Created 0600 desk PIN file at {} (shelter staff sign in at /desk with it)",
            path.display()
        );
        return Ok(Some(pin));
    }
    eprintln!(
        "Desk mode off: no desk PIN file at {} (run once with --init to create one)",
        path.display()
    );
    Ok(None)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let mut rng = OsRng;
    let pass = resolve_passphrase(&cli, &mut rng)?;
    let desk_pin = resolve_desk_pin(&cli, &mut rng)?;

    let will_mutate_offline =
        cli.init || cli.join.is_some() || !cli.allow_peers.is_empty() || cli.import_ferry.is_some();
    let mut offline_lock = if will_mutate_offline {
        Some(VaultFileLock::try_acquire(&cli.vault)?)
    } else {
        None
    };

    let (mut vault, session_key): (LanternVault, VaultSessionKey) = if cli.vault.exists() {
        load_lantern_vault_with_session_key(&cli.vault, &pass)?
    } else if cli.init {
        if let Some(parent) = cli.vault.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let mut v = LanternVault::initialize("lantern-hub", &mut rng);
        v.ensure_channel(&cli.channel, &mut rng)?;
        let sk = derive_lantern_session_key(&pass, Argon2Params::DESKTOP, &mut rng)?;
        save_lantern_vault_with_session_key(&cli.vault, &sk, &v, &mut rng)?;
        (v, sk)
    } else {
        return Err(format!(
            "vault '{}' does not exist (pass --init to create a Lantern Hub vault on first run)",
            cli.vault.display()
        )
        .into());
    };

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
            return Err(format!(
                "channel '{}' not found in vault (pass --init to auto-create)",
                active_channel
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
        save_lantern_vault_with_session_key(&cli.vault, &session_key, &vault, &mut rng)?;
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
        save_lantern_vault_with_session_key(&cli.vault, &session_key, &vault, &mut rng)?;
    }
    let _ = offline_lock.take();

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
