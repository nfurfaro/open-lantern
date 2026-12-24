//! Greenfield slim **`LNVT1`** vault for standalone Lantern Hubs.
//!
//! Stores strictly the Hub's Ed25519 identity seed (`local_mask_seed_hex`), petname, and per-channel
//! `BFOPS1` snapshots + roster (`members`, `coordinators`, `hub_relays`) + optional `.bfferry`
//! secret — completely standalone with zero transport or envelope crate dependencies.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use lantern_crypto::{
    MaskKeypair, MaskPublicKey, derive_key, derive_pq_burn_commit, sign_domain_v2, verify_domain_v2,
};
use lantern_ops::{ChannelAuthMode, OpsConfig, OpsEffect, OpsEvent, OpsState, PeerId, step};
use rand::rngs::OsRng;
use rand::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::hub_access::DeskPin;
use crate::kdf::Argon2Params;
use crate::ops_runtime::{
    DOMAIN_V2_OPS_FERRY_CHANNEL_SECRET, OpsPersistence, OpsRuntime, OpsRuntimeError,
};
use crate::vault_container::{
    VaultContainerError, VaultSessionKey, derive_vault_session_key_from_raw_keyfile,
    derive_vault_session_key_with_domain, load_encrypted_json_with_session_key,
    save_encrypted_json_with_session_key, write_atomic_0600,
};

/// 5-byte magic header for standalone Lantern encrypted vaults (`LNVT1`).
pub const LANTERN_VAULT_MAGIC: &[u8; 5] = b"LNVT1";
/// Domain separation string for deriving the `LNVT1` AEAD key from Argon2id output.
pub const DOMAIN_LANTERN_V1_VAULT_SESSION: &str = "lantern-v1-vault-session";
/// Domain separation string for signing `lantern1:<hex>` peer invite tokens.
pub const DOMAIN_V2_LANTERN_INVITE_SIG: &str = "blackfeather-v2-lantern-invite";
/// Human-readable prefix on signed Lantern peer invite tokens.
pub const LANTERN_INVITE_PREFIX: &str = "lantern1:";
/// 5-byte binary magic inside signed Lantern peer invite payloads (v1 without inviter petname).
const LANTERN_INVITE_MAGIC_V1: &[u8; 5] = b"LNTI\x01";
/// 5-byte binary magic inside signed Lantern peer invite payloads (v2 carrying `inviter_petname`, `D13`).
const LANTERN_INVITE_MAGIC_V2: &[u8; 5] = b"LNTI\x02";
/// 5-byte binary magic inside signed Lantern peer invite payloads (v3 carrying `channel_auth_mode` + `pq_burn_commits`, `D14`).
pub const LANTERN_INVITE_MAGIC_V3: &[u8; 5] = b"LNTI\x03";

/// Persisted state for one Lantern community channel inside a [`LanternVault`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LanternChannel {
    /// 32-hex (16-byte) channel identifier.
    pub flock_id_hex: String,
    /// Human-readable channel name (e.g. `"emergency"` or `"oak-ridge"`).
    pub name: String,
    /// Hex-encoded MAC-authenticated `BFOPS1` snapshot (empty when fresh).
    pub snapshot_hex: String,
    /// Authorized member Ed25519 public keys (64-hex).
    pub members_hex: BTreeSet<String>,
    /// Authorized coordinator Ed25519 public keys (64-hex).
    pub coordinators_hex: BTreeSet<String>,
    /// Authorized Hub relay Ed25519 public keys (64-hex).
    pub hub_relays_hex: BTreeSet<String>,
    /// Optional explicit 32-byte (64-hex) `.bfferry` encryption secret.
    pub ferry_secret_hex: Option<String>,
    /// Encrypted in-vault guest-row ownership table (replaces plaintext `.guests` sidecar, `D10`).
    #[serde(default)]
    pub guest_rows_text: String,
    /// Encrypted in-vault post-closer ownership table (replaces plaintext `.posts` sidecar, `D10`).
    #[serde(default)]
    pub post_closers_text: String,
    /// Human-readable hall names (`pubkey_hex -> petname`) learned from fleet init, invites, or beacons (`D13`).
    #[serde(default)]
    pub peer_petnames: BTreeMap<String, String>,
    /// Public 32-byte post-quantum hash-preimage burn commitments (`pubkey_hex -> commit_hex`, `D14`).
    /// Cold preimages are NEVER stored inside a field Hub's `LNVT1` vault.
    #[serde(default)]
    pub pq_burn_commits_hex: BTreeMap<String, String>,
    /// Channel-level symmetric PQ-PSK wire authentication policy (`D14`).
    #[serde(default)]
    pub channel_auth_mode: ChannelAuthMode,
    /// Restored from a backup: no new local entries until a neighbour confirms this Hub has
    /// everything, or staff open it anyway (`C4`, `H5`).
    #[serde(default)]
    pub catching_up: bool,
}

/// Slim encrypted-at-rest Lantern Hub vault (`LNVT1`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LanternVault {
    pub petname: String,
    pub local_mask_seed_hex: String,
    pub channels: BTreeMap<String, LanternChannel>,
    /// Number of times this vault was saved, compared with `<vault>.last-save` on start (`H5`).
    #[serde(default)]
    pub save_seq: u64,
}

impl Drop for LanternVault {
    fn drop(&mut self) {
        self.local_mask_seed_hex.zeroize();
        for ch in self.channels.values_mut() {
            if let Some(ref mut s) = ch.ferry_secret_hex {
                s.zeroize();
            }
        }
    }
}

fn decode_16(hex_str: &str) -> Result<[u8; 16], OpsRuntimeError> {
    let raw = hex::decode(hex_str.trim())
        .map_err(|e| OpsRuntimeError::Operation(format!("invalid 16B hex '{hex_str}': {e}")))?;
    raw.try_into()
        .map_err(|_| OpsRuntimeError::Operation(format!("expected 16B hex, got '{}'", hex_str)))
}

fn decode_32(hex_str: &str) -> Result<[u8; 32], OpsRuntimeError> {
    let raw = hex::decode(hex_str.trim())
        .map_err(|e| OpsRuntimeError::Operation(format!("invalid 32B hex: {e}")))?;
    raw.try_into()
        .map_err(|_| OpsRuntimeError::Operation("expected 32-byte hex value".into()))
}

impl LanternVault {
    /// Initialize a fresh Lantern Hub vault with a random Ed25519 signing seed.
    pub fn initialize<R: RngCore + CryptoRng>(petname: impl Into<String>, rng: &mut R) -> Self {
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        let local_mask_seed_hex = hex::encode(seed);
        seed.zeroize();
        Self {
            petname: petname.into(),
            local_mask_seed_hex,
            channels: BTreeMap::new(),
            save_seq: 0,
        }
    }

    /// Derive this Hub's active Ed25519 [`MaskKeypair`].
    pub fn active_mask(&self) -> Result<MaskKeypair, OpsRuntimeError> {
        let mut seed = decode_32(&self.local_mask_seed_hex)?;
        let kp = MaskKeypair::from_seed(seed);
        seed.zeroize();
        Ok(kp)
    }

    /// Derive the 32-byte WAL MAC secret for `BFOPS1` snapshots.
    pub fn ops_wal_secret(&self) -> Result<[u8; 32], OpsRuntimeError> {
        decode_32(&self.local_mask_seed_hex)
    }

    /// Derive the private 32-byte vault-bound CSRF root secret for `channel_query`.
    ///
    /// Used to derive session-bound CSRF tokens for Desk sessions, `bf_id` guest browsers, and
    /// cookieless bootstrap forms while remaining deterministic across Hub battery swaps.
    pub fn derive_hub_csrf_secret(&self, channel_query: &str) -> Result<[u8; 32], OpsRuntimeError> {
        let ch = self.resolve_channel(channel_query)?;
        let mut secret = self.ops_wal_secret()?;
        let derived = derive_key(
            "lantern-v2-hub-csrf-secret",
            &[&secret, ch.flock_id_hex.as_bytes()],
        );
        secret.zeroize();
        Ok(derived)
    }

    /// Derive a vault-bound 128-bit hex cookieless bootstrap CSRF token (`32` hex chars) for
    /// `channel_query`.
    pub fn derive_hub_csrf_nonce(&self, channel_query: &str) -> Result<String, OpsRuntimeError> {
        let root = self.derive_hub_csrf_secret(channel_query)?;
        let anon = derive_key("lantern-v2-csrf-anon", &[&root]);
        Ok(hex::encode(&anon[..16]))
    }

    /// Derive the 32-byte `.bfferry` AEAD secret for `channel_query`.
    pub fn channel_ferry_secret(&self, channel_query: &str) -> Result<[u8; 32], OpsRuntimeError> {
        let ch = self.resolve_channel(channel_query)?;
        let cid = decode_16(&ch.flock_id_hex)?;
        self.derive_ferry_secret(&ch.flock_id_hex, &cid)
    }

    /// Ensure a channel with `name` (or exact `flock_id_hex`) exists in this vault, creating a
    /// fresh 16-byte random channel ID with this Hub authorized as `member + coordinator + hub_relay`
    /// if absent. Returns the channel's 32-hex `flock_id_hex`.
    pub fn ensure_channel<R: RngCore + CryptoRng>(
        &mut self,
        name: &str,
        rng: &mut R,
    ) -> Result<String, OpsRuntimeError> {
        let q = name.trim();
        if q.is_empty() {
            return Err(OpsRuntimeError::Operation(
                "channel name cannot be empty".into(),
            ));
        }
        if let Some(existing) = self
            .channels
            .values()
            .find(|c| c.name == q || c.flock_id_hex == q)
        {
            return Ok(existing.flock_id_hex.clone());
        }
        let kp = self.active_mask()?;
        let self_pk_hex = PeerId::from(kp.public_key()).to_hex();
        let mut cid = [0u8; 16];
        rng.fill_bytes(&mut cid);
        let cid_hex = hex::encode(cid);
        self.channels.insert(
            cid_hex.clone(),
            LanternChannel {
                flock_id_hex: cid_hex.clone(),
                name: q.to_string(),
                snapshot_hex: String::new(),
                members_hex: BTreeSet::from([self_pk_hex.clone()]),
                coordinators_hex: BTreeSet::from([self_pk_hex.clone()]),
                hub_relays_hex: BTreeSet::from([self_pk_hex]),
                ferry_secret_hex: None,
                guest_rows_text: String::new(),
                post_closers_text: String::new(),
                peer_petnames: BTreeMap::new(),
                pq_burn_commits_hex: BTreeMap::new(),
                channel_auth_mode: ChannelAuthMode::HybridOptional,
                catching_up: false,
            },
        );
        Ok(cid_hex)
    }

    /// Resolve a channel by exact `flock_id_hex`, exact `name`, or unique lowercase prefix.
    pub fn resolve_channel(&self, query: &str) -> Result<&LanternChannel, OpsRuntimeError> {
        let q = query.trim();
        if let Some(ch) = self.channels.get(q) {
            return Ok(ch);
        }
        if let Some(ch) = self.channels.values().find(|c| c.name == q) {
            return Ok(ch);
        }
        let q_lower = q.to_ascii_lowercase();
        let matches: Vec<&LanternChannel> = self
            .channels
            .values()
            .filter(|c| {
                c.flock_id_hex.starts_with(&q_lower)
                    || c.name.to_ascii_lowercase().starts_with(&q_lower)
            })
            .collect();
        if matches.len() == 1 {
            Ok(matches[0])
        } else {
            Err(OpsRuntimeError::ChannelNotFound(query.to_string()))
        }
    }

    /// Load or initialize an [`OpsRuntime`] for `channel_query` at `observed_epoch`.
    pub fn load_ops_runtime(
        &self,
        channel_query: &str,
        observed_epoch: u32,
    ) -> Result<OpsRuntime, OpsRuntimeError> {
        let ch = self.resolve_channel(channel_query)?;
        let local_kp = self.active_mask()?;
        let self_id = PeerId::from(local_kp.public_key());
        let channel_id = decode_16(&ch.flock_id_hex)?;

        let mut members = BTreeSet::new();
        let mut coordinators = BTreeSet::new();
        let mut hub_relays = BTreeSet::new();
        members.insert(self_id);
        for h in &ch.members_hex {
            if let Ok(p) = PeerId::from_hex(h) {
                members.insert(p);
            }
        }
        for h in &ch.coordinators_hex {
            if let Ok(p) = PeerId::from_hex(h) {
                coordinators.insert(p);
            }
        }
        for h in &ch.hub_relays_hex {
            if let Ok(p) = PeerId::from_hex(h) {
                hub_relays.insert(p);
            }
        }

        let mut config =
            OpsConfig::production(self_id, channel_id, members, coordinators, hub_relays);
        for (pk_hex, commit_hex) in &ch.pq_burn_commits_hex {
            if let (Ok(peer), Ok(commit)) = (PeerId::from_hex(pk_hex), decode_32(commit_hex)) {
                config.pq_burn_commits.insert(peer, commit);
            }
        }
        config.channel_auth_mode = ch.channel_auth_mode;
        let plausible_epoch = if observed_epoch < crate::MIN_PLAUSIBLE_EPOCH_DAY {
            0
        } else {
            observed_epoch
        };
        let state = if ch.snapshot_hex.is_empty() {
            OpsState::new(config, plausible_epoch)
        } else {
            let mut wal_secret = self.ops_wal_secret()?;
            let raw = hex::decode(&ch.snapshot_hex).map_err(|e| {
                OpsRuntimeError::Operation(format!("corrupt channel snapshot hex: {e}"))
            })?;
            let res = lantern_ops::snapshot::open_snapshot(&raw, &wal_secret, config);
            wal_secret.zeroize();
            res?
        };

        let mut rt =
            OpsRuntime::from_parts(ch.flock_id_hex.clone(), ch.name.clone(), local_kp, state);

        // Advance advisory coarse UTC-day floor (`C7`). If the Hub was initialized with an
        // uncalibrated clock (`epoch_floor == 0`) and now sees a plausible wall clock, bootstrap
        // the floor cleanly via `ConfirmEpochJump`; otherwise enforce the +30d `AdvanceEpoch` guard.
        if plausible_epoch > rt.state.committed.epoch_floor {
            let ev = if rt.state.committed.epoch_floor == 0 {
                OpsEvent::ConfirmEpochJump {
                    confirmed_epoch: plausible_epoch,
                }
            } else {
                OpsEvent::AdvanceEpoch {
                    observed_epoch: plausible_epoch,
                }
            };
            let (next, effects) = step(&rt.state, ev);
            rt.state = next;
            for eff in effects {
                if let OpsEffect::EmitOpsAlarm(reason) = eff {
                    rt.alarms.push(reason);
                }
            }
            if rt.state.staged.is_some() {
                let (committed, _) = step(&rt.state, OpsEvent::DiskCommitOk);
                rt.state = committed;
            }
        }

        Ok(rt)
    }

    /// Refuse a vault that isn't the latest one saved on this device (`H5`). `last_save` must be
    /// read BEFORE the vault, so a running Hub saving in between can't look like a restore.
    ///
    /// Undetectable here: a copy of the whole folder or disk, which brings its record along, and a
    /// vault that never ran. Staff must pass `--restored` for those.
    pub fn check_is_latest(&self, last_save: Option<&LastSave>) -> Result<(), OpsRuntimeError> {
        let hub = self.active_mask()?.public_key().into();
        match last_save.filter(|l| l.hub == hub) {
            Some(l) if self.save_seq >= l.save_seq => Ok(()),
            Some(_) => Err(OpsRuntimeError::Operation(
                "this vault is older than the last one saved on this device, so it looks like a restored backup. Run once with --restored, then start the Hub again".into(),
            )),
            None if self.channels.values().all(|c| c.snapshot_hex.is_empty()) => Ok(()),
            None => Err(OpsRuntimeError::Operation(
                "this vault has been used, but this device has no record of saving it, so it looks like a restored backup. Run once with --restored, then start the Hub again".into(),
            )),
        }
    }

    /// Prepare a restored vault (`C4`, `H5`): start a new incarnation on every channel and hold new
    /// local entries until the Hub has caught up. The caller must save the vault afterwards.
    pub fn mark_restored(
        &mut self,
        last_save: Option<&LastSave>,
        observed_epoch: u32,
    ) -> Result<(), OpsRuntimeError> {
        let hub: PeerId = self.active_mask()?.public_key().into();
        let fids: Vec<String> = self.channels.keys().cloned().collect();
        for fid in fids {
            let mut rt = self.load_ops_runtime(&fid, observed_epoch)?;
            let before = rt.state.committed.local_inc;
            rt.drive_event_with_persist(OpsEvent::RecoverIncarnation, |pending| {
                self.save_pending_ops(&fid, pending)
            })?;
            if rt.state.committed.local_inc <= before {
                return Err(OpsRuntimeError::Operation(format!(
                    "could not start a new incarnation on channel {fid}"
                )));
            }
            if let Some(ch) = self.channels.get_mut(&fid) {
                ch.catching_up = true;
            }
        }
        if let Some(l) = last_save.filter(|l| l.hub == hub) {
            self.save_seq = self.save_seq.max(l.save_seq);
        }
        Ok(())
    }

    /// Seal and persist a pending or committed `BFOPS1` snapshot into `self.channels[flock_id_hex]`.
    pub fn save_pending_ops(
        &mut self,
        flock_id_hex: &str,
        pending: &OpsState,
    ) -> Result<(), OpsRuntimeError> {
        let mut wal_secret = self.ops_wal_secret()?;
        let bytes = if pending.staged.is_some() {
            lantern_ops::snapshot::seal_pending_snapshot(pending, &wal_secret)?
        } else {
            lantern_ops::snapshot::seal_committed_snapshot(
                &pending.committed,
                &pending.blocked_latch,
                &wal_secret,
            )?
        };
        wal_secret.zeroize();

        let members_hex: BTreeSet<String> =
            pending.config.members.iter().map(PeerId::to_hex).collect();
        let coordinators_hex: BTreeSet<String> = pending
            .config
            .coordinators
            .iter()
            .map(PeerId::to_hex)
            .collect();
        let hub_relays_hex: BTreeSet<String> = pending
            .config
            .hub_relays
            .iter()
            .map(PeerId::to_hex)
            .collect();

        let pq_burn_commits_hex: BTreeMap<String, String> = pending
            .config
            .pq_burn_commits
            .iter()
            .map(|(p, c)| (p.to_hex(), hex::encode(c)))
            .collect();

        if let Some(ch) = self.channels.get_mut(flock_id_hex) {
            ch.snapshot_hex = hex::encode(bytes);
            ch.members_hex = members_hex;
            ch.coordinators_hex = coordinators_hex;
            ch.hub_relays_hex = hub_relays_hex;
            for (k, v) in pq_burn_commits_hex {
                ch.pq_burn_commits_hex.entry(k).or_insert(v);
            }
            if pending.config.channel_auth_mode == ChannelAuthMode::StrictPqMac {
                ch.channel_auth_mode = ChannelAuthMode::StrictPqMac;
            }
        } else {
            self.channels.insert(
                flock_id_hex.to_string(),
                LanternChannel {
                    flock_id_hex: flock_id_hex.to_string(),
                    name: flock_id_hex.to_string(),
                    snapshot_hex: hex::encode(bytes),
                    members_hex,
                    coordinators_hex,
                    hub_relays_hex,
                    ferry_secret_hex: None,
                    guest_rows_text: String::new(),
                    post_closers_text: String::new(),
                    peer_petnames: BTreeMap::new(),
                    pq_burn_commits_hex,
                    channel_auth_mode: pending.config.channel_auth_mode,
                    catching_up: false,
                },
            );
        }
        Ok(())
    }

    /// Derive the 32-byte `.bfferry` encryption secret for `flock_id_hex`.
    pub fn derive_ferry_secret(
        &self,
        flock_id_hex: &str,
        channel_id: &[u8; 16],
    ) -> Result<[u8; 32], OpsRuntimeError> {
        if let Some(ch) = self.channels.get(flock_id_hex)
            && let Some(ref hex_sec) = ch.ferry_secret_hex
        {
            return decode_32(hex_sec);
        }
        Ok(derive_key(
            DOMAIN_V2_OPS_FERRY_CHANNEL_SECRET,
            &[channel_id],
        ))
    }

    /// Export a signed `lantern1:<hex>` team invite token (carrying this Hub's `PeerId` plus all
    /// currently authorized channel peers) and this Hub's `PeerId`.
    pub fn export_peer_invite(
        &self,
        channel_query: &str,
    ) -> Result<(PeerId, String), OpsRuntimeError> {
        let ch = self.resolve_channel(channel_query)?;
        let kp = self.active_mask()?;
        let self_id = PeerId::from(kp.public_key());
        let cid = decode_16(&ch.flock_id_hex)?;
        let ferry_secret = self.derive_ferry_secret(&ch.flock_id_hex, &cid)?;
        let mut peer_pks = BTreeSet::new();
        for hex_pk in ch.members_hex.iter().chain(ch.hub_relays_hex.iter()) {
            if let Ok(pid) = PeerId::from_hex(hex_pk)
                && pid != self_id
            {
                peer_pks.insert(pid);
            }
        }
        let mut pq_commits = BTreeMap::new();
        for (pk_hex, commit_hex) in &ch.pq_burn_commits_hex {
            if let (Ok(pid), Ok(commit)) = (PeerId::from_hex(pk_hex), decode_32(commit_hex)) {
                pq_commits.insert(pid, commit);
            }
        }
        let token = LanternPeerInvite::sign_v3(
            &kp,
            &ch.name,
            &self.petname,
            cid,
            ferry_secret,
            &peer_pks,
            ch.channel_auth_mode,
            &pq_commits,
        )?;
        Ok((self_id, token))
    }

    /// Join this vault to a peer Hub's channel & roster (or idempotently merge an updated team
    /// invite onto an existing channel) using a verified `lantern1:<hex>` invite.
    ///
    /// Security invariant: if the channel ALREADY exists locally with other peers beyond `self_id`,
    /// `invite.inviter_pk` MUST already be an authorized member of that channel so an untrusted
    /// party cannot inject peers into an established channel.
    ///
    /// Returns `(self_peer_id, channel_name)`.
    pub fn join_with_peer_invite(
        &mut self,
        invite_token: &str,
    ) -> Result<(PeerId, String), OpsRuntimeError> {
        let invite = LanternPeerInvite::verify_and_decode(invite_token)?;
        let kp = self.active_mask()?;
        let self_id = PeerId::from(kp.public_key());
        let self_hex = self_id.to_hex();
        let inviter_hex = invite.inviter_pk.to_hex();
        let cid_hex = hex::encode(invite.channel_id);

        if let Some(existing) = self.channels.get(&cid_hex) {
            let has_other_peers = existing.members_hex.iter().any(|h| h != &self_hex);
            if has_other_peers
                && invite.inviter_pk != self_id
                && !existing.members_hex.contains(&inviter_hex)
            {
                return Err(OpsRuntimeError::Operation(
                    "team invite signer is not an authorized member of this existing channel"
                        .into(),
                ));
            }
        }

        let mut existing_peers: BTreeSet<PeerId> = self
            .channels
            .get(&cid_hex)
            .map(|c| {
                c.members_hex
                    .iter()
                    .filter_map(|h| PeerId::from_hex(h).ok())
                    .collect()
            })
            .unwrap_or_default();
        existing_peers.insert(self_id);
        let mut incoming_peers = invite.peer_pks.clone();
        incoming_peers.insert(invite.inviter_pk);
        for &p in &incoming_peers {
            validate_peer_key_and_prefix8(p, &existing_peers)?;
            existing_peers.insert(p);
        }

        let ch = self
            .channels
            .entry(cid_hex.clone())
            .or_insert_with(|| LanternChannel {
                flock_id_hex: cid_hex,
                name: invite.channel_name.clone(),
                snapshot_hex: String::new(),
                members_hex: BTreeSet::new(),
                coordinators_hex: BTreeSet::new(),
                hub_relays_hex: BTreeSet::new(),
                ferry_secret_hex: None,
                guest_rows_text: String::new(),
                post_closers_text: String::new(),
                peer_petnames: BTreeMap::new(),
                pq_burn_commits_hex: BTreeMap::new(),
                channel_auth_mode: ChannelAuthMode::HybridOptional,
                catching_up: false,
            });
        ch.name = invite.channel_name.clone();
        ch.ferry_secret_hex = Some(hex::encode(invite.ferry_secret));
        if invite.channel_auth_mode == ChannelAuthMode::StrictPqMac {
            ch.channel_auth_mode = ChannelAuthMode::StrictPqMac;
        }
        for (peer, commit) in &invite.pq_burn_commits {
            ch.pq_burn_commits_hex
                .entry(peer.to_hex())
                .or_insert_with(|| hex::encode(commit));
        }
        if !invite.inviter_petname.trim().is_empty() {
            ch.peer_petnames
                .insert(inviter_hex.clone(), invite.inviter_petname.clone());
        }
        let mut all_hex: BTreeSet<String> = invite.peer_pks.iter().map(PeerId::to_hex).collect();
        all_hex.insert(self_hex);
        all_hex.insert(inviter_hex);
        for h in all_hex {
            ch.members_hex.insert(h.clone());
            ch.coordinators_hex.insert(h.clone());
            ch.hub_relays_hex.insert(h);
        }
        Ok((self_id, invite.channel_name))
    }

    /// Authorize a peer Hub `PeerId` (`64`-hex Ed25519 pubkey) as `members + coordinators + hub_relays`
    /// on `channel_query`.
    pub fn allow_peer(
        &mut self,
        channel_query: &str,
        peer_hex: &str,
    ) -> Result<PeerId, OpsRuntimeError> {
        let peer = PeerId::from_hex(peer_hex.trim()).map_err(|e| {
            OpsRuntimeError::Operation(format!("invalid --allow-peer hex '{peer_hex}': {e}"))
        })?;
        let p_hex = peer.to_hex();
        let fid_hex = self.resolve_channel(channel_query)?.flock_id_hex.clone();
        let ch = self
            .channels
            .get_mut(&fid_hex)
            .ok_or_else(|| OpsRuntimeError::ChannelNotFound(channel_query.to_string()))?;
        let existing: BTreeSet<PeerId> = ch
            .members_hex
            .iter()
            .filter_map(|h| PeerId::from_hex(h).ok())
            .collect();
        validate_peer_key_and_prefix8(peer, &existing)?;
        ch.members_hex.insert(p_hex.clone());
        ch.coordinators_hex.insert(p_hex.clone());
        ch.hub_relays_hex.insert(p_hex);
        Ok(peer)
    }

    /// Record a peer Hub's human-readable petname on `channel_query`.
    pub fn set_peer_petname(&mut self, channel_query: &str, peer: PeerId, petname: &str) {
        let trimmed = truncate_petname(petname);
        if trimmed.is_empty() {
            return;
        }
        if let Ok(fid_hex) = self
            .resolve_channel(channel_query)
            .map(|c| c.flock_id_hex.clone())
            && let Some(ch) = self.channels.get_mut(&fid_hex)
        {
            ch.peer_petnames.insert(peer.to_hex(), trimmed);
        }
    }

    /// Build a `PeerId -> petname` display map containing this Hub's own identity plus all known
    /// peer hall names across configured channels (`D13`).
    pub fn build_petname_map(&self) -> BTreeMap<PeerId, String> {
        let mut map = BTreeMap::new();
        for ch in self.channels.values() {
            for (hex_pk, name) in &ch.peer_petnames {
                if !name.trim().is_empty()
                    && let Ok(pid) = PeerId::from_hex(hex_pk)
                {
                    map.insert(pid, name.clone());
                }
            }
        }
        if let Ok(kp) = self.active_mask() {
            map.insert(PeerId::from(kp.public_key()), self.petname.clone());
        }
        map
    }
}

/// Truncate a hall petname cleanly on UTF-8 boundaries to `<= MAX_HUB_PETNAME_LEN` (`20`) bytes.
pub fn truncate_petname(raw: &str) -> String {
    let s = raw.trim();
    if s.len() <= lantern_ops::MAX_HUB_PETNAME_LEN {
        return s.to_string();
    }
    let mut end = lantern_ops::MAX_HUB_PETNAME_LEN;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].trim_end().to_string()
}

/// Convert a CLI channel slug into a friendly human hall name (`D13`).
/// `"emergency"` -> `"Community Hall"`, `"pine-ridge"` -> `"Pine Ridge"`.
pub fn humanize_channel_name(slug: &str) -> String {
    let trimmed = slug.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("emergency") {
        return "Community Hall".to_string();
    }
    let mut out = String::new();
    for word in trimmed.split(['-', '_', ' ']).filter(|w| !w.is_empty()) {
        if !out.is_empty() {
            out.push(' ');
        }
        let mut chars = word.chars();
        if let Some(first) = chars.next() {
            for c in first.to_uppercase() {
                out.push(c);
            }
            out.push_str(chars.as_str());
        }
    }
    let res = truncate_petname(&out);
    if res.is_empty() {
        "Community Hall".to_string()
    } else {
        res
    }
}

fn slugify_hall(name: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    let s = out.trim_matches('-').to_string();
    if s.is_empty() { "hall".to_string() } else { s }
}

/// Metadata for one pre-paired hall kit generated by [`generate_fleet_kits`] (`--init-fleet`, `D13`/`D14`).
#[derive(Debug, Clone)]
pub struct FleetKitInfo {
    pub hall_name: String,
    pub dir: PathBuf,
    pub hub_id: PeerId,
    pub desk_pin_display: String,
    /// Public 32-byte PQ burn commitment (safe to store in every peer Hub's vault, `D14`).
    pub pq_burn_commit_hex: String,
    /// Cold 32-byte PQ burn preimage written ONLY to offline `BURN-CODES.txt` (`0600`), never
    /// copied to field Hubs (`D14`).
    pub pq_burn_preimage_hex: String,
}

/// Pre-storm fleet generator (`lantern --init-fleet`, `D13`/`D14`): creates one pre-paired directory
/// per hall (`01-<slug>/`, `02-<slug>/`, ...) sharing the same `channel_id` and `ferry_secret`,
/// pre-authorized with `ChannelAuthMode::StrictPqMac` (`0x26` 16B PQ-PSK channel MAC) and every
/// hall's public 32-byte PQ burn commitment, while keeping cold burn preimages strictly in an
/// offline `0600` `BURN-CODES.txt` sheet in `out_dir`.
pub fn generate_fleet_kits<R: RngCore + CryptoRng>(
    out_dir: &Path,
    channel_slug: &str,
    halls: &[String],
    rng: &mut R,
) -> Result<Vec<FleetKitInfo>, OpsRuntimeError> {
    let channel = channel_slug.trim();
    if channel.is_empty() || channel.len() > 32 {
        return Err(OpsRuntimeError::Operation(
            "channel name for --init-fleet must be 1..=32 UTF-8 bytes".into(),
        ));
    }
    let clean_halls: Vec<String> = halls
        .iter()
        .map(|h| truncate_petname(h))
        .filter(|h| !h.is_empty())
        .collect();
    if clean_halls.is_empty() {
        return Err(OpsRuntimeError::Operation(
            "--init-fleet requires at least one hall name via --halls".into(),
        ));
    }
    if clean_halls.len() > 32 {
        return Err(OpsRuntimeError::Operation(
            "--init-fleet supports at most 32 halls per fleet".into(),
        ));
    }
    std::fs::create_dir_all(out_dir)?;

    let mut channel_id = [0u8; 16];
    let mut ferry_secret = [0u8; 32];
    rng.fill_bytes(&mut channel_id);
    rng.fill_bytes(&mut ferry_secret);
    let cid_hex = hex::encode(channel_id);
    let ferry_hex = hex::encode(ferry_secret);

    let mut vaults: Vec<(String, LanternVault, PeerId, String, String)> =
        Vec::with_capacity(clean_halls.len());
    let mut all_members = BTreeSet::new();
    let mut all_petnames = BTreeMap::new();
    let mut all_pq_burn_commits = BTreeMap::new();
    for hall in &clean_halls {
        let v = LanternVault::initialize(hall.clone(), rng);
        let pid = PeerId::from(v.active_mask()?.public_key());
        let phex = pid.to_hex();
        let mut preimage = [0u8; 32];
        rng.fill_bytes(&mut preimage);
        let commit = derive_pq_burn_commit(pid.as_bytes(), &preimage);
        let commit_hex = hex::encode(commit);
        let preimage_hex = hex::encode(preimage);
        preimage.zeroize();

        all_members.insert(phex.clone());
        all_petnames.insert(phex.clone(), hall.clone());
        all_pq_burn_commits.insert(phex, commit_hex.clone());
        vaults.push((hall.clone(), v, pid, commit_hex, preimage_hex));
    }

    let mut burn_sheet = format!(
        "============================================================\n\
         OPEN LANTERN OFFLINE EMERGENCY PQ BURN CODES (KEEP OFFLINE!)\n\
         ============================================================\n\
         Network: {channel} ({cid_hex})\n\
         Security: StrictPqMac (0x26 16B PQ-PSK MAC) + 0x25 32B PQ Burn\n\
         DO NOT COPY THIS FILE ONTO FIELD HUB PI DEVICES.\n\
         If a field Hub is stolen, run the command below on any healthy\n\
         Hub (or paste into /desk -> Emergency PQ Revoke) to permanently\n\
         quarantine the stolen Hub across LoRa, UDP, and USB sync:\n\
         ------------------------------------------------------------\n"
    );

    let mut kits = Vec::with_capacity(vaults.len());
    for (idx, (hall_name, mut vault, hub_id, pq_burn_commit_hex, pq_burn_preimage_hex)) in
        vaults.into_iter().enumerate()
    {
        let dir_name = format!("{:02}-{}", idx + 1, slugify_hall(&hall_name));
        let kit_dir = out_dir.join(dir_name);
        std::fs::create_dir_all(&kit_dir)?;

        vault.channels.insert(
            cid_hex.clone(),
            LanternChannel {
                flock_id_hex: cid_hex.clone(),
                name: channel.to_string(),
                snapshot_hex: String::new(),
                members_hex: all_members.clone(),
                coordinators_hex: all_members.clone(),
                hub_relays_hex: all_members.clone(),
                ferry_secret_hex: Some(ferry_hex.clone()),
                guest_rows_text: String::new(),
                post_closers_text: String::new(),
                peer_petnames: all_petnames.clone(),
                pq_burn_commits_hex: all_pq_burn_commits.clone(),
                channel_auth_mode: ChannelAuthMode::StrictPqMac,
                catching_up: false,
            },
        );

        let vault_path = kit_dir.join("lantern.enc");
        let key_path = kit_dir.join("lantern.enc.key");
        let desk_path = kit_dir.join("lantern.enc.desk");
        let card_path = kit_dir.join("KIT-CARD.txt");

        let mut raw_key = [0u8; 32];
        rng.fill_bytes(&mut raw_key);
        let key_hex = hex::encode(raw_key);
        let sk = derive_lantern_keyfile_session_key(&raw_key, rng);
        raw_key.zeroize();

        write_atomic_0600(&key_path, format!("{key_hex}\n").as_bytes(), rng)
            .map_err(|e| OpsRuntimeError::Persistence(e.to_string()))?;
        save_lantern_vault_with_session_key(&vault_path, &sk, &mut vault, rng)
            .map_err(|e| OpsRuntimeError::Persistence(e.to_string()))?;

        let desk_pin = DeskPin::generate(rng);
        let pin_disp = desk_pin.display();
        write_atomic_0600(&desk_path, format!("{pin_disp}\n").as_bytes(), rng)
            .map_err(|e| OpsRuntimeError::Persistence(e.to_string()))?;

        let peer_list: Vec<&str> = clean_halls
            .iter()
            .filter(|h| *h != &hall_name)
            .map(String::as_str)
            .collect();
        let peers_line = if peer_list.is_empty() {
            "(single hall)".to_string()
        } else {
            peer_list.join(", ")
        };
        let mut card = format!(
            "============================================================\n\
             OPEN LANTERN SHELTER KIT CARD\n\
             ============================================================\n\
             Hall Name:     {hall_name}\n\
             Network:       {channel}\n\
             Desk PIN:      {pin_disp}\n\
             Linked Halls:  {peers_line}\n\
             Hub Key ID:    {}\n\
             Channel Auth:  StrictPqMac (16B PQ-PSK MAC)\n\
             ------------------------------------------------------------\n\
             HOW TO START:\n\
               1. Copy this folder's lantern.enc, lantern.enc.key, and\n\
                  lantern.enc.desk onto this hall's Hub device.\n\
               2. Power on the Hub and plug in its USB LoRa radio (or\n\
                  connect halls on local Wi-Fi/HaLow).\n\
               3. Sync with {peers_line} starts automatically.\n\
               4. Volunteers open http://lantern.local (or Hub IP) and\n\
                  tap 'Desk PIN' in the top-right to sign in.\n\
             ============================================================\n",
            &hub_id.to_hex()[..16]
        );
        // The card carries the plaintext Desk PIN: same atomic 0600 discipline as the sidecars.
        let card_res = write_atomic_0600(&card_path, card.as_bytes(), rng);
        card.zeroize();
        card_res.map_err(|e| OpsRuntimeError::Persistence(e.to_string()))?;

        burn_sheet.push_str(&format!(
            "Hall: {hall_name}\n  Burn Token: {}:{}\n  CLI: lantern --vault <healthy.enc> --channel {channel} --pq-burn {}:{}\n\n",
            hub_id.to_hex(),
            pq_burn_preimage_hex,
            hub_id.to_hex(),
            pq_burn_preimage_hex,
        ));

        kits.push(FleetKitInfo {
            hall_name,
            dir: kit_dir,
            hub_id,
            desk_pin_display: pin_disp,
            pq_burn_commit_hex,
            pq_burn_preimage_hex,
        });
    }
    let burn_codes_path = out_dir.join("BURN-CODES.txt");
    write_atomic_0600(&burn_codes_path, burn_sheet.as_bytes(), rng)
        .map_err(|e| OpsRuntimeError::Persistence(e.to_string()))?;
    burn_sheet.zeroize();
    ferry_secret.zeroize();
    Ok(kits)
}

/// Validate that `peer` is a canonical Ed25519 public key and does not collide on its 8-byte
/// `prefix8()` with any distinct member already in `existing` (`C-2` / WP-1.3).
pub(crate) fn validate_peer_key_and_prefix8(
    peer: PeerId,
    existing: &BTreeSet<PeerId>,
) -> Result<(), OpsRuntimeError> {
    MaskPublicKey::from_bytes(peer.0).map_err(|_| {
        OpsRuntimeError::Operation(format!(
            "invalid Ed25519 public key for peer {}",
            peer.to_hex()
        ))
    })?;
    if let Some(other) = existing
        .iter()
        .find(|&&e| e != peer && e.prefix8() == peer.prefix8())
    {
        return Err(OpsRuntimeError::Operation(format!(
            "peer {} collides on 8-byte prefix with existing member {}",
            peer.to_hex(),
            other.to_hex()
        )));
    }
    Ok(())
}

/// Maximum additional peer Hub public keys embedded inside a `lantern1:` team invite.
pub const MAX_INVITE_PEERS: usize = 32;
/// Maximum public PQ burn commitments (`inviter` + `MAX_INVITE_PEERS`) carried in an `LNTI\x03` invite.
pub const MAX_INVITE_PQ_COMMITS: usize = MAX_INVITE_PEERS + 1;

/// Self-signed `lantern1:<hex>` pairing & team-roster invite (`B1`, `D13`, `D14`) sharing
/// `channel_id`, `ferry_secret`, `channel_name`, `inviter_pk`, up to [`MAX_INVITE_PEERS`]
/// additional authorized Hub `PeerId`s, `channel_auth_mode`, and write-once public 32-byte
/// `pq_burn_commits` (`LNTI\x03`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanternPeerInvite {
    pub channel_name: String,
    pub inviter_petname: String,
    pub channel_id: [u8; 16],
    pub inviter_pk: PeerId,
    pub ferry_secret: [u8; 32],
    pub peer_pks: BTreeSet<PeerId>,
    pub channel_auth_mode: ChannelAuthMode,
    pub pq_burn_commits: BTreeMap<PeerId, [u8; 32]>,
}

impl LanternPeerInvite {
    /// Sign a minimal 1-peer `lantern1:<hex>` invite (no extra roster peers).
    pub fn sign(
        inviter_kp: &MaskKeypair,
        channel_name: &str,
        channel_id: [u8; 16],
        ferry_secret: [u8; 32],
    ) -> Result<String, OpsRuntimeError> {
        Self::sign_with_peers(
            inviter_kp,
            channel_name,
            channel_id,
            ferry_secret,
            &BTreeSet::new(),
        )
    }

    /// Sign a `lantern1:<hex>` team invite carrying up to [`MAX_INVITE_PEERS`] additional peer
    /// Hub `PeerId`s in canonical sorted order, authenticated under [`DOMAIN_V2_LANTERN_INVITE_SIG`].
    pub fn sign_with_peers(
        inviter_kp: &MaskKeypair,
        channel_name: &str,
        channel_id: [u8; 16],
        ferry_secret: [u8; 32],
        peer_pks: &BTreeSet<PeerId>,
    ) -> Result<String, OpsRuntimeError> {
        Self::sign_with_peers_and_petname(
            inviter_kp,
            channel_name,
            "",
            channel_id,
            ferry_secret,
            peer_pks,
        )
    }

    /// Sign a `lantern1:<hex>` team invite carrying `inviter_petname` (`D13`) plus up to
    /// [`MAX_INVITE_PEERS`] additional peer `PeerId`s, encoded as `LNTI\x03`.
    pub fn sign_with_peers_and_petname(
        inviter_kp: &MaskKeypair,
        channel_name: &str,
        inviter_petname: &str,
        channel_id: [u8; 16],
        ferry_secret: [u8; 32],
        peer_pks: &BTreeSet<PeerId>,
    ) -> Result<String, OpsRuntimeError> {
        Self::sign_v3(
            inviter_kp,
            channel_name,
            inviter_petname,
            channel_id,
            ferry_secret,
            peer_pks,
            ChannelAuthMode::HybridOptional,
            &BTreeMap::new(),
        )
    }

    /// Sign an `LNTI\x03` `lantern1:<hex>` team invite carrying `inviter_petname`, up to
    /// [`MAX_INVITE_PEERS`] additional peer `PeerId`s, `channel_auth_mode`, and public 32-byte
    /// `pq_burn_commits` (`D14`).
    #[allow(clippy::too_many_arguments)]
    pub fn sign_v3(
        inviter_kp: &MaskKeypair,
        channel_name: &str,
        inviter_petname: &str,
        channel_id: [u8; 16],
        ferry_secret: [u8; 32],
        peer_pks: &BTreeSet<PeerId>,
        channel_auth_mode: ChannelAuthMode,
        pq_burn_commits: &BTreeMap<PeerId, [u8; 32]>,
    ) -> Result<String, OpsRuntimeError> {
        let name = channel_name.trim();
        if name.is_empty() || name.len() > 32 {
            return Err(OpsRuntimeError::Operation(
                "channel name in invite must be 1..=32 UTF-8 bytes".into(),
            ));
        }
        let pet = truncate_petname(inviter_petname);
        let inviter_id = PeerId::from(inviter_kp.public_key());
        let extra: Vec<PeerId> = peer_pks
            .iter()
            .copied()
            .filter(|p| *p != inviter_id)
            .take(MAX_INVITE_PEERS)
            .collect();
        let pk_bytes = *inviter_kp.public_key().as_bytes();
        let auth_byte = match channel_auth_mode {
            ChannelAuthMode::HybridOptional => 0x00u8,
            ChannelAuthMode::StrictPqMac => 0x01u8,
        };

        // Prioritize commits for `inviter_id` and `extra` peers (compact 33B indexed entries),
        // then any remaining valid public keys up to `MAX_INVITE_PQ_COMMITS`.
        let mut encoded_commits: Vec<(u8, Option<PeerId>, [u8; 32])> = Vec::new();
        if let Some(&c) = pq_burn_commits.get(&inviter_id) {
            encoded_commits.push((0u8, None, c));
        }
        for (i, p) in extra.iter().enumerate() {
            if encoded_commits.len() >= MAX_INVITE_PQ_COMMITS {
                break;
            }
            if let Some(&c) = pq_burn_commits.get(p) {
                encoded_commits.push(((i + 1) as u8, None, c));
            }
        }
        for (&p, &c) in pq_burn_commits {
            if encoded_commits.len() >= MAX_INVITE_PQ_COMMITS {
                break;
            }
            if p != inviter_id && !extra.contains(&p) && MaskPublicKey::from_bytes(p.0).is_ok() {
                encoded_commits.push((0xFFu8, Some(p), c));
            }
        }

        let mut msg = Vec::with_capacity(
            5 + 32
                + 16
                + 32
                + 1
                + name.len()
                + 1
                + pet.len()
                + 1
                + 1
                + extra.len() * 32
                + 1
                + encoded_commits.len() * 33
                + 64,
        );
        msg.extend_from_slice(LANTERN_INVITE_MAGIC_V3);
        msg.extend_from_slice(&pk_bytes);
        msg.extend_from_slice(&channel_id);
        msg.extend_from_slice(&ferry_secret);
        msg.push(name.len() as u8);
        msg.extend_from_slice(name.as_bytes());
        msg.push(pet.len() as u8);
        msg.extend_from_slice(pet.as_bytes());
        msg.push(auth_byte);
        msg.push(extra.len() as u8);
        for p in &extra {
            msg.extend_from_slice(p.as_bytes());
        }
        msg.push(encoded_commits.len() as u8);
        for (idx_tag, opt_peer, commit) in &encoded_commits {
            msg.push(*idx_tag);
            if let Some(p) = opt_peer {
                msg.extend_from_slice(p.as_bytes());
            }
            msg.extend_from_slice(commit);
        }
        let sig = sign_domain_v2(inviter_kp, DOMAIN_V2_LANTERN_INVITE_SIG, &msg);
        msg.extend_from_slice(&sig);
        Ok(format!("{LANTERN_INVITE_PREFIX}{}", hex::encode(&msg)))
    }

    /// All Hub `PeerId`s vouched for by this invite (`inviter_pk` union `peer_pks`).
    pub fn all_peers(&self) -> BTreeSet<PeerId> {
        let mut out = self.peer_pks.clone();
        out.insert(self.inviter_pk);
        out
    }

    /// Verify Ed25519 signature and decode a `lantern1:<hex>` peer or team invite token
    /// (`LNTI\x01`, `LNTI\x02`, or `LNTI\x03`).
    pub fn verify_and_decode(raw_token: &str) -> Result<Self, OpsRuntimeError> {
        let hex_body = raw_token
            .trim()
            .strip_prefix(LANTERN_INVITE_PREFIX)
            .ok_or_else(|| {
                OpsRuntimeError::Operation(format!(
                    "peer invite must start with '{LANTERN_INVITE_PREFIX}'"
                ))
            })?;
        let raw = hex::decode(hex_body)
            .map_err(|e| OpsRuntimeError::Operation(format!("invalid invite hex: {e}")))?;
        // 5 (magic) + 32 (pk) + 16 (channel_id) + 32 (ferry_secret) + 1 (name_len) + 1 (min name) + 64 (sig)
        let min_len = 5 + 32 + 16 + 32 + 1 + 1 + 64;
        if raw.len() < min_len {
            return Err(OpsRuntimeError::Operation(
                "malformed or unsupported peer invite".into(),
            ));
        }
        let version: u8 = if &raw[..5] == LANTERN_INVITE_MAGIC_V3 {
            3
        } else if &raw[..5] == LANTERN_INVITE_MAGIC_V2 {
            2
        } else if &raw[..5] == LANTERN_INVITE_MAGIC_V1 {
            1
        } else {
            return Err(OpsRuntimeError::Operation(
                "malformed or unsupported peer invite".into(),
            ));
        };
        let sig_off = raw.len() - 64;
        let mut pk_bytes = [0u8; 32];
        pk_bytes.copy_from_slice(&raw[5..37]);
        let inviter_mpk = MaskPublicKey::from_bytes(pk_bytes)
            .map_err(|_| OpsRuntimeError::Operation("invalid inviter public key".into()))?;
        let inviter_pk = PeerId::from_bytes(pk_bytes);
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&raw[sig_off..]);
        verify_domain_v2(
            &inviter_mpk,
            DOMAIN_V2_LANTERN_INVITE_SIG,
            &raw[..sig_off],
            &sig,
        )
        .map_err(|_| {
            OpsRuntimeError::Operation("peer invite signature verification failed".into())
        })?;

        let mut channel_id = [0u8; 16];
        channel_id.copy_from_slice(&raw[37..53]);
        let mut ferry_secret = [0u8; 32];
        ferry_secret.copy_from_slice(&raw[53..85]);
        let name_len = raw[85] as usize;
        let name_end = 86 + name_len;
        if name_len == 0 || name_len > 32 || name_end > sig_off {
            return Err(OpsRuntimeError::Operation(
                "invalid invite channel name length".into(),
            ));
        }
        let channel_name = std::str::from_utf8(&raw[86..name_end])
            .map_err(|_| OpsRuntimeError::Operation("invite channel name is not UTF-8".into()))?
            .to_string();

        if version == 3 {
            if name_end >= sig_off {
                return Err(OpsRuntimeError::Operation(
                    "truncated v3 invite petname".into(),
                ));
            }
            let plen = raw[name_end] as usize;
            let pend = name_end + 1 + plen;
            if plen > lantern_ops::MAX_HUB_PETNAME_LEN || pend + 3 > sig_off {
                return Err(OpsRuntimeError::Operation(
                    "invalid v3 invite petname or header length".into(),
                ));
            }
            let inviter_petname = std::str::from_utf8(&raw[name_end + 1..pend])
                .map_err(|_| {
                    OpsRuntimeError::Operation("invite inviter petname is not UTF-8".into())
                })?
                .to_string();
            let channel_auth_mode = match raw[pend] {
                0x00 => ChannelAuthMode::HybridOptional,
                0x01 => ChannelAuthMode::StrictPqMac,
                _ => {
                    return Err(OpsRuntimeError::Operation(
                        "unsupported v3 invite channel_auth_mode".into(),
                    ));
                }
            };
            let extra_count = raw[pend + 1] as usize;
            if extra_count > MAX_INVITE_PEERS {
                return Err(OpsRuntimeError::Operation(
                    "v3 invite peer count exceeds MAX_INVITE_PEERS".into(),
                ));
            }
            let extra_start = pend + 2;
            let extra_end = extra_start
                .checked_add(extra_count * 32)
                .ok_or_else(|| OpsRuntimeError::Operation("invite peer count overflow".into()))?;
            if extra_end >= sig_off {
                return Err(OpsRuntimeError::Operation(
                    "truncated v3 invite peer list".into(),
                ));
            }
            let mut extra_vec = Vec::with_capacity(extra_count);
            let mut peer_pks = BTreeSet::new();
            for idx in 0..extra_count {
                let off = extra_start + idx * 32;
                let mut p_bytes = [0u8; 32];
                p_bytes.copy_from_slice(&raw[off..off + 32]);
                let _ = MaskPublicKey::from_bytes(p_bytes).map_err(|_| {
                    OpsRuntimeError::Operation("invalid peer public key in invite".into())
                })?;
                let pid = PeerId::from_bytes(p_bytes);
                extra_vec.push(pid);
                if pid != inviter_pk {
                    peer_pks.insert(pid);
                }
            }
            let commits_count = raw[extra_end] as usize;
            if commits_count > MAX_INVITE_PQ_COMMITS {
                return Err(OpsRuntimeError::Operation(
                    "v3 invite PQ burn commit count exceeds limit".into(),
                ));
            }
            let mut pos = extra_end + 1;
            let mut pq_burn_commits = BTreeMap::new();
            for _ in 0..commits_count {
                if pos >= sig_off {
                    return Err(OpsRuntimeError::Operation(
                        "truncated v3 invite PQ burn commitments".into(),
                    ));
                }
                let tag = raw[pos];
                pos += 1;
                let target = if tag == 0 {
                    inviter_pk
                } else if (tag as usize) <= extra_vec.len() {
                    extra_vec[(tag as usize) - 1]
                } else if tag == 0xFF {
                    if pos + 32 > sig_off {
                        return Err(OpsRuntimeError::Operation(
                            "truncated v3 invite unlisted PQ commit key".into(),
                        ));
                    }
                    let mut p_bytes = [0u8; 32];
                    p_bytes.copy_from_slice(&raw[pos..pos + 32]);
                    pos += 32;
                    let _ = MaskPublicKey::from_bytes(p_bytes).map_err(|_| {
                        OpsRuntimeError::Operation(
                            "invalid PQ burn commitment public key in invite".into(),
                        )
                    })?;
                    PeerId::from_bytes(p_bytes)
                } else {
                    return Err(OpsRuntimeError::Operation(
                        "invalid v3 invite PQ burn commitment peer index".into(),
                    ));
                };
                if pos + 32 > sig_off {
                    return Err(OpsRuntimeError::Operation(
                        "truncated v3 invite PQ burn commitment value".into(),
                    ));
                }
                let mut commit = [0u8; 32];
                commit.copy_from_slice(&raw[pos..pos + 32]);
                pos += 32;
                if pq_burn_commits.insert(target, commit).is_some() {
                    return Err(OpsRuntimeError::Operation(
                        "duplicate peer PQ burn commitment in v3 invite".into(),
                    ));
                }
            }
            if pos != sig_off {
                return Err(OpsRuntimeError::Operation(
                    "invalid v3 invite trailing bytes".into(),
                ));
            }
            return Ok(Self {
                channel_name,
                inviter_petname,
                channel_id,
                inviter_pk,
                ferry_secret,
                peer_pks,
                channel_auth_mode,
                pq_burn_commits,
            });
        }

        let (inviter_petname, cursor) = if version == 2 {
            if name_end >= sig_off {
                return Err(OpsRuntimeError::Operation(
                    "truncated v2 invite petname".into(),
                ));
            }
            let plen = raw[name_end] as usize;
            let pend = name_end + 1 + plen;
            if plen == 0 || plen > lantern_ops::MAX_HUB_PETNAME_LEN || pend > sig_off {
                return Err(OpsRuntimeError::Operation(
                    "invalid invite inviter petname length".into(),
                ));
            }
            let pet = std::str::from_utf8(&raw[name_end + 1..pend])
                .map_err(|_| {
                    OpsRuntimeError::Operation("invite inviter petname is not UTF-8".into())
                })?
                .to_string();
            (pet, pend)
        } else {
            (String::new(), name_end)
        };

        let mut peer_pks = BTreeSet::new();
        if cursor < sig_off {
            let count = raw[cursor] as usize;
            let expected_end = cursor
                .checked_add(1)
                .and_then(|v| v.checked_add(count * 32))
                .ok_or_else(|| OpsRuntimeError::Operation("invite peer count overflow".into()))?;
            if count == 0 || count > MAX_INVITE_PEERS || expected_end != sig_off {
                return Err(OpsRuntimeError::Operation(
                    "invalid invite peer roster trailing bytes".into(),
                ));
            }
            for idx in 0..count {
                let off = cursor + 1 + idx * 32;
                let mut p_bytes = [0u8; 32];
                p_bytes.copy_from_slice(&raw[off..off + 32]);
                let _ = MaskPublicKey::from_bytes(p_bytes).map_err(|_| {
                    OpsRuntimeError::Operation("invalid peer public key in invite".into())
                })?;
                peer_pks.insert(PeerId::from_bytes(p_bytes));
            }
        }

        Ok(Self {
            channel_name,
            inviter_petname,
            channel_id,
            inviter_pk,
            ferry_secret,
            peer_pks,
            channel_auth_mode: ChannelAuthMode::HybridOptional,
            pq_burn_commits: BTreeMap::new(),
        })
    }
}

/// [`OpsPersistence`] implementation persisting committed & WAL-staged ops to an `LNVT1`
/// [`LanternVault`] file via [`VaultSessionKey`].
pub struct LanternVaultPersistence {
    pub vault: LanternVault,
    pub vault_path: PathBuf,
    pub session_key: VaultSessionKey,
}

impl OpsPersistence for LanternVaultPersistence {
    fn save_pending_ops(
        &mut self,
        flock_id_hex: &str,
        pending: &OpsState,
    ) -> Result<(), OpsRuntimeError> {
        self.vault.save_pending_ops(flock_id_hex, pending)?;
        let mut rng = OsRng;
        save_lantern_vault_with_session_key(
            &self.vault_path,
            &self.session_key,
            &mut self.vault,
            &mut rng,
        )
        .map_err(|e| OpsRuntimeError::Persistence(e.to_string()))?;
        Ok(())
    }

    fn sync_runtime(&mut self, runtime: &OpsRuntime) -> Result<(), OpsRuntimeError> {
        self.vault
            .save_pending_ops(&runtime.flock_id_hex, &runtime.state)?;
        let mut rng = OsRng;
        save_lantern_vault_with_session_key(
            &self.vault_path,
            &self.session_key,
            &mut self.vault,
            &mut rng,
        )
        .map_err(|e| OpsRuntimeError::Persistence(e.to_string()))?;
        Ok(())
    }

    fn is_catching_up(&self, flock_id_hex: &str) -> bool {
        self.vault
            .channels
            .get(flock_id_hex)
            .is_some_and(|c| c.catching_up)
    }

    fn finish_catch_up(&mut self, flock_id_hex: &str) -> Result<(), OpsRuntimeError> {
        let mut staged = self.vault.clone();
        if let Some(ch) = staged.channels.get_mut(flock_id_hex) {
            ch.catching_up = false;
        }
        save_lantern_vault_with_session_key(
            &self.vault_path,
            &self.session_key,
            &mut staged,
            &mut OsRng,
        )
        .map_err(|e| OpsRuntimeError::Persistence(e.to_string()))?;
        self.vault = staged;
        Ok(())
    }

    fn load_ownership(&self, flock_id_hex: &str) -> Result<(String, String), OpsRuntimeError> {
        if let Some(ch) = self.vault.channels.get(flock_id_hex) {
            Ok((ch.guest_rows_text.clone(), ch.post_closers_text.clone()))
        } else {
            Ok((String::new(), String::new()))
        }
    }

    fn stage_ownership(
        &mut self,
        flock_id_hex: &str,
        guest_rows_text: Option<&str>,
        post_closers_text: Option<&str>,
    ) {
        if let Some(ch) = self.vault.channels.get_mut(flock_id_hex) {
            if let Some(g) = guest_rows_text {
                ch.guest_rows_text = g.to_string();
            }
            if let Some(p) = post_closers_text {
                ch.post_closers_text = p.to_string();
            }
        }
    }

    fn flush_ownership(
        &mut self,
        flock_id_hex: &str,
        guest_rows_text: &str,
        post_closers_text: &str,
    ) -> Result<(), OpsRuntimeError> {
        self.stage_ownership(flock_id_hex, Some(guest_rows_text), Some(post_closers_text));
        let mut rng = OsRng;
        save_lantern_vault_with_session_key(
            &self.vault_path,
            &self.session_key,
            &mut self.vault,
            &mut rng,
        )
        .map_err(|e| OpsRuntimeError::Persistence(e.to_string()))?;
        Ok(())
    }

    fn record_peer_petname(&mut self, flock_id_hex: &str, peer: PeerId, petname: &str) {
        let clean = truncate_petname(petname);
        if !clean.is_empty()
            && let Some(ch) = self.vault.channels.get_mut(flock_id_hex)
        {
            ch.peer_petnames.insert(peer.to_hex(), clean);
        }
    }

    fn adopt_channel_and_drop_old(
        &mut self,
        old_flock_id_hex: &str,
        new_runtime: &OpsRuntime,
        ferry_secret: [u8; 32],
        peer_petnames: &BTreeMap<PeerId, String>,
        guest_rows_text: &str,
        post_closers_text: &str,
    ) -> Result<(), OpsRuntimeError> {
        // Stage on a copy and swap only after the sealed write succeeds, so a failed write never
        // leaves the removed old channel or a half-applied adopted channel in `self.vault` for the
        // next unrelated save to flush (`P4`, `H-01`).
        let mut staged = self.vault.clone();
        let new_fid = &new_runtime.flock_id_hex;
        let old_pq_commits = staged
            .channels
            .get(old_flock_id_hex)
            .map(|c| c.pq_burn_commits_hex.clone())
            .unwrap_or_default();
        let old_auth_mode = staged
            .channels
            .get(old_flock_id_hex)
            .map(|c| c.channel_auth_mode)
            .unwrap_or(ChannelAuthMode::HybridOptional);
        if old_flock_id_hex != new_fid {
            staged.channels.remove(old_flock_id_hex);
        }
        staged.save_pending_ops(new_fid, &new_runtime.state)?;
        if let Some(ch) = staged.channels.get_mut(new_fid) {
            ch.name = new_runtime.channel_name.clone();
            ch.ferry_secret_hex = Some(hex::encode(ferry_secret));
            ch.guest_rows_text = guest_rows_text.to_string();
            ch.post_closers_text = post_closers_text.to_string();
            if old_auth_mode == ChannelAuthMode::StrictPqMac
                || new_runtime.state.config.channel_auth_mode == ChannelAuthMode::StrictPqMac
            {
                ch.channel_auth_mode = ChannelAuthMode::StrictPqMac;
            }
            for (pk_hex, commit_hex) in old_pq_commits {
                ch.pq_burn_commits_hex.entry(pk_hex).or_insert(commit_hex);
            }
            for (&pid, name) in peer_petnames {
                let clean = truncate_petname(name);
                if !clean.is_empty() {
                    ch.peer_petnames.insert(pid.to_hex(), clean);
                }
            }
        }
        let mut rng = OsRng;
        save_lantern_vault_with_session_key(
            &self.vault_path,
            &self.session_key,
            &mut staged,
            &mut rng,
        )
        .map_err(|e| OpsRuntimeError::Persistence(e.to_string()))?;
        self.vault = staged;
        Ok(())
    }
}

/// Derive a raw 32-byte keyfile [`VaultSessionKey`] for `LNVT1` appliance mode (`KDF_ID = 0x02`).
pub fn derive_lantern_keyfile_session_key<R: RngCore + CryptoRng>(
    raw_key: &[u8; 32],
    rng: &mut R,
) -> VaultSessionKey {
    derive_vault_session_key_from_raw_keyfile(raw_key, DOMAIN_LANTERN_V1_VAULT_SESSION, rng)
}

/// Derive a production [`VaultSessionKey`] for `LNVT1` (`"lantern-v1-vault-session"`).
pub fn derive_lantern_session_key<R: RngCore + CryptoRng>(
    passphrase: &str,
    params: Argon2Params,
    rng: &mut R,
) -> Result<VaultSessionKey, VaultContainerError> {
    derive_vault_session_key_with_domain(
        passphrase,
        params,
        DOMAIN_LANTERN_V1_VAULT_SESSION,
        false,
        rng,
    )
}

/// Fast test-tier [`VaultSessionKey`] derivation for `LNVT1` unit tests ONLY.
#[doc(hidden)]
pub fn derive_lantern_session_key_for_test<R: RngCore + CryptoRng>(
    passphrase: &str,
    rng: &mut R,
) -> Result<VaultSessionKey, VaultContainerError> {
    derive_vault_session_key_with_domain(
        passphrase,
        Argon2Params::TEST_FAST,
        DOMAIN_LANTERN_V1_VAULT_SESSION,
        true,
        rng,
    )
}

/// Record of the latest vault saved on this device, kept beside the vault (`H5`). An older vault
/// is a restored backup. Holds only the Hub's public key and a counter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LastSave {
    pub hub: PeerId,
    pub save_seq: u64,
}

/// Path of the [`LastSave`] record for `vault_path` (`<vault>.last-save`).
pub fn last_save_path(vault_path: &Path) -> PathBuf {
    let mut os = vault_path.as_os_str().to_owned();
    os.push(".last-save");
    PathBuf::from(os)
}

/// Read the [`LastSave`] record. A missing or malformed record is `None`, which
/// [`LanternVault::check_is_latest`] refuses for a vault that has been used.
pub fn read_last_save(vault_path: &Path) -> Result<Option<LastSave>, std::io::Error> {
    let raw = match std::fs::read(last_save_path(vault_path)) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    Ok(std::str::from_utf8(&raw).ok().and_then(|text| {
        let (hub, seq) = text.trim_end().split_once(' ')?;
        Some(LastSave {
            hub: PeerId::from_hex(hub).ok()?,
            save_seq: seq.parse().ok()?,
        })
    }))
}

/// Atomically save a [`LanternVault`] encrypted under `LNVT1` with `session_key`, then record the
/// save in `<vault>.last-save`.
///
/// The vault goes first: a power cut in between leaves an older record, which is still accepted.
/// Failing to write the record can't undo the saved vault, so it is logged and fixed by the next
/// save.
pub fn save_lantern_vault_with_session_key<R: RngCore + CryptoRng>(
    path: &Path,
    session_key: &VaultSessionKey,
    vault: &mut LanternVault,
    rng: &mut R,
) -> Result<(), VaultContainerError> {
    vault.save_seq = vault.save_seq.saturating_add(1);
    save_encrypted_json_with_session_key(path, LANTERN_VAULT_MAGIC, session_key, vault, rng)?;
    let recorded = vault
        .active_mask()
        .map_err(|e| e.to_string())
        .and_then(|kp| {
            let hub = PeerId::from(kp.public_key()).to_hex();
            let line = format!("{hub} {}\n", vault.save_seq);
            write_atomic_0600(&last_save_path(path), line.as_bytes(), rng)
                .map_err(|e| e.to_string())
        });
    if let Err(e) = recorded {
        eprintln!("lantern: vault saved, but its last-save record wasn't: {e}");
    }
    Ok(())
}

/// Load and decrypt an `LNVT1` [`LanternVault`] enforcing production Argon2id bounds.
pub fn load_lantern_vault_with_session_key(
    path: &Path,
    passphrase: &str,
) -> Result<(LanternVault, VaultSessionKey), VaultContainerError> {
    load_encrypted_json_with_session_key(
        path,
        LANTERN_VAULT_MAGIC,
        DOMAIN_LANTERN_V1_VAULT_SESSION,
        passphrase,
        false,
    )
}

/// Fast test-tier `LNVT1` vault loader accepting `Argon2Params::TEST_FAST` ONLY in tests.
#[doc(hidden)]
pub fn load_lantern_vault_with_session_key_for_test(
    path: &Path,
    passphrase: &str,
) -> Result<(LanternVault, VaultSessionKey), VaultContainerError> {
    load_encrypted_json_with_session_key(
        path,
        LANTERN_VAULT_MAGIC,
        DOMAIN_LANTERN_V1_VAULT_SESSION,
        passphrase,
        true,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault_container::seal_and_write_vault_bytes;
    use lantern_ops::WelfareStatus;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    fn temp_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "lantern-vault-unit-{name}-{}.enc",
            std::process::id()
        ))
    }

    #[test]
    fn lnvt1_save_load_roundtrip_wrong_passphrase_and_rejects_bfvt2_magic() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x1A47_0001);
        let path = temp_path("roundtrip");
        let _ = std::fs::remove_file(&path);

        let mut vault = LanternVault::initialize("oak-hall", &mut rng);
        let cid_hex = vault.ensure_channel("emergency", &mut rng).unwrap();
        let sk = derive_lantern_session_key_for_test("hunter2-lantern", &mut rng).unwrap();
        save_lantern_vault_with_session_key(&path, &sk, &mut vault, &mut rng).unwrap();

        // Raw file must begin with `LNVT1` magic.
        let raw = std::fs::read(&path).unwrap();
        assert_eq!(&raw[0..5], b"LNVT1");

        // Correct passphrase decrypts cleanly and preserves channel + identity.
        let (loaded, _loaded_sk) =
            load_lantern_vault_with_session_key_for_test(&path, "hunter2-lantern").unwrap();
        assert_eq!(loaded.petname, "oak-hall");
        assert_eq!(loaded.local_mask_seed_hex, vault.local_mask_seed_hex);
        assert!(loaded.channels.contains_key(&cid_hex));
        assert_eq!(loaded.channels[&cid_hex].name, "emergency");

        // Wrong passphrase fails closed.
        assert!(matches!(
            load_lantern_vault_with_session_key_for_test(&path, "wrong-pass"),
            Err(VaultContainerError::DecryptFailed)
        ));

        // Production loader rejects test-tier KDF params.
        assert!(matches!(
            load_lantern_vault_with_session_key(&path, "hunter2-lantern"),
            Err(VaultContainerError::Kdf(_))
        ));

        // A container sealed with `BFVT2` magic MUST be rejected by the `LNVT1` loader.
        let bfvt2_path = temp_path("bfvt2-magic");
        let _ = std::fs::remove_file(&bfvt2_path);
        let bf_sk = derive_vault_session_key_with_domain(
            "hunter2-lantern",
            Argon2Params::TEST_FAST,
            "blackfeather-v2-vault-session",
            true,
            &mut rng,
        )
        .unwrap();
        seal_and_write_vault_bytes(&bfvt2_path, b"BFVT2", &bf_sk, b"{}", &mut rng).unwrap();
        assert!(matches!(
            load_lantern_vault_with_session_key_for_test(&bfvt2_path, "hunter2-lantern"),
            Err(VaultContainerError::Format(_))
        ));

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&bfvt2_path);
    }

    #[test]
    fn lantern_peer_invite_sign_verify_tamper_join_and_allow_peer() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x1A47_0002);
        let mut vault_a = LanternVault::initialize("lantern-north", &mut rng);
        vault_a.ensure_channel("emergency", &mut rng).unwrap();

        let (id_a, token) = vault_a.export_peer_invite("emergency").unwrap();
        assert!(token.starts_with(LANTERN_INVITE_PREFIX));

        let decoded = LanternPeerInvite::verify_and_decode(&token).unwrap();
        assert_eq!(decoded.channel_name, "emergency");
        assert_eq!(decoded.inviter_pk, id_a);

        // Tampered last hex nibble MUST fail signature verification.
        let mut tampered = token.clone();
        let flipped = if tampered.ends_with('0') { '1' } else { '0' };
        tampered.pop();
        tampered.push(flipped);
        assert!(LanternPeerInvite::verify_and_decode(&tampered).is_err());

        // Hub B joins via verified invite, and Hub A authorizes Hub B via `allow_peer`.
        let mut vault_b = LanternVault::initialize("lantern-south", &mut rng);
        let (id_b, joined_name) = vault_b.join_with_peer_invite(&token).unwrap();
        assert_eq!(joined_name, "emergency");
        let allowed = vault_a.allow_peer("emergency", &id_b.to_hex()).unwrap();
        assert_eq!(allowed, id_b);

        // Both hubs load matching OpsRuntimes with mutual authorization and shared ferry secret.
        let mut rt_a = vault_a.load_ops_runtime("emergency", 20_800).unwrap();
        let mut rt_b = vault_b.load_ops_runtime("emergency", 20_800).unwrap();
        assert_eq!(rt_a.flock_id_hex, rt_b.flock_id_hex);
        assert!(rt_a.state.config.hub_relays.contains(&id_b));
        assert!(rt_b.state.config.hub_relays.contains(&id_a));

        let fid_a = rt_a.flock_id_hex.clone();
        let fid_b = rt_b.flock_id_hex.clone();
        let (_tx, out_a) = rt_a
            .publish_guest_checkin(
                20_800,
                WelfareStatus::Help,
                "Ana".to_string(),
                "paired".to_string(),
                |pending| vault_a.save_pending_ops(&fid_a, pending),
            )
            .unwrap();
        assert_eq!(out_a.len(), 1);
        rt_b.drive_event_with_persist(
            OpsEvent::ReceiveOpsBatch {
                carrier: id_a,
                carrier_sig_valid: true,
                ops: out_a,
            },
            |pending| vault_b.save_pending_ops(&fid_b, pending),
        )
        .unwrap();
        assert_eq!(rt_a.project_view(), rt_b.project_view());
        assert_eq!(rt_b.project_view().roll_call_sorted.len(), 1);
    }

    #[test]
    fn f03_lnti_v3_invite_carries_strict_pq_mac_and_burn_commits_with_v1_v2_compat() {
        let mut rng = ChaCha20Rng::seed_from_u64(0xF030_0001);
        let tmp = std::env::temp_dir().join(format!("lantern-f03-vault-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let halls = vec!["Pine Ridge".to_string(), "River Hall".to_string()];
        let kits = generate_fleet_kits(&tmp, "pine-ridge", &halls, &mut rng).unwrap();

        let key_hex = std::fs::read_to_string(kits[0].dir.join("lantern.enc.key")).unwrap();
        let (vault_a, _) =
            load_lantern_vault_with_session_key(&kits[0].dir.join("lantern.enc"), key_hex.trim())
                .unwrap();

        // Exporting an invite from a StrictPqMac fleet vault must emit LNTI\x03 with auth mode + commits.
        let (id_a, token_v3) = vault_a.export_peer_invite("pine-ridge").unwrap();
        let raw_v3 = hex::decode(token_v3.strip_prefix(LANTERN_INVITE_PREFIX).unwrap()).unwrap();
        assert_eq!(&raw_v3[..5], b"LNTI\x03");

        let decoded_v3 = LanternPeerInvite::verify_and_decode(&token_v3).unwrap();
        assert_eq!(decoded_v3.inviter_pk, id_a);
        assert_eq!(decoded_v3.inviter_petname, "Pine Ridge");
        assert_eq!(decoded_v3.channel_auth_mode, ChannelAuthMode::StrictPqMac);
        assert_eq!(decoded_v3.pq_burn_commits.len(), 2);
        for kit in &kits {
            let expected: [u8; 32] = hex::decode(&kit.pq_burn_commit_hex)
                .unwrap()
                .try_into()
                .unwrap();
            assert_eq!(
                decoded_v3.pq_burn_commits.get(&kit.hub_id),
                Some(&expected),
                "LNTI\\x03 must carry public PQ burn commitment for {}",
                kit.hall_name
            );
        }

        // Joining a fresh ad-hoc Hub C with the LNTI\x03 invite must adopt StrictPqMac & all burn commits,
        // and must NEVER downgrade StrictPqMac if a legacy HybridOptional invite is later merged!
        let mut vault_c = LanternVault::initialize("Oak School", &mut rng);
        vault_c.join_with_peer_invite(&token_v3).unwrap();
        let rt_c = vault_c.load_ops_runtime("pine-ridge", 20_800).unwrap();
        assert_eq!(
            rt_c.state.config.channel_auth_mode,
            ChannelAuthMode::StrictPqMac
        );
        assert_eq!(rt_c.state.config.pq_burn_commits.len(), 2);

        // Construct legacy LNTI\x01 and LNTI\x02 wire invites manually to verify backward-compatible decode
        // AND no-downgrade + write-once commitment immutability when merged onto `vault_c`.
        let kp_a = vault_a.active_mask().unwrap();
        let cid = decoded_v3.channel_id;
        let ferry = decoded_v3.ferry_secret;

        let mut v1_msg = Vec::new();
        v1_msg.extend_from_slice(LANTERN_INVITE_MAGIC_V1);
        v1_msg.extend_from_slice(kp_a.public_key().as_bytes());
        v1_msg.extend_from_slice(&cid);
        v1_msg.extend_from_slice(&ferry);
        v1_msg.push(b"pine-ridge".len() as u8);
        v1_msg.extend_from_slice(b"pine-ridge");
        let v1_sig = sign_domain_v2(&kp_a, DOMAIN_V2_LANTERN_INVITE_SIG, &v1_msg);
        v1_msg.extend_from_slice(&v1_sig);
        let v1_tok = format!("{LANTERN_INVITE_PREFIX}{}", hex::encode(&v1_msg));
        let dec_v1 = LanternPeerInvite::verify_and_decode(&v1_tok).unwrap();
        assert_eq!(dec_v1.channel_auth_mode, ChannelAuthMode::HybridOptional);
        assert!(dec_v1.pq_burn_commits.is_empty());

        let mut v2_msg = Vec::new();
        v2_msg.extend_from_slice(LANTERN_INVITE_MAGIC_V2);
        v2_msg.extend_from_slice(kp_a.public_key().as_bytes());
        v2_msg.extend_from_slice(&cid);
        v2_msg.extend_from_slice(&ferry);
        v2_msg.push(b"pine-ridge".len() as u8);
        v2_msg.extend_from_slice(b"pine-ridge");
        v2_msg.push(b"Pine Ridge".len() as u8);
        v2_msg.extend_from_slice(b"Pine Ridge");
        let v2_sig = sign_domain_v2(&kp_a, DOMAIN_V2_LANTERN_INVITE_SIG, &v2_msg);
        v2_msg.extend_from_slice(&v2_sig);
        let v2_tok = format!("{LANTERN_INVITE_PREFIX}{}", hex::encode(&v2_msg));
        let dec_v2 = LanternPeerInvite::verify_and_decode(&v2_tok).unwrap();
        assert_eq!(dec_v2.inviter_petname, "Pine Ridge");
        assert_eq!(dec_v2.channel_auth_mode, ChannelAuthMode::HybridOptional);

        // Merging legacy v1/v2 HybridOptional invite onto StrictPqMac vault_c MUST NOT downgrade!
        vault_c.join_with_peer_invite(&v2_tok).unwrap();
        let rt_c_after = vault_c.load_ops_runtime("pine-ridge", 20_800).unwrap();
        assert_eq!(
            rt_c_after.state.config.channel_auth_mode,
            ChannelAuthMode::StrictPqMac,
            "StrictPqMac must never downgrade to HybridOptional on legacy invite merge"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
