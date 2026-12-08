//! Greenfield slim **`LNVT1`** vault for standalone Lantern Hubs.
//!
//! Stores strictly the Hub's Ed25519 identity seed (`local_mask_seed_hex`), petname, and per-channel
//! `BFOPS1` snapshots + roster (`members`, `coordinators`, `hub_relays`) + optional `.bfferry`
//! secret — completely standalone with zero transport or envelope crate dependencies.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use lantern_crypto::{MaskKeypair, MaskPublicKey, derive_key, sign_domain_v2, verify_domain_v2};
use lantern_ops::{OpsConfig, OpsEffect, OpsEvent, OpsState, PeerId, step};
use rand::rngs::OsRng;
use rand::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::kdf::Argon2Params;
use crate::ops_runtime::{
    DOMAIN_V2_OPS_FERRY_CHANNEL_SECRET, OpsPersistence, OpsRuntime, OpsRuntimeError,
};
use crate::vault_container::{
    VaultContainerError, VaultSessionKey, derive_vault_session_key_with_domain,
    load_encrypted_json_with_session_key, save_encrypted_json_with_session_key,
};

/// 5-byte magic header for standalone Lantern encrypted vaults (`LNVT1`).
pub const LANTERN_VAULT_MAGIC: &[u8; 5] = b"LNVT1";
/// Domain separation string for deriving the `LNVT1` AEAD key from Argon2id output.
pub const DOMAIN_LANTERN_V1_VAULT_SESSION: &str = "lantern-v1-vault-session";
/// Domain separation string for signing `lantern1:<hex>` peer invite tokens.
pub const DOMAIN_V2_LANTERN_INVITE_SIG: &str = "blackfeather-v2-lantern-invite";
/// Human-readable prefix on signed Lantern peer invite tokens.
pub const LANTERN_INVITE_PREFIX: &str = "lantern1:";
/// 5-byte binary magic inside signed Lantern peer invite payloads.
const LANTERN_INVITE_MAGIC: &[u8; 5] = b"LNTI\x01";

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
}

/// Slim encrypted-at-rest Lantern Hub vault (`LNVT1`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LanternVault {
    pub petname: String,
    pub local_mask_seed_hex: String,
    pub channels: BTreeMap<String, LanternChannel>,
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

    /// Derive a vault-bound 128-bit hex CSRF token (`32` hex chars) for `channel_query`.
    ///
    /// Cryptographically unguessable to any external attacker (keyed by the private vault seed),
    /// yet stable across Hub battery swaps / cold restarts so open resident phone tabs never hit
    /// `403 Forbidden` after a battery change.
    pub fn derive_hub_csrf_nonce(&self, channel_query: &str) -> Result<String, OpsRuntimeError> {
        let ch = self.resolve_channel(channel_query)?;
        let mut secret = self.ops_wal_secret()?;
        let derived = derive_key(
            "lantern-v1-hub-csrf-nonce",
            &[&secret, ch.flock_id_hex.as_bytes()],
        );
        secret.zeroize();
        Ok(hex::encode(&derived[..16]))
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

        let config = OpsConfig::production(self_id, channel_id, members, coordinators, hub_relays);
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

        if let Some(ch) = self.channels.get_mut(flock_id_hex) {
            ch.snapshot_hex = hex::encode(bytes);
            ch.members_hex = members_hex;
            ch.coordinators_hex = coordinators_hex;
            ch.hub_relays_hex = hub_relays_hex;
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
        let token =
            LanternPeerInvite::sign_with_peers(&kp, &ch.name, cid, ferry_secret, &peer_pks)?;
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
            });
        ch.name = invite.channel_name.clone();
        ch.ferry_secret_hex = Some(hex::encode(invite.ferry_secret));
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
        ch.members_hex.insert(p_hex.clone());
        ch.coordinators_hex.insert(p_hex.clone());
        ch.hub_relays_hex.insert(p_hex);
        Ok(peer)
    }

    /// Build a `PeerId -> petname` display map containing this Hub's own identity.
    pub fn build_petname_map(&self) -> BTreeMap<PeerId, String> {
        let mut map = BTreeMap::new();
        if let Ok(kp) = self.active_mask() {
            map.insert(PeerId::from(kp.public_key()), self.petname.clone());
        }
        map
    }
}

/// Maximum additional peer Hub public keys embedded inside a `lantern1:` team invite.
pub const MAX_INVITE_PEERS: usize = 32;

/// Self-signed `lantern1:<hex>` pairing & team-roster invite (`B1`) sharing `channel_id`,
/// `ferry_secret`, `channel_name`, `inviter_pk`, and up to [`MAX_INVITE_PEERS`] additional
/// authorized Hub `PeerId`s across multiple Lantern Hubs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanternPeerInvite {
    pub channel_name: String,
    pub channel_id: [u8; 16],
    pub inviter_pk: PeerId,
    pub ferry_secret: [u8; 32],
    pub peer_pks: BTreeSet<PeerId>,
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
        let name = channel_name.trim();
        if name.is_empty() || name.len() > 32 {
            return Err(OpsRuntimeError::Operation(
                "channel name in invite must be 1..=32 UTF-8 bytes".into(),
            ));
        }
        let inviter_id = PeerId::from(inviter_kp.public_key());
        let extra: Vec<PeerId> = peer_pks
            .iter()
            .copied()
            .filter(|p| *p != inviter_id)
            .take(MAX_INVITE_PEERS)
            .collect();
        let pk_bytes = *inviter_kp.public_key().as_bytes();
        // Layout: magic(5) | pk(32) | channel_id(16) | ferry_secret(32) | name_len(1) | name
        //         [optional: peer_count(1) | peer_pk(32) * peer_count] | sig(64)
        let extra_bytes_len = if extra.is_empty() {
            0
        } else {
            1 + extra.len() * 32
        };
        let mut msg = Vec::with_capacity(5 + 32 + 16 + 32 + 1 + name.len() + extra_bytes_len + 64);
        msg.extend_from_slice(LANTERN_INVITE_MAGIC);
        msg.extend_from_slice(&pk_bytes);
        msg.extend_from_slice(&channel_id);
        msg.extend_from_slice(&ferry_secret);
        msg.push(name.len() as u8);
        msg.extend_from_slice(name.as_bytes());
        if !extra.is_empty() {
            msg.push(extra.len() as u8);
            for p in &extra {
                msg.extend_from_slice(p.as_bytes());
            }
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

    /// Verify Ed25519 signature and decode a `lantern1:<hex>` peer or team invite token.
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
        if raw.len() < min_len || &raw[..5] != LANTERN_INVITE_MAGIC {
            return Err(OpsRuntimeError::Operation(
                "malformed or unsupported peer invite".into(),
            ));
        }
        let sig_off = raw.len() - 64;
        let mut pk_bytes = [0u8; 32];
        pk_bytes.copy_from_slice(&raw[5..37]);
        let inviter_mpk = MaskPublicKey::from_bytes(pk_bytes)
            .map_err(|_| OpsRuntimeError::Operation("invalid inviter public key".into()))?;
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

        let mut peer_pks = BTreeSet::new();
        if name_end < sig_off {
            let count = raw[name_end] as usize;
            let expected_end = name_end
                .checked_add(1)
                .and_then(|v| v.checked_add(count * 32))
                .ok_or_else(|| OpsRuntimeError::Operation("invite peer count overflow".into()))?;
            if count == 0 || count > MAX_INVITE_PEERS || expected_end != sig_off {
                return Err(OpsRuntimeError::Operation(
                    "invalid invite peer roster trailing bytes".into(),
                ));
            }
            for idx in 0..count {
                let off = name_end + 1 + idx * 32;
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
            channel_id,
            inviter_pk: PeerId::from_bytes(pk_bytes),
            ferry_secret,
            peer_pks,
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
            &self.vault,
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
            &self.vault,
            &mut rng,
        )
        .map_err(|e| OpsRuntimeError::Persistence(e.to_string()))?;
        Ok(())
    }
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

/// Atomically save a [`LanternVault`] encrypted under `LNVT1` with `session_key`.
pub fn save_lantern_vault_with_session_key<R: RngCore + CryptoRng>(
    path: &Path,
    session_key: &VaultSessionKey,
    vault: &LanternVault,
    rng: &mut R,
) -> Result<(), VaultContainerError> {
    save_encrypted_json_with_session_key(path, LANTERN_VAULT_MAGIC, session_key, vault, rng)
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
        save_lantern_vault_with_session_key(&path, &sk, &vault, &mut rng).unwrap();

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
}
