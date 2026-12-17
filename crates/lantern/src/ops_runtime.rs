//! Pure transport-agnostic Lantern Ops runtime (`OpsRuntime`, `OpsPersistence`, `OpsRuntimeError`)
//! and pure CLI/HTTP parsers (`parse_welfare_status`, `parse_qcode`, `parse_bulletin_body`).
//!
//! Strictly decoupled from transport and storage shells so standalone `lantern` and host
//! integrations share identical `P4` WAL durability and Spine 5 (`lantern-ops`) execution.

use std::collections::{BTreeMap, BTreeSet};

use lantern_crypto::MaskKeypair;
use lantern_ops::{
    MAX_BULLETIN_LEN, OpsAlarmReason, OpsAtom, OpsEffect, OpsEvent, OpsHalfReassembler, OpsState,
    PeerId, PqBurnRevocationV1, ProjectedView, QCode, SignedOpsTxV1, SnapshotError, TaskState,
    TeamKey, Urgency, ValidationError, WelfareStatus, WireError, open_ferry_bundle_with_burns,
    project_view, seal_ferry_bundle_with_burns, step,
};
use rand::{CryptoRng, RngCore};
use thiserror::Error;

/// Domain separation context for deriving a default per-channel `.bfferry` secret from `channel_id`.
pub const DOMAIN_V2_OPS_FERRY_CHANNEL_SECRET: &str = "blackfeather-v2-ops-ferry-channel-secret";

/// Errors surfaced by the transport-agnostic Lantern Ops runtime and Hub shell.
#[derive(Debug, Error)]
pub enum OpsRuntimeError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("ops wire error: {0}")]
    Wire(#[from] WireError),
    #[error("ops snapshot error: {0}")]
    Snapshot(#[from] SnapshotError),
    #[error("ops validation error: {0}")]
    Validation(#[from] ValidationError),
    #[error("channel '{0}' not found in vault")]
    ChannelNotFound(String),
    #[error("ops error: {0}")]
    Operation(String),
    #[error("persistence error: {0}")]
    Persistence(String),
    /// A restored Hub may not create entries until it has caught up (`C4`, `H5`).
    #[error("this Hub was restored from a backup and is still catching up with its neighbours")]
    CatchingUp,
}

/// Persistence adapter injected into `HubServerState` to enforce `P4` WAL durability across
/// either a slim `LanternVault` (`LNVT1`) or a full Blackfeather `LocalVaultState` (`BFVT2`).
pub trait OpsPersistence: Send {
    /// Durably seal and write `pending` (before `DiskCommitOk` unlocks network broadcast).
    fn save_pending_ops(
        &mut self,
        flock_id_hex: &str,
        pending: &OpsState,
    ) -> Result<(), OpsRuntimeError>;

    /// Persist the committed runtime state after `DiskCommitOk`.
    fn sync_runtime(&mut self, runtime: &OpsRuntime) -> Result<(), OpsRuntimeError>;

    /// Whether this Hub was restored from a backup and hasn't caught up yet (`C4`, `H5`).
    fn is_catching_up(&self, _flock_id_hex: &str) -> bool {
        false
    }

    /// Durably record that a restored Hub has caught up, or that staff chose to open anyway.
    fn finish_catch_up(&mut self, _flock_id_hex: &str) -> Result<(), OpsRuntimeError> {
        Ok(())
    }

    /// Load encrypted guest-row and post-closer ownership tables from the vault (`D10` / WP-1.4).
    fn load_ownership(&self, _flock_id_hex: &str) -> Result<(String, String), OpsRuntimeError> {
        Ok((String::new(), String::new()))
    }

    /// Stage updated guest-row / post-closer ownership text in memory so the immediately following
    /// `save_pending_ops` commits both WAL and ownership in a single atomic `fsync`.
    fn stage_ownership(
        &mut self,
        _flock_id_hex: &str,
        _guest_rows_text: Option<&str>,
        _post_closers_text: Option<&str>,
    ) {
    }

    /// Flush updated guest-row / post-closer ownership tables directly into the encrypted vault.
    fn flush_ownership(
        &mut self,
        _flock_id_hex: &str,
        _guest_rows_text: &str,
        _post_closers_text: &str,
    ) -> Result<(), OpsRuntimeError> {
        Ok(())
    }

    /// Record a peer Hub's human-readable petname inside the channel metadata (`D13`).
    fn record_peer_petname(&mut self, _flock_id_hex: &str, _peer: PeerId, _petname: &str) {}

    /// Atomically persist an adopted channel (`D13` `Adopt & Merge`), set its `ferry_secret` and
    /// `peer_petnames`, store its ownership tables, and remove the superseded `old_flock_id_hex`
    /// so `resolve_channel` never encounters duplicate channel names.
    fn adopt_channel_and_drop_old(
        &mut self,
        _old_flock_id_hex: &str,
        _new_runtime: &OpsRuntime,
        _ferry_secret: [u8; 32],
        _peer_petnames: &BTreeMap<PeerId, String>,
        _guest_rows_text: &str,
        _post_closers_text: &str,
    ) -> Result<(), OpsRuntimeError> {
        Ok(())
    }
}

/// A revocation whose durable write just succeeded or failed (`C17`).
enum BlockWrite {
    Block { peer: PeerId, newly_latched: bool },
    Burn { target: PeerId, preimage: [u8; 32] },
}

/// Transport-agnostic Lantern Ops runtime wrapping pure `lantern_ops::step` with strict
/// `P4` WAL durability (`PersistOpsDelta` -> `DiskCommitOk`/`DiskCommitFail`).
pub struct OpsRuntime {
    pub flock_id_hex: String,
    pub channel_name: String,
    pub local_kp: MaskKeypair,
    pub state: OpsState,
    pub half_reassembler: OpsHalfReassembler,
    pub alarms: Vec<OpsAlarmReason>,
    /// Verified `0x25 PqBurnRevocationV1` frames released after WAL commit (`D14`, `P4`) ready
    /// for RF/UDP fanout via [`Self::drain_outbound_pq_burns`].
    pub outbound_pq_burns: Vec<PqBurnRevocationV1>,
    /// Peers whose block is active in memory but whose write failed (`C17`).
    unsaved_blocks: BTreeSet<PeerId>,
    /// Verified burns that are active in memory but whose write failed (`C17`). The preimage is
    /// kept so a retry can save the proof and release the `0x25` broadcast.
    unsaved_burns: BTreeMap<PeerId, [u8; 32]>,
    /// Test hook: when `true`, the next `PersistOpsDelta` fails and feeds `DiskCommitFail` (`P4`).
    pub inject_disk_fail_next: bool,
}

impl OpsRuntime {
    /// Construct an [`OpsRuntime`] from its channel ID, name, local signing keypair, and [`OpsState`].
    pub fn from_parts(
        flock_id_hex: String,
        channel_name: String,
        local_kp: MaskKeypair,
        state: OpsState,
    ) -> Self {
        Self {
            flock_id_hex,
            channel_name,
            local_kp,
            state,
            half_reassembler: OpsHalfReassembler::default(),
            alarms: Vec::new(),
            outbound_pq_burns: Vec::new(),
            unsaved_blocks: BTreeSet::new(),
            unsaved_burns: BTreeMap::new(),
            inject_disk_fail_next: false,
        }
    }

    /// Drain any WAL-committed `0x25 PqBurnRevocationV1` frames queued for RF/UDP fanout (`D14`).
    pub fn drain_outbound_pq_burns(&mut self) -> Vec<PqBurnRevocationV1> {
        std::mem::take(&mut self.outbound_pq_burns)
    }

    /// Peers blocked in memory only: a restart forgets them until a retry succeeds (`C17`).
    pub fn unsaved_blocks(&self) -> &BTreeSet<PeerId> {
        &self.unsaved_blocks
    }

    /// Burns active in memory only, with their preimages. Not saved and not broadcast (`C17`).
    pub fn unsaved_burns(&self) -> &BTreeMap<PeerId, [u8; 32]> {
        &self.unsaved_burns
    }

    /// Track whether the block made by `cut` reached the disk (`C17`). Only block events clear an
    /// entry: other events may run with a no-op `persist_fn` inside a larger transaction.
    fn record_block_write(&mut self, cut: BlockWrite, saved: bool) {
        match (cut, saved) {
            (BlockWrite::Block { peer, .. }, true) => {
                self.unsaved_blocks.remove(&peer);
            }
            (BlockWrite::Burn { target, .. }, true) => {
                self.unsaved_blocks.remove(&target);
                self.unsaved_burns.remove(&target);
            }
            // Re-blocking a peer whose block is already on disk leaves nothing unsaved.
            (
                BlockWrite::Block {
                    peer,
                    newly_latched,
                },
                false,
            ) => {
                if newly_latched && !self.unsaved_burns.contains_key(&peer) {
                    self.unsaved_blocks.insert(peer);
                }
            }
            (BlockWrite::Burn { target, preimage }, false) => {
                self.unsaved_blocks.remove(&target);
                self.unsaved_burns.insert(target, preimage);
            }
        }
    }

    /// Drive one [`OpsEvent`] through `lantern_ops::step` enforcing the strict `P4` WAL
    /// durability gate: `PersistOpsDelta` MUST succeed via `persist_fn` BEFORE `DiskCommitOk`
    /// unlocks any `BroadcastOpsFrame` or `SendRepairBatch` transactions.
    pub fn drive_event_with_persist<F>(
        &mut self,
        event: OpsEvent,
        mut persist_fn: F,
    ) -> Result<Vec<SignedOpsTxV1>, OpsRuntimeError>
    where
        F: FnMut(&OpsState) -> Result<(), OpsRuntimeError>,
    {
        let cut = match &event {
            OpsEvent::BlockPeer { peer } => Some(BlockWrite::Block {
                peer: *peer,
                newly_latched: !self.state.blocked_latch.contains(peer),
            }),
            OpsEvent::ReceivePqBurn { target, preimage } => Some(BlockWrite::Burn {
                target: *target,
                preimage: *preimage,
            }),
            _ => None,
        };
        let (next, effects) = step(&self.state, event);
        self.state = next;

        let mut tx_to_broadcast: Vec<SignedOpsTxV1> = Vec::new();
        let mut need_persist = false;

        for eff in effects {
            match eff {
                OpsEffect::PersistOpsDelta => need_persist = true,
                OpsEffect::BroadcastOpsFrame(tx) => tx_to_broadcast.push(tx),
                OpsEffect::BroadcastPqBurn(burn) => self.outbound_pq_burns.push(burn),
                OpsEffect::SendRepairBatch { missing_ops, .. } => {
                    tx_to_broadcast.extend(missing_ops);
                }
                OpsEffect::EmitOpsAlarm(reason) => self.alarms.push(reason),
            }
        }

        if need_persist {
            let persist_err = if self.inject_disk_fail_next {
                self.inject_disk_fail_next = false;
                Some(OpsRuntimeError::Persistence(
                    "WAL persistence failed (disk full or voltage brownout)".into(),
                ))
            } else {
                persist_fn(&self.state).err()
            };
            if let Some(cut) = cut {
                self.record_block_write(cut, persist_err.is_none());
            }

            if self.state.staged.is_some() {
                let commit_ev = if persist_err.is_none() {
                    OpsEvent::DiskCommitOk
                } else {
                    OpsEvent::DiskCommitFail
                };
                let (committed, post_effects) = step(&self.state, commit_ev);
                self.state = committed;

                for eff in post_effects {
                    match eff {
                        OpsEffect::BroadcastOpsFrame(tx) => tx_to_broadcast.push(tx),
                        OpsEffect::BroadcastPqBurn(burn) => self.outbound_pq_burns.push(burn),
                        OpsEffect::SendRepairBatch { missing_ops, .. } => {
                            tx_to_broadcast.extend(missing_ops);
                        }
                        OpsEffect::EmitOpsAlarm(reason) => self.alarms.push(reason),
                        OpsEffect::PersistOpsDelta => {}
                    }
                }
            } else if persist_err.is_some() {
                self.alarms.push(OpsAlarmReason::DiskCommitFailed);
            }

            if let Some(err) = persist_err {
                return Err(err);
            }
        }

        Ok(tx_to_broadcast)
    }

    /// Sign and publish a local atomic transaction (`1..=4` [`OpsAtom`]s) through the `P4` WAL gate.
    pub fn publish_local_atoms<F>(
        &mut self,
        epoch_day: u32,
        atoms: &[OpsAtom],
        persist_fn: F,
    ) -> Result<(SignedOpsTxV1, Vec<SignedOpsTxV1>), OpsRuntimeError>
    where
        F: FnMut(&OpsState) -> Result<(), OpsRuntimeError>,
    {
        let tx = self
            .state
            .build_local_tx(&self.local_kp, epoch_day, atoms)?;
        let out_txs =
            self.drive_event_with_persist(OpsEvent::LocalPublishTx { tx: tx.clone() }, persist_fn)?;
        Ok((tx, out_txs))
    }

    /// Allocate a bounded guest slot (`C2`) and publish a `[Guest via Hub]` check-in.
    pub fn publish_guest_checkin<F>(
        &mut self,
        epoch_day: u32,
        status: WelfareStatus,
        handle: String,
        note: String,
        persist_fn: F,
    ) -> Result<(SignedOpsTxV1, Vec<SignedOpsTxV1>), OpsRuntimeError>
    where
        F: FnMut(&OpsState) -> Result<(), OpsRuntimeError>,
    {
        let tx =
            self.state
                .build_local_guest_tx(&self.local_kp, epoch_day, status, handle, note)?;
        let out_txs =
            self.drive_event_with_persist(OpsEvent::LocalPublishTx { tx: tx.clone() }, persist_fn)?;
        Ok((tx, out_txs))
    }

    /// Export all unblocked committed transactions into an encrypted white-noise `.bfferry` bundle.
    pub fn export_ferry_bundle<R: RngCore + CryptoRng>(
        &self,
        ferry_secret: &[u8; 32],
        rng: &mut R,
    ) -> Result<Vec<u8>, OpsRuntimeError> {
        let txs: Vec<SignedOpsTxV1> = self
            .state
            .committed
            .op_log
            .values()
            .filter(|tx| !self.state.blocked_latch.contains(&tx.signer))
            .cloned()
            .collect();
        Ok(seal_ferry_bundle_with_burns(
            &txs,
            &self.state.committed.pq_burn_proofs,
            ferry_secret,
            rng,
        )?)
    }

    /// Decrypt and merge an encrypted `.bfferry` bundle into this runtime through the `P4` WAL gate.
    ///
    /// Applies any carried `0x25` PQ burn preimage proofs FIRST so a revoked hub is latched into
    /// `blocked_latch` before inner ops are evaluated, then merges every Ed25519-verified op (`C3`).
    pub fn import_ferry_bundle<F>(
        &mut self,
        bundle_bytes: &[u8],
        ferry_secret: &[u8; 32],
        mut persist_fn: F,
    ) -> Result<usize, OpsRuntimeError>
    where
        F: FnMut(&OpsState) -> Result<(), OpsRuntimeError>,
    {
        let (ops, burns) = open_ferry_bundle_with_burns(bundle_bytes, ferry_secret)?;
        for (target, preimage) in burns {
            let _ = self.drive_event_with_persist(
                OpsEvent::ReceivePqBurn { target, preimage },
                &mut persist_fn,
            )?;
        }
        let count = ops.len();
        if count > 0 {
            let carrier = self.state.config.self_id;
            let _ = self.drive_event_with_persist(
                OpsEvent::ReceiveOpsBatch {
                    carrier,
                    carrier_sig_valid: true,
                    ops,
                },
                &mut persist_fn,
            )?;
        }
        Ok(count)
    }

    /// Project the current deterministic Roll Call, Mutual-Aid Board, and Blob Pin view.
    pub fn project_view(&self) -> ProjectedView {
        project_view(&self.state)
    }
}

/// Radio link freshness tier for a synced Lantern Hub (pure, shell-clock injected).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HubFreshness {
    /// Heard within the last 15 minutes (`<= 900s`).
    Live,
    /// Heard 15–60 minutes ago (`901..=3600s`) — shown as amber `(old)`.
    Stale,
    /// Silent for more than 60 minutes (`> 3600s`) — shown as red `silent`.
    Silent,
}

/// Classify a peer Hub's freshness from shell-supplied monotonic/epoch seconds.
pub const fn hub_freshness(last_heard_secs: u64, now_secs: u64) -> HubFreshness {
    let age = now_secs.saturating_sub(last_heard_secs);
    if age <= 15 * 60 {
        HubFreshness::Live
    } else if age <= 60 * 60 {
        HubFreshness::Stale
    } else {
        HubFreshness::Silent
    }
}

/// Shell-observed link telemetry for a remote synced Hub (`zero wire bytes`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HubLinkStats {
    pub last_heard_secs: u64,
    pub last_snr_db: Option<i8>,
    pub last_rssi_dbm: Option<i16>,
}

/// Maximum tracked peer Hubs in [`HubTelemetry`] (strictly bounded memory).
pub const MAX_TRACKED_HUB_LINKS: usize = 64;
/// Maximum tracked field teams in [`HubTelemetry`] (strictly bounded memory).
pub const MAX_TRACKED_TEAM_TIMESTAMPS: usize = 256;

/// Bounded shell-side telemetry for Synced Hubs freshness and Field Team check-in clocks.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct HubTelemetry {
    pub hub_links: BTreeMap<PeerId, HubLinkStats>,
    pub team_last_heard_secs: BTreeMap<TeamKey, u64>,
}

impl HubTelemetry {
    /// Record an observed radio packet / digest from `peer` at `now_secs`.
    pub fn record_hub_heard(
        &mut self,
        peer: PeerId,
        now_secs: u64,
        snr_db: Option<i8>,
        rssi_dbm: Option<i16>,
    ) {
        if self.hub_links.len() >= MAX_TRACKED_HUB_LINKS
            && !self.hub_links.contains_key(&peer)
            && let Some((&stalest, _)) =
                self.hub_links.iter().min_by_key(|(_, s)| s.last_heard_secs)
        {
            self.hub_links.remove(&stalest);
        }
        let prev = self.hub_links.get(&peer).copied();
        self.hub_links.insert(
            peer,
            HubLinkStats {
                last_heard_secs: prev
                    .map(|p| p.last_heard_secs.max(now_secs))
                    .unwrap_or(now_secs),
                last_snr_db: snr_db.or_else(|| prev.and_then(|p| p.last_snr_db)),
                last_rssi_dbm: rssi_dbm.or_else(|| prev.and_then(|p| p.last_rssi_dbm)),
            },
        );
    }

    /// Record when a [`TeamKey`] was last heard (local publish or remote radio receive).
    pub fn record_team_heard(&mut self, key: TeamKey, now_secs: u64) {
        if self.team_last_heard_secs.len() >= MAX_TRACKED_TEAM_TIMESTAMPS
            && !self.team_last_heard_secs.contains_key(&key)
            && let Some((&stalest, _)) = self.team_last_heard_secs.iter().min_by_key(|(_, t)| **t)
        {
            self.team_last_heard_secs.remove(&stalest);
        }
        let entry = self.team_last_heard_secs.entry(key).or_insert(now_secs);
        if now_secs > *entry {
            *entry = now_secs;
        }
    }
}

/// Parse plain-language or ICS urgency input into [`Urgency`].
pub fn parse_urgency(raw: Option<&str>) -> Urgency {
    match raw.unwrap_or("").trim().to_ascii_lowercase().as_str() {
        "emergency" | "emerg" | "p1" | "life" | "critical" => Urgency::Emergency,
        "urgent" | "high" | "p2" => Urgency::Urgent,
        _ => Urgency::Standard,
    }
}

/// Parse plain-language or ICS task state input into [`TaskState`].
pub fn parse_task_state(raw: Option<&str>) -> TaskState {
    match raw.unwrap_or("").trim().to_ascii_lowercase().as_str() {
        "assigned" | "en_route" | "on_way" => TaskState::Assigned,
        "matched" => TaskState::Matched,
        "hold" | "waiting" => TaskState::Hold,
        "done" | "resolved" | "closed" => TaskState::Done,
        _ => TaskState::Unassigned,
    }
}

/// Parse `--status <help|safe|away>` into [`WelfareStatus`].
pub fn parse_welfare_status(raw: &str) -> Result<WelfareStatus, OpsRuntimeError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "help" | "sos" | "need_help" | "need-help" => Ok(WelfareStatus::Help),
        "safe" | "ok" => Ok(WelfareStatus::Safe),
        "away" | "evac" | "evacuated" => Ok(WelfareStatus::Away),
        other => Err(OpsRuntimeError::Operation(format!(
            "invalid welfare status '{other}' (expected help|safe|away)"
        ))),
    }
}

/// Parse an optional `--code` string (`med`, `h2o`, `pwr`, `shl`, `sar`, `tool`, `haz`, `com`,
/// `0xNN`, or decimal `0..=255`) into [`QCode`] (preserving unknown custom bytes per `F1`).
pub fn parse_qcode(raw: Option<&str>) -> Result<QCode, OpsRuntimeError> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(QCode::NONE);
    };
    if let Some(q) = QCode::from_mnemonic(s) {
        return Ok(q);
    }
    if let Some(hex_str) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        let byte = u8::from_str_radix(hex_str, 16).map_err(|_| {
            OpsRuntimeError::Operation(format!("invalid hex Q-Code '{s}' (expected 0x00..=0xFF)"))
        })?;
        return Ok(QCode::from_byte(byte));
    }
    if let Ok(byte) = s.parse::<u8>() {
        return Ok(QCode::from_byte(byte));
    }
    Err(OpsRuntimeError::Operation(format!(
        "unknown Q-Code '{s}' (expected med|h2o|pwr|shl|sar|tool|haz|com or 0xNN)"
    )))
}

/// Parse `ops bulletin --text/--clear` into the wire body (`""` clears), enforcing `C8` bounds.
pub fn parse_bulletin_body(text: Option<&str>, clear: bool) -> Result<String, OpsRuntimeError> {
    match (text, clear) {
        (None, true) => Ok(String::new()),
        (Some(t), false) => {
            let t = t.trim();
            if t.is_empty() {
                return Err(OpsRuntimeError::Operation(
                    "bulletin text is empty (use --clear to take the bulletin down)".into(),
                ));
            }
            if t.len() > MAX_BULLETIN_LEN {
                return Err(OpsRuntimeError::Operation(format!(
                    "bulletin is {} bytes (max {MAX_BULLETIN_LEN} B UTF-8)",
                    t.len()
                )));
            }
            Ok(t.to_string())
        }
        _ => Err(OpsRuntimeError::Operation(
            "pass exactly one of --text or --clear".into(),
        )),
    }
}
