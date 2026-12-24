//! Transport-agnostic shell radio port (`RadioTransport`, `D10` / `D12`).
//!
//! Decouples the Lantern Hub's CRDT sync & stock-radio bridge from any specific LoRa companion
//! firmware so a single Hub can attach **0, 1, or N** simultaneous radios (e.g., MeshCore +
//! stock Meshtastic USB dongles) and automatically bridge Roll Call check-ins, Mutual-Aid posts,
//! Official Notices, and 1-tap `HubBeaconV1` discovery across all attached transports + UDP.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use lantern_crypto::{derive_key, derive_pq_channel_mac_key};
use lantern_meshcore::meshcore::{
    LANTERN_HASHTAG_CHANNEL, LANTERN_HASHTAG_SECRET, MAX_RAW_PAYLOAD_LEN, MeshCoreCommand,
    MeshCoreEvent, MeshCoreStreamDecoder,
};
use lantern_meshtastic::{
    BROADCAST_NODE_NUM, FromRadioPayload, LANTERN_MESHTASTIC_CHANNEL_IDX, MeshPacket,
    MeshtasticChannel, MeshtasticStreamDecoder, MeshtasticUser, SerialPort as MeshtasticSerialPort,
    ToRadio,
};
use lantern_ops::{
    OpsWireFrame, PeerId, compute_repair_ops, compute_repair_pq_burns, compute_sync_digest,
    decode_wire_frame_with_auth,
};
use thiserror::Error;

use crate::ops_hub::{
    HUB_BEACON_INTERVAL_SECS, HubServerState, MESHCORE_UART_PACE, MeshCoreBridgeMode, MeshSerialIo,
    RadioLink, SerialPollOutcome, format_civic_beacon, format_meshtastic_dm_beacon,
    parse_stock_radio_ops_proxy, trickle_jittered_interval, truncate_utf8,
};

/// Single-frame raw binary sync payload budget enforced across ALL LoRa transports (`<= 172B`).
pub const RADIO_SYNC_MTU: usize = MAX_RAW_PAYLOAD_LEN;

/// Default Meshtastic inter-frame UART TX pacing (`100ms`) respecting firmware airtime throttling.
pub const MESHTASTIC_UART_PACE: Duration = Duration::from_millis(100);

/// Default Meshtastic anti-entropy `SyncDigestV1` cadence (`90s`, jittered `±25%`).
pub const MESHTASTIC_DEFAULT_SYNC_SECS: u64 = 90;

/// Default Meshtastic `MeshPacket.hop_limit` for raw CRDT sync broadcasts (`3`, range `1..=7`).
pub const DEFAULT_MESHTASTIC_HOP_LIMIT: u8 = 3;

/// Short name every Lantern Meshtastic radio shows in node lists (firmware limit: 4 bytes).
pub const LANTERN_RADIO_SHORT_NAME: &str = "LNTN";

/// Default interval for the Meshtastic "DM this node to check in" beacon on the primary channel.
pub const DEFAULT_MESHTASTIC_BEACON_SECS: u64 = 3600;

/// Shortest allowed Meshtastic beacon interval: the primary channel is shared with everyone.
pub const MIN_MESHTASTIC_BEACON_SECS: u64 = 900;

/// Delay before the first Meshtastic beacon after the radio connects, so people nearby learn
/// about the hall soon after it powers on rather than an interval later.
pub const MESHTASTIC_FIRST_BEACON_DELAY: Duration = Duration::from_secs(120);

/// Name a Lantern Meshtastic radio shows to other Meshtastic users: `Lantern <hall>`, cut to
/// the firmware's long-name limit on a character boundary.
pub fn lantern_radio_long_name(hall_name: &str) -> String {
    let hall = hall_name.trim();
    let name = if hall.is_empty() {
        "Lantern Hub".to_string()
    } else {
        format!("Lantern {hall}")
    };
    truncate_utf8(&name, lantern_meshtastic::MAX_OWNER_LONG_NAME_BYTES)
}
pub const MIN_MESHTASTIC_HOP_LIMIT: u8 = 1;
pub const MAX_MESHTASTIC_HOP_LIMIT: u8 = 7;

/// Default Meshtastic `LongFast` LoRa PHY parameters `(sf = 11, bw_hz = 250_000, cr_denom = 5)`.
pub const DEFAULT_LORA_LONGFAST_PARAMS: (u8, u32, u8) = (11, 250_000, 5);

/// Conservative LoRa mesh over-the-air framing header bytes added atop raw sync payloads when
/// budgeting single-frame Time-on-Air (`~1,624 ms` for a `172 B` sync frame on `LongFast`).
const LORA_MESH_OTA_HEADER_BYTES: usize = 12;

/// Maximum background repair airtime duty cycle (`15%` = `15 / 100`) enforced by the token-bucket
/// pacer so rapid `25 ms` `poll_once` ticks never overflow a `0.62 pkt/s` radio `txQueue`.
const REPAIR_AIRTIME_DUTY_NUM: u64 = 15;
const REPAIR_AIRTIME_DUTY_DEN: u64 = 100;

/// Maximum background Trickle repair burst (`2` full-MTU frames) drained per token-bucket refill.
const MAX_RADIO_REPAIR_BURST_TXS: usize = 2;

/// Maximum cached Meshtastic NodeDB `(NodeNum -> handle)` entries per transport.
const MAX_MESHTASTIC_NODE_CACHE: usize = 256;

/// Maximum cached MeshCore contact `(pubkey_prefix6 -> handle)` entries per transport.
const MAX_MESHCORE_CONTACT_CACHE: usize = 256;
/// Maximum cached MeshCore directed multi-hop repeater `out_path` routes (`pubkey32 -> path`).
const MAX_MESHCORE_LEARNED_PATHS: usize = 32;
/// Maximum deduplicated non-empty MeshCore repeater paths fanned out per `send_raw_sync` call.
const MAX_MESHCORE_ACTIVE_REPEATER_PATHS: usize = 4;
/// Cooldown in `poll_inbound` ticks between MeshCore `CMD_GET_CONTACTS` refreshes.
const MESHCORE_CONTACT_SYNC_COOLDOWN_TICKS: u64 = 600;

/// Pure deterministic Semtech SX126x LoRa Time-on-Air estimator returning milliseconds (`>= 1`).
///
/// Models a standard 16-symbol LoRa mesh preamble, explicit PHY header (`IH = 0`), hardware CRC-16
/// (`CRC = 1`), and automatic Low Data Rate Optimization (`DE = 1` whenever `T_sym >= 16.38 ms`).
/// `cr_denom` accepts either denominator form (`5..=8` for `4/5..4/8`) or SX126x coding-rate index
/// (`1..=4` -> `5..=8`).
pub fn estimate_lora_toa_ms(payload_len: usize, sf: u8, bw_hz: u32, cr_denom: u8) -> u64 {
    let sf_clamped = sf.clamp(5, 12);
    let bw_norm = if bw_hz == 0 {
        250_000
    } else if bw_hz <= 1_000 {
        bw_hz.saturating_mul(1_000)
    } else {
        bw_hz
    };
    let cr_norm = if (1..=4).contains(&cr_denom) {
        cr_denom + 4
    } else {
        cr_denom.clamp(5, 8)
    };

    let t_sym_ns: u128 = ((1_u128 << sf_clamped) * 1_000_000_000) / u128::from(bw_norm);
    let de: i64 = if t_sym_ns >= 16_380_000 { 1 } else { 0 };
    // SX126x §6.1.4: N_symbol_header = N_preamble + 6.25 (SF5/SF6) or N_preamble + 4.25 (SF7..12).
    let preamble_quarter_syms: u128 = if sf_clamped <= 6 {
        16 * 4 + 25
    } else {
        16 * 4 + 17
    };

    let pl = i64::try_from(payload_len).unwrap_or(i64::from(u16::MAX));
    let sf_i = i64::from(sf_clamped);
    let num_bits = if sf_clamped <= 6 {
        8 * pl - 4 * sf_i + 16
    } else {
        8 * pl - 4 * sf_i + 28 + 16
    };
    let denom = 4 * (sf_i - 2 * de);
    let blocks = if num_bits <= 0 {
        0
    } else {
        (num_bits + denom - 1) / denom
    };
    let payload_syms = u128::try_from(8 + blocks * i64::from(cr_norm)).unwrap_or(8);
    let total_quarter_syms = preamble_quarter_syms + payload_syms * 4;
    let toa_ns = (total_quarter_syms * t_sym_ns) / 4;
    u64::try_from((toa_ns + 500_000) / 1_000_000)
        .unwrap_or(u64::MAX)
        .max(1)
}

/// Cooldown in `poll_inbound` ticks between active `PORTNUM_NODEINFO_APP` requests for the same
/// unknown `NodeNum` (at ~25ms idle sleep + 100ms serial timeout, ~2,400 ticks ≈ 5 minutes).
const NODEINFO_REQ_COOLDOWN_TICKS: u64 = 2_400;
const MAX_NODEINFO_REQ_TRACKED: usize = 64;

/// How long an open radio port may stay silent before the Hub reports [`RadioLink::NoAnswer`].
/// A working radio answers the init commands at once; this leaves room for one that is booting.
pub const RADIO_ANSWER_TIMEOUT: Duration = Duration::from_secs(30);

/// Explicit radio link status reported by any [`RadioTransport`] implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RadioLinkStatus {
    Down,
    Starting,
    Up,
}

impl From<RadioLinkStatus> for RadioLink {
    fn from(status: RadioLinkStatus) -> Self {
        match status {
            RadioLinkStatus::Down => RadioLink::Down,
            RadioLinkStatus::Starting => RadioLink::Starting,
            RadioLinkStatus::Up => RadioLink::Up,
        }
    }
}

/// Errors emitted by a [`RadioTransport`] implementation.
#[derive(Debug, Error)]
pub enum RadioError {
    #[error("serial/transport I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("raw sync payload length {len} exceeds transport MTU {max} bytes")]
    FrameTooLarge { len: usize, max: usize },
    #[error("radio protocol error: {0}")]
    Protocol(String),
    #[error("radio transport disconnected")]
    Disconnected,
}

/// Normalized inbound event emitted by any [`RadioTransport`] into the Hub shell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RadioInbound {
    /// Human-authored stock radio plain-text (`SAFE`/`HELP`/`AWAY`/`NEED`/`OFFER`/`FOR Name:`).
    HumanText {
        handle: String,
        origin_key: Option<String>,
        text: String,
        /// When `true` (unauthenticated broadcast channel), `D9` prevents overwriting an active
        /// `WelfareStatus::Help` row with `Safe`/`Away`.
        monotonic_only_on_help: bool,
    },
    /// Raw binary Lantern sync or discovery control frame (`0x20`–`0x24`, `<= 172B`).
    RawSyncFrame { payload: Vec<u8> },
    /// Transport resolved a real human display name for a radio sender origin (e.g., Meshtastic
    /// `PORTNUM_NODEINFO_APP` resolving `mt:XXXX9df7` -> `"Nick"`), allowing live tile upgrade.
    NodeHandleLearned { origin_key: String, handle: String },
}

/// Synchronous shell-boundary radio transport port (`D10` / `D12`).
pub trait RadioTransport {
    /// Human-readable transport identifier for logs (e.g. `"meshcore"`, `"meshtastic"`).
    fn transport_name(&self) -> &'static str;

    /// Poll for newly received inbound radio events without blocking indefinitely.
    fn poll_inbound(&mut self) -> Result<Vec<RadioInbound>, RadioError>;

    /// Transmit one raw binary sync/control frame (MUST enforce `payload.len() <= 172`).
    fn send_raw_sync(&mut self, payload: &[u8]) -> Result<(), RadioError>;

    /// Transmit an optional human-readable public discovery beacon text.
    fn send_public_beacon(&mut self, text: &str) -> Result<(), RadioError>;

    /// Transmit a private unicast DM confirmation back to `recipient_key` (e.g. `pk:<12hex>` on
    /// MeshCore or `mt:<8hex>` on Meshtastic). Never broadcasts to a public/group channel.
    fn send_direct_ack(&mut self, _recipient_key: &str, _text: &str) -> Result<(), RadioError> {
        Ok(())
    }

    /// Current transport link health.
    fn transport_status(&self) -> RadioLinkStatus;

    /// Current LoRa PHY modulation parameters `(sf, bw_hz, cr_denom)` for Time-on-Air pacing.
    /// Defaults to Meshtastic `LongFast` (`SF11 / 250_000 Hz / CR 4/5`).
    fn lora_radio_params(&self) -> (u8, u32, u8) {
        DEFAULT_LORA_LONGFAST_PARAMS
    }
}

// =============================================================================
// 1. MeshCore Companion Serial Transport
// =============================================================================

/// Stock MeshCore Companion USB serial transport implementing [`RadioTransport`].
pub struct MeshCoreTransport<P: MeshSerialIo> {
    serial: P,
    decoder: MeshCoreStreamDecoder,
    buf: [u8; 512],
    ch_idx: u8,
    beacon_ch_idx: u8,
    mode: MeshCoreBridgeMode,
    status: RadioLinkStatus,
    /// Bounded cache mapping MeshCore 6-byte contact public-key prefixes -> display names.
    contact_handles: BTreeMap<[u8; 6], String>,
    /// Bounded deterministic table (`<= 32`) mapping contact 32-byte pubkey -> directed repeater `out_path`.
    learned_paths: BTreeMap<[u8; 32], Vec<u8>>,
    /// Active LoRa PHY modulation parameters `(sf, bw_hz, cr_denom)` learned from `RESP_CODE_SELF_INFO`.
    lora_params: (u8, u32, u8),
    poll_ticks: u64,
    last_contact_sync_tick: Option<u64>,
}

impl<P: MeshSerialIo> MeshCoreTransport<P> {
    /// Initialize a MeshCore Companion serial session (`AppStart` + `#lantern` auto-provisioning
    /// + `GetContacts` + startup flood advert so nearby phones & peer Hubs across repeaters learn paths).
    pub fn connect_and_init(
        mut serial: P,
        ch_idx: u8,
        beacon_ch_idx: u8,
        mode: MeshCoreBridgeMode,
    ) -> Result<Self, RadioError> {
        if let Ok(init_frame) = (MeshCoreCommand::AppStart {
            app_name: "lantern".to_string(),
        })
        .to_serial_frame()
        {
            serial.write_all(&init_frame)?;
        }
        if mode == MeshCoreBridgeMode::Bridge
            && ch_idx != 0
            && let Ok(ch_frame) = (MeshCoreCommand::SetChannel {
                channel_idx: ch_idx,
                name: LANTERN_HASHTAG_CHANNEL.to_string(),
                secret: LANTERN_HASHTAG_SECRET,
            })
            .to_serial_frame()
        {
            serial.write_all(&ch_frame)?;
        }
        if let Ok(contacts_frame) = MeshCoreCommand::GetContacts.to_serial_frame() {
            serial.write_all(&contacts_frame)?;
        }
        if let Ok(advert_frame) =
            (MeshCoreCommand::SendSelfAdvert { flood: true }).to_serial_frame()
        {
            serial.write_all(&advert_frame)?;
        }
        if mode != MeshCoreBridgeMode::SyncOnly
            && let Ok(sync_frame) = MeshCoreCommand::SyncNextMessage.to_serial_frame()
        {
            serial.write_all(&sync_frame)?;
        }
        Ok(Self {
            serial,
            decoder: MeshCoreStreamDecoder::new(),
            buf: [0u8; 512],
            ch_idx,
            beacon_ch_idx,
            mode,
            status: RadioLinkStatus::Starting,
            contact_handles: BTreeMap::new(),
            learned_paths: BTreeMap::new(),
            lora_params: DEFAULT_LORA_LONGFAST_PARAMS,
            poll_ticks: 0,
            last_contact_sync_tick: None,
        })
    }

    pub fn learned_paths(&self) -> &BTreeMap<[u8; 32], Vec<u8>> {
        &self.learned_paths
    }

    fn cache_contact_handle(&mut self, prefix6: [u8; 6], handle: String) {
        if self.contact_handles.len() >= MAX_MESHCORE_CONTACT_CACHE
            && !self.contact_handles.contains_key(&prefix6)
            && let Some(&first) = self.contact_handles.keys().next()
        {
            self.contact_handles.remove(&first);
        }
        self.contact_handles.insert(prefix6, handle);
    }

    fn update_learned_path(&mut self, public_key: [u8; 32], out_path: Option<Vec<u8>>) {
        match out_path {
            Some(path) if !path.is_empty() && path.len() <= 64 => {
                if self.learned_paths.len() >= MAX_MESHCORE_LEARNED_PATHS
                    && !self.learned_paths.contains_key(&public_key)
                    && let Some(&first_pk) = self.learned_paths.keys().next()
                {
                    self.learned_paths.remove(&first_pk);
                }
                self.learned_paths.insert(public_key, path);
            }
            _ => {
                self.learned_paths.remove(&public_key);
            }
        }
    }

    fn maybe_refresh_contacts(&mut self) {
        if let Some(last) = self.last_contact_sync_tick
            && self.poll_ticks.saturating_sub(last) < MESHCORE_CONTACT_SYNC_COOLDOWN_TICKS
        {
            return;
        }
        self.last_contact_sync_tick = Some(self.poll_ticks);
        if let Ok(frame) = MeshCoreCommand::GetContacts.to_serial_frame() {
            let _ = self.serial.write_all(&frame);
        }
    }

    pub fn into_inner(self) -> P {
        self.serial
    }

    pub fn serial_mut(&mut self) -> &mut P {
        &mut self.serial
    }
}

impl<P: MeshSerialIo> RadioTransport for MeshCoreTransport<P> {
    fn transport_name(&self) -> &'static str {
        "meshcore"
    }

    fn poll_inbound(&mut self) -> Result<Vec<RadioInbound>, RadioError> {
        self.poll_ticks = self.poll_ticks.saturating_add(1);
        let mut inbound = Vec::new();
        match self.serial.read_chunk(&mut self.buf) {
            Ok(n) if n > 0 => {
                self.status = RadioLinkStatus::Up;
                for ev in self
                    .decoder
                    .push_bytes(&self.buf[..n])
                    .into_iter()
                    .flatten()
                {
                    match ev {
                        MeshCoreEvent::MsgWaiting => {
                            if let Ok(f) = MeshCoreCommand::SyncNextMessage.to_serial_frame()
                                && self.serial.write_all(&f).is_err()
                            {
                                self.status = RadioLinkStatus::Down;
                                return Err(RadioError::Disconnected);
                            }
                        }
                        MeshCoreEvent::SelfInfo {
                            radio_bw_raw: Some(bw),
                            radio_sf: Some(sf),
                            radio_cr: Some(cr),
                            ..
                        } if bw > 0 && (5..=12).contains(&sf) => {
                            let bw_hz = if bw <= 1_000 { bw * 1_000 } else { bw };
                            let cr_denom = if (1..=4).contains(&cr) {
                                cr + 4
                            } else {
                                cr.clamp(5, 8)
                            };
                            self.lora_params = (sf, bw_hz, cr_denom);
                        }
                        MeshCoreEvent::Contact {
                            public_key,
                            name,
                            out_path,
                            ..
                        } => {
                            self.update_learned_path(public_key, out_path);
                            let clean = name.trim();
                            if !clean.is_empty() {
                                let prefix6: [u8; 6] = public_key[..6].try_into().unwrap();
                                self.cache_contact_handle(prefix6, clean.to_string());
                                inbound.push(RadioInbound::NodeHandleLearned {
                                    origin_key: format!("pk:{}", hex::encode(prefix6)),
                                    handle: clean.to_string(),
                                });
                            }
                        }
                        MeshCoreEvent::Advert { .. } => {
                            self.maybe_refresh_contacts();
                        }
                        MeshCoreEvent::ChannelMsgRecv {
                            channel_idx, text, ..
                        } => {
                            if self.mode == MeshCoreBridgeMode::Bridge && channel_idx == self.ch_idx
                            {
                                let (handle, origin_key, body) = match text.split_once(": ") {
                                    Some((sender, rest))
                                        if !sender.trim().is_empty()
                                            && !sender.contains('\n')
                                            && parse_stock_radio_ops_proxy(rest).is_some() =>
                                    {
                                        let name = sender.trim().to_string();
                                        let identity = format!("ch{channel_idx}:{name}");
                                        (name, Some(identity), rest.to_string())
                                    }
                                    _ => (format!("mc-ch{channel_idx}"), None, text),
                                };
                                inbound.push(RadioInbound::HumanText {
                                    handle,
                                    origin_key,
                                    text: body,
                                    monotonic_only_on_help: true,
                                });
                            }
                            if let Ok(f) = MeshCoreCommand::SyncNextMessage.to_serial_frame() {
                                let _ = self.serial.write_all(&f);
                            }
                        }
                        MeshCoreEvent::ContactMsgRecv {
                            pubkey_prefix,
                            text,
                            ..
                        } => {
                            if matches!(
                                self.mode,
                                MeshCoreBridgeMode::Bridge | MeshCoreBridgeMode::DmOnly
                            ) {
                                let known = self.contact_handles.get(&pubkey_prefix).cloned();
                                if known.is_none() {
                                    self.maybe_refresh_contacts();
                                }
                                let handle = known.unwrap_or_else(|| {
                                    format!("mc-{}", hex::encode(&pubkey_prefix[..3]))
                                });
                                let identity = format!("pk:{}", hex::encode(pubkey_prefix));
                                inbound.push(RadioInbound::HumanText {
                                    handle,
                                    origin_key: Some(identity),
                                    text,
                                    monotonic_only_on_help: false,
                                });
                            }
                            if let Ok(f) = MeshCoreCommand::SyncNextMessage.to_serial_frame() {
                                let _ = self.serial.write_all(&f);
                            }
                        }
                        MeshCoreEvent::RawDataPush { payload, .. } => {
                            inbound.push(RadioInbound::RawSyncFrame { payload });
                        }
                        _ => {}
                    }
                }
                Ok(inbound)
            }
            Ok(_) => {
                if !self.serial.is_healthy() {
                    self.status = RadioLinkStatus::Down;
                    return Err(RadioError::Disconnected);
                }
                Ok(inbound)
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                if !self.serial.is_healthy() {
                    self.status = RadioLinkStatus::Down;
                    return Err(RadioError::Disconnected);
                }
                Ok(inbound)
            }
            Err(_) => {
                self.status = RadioLinkStatus::Down;
                Err(RadioError::Disconnected)
            }
        }
    }

    fn send_raw_sync(&mut self, payload: &[u8]) -> Result<(), RadioError> {
        if payload.len() > RADIO_SYNC_MTU {
            return Err(RadioError::FrameTooLarge {
                len: payload.len(),
                max: RADIO_SYNC_MTU,
            });
        }
        // 1. Always emit 0-hop `path: Vec::new()` for adjacent 0-hop peer Hubs.
        let zero_hop = (MeshCoreCommand::SendRawData {
            path: Vec::new(),
            payload: payload.to_vec(),
        })
        .to_serial_frame()
        .map_err(|e| RadioError::Protocol(e.to_string()))?;
        self.serial.write_all(&zero_hop).map_err(|_| {
            self.status = RadioLinkStatus::Down;
            RadioError::Disconnected
        })?;

        // 2. Deduplicate learned non-empty repeater paths (`BTreeSet<Vec<u8>>`), order shortest
        //    hop-count first, cap at `<= 4` distinct active paths, and transmit along each so stock
        //    MeshCore Repeaters forward Hub-to-Hub binary CRDT sync frames multi-hop (`F-02`).
        let deduped: BTreeSet<Vec<u8>> = self
            .learned_paths
            .values()
            .filter(|p| !p.is_empty() && p.len() <= 64)
            .cloned()
            .collect();
        let mut active_paths: Vec<Vec<u8>> = deduped.into_iter().collect();
        active_paths.sort_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
        for path in active_paths
            .into_iter()
            .take(MAX_MESHCORE_ACTIVE_REPEATER_PATHS)
        {
            let frame = (MeshCoreCommand::SendRawData {
                path,
                payload: payload.to_vec(),
            })
            .to_serial_frame()
            .map_err(|e| RadioError::Protocol(e.to_string()))?;
            self.serial.write_all(&frame).map_err(|_| {
                self.status = RadioLinkStatus::Down;
                RadioError::Disconnected
            })?;
        }
        Ok(())
    }

    fn send_public_beacon(&mut self, text: &str) -> Result<(), RadioError> {
        let now_ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as u32)
            .unwrap_or(1);
        let frame = (MeshCoreCommand::SendChannelTxtMsg {
            txt_type: 0,
            channel_idx: self.beacon_ch_idx,
            timestamp: now_ts,
            text: text.to_string(),
        })
        .to_serial_frame()
        .map_err(|e| RadioError::Protocol(e.to_string()))?;
        self.serial.write_all(&frame).map_err(|_| {
            self.status = RadioLinkStatus::Down;
            RadioError::Disconnected
        })
    }

    fn send_direct_ack(&mut self, recipient_key: &str, text: &str) -> Result<(), RadioError> {
        let Some(hex_pk) = recipient_key.strip_prefix("pk:") else {
            return Ok(());
        };
        let Ok(raw) = hex::decode(hex_pk) else {
            return Ok(());
        };
        let Ok(pubkey_prefix): Result<[u8; 6], _> = raw.try_into() else {
            return Ok(());
        };
        let now_ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as u32)
            .unwrap_or(1);
        let frame = (MeshCoreCommand::SendTxtMsg {
            txt_type: 0,
            attempt: 0,
            timestamp: now_ts,
            pubkey_prefix,
            text: text.to_string(),
        })
        .to_serial_frame()
        .map_err(|e| RadioError::Protocol(e.to_string()))?;
        self.serial.write_all(&frame).map_err(|_| {
            self.status = RadioLinkStatus::Down;
            RadioError::Disconnected
        })?;
        eprintln!("meshcore dm -> {recipient_key}: {text}");
        Ok(())
    }

    fn transport_status(&self) -> RadioLinkStatus {
        self.status
    }

    fn lora_radio_params(&self) -> (u8, u32, u8) {
        self.lora_params
    }
}

// =============================================================================
// 2. Stock Meshtastic USB Serial Transport (`D12`)
// =============================================================================

/// Minimal serial I/O trait for stock Meshtastic USB radios so DST tests inject deterministic
/// simulated serial streams with boot noise, chunking, and packet loss.
pub trait MeshtasticSerialIo {
    fn read_chunk(&mut self, buf: &mut [u8]) -> io::Result<usize>;
    fn write_all(&mut self, data: &[u8]) -> io::Result<()>;
    fn is_healthy(&self) -> bool;
}

impl MeshtasticSerialIo for MeshtasticSerialPort {
    fn read_chunk(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        MeshtasticSerialPort::read_chunk(self, buf)
    }

    fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        MeshtasticSerialPort::write_all(self, data)
    }

    fn is_healthy(&self) -> bool {
        MeshtasticSerialPort::is_healthy(self)
    }
}

/// Stock Meshtastic USB serial transport (`0x94 0xC3` + minimal proto3) implementing
/// [`RadioTransport`].
pub struct MeshtasticTransport<P: MeshtasticSerialIo> {
    serial: P,
    decoder: MeshtasticStreamDecoder,
    buf: [u8; 512],
    channel_idx: u8,
    hop_limit: u8,
    mode: MeshCoreBridgeMode,
    provision_channel: bool,
    status: RadioLinkStatus,
    my_node_num: Option<u32>,
    saw_lantern_channel: bool,
    provisioned_sent: bool,
    next_packet_id: u32,
    node_handles: BTreeMap<u32, String>,
    self_user: Option<MeshtasticUser>,
    poll_tick: u64,
    nodeinfo_requested_at: BTreeMap<u32, u64>,
    /// Long name this radio should carry (`None`: leave the radio's name alone).
    owner_long_name: Option<String>,
    owner_name_sent: bool,
}

impl<P: MeshtasticSerialIo> MeshtasticTransport<P> {
    /// Wake the Meshtastic USB serial API (`ToRadio.want_config_id`) and prepare secondary
    /// `ch1 = "lantern"` auto-provisioning (`D12`).
    pub fn connect_and_init(
        mut serial: P,
        channel_idx: u8,
        mode: MeshCoreBridgeMode,
        provision_channel: bool,
    ) -> Result<Self, RadioError> {
        let want_cfg = ToRadio::WantConfigId(0x4C4E_5452)
            .to_serial_frame()
            .map_err(|e| RadioError::Protocol(e.to_string()))?;
        serial.write_all(&want_cfg)?;
        Ok(Self {
            serial,
            decoder: MeshtasticStreamDecoder::new(),
            buf: [0u8; 512],
            channel_idx,
            hop_limit: DEFAULT_MESHTASTIC_HOP_LIMIT,
            mode,
            provision_channel,
            status: RadioLinkStatus::Starting,
            my_node_num: None,
            saw_lantern_channel: false,
            provisioned_sent: false,
            next_packet_id: 1,
            node_handles: BTreeMap::new(),
            self_user: None,
            poll_tick: 0,
            nodeinfo_requested_at: BTreeMap::new(),
            owner_long_name: None,
            owner_name_sent: false,
        })
    }

    /// Rename the radio to `long_name` / [`LANTERN_RADIO_SHORT_NAME`] once its config arrives,
    /// unless it already carries those names (so reconnects don't rewrite the radio's flash).
    pub fn with_owner_name(mut self, long_name: String) -> Result<Self, RadioError> {
        if long_name.is_empty() || long_name.len() > lantern_meshtastic::MAX_OWNER_LONG_NAME_BYTES {
            return Err(RadioError::Protocol(format!(
                "meshtastic radio name must be 1..={} bytes, got {}",
                lantern_meshtastic::MAX_OWNER_LONG_NAME_BYTES,
                long_name.len()
            )));
        }
        self.owner_long_name = Some(long_name);
        Ok(self)
    }

    /// Whether `AdminMessage.set_owner` was sent on this connection.
    pub fn owner_name_sent(&self) -> bool {
        self.owner_name_sent
    }

    /// Learned `MyNodeInfo.my_node_num` once the initial config stream arrives.
    pub fn my_node_num(&self) -> Option<u32> {
        self.my_node_num
    }

    /// Whether `AdminMessage.set_channel` was emitted to provision the secondary `"lantern"` slot.
    pub fn provisioned_channel(&self) -> bool {
        self.provisioned_sent
    }

    pub fn cached_handle(&self, node_num: u32) -> Option<&str> {
        self.node_handles.get(&node_num).map(String::as_str)
    }

    pub fn serial_mut(&mut self) -> &mut P {
        &mut self.serial
    }

    /// Builder setting `MeshPacket.hop_limit` (`1..=7`, default `3`) for raw CRDT sync broadcasts.
    pub fn with_hop_limit(mut self, hop_limit: u8) -> Result<Self, RadioError> {
        self.set_hop_limit(hop_limit)?;
        Ok(self)
    }

    /// Update `MeshPacket.hop_limit` (`1..=7`) used by [`Self::send_raw_sync`].
    pub fn set_hop_limit(&mut self, hop_limit: u8) -> Result<(), RadioError> {
        if !(MIN_MESHTASTIC_HOP_LIMIT..=MAX_MESHTASTIC_HOP_LIMIT).contains(&hop_limit) {
            return Err(RadioError::Protocol(format!(
                "meshtastic hop_limit {hop_limit} out of valid range 1..=7"
            )));
        }
        self.hop_limit = hop_limit;
        Ok(())
    }

    pub fn hop_limit(&self) -> u8 {
        self.hop_limit
    }

    fn alloc_packet_id(&mut self) -> u32 {
        let id = self.next_packet_id;
        self.next_packet_id = self.next_packet_id.wrapping_add(1).max(1);
        id
    }

    fn cache_node_handle(&mut self, node_num: u32, handle: String) {
        if node_num == 0 || handle.trim().is_empty() {
            return;
        }
        if self.node_handles.len() >= MAX_MESHTASTIC_NODE_CACHE
            && !self.node_handles.contains_key(&node_num)
            && let Some(&first_k) = self.node_handles.keys().next()
        {
            self.node_handles.remove(&first_k);
        }
        self.node_handles.insert(node_num, handle);
    }

    fn maybe_request_nodeinfo(&mut self, target_node: u32) {
        if target_node == 0 || self.my_node_num == Some(target_node) {
            return;
        }
        if let Some(&last_tick) = self.nodeinfo_requested_at.get(&target_node)
            && self.poll_tick.saturating_sub(last_tick) < NODEINFO_REQ_COOLDOWN_TICKS
        {
            return;
        }
        if self.nodeinfo_requested_at.len() >= MAX_NODEINFO_REQ_TRACKED
            && !self.nodeinfo_requested_at.contains_key(&target_node)
            && let Some((&oldest_k, _)) = self
                .nodeinfo_requested_at
                .iter()
                .min_by_key(|(_, tick)| *tick)
        {
            self.nodeinfo_requested_at.remove(&oldest_k);
        }
        self.nodeinfo_requested_at
            .insert(target_node, self.poll_tick);
        let self_user = self.self_user.clone().unwrap_or_else(|| {
            let my_id = self
                .my_node_num
                .map(|n| format!("!{n:08x}"))
                .unwrap_or_default();
            MeshtasticUser {
                id: my_id,
                long_name: "Lantern Hub".to_string(),
                short_name: "LNTR".to_string(),
            }
        });
        let pkt_id = self.alloc_packet_id();
        let pkt = MeshPacket::nodeinfo_request(
            target_node,
            self.channel_idx as u32,
            pkt_id,
            3,
            &self_user,
        );
        if let Ok(frame) = ToRadio::Packet(pkt).to_serial_frame() {
            let _ = self.serial.write_all(&frame);
        }
    }

    fn maybe_provision_lantern_channel(&mut self) -> Result<(), RadioError> {
        if !self.provision_channel
            || self.saw_lantern_channel
            || self.provisioned_sent
            || self.channel_idx == 0
        {
            return Ok(());
        }
        let Some(my_node) = self.my_node_num else {
            return Ok(());
        };
        let ch = MeshtasticChannel::lantern_secondary(self.channel_idx);
        let pkt_id = self.alloc_packet_id();
        let pkt = MeshPacket::admin_set_channel(my_node, pkt_id, &ch);
        let frame = ToRadio::Packet(pkt)
            .to_serial_frame()
            .map_err(|e| RadioError::Protocol(e.to_string()))?;
        self.serial.write_all(&frame).map_err(|_| {
            self.status = RadioLinkStatus::Down;
            RadioError::Disconnected
        })?;
        self.provisioned_sent = true;
        Ok(())
    }

    fn maybe_set_owner_name(&mut self) -> Result<(), RadioError> {
        let (Some(long_name), Some(my_node)) = (self.owner_long_name.as_deref(), self.my_node_num)
        else {
            return Ok(());
        };
        if self.owner_name_sent {
            return Ok(());
        }
        let already_named = self
            .self_user
            .as_ref()
            .is_some_and(|u| u.long_name == long_name && u.short_name == LANTERN_RADIO_SHORT_NAME);
        if already_named {
            return Ok(());
        }
        let long_name = long_name.to_string();
        let pkt_id = self.alloc_packet_id();
        let pkt =
            MeshPacket::admin_set_owner(my_node, pkt_id, &long_name, LANTERN_RADIO_SHORT_NAME)
                .map_err(|e| RadioError::Protocol(e.to_string()))?;
        let frame = ToRadio::Packet(pkt)
            .to_serial_frame()
            .map_err(|e| RadioError::Protocol(e.to_string()))?;
        self.serial.write_all(&frame).map_err(|_| {
            self.status = RadioLinkStatus::Down;
            RadioError::Disconnected
        })?;
        self.owner_name_sent = true;
        Ok(())
    }
}

impl<P: MeshtasticSerialIo> RadioTransport for MeshtasticTransport<P> {
    fn transport_name(&self) -> &'static str {
        "meshtastic"
    }

    fn poll_inbound(&mut self) -> Result<Vec<RadioInbound>, RadioError> {
        self.poll_tick = self.poll_tick.saturating_add(1);
        let mut inbound = Vec::new();
        match self.serial.read_chunk(&mut self.buf) {
            Ok(n) if n > 0 => {
                self.status = RadioLinkStatus::Up;
                for frame in self
                    .decoder
                    .push_bytes(&self.buf[..n])
                    .into_iter()
                    .flatten()
                {
                    match frame.payload {
                        FromRadioPayload::MyInfo { my_node_num } => {
                            if my_node_num != 0 {
                                self.my_node_num = Some(my_node_num);
                            }
                        }
                        FromRadioPayload::NodeInfo(ni) => {
                            if let Some(user) = ni.user {
                                if self.my_node_num == Some(ni.num) {
                                    self.self_user = Some(user.clone());
                                }
                                let has_real_name = !user.long_name.trim().is_empty()
                                    || !user.short_name.trim().is_empty();
                                let handle = user.best_handle(ni.num);
                                self.cache_node_handle(ni.num, handle.clone());
                                if has_real_name && ni.num != 0 && self.my_node_num != Some(ni.num)
                                {
                                    inbound.push(RadioInbound::NodeHandleLearned {
                                        origin_key: format!("mt:{:08x}", ni.num),
                                        handle,
                                    });
                                }
                            }
                        }
                        FromRadioPayload::Channel(ch) => {
                            if ch.index == self.channel_idx as u32 && ch.is_lantern_channel() {
                                self.saw_lantern_channel = true;
                            }
                        }
                        FromRadioPayload::ConfigCompleteId(_) => {
                            self.maybe_provision_lantern_channel()?;
                            self.maybe_set_owner_name()?;
                        }
                        FromRadioPayload::Packet(pkt) => {
                            // Ignore self-echoed packets from our own radio node.
                            if pkt.from != 0 && self.my_node_num == Some(pkt.from) {
                                continue;
                            }
                            if let Some(user) = pkt.try_extract_user() {
                                let has_real_name = !user.long_name.trim().is_empty()
                                    || !user.short_name.trim().is_empty();
                                let handle = user.best_handle(pkt.from);
                                self.cache_node_handle(pkt.from, handle.clone());
                                if has_real_name && pkt.from != 0 {
                                    inbound.push(RadioInbound::NodeHandleLearned {
                                        origin_key: format!("mt:{:08x}", pkt.from),
                                        handle,
                                    });
                                }
                            }
                            let is_dm = self
                                .my_node_num
                                .is_some_and(|me| pkt.to == me && pkt.to != BROADCAST_NODE_NUM);
                            if pkt.channel == self.channel_idx as u32
                                && let Some(payload) = pkt.try_extract_private_app()
                            {
                                if payload.len() <= RADIO_SYNC_MTU {
                                    inbound.push(RadioInbound::RawSyncFrame {
                                        payload: payload.to_vec(),
                                    });
                                }
                            } else if let Some(text) = pkt.try_extract_text() {
                                let accept = if is_dm {
                                    matches!(
                                        self.mode,
                                        MeshCoreBridgeMode::Bridge | MeshCoreBridgeMode::DmOnly
                                    )
                                } else {
                                    self.mode == MeshCoreBridgeMode::Bridge
                                        && pkt.channel == self.channel_idx as u32
                                };
                                if accept {
                                    let known_handle = self.node_handles.get(&pkt.from).cloned();
                                    if known_handle.is_none() && pkt.from != 0 {
                                        self.maybe_request_nodeinfo(pkt.from);
                                    }
                                    let handle = known_handle
                                        .unwrap_or_else(|| format!("mt-{:04x}", pkt.from & 0xFFFF));
                                    let origin_key = if pkt.from != 0 {
                                        Some(format!("mt:{:08x}", pkt.from))
                                    } else {
                                        None
                                    };
                                    inbound.push(RadioInbound::HumanText {
                                        handle,
                                        origin_key,
                                        text: text.to_string(),
                                        monotonic_only_on_help: !is_dm,
                                    });
                                }
                            }
                        }
                        FromRadioPayload::Other { .. } => {}
                    }
                }
                Ok(inbound)
            }
            Ok(_) => {
                if !self.serial.is_healthy() {
                    self.status = RadioLinkStatus::Down;
                    return Err(RadioError::Disconnected);
                }
                Ok(inbound)
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                if !self.serial.is_healthy() {
                    self.status = RadioLinkStatus::Down;
                    return Err(RadioError::Disconnected);
                }
                Ok(inbound)
            }
            Err(_) => {
                self.status = RadioLinkStatus::Down;
                Err(RadioError::Disconnected)
            }
        }
    }

    fn send_raw_sync(&mut self, payload: &[u8]) -> Result<(), RadioError> {
        if payload.len() > RADIO_SYNC_MTU {
            return Err(RadioError::FrameTooLarge {
                len: payload.len(),
                max: RADIO_SYNC_MTU,
            });
        }
        let pkt_id = self.alloc_packet_id();
        let pkt = MeshPacket::private_app_broadcast(
            self.channel_idx as u32,
            pkt_id,
            u32::from(self.hop_limit),
            payload.to_vec(),
        );
        let frame = ToRadio::Packet(pkt)
            .to_serial_frame()
            .map_err(|e| RadioError::Protocol(e.to_string()))?;
        self.serial.write_all(&frame).map_err(|_| {
            self.status = RadioLinkStatus::Down;
            RadioError::Disconnected
        })
    }

    fn send_public_beacon(&mut self, text: &str) -> Result<(), RadioError> {
        let pkt_id = self.alloc_packet_id();
        let pkt = MeshPacket::native_text(BROADCAST_NODE_NUM, 0, pkt_id, 3, text);
        let frame = ToRadio::Packet(pkt)
            .to_serial_frame()
            .map_err(|e| RadioError::Protocol(e.to_string()))?;
        self.serial.write_all(&frame).map_err(|_| {
            self.status = RadioLinkStatus::Down;
            RadioError::Disconnected
        })
    }

    fn send_direct_ack(&mut self, recipient_key: &str, text: &str) -> Result<(), RadioError> {
        let Some(hex_num) = recipient_key.strip_prefix("mt:") else {
            return Ok(());
        };
        let Ok(node_num) = u32::from_str_radix(hex_num, 16) else {
            return Ok(());
        };
        if node_num == 0 || node_num == BROADCAST_NODE_NUM {
            return Ok(());
        }
        let pkt_id = self.alloc_packet_id();
        let pkt = MeshPacket::native_text(node_num, 0, pkt_id, 3, text);
        let frame = ToRadio::Packet(pkt)
            .to_serial_frame()
            .map_err(|e| RadioError::Protocol(e.to_string()))?;
        self.serial.write_all(&frame).map_err(|_| {
            self.status = RadioLinkStatus::Down;
            RadioError::Disconnected
        })
    }

    fn transport_status(&self) -> RadioLinkStatus {
        self.status
    }
}

// =============================================================================
// 3. Generic Transport Bridge Session Driver
// =============================================================================

/// Static parameters for a [`RadioBridgeSession`] driving any [`RadioTransport`].
#[derive(Debug, Clone)]
pub struct RadioBridgeParams {
    pub transport_id: usize,
    pub self_id: PeerId,
    pub mode: MeshCoreBridgeMode,
    pub ssid: String,
    pub beacon_secs: u64,
    pub beacon_style: BeaconStyle,
    pub sync_secs: u64,
    pub tx_pace: Duration,
}

/// What the human-readable public beacon says, and when a radio sends it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BeaconStyle {
    /// MeshCore: "Join #lantern or Wi-Fi", sent only in `Bridge` mode, first after one interval.
    MeshCoreHashtag,
    /// Meshtastic: "send this node a direct message", sent in `Bridge` and `DmOnly` modes
    /// (DMs are read in both), first [`MESHTASTIC_FIRST_BEACON_DELAY`] after connecting.
    MeshtasticDm,
}

impl BeaconStyle {
    fn sends_in(self, mode: MeshCoreBridgeMode) -> bool {
        match self {
            Self::MeshCoreHashtag => mode == MeshCoreBridgeMode::Bridge,
            Self::MeshtasticDm => mode != MeshCoreBridgeMode::SyncOnly,
        }
    }

    fn first_delay(self, beacon_secs: u64) -> Duration {
        let interval = Duration::from_secs(beacon_secs);
        match self {
            Self::MeshCoreHashtag => interval,
            Self::MeshtasticDm => interval.min(MESHTASTIC_FIRST_BEACON_DELAY),
        }
    }
}

impl RadioBridgeParams {
    pub fn meshcore_default(
        transport_id: usize,
        self_id: PeerId,
        mode: MeshCoreBridgeMode,
        ssid: String,
        beacon_secs: u64,
        sync_secs: u64,
    ) -> Self {
        Self {
            transport_id,
            self_id,
            mode,
            ssid,
            beacon_secs,
            beacon_style: BeaconStyle::MeshCoreHashtag,
            sync_secs: sync_secs.max(15),
            tx_pace: MESHCORE_UART_PACE,
        }
    }

    pub fn meshtastic_default(
        transport_id: usize,
        self_id: PeerId,
        mode: MeshCoreBridgeMode,
        ssid: String,
        beacon_secs: u64,
        sync_secs: u64,
    ) -> Self {
        Self {
            transport_id,
            self_id,
            mode,
            ssid,
            beacon_secs,
            beacon_style: BeaconStyle::MeshtasticDm,
            sync_secs: sync_secs.max(15),
            tx_pace: MESHTASTIC_UART_PACE,
        }
    }
}

/// Transport-agnostic bridge session driving any [`RadioTransport`] against shared
/// [`HubServerState`], supporting `0..N` simultaneous radios with cross-radio fanout.
pub struct RadioBridgeSession {
    transport_id: usize,
    /// When an unanswered port is reported as [`RadioLink::NoAnswer`].
    answer_deadline: Instant,
    /// Last link state published to the Hub, so the no-answer log line prints once.
    link: RadioLink,
    self_id: PeerId,
    mode: MeshCoreBridgeMode,
    ssid: String,
    beacon_secs: u64,
    beacon_style: BeaconStyle,
    i_min_secs: u64,
    i_max_secs: u64,
    cur_interval_secs: u64,
    bootstrap_digest_sent: bool,
    saw_round_activity: bool,
    last_local_version: Option<(u32, u64)>,
    tx_pace: Duration,
    salt: u32,
    next_sync_due: Instant,
    next_hub_beacon_due: Instant,
    next_beacon_due: Instant,
    lora_params: (u8, u32, u8),
    repair_tokens_ms: u64,
    token_refill_rem: u64,
    last_token_refill: Instant,
    repair_listen_until: Option<Instant>,
    pending_repairs_est: usize,
}

impl RadioBridgeSession {
    pub fn new(params: RadioBridgeParams, initial_salt: u32, now: Instant) -> Self {
        let i_min_secs = params.sync_secs.max(15);
        let i_max_secs = i_min_secs.saturating_mul(8).clamp(300, 600).max(i_min_secs);
        let lora_params = DEFAULT_LORA_LONGFAST_PARAMS;
        let initial_single_toa = estimate_lora_toa_ms(
            RADIO_SYNC_MTU + LORA_MESH_OTA_HEADER_BYTES,
            lora_params.0,
            lora_params.1,
            lora_params.2,
        );
        Self {
            transport_id: params.transport_id,
            answer_deadline: now + RADIO_ANSWER_TIMEOUT,
            link: RadioLink::Starting,
            self_id: params.self_id,
            mode: params.mode,
            ssid: params.ssid,
            beacon_secs: params.beacon_secs,
            beacon_style: params.beacon_style,
            i_min_secs,
            i_max_secs,
            cur_interval_secs: i_min_secs,
            bootstrap_digest_sent: false,
            saw_round_activity: false,
            last_local_version: None,
            tx_pace: params.tx_pace,
            salt: initial_salt,
            next_sync_due: now + Duration::from_millis(250),
            next_hub_beacon_due: now
                + trickle_jittered_interval(HUB_BEACON_INTERVAL_SECS, params.self_id, initial_salt),
            next_beacon_due: now + params.beacon_style.first_delay(params.beacon_secs),
            lora_params,
            repair_tokens_ms: initial_single_toa.saturating_mul(MAX_RADIO_REPAIR_BURST_TXS as u64),
            token_refill_rem: 0,
            last_token_refill: now,
            repair_listen_until: None,
            pending_repairs_est: 0,
        }
    }

    pub fn current_salt(&self) -> u32 {
        self.salt
    }

    pub fn transport_id(&self) -> usize {
        self.transport_id
    }

    /// Current RFC 6206 Trickle `[I_min, I_max]` interval bounds in seconds.
    pub fn trickle_bounds_secs(&self) -> (u64, u64) {
        (self.i_min_secs, self.i_max_secs)
    }

    /// Current RFC 6206 Trickle anti-entropy digest interval `I` in seconds (`I_min..=I_max`).
    pub fn trickle_interval_secs(&self) -> u64 {
        self.cur_interval_secs
    }

    /// Estimated single full-MTU sync frame Time-on-Air in milliseconds for the active radio PHY.
    pub fn single_frame_toa_ms(&self) -> u64 {
        let (sf, bw_hz, cr_denom) = self.lora_params;
        estimate_lora_toa_ms(
            RADIO_SYNC_MTU + LORA_MESH_OTA_HEADER_BYTES,
            sf,
            bw_hz,
            cr_denom,
        )
    }

    /// Medium-aware RFC 6206 Trickle polite-listen window `(min_ms, max_ms)` scaled to
    /// `2.5x..6x` single-frame Time-on-Air (`~4,060..9,744 ms` on Meshtastic `LongFast`).
    pub fn rf_trickle_listen_window_ms(&self) -> (u64, u64) {
        let toa = self.single_frame_toa_ms();
        let min_ms = toa.saturating_mul(5) / 2;
        let max_ms = toa.saturating_mul(6).max(min_ms.saturating_add(1));
        (min_ms, max_ms)
    }

    fn rf_trickle_listen_delay(&self, salt_nonce: u32) -> Duration {
        let (min_ms, max_ms) = self.rf_trickle_listen_window_ms();
        let span = max_ms.saturating_sub(min_ms).max(1);
        let d = derive_key(
            "lantern-v2-rf-trickle-listen",
            &[self.self_id.as_bytes(), &salt_nonce.to_le_bytes()],
        );
        let off = u64::from(u32::from_le_bytes([d[0], d[1], d[2], d[3]])) % span;
        Duration::from_millis(min_ms + off)
    }

    fn frame_toa_ms(&self, raw_len: usize) -> u64 {
        let (sf, bw_hz, cr_denom) = self.lora_params;
        estimate_lora_toa_ms(
            raw_len.saturating_add(LORA_MESH_OTA_HEADER_BYTES),
            sf,
            bw_hz,
            cr_denom,
        )
    }

    fn refill_repair_tokens(&mut self, now: Instant) {
        let max_burst_ms = self
            .single_frame_toa_ms()
            .saturating_mul(MAX_RADIO_REPAIR_BURST_TXS as u64);
        if now > self.last_token_refill {
            let elapsed_ms = u64::try_from(
                now.saturating_duration_since(self.last_token_refill)
                    .as_millis(),
            )
            .unwrap_or(u64::MAX);
            let num = elapsed_ms
                .saturating_mul(REPAIR_AIRTIME_DUTY_NUM)
                .saturating_add(self.token_refill_rem);
            let add_ms = num / REPAIR_AIRTIME_DUTY_DEN;
            self.token_refill_rem = num % REPAIR_AIRTIME_DUTY_DEN;
            self.repair_tokens_ms = self
                .repair_tokens_ms
                .saturating_add(add_ms)
                .min(max_burst_ms);
            self.last_token_refill = now;
        } else {
            self.repair_tokens_ms = self.repair_tokens_ms.min(max_burst_ms);
        }
    }

    fn reset_trickle_to_imin(&mut self, now: Instant) {
        self.cur_interval_secs = self.i_min_secs;
        self.saw_round_activity = true;
        let reset_due = now
            + trickle_jittered_interval(self.i_min_secs, self.self_id, self.salt.wrapping_add(1));
        if self.next_sync_due > reset_due {
            self.next_sync_due = reset_due;
        }
    }

    /// Execute one non-blocking poll/TX/anti-entropy step over `transport`.
    pub fn poll_once<T: RadioTransport>(
        &mut self,
        transport: &mut T,
        st: &Arc<Mutex<HubServerState>>,
        pace_sleep: impl Fn(Duration),
        now: Instant,
    ) -> SerialPollOutcome {
        let inbound = match transport.poll_inbound() {
            Ok(ev) => {
                self.lora_params = transport.lora_radio_params();
                let status = match transport.transport_status() {
                    RadioLinkStatus::Starting if now >= self.answer_deadline => RadioLink::NoAnswer,
                    s => RadioLink::from(s),
                };
                if status == RadioLink::NoAnswer && self.link != RadioLink::NoAnswer {
                    eprintln!(
                        "lantern: {} radio has sent nothing for {}s although its USB port is open; check that it runs USB companion firmware and is not in firmware-update mode (press reset once)",
                        transport.transport_name(),
                        RADIO_ANSWER_TIMEOUT.as_secs()
                    );
                }
                self.link = status;
                let listen_win = self.rf_trickle_listen_window_ms();
                if let Ok(mut guard) = st.lock() {
                    guard.set_transport_link(self.transport_id, status);
                    guard.set_rf_trickle_listen_window_ms(self.transport_id, listen_win);
                }
                ev
            }
            Err(_) => {
                if let Ok(mut guard) = st.lock() {
                    guard.set_transport_link(self.transport_id, RadioLink::Down);
                }
                return SerialPollOutcome::Disconnected;
            }
        };

        self.refill_repair_tokens(now);

        let mut pending_dm_acks: Vec<(String, String)> = Vec::new();
        let mut saw_inconsistency = false;
        let mut newly_scheduled_repairs: Option<(u32, usize)> = None;
        let outcome = if inbound.is_empty() {
            SerialPollOutcome::IdleHealthy
        } else {
            let mut guard = match st.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            let auth_mode = guard.runtime.state.config.channel_auth_mode;
            let mac_key = guard.ferry_secret.map(|secret| {
                derive_pq_channel_mac_key(&guard.runtime.state.config.channel_id, &secret)
            });
            for ev in inbound {
                if let RadioInbound::RawSyncFrame { ref payload } = ev
                    && let Ok((ref frame, _)) =
                        decode_wire_frame_with_auth(payload, auth_mode, mac_key.as_ref())
                {
                    match frame {
                        OpsWireFrame::SyncDigest(peer_digest) => {
                            let our_digest =
                                compute_sync_digest(&guard.runtime.state, peer_digest.salt_nonce);
                            if our_digest.bucket_digests != peer_digest.bucket_digests {
                                saw_inconsistency = true;
                                let repair_cnt =
                                    compute_repair_ops(&guard.runtime.state, peer_digest).len()
                                        + compute_repair_pq_burns(
                                            &guard.runtime.state,
                                            peer_digest,
                                        )
                                        .len();
                                if repair_cnt > 0 {
                                    newly_scheduled_repairs =
                                        Some((peer_digest.salt_nonce, repair_cnt));
                                }
                            }
                        }
                        OpsWireFrame::SyncSubDigest(peer_sub) => {
                            let repair_cnt = lantern_ops::compute_sub_bucket_repair_ops(
                                &guard.runtime.state,
                                peer_sub,
                            )
                            .len()
                                + lantern_ops::compute_sub_bucket_repair_pq_burns(
                                    &guard.runtime.state,
                                    peer_sub,
                                )
                                .len();
                            if repair_cnt > 0 {
                                saw_inconsistency = true;
                                newly_scheduled_repairs = Some((peer_sub.salt_nonce, repair_cnt));
                            }
                        }
                        _ => {}
                    }
                }
                if let Ok((immediate_rf, opt_ack)) =
                    guard.ingest_radio_inbound_with_ack(self.transport_id, ev, true, now)
                {
                    for raw_ctrl in immediate_rf {
                        guard.push_rf_control_to_slot(self.transport_id, raw_ctrl);
                    }
                    if let Some(ack) = opt_ack {
                        pending_dm_acks.push(ack);
                    }
                }
            }
            SerialPollOutcome::ReadActive
        };

        if saw_inconsistency {
            self.reset_trickle_to_imin(now);
        }
        if let Some((salt_nonce, repair_cnt)) = newly_scheduled_repairs {
            if self.pending_repairs_est == 0 && self.repair_listen_until.is_none() {
                self.repair_listen_until = Some(now + self.rf_trickle_listen_delay(salt_nonce));
            }
            self.pending_repairs_est = self.pending_repairs_est.max(repair_cnt);
        }

        // Also drain any Desk-triggered private unicast notifications (e.g. Lock Match & Notify)
        // addressed to radio posters on this transport.
        {
            let mut guard = match st.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            pending_dm_acks.extend(guard.drain_direct_dms_for(transport.transport_name()));
        }

        for (idx, (recipient_key, ack_text)) in pending_dm_acks.iter().enumerate() {
            if idx > 0 {
                pace_sleep(self.tx_pace);
            }
            if transport.send_direct_ack(recipient_key, ack_text).is_err() {
                if let Ok(mut guard) = st.lock() {
                    for (rem_key, rem_text) in &pending_dm_acks[idx..] {
                        guard.enqueue_direct_dm(rem_key.clone(), rem_text.clone());
                    }
                    guard.set_transport_link(self.transport_id, RadioLink::Down);
                }
                return SerialPollOutcome::Disconnected;
            }
        }

        // Drain control frames & eager local writes unconditionally (responsive local UX), while
        // gating background `flush_due_rf_repairs_for` behind both the ToA-scaled RF Trickle listen
        // window (`2.5x..6x` ToA) and the `15%` duty-cycle ToA token-bucket pacer (`F-08`).
        let mut saw_local_commit = false;
        let (eager_and_ctrl_len, rf_frames) = {
            let mut guard = match st.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            let local_ver = (
                guard.runtime.state.committed.local_inc,
                guard.runtime.state.committed.local_seq,
            );
            match self.last_local_version {
                None => self.last_local_version = Some(local_ver),
                Some(prev) if prev != local_ver => {
                    self.last_local_version = Some(local_ver);
                    saw_local_commit = true;
                }
                Some(_) => {}
            }

            let mut frames = guard.drain_rf_control_frames_for(self.transport_id);
            let eager = guard.drain_eager_rf_frames_for(self.transport_id, RADIO_SYNC_MTU);
            if !eager.is_empty() {
                saw_local_commit = true;
            }
            frames.extend(eager);
            let eager_len = frames.len();

            if self.repair_listen_until.is_some_and(|until| now >= until) {
                self.repair_listen_until = None;
            }
            let single_toa = self.single_frame_toa_ms().max(1);
            let affordable_txs =
                ((self.repair_tokens_ms / single_toa) as usize).min(MAX_RADIO_REPAIR_BURST_TXS);
            // Note: `flush_due_rf_repairs_for` uses `.take(max_txs.max(1))`, so ONLY call it when
            // `affordable_txs >= 1` AND the ToA-scaled polite-listen window has elapsed!
            if self.repair_listen_until.is_none() && affordable_txs >= 1 {
                let repairs = guard.flush_due_rf_repairs_for(
                    self.transport_id,
                    now,
                    RADIO_SYNC_MTU,
                    affordable_txs,
                );
                if repairs.is_empty() {
                    self.pending_repairs_est = 0;
                } else {
                    self.saw_round_activity = true;
                    self.pending_repairs_est =
                        self.pending_repairs_est.saturating_sub(affordable_txs);
                    frames.extend(repairs);
                }
            }
            (eager_len, frames)
        };

        if saw_local_commit {
            self.reset_trickle_to_imin(now);
        }

        for (idx, raw) in rf_frames.iter().enumerate() {
            if idx > 0 {
                pace_sleep(self.tx_pace);
            }
            if transport.send_raw_sync(raw).is_err() {
                let mut guard = match st.lock() {
                    Ok(g) => g,
                    Err(p) => p.into_inner(),
                };
                guard.requeue_unsent_rf_frames_for(self.transport_id, &rf_frames[idx..]);
                guard.set_transport_link(self.transport_id, RadioLink::Down);
                return SerialPollOutcome::Disconnected;
            }
            // Deduct actual frame ToA from the background repair bucket (`saturating_sub` so eager
            // writes never fail, while preventing background repairs from piggybacking on bursts).
            let cost_ms = self.frame_toa_ms(raw.len());
            if idx >= eager_and_ctrl_len || self.repair_tokens_ms > 0 {
                self.repair_tokens_ms = self.repair_tokens_ms.saturating_sub(cost_ms);
            }
        }

        if now >= self.next_sync_due {
            let has_pending_repairs =
                self.pending_repairs_est > 0 || self.repair_listen_until.is_some();
            if !self.bootstrap_digest_sent {
                self.bootstrap_digest_sent = true;
            } else if !self.saw_round_activity && !has_pending_repairs {
                self.cur_interval_secs = self
                    .cur_interval_secs
                    .saturating_mul(2)
                    .min(self.i_max_secs);
            } else {
                self.cur_interval_secs = self.i_min_secs;
            }
            self.saw_round_activity = false;
            self.salt = self.salt.wrapping_add(1);
            self.next_sync_due =
                now + trickle_jittered_interval(self.cur_interval_secs, self.self_id, self.salt);
            let digest_raw = {
                let guard = match st.lock() {
                    Ok(g) => g,
                    Err(p) => p.into_inner(),
                };
                guard.encode_sync_digest(self.salt)
            };
            if transport.send_raw_sync(&digest_raw).is_err() {
                if let Ok(mut guard) = st.lock() {
                    guard.set_transport_link(self.transport_id, RadioLink::Down);
                }
                return SerialPollOutcome::Disconnected;
            }
        }

        if now >= self.next_hub_beacon_due {
            self.salt = self.salt.wrapping_add(1);
            self.next_hub_beacon_due =
                now + trickle_jittered_interval(HUB_BEACON_INTERVAL_SECS, self.self_id, self.salt);
            let beacon_raw = {
                let mut guard = match st.lock() {
                    Ok(g) => g,
                    Err(p) => p.into_inner(),
                };
                guard.build_hub_beacon().ok().and_then(|b| b.encode().ok())
            };
            if let Some(payload) = beacon_raw
                && transport.send_raw_sync(&payload).is_err()
            {
                if let Ok(mut guard) = st.lock() {
                    guard.set_transport_link(self.transport_id, RadioLink::Down);
                }
                return SerialPollOutcome::Disconnected;
            }
        }

        if self.beacon_style.sends_in(self.mode)
            && self.beacon_secs > 0
            && now >= self.next_beacon_due
        {
            self.next_beacon_due = now + Duration::from_secs(self.beacon_secs);
            let msg = {
                let guard = match st.lock() {
                    Ok(g) => g,
                    Err(p) => p.into_inner(),
                };
                match self.beacon_style {
                    BeaconStyle::MeshCoreHashtag => format_civic_beacon(&guard, &self.ssid),
                    BeaconStyle::MeshtasticDm => format_meshtastic_dm_beacon(&guard, &self.ssid),
                }
            };
            if transport.send_public_beacon(&msg).is_err() {
                if let Ok(mut guard) = st.lock() {
                    guard.set_transport_link(self.transport_id, RadioLink::Down);
                }
                return SerialPollOutcome::Disconnected;
            }
        }

        outcome
    }
}

/// Default secondary Meshtastic channel index (`1` = `"lantern"`).
pub const DEFAULT_MESHTASTIC_CHANNEL_IDX: u8 = LANTERN_MESHTASTIC_CHANNEL_IDX;

#[cfg(test)]
mod tests {

    #[test]
    fn lantern_radio_long_name_prefixes_hall_and_fits_the_firmware_limit() {
        assert_eq!(lantern_radio_long_name("Pine Ridge"), "Lantern Pine Ridge");
        assert_eq!(
            lantern_radio_long_name("  Pine Ridge "),
            "Lantern Pine Ridge"
        );
        assert_eq!(lantern_radio_long_name("   "), "Lantern Hub");
        let wide = lantern_radio_long_name(&"🏮".repeat(20));
        assert!(wide.len() <= lantern_meshtastic::MAX_OWNER_LONG_NAME_BYTES);
        assert!(wide.starts_with("Lantern 🏮"));
        assert!(LANTERN_RADIO_SHORT_NAME.len() <= lantern_meshtastic::MAX_OWNER_SHORT_NAME_BYTES);
    }

    use super::*;
    use crate::ops_hub::HubConfig;
    use crate::ops_runtime::OpsRuntime;
    use lantern_crypto::MaskKeypair;
    use lantern_meshcore::meshcore::{
        CMD_SEND_RAW_DATA, FRAME_HOST_TO_RADIO, FRAME_RADIO_TO_HOST, PUSH_CODE_NEW_ADVERT,
        PUSH_CODE_RAW_DATA, RESP_CODE_CONTACT, RESP_CODE_SELF_INFO, encode_serial_frame,
    };
    use lantern_ops::{OpsAtom, OpsConfig, OpsState, WelfareStatus, compute_sync_digest};
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;
    use std::collections::{BTreeSet, VecDeque};

    const TEST_EPOCH: u32 = 20_560;

    struct MockSerial {
        rx: VecDeque<u8>,
        tx: Vec<u8>,
        healthy: bool,
    }

    impl Default for MockSerial {
        fn default() -> Self {
            Self {
                rx: VecDeque::new(),
                tx: Vec::new(),
                healthy: true,
            }
        }
    }

    impl MockSerial {
        fn push_rx(&mut self, bytes: &[u8]) {
            self.rx.extend(bytes);
        }

        fn take_tx(&mut self) -> Vec<u8> {
            std::mem::take(&mut self.tx)
        }
    }

    impl MeshSerialIo for MockSerial {
        fn read_chunk(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if !self.healthy {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "disconnected"));
            }
            if self.rx.is_empty() {
                return Ok(0);
            }
            let n = buf.len().min(self.rx.len());
            for slot in &mut buf[..n] {
                *slot = self.rx.pop_front().unwrap();
            }
            Ok(n)
        }

        fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
            if !self.healthy {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "disconnected"));
            }
            self.tx.extend_from_slice(data);
            Ok(())
        }

        fn is_healthy(&self) -> bool {
            self.healthy
        }
    }

    impl MeshtasticSerialIo for MockSerial {
        fn read_chunk(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            MeshSerialIo::read_chunk(self, buf)
        }

        fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
            MeshSerialIo::write_all(self, data)
        }

        fn is_healthy(&self) -> bool {
            MeshSerialIo::is_healthy(self)
        }
    }

    fn parse_mc_host_frames(raw: &[u8]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut i = 0;
        while i + 3 <= raw.len() {
            if raw[i] != FRAME_HOST_TO_RADIO {
                i += 1;
                continue;
            }
            let len = u16::from_le_bytes([raw[i + 1], raw[i + 2]]) as usize;
            if i + 3 + len > raw.len() {
                break;
            }
            out.push(raw[i + 3..i + 3 + len].to_vec());
            i += 3 + len;
        }
        out
    }

    fn parse_mt_host_frames(raw: &[u8]) -> Vec<ToRadio> {
        let mut out = Vec::new();
        let mut i = 0;
        while i + 4 <= raw.len() {
            if raw[i] != 0x94 || raw[i + 1] != 0xC3 {
                i += 1;
                continue;
            }
            let len = u16::from_be_bytes([raw[i + 2], raw[i + 3]]) as usize;
            if i + 4 + len > raw.len() {
                break;
            }
            if let Ok(tr) = ToRadio::from_protobuf_bytes(&raw[i + 4..i + 4 + len]) {
                out.push(tr);
            }
            i += 4 + len;
        }
        out
    }

    fn build_v3_contact_rx_frame(
        opcode: u8,
        pk: [u8; 32],
        out_path_len_byte: u8,
        path_bytes: &[u8],
        name: &str,
    ) -> Vec<u8> {
        let mut payload = vec![opcode];
        payload.extend_from_slice(&pk);
        payload.push(1); // node_type
        payload.push(0); // flags
        payload.push(out_path_len_byte);
        let mut path_buf = [0u8; 64];
        path_buf[..path_bytes.len()].copy_from_slice(path_bytes);
        payload.extend_from_slice(&path_buf);
        let mut name_buf = [0u8; 32];
        let nb = name.as_bytes();
        name_buf[..nb.len().min(31)].copy_from_slice(&nb[..nb.len().min(31)]);
        payload.extend_from_slice(&name_buf);
        encode_serial_frame(FRAME_RADIO_TO_HOST, &payload).unwrap()
    }

    fn make_test_hub(seed: u8, peers: &[PeerId]) -> (Arc<Mutex<HubServerState>>, PeerId) {
        let mut rng = ChaCha20Rng::from_seed([seed; 32]);
        let kp = MaskKeypair::generate(&mut rng);
        let self_id = PeerId(*kp.public_key().as_bytes());
        let channel_id = [0x55u8; 16];
        let ferry_secret = [0xAAu8; 32];
        let mut principals = BTreeSet::new();
        principals.insert(self_id);
        for &p in peers {
            principals.insert(p);
        }
        let cfg = OpsConfig::production(
            self_id,
            channel_id,
            principals.clone(),
            principals.clone(),
            principals,
        );
        let state = OpsState::new(cfg, TEST_EPOCH);
        let rt = OpsRuntime::from_parts(hex::encode(channel_id), "pine-ridge".into(), kp, state);
        let mut petnames = BTreeMap::new();
        petnames.insert(self_id, "Pine Ridge".into());
        let hub_cfg = HubConfig::new("127.0.0.1:0".into(), None, &mut rng);
        let mut hub = HubServerState::new(rt, petnames, hub_cfg, TEST_EPOCH, None);
        hub.set_ferry_secret(ferry_secret);
        (Arc::new(Mutex::new(hub)), self_id)
    }

    #[test]
    fn f02_meshcore_send_raw_sync_routes_zero_hop_plus_deduped_capped_repeater_paths_and_clears_zero_hop()
     {
        let mut transport = MeshCoreTransport::connect_and_init(
            MockSerial::default(),
            1,
            0,
            MeshCoreBridgeMode::Bridge,
        )
        .unwrap();
        let _ = transport.serial_mut().take_tx();

        // Learn 6 contacts across 5 distinct repeater paths (two contacts share [0xAA, 0xBB]),
        // plus verify bounded map cap of 32 contacts.
        let mut rx = Vec::new();
        for idx in 0u8..36u8 {
            let mut pk = [0u8; 32];
            pk[0] = idx + 1;
            let path: &[u8] = match idx % 6 {
                0 | 1 => &[0xAA, 0xBB],
                2 => &[0xCC],
                3 => &[0xDD, 0xEE],
                4 => &[0x11, 0x22, 0x33],
                _ => &[0x44, 0x55, 0x66, 0x77],
            };
            let op = if idx % 2 == 0 {
                RESP_CODE_CONTACT
            } else {
                PUSH_CODE_NEW_ADVERT
            };
            rx.extend_from_slice(&build_v3_contact_rx_frame(
                op,
                pk,
                path.len() as u8,
                path,
                &format!("Pine-{idx}"),
            ));
        }
        transport.serial_mut().push_rx(&rx);
        while !transport.serial_mut().rx.is_empty() {
            let _ = transport.poll_inbound().unwrap();
        }
        let _ = transport.serial_mut().take_tx();

        assert!(
            transport.learned_paths().len() <= 32,
            "learned_paths must stay bounded <= 32, got {}",
            transport.learned_paths().len()
        );

        let sync_payload = vec![0x20, 0x01, 0x02, 0x03, 0x04];
        transport.send_raw_sync(&sync_payload).unwrap();
        let raw_frames: Vec<Vec<u8>> = parse_mc_host_frames(&transport.serial_mut().take_tx())
            .into_iter()
            .filter(|f| f.first() == Some(&CMD_SEND_RAW_DATA))
            .collect();

        // Expect 1 (0-hop) + 4 (capped <= 4 distinct active repeater paths) = 5 frames!
        assert_eq!(
            raw_frames.len(),
            5,
            "expected 0-hop + 4 capped distinct paths"
        );
        assert_eq!(
            raw_frames[0][1], 0,
            "first frame must be 0-hop adjacent broadcast"
        );
        assert_eq!(&raw_frames[0][2..], sync_payload.as_slice());

        let mut seen_paths = BTreeSet::new();
        for frame in &raw_frames[1..] {
            let plen = frame[1] as usize;
            assert!((1..=64).contains(&plen));
            let path = frame[2..2 + plen].to_vec();
            assert_eq!(&frame[2 + plen..], sync_payload.as_slice());
            assert!(
                seen_paths.insert(path),
                "repeater paths must be deduplicated"
            );
        }
        assert_eq!(seen_paths.len(), 4);

        // Now test single contact moving adjacent (`out_path_len == 0`) clears its learned path!
        let mut tr2 = MeshCoreTransport::connect_and_init(
            MockSerial::default(),
            1,
            0,
            MeshCoreBridgeMode::SyncOnly,
        )
        .unwrap();
        let _ = tr2.serial_mut().take_tx();
        let peer_pk = [0x77u8; 32];
        tr2.serial_mut().push_rx(&build_v3_contact_rx_frame(
            PUSH_CODE_NEW_ADVERT,
            peer_pk,
            2,
            &[0xA1, 0xB2],
            "Oak-Hub",
        ));
        let _ = tr2.poll_inbound().unwrap();
        assert_eq!(
            tr2.learned_paths().get(&peer_pk),
            Some(&vec![0xA1u8, 0xB2u8])
        );

        // Contact moves 0-hop direct -> `out_path_len = 0` clears stale repeater path.
        tr2.serial_mut().push_rx(&build_v3_contact_rx_frame(
            RESP_CODE_CONTACT,
            peer_pk,
            0,
            &[],
            "Oak-Hub",
        ));
        let _ = tr2.poll_inbound().unwrap();
        assert!(tr2.learned_paths().is_empty());

        let _ = tr2.serial_mut().take_tx();
        tr2.send_raw_sync(&sync_payload).unwrap();
        let frames2 = parse_mc_host_frames(&tr2.serial_mut().take_tx());
        assert_eq!(
            frames2.len(),
            1,
            "only 0-hop frame after clearing stale path"
        );
        assert_eq!(frames2[0][1], 0);
    }

    #[test]
    fn f08_estimate_lora_toa_ms_and_self_info_radio_params_scale_listen_window() {
        // Meshtastic LongFast (`SF11 / 250_000 Hz / CR 4/5`): ~1.54-1.65s for a full sync frame.
        let toa_longfast = estimate_lora_toa_ms(RADIO_SYNC_MTU, 11, 250_000, 5);
        assert!(
            (1_450..=1_750).contains(&toa_longfast),
            "unexpected LongFast 172B ToA: {toa_longfast} ms"
        );
        // Fast SF7 / 250 kHz must be dramatically shorter than SF11 / 250 kHz, and SF12 / 125 kHz
        // (LDRO enabled) must be substantially longer.
        let toa_sf7 = estimate_lora_toa_ms(RADIO_SYNC_MTU, 7, 250_000, 5);
        let toa_sf12_ldro = estimate_lora_toa_ms(RADIO_SYNC_MTU, 12, 125_000, 8);
        assert!(toa_sf7 < 250, "SF7/250kHz ToA too high: {toa_sf7} ms");
        assert!(
            toa_sf12_ldro > toa_longfast * 3,
            "SF12/125kHz/CR8 LDRO ToA should exceed 3x LongFast: {toa_sf12_ldro} ms"
        );
        assert!(
            estimate_lora_toa_ms(32, 11, 250_000, 5) < toa_longfast,
            "32B digest ToA must be shorter than 172B full frame ToA"
        );

        // Default RadioBridgeSession uses LongFast -> Trickle listen window ~4,000..9,500 ms (2.5x..6x ToA).
        let now = Instant::now();
        let self_id = PeerId([0x11; 32]);
        let mut session = RadioBridgeSession::new(
            RadioBridgeParams::meshtastic_default(
                0,
                self_id,
                MeshCoreBridgeMode::Bridge,
                "Lantern".into(),
                0,
                90,
            ),
            1,
            now,
        );
        let (min_lf, max_lf) = session.rf_trickle_listen_window_ms();
        assert!(
            (3_800..=4_500).contains(&min_lf),
            "LongFast Trickle min listen window should be ~4,000 ms (2.5x ToA), got {min_lf} ms"
        );
        assert!(
            (9_000..=10_200).contains(&max_lf),
            "LongFast Trickle max listen window should be ~9,500 ms (6x ToA), got {max_lf} ms"
        );

        // MeshCore SelfInfo reporting faster `SF7 / 62_500 Hz / CR 5` updates transport & session ToA window!
        let (hub, hub_id) = make_test_hub(0x41, &[]);
        let _slot = hub
            .lock()
            .unwrap()
            .register_radio_transport(RadioLink::Starting);
        let mut mc = MeshCoreTransport::connect_and_init(
            MockSerial::default(),
            1,
            0,
            MeshCoreBridgeMode::Bridge,
        )
        .unwrap();
        let mut self_info = vec![RESP_CODE_SELF_INFO, 1, 22, 22];
        self_info.extend_from_slice(&hub_id.0);
        self_info.extend_from_slice(&[0u8; 12]);
        self_info.extend_from_slice(&910_525u32.to_le_bytes());
        self_info.extend_from_slice(&62_500u32.to_le_bytes());
        self_info.push(7); // SF7
        self_info.push(5); // CR 4/5
        self_info.extend_from_slice(b"PineRidge\0");
        mc.serial_mut()
            .push_rx(&encode_serial_frame(FRAME_RADIO_TO_HOST, &self_info).unwrap());

        session.poll_once(&mut mc, &hub, |_| {}, now);
        assert_eq!(mc.lora_radio_params(), (7, 62_500, 5));
        let (min_mc, max_mc) = session.rf_trickle_listen_window_ms();
        assert!(
            max_mc < min_lf,
            "SF7/62.5kHz listen window ({min_mc}..{max_mc} ms) must be much shorter than SF11 LongFast ({min_lf}..{max_lf} ms)"
        );
    }

    #[test]
    fn silent_radio_becomes_no_answer_after_timeout_and_recovers_on_first_bytes() {
        let t0 = Instant::now();
        let (hub, hub_id) = make_test_hub(0x43, &[]);
        let slot = hub
            .lock()
            .unwrap()
            .register_radio_transport(RadioLink::Starting);
        let mut mc = MeshCoreTransport::connect_and_init(
            MockSerial::default(),
            1,
            0,
            MeshCoreBridgeMode::Bridge,
        )
        .unwrap();
        let mut session = RadioBridgeSession::new(
            RadioBridgeParams::meshcore_default(
                slot,
                hub_id,
                MeshCoreBridgeMode::Bridge,
                "Lantern".into(),
                0,
                60,
            ),
            1,
            t0,
        );
        let mut link_at = |mc: &mut MeshCoreTransport<MockSerial>, now: Instant| {
            session.poll_once(mc, &hub, |_| {}, now);
            hub.lock().unwrap().link.view(now).radio
        };

        let deadline = t0 + RADIO_ANSWER_TIMEOUT;
        assert_eq!(
            link_at(&mut mc, deadline - Duration::from_millis(1)),
            RadioLink::Starting
        );
        assert_eq!(link_at(&mut mc, deadline), RadioLink::NoAnswer);
        assert_eq!(
            link_at(&mut mc, deadline + Duration::from_secs(600)),
            RadioLink::NoAnswer
        );

        // A late answer recovers, and later silence is normal for a radio that has answered.
        mc.serial_mut()
            .push_rx(&encode_serial_frame(FRAME_RADIO_TO_HOST, &[0x00]).unwrap());
        let late = deadline + Duration::from_secs(601);
        assert_eq!(link_at(&mut mc, late), RadioLink::Up);
        assert_eq!(
            link_at(&mut mc, late + RADIO_ANSWER_TIMEOUT * 2),
            RadioLink::Up
        );
    }

    #[test]
    fn f08_token_bucket_paces_35_background_repairs_without_txqueue_burst_while_eager_stays_instant()
     {
        let mut peer_rng = ChaCha20Rng::from_seed([0x52; 32]);
        let peer_kp = MaskKeypair::generate(&mut peer_rng);
        let peer_id = PeerId(*peer_kp.public_key().as_bytes());
        let (hub, self_id) = make_test_hub(0x51, &[peer_id]);
        let slot = hub
            .lock()
            .unwrap()
            .register_radio_transport(RadioLink::Starting);

        // Commit 35 local guest check-ins into `hub` (draining eager queue so they represent historical state).
        {
            let mut g = hub.lock().unwrap();
            for i in 0u16..35u16 {
                let _ = g
                    .runtime
                    .publish_local_atoms(
                        TEST_EPOCH,
                        &[OpsAtom::GuestCheckIn {
                            slot: i,
                            status: WelfareStatus::Safe,
                            handle: format!("Guest-{i:02}"),
                            note: "Pine Ridge".into(),
                        }],
                        |_| Ok(()),
                    )
                    .unwrap();
            }
            let _ = g.drain_eager_rf_frames_for(slot, RADIO_SYNC_MTU);
        }

        // Empty peer sends a `SyncDigestV1` -> queues 35 repair txs into `trickle_repairs`.
        let empty_peer_cfg = OpsConfig::production(
            peer_id,
            [0x55u8; 16],
            BTreeSet::from([self_id, peer_id]),
            BTreeSet::from([self_id, peer_id]),
            BTreeSet::from([self_id, peer_id]),
        );
        let empty_peer_state = OpsState::new(empty_peer_cfg, TEST_EPOCH);
        let empty_digest = compute_sync_digest(&empty_peer_state, 7);
        let wrapped_digest = hub
            .lock()
            .unwrap()
            .wrap_wire_frame(empty_digest.encode().to_vec());

        let t0 = Instant::now();
        let mut mt = MeshtasticTransport::connect_and_init(
            MockSerial::default(),
            DEFAULT_MESHTASTIC_CHANNEL_IDX,
            MeshCoreBridgeMode::Bridge,
            false,
        )
        .unwrap();
        let _ = mt.serial_mut().take_tx();

        let mut session = RadioBridgeSession::new(
            RadioBridgeParams::meshtastic_default(
                slot,
                self_id,
                MeshCoreBridgeMode::Bridge,
                "Lantern".into(),
                0,
                120,
            ),
            1,
            t0,
        );

        // Complete initial 250ms bootstrap digest poll at t0 + 300ms so subsequent TX frames
        // during the next 90+ seconds are strictly repair or eager packets.
        session.poll_once(&mut mt, &hub, |_| {}, t0 + Duration::from_millis(300));
        let _ = mt.serial_mut().take_tx();

        // Feed the peer's empty SyncDigestV1 via inbound radio packet at t0 + 310ms.
        let digest_pkt = MeshPacket::private_app_broadcast(
            u32::from(DEFAULT_MESHTASTIC_CHANNEL_IDX),
            99,
            3,
            wrapped_digest,
        );
        let fr = lantern_meshtastic::FromRadio {
            id: 1,
            payload: FromRadioPayload::Packet({
                let mut p = digest_pkt;
                p.from = 0x2222_3333;
                p
            }),
        };
        mt.serial_mut().push_rx(&fr.to_serial_frame().unwrap());
        session.poll_once(&mut mt, &hub, |_| {}, t0 + Duration::from_millis(310));
        let _ = mt.serial_mut().take_tx();

        // 1. During the RF Trickle listen window (< min_listen_ms ~ 4s), 25ms polls MUST NOT dump repairs!
        let mut now = t0 + Duration::from_millis(600);
        for _ in 0..40 {
            now += Duration::from_millis(25);
            session.poll_once(&mut mt, &hub, |_| {}, now);
        }
        let early_pkts = parse_mt_host_frames(&mt.serial_mut().take_tx());
        assert!(
            early_pkts.is_empty(),
            "repairs must wait for ToA-scaled RF Trickle listen window (~4..9.5s), got {} frames at 1.6s",
            early_pkts.len()
        );

        // 2. Advance past max listen window (t0 + 11s), then hammer 40 polls at 25ms (1 full second)!
        //    Token bucket max burst = 2 full frames -> NEVER dumps 35 frames into txQueue!
        now = t0 + Duration::from_millis(11_000);
        for _ in 0..40 {
            now += Duration::from_millis(25);
            session.poll_once(&mut mt, &hub, |_| {}, now);
        }
        let burst_pkts = parse_mt_host_frames(&mt.serial_mut().take_tx());
        assert!(
            (1..=2).contains(&burst_pkts.len()),
            "expected max burst of 1..=2 repair frames across 40x25ms polls, got {}",
            burst_pkts.len()
        );

        // 3. Even while repair tokens are exhausted (0 affordable repair frames), an eager local
        //    write transmits IMMEDIATELY on the very next 25ms poll!
        {
            let mut g = hub.lock().unwrap();
            let (urgent_tx, _) = g
                .runtime
                .publish_local_atoms(
                    TEST_EPOCH,
                    &[OpsAtom::GuestCheckIn {
                        slot: 99,
                        status: WelfareStatus::Help,
                        handle: "Urgent Eager".into(),
                        note: "Need medic".into(),
                    }],
                    |_| Ok(()),
                )
                .unwrap();
            g.enqueue_eager_tx(urgent_tx);
        }
        now += Duration::from_millis(25);
        session.poll_once(&mut mt, &hub, |_| {}, now);
        let eager_pkts = parse_mt_host_frames(&mt.serial_mut().take_tx());
        assert_eq!(
            eager_pkts.len(),
            1,
            "eager local HELP commit must bypass background repair token starvation immediately"
        );

        // 4. Over the next 45 seconds of 250ms polls (at 15% duty cycle = 6,750 ms airtime ~ 4 LongFast frames),
        //    repairs drain steadily at <= 15% duty cycle without overflowing!
        let mut paced_count = 0usize;
        for _ in 0..180 {
            now += Duration::from_millis(250);
            session.poll_once(&mut mt, &hub, |_| {}, now);
            paced_count += parse_mt_host_frames(&mt.serial_mut().take_tx()).len();
        }
        assert!(
            (3..=5).contains(&paced_count),
            "expected ~4 paced repair frames over 45s at 15% LongFast duty cycle, got {paced_count}"
        );
    }

    #[test]
    fn f08_rfc6206_trickle_interval_doubles_to_imax_when_quiet_and_resets_immediately_on_local_op_or_mismatch()
     {
        let mut peer_rng = ChaCha20Rng::from_seed([0x62; 32]);
        let peer_kp = MaskKeypair::generate(&mut peer_rng);
        let peer_id = PeerId(*peer_kp.public_key().as_bytes());
        let (hub, self_id) = make_test_hub(0x61, &[peer_id]);
        let slot = hub
            .lock()
            .unwrap()
            .register_radio_transport(RadioLink::Starting);

        let t0 = Instant::now();
        let mut mc = MeshCoreTransport::connect_and_init(
            MockSerial::default(),
            1,
            0,
            MeshCoreBridgeMode::SyncOnly,
        )
        .unwrap();
        let _ = mc.serial_mut().take_tx();

        // sync_secs = 60 -> I_min = 60, I_max = (60 * 8).clamp(300, 600) = 480.
        let mut session = RadioBridgeSession::new(
            RadioBridgeParams::meshcore_default(
                slot,
                self_id,
                MeshCoreBridgeMode::SyncOnly,
                "Lantern".into(),
                0,
                60,
            ),
            1,
            t0,
        );
        assert_eq!(session.trickle_bounds_secs(), (60, 480));
        assert_eq!(session.trickle_interval_secs(), 60);

        // Bootstrap probe at t0 + 300ms keeps cur_interval at I_min = 60s for the first real round.
        let mut now = t0 + Duration::from_millis(300);
        session.poll_once(&mut mc, &hub, |_| {}, now);
        assert_eq!(session.trickle_interval_secs(), 60);

        // Quiet round 1 (> 1.25 * 60 = 76s) -> doubles 60 -> 120!
        now += Duration::from_secs(80);
        session.poll_once(&mut mc, &hub, |_| {}, now);
        assert_eq!(session.trickle_interval_secs(), 120);

        // Quiet round 2 (> 1.25 * 120 = 151s) -> doubles 120 -> 240!
        now += Duration::from_secs(155);
        session.poll_once(&mut mc, &hub, |_| {}, now);
        assert_eq!(session.trickle_interval_secs(), 240);

        // Quiet round 3 (> 1.25 * 240 = 301s) -> doubles 240 -> 480 (I_max)!
        now += Duration::from_secs(305);
        session.poll_once(&mut mc, &hub, |_| {}, now);
        assert_eq!(session.trickle_interval_secs(), 480);

        // Quiet round 4 (> 1.25 * 480 = 601s) -> clamps at I_max = 480!
        now += Duration::from_secs(605);
        session.poll_once(&mut mc, &hub, |_| {}, now);
        assert_eq!(session.trickle_interval_secs(), 480);

        // New local op while idling at I_max -> resets IMMEDIATELY to I_min = 60!
        {
            let mut g = hub.lock().unwrap();
            let (tx, _) = g
                .runtime
                .publish_local_atoms(
                    TEST_EPOCH,
                    &[OpsAtom::GuestCheckIn {
                        slot: 0,
                        status: WelfareStatus::Safe,
                        handle: "Ada".into(),
                        note: String::new(),
                    }],
                    |_| Ok(()),
                )
                .unwrap();
            g.enqueue_eager_tx(tx);
        }
        now += Duration::from_secs(1);
        session.poll_once(&mut mc, &hub, |_| {}, now);
        assert_eq!(
            session.trickle_interval_secs(),
            60,
            "new local commit must immediately reset Trickle interval to I_min"
        );

        // Let it double back up on two quiet rounds (first round clears local activity, then doubles -> 120 -> 240).
        now += Duration::from_secs(80);
        session.poll_once(&mut mc, &hub, |_| {}, now);
        now += Duration::from_secs(155);
        session.poll_once(&mut mc, &hub, |_| {}, now);
        assert!(session.trickle_interval_secs() >= 120);

        // Inbound peer SyncDigestV1 with mismatching buckets -> resets IMMEDIATELY to I_min = 60!
        let peer_cfg = OpsConfig::production(
            peer_id,
            [0x55u8; 16],
            BTreeSet::from([self_id, peer_id]),
            BTreeSet::from([self_id, peer_id]),
            BTreeSet::from([self_id, peer_id]),
        );
        let peer_empty = OpsState::new(peer_cfg, TEST_EPOCH);
        let mismatch_digest = compute_sync_digest(&peer_empty, 42);
        let wrapped = hub
            .lock()
            .unwrap()
            .wrap_wire_frame(mismatch_digest.encode().to_vec());
        let mut raw_push = vec![PUSH_CODE_RAW_DATA, 20, (-80i8) as u8, 0xFF];
        raw_push.extend_from_slice(&wrapped);
        mc.serial_mut()
            .push_rx(&encode_serial_frame(FRAME_RADIO_TO_HOST, &raw_push).unwrap());

        now += Duration::from_secs(1);
        session.poll_once(&mut mc, &hub, |_| {}, now);
        assert_eq!(
            session.trickle_interval_secs(),
            60,
            "inbound digest mismatch must immediately reset Trickle interval to I_min"
        );
    }

    #[test]
    fn f08_meshtastic_hop_limit_validates_bounds_and_encodes_on_raw_sync() {
        let mut mt = MeshtasticTransport::connect_and_init(
            MockSerial::default(),
            DEFAULT_MESHTASTIC_CHANNEL_IDX,
            MeshCoreBridgeMode::Bridge,
            false,
        )
        .unwrap();
        assert_eq!(mt.hop_limit(), 3);
        assert!(mt.set_hop_limit(0).is_err(), "hop_limit=0 must be rejected");
        assert!(mt.set_hop_limit(8).is_err(), "hop_limit=8 must be rejected");

        mt.set_hop_limit(6).unwrap();
        assert_eq!(mt.hop_limit(), 6);
        let _ = mt.serial_mut().take_tx();

        mt.send_raw_sync(&[0x20, 0xAA, 0xBB]).unwrap();
        let frames = parse_mt_host_frames(&mt.serial_mut().take_tx());
        assert_eq!(frames.len(), 1);
        match &frames[0] {
            ToRadio::Packet(pkt) => {
                assert_eq!(pkt.hop_limit, 6);
                assert_eq!(
                    pkt.try_extract_private_app(),
                    Some([0x20u8, 0xAA, 0xBB].as_slice())
                );
            }
            other => panic!("expected ToRadio::Packet, got {other:?}"),
        }
    }

    #[test]
    fn f02_two_hubs_converge_across_repeater_dropping_all_zero_hop_raw_frames() {
        let mut rng_a = ChaCha20Rng::from_seed([0x71; 32]);
        let mut rng_b = ChaCha20Rng::from_seed([0x72; 32]);
        let kp_a = MaskKeypair::generate(&mut rng_a);
        let kp_b = MaskKeypair::generate(&mut rng_b);
        let id_a = PeerId(*kp_a.public_key().as_bytes());
        let id_b = PeerId(*kp_b.public_key().as_bytes());
        let principals = BTreeSet::from([id_a, id_b]);
        let channel_id = [0x77u8; 16];
        let ferry_secret = [0x88u8; 32];

        let build = |kp: MaskKeypair, self_id: PeerId, hall: &str, seed: u8| {
            let mut r = ChaCha20Rng::from_seed([seed; 32]);
            let cfg = OpsConfig::production(
                self_id,
                channel_id,
                principals.clone(),
                principals.clone(),
                principals.clone(),
            );
            let st = OpsState::new(cfg, TEST_EPOCH);
            let rt = OpsRuntime::from_parts(hex::encode(channel_id), "pine-ridge".into(), kp, st);
            let mut pet = BTreeMap::new();
            pet.insert(self_id, hall.to_string());
            let mut hub = HubServerState::new(
                rt,
                pet,
                HubConfig::new("127.0.0.1:0".into(), None, &mut r),
                TEST_EPOCH,
                None,
            );
            hub.set_ferry_secret(ferry_secret);
            Arc::new(Mutex::new(hub))
        };

        let hub_a = build(kp_a, id_a, "Pine Ridge", 0x73);
        let hub_b = build(kp_b, id_b, "Oak School", 0x74);
        let slot_a = hub_a
            .lock()
            .unwrap()
            .register_radio_transport(RadioLink::Starting);
        let slot_b = hub_b
            .lock()
            .unwrap()
            .register_radio_transport(RadioLink::Starting);

        let mut tr_a = MeshCoreTransport::connect_and_init(
            MockSerial::default(),
            1,
            0,
            MeshCoreBridgeMode::SyncOnly,
        )
        .unwrap();
        let mut tr_b = MeshCoreTransport::connect_and_init(
            MockSerial::default(),
            1,
            0,
            MeshCoreBridgeMode::SyncOnly,
        )
        .unwrap();
        let _ = tr_a.serial_mut().take_tx();
        let _ = tr_b.serial_mut().take_tx();

        // Companion radios deliver flood advert contacts showing repeater [0xBE] between A and B.
        tr_a.serial_mut().push_rx(&build_v3_contact_rx_frame(
            PUSH_CODE_NEW_ADVERT,
            [0xB0u8; 32],
            1,
            &[0xBE],
            "Oak-Radio",
        ));
        tr_b.serial_mut().push_rx(&build_v3_contact_rx_frame(
            RESP_CODE_CONTACT,
            [0xA0u8; 32],
            1,
            &[0xBE],
            "Pine-Radio",
        ));

        // Publish a HELP check-in on Hub A before syncing!
        {
            let mut ga = hub_a.lock().unwrap();
            let (tx, _) = ga
                .runtime
                .publish_local_atoms(
                    TEST_EPOCH,
                    &[OpsAtom::GuestCheckIn {
                        slot: 0,
                        status: WelfareStatus::Help,
                        handle: "Maya Lin".into(),
                        note: "Repeater valley".into(),
                    }],
                    |_| Ok(()),
                )
                .unwrap();
            ga.enqueue_eager_tx(tx);
        }

        let mut now = Instant::now();
        let mut sess_a = RadioBridgeSession::new(
            RadioBridgeParams::meshcore_default(
                slot_a,
                id_a,
                MeshCoreBridgeMode::SyncOnly,
                "Lantern".into(),
                0,
                20,
            ),
            1,
            now,
        );
        let mut sess_b = RadioBridgeSession::new(
            RadioBridgeParams::meshcore_default(
                slot_b,
                id_b,
                MeshCoreBridgeMode::SyncOnly,
                "Lantern".into(),
                0,
                20,
            ),
            101,
            now,
        );

        // Simulated stock MeshCore Repeater `[0xBE]`: drops 100% of `path_len == 0` raw frames and
        // ONLY forwards directed `CMD_SEND_RAW_DATA` frames carrying `path == [0xBE]`!
        let forward_via_repeater_be =
            |tx_bytes: Vec<u8>, dst: &mut MeshCoreTransport<MockSerial>| {
                for cmd in parse_mc_host_frames(&tx_bytes) {
                    if cmd.first() == Some(&CMD_SEND_RAW_DATA) && cmd.len() >= 2 {
                        let plen = cmd[1] as usize;
                        if plen == 1 && cmd.get(2) == Some(&0xBE) {
                            let raw_payload = &cmd[3..];
                            let mut push = vec![PUSH_CODE_RAW_DATA, 16, (-85i8) as u8, 0xFF];
                            push.extend_from_slice(raw_payload);
                            dst.serial_mut()
                                .push_rx(&encode_serial_frame(FRAME_RADIO_TO_HOST, &push).unwrap());
                        }
                    }
                }
            };

        for _ in 0..8 {
            now += Duration::from_secs(3);
            sess_a.poll_once(&mut tr_a, &hub_a, |_| {}, now);
            sess_b.poll_once(&mut tr_b, &hub_b, |_| {}, now);
            let tx_a = tr_a.serial_mut().take_tx();
            let tx_b = tr_b.serial_mut().take_tx();
            forward_via_repeater_be(tx_a, &mut tr_b);
            forward_via_repeater_be(tx_b, &mut tr_a);
        }

        let view_b = hub_b.lock().unwrap().runtime.project_view();
        assert_eq!(view_b.roll_call_sorted.len(), 1);
        assert_eq!(view_b.roll_call_sorted[0].handle, "Maya Lin");
        assert_eq!(view_b.roll_call_sorted[0].status, WelfareStatus::Help);
    }
}
