//! Transport-agnostic shell radio port (`RadioTransport`, `D10` / `D12`).
//!
//! Decouples the Lantern Hub's CRDT sync & stock-radio bridge from any specific LoRa companion
//! firmware so a single Hub can attach **0, 1, or N** simultaneous radios (e.g., MeshCore +
//! stock Meshtastic USB dongles) and automatically bridge Roll Call check-ins, Mutual-Aid posts,
//! Official Notices, and 1-tap `HubBeaconV1` discovery across all attached transports + UDP.

use std::collections::BTreeMap;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use lantern_meshcore::meshcore::{
    LANTERN_HASHTAG_CHANNEL, LANTERN_HASHTAG_SECRET, MAX_RAW_PAYLOAD_LEN, MeshCoreCommand,
    MeshCoreEvent, MeshCoreStreamDecoder,
};
use lantern_meshtastic::{
    BROADCAST_NODE_NUM, FromRadioPayload, LANTERN_MESHTASTIC_CHANNEL_IDX, MeshPacket,
    MeshtasticChannel, MeshtasticStreamDecoder, MeshtasticUser,
    SerialPort as MeshtasticSerialPort, ToRadio,
};
use lantern_ops::PeerId;
use thiserror::Error;

use crate::ops_hub::{
    HUB_BEACON_INTERVAL_SECS, HubServerState, MESHCORE_UART_PACE, MeshCoreBridgeMode, MeshSerialIo,
    RadioLink, SerialPollOutcome, format_civic_beacon, parse_stock_radio_ops_proxy,
    trickle_jittered_interval,
};

/// Single-frame raw binary sync payload budget enforced across ALL LoRa transports (`<= 172B`).
pub const RADIO_SYNC_MTU: usize = MAX_RAW_PAYLOAD_LEN;

/// Default Meshtastic inter-frame UART TX pacing (`100ms`) respecting firmware airtime throttling.
pub const MESHTASTIC_UART_PACE: Duration = Duration::from_millis(100);

/// Default Meshtastic anti-entropy `SyncDigestV1` cadence (`90s`, jittered `±25%`).
pub const MESHTASTIC_DEFAULT_SYNC_SECS: u64 = 90;

/// Maximum per-poll Trickle repairs flushed per radio step.
const MAX_RADIO_REPAIR_TXS_PER_STEP: usize = 4;

/// Maximum cached Meshtastic NodeDB `(NodeNum -> handle)` entries per transport.
const MAX_MESHTASTIC_NODE_CACHE: usize = 256;

/// Maximum cached MeshCore contact `(pubkey_prefix6 -> handle)` entries per transport.
const MAX_MESHCORE_CONTACT_CACHE: usize = 256;
/// Cooldown in `poll_inbound` ticks between MeshCore `CMD_GET_CONTACTS` refreshes.
const MESHCORE_CONTACT_SYNC_COOLDOWN_TICKS: u64 = 600;

/// Cooldown in `poll_inbound` ticks between active `PORTNUM_NODEINFO_APP` requests for the same
/// unknown `NodeNum` (at ~25ms idle sleep + 100ms serial timeout, ~2,400 ticks ≈ 5 minutes).
const NODEINFO_REQ_COOLDOWN_TICKS: u64 = 2_400;
const MAX_NODEINFO_REQ_TRACKED: usize = 64;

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
    poll_ticks: u64,
    last_contact_sync_tick: Option<u64>,
}

impl<P: MeshSerialIo> MeshCoreTransport<P> {
    /// Initialize a MeshCore Companion serial session (`AppStart` + `#lantern` auto-provisioning
    /// + `GetContacts` + startup flood advert so nearby phones can privately DM this Hub).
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
        if mode != MeshCoreBridgeMode::SyncOnly {
            if let Ok(contacts_frame) = MeshCoreCommand::GetContacts.to_serial_frame() {
                serial.write_all(&contacts_frame)?;
            }
            if let Ok(advert_frame) =
                (MeshCoreCommand::SendSelfAdvert { flood: true }).to_serial_frame()
            {
                serial.write_all(&advert_frame)?;
            }
            if let Ok(sync_frame) = MeshCoreCommand::SyncNextMessage.to_serial_frame() {
                serial.write_all(&sync_frame)?;
            }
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
            poll_ticks: 0,
            last_contact_sync_tick: None,
        })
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

    fn maybe_refresh_contacts(&mut self) {
        if self.mode == MeshCoreBridgeMode::SyncOnly {
            return;
        }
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
                        MeshCoreEvent::Contact {
                            public_key, name, ..
                        } => {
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
        let frame = (MeshCoreCommand::SendRawData {
            path: Vec::new(),
            payload: payload.to_vec(),
        })
        .to_serial_frame()
        .map_err(|e| RadioError::Protocol(e.to_string()))?;
        self.serial.write_all(&frame).map_err(|_| {
            self.status = RadioLinkStatus::Down;
            RadioError::Disconnected
        })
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
        })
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
            3,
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
    pub sync_secs: u64,
    pub tx_pace: Duration,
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
            sync_secs: sync_secs.max(15),
            tx_pace: MESHTASTIC_UART_PACE,
        }
    }
}

/// Transport-agnostic bridge session driving any [`RadioTransport`] against shared
/// [`HubServerState`], supporting `0..N` simultaneous radios with cross-radio fanout.
pub struct RadioBridgeSession {
    transport_id: usize,
    self_id: PeerId,
    mode: MeshCoreBridgeMode,
    ssid: String,
    beacon_secs: u64,
    sync_secs: u64,
    tx_pace: Duration,
    salt: u32,
    next_sync_due: Instant,
    next_hub_beacon_due: Instant,
    last_beacon: Instant,
}

impl RadioBridgeSession {
    pub fn new(params: RadioBridgeParams, initial_salt: u32, now: Instant) -> Self {
        Self {
            transport_id: params.transport_id,
            self_id: params.self_id,
            mode: params.mode,
            ssid: params.ssid,
            beacon_secs: params.beacon_secs,
            sync_secs: params.sync_secs.max(15),
            tx_pace: params.tx_pace,
            salt: initial_salt,
            next_sync_due: now + Duration::from_millis(250),
            next_hub_beacon_due: now
                + trickle_jittered_interval(HUB_BEACON_INTERVAL_SECS, params.self_id, initial_salt),
            last_beacon: now,
        }
    }

    pub fn current_salt(&self) -> u32 {
        self.salt
    }

    pub fn transport_id(&self) -> usize {
        self.transport_id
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
                let status = RadioLink::from(transport.transport_status());
                if let Ok(mut guard) = st.lock() {
                    guard.set_transport_link(self.transport_id, status);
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

        let mut pending_dm_acks: Vec<(String, String)> = Vec::new();
        let outcome = if inbound.is_empty() {
            SerialPollOutcome::IdleHealthy
        } else {
            let mut guard = match st.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            for ev in inbound {
                if let Ok((_, Some(ack))) =
                    guard.ingest_radio_inbound_with_ack(self.transport_id, ev, true, now)
                {
                    pending_dm_acks.push(ack);
                }
            }
            SerialPollOutcome::ReadActive
        };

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

        // Drain control frames, eager ops, and due Trickle repairs for THIS transport slot.
        let rf_frames = {
            let mut guard = match st.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            let mut frames = guard.drain_rf_control_frames_for(self.transport_id);
            frames.extend(guard.drain_eager_rf_frames_for(self.transport_id, RADIO_SYNC_MTU));
            frames.extend(guard.flush_due_rf_repairs_for(
                self.transport_id,
                now,
                RADIO_SYNC_MTU,
                MAX_RADIO_REPAIR_TXS_PER_STEP,
            ));
            frames
        };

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
        }

        if now >= self.next_sync_due {
            self.salt = self.salt.wrapping_add(1);
            self.next_sync_due =
                now + trickle_jittered_interval(self.sync_secs, self.self_id, self.salt);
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

        if self.mode == MeshCoreBridgeMode::Bridge
            && self.beacon_secs > 0
            && now.saturating_duration_since(self.last_beacon)
                >= Duration::from_secs(self.beacon_secs)
        {
            self.last_beacon = now;
            let msg = {
                let guard = match st.lock() {
                    Ok(g) => g,
                    Err(p) => p.into_inner(),
                };
                format_civic_beacon(&guard, &self.ssid)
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
