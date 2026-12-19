//! Pure-Rust **Meshtastic USB-C Serial (`0x94 0xC3`) & Protobuf Wire Codec** (`mesh.proto`,
//! `channel.proto`, `admin.proto`, `portnums.proto`).
//!
//! Zero `prost`/protoc dependency: implements exact varint, `fixed32`, and length-delimited
//! wire encoding/decoding for `ToRadio`, `FromRadio`, `MeshPacket`, `Data`, `Channel`,
//! `ChannelSettings`, `NodeInfo`, `User`, and `AdminMessage.set_channel`.

use thiserror::Error;

/// Meshtastic serial framing magic bytes (`[0x94, 0xC3, len_hi, len_lo]`).
pub const SERIAL_MAGIC_0: u8 = 0x94;
pub const SERIAL_MAGIC_1: u8 = 0xC3;
pub const MAX_PROTOBUF_LEN: usize = 512;

/// Meshtastic broadcast destination address (`^all`).
pub const BROADCAST_NODE_NUM: u32 = 0xFFFF_FFFF;

/// Standard Meshtastic `PortNum` values (`portnums.proto`).
pub const PORTNUM_TEXT_MESSAGE_APP: u32 = 1;
pub const PORTNUM_NODEINFO_APP: u32 = 4;
pub const PORTNUM_ADMIN_APP: u32 = 6;
pub const PORTNUM_PRIVATE_APP: u32 = 256;

/// Default Meshtastic secondary channel slot & settings for Lantern ops + raw sync (`D12`).
///
/// Using secondary channel `1` keeps primary `ch0` (`LongFast`) completely clean of raw binary
/// sync frames while stock Meshtastic repeaters transparently rebroadcast `ch1` packets.
pub const LANTERN_MESHTASTIC_CHANNEL_IDX: u8 = 1;
pub const LANTERN_MESHTASTIC_CHANNEL_NAME: &str = "lantern";
/// First 16 bytes of `SHA-256("#lantern")` (AES-128 PSK for the secondary `"lantern"` channel).
pub const LANTERN_MESHTASTIC_PSK: [u8; 16] = [
    0x65, 0x03, 0x91, 0x3e, 0x74, 0x67, 0xe1, 0x95, 0xe3, 0xe0, 0x44, 0xb7, 0xa8, 0xd2, 0xf7, 0xf5,
];

/// Errors emitted by the Meshtastic serial framing and minimal protobuf codec.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum MeshtasticError {
    #[error("payload length {len} exceeds maximum {max} bytes")]
    PayloadTooLarge { len: usize, max: usize },
    #[error("radio name must be 1..={max} bytes, got {len}")]
    BadOwnerName { len: usize, max: usize },
    #[error("malformed Meshtastic frame: {0}")]
    MalformedFrame(&'static str),
}

/// Decoded application payload inside a `MeshPacket` (`mesh.proto: message Data`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MeshtasticData {
    pub portnum: u32,
    pub payload: Vec<u8>,
    pub want_response: bool,
    pub dest: u32,
    pub source: u32,
    pub request_id: u32,
}

/// Core Meshtastic LoRa packet (`mesh.proto: message MeshPacket`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MeshPacket {
    pub from: u32,
    pub to: u32,
    pub channel: u32,
    pub decoded: Option<MeshtasticData>,
    pub encrypted: Option<Vec<u8>>,
    pub id: u32,
    pub rx_time: u32,
    pub hop_limit: u32,
    pub want_ack: bool,
}

impl MeshPacket {
    /// Wrap a raw binary payload (e.g. `<= 172B` Lantern sync frame or `128B`/`224B` overlay frame)
    /// in a `PRIVATE_APP` (`256`) channel broadcast (`^all`) on `channel`.
    pub fn private_app_broadcast(
        channel: u32,
        packet_id: u32,
        hop_limit: u32,
        payload: Vec<u8>,
    ) -> Self {
        Self {
            from: 0, // filled automatically by companion radio firmware
            to: BROADCAST_NODE_NUM,
            channel,
            decoded: Some(MeshtasticData {
                portnum: PORTNUM_PRIVATE_APP,
                payload,
                want_response: false,
                dest: 0,
                source: 0,
                request_id: 0,
            }),
            encrypted: None,
            id: packet_id,
            rx_time: 0,
            hop_limit,
            want_ack: false,
        }
    }

    /// Construct a native Meshtastic UTF-8 text message (`TEXT_MESSAGE_APP = 1`).
    pub fn native_text(to: u32, channel: u32, packet_id: u32, hop_limit: u32, text: &str) -> Self {
        Self {
            from: 0,
            to,
            channel,
            decoded: Some(MeshtasticData {
                portnum: PORTNUM_TEXT_MESSAGE_APP,
                payload: text.as_bytes().to_vec(),
                want_response: false,
                dest: 0,
                source: 0,
                request_id: 0,
            }),
            encrypted: None,
            id: packet_id,
            rx_time: 0,
            hop_limit,
            want_ack: to != BROADCAST_NODE_NUM,
        }
    }

    /// Construct a `PORTNUM_NODEINFO_APP = 4` unicast request (`want_response = true`) to prompt
    /// an unknown Meshtastic sender `to` to reply with its `User { long_name, short_name }`.
    pub fn nodeinfo_request(
        to: u32,
        channel: u32,
        packet_id: u32,
        hop_limit: u32,
        self_user: &MeshtasticUser,
    ) -> Self {
        Self {
            from: 0,
            to,
            channel,
            decoded: Some(MeshtasticData {
                portnum: PORTNUM_NODEINFO_APP,
                payload: encode_user(self_user),
                want_response: true,
                dest: 0,
                source: 0,
                request_id: 0,
            }),
            encrypted: None,
            id: packet_id,
            rx_time: 0,
            hop_limit,
            want_ack: false,
        }
    }

    /// Construct a local USB-serial `PORTNUM_ADMIN_APP = 6` `AdminMessage.set_channel` packet
    /// addressed to the attached radio's own `my_node_num` (`D12`).
    pub fn admin_set_channel(
        my_node_num: u32,
        packet_id: u32,
        channel: &MeshtasticChannel,
    ) -> Self {
        Self::admin_to_self(
            my_node_num,
            packet_id,
            &AdminMessage::SetChannel(channel.clone()),
        )
    }

    /// Construct a local USB-serial `AdminMessage.set_owner` packet renaming the attached radio
    /// (the name other Meshtastic users see in their node list).
    ///
    /// Only `long_name` and `short_name` are sent. Both must be non-empty and within the
    /// firmware's limits ([`MAX_OWNER_LONG_NAME_BYTES`], [`MAX_OWNER_SHORT_NAME_BYTES`]).
    pub fn admin_set_owner(
        my_node_num: u32,
        packet_id: u32,
        long_name: &str,
        short_name: &str,
    ) -> Result<Self, MeshtasticError> {
        for (name, max) in [
            (long_name, MAX_OWNER_LONG_NAME_BYTES),
            (short_name, MAX_OWNER_SHORT_NAME_BYTES),
        ] {
            if name.is_empty() || name.len() > max {
                return Err(MeshtasticError::BadOwnerName {
                    len: name.len(),
                    max,
                });
            }
        }
        let owner = MeshtasticUser {
            id: String::new(),
            long_name: long_name.to_string(),
            short_name: short_name.to_string(),
        };
        Ok(Self::admin_to_self(
            my_node_num,
            packet_id,
            &AdminMessage::SetOwner(owner),
        ))
    }

    fn admin_to_self(my_node_num: u32, packet_id: u32, admin: &AdminMessage) -> Self {
        let admin_pb = admin.to_protobuf_bytes();
        Self {
            from: my_node_num,
            to: my_node_num,
            channel: 0,
            decoded: Some(MeshtasticData {
                portnum: PORTNUM_ADMIN_APP,
                payload: admin_pb,
                want_response: true,
                dest: 0,
                source: 0,
                request_id: 0,
            }),
            encrypted: None,
            id: packet_id,
            rx_time: 0,
            hop_limit: 0,
            want_ack: true,
        }
    }

    /// Extract raw bytes if `decoded.portnum == PORTNUM_PRIVATE_APP (256)`.
    pub fn try_extract_private_app(&self) -> Option<&[u8]> {
        let data = self.decoded.as_ref()?;
        if data.portnum == PORTNUM_PRIVATE_APP {
            Some(data.payload.as_slice())
        } else {
            None
        }
    }

    /// Extract UTF-8 text if `decoded.portnum == PORTNUM_TEXT_MESSAGE_APP (1)`.
    pub fn try_extract_text(&self) -> Option<&str> {
        let data = self.decoded.as_ref()?;
        if data.portnum == PORTNUM_TEXT_MESSAGE_APP {
            std::str::from_utf8(&data.payload).ok()
        } else {
            None
        }
    }

    /// Extract a decoded `User` profile if `decoded.portnum == PORTNUM_NODEINFO_APP (4)`.
    pub fn try_extract_user(&self) -> Option<MeshtasticUser> {
        let data = self.decoded.as_ref()?;
        if data.portnum == PORTNUM_NODEINFO_APP {
            decode_user(&data.payload).ok()
        } else {
            None
        }
    }
}

/// Meshtastic `Channel.Role` enum (`channel.proto`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChannelRole {
    Disabled = 0,
    Primary = 1,
    Secondary = 2,
}

impl ChannelRole {
    pub fn from_u32(v: u32) -> Self {
        match v {
            1 => Self::Primary,
            2 => Self::Secondary,
            _ => Self::Disabled,
        }
    }
}

/// Meshtastic `ChannelSettings` (`channel.proto`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelSettings {
    /// Field 2: AES PSK bytes (`16` bytes for AES-128, `32` bytes for AES-256, `1` byte for default).
    pub psk: Vec<u8>,
    /// Field 3: Channel name (`<= 11` bytes on stock Meshtastic firmware).
    pub name: String,
}

/// Meshtastic `Channel` configuration (`channel.proto`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MeshtasticChannel {
    /// Field 1: Channel slot index (`0..=7`).
    pub index: u32,
    /// Field 2: Channel name + PSK settings.
    pub settings: ChannelSettings,
    /// Field 3: Role (`Disabled`, `Primary`, `Secondary`).
    pub role: ChannelRole,
}

impl MeshtasticChannel {
    /// Standard Lantern secondary channel (`index`, `role = Secondary`, `name = "lantern"`,
    /// `psk = SHA256("#lantern")[0..16]`).
    pub fn lantern_secondary(index: u8) -> Self {
        Self {
            index: index as u32,
            settings: ChannelSettings {
                psk: LANTERN_MESHTASTIC_PSK.to_vec(),
                name: LANTERN_MESHTASTIC_CHANNEL_NAME.to_string(),
            },
            role: ChannelRole::Secondary,
        }
    }

    pub fn is_lantern_channel(&self) -> bool {
        self.role != ChannelRole::Disabled
            && self
                .settings
                .name
                .eq_ignore_ascii_case(LANTERN_MESHTASTIC_CHANNEL_NAME)
            && self.settings.psk.as_slice() == LANTERN_MESHTASTIC_PSK.as_slice()
    }
}

/// Meshtastic `User` identity (`mesh.proto: message User`, also payload of `PORTNUM_NODEINFO_APP`).
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct MeshtasticUser {
    /// Field 1: canonical node ID string (e.g. `"!a1b2c3d4"`).
    pub id: String,
    /// Field 2: human display name (e.g. `"Maria Chen"`).
    pub long_name: String,
    /// Field 3: 4-char short callsign (e.g. `"MCH"`).
    pub short_name: String,
}

impl MeshtasticUser {
    /// Choose the most readable non-empty handle for Roll Call display, falling back to `mt-XXXX`.
    pub fn best_handle(&self, node_num: u32) -> String {
        let long = self.long_name.trim();
        if !long.is_empty() {
            return long.to_string();
        }
        let short = self.short_name.trim();
        if !short.is_empty() {
            return short.to_string();
        }
        format!("mt-{:04x}", node_num & 0xFFFF)
    }
}

/// Meshtastic `NodeInfo` (`mesh.proto: message NodeInfo`, `FromRadio` field 4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeInfo {
    /// Field 1: 32-bit `NodeNum`.
    pub num: u32,
    /// Field 2: optional `User` record.
    pub user: Option<MeshtasticUser>,
}

/// Firmware limit for `User.long_name` (`max_size: 40` including the terminating NUL).
pub const MAX_OWNER_LONG_NAME_BYTES: usize = 39;
/// Firmware limit for `User.short_name` (`max_size: 5` including the terminating NUL).
pub const MAX_OWNER_SHORT_NAME_BYTES: usize = 4;

/// Subset of `admin.proto: message AdminMessage` used to set up the attached radio.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdminMessage {
    /// Field 32: `User set_owner = 32;` (rename the radio).
    SetOwner(MeshtasticUser),
    /// Field 33: `Channel set_channel = 33;`.
    SetChannel(MeshtasticChannel),
}

impl AdminMessage {
    pub fn to_protobuf_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Self::SetOwner(user) => {
                pb_write_bytes(&mut out, 32, &encode_user(user));
            }
            Self::SetChannel(ch) => {
                let inner = encode_channel(ch);
                pb_write_bytes(&mut out, 33, &inner);
            }
        }
        out
    }

    pub fn from_protobuf_bytes(bytes: &[u8]) -> Result<Self, MeshtasticError> {
        let mut pos = 0usize;
        while pos < bytes.len() {
            let tag = pb_read_varint(bytes, &mut pos)?;
            let field_num = (tag >> 3) as u32;
            let wire_type = (tag & 0x07) as u8;
            if field_num == 32 && wire_type == 2 {
                let sub = pb_read_bytes(bytes, &mut pos)?;
                return Ok(Self::SetOwner(decode_user(sub)?));
            }
            if field_num == 33 && wire_type == 2 {
                let sub = pb_read_bytes(bytes, &mut pos)?;
                return Ok(Self::SetChannel(decode_channel(sub)?));
            }
            let _ = pb_skip_and_capture(bytes, &mut pos, wire_type)?;
        }
        Err(MeshtasticError::MalformedFrame(
            "missing supported AdminMessage field",
        ))
    }
}

/// Host -> Radio wrapper (`mesh.proto: message ToRadio`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ToRadio {
    /// Field 1: transmit a `MeshPacket`.
    Packet(MeshPacket),
    /// Field 3: trigger initial config + NodeDB + Channel sync handshake.
    WantConfigId(u32),
}

impl ToRadio {
    pub fn to_protobuf_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Self::Packet(pkt) => {
                let inner = encode_mesh_packet(pkt);
                pb_write_bytes(&mut out, 1, &inner);
            }
            Self::WantConfigId(id) => {
                pb_write_varint(&mut out, 3, *id as u64);
            }
        }
        out
    }

    pub fn from_protobuf_bytes(bytes: &[u8]) -> Result<Self, MeshtasticError> {
        let mut pos = 0usize;
        while pos < bytes.len() {
            let tag = pb_read_varint(bytes, &mut pos)?;
            let field_num = (tag >> 3) as u32;
            let wire_type = (tag & 0x07) as u8;
            match (field_num, wire_type) {
                (1, 2) => {
                    let sub = pb_read_bytes(bytes, &mut pos)?;
                    return Ok(Self::Packet(decode_mesh_packet(sub)?));
                }
                (3, 0) => {
                    let id = pb_read_varint(bytes, &mut pos)? as u32;
                    return Ok(Self::WantConfigId(id));
                }
                (_, wt) => {
                    let _ = pb_skip_and_capture(bytes, &mut pos, wt)?;
                }
            }
        }
        Err(MeshtasticError::MalformedFrame("empty ToRadio frame"))
    }

    /// Wrap in the 4-byte Meshtastic serial header `[0x94, 0xC3, len_hi, len_lo, protobuf...]`.
    pub fn to_serial_frame(&self) -> Result<Vec<u8>, MeshtasticError> {
        encode_serial_frame(&self.to_protobuf_bytes())
    }
}

/// Radio -> Host wrapper (`mesh.proto: message FromRadio`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FromRadio {
    pub id: u32,
    pub payload: FromRadioPayload,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FromRadioPayload {
    /// Field 2: inbound `MeshPacket`.
    Packet(MeshPacket),
    /// Field 3: local `MyNodeInfo` (`my_node_num` parsed from sub-field 1).
    MyInfo { my_node_num: u32 },
    /// Field 4: `NodeInfo` from NodeDB sync (`num`, `user`).
    NodeInfo(NodeInfo),
    /// Field 7: configuration sync complete (`config_complete_id`).
    ConfigCompleteId(u32),
    /// Field 10: `Channel` configuration entry (`0..=7`).
    Channel(MeshtasticChannel),
    /// Any other `FromRadio` variant (LogRecord, Config, ModuleConfig, etc.).
    Other { field_num: u32, raw: Vec<u8> },
}

impl FromRadio {
    pub fn to_protobuf_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if self.id != 0 {
            pb_write_varint(&mut out, 1, self.id as u64);
        }
        match &self.payload {
            FromRadioPayload::Packet(pkt) => {
                pb_write_bytes(&mut out, 2, &encode_mesh_packet(pkt));
            }
            FromRadioPayload::MyInfo { my_node_num } => {
                let mut sub = Vec::new();
                if *my_node_num != 0 {
                    pb_write_varint(&mut sub, 1, *my_node_num as u64);
                }
                pb_write_bytes(&mut out, 3, &sub);
            }
            FromRadioPayload::NodeInfo(ni) => {
                pb_write_bytes(&mut out, 4, &encode_node_info(ni));
            }
            FromRadioPayload::ConfigCompleteId(cid) => {
                pb_write_varint(&mut out, 7, *cid as u64);
            }
            FromRadioPayload::Channel(ch) => {
                pb_write_bytes(&mut out, 10, &encode_channel(ch));
            }
            FromRadioPayload::Other { field_num, raw } => {
                if *field_num != 0 {
                    pb_write_bytes(&mut out, *field_num, raw);
                }
            }
        }
        out
    }

    pub fn to_serial_frame(&self) -> Result<Vec<u8>, MeshtasticError> {
        encode_serial_frame(&self.to_protobuf_bytes())
    }

    pub fn from_protobuf_bytes(bytes: &[u8]) -> Result<Self, MeshtasticError> {
        let mut pos = 0usize;
        let mut id = 0u32;
        let mut payload = None;

        while pos < bytes.len() {
            let tag = pb_read_varint(bytes, &mut pos)?;
            let field_num = (tag >> 3) as u32;
            let wire_type = (tag & 0x07) as u8;
            match (field_num, wire_type) {
                (1, 0) => id = pb_read_varint(bytes, &mut pos)? as u32,
                (2, 2) => {
                    let sub = pb_read_bytes(bytes, &mut pos)?;
                    payload = Some(FromRadioPayload::Packet(decode_mesh_packet(sub)?));
                }
                (3, 2) => {
                    let sub = pb_read_bytes(bytes, &mut pos)?;
                    let my_node_num = decode_my_node_num(sub)?;
                    payload = Some(FromRadioPayload::MyInfo { my_node_num });
                }
                (4, 2) => {
                    let sub = pb_read_bytes(bytes, &mut pos)?;
                    payload = Some(FromRadioPayload::NodeInfo(decode_node_info(sub)?));
                }
                (7, 0) => {
                    let cid = pb_read_varint(bytes, &mut pos)? as u32;
                    payload = Some(FromRadioPayload::ConfigCompleteId(cid));
                }
                (10, 2) => {
                    let sub = pb_read_bytes(bytes, &mut pos)?;
                    payload = Some(FromRadioPayload::Channel(decode_channel(sub)?));
                }
                (_, wt) => {
                    let raw = pb_skip_and_capture(bytes, &mut pos, wt)?;
                    if payload.is_none() {
                        payload = Some(FromRadioPayload::Other { field_num, raw });
                    }
                }
            }
        }

        Ok(Self {
            id,
            payload: payload.unwrap_or(FromRadioPayload::Other {
                field_num: 0,
                raw: Vec::new(),
            }),
        })
    }
}

/// Wrap raw Protobuf bytes with `[0x94, 0xC3, len_hi, len_lo]`.
pub fn encode_serial_frame(protobuf: &[u8]) -> Result<Vec<u8>, MeshtasticError> {
    if protobuf.len() > MAX_PROTOBUF_LEN {
        return Err(MeshtasticError::PayloadTooLarge {
            len: protobuf.len(),
            max: MAX_PROTOBUF_LEN,
        });
    }
    let len = protobuf.len() as u16;
    let mut out = Vec::with_capacity(4 + protobuf.len());
    out.push(SERIAL_MAGIC_0);
    out.push(SERIAL_MAGIC_1);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(protobuf);
    Ok(out)
}

/// Streaming Meshtastic serial frame decoder that automatically ignores ASCII boot/debug logs
/// preceding `0x94 0xC3` framing headers.
#[derive(Default)]
pub struct MeshtasticStreamDecoder {
    buf: Vec<u8>,
}

impl MeshtasticStreamDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push_bytes(&mut self, data: &[u8]) -> Vec<Result<FromRadio, MeshtasticError>> {
        self.buf.extend_from_slice(data);
        let mut out = Vec::new();

        loop {
            let Some(pos) = self
                .buf
                .windows(2)
                .position(|w| w[0] == SERIAL_MAGIC_0 && w[1] == SERIAL_MAGIC_1)
            else {
                if self.buf.last() == Some(&SERIAL_MAGIC_0) {
                    self.buf.drain(..self.buf.len() - 1);
                } else {
                    self.buf.clear();
                }
                break;
            };
            if pos > 0 {
                self.buf.drain(..pos);
            }
            if self.buf.len() < 4 {
                break;
            }
            let len = u16::from_be_bytes([self.buf[2], self.buf[3]]) as usize;
            if len == 0 || len > MAX_PROTOBUF_LEN {
                self.buf.drain(..2);
                continue;
            }
            if self.buf.len() < 4 + len {
                break;
            }
            let body = self.buf[4..4 + len].to_vec();
            self.buf.drain(..4 + len);
            out.push(FromRadio::from_protobuf_bytes(&body));
        }
        out
    }
}

// -----------------------------------------------------------------------------
// Minimal pure-Rust Protobuf wire codec (varint, fixed32, length-delimited)
// -----------------------------------------------------------------------------

pub fn encode_mesh_packet(pkt: &MeshPacket) -> Vec<u8> {
    let mut out = Vec::new();
    if pkt.from != 0 {
        pb_write_fixed32(&mut out, 1, pkt.from);
    }
    if pkt.to != 0 {
        pb_write_fixed32(&mut out, 2, pkt.to);
    }
    if pkt.channel != 0 {
        pb_write_varint(&mut out, 3, pkt.channel as u64);
    }
    if let Some(ref data) = pkt.decoded {
        let inner = encode_data(data);
        pb_write_bytes(&mut out, 4, &inner);
    }
    if let Some(ref enc) = pkt.encrypted {
        pb_write_bytes(&mut out, 5, enc);
    }
    if pkt.id != 0 {
        pb_write_fixed32(&mut out, 6, pkt.id);
    }
    if pkt.rx_time != 0 {
        pb_write_fixed32(&mut out, 7, pkt.rx_time);
    }
    if pkt.hop_limit != 0 {
        pb_write_varint(&mut out, 9, pkt.hop_limit as u64);
    }
    if pkt.want_ack {
        pb_write_varint(&mut out, 10, 1);
    }
    out
}

pub fn decode_mesh_packet(bytes: &[u8]) -> Result<MeshPacket, MeshtasticError> {
    let mut pos = 0usize;
    let mut pkt = MeshPacket {
        from: 0,
        to: 0,
        channel: 0,
        decoded: None,
        encrypted: None,
        id: 0,
        rx_time: 0,
        hop_limit: 0,
        want_ack: false,
    };

    while pos < bytes.len() {
        let tag = pb_read_varint(bytes, &mut pos)?;
        let field_num = (tag >> 3) as u32;
        let wire_type = (tag & 0x07) as u8;
        match (field_num, wire_type) {
            (1, 5) => pkt.from = pb_read_fixed32(bytes, &mut pos)?,
            (2, 5) => pkt.to = pb_read_fixed32(bytes, &mut pos)?,
            (3, 0) => pkt.channel = pb_read_varint(bytes, &mut pos)? as u32,
            (4, 2) => {
                let sub = pb_read_bytes(bytes, &mut pos)?;
                pkt.decoded = Some(decode_data(sub)?);
            }
            (5, 2) => pkt.encrypted = Some(pb_read_bytes(bytes, &mut pos)?.to_vec()),
            (6, 5) => pkt.id = pb_read_fixed32(bytes, &mut pos)?,
            (7, 5) => pkt.rx_time = pb_read_fixed32(bytes, &mut pos)?,
            (9, 0) => pkt.hop_limit = pb_read_varint(bytes, &mut pos)? as u32,
            (10, 0) => pkt.want_ack = pb_read_varint(bytes, &mut pos)? != 0,
            (_, wt) => {
                let _ = pb_skip_and_capture(bytes, &mut pos, wt)?;
            }
        }
    }
    Ok(pkt)
}

fn encode_data(data: &MeshtasticData) -> Vec<u8> {
    let mut out = Vec::new();
    if data.portnum != 0 {
        pb_write_varint(&mut out, 1, data.portnum as u64);
    }
    if !data.payload.is_empty() {
        pb_write_bytes(&mut out, 2, &data.payload);
    }
    if data.want_response {
        pb_write_varint(&mut out, 3, 1);
    }
    if data.dest != 0 {
        pb_write_fixed32(&mut out, 4, data.dest);
    }
    if data.source != 0 {
        pb_write_fixed32(&mut out, 5, data.source);
    }
    if data.request_id != 0 {
        pb_write_fixed32(&mut out, 6, data.request_id);
    }
    out
}

fn decode_data(bytes: &[u8]) -> Result<MeshtasticData, MeshtasticError> {
    let mut pos = 0usize;
    let mut data = MeshtasticData {
        portnum: 0,
        payload: Vec::new(),
        want_response: false,
        dest: 0,
        source: 0,
        request_id: 0,
    };
    while pos < bytes.len() {
        let tag = pb_read_varint(bytes, &mut pos)?;
        let field_num = (tag >> 3) as u32;
        let wire_type = (tag & 0x07) as u8;
        match (field_num, wire_type) {
            (1, 0) => data.portnum = pb_read_varint(bytes, &mut pos)? as u32,
            (2, 2) => data.payload = pb_read_bytes(bytes, &mut pos)?.to_vec(),
            (3, 0) => data.want_response = pb_read_varint(bytes, &mut pos)? != 0,
            (4, 5) => data.dest = pb_read_fixed32(bytes, &mut pos)?,
            (5, 5) => data.source = pb_read_fixed32(bytes, &mut pos)?,
            (6, 5) => data.request_id = pb_read_fixed32(bytes, &mut pos)?,
            (_, wt) => {
                let _ = pb_skip_and_capture(bytes, &mut pos, wt)?;
            }
        }
    }
    Ok(data)
}

fn encode_channel_settings(settings: &ChannelSettings) -> Vec<u8> {
    let mut out = Vec::new();
    if !settings.psk.is_empty() {
        pb_write_bytes(&mut out, 2, &settings.psk);
    }
    if !settings.name.is_empty() {
        pb_write_bytes(&mut out, 3, settings.name.as_bytes());
    }
    out
}

fn decode_channel_settings(bytes: &[u8]) -> Result<ChannelSettings, MeshtasticError> {
    let mut pos = 0usize;
    let mut settings = ChannelSettings {
        psk: Vec::new(),
        name: String::new(),
    };
    while pos < bytes.len() {
        let tag = pb_read_varint(bytes, &mut pos)?;
        let field_num = (tag >> 3) as u32;
        let wire_type = (tag & 0x07) as u8;
        match (field_num, wire_type) {
            (2, 2) => settings.psk = pb_read_bytes(bytes, &mut pos)?.to_vec(),
            (3, 2) => {
                let s = pb_read_bytes(bytes, &mut pos)?;
                settings.name = String::from_utf8_lossy(s).into_owned();
            }
            (_, wt) => {
                let _ = pb_skip_and_capture(bytes, &mut pos, wt)?;
            }
        }
    }
    Ok(settings)
}

fn encode_channel(ch: &MeshtasticChannel) -> Vec<u8> {
    let mut out = Vec::new();
    if ch.index != 0 {
        pb_write_varint(&mut out, 1, ch.index as u64);
    }
    let settings_pb = encode_channel_settings(&ch.settings);
    if !settings_pb.is_empty() {
        pb_write_bytes(&mut out, 2, &settings_pb);
    }
    if ch.role != ChannelRole::Disabled {
        pb_write_varint(&mut out, 3, ch.role as u64);
    }
    out
}

fn decode_channel(bytes: &[u8]) -> Result<MeshtasticChannel, MeshtasticError> {
    let mut pos = 0usize;
    let mut ch = MeshtasticChannel {
        index: 0,
        settings: ChannelSettings {
            psk: Vec::new(),
            name: String::new(),
        },
        role: ChannelRole::Disabled,
    };
    while pos < bytes.len() {
        let tag = pb_read_varint(bytes, &mut pos)?;
        let field_num = (tag >> 3) as u32;
        let wire_type = (tag & 0x07) as u8;
        match (field_num, wire_type) {
            (1, 0) => ch.index = pb_read_varint(bytes, &mut pos)? as u32,
            (2, 2) => {
                let sub = pb_read_bytes(bytes, &mut pos)?;
                ch.settings = decode_channel_settings(sub)?;
            }
            (3, 0) => ch.role = ChannelRole::from_u32(pb_read_varint(bytes, &mut pos)? as u32),
            (_, wt) => {
                let _ = pb_skip_and_capture(bytes, &mut pos, wt)?;
            }
        }
    }
    Ok(ch)
}

pub fn encode_user(user: &MeshtasticUser) -> Vec<u8> {
    let mut out = Vec::new();
    if !user.id.is_empty() {
        pb_write_bytes(&mut out, 1, user.id.as_bytes());
    }
    if !user.long_name.is_empty() {
        pb_write_bytes(&mut out, 2, user.long_name.as_bytes());
    }
    if !user.short_name.is_empty() {
        pb_write_bytes(&mut out, 3, user.short_name.as_bytes());
    }
    out
}

pub fn decode_user(bytes: &[u8]) -> Result<MeshtasticUser, MeshtasticError> {
    let mut pos = 0usize;
    let mut user = MeshtasticUser::default();
    while pos < bytes.len() {
        let tag = pb_read_varint(bytes, &mut pos)?;
        let field_num = (tag >> 3) as u32;
        let wire_type = (tag & 0x07) as u8;
        match (field_num, wire_type) {
            (1, 2) => {
                user.id = String::from_utf8_lossy(pb_read_bytes(bytes, &mut pos)?).into_owned()
            }
            (2, 2) => {
                user.long_name =
                    String::from_utf8_lossy(pb_read_bytes(bytes, &mut pos)?).into_owned()
            }
            (3, 2) => {
                user.short_name =
                    String::from_utf8_lossy(pb_read_bytes(bytes, &mut pos)?).into_owned()
            }
            (_, wt) => {
                let _ = pb_skip_and_capture(bytes, &mut pos, wt)?;
            }
        }
    }
    Ok(user)
}

fn encode_node_info(ni: &NodeInfo) -> Vec<u8> {
    let mut out = Vec::new();
    if ni.num != 0 {
        pb_write_varint(&mut out, 1, ni.num as u64);
    }
    if let Some(ref u) = ni.user {
        pb_write_bytes(&mut out, 2, &encode_user(u));
    }
    out
}

fn decode_node_info(bytes: &[u8]) -> Result<NodeInfo, MeshtasticError> {
    let mut pos = 0usize;
    let mut ni = NodeInfo { num: 0, user: None };
    while pos < bytes.len() {
        let tag = pb_read_varint(bytes, &mut pos)?;
        let field_num = (tag >> 3) as u32;
        let wire_type = (tag & 0x07) as u8;
        match (field_num, wire_type) {
            (1, 0) => ni.num = pb_read_varint(bytes, &mut pos)? as u32,
            (2, 2) => {
                let sub = pb_read_bytes(bytes, &mut pos)?;
                ni.user = Some(decode_user(sub)?);
            }
            (_, wt) => {
                let _ = pb_skip_and_capture(bytes, &mut pos, wt)?;
            }
        }
    }
    Ok(ni)
}

fn decode_my_node_num(bytes: &[u8]) -> Result<u32, MeshtasticError> {
    let mut pos = 0usize;
    while pos < bytes.len() {
        let tag = pb_read_varint(bytes, &mut pos)?;
        let field_num = (tag >> 3) as u32;
        let wire_type = (tag & 0x07) as u8;
        if field_num == 1 && wire_type == 0 {
            return Ok(pb_read_varint(bytes, &mut pos)? as u32);
        }
        let _ = pb_skip_and_capture(bytes, &mut pos, wire_type)?;
    }
    Ok(0)
}

fn pb_write_varint(out: &mut Vec<u8>, field_num: u32, val: u64) {
    pb_push_raw_varint(out, (field_num as u64) << 3);
    pb_push_raw_varint(out, val);
}

fn pb_write_fixed32(out: &mut Vec<u8>, field_num: u32, val: u32) {
    pb_push_raw_varint(out, ((field_num as u64) << 3) | 5);
    out.extend_from_slice(&val.to_le_bytes());
}

fn pb_write_bytes(out: &mut Vec<u8>, field_num: u32, data: &[u8]) {
    pb_push_raw_varint(out, ((field_num as u64) << 3) | 2);
    pb_push_raw_varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

fn pb_push_raw_varint(out: &mut Vec<u8>, mut val: u64) {
    loop {
        let mut byte = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

fn pb_read_varint(bytes: &[u8], pos: &mut usize) -> Result<u64, MeshtasticError> {
    let mut result = 0u64;
    let mut shift = 0u32;
    loop {
        if *pos >= bytes.len() || shift >= 64 {
            return Err(MeshtasticError::MalformedFrame(
                "truncated or overflowing protobuf varint",
            ));
        }
        let b = bytes[*pos];
        *pos += 1;
        result |= ((b & 0x7F) as u64) << shift;
        if (b & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
    }
}

fn pb_read_fixed32(bytes: &[u8], pos: &mut usize) -> Result<u32, MeshtasticError> {
    if *pos + 4 > bytes.len() {
        return Err(MeshtasticError::MalformedFrame(
            "truncated protobuf fixed32",
        ));
    }
    let val = u32::from_le_bytes(bytes[*pos..*pos + 4].try_into().unwrap());
    *pos += 4;
    Ok(val)
}

fn pb_read_bytes<'a>(bytes: &'a [u8], pos: &mut usize) -> Result<&'a [u8], MeshtasticError> {
    let len = pb_read_varint(bytes, pos)? as usize;
    if *pos + len > bytes.len() {
        return Err(MeshtasticError::MalformedFrame(
            "truncated protobuf bytes field",
        ));
    }
    let slice = &bytes[*pos..*pos + len];
    *pos += len;
    Ok(slice)
}

fn pb_skip_and_capture(
    bytes: &[u8],
    pos: &mut usize,
    wire_type: u8,
) -> Result<Vec<u8>, MeshtasticError> {
    match wire_type {
        0 => Ok(pb_read_varint(bytes, pos)?.to_le_bytes().to_vec()),
        1 => {
            if *pos + 8 > bytes.len() {
                return Err(MeshtasticError::MalformedFrame(
                    "truncated protobuf fixed64",
                ));
            }
            let out = bytes[*pos..*pos + 8].to_vec();
            *pos += 8;
            Ok(out)
        }
        2 => Ok(pb_read_bytes(bytes, pos)?.to_vec()),
        5 => Ok(pb_read_fixed32(bytes, pos)?.to_le_bytes().to_vec()),
        _ => Err(MeshtasticError::MalformedFrame(
            "unsupported protobuf wire type",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boot_noise_and_chunked_serial_framing_recovers_all_from_radio_variants() {
        let ch = MeshtasticChannel::lantern_secondary(LANTERN_MESHTASTIC_CHANNEL_IDX);
        assert!(ch.is_lantern_channel());
        let ni = NodeInfo {
            num: 0xDEAD_BEEF,
            user: Some(MeshtasticUser {
                id: "!deadbeef".into(),
                long_name: "Maria Chen".into(),
                short_name: "MCH".into(),
            }),
        };
        let pkt = MeshPacket::private_app_broadcast(1, 0x4242, 3, vec![0x20; 32]);
        let frames = vec![
            FromRadio {
                id: 1,
                payload: FromRadioPayload::MyInfo {
                    my_node_num: 0x1122_3344,
                },
            },
            FromRadio {
                id: 2,
                payload: FromRadioPayload::NodeInfo(ni.clone()),
            },
            FromRadio {
                id: 3,
                payload: FromRadioPayload::Channel(ch.clone()),
            },
            FromRadio {
                id: 4,
                payload: FromRadioPayload::ConfigCompleteId(77),
            },
            FromRadio {
                id: 5,
                payload: FromRadioPayload::Packet(pkt.clone()),
            },
        ];

        let mut stream = b"INFO | Heltec V3 Meshtastic 2.6.1 boot\r\n\x94\x00noise".to_vec();
        for f in &frames {
            stream.extend_from_slice(&f.to_serial_frame().unwrap());
            stream.extend_from_slice(b"DEBUG | lora rx snr=9.5\n");
        }

        let mut dec = MeshtasticStreamDecoder::new();
        let mut decoded = Vec::new();
        for chunk in stream.chunks(7) {
            decoded.extend(dec.push_bytes(chunk).into_iter().map(Result::unwrap));
        }
        assert_eq!(decoded, frames);
        assert_eq!(ni.user.unwrap().best_handle(ni.num), "Maria Chen");
    }

    #[test]
    fn admin_set_channel_and_want_config_roundtrip() {
        let want = ToRadio::WantConfigId(0xA1B2);
        assert_eq!(
            ToRadio::from_protobuf_bytes(&want.to_protobuf_bytes()).unwrap(),
            want
        );

        let ch = MeshtasticChannel::lantern_secondary(1);
        let pkt = MeshPacket::admin_set_channel(0x1234_5678, 99, &ch);
        let tr = ToRadio::Packet(pkt.clone());
        let decoded = ToRadio::from_protobuf_bytes(&tr.to_protobuf_bytes()).unwrap();
        let ToRadio::Packet(rx_pkt) = decoded else {
            panic!("expected Packet");
        };
        assert_eq!(rx_pkt.from, 0x1234_5678);
        assert_eq!(rx_pkt.to, 0x1234_5678);
        let data = rx_pkt.decoded.unwrap();
        assert_eq!(data.portnum, PORTNUM_ADMIN_APP);
        let admin = AdminMessage::from_protobuf_bytes(&data.payload).unwrap();
        assert_eq!(admin, AdminMessage::SetChannel(ch));
    }

    #[test]
    fn admin_set_owner_roundtrips_and_sends_only_names() {
        let pkt =
            MeshPacket::admin_set_owner(0x1234_5678, 7, "Lantern Pine Ridge", "LNTN").unwrap();
        assert_eq!((pkt.from, pkt.to), (0x1234_5678, 0x1234_5678));
        let data = pkt.decoded.as_ref().unwrap();
        assert_eq!(data.portnum, PORTNUM_ADMIN_APP);
        // Field 32 (set_owner), length-delimited: tag byte 0x82 0x02.
        assert_eq!(&data.payload[..2], &[0x82, 0x02]);
        let AdminMessage::SetOwner(user) =
            AdminMessage::from_protobuf_bytes(&data.payload).unwrap()
        else {
            panic!("expected SetOwner");
        };
        assert_eq!(
            user,
            MeshtasticUser {
                id: String::new(),
                long_name: "Lantern Pine Ridge".into(),
                short_name: "LNTN".into(),
            }
        );
    }

    #[test]
    fn admin_set_owner_rejects_empty_or_oversized_names() {
        let long = "x".repeat(MAX_OWNER_LONG_NAME_BYTES + 1);
        for (l, sh) in [
            ("", "LNTN"),
            ("Lantern", ""),
            (long.as_str(), "LNTN"),
            ("Lantern", "LNTNX"),
        ] {
            assert!(
                matches!(
                    MeshPacket::admin_set_owner(1, 1, l, sh),
                    Err(MeshtasticError::BadOwnerName { .. })
                ),
                "{l:?} / {sh:?} must be refused"
            );
        }
        let max = "x".repeat(MAX_OWNER_LONG_NAME_BYTES);
        assert!(MeshPacket::admin_set_owner(1, 1, &max, "LNTN").is_ok());
    }

    #[test]
    fn text_and_nodeinfo_helpers_extract_payloads() {
        let mut text_pkt = MeshPacket::native_text(BROADCAST_NODE_NUM, 1, 7, 3, "HELP insulin");
        text_pkt.from = 0xAABB_CCDD;
        assert_eq!(text_pkt.try_extract_text(), Some("HELP insulin"));
        assert_eq!(text_pkt.try_extract_private_app(), None);

        let user = MeshtasticUser {
            id: "!aabbccdd".into(),
            long_name: "Sam Patel".into(),
            short_name: "SMP".into(),
        };
        let nodeinfo_pkt = MeshPacket {
            from: 0xAABB_CCDD,
            to: BROADCAST_NODE_NUM,
            channel: 0,
            decoded: Some(MeshtasticData {
                portnum: PORTNUM_NODEINFO_APP,
                payload: encode_user(&user),
                want_response: false,
                dest: 0,
                source: 0,
                request_id: 0,
            }),
            encrypted: None,
            id: 8,
            rx_time: 0,
            hop_limit: 3,
            want_ack: false,
        };
        assert_eq!(nodeinfo_pkt.try_extract_user(), Some(user));
    }
}
