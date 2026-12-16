//! Pure-Rust **MeshCore Companion Radio Serial Protocol** framing & codec.
//!
//! Serial framing (USB-C / TCP):
//! - Host -> Radio (TX): `[0x3C ('<') | len_lo | len_hi | payload...]`
//! - Radio -> Host (RX): `[0x3E ('>') | len_lo | len_hi | payload...]`
//!
//! Raw binary data transport:
//! - Uses MeshCore's native `CMD_SEND_RAW_DATA` (`0x19`) and `PUSH_CODE_RAW_DATA` (`0x84`)
//!   with a conservative multi-hop cap of `MAX_RAW_PAYLOAD_LEN = 172` bytes.

use crate::MeshCoreError;

/// Host -> Radio serial frame start byte (`'<'`).
pub const FRAME_HOST_TO_RADIO: u8 = 0x3C;
/// Radio -> Host serial frame start byte (`'>'`).
pub const FRAME_RADIO_TO_HOST: u8 = 0x3E;

/// Maximum MeshCore companion serial frame payload size.
pub const MAX_FRAME_LEN: usize = 512;

/// Conservative raw binary payload limit over multi-hop MeshCore paths.
pub const MAX_RAW_PAYLOAD_LEN: usize = 172;

// Host -> Radio command opcodes
pub const CMD_APP_START: u8 = 0x01;
pub const CMD_SEND_TXT_MSG: u8 = 0x02;
pub const CMD_SEND_CHANNEL_TXT_MSG: u8 = 0x03;
pub const CMD_GET_CONTACTS: u8 = 0x04;
pub const CMD_SEND_SELF_ADVERT: u8 = 0x07;
pub const CMD_SYNC_NEXT_MESSAGE: u8 = 0x0A;
pub const CMD_SEND_RAW_DATA: u8 = 0x19;
pub const CMD_SET_CHANNEL: u8 = 0x20;

/// Default MeshCore public hashtag channel name for Open Lantern radio ops.
pub const LANTERN_HASHTAG_CHANNEL: &str = "#lantern";
/// First 16 bytes of `SHA-256("#lantern")` per MeshCore hashtag channel derivation.
pub const LANTERN_HASHTAG_SECRET: [u8; 16] = [
    0x65, 0x03, 0x91, 0x3e, 0x74, 0x67, 0xe1, 0x95, 0xe3, 0xe0, 0x44, 0xb7, 0xa8, 0xd2, 0xf7, 0xf5,
];

// Radio -> Host response & push opcodes
pub const RESP_CODE_OK: u8 = 0x00;
pub const RESP_CODE_ERR: u8 = 0x01;
pub const RESP_CODE_CONTACTS_START: u8 = 0x02;
pub const RESP_CODE_CONTACT: u8 = 0x03;
pub const RESP_CODE_END_OF_CONTACTS: u8 = 0x04;
pub const RESP_CODE_SELF_INFO: u8 = 0x05;
pub const RESP_CODE_SENT: u8 = 0x06;
pub const RESP_CODE_CONTACT_MSG_RECV: u8 = 0x07;
pub const RESP_CODE_CHANNEL_MSG_RECV: u8 = 0x08;
pub const RESP_CODE_NO_MORE_MESSAGES: u8 = 0x0A;
/// Companion v3 direct text message (prepends `[snr: i8, rsv1: u8, rsv2: u8]`).
pub const RESP_CODE_CONTACT_MSG_RECV_V3: u8 = 0x10;
/// Companion v3 channel text message (prepends `[snr: i8, rsv1: u8, rsv2: u8]`).
pub const RESP_CODE_CHANNEL_MSG_RECV_V3: u8 = 0x11;
pub const PUSH_CODE_ADVERT: u8 = 0x80;
pub const PUSH_CODE_MSG_WAITING: u8 = 0x83;
pub const PUSH_CODE_RAW_DATA: u8 = 0x84;
pub const PUSH_CODE_LOG_RX_DATA: u8 = 0x88;
/// Companion v1.11+ new-advert push carrying the full contact record (same body as `RESP_CODE_CONTACT`).
pub const PUSH_CODE_NEW_ADVERT: u8 = 0x8A;

/// Outgoing Host -> Radio MeshCore Companion commands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MeshCoreCommand {
    /// Initial handshake (`CMD_APP_START = 0x01`) identifying client app to firmware.
    AppStart { app_name: String },
    /// Send a native direct text message (`CMD_SEND_TXT_MSG = 0x02`) to a contact by 6-byte PK prefix.
    SendTxtMsg {
        txt_type: u8,
        attempt: u8,
        timestamp: u32,
        pubkey_prefix: [u8; 6],
        text: String,
    },
    /// Send a native flood text message (`CMD_SEND_CHANNEL_TXT_MSG = 0x03`) to `channel_idx`.
    SendChannelTxtMsg {
        txt_type: u8,
        channel_idx: u8,
        timestamp: u32,
        text: String,
    },
    /// Request the companion radio's contact table (`CMD_GET_CONTACTS = 0x04`).
    GetContacts,
    /// Broadcast this companion radio's signed advert (`CMD_SEND_SELF_ADVERT = 0x07`).
    /// `flood = true` sends a flood advert so phones across repeaters can discover & DM this Hub.
    SendSelfAdvert { flood: bool },
    /// Drain the next buffered offline message (`CMD_SYNC_NEXT_MESSAGE = 0x0A`).
    SyncNextMessage,
    /// Transmit raw custom binary bytes (`CMD_SEND_RAW_DATA = 0x19`).
    SendRawData { path: Vec<u8>, payload: Vec<u8> },
    /// Create or update a channel slot (`CMD_SET_CHANNEL = 0x20`, 50 bytes: `[0x20, idx, name(32B), secret(16B)]`).
    SetChannel {
        channel_idx: u8,
        name: String,
        secret: [u8; 16],
    },
}

impl MeshCoreCommand {
    /// Encode this command into a raw companion payload (without the 3-byte serial wrapper).
    pub fn to_payload(&self) -> Result<Vec<u8>, MeshCoreError> {
        let mut out = Vec::new();
        match self {
            Self::AppStart { app_name } => {
                out.push(CMD_APP_START);
                // 7 reserved/version bytes per MeshCore Companion v3 (`app_ver = 3`, 6 zeros).
                out.extend_from_slice(&[0x03, 0, 0, 0, 0, 0, 0]);
                out.extend_from_slice(app_name.as_bytes());
            }
            Self::SendTxtMsg {
                txt_type,
                attempt,
                timestamp,
                pubkey_prefix,
                text,
            } => {
                out.push(CMD_SEND_TXT_MSG);
                out.push(*txt_type);
                out.push(*attempt);
                out.extend_from_slice(&timestamp.to_le_bytes());
                out.extend_from_slice(pubkey_prefix);
                out.extend_from_slice(text.as_bytes());
            }
            Self::SendChannelTxtMsg {
                txt_type,
                channel_idx,
                timestamp,
                text,
            } => {
                out.push(CMD_SEND_CHANNEL_TXT_MSG);
                out.push(*txt_type);
                out.push(*channel_idx);
                out.extend_from_slice(&timestamp.to_le_bytes());
                out.extend_from_slice(text.as_bytes());
            }
            Self::GetContacts => out.push(CMD_GET_CONTACTS),
            Self::SendSelfAdvert { flood } => {
                out.push(CMD_SEND_SELF_ADVERT);
                out.push(u8::from(*flood));
            }
            Self::SyncNextMessage => out.push(CMD_SYNC_NEXT_MESSAGE),
            Self::SendRawData { path, payload } => {
                if path.len() > 64 {
                    return Err(MeshCoreError::MalformedFrame(
                        "meshcore path exceeds 64 hops",
                    ));
                }
                if payload.len() > MAX_RAW_PAYLOAD_LEN {
                    return Err(MeshCoreError::PayloadTooLarge {
                        len: payload.len(),
                        max: MAX_RAW_PAYLOAD_LEN,
                    });
                }
                out.push(CMD_SEND_RAW_DATA);
                out.push(path.len() as u8);
                out.extend_from_slice(path);
                out.extend_from_slice(payload);
            }
            Self::SetChannel {
                channel_idx,
                name,
                secret,
            } => {
                let nb = name.as_bytes();
                if nb.len() > 31 || nb.contains(&0) {
                    return Err(MeshCoreError::MalformedFrame(
                        "channel name must be <= 31 bytes and contain no NUL",
                    ));
                }
                out.reserve(50);
                out.push(CMD_SET_CHANNEL);
                out.push(*channel_idx);
                let mut padded = [0u8; 32];
                padded[..nb.len()].copy_from_slice(nb);
                out.extend_from_slice(&padded);
                out.extend_from_slice(secret);
            }
        }
        Ok(out)
    }

    /// Wrap this command in the 3-byte Host->Radio serial frame `[0x3C | len_lo | len_hi | payload]`.
    pub fn to_serial_frame(&self) -> Result<Vec<u8>, MeshCoreError> {
        let payload = self.to_payload()?;
        encode_serial_frame(FRAME_HOST_TO_RADIO, &payload)
    }
}

/// Incoming Radio -> Host MeshCore Companion events & responses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MeshCoreEvent {
    Ok,
    Err {
        code: u8,
    },
    SelfInfo {
        adv_type: u8,
        tx_power_dbm: u8,
        max_tx_power_dbm: u8,
        public_key: [u8; 32],
        radio_freq_raw: Option<u32>,
        radio_bw_raw: Option<u32>,
        radio_sf: Option<u8>,
        radio_cr: Option<u8>,
        name: String,
    },
    Contact {
        public_key: [u8; 32],
        node_type: u8,
        name: String,
        out_path: Option<Vec<u8>>,
    },
    /// Asynchronous `PUSH_CODE_ADVERT` (`0x80`) notifying that a contact with `public_key` advertised.
    Advert {
        public_key: [u8; 32],
    },
    ContactMsgRecv {
        pubkey_prefix: [u8; 6],
        path_len: u8,
        txt_type: u8,
        timestamp: u32,
        text: String,
    },
    ChannelMsgRecv {
        channel_idx: u8,
        path_len: u8,
        txt_type: u8,
        timestamp: u32,
        text: String,
    },
    NoMoreMessages,
    MsgWaiting,
    /// Asynchronous `PUSH_CODE_RAW_DATA` (`0x84`) — delivers raw custom binary payloads.
    /// Wire layout: `[0x84 | snr_quarter_db (i8) | rssi_dbm (i8) | reserved (0xFF) | payload...]`.
    RawDataPush {
        last_snr_quarter_db: i8,
        last_rssi_dbm: i8,
        payload: Vec<u8>,
    },
    /// Asynchronous `PUSH_CODE_LOG_RX_DATA` (`0x88`) — raw RF sniffer log event from firmware.
    LogRxData {
        last_snr_quarter_db: i8,
        last_rssi_dbm: i8,
        raw_rf_packet: Vec<u8>,
    },
    /// Unrecognized or auxiliary response frame preserved verbatim.
    Unknown {
        opcode: u8,
        raw: Vec<u8>,
    },
}

impl MeshCoreEvent {
    /// Parse a single Radio -> Host MeshCore payload into a typed `MeshCoreEvent`.
    pub fn from_payload(payload: &[u8]) -> Result<Self, MeshCoreError> {
        if payload.is_empty() {
            return Err(MeshCoreError::MalformedFrame("empty meshcore payload"));
        }
        let opcode = payload[0];
        let body = &payload[1..];
        match opcode {
            RESP_CODE_OK => Ok(Self::Ok),
            RESP_CODE_ERR => Ok(Self::Err {
                code: *body.first().unwrap_or(&0),
            }),
            RESP_CODE_SELF_INFO => {
                if body.len() < 35 {
                    return Err(MeshCoreError::MalformedFrame("SELF_INFO truncated"));
                }
                let adv_type = body[0];
                let tx_power_dbm = body[1];
                let max_tx_power_dbm = body[2];
                let public_key: [u8; 32] = body[3..35].try_into().unwrap();
                let (radio_freq_raw, radio_bw_raw, radio_sf, radio_cr, name) = if body.len() >= 57 {
                    let freq = u32::from_le_bytes(body[47..51].try_into().unwrap());
                    let bw = u32::from_le_bytes(body[51..55].try_into().unwrap());
                    let sf = body[55];
                    let cr = body[56];
                    let name_bytes = &body[57..];
                    let nul = name_bytes
                        .iter()
                        .position(|&b| b == 0)
                        .unwrap_or(name_bytes.len());
                    let name = String::from_utf8_lossy(&name_bytes[..nul]).into_owned();
                    (Some(freq), Some(bw), Some(sf), Some(cr), name)
                } else {
                    (None, None, None, None, String::new())
                };
                Ok(Self::SelfInfo {
                    adv_type,
                    tx_power_dbm,
                    max_tx_power_dbm,
                    public_key,
                    radio_freq_raw,
                    radio_bw_raw,
                    radio_sf,
                    radio_cr,
                    name,
                })
            }
            RESP_CODE_CONTACT | PUSH_CODE_NEW_ADVERT => {
                if body.len() < 34 {
                    return Err(MeshCoreError::MalformedFrame("CONTACT frame truncated"));
                }
                let public_key: [u8; 32] = body[0..32].try_into().unwrap();
                let node_type = body[32];
                // Companion v3 RESP_CODE_CONTACT / PUSH_CODE_NEW_ADVERT layout (after opcode):
                // [0..32]=pubkey, [32]=type, [33]=flags, [34]=out_path_len (0xFF/-1 = flood/unknown,
                // 0..=64 = directed repeater path byte count), [35..99]=out_path(64B),
                // [99..131]=adv_name(32B, NUL-terminated).
                let out_path = if body.len() >= 99 {
                    let raw_len = body[34];
                    if (1..=64).contains(&raw_len) {
                        let len = usize::from(raw_len);
                        Some(body[35..35 + len].to_vec())
                    } else {
                        None
                    }
                } else {
                    None
                };
                let name_slice = if body.len() >= 99 {
                    &body[99..body.len().min(131)]
                } else {
                    &body[33..]
                };
                let nul_end = name_slice
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(name_slice.len());
                let name = String::from_utf8_lossy(&name_slice[..nul_end]).into_owned();
                Ok(Self::Contact {
                    public_key,
                    node_type,
                    name,
                    out_path,
                })
            }
            PUSH_CODE_ADVERT => {
                if body.len() < 32 {
                    return Err(MeshCoreError::MalformedFrame("PUSH_CODE_ADVERT truncated"));
                }
                let public_key: [u8; 32] = body[0..32].try_into().unwrap();
                Ok(Self::Advert { public_key })
            }
            RESP_CODE_CONTACT_MSG_RECV | RESP_CODE_CONTACT_MSG_RECV_V3 => {
                let offset = if opcode == RESP_CODE_CONTACT_MSG_RECV_V3 {
                    3
                } else {
                    0
                };
                if body.len() < offset + 12 {
                    return Err(MeshCoreError::MalformedFrame("CONTACT_MSG_RECV truncated"));
                }
                let b = &body[offset..];
                let pubkey_prefix: [u8; 6] = b[0..6].try_into().unwrap();
                let path_len = b[6];
                let txt_type = b[7];
                let timestamp = u32::from_le_bytes(b[8..12].try_into().unwrap());
                let text = String::from_utf8_lossy(&b[12..]).into_owned();
                Ok(Self::ContactMsgRecv {
                    pubkey_prefix,
                    path_len,
                    txt_type,
                    timestamp,
                    text,
                })
            }
            RESP_CODE_CHANNEL_MSG_RECV | RESP_CODE_CHANNEL_MSG_RECV_V3 => {
                let offset = if opcode == RESP_CODE_CHANNEL_MSG_RECV_V3 {
                    3
                } else {
                    0
                };
                if body.len() < offset + 7 {
                    return Err(MeshCoreError::MalformedFrame("CHANNEL_MSG_RECV truncated"));
                }
                let b = &body[offset..];
                let channel_idx = b[0];
                let path_len = b[1];
                let txt_type = b[2];
                let timestamp = u32::from_le_bytes(b[3..7].try_into().unwrap());
                let text = String::from_utf8_lossy(&b[7..]).into_owned();
                Ok(Self::ChannelMsgRecv {
                    channel_idx,
                    path_len,
                    txt_type,
                    timestamp,
                    text,
                })
            }
            RESP_CODE_NO_MORE_MESSAGES => Ok(Self::NoMoreMessages),
            PUSH_CODE_MSG_WAITING => Ok(Self::MsgWaiting),
            PUSH_CODE_RAW_DATA => {
                if body.len() < 3 {
                    return Err(MeshCoreError::MalformedFrame(
                        "PUSH_CODE_RAW_DATA truncated",
                    ));
                }
                let last_snr_quarter_db = body[0] as i8;
                let last_rssi_dbm = body[1] as i8;
                // Byte 2 is MeshCore's 0xFF reserved byte; raw custom payload starts at byte 3.
                Ok(Self::RawDataPush {
                    last_snr_quarter_db,
                    last_rssi_dbm,
                    payload: body[3..].to_vec(),
                })
            }
            PUSH_CODE_LOG_RX_DATA => {
                if body.len() < 2 {
                    return Err(MeshCoreError::MalformedFrame(
                        "PUSH_CODE_LOG_RX_DATA truncated",
                    ));
                }
                Ok(Self::LogRxData {
                    last_snr_quarter_db: body[0] as i8,
                    last_rssi_dbm: body[1] as i8,
                    raw_rf_packet: body[2..].to_vec(),
                })
            }
            _ => Ok(Self::Unknown {
                opcode,
                raw: body.to_vec(),
            }),
        }
    }
}

/// Encode a MeshCore serial frame `[marker | len_lo | len_hi | payload]`.
pub fn encode_serial_frame(marker: u8, payload: &[u8]) -> Result<Vec<u8>, MeshCoreError> {
    if payload.len() > MAX_FRAME_LEN {
        return Err(MeshCoreError::PayloadTooLarge {
            len: payload.len(),
            max: MAX_FRAME_LEN,
        });
    }
    let len = payload.len() as u16;
    let mut out = Vec::with_capacity(3 + payload.len());
    out.push(marker);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Streaming USB-C serial frame decoder for MeshCore Companion frames (`0x3E` Radio->Host).
///
/// Resynchronizes automatically across partial reads or stray serial boot noise.
#[derive(Default)]
pub struct MeshCoreStreamDecoder {
    buf: Vec<u8>,
}

/// Check whether `(opcode, payload_len)` is structurally plausible for a Radio -> Host MeshCore
/// Companion frame (`0x00..=0x1F` responses or `0x80..=0x8F` pushes), rejecting false `0x3E` (`'>'`)
/// sync bytes inside ASCII boot banners (`"mc>\n\0"`), shell prompts, or UART line glitches so a
/// stray `'>'` never swallows a real emergency `0x84` / `0x08` packet immediately behind it.
fn is_plausible_radio_frame_header(opcode: u8, payload_len: usize) -> bool {
    if payload_len == 0 || payload_len > MAX_FRAME_LEN {
        return false;
    }
    let valid_range = opcode <= 0x1F || (0x80..=0x8F).contains(&opcode);
    if !valid_range {
        return false;
    }
    match opcode {
        RESP_CODE_OK | RESP_CODE_NO_MORE_MESSAGES | PUSH_CODE_MSG_WAITING => payload_len <= 16,
        RESP_CODE_ERR => payload_len <= 32,
        RESP_CODE_CONTACT => payload_len >= 35,
        RESP_CODE_SELF_INFO => payload_len >= 36,
        RESP_CODE_CONTACT_MSG_RECV => payload_len >= 13,
        RESP_CODE_CHANNEL_MSG_RECV => payload_len >= 8,
        PUSH_CODE_RAW_DATA => (4..=(4 + MAX_RAW_PAYLOAD_LEN + 68)).contains(&payload_len),
        PUSH_CODE_LOG_RX_DATA => payload_len >= 3,
        _ => true,
    }
}

impl MeshCoreStreamDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed arbitrary incoming serial bytes and extract all complete decoded `MeshCoreEvent`s.
    pub fn push_bytes(&mut self, data: &[u8]) -> Vec<Result<MeshCoreEvent, MeshCoreError>> {
        self.buf.extend_from_slice(data);
        let mut events = Vec::new();

        loop {
            // Skip any stray non-delimiter bytes until `0x3E` ('>').
            let Some(start) = self.buf.iter().position(|&b| b == FRAME_RADIO_TO_HOST) else {
                self.buf.clear();
                break;
            };
            if start > 0 {
                self.buf.drain(..start);
            }
            if self.buf.len() < 3 {
                break;
            }
            let payload_len = u16::from_le_bytes([self.buf[1], self.buf[2]]) as usize;
            if payload_len == 0 || payload_len > MAX_FRAME_LEN {
                // False sync byte inside noise — advance past `0x3E` and keep scanning.
                self.buf.drain(..1);
                continue;
            }
            if self.buf.len() < 4 {
                break;
            }
            if !is_plausible_radio_frame_header(self.buf[3], payload_len) {
                // False `'>'` delimiter whose opcode/length header is impossible for Companion
                // firmware — step past `0x3E` immediately so real frames right behind it survive!
                self.buf.drain(..1);
                continue;
            }
            if self.buf.len() < 3 + payload_len {
                break;
            }
            let payload: Vec<u8> = self.buf[3..3 + payload_len].to_vec();
            self.buf.drain(..3 + payload_len);
            events.push(MeshCoreEvent::from_payload(&payload));
        }
        events
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn send_raw_data_and_stream_decoder_round_trip_across_chunked_serial() {
        let payload = vec![0x5Au8; 128];
        let cmd = MeshCoreCommand::SendRawData {
            path: vec![0xAA, 0xBB],
            payload: payload.clone(),
        };
        let tx_wire = cmd.to_serial_frame().unwrap();
        assert_eq!(tx_wire[0], FRAME_HOST_TO_RADIO);
        assert_eq!(tx_wire[3], CMD_SEND_RAW_DATA);
        assert_eq!(tx_wire[4], 2);
        assert_eq!(&tx_wire[5..7], &[0xAA, 0xBB]);
        assert_eq!(&tx_wire[7..], payload.as_slice());

        // Radio -> Host RX push preceded by boot noise + false '>' sync byte with invalid length.
        let mut rx_payload = vec![PUSH_CODE_RAW_DATA, 24u8, (-88i8) as u8, 0xFF];
        rx_payload.extend_from_slice(&payload);
        let mut stream = b"MeshCore v1.5 boot...\r\n>\x00\x00noise".to_vec();
        stream.extend_from_slice(&encode_serial_frame(FRAME_RADIO_TO_HOST, &rx_payload).unwrap());

        let mut decoder = MeshCoreStreamDecoder::new();
        let mut collected = Vec::new();
        for chunk in stream.chunks(7) {
            collected.extend(decoder.push_bytes(chunk));
        }
        assert_eq!(collected.len(), 1);
        assert_eq!(
            collected.pop().unwrap().unwrap(),
            MeshCoreEvent::RawDataPush {
                last_snr_quarter_db: 24,
                last_rssi_dbm: -88,
                payload,
            }
        );
    }

    #[test]
    fn send_raw_data_rejects_oversized_path_and_payload() {
        let bad_path = MeshCoreCommand::SendRawData {
            path: vec![0x01; 65],
            payload: vec![0x02; 8],
        };
        assert_eq!(
            bad_path.to_payload(),
            Err(MeshCoreError::MalformedFrame(
                "meshcore path exceeds 64 hops"
            ))
        );

        let bad_payload = MeshCoreCommand::SendRawData {
            path: Vec::new(),
            payload: vec![0x03; MAX_RAW_PAYLOAD_LEN + 1],
        };
        assert_eq!(
            bad_payload.to_payload(),
            Err(MeshCoreError::PayloadTooLarge {
                len: MAX_RAW_PAYLOAD_LEN + 1,
                max: MAX_RAW_PAYLOAD_LEN,
            })
        );
    }

    #[test]
    fn encode_serial_frame_rejects_oversized_frame() {
        let huge = vec![0xAA; MAX_FRAME_LEN + 1];
        assert_eq!(
            encode_serial_frame(FRAME_HOST_TO_RADIO, &huge),
            Err(MeshCoreError::PayloadTooLarge {
                len: MAX_FRAME_LEN + 1,
                max: MAX_FRAME_LEN,
            })
        );
    }

    #[test]
    fn companion_commands_encode_expected_wire_bytes() {
        let app_start = MeshCoreCommand::AppStart {
            app_name: "lantern".into(),
        }
        .to_payload()
        .unwrap();
        assert_eq!(app_start[0], CMD_APP_START);
        assert_eq!(&app_start[1..8], &[0x03, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&app_start[8..], b"lantern");

        let ch_msg = MeshCoreCommand::SendChannelTxtMsg {
            txt_type: 0,
            channel_idx: 2,
            timestamp: 0x1122_3344,
            text: "hi".into(),
        }
        .to_payload()
        .unwrap();
        assert_eq!(
            ch_msg,
            vec![
                CMD_SEND_CHANNEL_TXT_MSG,
                0,
                2,
                0x44,
                0x33,
                0x22,
                0x11,
                b'h',
                b'i'
            ]
        );

        assert_eq!(
            MeshCoreCommand::GetContacts.to_payload().unwrap(),
            vec![CMD_GET_CONTACTS]
        );
        assert_eq!(
            MeshCoreCommand::SyncNextMessage.to_payload().unwrap(),
            vec![CMD_SYNC_NEXT_MESSAGE]
        );
    }

    #[test]
    fn companion_events_parse_self_info_channel_contact_and_reject_truncated() {
        assert_eq!(
            MeshCoreEvent::from_payload(&[]),
            Err(MeshCoreError::MalformedFrame("empty meshcore payload"))
        );
        assert_eq!(
            MeshCoreEvent::from_payload(&[RESP_CODE_OK]).unwrap(),
            MeshCoreEvent::Ok
        );
        assert_eq!(
            MeshCoreEvent::from_payload(&[RESP_CODE_ERR, 0x07]).unwrap(),
            MeshCoreEvent::Err { code: 0x07 }
        );

        // Full SELF_INFO (>= 57 body bytes)
        let mut self_info = vec![RESP_CODE_SELF_INFO, 1, 22, 22];
        self_info.extend_from_slice(&[0x42u8; 32]); // pubkey [3..35]
        self_info.extend_from_slice(&[0u8; 12]); // [35..47]
        self_info.extend_from_slice(&910_525u32.to_le_bytes()); // freq [47..51]
        self_info.extend_from_slice(&62_500u32.to_le_bytes()); // bw [51..55]
        self_info.push(7); // sf
        self_info.push(5); // cr
        self_info.extend_from_slice(b"PineRidge\0junk");
        assert_eq!(
            MeshCoreEvent::from_payload(&self_info).unwrap(),
            MeshCoreEvent::SelfInfo {
                adv_type: 1,
                tx_power_dbm: 22,
                max_tx_power_dbm: 22,
                public_key: [0x42u8; 32],
                radio_freq_raw: Some(910_525),
                radio_bw_raw: Some(62_500),
                radio_sf: Some(7),
                radio_cr: Some(5),
                name: "PineRidge".into(),
            }
        );

        // ChannelMsgRecv
        let mut ch = vec![RESP_CODE_CHANNEL_MSG_RECV, 0, 2, 0];
        ch.extend_from_slice(&1_700_000_000u32.to_le_bytes());
        ch.extend_from_slice(b"NEED H2O");
        assert_eq!(
            MeshCoreEvent::from_payload(&ch).unwrap(),
            MeshCoreEvent::ChannelMsgRecv {
                channel_idx: 0,
                path_len: 2,
                txt_type: 0,
                timestamp: 1_700_000_000,
                text: "NEED H2O".into(),
            }
        );

        // Truncated PUSH_CODE_RAW_DATA
        assert_eq!(
            MeshCoreEvent::from_payload(&[PUSH_CODE_RAW_DATA, 1, 2]),
            Err(MeshCoreError::MalformedFrame(
                "PUSH_CODE_RAW_DATA truncated"
            ))
        );
    }

    #[test]
    fn set_channel_encodes_exact_50_byte_companion_frame_and_rejects_invalid_names() {
        let cmd = MeshCoreCommand::SetChannel {
            channel_idx: 1,
            name: LANTERN_HASHTAG_CHANNEL.into(),
            secret: LANTERN_HASHTAG_SECRET,
        };
        let p = cmd.to_payload().unwrap();
        assert_eq!(p.len(), 50);
        assert_eq!(p[0], CMD_SET_CHANNEL);
        assert_eq!(p[1], 1);
        assert_eq!(&p[2..10], b"#lantern");
        assert!(p[10..34].iter().all(|&b| b == 0));
        assert_eq!(&p[34..50], &LANTERN_HASHTAG_SECRET);

        // Oversized (>31B) and interior NUL names fail closed.
        assert!(
            MeshCoreCommand::SetChannel {
                channel_idx: 1,
                name: "a".repeat(32),
                secret: [0u8; 16],
            }
            .to_payload()
            .is_err()
        );
        assert!(
            MeshCoreCommand::SetChannel {
                channel_idx: 1,
                name: "#lan\0tern".into(),
                secret: [0u8; 16],
            }
            .to_payload()
            .is_err()
        );
    }

    #[test]
    fn send_self_advert_v3_msgs_and_advert_pushes_roundtrip() {
        assert_eq!(
            MeshCoreCommand::SendSelfAdvert { flood: true }
                .to_payload()
                .unwrap(),
            vec![CMD_SEND_SELF_ADVERT, 1]
        );
        assert_eq!(
            MeshCoreCommand::SendSelfAdvert { flood: false }
                .to_payload()
                .unwrap(),
            vec![CMD_SEND_SELF_ADVERT, 0]
        );

        // Companion v3 direct text message (0x10 with 3-byte [snr, rsv1, rsv2] prefix).
        let mut dm_v3 = vec![RESP_CODE_CONTACT_MSG_RECV_V3, 24, 0, 0];
        dm_v3.extend_from_slice(&[0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6]);
        dm_v3.push(2); // path_len
        dm_v3.push(0); // txt_type
        dm_v3.extend_from_slice(&1_700_000_000u32.to_le_bytes());
        dm_v3.extend_from_slice(b"SAFE at creek");
        assert_eq!(
            MeshCoreEvent::from_payload(&dm_v3).unwrap(),
            MeshCoreEvent::ContactMsgRecv {
                pubkey_prefix: [0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6],
                path_len: 2,
                txt_type: 0,
                timestamp: 1_700_000_000,
                text: "SAFE at creek".into(),
            }
        );

        // Companion v3 channel text message (0x11 with 3-byte prefix).
        let mut ch_v3 = vec![RESP_CODE_CHANNEL_MSG_RECV_V3, 18, 0, 0, 1, 1, 0];
        ch_v3.extend_from_slice(&42u32.to_le_bytes());
        ch_v3.extend_from_slice(b"Ranger: HELP water");
        assert_eq!(
            MeshCoreEvent::from_payload(&ch_v3).unwrap(),
            MeshCoreEvent::ChannelMsgRecv {
                channel_idx: 1,
                path_len: 1,
                txt_type: 0,
                timestamp: 42,
                text: "Ranger: HELP water".into(),
            }
        );

        // PUSH_CODE_ADVERT (0x80) and PUSH_CODE_NEW_ADVERT (0x8A).
        let mut adv = vec![PUSH_CODE_ADVERT];
        adv.extend_from_slice(&[0x55u8; 32]);
        assert_eq!(
            MeshCoreEvent::from_payload(&adv).unwrap(),
            MeshCoreEvent::Advert {
                public_key: [0x55u8; 32],
            }
        );

        let mut new_adv = vec![PUSH_CODE_NEW_ADVERT];
        new_adv.extend_from_slice(&[0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6]);
        new_adv.extend_from_slice(&[0x00u8; 26]); // rest of 32B pk
        new_adv.push(1); // node_type
        new_adv.extend_from_slice(&[0u8; 66]); // flags + out_path_len(0) + out_path(64)
        let mut name_buf = [0u8; 32];
        name_buf[..8].copy_from_slice(b"Ranger-1");
        new_adv.extend_from_slice(&name_buf);
        let ev = MeshCoreEvent::from_payload(&new_adv).unwrap();
        match ev {
            MeshCoreEvent::Contact {
                public_key,
                node_type,
                name,
                out_path,
            } => {
                assert_eq!(&public_key[..6], &[0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6]);
                assert_eq!(node_type, 1);
                assert_eq!(name, "Ranger-1");
                assert_eq!(out_path, None);
            }
            other => panic!("expected Contact from PUSH_CODE_NEW_ADVERT, got {other:?}"),
        }
    }

    #[test]
    fn contact_and_new_advert_parse_v3_repeater_out_path_and_handle_flood_or_short_frames() {
        let pk = [0x33u8; 32];

        // 1. Companion v3 RESP_CODE_CONTACT with a 3-hop directed repeater path [0xAA, 0xBB, 0xCC].
        let mut v3_directed = vec![RESP_CODE_CONTACT];
        v3_directed.extend_from_slice(&pk); // body[0..32]
        v3_directed.push(1); // body[32] = node_type
        v3_directed.push(0); // body[33] = flags
        v3_directed.push(3); // body[34] = out_path_len (3 repeater hops)
        let mut path_buf = [0x99u8; 64];
        path_buf[..3].copy_from_slice(&[0xAA, 0xBB, 0xCC]);
        v3_directed.extend_from_slice(&path_buf); // body[35..99]
        let mut name_buf = [0u8; 32];
        name_buf[..10].copy_from_slice(b"Pine Ridge");
        v3_directed.extend_from_slice(&name_buf); // body[99..131]
        assert_eq!(
            MeshCoreEvent::from_payload(&v3_directed).unwrap(),
            MeshCoreEvent::Contact {
                public_key: pk,
                node_type: 1,
                name: "Pine Ridge".into(),
                out_path: Some(vec![0xAA, 0xBB, 0xCC]),
            }
        );

        // 2. Maximum 64-hop directed repeater path with body.len() == 99 (no trailing name bytes).
        let mut v3_max_path = vec![PUSH_CODE_NEW_ADVERT];
        v3_max_path.extend_from_slice(&pk);
        v3_max_path.push(2);
        v3_max_path.push(0);
        v3_max_path.push(64);
        let full_64: Vec<u8> = (1u8..=64u8).collect();
        v3_max_path.extend_from_slice(&full_64);
        assert_eq!(
            MeshCoreEvent::from_payload(&v3_max_path).unwrap(),
            MeshCoreEvent::Contact {
                public_key: pk,
                node_type: 2,
                name: String::new(),
                out_path: Some(full_64),
            }
        );

        // 3. Unknown/flood path (`out_path_len == 0xFF` / `-1i8`) and out-of-bounds (`65`) yield `None`.
        for raw_len in [0u8, 0xFFu8, 65u8] {
            let mut v3_flood = v3_directed.clone();
            v3_flood[1 + 34] = raw_len;
            assert_eq!(
                MeshCoreEvent::from_payload(&v3_flood).unwrap(),
                MeshCoreEvent::Contact {
                    public_key: pk,
                    node_type: 1,
                    name: "Pine Ridge".into(),
                    out_path: None,
                },
                "raw_len={raw_len:#x} must map to out_path=None"
            );
        }

        // 4. Short legacy frame (`body.len() < 99`) parses legacy name and sets `out_path = None`.
        let mut short_contact = vec![RESP_CODE_CONTACT];
        short_contact.extend_from_slice(&pk);
        short_contact.push(1);
        short_contact.extend_from_slice(b"OakHall\0");
        assert_eq!(
            MeshCoreEvent::from_payload(&short_contact).unwrap(),
            MeshCoreEvent::Contact {
                public_key: pk,
                node_type: 1,
                name: "OakHall".into(),
                out_path: None,
            }
        );
    }
}
