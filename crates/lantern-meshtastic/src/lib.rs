//! Standalone zero-`prost` **Meshtastic USB Serial (`0x94 0xC3`)** codec & POSIX serial driver.
//!
//! Zero workspace dependencies, zero BLE/GUI dependencies, zero `protoc`:
//! - Hardened POSIX `115200 8N1` serial port (`O_NOFOLLOW | O_CLOEXEC`, `S_IFCHR`, `isatty`).
//! - Streaming `0x94 0xC3` framing that recovers cleanly through ASCII boot/debug logs.
//! - Minimal pure-Rust proto3 wire encoder/decoder for `ToRadio`, `FromRadio`, `MeshPacket`,
//!   `MeshtasticData`, `Channel`, `NodeInfo`, `User`, and `AdminMessage.set_channel`.

pub mod meshtastic;
pub mod serial;

pub use meshtastic::{
    AdminMessage, BROADCAST_NODE_NUM, ChannelRole, ChannelSettings, FromRadio, FromRadioPayload,
    LANTERN_MESHTASTIC_CHANNEL_IDX, LANTERN_MESHTASTIC_CHANNEL_NAME, LANTERN_MESHTASTIC_PSK,
    MAX_OWNER_LONG_NAME_BYTES, MAX_OWNER_SHORT_NAME_BYTES, MAX_PROTOBUF_LEN, MeshPacket,
    MeshtasticChannel, MeshtasticData, MeshtasticError, MeshtasticStreamDecoder, MeshtasticUser,
    NodeInfo, PORTNUM_ADMIN_APP, PORTNUM_NODEINFO_APP, PORTNUM_PRIVATE_APP,
    PORTNUM_TEXT_MESSAGE_APP, SERIAL_MAGIC_0, SERIAL_MAGIC_1, ToRadio, decode_mesh_packet,
    encode_mesh_packet, encode_serial_frame,
};
pub use serial::{SerialPort, list_serial_ports};
