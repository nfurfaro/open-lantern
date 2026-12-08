//! Pure-Rust **MeshCore Companion** serial protocol codec and POSIX USB-C serial driver (`lantern-meshcore`).
//!
//! Provides two focused, dependency-minimal modules for stock MeshCore Companion radios
//! (`nRF52840 + SX1262`, e.g., Seeed Wio Tracker L1 Pro, LilyGO T-Echo):
//! 1. [`meshcore`] — Companion serial binary framing (`0x3C`/`0x3E`), command encoding,
//!    event decoding, and streaming USB-CDC resynchronization (`MeshCoreStreamDecoder`).
//! 2. [`serial`] — Hardened POSIX `termios` (`libc`) 115200 8N1 USB-C serial driver
//!    (`O_NOFOLLOW | O_CLOEXEC`, `S_IFCHR` + `isatty` verification) and port discovery.

pub mod meshcore;
pub mod serial;

use thiserror::Error;

/// Errors returned by `lantern-meshcore` framing and protocol codecs.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum MeshCoreError {
    #[error("malformed frame or protocol packet: {0}")]
    MalformedFrame(&'static str),
    #[error("payload of {len} bytes exceeds transport MTU {max}")]
    PayloadTooLarge { len: usize, max: usize },
}
