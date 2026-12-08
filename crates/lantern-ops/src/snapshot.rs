//! Deterministic canonical WAL snapshot serialization + keyed BLAKE3 MAC (`P4`, `P6`).
//!
//! Binary layout:
//! - `[0..6]`: Magic `"BFOPS1"`
//! - `[6..10]`: `u32` LE payload length
//! - `[10..10+len]`: Canonical JSON of `{ committed, blocked_latch }` (all maps/sets are `BTree*`)
//! - `[10+len..42+len]`: 32-byte keyed BLAKE3 MAC over `[0..10+len]` using
//!   `mac_key = derive_key("blackfeather-v2-ops-state-mac", &[vault_secret])`

use std::collections::BTreeSet;

use lantern_crypto::derive_key;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroize;

use crate::engine::{CommittedOpsStore, OpsConfig, OpsState};
use crate::types::{DOMAIN_V2_OPS_STATE_MAC, PeerId};

/// Snapshot format magic bytes (`BFOPS1` = Blackfeather Ops v1).
pub const SNAPSHOT_MAGIC: &[u8; 6] = b"BFOPS1";
/// Length of the trailing keyed BLAKE3 MAC in bytes.
pub const SNAPSHOT_MAC_LEN: usize = 32;
/// Header length (`6B magic + 4B u32 LE payload_len`).
pub const SNAPSHOT_HEADER_LEN: usize = 10;
/// Maximum allowed snapshot payload length (`4 MiB` safety cap against malformed files).
pub const MAX_SNAPSHOT_PAYLOAD_LEN: usize = 4 * 1024 * 1024;

/// Errors returned by WAL snapshot sealing or verification.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SnapshotError {
    #[error("snapshot too short ({actual} bytes)")]
    Truncated { actual: usize },
    #[error("invalid snapshot magic header")]
    BadMagic,
    #[error("snapshot length mismatch: header declares {declared} bytes, got {actual}")]
    LengthMismatch { declared: usize, actual: usize },
    #[error("snapshot payload exceeds maximum allowed size")]
    PayloadTooLarge,
    #[error("snapshot MAC verification failed (tampered or wrong vault secret)")]
    MacMismatch,
    #[error("snapshot canonical serialization failed: {0}")]
    EncodeFailed(String),
    #[error("snapshot canonical deserialization failed: {0}")]
    DecodeFailed(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PersistedOpsSnapshot {
    committed: CommittedOpsStore,
    blocked_latch: BTreeSet<PeerId>,
}

fn compute_snapshot_mac(vault_secret: &[u8; 32], authenticated_bytes: &[u8]) -> blake3::Hash {
    let mut mac_key = derive_key(DOMAIN_V2_OPS_STATE_MAC, &[vault_secret]);
    let mut hasher = blake3::Hasher::new_keyed(&mac_key);
    hasher.update(authenticated_bytes);
    let digest = hasher.finalize();
    mac_key.zeroize();
    digest
}

/// Seal the exact state delta that must be durably persisted when `OpsEffect::PersistOpsDelta` fires.
///
/// If `state.staged` is `Some(sd)`, seals `sd.next_store` together with `state.blocked_latch`;
/// otherwise seals `state.committed` and `state.blocked_latch`.
pub fn seal_pending_snapshot(
    state: &OpsState,
    vault_secret: &[u8; 32],
) -> Result<Vec<u8>, SnapshotError> {
    match &state.staged {
        Some(sd) => seal_committed_snapshot(&sd.next_store, &state.blocked_latch, vault_secret),
        None => seal_committed_snapshot(&state.committed, &state.blocked_latch, vault_secret),
    }
}

/// Seal a committed `(CommittedOpsStore, blocked_latch)` pair into a deterministic MAC-authenticated byte vector.
pub fn seal_committed_snapshot(
    committed: &CommittedOpsStore,
    blocked_latch: &BTreeSet<PeerId>,
    vault_secret: &[u8; 32],
) -> Result<Vec<u8>, SnapshotError> {
    let payload = serde_json::to_vec(&PersistedOpsSnapshot {
        committed: committed.clone(),
        blocked_latch: blocked_latch.clone(),
    })
    .map_err(|e| SnapshotError::EncodeFailed(e.to_string()))?;

    if payload.len() > MAX_SNAPSHOT_PAYLOAD_LEN {
        return Err(SnapshotError::PayloadTooLarge);
    }

    let len_u32 = u32::try_from(payload.len()).map_err(|_| SnapshotError::PayloadTooLarge)?;
    let mut out = Vec::with_capacity(SNAPSHOT_HEADER_LEN + payload.len() + SNAPSHOT_MAC_LEN);
    out.extend_from_slice(SNAPSHOT_MAGIC);
    out.extend_from_slice(&len_u32.to_le_bytes());
    out.extend_from_slice(&payload);

    let mac = compute_snapshot_mac(vault_secret, &out);
    out.extend_from_slice(mac.as_bytes());
    Ok(out)
}

/// Verify the keyed BLAKE3 MAC in constant time and restore an [`OpsState`] with `staged = None`.
pub fn open_snapshot(
    bytes: &[u8],
    vault_secret: &[u8; 32],
    config: OpsConfig,
) -> Result<OpsState, SnapshotError> {
    if bytes.len() < SNAPSHOT_HEADER_LEN + SNAPSHOT_MAC_LEN {
        return Err(SnapshotError::Truncated {
            actual: bytes.len(),
        });
    }
    if &bytes[..6] != SNAPSHOT_MAGIC {
        return Err(SnapshotError::BadMagic);
    }
    let declared = u32::from_le_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]) as usize;
    if declared > MAX_SNAPSHOT_PAYLOAD_LEN {
        return Err(SnapshotError::PayloadTooLarge);
    }
    let expected_total = SNAPSHOT_HEADER_LEN + declared + SNAPSHOT_MAC_LEN;
    if bytes.len() != expected_total {
        return Err(SnapshotError::LengthMismatch {
            declared,
            actual: bytes.len() - SNAPSHOT_HEADER_LEN - SNAPSHOT_MAC_LEN,
        });
    }

    let auth_slice = &bytes[..SNAPSHOT_HEADER_LEN + declared];
    let mut stored_mac_bytes = [0u8; SNAPSHOT_MAC_LEN];
    stored_mac_bytes.copy_from_slice(&bytes[SNAPSHOT_HEADER_LEN + declared..]);

    let expected_mac = compute_snapshot_mac(vault_secret, auth_slice);
    // `blake3::Hash::eq` performs constant-time comparison.
    if expected_mac != blake3::Hash::from_bytes(stored_mac_bytes) {
        return Err(SnapshotError::MacMismatch);
    }

    let persisted: PersistedOpsSnapshot =
        serde_json::from_slice(&bytes[SNAPSHOT_HEADER_LEN..SNAPSHOT_HEADER_LEN + declared])
            .map_err(|e| SnapshotError::DecodeFailed(e.to_string()))?;

    Ok(OpsState {
        config,
        committed: persisted.committed,
        blocked_latch: persisted.blocked_latch,
        staged: None,
    })
}
