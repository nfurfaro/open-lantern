//! Standalone Lantern Hub core library and binary.
//!
//! Powered by Spine 5 (`lantern-ops`) + `lantern-meshcore` + `lantern-crypto`.

pub mod fuzzy;
pub mod hub_access;
pub mod kdf;
pub mod lantern_vault;
pub mod ops_hub;
pub mod ops_runtime;
pub mod pack;
pub mod radio_transport;
pub mod vault_container;

use std::time::{SystemTime, UNIX_EPOCH};

/// Minimum plausible wall-clock UTC day (`2026-01-01` = `20,454` days since `1970-01-01`).
///
/// Off-grid single-board computers without an RTC battery (e.g. Raspberry Pi) boot to `1970-01-01`
/// (`0`) or a stale OS image / `fake-hwclock` timestamp after a battery swap. Any wall-clock day
/// below this floor (or behind a Hub's monotonic `committed.epoch_floor`) is treated as an
/// unverified clock (`epoch_day = 0`, `ClockBadge::Unverified` per Spine 5 `C7`).
pub const MIN_PLAUSIBLE_EPOCH_DAY: u32 = 20_454;

/// Sanitize a shell-observed UTC day against [`MIN_PLAUSIBLE_EPOCH_DAY`] and `committed_floor`.
/// Returns `0` (`ClockBadge::Unverified`) whenever the wall clock is uncalibrated or rewound.
pub const fn sanitize_observed_epoch(raw_epoch: u32, committed_floor: u32) -> u32 {
    if raw_epoch < MIN_PLAUSIBLE_EPOCH_DAY || raw_epoch < committed_floor {
        0
    } else {
        raw_epoch
    }
}

/// Coarse monotonic epoch in whole UTC days since 1970-01-01 (shell boundary only; core crates
/// are strictly clockless and receive `current_epoch` as an explicit parameter).
pub fn current_utc_day_epoch() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| (d.as_secs() / 86_400) as u32)
        .unwrap_or(0)
}
