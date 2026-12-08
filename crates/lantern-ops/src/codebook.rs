//! 1-byte disaster codebook (`QCode`) for `lantern-ops` (`F1`).
//!
//! Unknown future 1-byte `q_code` values are preserved verbatim via [`QCode::Custom`]
//! so mixed client versions converge identically without rejecting transactions.

use std::cmp::Ordering;
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Compact 1-byte disaster category code carried in Roll Call check-ins and Mutual-Aid posts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QCode {
    /// `0x01` — Medical / medication / first aid (`MED`).
    Med,
    /// `0x02` — Potable water / filtration (`H2O`).
    H2o,
    /// `0x03` — Electrical power / fuel / generator / charging (`PWR`).
    Pwr,
    /// `0x04` — Shelter / warmth / dry beds (`SHL`).
    Shl,
    /// `0x05` — Search & rescue / trapped / welfare check (`SAR`).
    Sar,
    /// `0x06` — Tools / chainsaws / road clearing (`TOOL`).
    Tool,
    /// `0x07` — Hazard / downed power line / flood / fire (`HAZ`).
    Haz,
    /// `0x08` — Communications / radio relay / battery (`COM`).
    Com,
    /// Any other 1-byte code (`0x00` or `0x09..=0xFF`), preserved verbatim per `F1`.
    Custom(u8),
}

impl QCode {
    /// Unspecified / generic code (`0x00`).
    pub const NONE: Self = Self::Custom(0x00);

    /// Decode a raw 1-byte wire value losslessly into a [`QCode`].
    pub const fn from_byte(b: u8) -> Self {
        match b {
            0x01 => Self::Med,
            0x02 => Self::H2o,
            0x03 => Self::Pwr,
            0x04 => Self::Shl,
            0x05 => Self::Sar,
            0x06 => Self::Tool,
            0x07 => Self::Haz,
            0x08 => Self::Com,
            other => Self::Custom(other),
        }
    }

    /// Encode this [`QCode`] back to its exact 1-byte wire value.
    pub const fn to_byte(self) -> u8 {
        match self {
            Self::Med => 0x01,
            Self::H2o => 0x02,
            Self::Pwr => 0x03,
            Self::Shl => 0x04,
            Self::Sar => 0x05,
            Self::Tool => 0x06,
            Self::Haz => 0x07,
            Self::Com => 0x08,
            Self::Custom(b) => b,
        }
    }

    /// Parse a case-insensitive CLI mnemonic (`med`, `h2o`, `pwr`, `shl`, `sar`, `tool`,
    /// `haz`, `com`, `none`) or numeric byte (`0xNN` or decimal `0..=255`).
    pub fn from_mnemonic(s: &str) -> Option<Self> {
        let trimmed = s.trim();
        match trimmed.to_ascii_lowercase().as_str() {
            "none" | "" => Some(Self::NONE),
            "med" | "medical" => Some(Self::Med),
            "h2o" | "water" => Some(Self::H2o),
            "pwr" | "power" => Some(Self::Pwr),
            "shl" | "shelter" => Some(Self::Shl),
            "sar" | "rescue" => Some(Self::Sar),
            "tool" | "tools" | "saw" => Some(Self::Tool),
            "haz" | "hazard" => Some(Self::Haz),
            "com" | "comms" | "radio" => Some(Self::Com),
            other => {
                if let Some(hex) = other.strip_prefix("0x") {
                    u8::from_str_radix(hex, 16).ok().map(Self::from_byte)
                } else {
                    other.parse::<u8>().ok().map(Self::from_byte)
                }
            }
        }
    }

    /// Canonical short uppercase mnemonic for known codes, or `NONE` / `CUSTOM` for custom bytes.
    pub const fn mnemonic(self) -> &'static str {
        match self {
            Self::Med => "MED",
            Self::H2o => "H2O",
            Self::Pwr => "PWR",
            Self::Shl => "SHL",
            Self::Sar => "SAR",
            Self::Tool => "TOOL",
            Self::Haz => "HAZ",
            Self::Com => "COM",
            Self::Custom(0) => "NONE",
            Self::Custom(_) => "CUSTOM",
        }
    }

    /// Human-readable description for TUI and Shelter Hub UI rendering.
    pub const fn description(self) -> &'static str {
        match self {
            Self::Med => "Medical / Medication",
            Self::H2o => "Water / Filtration",
            Self::Pwr => "Power / Fuel",
            Self::Shl => "Shelter / Warmth",
            Self::Sar => "Search & Rescue",
            Self::Tool => "Tools / Road Clearing",
            Self::Haz => "Hazard / Fire / Flood",
            Self::Com => "Comms / Radio Relay",
            Self::Custom(0) => "General",
            Self::Custom(_) => "Custom Code",
        }
    }
}

impl Default for QCode {
    fn default() -> Self {
        Self::NONE
    }
}

impl PartialOrd for QCode {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for QCode {
    fn cmp(&self, other: &Self) -> Ordering {
        self.to_byte().cmp(&other.to_byte())
    }
}

impl fmt::Display for QCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Custom(b) if *b != 0 => write!(f, "Q0x{b:02X}"),
            _ => f.write_str(self.mnemonic()),
        }
    }
}

impl Serialize for QCode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(self.to_byte())
    }
}

impl<'de> Deserialize<'de> for QCode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let b = u8::deserialize(deserializer)?;
        Ok(Self::from_byte(b))
    }
}
