//! Offline Lantern Hall civic info-pack manifest (`PackManifestV1`) and baked core guides.
//!
//! Architecture:
//! - Pure deterministic parser/validator/canonical serializer (`parse_pack_manifest_v1`,
//!   `PackManifestV1::to_canonical_json`) with zero `HashMap`/`HashSet`, zero wall-clock,
//!   and zero ambient RNG.
//! - Imperative directory scanner/builder (`build_pack_manifest_from_dir`) at the CLI shell
//!   boundary for `ops pack pin <dir>`.
//! - Baked Canadian civic setup & official-sheets notice guides compiled in via `include_str!`.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};

use lantern_ops::BlobHash;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Normative `PackManifestV1` schema version.
pub const PACK_MANIFEST_SCHEMA_VERSION: u32 = 1;

/// Canonical filename for a pinned Lantern Hall offline pack manifest.
pub const PACK_MANIFEST_FILENAME: &str = "lantern-pack.json";

/// `BlobPin` kind byte for a signed `PackManifestV1` (`b'P'`).
pub const PACK_MANIFEST_KIND: u8 = 0x50;

/// Maximum number of items allowed in a single `PackManifestV1`.
pub const MAX_PACK_ITEMS: usize = 64;

/// Maximum Unicode scalar value length for pack or item titles.
pub const MAX_PACK_TITLE_CHARS: usize = 80;

/// Maximum Unicode scalar value length for item section labels.
pub const MAX_PACK_SECTION_CHARS: usize = 48;

/// Maximum Unicode scalar value length for safe single filenames.
pub const MAX_PACK_FILENAME_CHARS: usize = 128;

/// Baked plain-language Canadian civic guide on connecting to `Lantern` / `http://10.0.0.1`,
/// verifying/installing `.apk` files, and flashing `.uf2` LoRa radios.
pub const BAKED_CONNECT_AND_SETUP: &str = include_str!("../assets/info/connect-and-setup.txt");

/// Baked notice explaining that municipal emergency and medical guides come from local
/// coordinators sourcing official Public Safety Canada / Health Canada / Canadian Red Cross
/// documents rather than self-authored advice.
pub const BAKED_OFFICIAL_SHEETS_NOTICE: &str =
    include_str!("../assets/info/official-sheets-notice.txt");

/// Static metadata + body for a compiled-in core civic info sheet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BakedInfoSheet {
    pub slug: &'static str,
    pub title: &'static str,
    pub section: &'static str,
    pub body: &'static str,
}

/// Ordered list of baked core civic info sheets served by Lantern Hall hubs.
pub const BAKED_INFO_SHEETS: &[BakedInfoSheet] = &[
    BakedInfoSheet {
        slug: "connect-and-setup",
        title: "Connect, Install & Flash Radio",
        section: "Getting Started",
        body: BAKED_CONNECT_AND_SETUP,
    },
    BakedInfoSheet {
        slug: "official-sheets-notice",
        title: "Official Emergency & Medical Guides",
        section: "Official Guides",
        body: BAKED_OFFICIAL_SHEETS_NOTICE,
    },
];

/// Returns `true` if a pinned blob record represents a Lantern Hall pack manifest.
pub fn is_pack_manifest_pin(kind: u8, filename: &str) -> bool {
    kind == PACK_MANIFEST_KIND && filename == PACK_MANIFEST_FILENAME
}

/// Strict domain classification for a file listed in `PackManifestV1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PackItemKind {
    Apk,
    Uf2,
    Map,
    Guide,
    Other,
}

impl PackItemKind {
    /// Canonical lowercase wire string for this kind.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Apk => "apk",
            Self::Uf2 => "uf2",
            Self::Map => "map",
            Self::Guide => "guide",
            Self::Other => "other",
        }
    }

    /// Parse a canonical lowercase kind string.
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "apk" => Some(Self::Apk),
            "uf2" => Some(Self::Uf2),
            "map" => Some(Self::Map),
            "guide" => Some(Self::Guide),
            "other" => Some(Self::Other),
            _ => None,
        }
    }

    /// Human-readable default hub section for this kind.
    pub const fn default_section(self) -> &'static str {
        match self {
            Self::Apk => "Apps",
            Self::Uf2 => "Radio Firmware",
            Self::Map => "Offline Maps",
            Self::Guide => "Local Guides",
            Self::Other => "Other",
        }
    }

    /// Infer item kind from a file extension (case-insensitive, without leading dot).
    pub fn from_extension(ext: &str) -> Self {
        match ext.to_ascii_lowercase().as_str() {
            "apk" => Self::Apk,
            "uf2" => Self::Uf2,
            "pmtiles" | "mbtiles" => Self::Map,
            "pdf" | "html" | "htm" | "txt" | "md" => Self::Guide,
            _ => Self::Other,
        }
    }
}

/// Validated item entry in a `PackManifestV1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PackItemV1 {
    pub title: String,
    pub section: String,
    pub kind: PackItemKind,
    pub filename: String,
    pub size: u64,
    pub blake3: BlobHash,
}

/// Validated canonical Lantern Hall offline pack manifest (`schema_version == 1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PackManifestV1 {
    pub schema_version: u32,
    pub title: String,
    pub items: Vec<PackItemV1>,
}

/// Output returned by [`build_pack_manifest_from_dir`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltPackManifest {
    pub manifest_hash: BlobHash,
    pub manifest_bytes_len: u64,
    pub manifest_filename: String,
    pub manifest: PackManifestV1,
}

impl BuiltPackManifest {
    /// Destructure into `(manifest_hash, manifest_bytes_len, manifest_filename, manifest)`.
    pub fn into_tuple(self) -> (BlobHash, u64, String, PackManifestV1) {
        (
            self.manifest_hash,
            self.manifest_bytes_len,
            self.manifest_filename,
            self.manifest,
        )
    }
}

/// Typed validation, serialization, and I/O errors for `PackManifestV1`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PackManifestError {
    #[error("invalid pack manifest JSON: {0}")]
    InvalidJson(String),

    #[error(
        "unsupported pack manifest schema_version {0} (expected {PACK_MANIFEST_SCHEMA_VERSION})"
    )]
    UnsupportedSchemaVersion(u32),

    #[error("invalid pack title: {0}")]
    InvalidTitle(String),

    #[error("pack manifest contains {count} items (max {max})")]
    TooManyItems { count: usize, max: usize },

    #[error("invalid item[{index}] title: {reason}")]
    InvalidItemTitle { index: usize, reason: String },

    #[error("invalid item[{index}] section: {reason}")]
    InvalidItemSection { index: usize, reason: String },

    #[error("invalid item[{index}] kind {value:?} (expected apk|uf2|map|guide|other)")]
    InvalidItemKind { index: usize, value: String },

    #[error("invalid item[{index}] filename {filename:?}: {reason}")]
    InvalidItemFilename {
        index: usize,
        filename: String,
        reason: String,
    },

    #[error("invalid item[{index}] blake3 hash {value:?} (expected 64 lowercase hex chars)")]
    InvalidItemHash { index: usize, value: String },

    #[error("duplicate item[{index}] blake3 hash {blake3}")]
    DuplicateItemHash { index: usize, blake3: String },

    #[error("failed to serialize canonical pack manifest: {0}")]
    SerializeFailed(String),

    #[error("pack I/O error at {path}: {message}")]
    Io { path: PathBuf, message: String },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPackManifestV1 {
    schema_version: u32,
    title: String,
    items: Vec<RawPackItemV1>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPackItemV1 {
    title: String,
    section: String,
    kind: String,
    filename: String,
    size: u64,
    blake3: String,
}

fn validate_text_field(value: &str, max_chars: usize) -> Result<(), String> {
    if value.trim().is_empty() {
        return Err("must not be empty".to_string());
    }
    let char_count = value.chars().count();
    if char_count > max_chars {
        return Err(format!("exceeds {max_chars} chars (got {char_count})"));
    }
    if value.chars().any(char::is_control) {
        return Err("must not contain control characters".to_string());
    }
    Ok(())
}

/// Validate a single safe filename with zero path traversal or percent-encoding tricks.
pub fn validate_safe_filename(filename: &str) -> Result<(), String> {
    if filename.is_empty() {
        return Err("must not be empty".to_string());
    }
    let char_count = filename.chars().count();
    if char_count > MAX_PACK_FILENAME_CHARS {
        return Err(format!(
            "exceeds {MAX_PACK_FILENAME_CHARS} chars (got {char_count})"
        ));
    }
    if filename == "." || filename == ".." || filename.contains("..") {
        return Err("must not contain path traversal ('..') or '.'".to_string());
    }
    if filename.contains('/') || filename.contains('\\') {
        return Err("must be a single filename without path separators".to_string());
    }
    if filename.contains('%') {
        return Err("must not contain '%'".to_string());
    }
    if filename.chars().any(char::is_control) {
        return Err("must not contain control characters".to_string());
    }
    Ok(())
}

fn parse_lowercase_blake3(value: &str) -> Option<BlobHash> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    BlobHash::from_hex(value).ok()
}

/// Pure deterministic parser for canonical `PackManifestV1` JSON bytes.
///
/// Parses untrusted input once at the shell boundary into validated domain types.
pub fn parse_pack_manifest_v1(bytes: &[u8]) -> Result<PackManifestV1, PackManifestError> {
    let raw: RawPackManifestV1 =
        serde_json::from_slice(bytes).map_err(|e| PackManifestError::InvalidJson(e.to_string()))?;

    if raw.schema_version != PACK_MANIFEST_SCHEMA_VERSION {
        return Err(PackManifestError::UnsupportedSchemaVersion(
            raw.schema_version,
        ));
    }

    validate_text_field(&raw.title, MAX_PACK_TITLE_CHARS)
        .map_err(PackManifestError::InvalidTitle)?;

    if raw.items.len() > MAX_PACK_ITEMS {
        return Err(PackManifestError::TooManyItems {
            count: raw.items.len(),
            max: MAX_PACK_ITEMS,
        });
    }

    let mut seen_hashes = BTreeSet::new();
    let mut items = Vec::with_capacity(raw.items.len());

    for (index, item) in raw.items.into_iter().enumerate() {
        validate_text_field(&item.title, MAX_PACK_TITLE_CHARS)
            .map_err(|reason| PackManifestError::InvalidItemTitle { index, reason })?;

        validate_text_field(&item.section, MAX_PACK_SECTION_CHARS)
            .map_err(|reason| PackManifestError::InvalidItemSection { index, reason })?;

        let kind = PackItemKind::parse_str(&item.kind).ok_or_else(|| {
            PackManifestError::InvalidItemKind {
                index,
                value: item.kind.clone(),
            }
        })?;

        validate_safe_filename(&item.filename).map_err(|reason| {
            PackManifestError::InvalidItemFilename {
                index,
                filename: item.filename.clone(),
                reason,
            }
        })?;

        let blake3 = parse_lowercase_blake3(&item.blake3).ok_or_else(|| {
            PackManifestError::InvalidItemHash {
                index,
                value: item.blake3.clone(),
            }
        })?;

        if !seen_hashes.insert(blake3) {
            return Err(PackManifestError::DuplicateItemHash {
                index,
                blake3: blake3.to_hex(),
            });
        }

        items.push(PackItemV1 {
            title: item.title,
            section: item.section,
            kind,
            filename: item.filename,
            size: item.size,
            blake3,
        });
    }

    Ok(PackManifestV1 {
        schema_version: raw.schema_version,
        title: raw.title,
        items,
    })
}

impl PackManifestV1 {
    /// Validate all invariants on an in-memory `PackManifestV1`.
    pub fn validate(&self) -> Result<(), PackManifestError> {
        if self.schema_version != PACK_MANIFEST_SCHEMA_VERSION {
            return Err(PackManifestError::UnsupportedSchemaVersion(
                self.schema_version,
            ));
        }
        validate_text_field(&self.title, MAX_PACK_TITLE_CHARS)
            .map_err(PackManifestError::InvalidTitle)?;
        if self.items.len() > MAX_PACK_ITEMS {
            return Err(PackManifestError::TooManyItems {
                count: self.items.len(),
                max: MAX_PACK_ITEMS,
            });
        }

        let mut seen_hashes = BTreeSet::new();
        for (index, item) in self.items.iter().enumerate() {
            validate_text_field(&item.title, MAX_PACK_TITLE_CHARS)
                .map_err(|reason| PackManifestError::InvalidItemTitle { index, reason })?;
            validate_text_field(&item.section, MAX_PACK_SECTION_CHARS)
                .map_err(|reason| PackManifestError::InvalidItemSection { index, reason })?;
            validate_safe_filename(&item.filename).map_err(|reason| {
                PackManifestError::InvalidItemFilename {
                    index,
                    filename: item.filename.clone(),
                    reason,
                }
            })?;
            if !seen_hashes.insert(item.blake3) {
                return Err(PackManifestError::DuplicateItemHash {
                    index,
                    blake3: item.blake3.to_hex(),
                });
            }
        }
        Ok(())
    }

    /// Serialize this manifest into deterministic canonical JSON bytes.
    pub fn to_canonical_json(&self) -> Result<Vec<u8>, PackManifestError> {
        self.validate()?;
        serde_json::to_vec(self).map_err(|e| PackManifestError::SerializeFailed(e.to_string()))
    }
}

fn infer_human_title(filename: &str) -> String {
    let stem = Path::new(filename)
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(filename);

    let mut words = Vec::new();
    for raw_word in stem.split(['-', '_', ' ']) {
        if raw_word.is_empty() {
            continue;
        }
        let mut chars = raw_word.chars();
        if let Some(first) = chars.next() {
            let mut word = String::new();
            for c in first.to_uppercase() {
                word.push(c);
            }
            word.push_str(chars.as_str());
            words.push(word);
        }
    }

    let candidate = if words.is_empty() {
        filename.to_string()
    } else {
        words.join(" ")
    };

    let truncated: String = candidate.chars().take(MAX_PACK_TITLE_CHARS).collect();
    if truncated.trim().is_empty() {
        filename.chars().take(MAX_PACK_TITLE_CHARS).collect()
    } else {
        truncated
    }
}

fn hash_regular_file(path: &Path) -> Result<(BlobHash, u64), PackManifestError> {
    let file = File::open(path).map_err(|e| PackManifestError::Io {
        path: path.to_path_buf(),
        message: e.to_string(),
    })?;
    let mut reader = BufReader::new(file);
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 16 * 1024];
    let mut total_bytes: u64 = 0;

    loop {
        let n = reader.read(&mut buf).map_err(|e| PackManifestError::Io {
            path: path.to_path_buf(),
            message: e.to_string(),
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total_bytes = total_bytes.saturating_add(n as u64);
    }

    Ok((
        BlobHash::from_bytes(*hasher.finalize().as_bytes()),
        total_bytes,
    ))
}

/// Scan regular files in `dir`, build a deterministic `PackManifestV1`, write canonical
/// `lantern-pack.json` into `dir`, and return the built manifest and its hash/length.
///
/// Skips `lantern-pack.json`, hidden dotfiles (leading `.`), subdirectories, and non-regular
/// entries. Items are sorted deterministically by `(section, filename)`.
pub fn build_pack_manifest_from_dir(
    dir: &Path,
    title: &str,
) -> Result<BuiltPackManifest, PackManifestError> {
    validate_text_field(title, MAX_PACK_TITLE_CHARS).map_err(PackManifestError::InvalidTitle)?;

    let entries = fs::read_dir(dir).map_err(|e| PackManifestError::Io {
        path: dir.to_path_buf(),
        message: e.to_string(),
    })?;

    let mut discovered: Vec<(String, PathBuf)> = Vec::new();
    for entry_res in entries {
        let entry = entry_res.map_err(|e| PackManifestError::Io {
            path: dir.to_path_buf(),
            message: e.to_string(),
        })?;
        let file_type = entry.file_type().map_err(|e| PackManifestError::Io {
            path: entry.path(),
            message: e.to_string(),
        })?;
        if !file_type.is_file() {
            continue;
        }

        let os_name = entry.file_name();
        let Some(filename) = os_name.to_str() else {
            return Err(PackManifestError::InvalidItemFilename {
                index: discovered.len(),
                filename: os_name.to_string_lossy().into_owned(),
                reason: "filename must be valid UTF-8".to_string(),
            });
        };

        if filename == PACK_MANIFEST_FILENAME || filename.starts_with('.') {
            continue;
        }

        discovered.push((filename.to_string(), entry.path()));
    }

    // Pre-sort by filename so error indices are deterministic across filesystems.
    discovered.sort_by(|a, b| a.0.cmp(&b.0));

    if discovered.len() > MAX_PACK_ITEMS {
        return Err(PackManifestError::TooManyItems {
            count: discovered.len(),
            max: MAX_PACK_ITEMS,
        });
    }

    let mut items = Vec::with_capacity(discovered.len());
    for (index, (filename, path)) in discovered.into_iter().enumerate() {
        validate_safe_filename(&filename).map_err(|reason| {
            PackManifestError::InvalidItemFilename {
                index,
                filename: filename.clone(),
                reason,
            }
        })?;

        let (blake3, size) = hash_regular_file(&path)?;
        let ext = Path::new(&filename)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("");
        let kind = PackItemKind::from_extension(ext);
        let section = kind.default_section().to_string();
        let item_title = infer_human_title(&filename);

        items.push(PackItemV1 {
            title: item_title,
            section,
            kind,
            filename,
            size,
            blake3,
        });
    }

    items.sort_by(|a, b| {
        a.section
            .cmp(&b.section)
            .then_with(|| a.filename.cmp(&b.filename))
    });

    let manifest = PackManifestV1 {
        schema_version: PACK_MANIFEST_SCHEMA_VERSION,
        title: title.to_string(),
        items,
    };

    let canonical_bytes = manifest.to_canonical_json()?;
    let manifest_hash = BlobHash::hash_bytes(&canonical_bytes);
    let manifest_bytes_len = canonical_bytes.len() as u64;

    let manifest_path = dir.join(PACK_MANIFEST_FILENAME);
    fs::write(&manifest_path, &canonical_bytes).map_err(|e| PackManifestError::Io {
        path: manifest_path,
        message: e.to_string(),
    })?;

    Ok(BuiltPackManifest {
        manifest_hash,
        manifest_bytes_len,
        manifest_filename: PACK_MANIFEST_FILENAME.to_string(),
        manifest,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn sample_hash(seed: u8) -> BlobHash {
        BlobHash::from_bytes([seed; 32])
    }

    fn sample_manifest() -> PackManifestV1 {
        PackManifestV1 {
            schema_version: 1,
            title: "Pine Ridge Winter Pack".to_string(),
            items: vec![
                PackItemV1 {
                    title: "Lantern Android App".to_string(),
                    section: "Apps".to_string(),
                    kind: PackItemKind::Apk,
                    filename: "lantern-v2.apk".to_string(),
                    size: 4_200_000,
                    blake3: sample_hash(0x11),
                },
                PackItemV1 {
                    title: "Municipal Warming Centres".to_string(),
                    section: "Local Guides".to_string(),
                    kind: PackItemKind::Guide,
                    filename: "warming-centres.pdf".to_string(),
                    size: 12_345,
                    blake3: sample_hash(0x22),
                },
            ],
        }
    }

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "bf-pack-test-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn valid_manifest_canonical_roundtrip() {
        let manifest = sample_manifest();
        let bytes1 = manifest.to_canonical_json().expect("serialize");
        let bytes2 = manifest
            .to_canonical_json()
            .expect("deterministic serialize");
        assert_eq!(bytes1, bytes2);

        let parsed = parse_pack_manifest_v1(&bytes1).expect("parse roundtrip");
        assert_eq!(parsed, manifest);
    }

    #[test]
    fn rejects_bad_schema_version() {
        let json = br#"{
            "schema_version": 2,
            "title": "Pine Ridge Winter Pack",
            "items": []
        }"#;
        let err = parse_pack_manifest_v1(json).expect_err("must reject schema v2");
        assert_eq!(err, PackManifestError::UnsupportedSchemaVersion(2));
    }

    #[test]
    fn rejects_traversal_and_unsafe_filenames() {
        let hash = sample_hash(0xaa).to_hex();
        let bad_names = [
            "../etc/passwd",
            "a/b",
            "a\\b",
            "%2e%2e",
            "..",
            ".",
            "foo..bar.pdf",
            "",
            "bad\nname.pdf",
        ];

        for bad in bad_names {
            let payload = serde_json::json!({
                "schema_version": 1,
                "title": "Pine Ridge Winter Pack",
                "items": [{
                    "title": "Bad File",
                    "section": "Local Guides",
                    "kind": "guide",
                    "filename": bad,
                    "size": 10,
                    "blake3": hash,
                }]
            });
            let bytes = serde_json::to_vec(&payload).expect("json");
            let err =
                parse_pack_manifest_v1(&bytes).expect_err(&format!("must reject filename {bad:?}"));
            assert!(
                matches!(err, PackManifestError::InvalidItemFilename { index: 0, .. }),
                "unexpected error for {bad:?}: {err:?}"
            );
        }
    }

    #[test]
    fn rejects_bad_blake3_hex() {
        let bad_hashes = [
            "abcd",
            "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ];

        for bad in bad_hashes {
            let payload = serde_json::json!({
                "schema_version": 1,
                "title": "Pine Ridge Winter Pack",
                "items": [{
                    "title": "Guide",
                    "section": "Local Guides",
                    "kind": "guide",
                    "filename": "guide.pdf",
                    "size": 10,
                    "blake3": bad,
                }]
            });
            let bytes = serde_json::to_vec(&payload).expect("json");
            let err =
                parse_pack_manifest_v1(&bytes).expect_err(&format!("must reject hash {bad:?}"));
            assert!(
                matches!(err, PackManifestError::InvalidItemHash { index: 0, .. }),
                "unexpected error for {bad:?}: {err:?}"
            );
        }
    }

    #[test]
    fn rejects_duplicate_blake3_hashes() {
        let dup_hash = sample_hash(0x42).to_hex();
        let payload = serde_json::json!({
            "schema_version": 1,
            "title": "Pine Ridge Winter Pack",
            "items": [
                {
                    "title": "Guide One",
                    "section": "Local Guides",
                    "kind": "guide",
                    "filename": "guide-1.pdf",
                    "size": 100,
                    "blake3": dup_hash,
                },
                {
                    "title": "Guide Two",
                    "section": "Local Guides",
                    "kind": "guide",
                    "filename": "guide-2.pdf",
                    "size": 100,
                    "blake3": dup_hash,
                }
            ]
        });
        let bytes = serde_json::to_vec(&payload).expect("json");
        let err = parse_pack_manifest_v1(&bytes).expect_err("must reject duplicate hash");
        assert!(matches!(
            err,
            PackManifestError::DuplicateItemHash { index: 1, .. }
        ));
    }

    #[test]
    fn rejects_more_than_64_items() {
        let mut items = Vec::with_capacity(MAX_PACK_ITEMS + 1);
        for i in 0..=MAX_PACK_ITEMS {
            let hash = BlobHash::hash_bytes(format!("item-{i}").as_bytes()).to_hex();
            items.push(serde_json::json!({
                "title": format!("Item {i}"),
                "section": "Local Guides",
                "kind": "guide",
                "filename": format!("item-{i}.txt"),
                "size": 10,
                "blake3": hash,
            }));
        }
        let payload = serde_json::json!({
            "schema_version": 1,
            "title": "Too Big Pack",
            "items": items,
        });
        let bytes = serde_json::to_vec(&payload).expect("json");
        let err = parse_pack_manifest_v1(&bytes).expect_err("must reject >64 items");
        assert_eq!(
            err,
            PackManifestError::TooManyItems {
                count: MAX_PACK_ITEMS + 1,
                max: MAX_PACK_ITEMS,
            }
        );
    }

    #[test]
    fn build_pack_manifest_from_dir_scans_sorts_and_writes_canonical_json() {
        let dir = make_temp_dir("build");

        fs::write(
            dir.join("warming-centres.pdf"),
            b"pine ridge warming centres",
        )
        .unwrap();
        fs::write(dir.join("lantern-android.apk"), b"apk-binary-bytes").unwrap();
        fs::write(dir.join("wio-l1-pro.uf2"), b"uf2-firmware-bytes").unwrap();
        fs::write(dir.join("pine_ridge.pmtiles"), b"map-tile-bytes").unwrap();
        fs::write(dir.join("checksums.bin"), b"misc-bytes").unwrap();
        // Should be skipped:
        fs::write(dir.join(".DS_Store"), b"hidden").unwrap();
        fs::write(dir.join(PACK_MANIFEST_FILENAME), b"stale manifest").unwrap();
        fs::create_dir(dir.join("nested-subdir")).unwrap();

        let built = build_pack_manifest_from_dir(&dir, "Pine Ridge Winter Pack")
            .expect("build manifest from dir");

        assert_eq!(built.manifest_filename, PACK_MANIFEST_FILENAME);
        assert_eq!(built.manifest.schema_version, 1);
        assert_eq!(built.manifest.title, "Pine Ridge Winter Pack");

        // Verify deterministic sort by (section, filename):
        // Apps -> Local Guides -> Offline Maps -> Other -> Radio Firmware
        let summary: Vec<(&str, &str, PackItemKind, &str)> = built
            .manifest
            .items
            .iter()
            .map(|i| {
                (
                    i.section.as_str(),
                    i.filename.as_str(),
                    i.kind,
                    i.title.as_str(),
                )
            })
            .collect();
        assert_eq!(
            summary,
            vec![
                (
                    "Apps",
                    "lantern-android.apk",
                    PackItemKind::Apk,
                    "Lantern Android"
                ),
                (
                    "Local Guides",
                    "warming-centres.pdf",
                    PackItemKind::Guide,
                    "Warming Centres"
                ),
                (
                    "Offline Maps",
                    "pine_ridge.pmtiles",
                    PackItemKind::Map,
                    "Pine Ridge"
                ),
                ("Other", "checksums.bin", PackItemKind::Other, "Checksums"),
                (
                    "Radio Firmware",
                    "wio-l1-pro.uf2",
                    PackItemKind::Uf2,
                    "Wio L1 Pro"
                ),
            ]
        );

        // Verify written file matches returned hash, length, and parses cleanly.
        let disk_bytes = fs::read(dir.join(PACK_MANIFEST_FILENAME)).expect("read manifest");
        assert_eq!(disk_bytes.len() as u64, built.manifest_bytes_len);
        assert_eq!(BlobHash::hash_bytes(&disk_bytes), built.manifest_hash);
        let parsed = parse_pack_manifest_v1(&disk_bytes).expect("parse written manifest");
        assert_eq!(parsed, built.manifest);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn is_pack_manifest_pin_matches_kind_and_filename() {
        assert!(is_pack_manifest_pin(
            PACK_MANIFEST_KIND,
            PACK_MANIFEST_FILENAME
        ));
        assert!(!is_pack_manifest_pin(0x01, PACK_MANIFEST_FILENAME));
        assert!(!is_pack_manifest_pin(PACK_MANIFEST_KIND, "other.json"));
    }

    #[test]
    fn baked_civic_sheets_meet_canadian_and_no_qr_invariants() {
        assert_eq!(BAKED_INFO_SHEETS.len(), 2);
        for sheet in BAKED_INFO_SHEETS {
            assert!(!sheet.body.trim().is_empty());
            let lower = sheet.body.to_ascii_lowercase();
            assert!(
                !lower.contains("qr code"),
                "no QR codes in print: {}",
                sheet.slug
            );
            assert!(
                !lower.contains("county"),
                "use Canadian municipality/region/province: {}",
                sheet.slug
            );
        }
        assert!(BAKED_CONNECT_AND_SETUP.contains("  Lantern\n"));
        assert!(BAKED_CONNECT_AND_SETUP.contains("http://10.0.0.1"));
        assert!(BAKED_OFFICIAL_SHEETS_NOTICE.contains("Public Safety Canada"));
        assert!(BAKED_OFFICIAL_SHEETS_NOTICE.contains("Health Canada"));
        assert!(BAKED_OFFICIAL_SHEETS_NOTICE.contains("Canadian Red Cross"));
    }
}
