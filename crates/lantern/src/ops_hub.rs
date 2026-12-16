//! Zero-JS Shelter Wi-Fi Hub (`blackfeather ops hub`, `OPS-WP5`).
//!
//! Pure `tokio::net::TcpListener` HTTP/1.1 server:
//! - Strict `<= 8,192`-byte HTTP request size cap (`413 Payload Too Large`).
//! - Per-IP token-bucket rate limiter (`429 Too Many Requests`).
//! - Form CSRF nonce validation (`403 Forbidden` on missing/invalid nonce).
//! - ZERO JavaScript, HTML-escaping all untrusted user input. A first visit to `GET /`
//!   (page + stylesheet + logo + radar) fits [`FIRST_LOAD_BUDGET_BYTES`] on the wire:
//!   every list on the overview is count-capped and text bodies are gzip-encoded when the
//!   client accepts it. Filtering and search are plain `GET` query strings (`/roll?s=help&q=jo`).
//! - `GET /blob/<blake3_hex>` serves files from `--blob-dir` ONLY when
//!   `BlobPinView.trust == TrustBadge::Verified` (`C6`) AND streaming BLAKE3 matches
//!   the pinned 32-byte digest (rejects quarantined, unpinned, path-traversal, or
//!   hash-mismatched files with `403`/`404`).
//! - Stock Meshtastic/MeshCore plain-text bridge parser (`parse_stock_radio_ops_text`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::net::{IpAddr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use lantern_crypto::{derive_key, derive_pq_channel_mac_key};
use lantern_meshcore::meshcore::{
    LANTERN_HASHTAG_CHANNEL, LANTERN_HASHTAG_SECRET, MAX_RAW_PAYLOAD_LEN, MeshCoreCommand,
    MeshCoreEvent, MeshCoreStreamDecoder,
};
use lantern_meshcore::serial::SerialPort;
use lantern_ops::{
    BlobHash, BoardKey, ChannelAuthMode, CheckInView, ClearQuarantineAction, ClockBadge, FlockTag,
    GeoPoint, HubBeaconV1, HubLinkGrantV1, MAX_ASSIGNED_UNIT_LEN, MAX_BLOB_FILENAME_LEN,
    MAX_BULLETIN_LEN, MAX_GUEST_HANDLE_LEN, MAX_GUEST_NOTE_LEN, MAX_POST_BODY_LEN,
    MAX_POST_CONTACT_LEN, MAX_POST_PLACE_LEN, MAX_TEAM_CALLSIGN_LEN, MAX_TEAM_SECTOR_LEN,
    OPS_TAG_PQ_AUTH_V1, OpHash, OpsAtom, OpsAtomWire, OpsConfig, OpsEvent, OpsHalfReassembler,
    OpsState, OpsWireFrame, PeerId, PostKind, PostLifecycleView, PostView, PqBurnRevocationV1,
    ProjectedView, QCode, RosterVouchV1, SignedOpsTxV1, SubjectKey, TaskState, TeamKey, TrustBadge,
    Urgency, WelfareStatus, bucket_index, compute_repair_ops, compute_repair_pq_burns,
    compute_sub_bucket_repair_ops, compute_sub_bucket_repair_pq_burns, compute_sync_digest,
    compute_sync_sub_digest, decode_wire_frame_with_auth, deterministic_link_winner_with_peers,
    encode_tx_for_mtu_pq, hub_sas_words, open_pq_auth_frame, seal_pq_auth_frame,
};
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Notify;

use crate::current_utc_day_epoch;
use crate::fuzzy::{Score, fuzzy_score};
use crate::hub_access::{
    BROWSER_COOKIE, BROWSER_COOKIE_MAX_AGE_SECS, CloseRights, CookieSecret, DESK_COOKIE,
    DESK_SESSION_TTL, DeskAccess, DeskLogin, DeskPin, Fingerprint, GuestOrigin, GuestRows,
    HubCookies, HubTheme, OwnerFileError, PostOwners, SameSite, Viewer, expire_cookie, handle_key,
    set_cookie, set_theme_cookie,
};
pub use crate::lantern_vault::LanternPeerInvite;
use crate::lantern_vault::{
    LanternVault, LanternVaultPersistence, humanize_channel_name, truncate_petname,
    validate_peer_key_and_prefix8,
};
use crate::ops_runtime::{
    HubFreshness, HubTelemetry, OpsPersistence, OpsRuntime, OpsRuntimeError, hub_freshness,
    parse_qcode, parse_task_state, parse_urgency, parse_welfare_status,
};
use crate::pack::{
    self, BAKED_INFO_SHEETS, PackManifestV1, is_pack_manifest_pin, parse_pack_manifest_v1,
};
use crate::sanitize_observed_epoch;
use crate::vault_container::{VaultFileLock, VaultSessionKey, sync_parent_dir};

/// Maximum accepted raw HTTP/1.1 request size for general guest routes (`<= 8,192` bytes).
pub const MAX_REQUEST_BYTES: usize = 8_192;

/// Maximum accepted HTTP/1.1 request size for authenticated Desk `.bfferry` bundle uploads (`256 KiB`).
pub const MAX_DESK_FERRY_REQUEST_BYTES: usize = 256 * 1024;

/// Suppression window for identical stock-radio `NEED`/`OFFER` echoes across multiple repeaters on one Hub.
pub const RADIO_AID_ECHO_TTL: Duration = Duration::from_secs(180);

/// Wire-byte budget for a first visit to `GET /`: page + `/s.css` + `/logo.jpg` + `/radar.svg`,
/// gzip-encoded. ~16 KB is roughly what a server sends in its first TCP flight (10 x MSS), so
/// a cold load completes in one round trip even on a congested shelter Wi-Fi.
pub const FIRST_LOAD_BUDGET_BYTES: usize = 16_384;

/// Roll Call tiles shown on `GET /` (HELP sorts first); the rest live on `GET /roll`.
pub const OVERVIEW_MAX_TILES: usize = 48;

/// Board posts shown on `GET /` (unanswered NEED sorts first); the rest live on `GET /board`.
pub const OVERVIEW_MAX_POSTS: usize = 12;

/// Verified files shown on `GET /`; the rest live on `GET /info`.
pub const OVERVIEW_MAX_FILES: usize = 6;

/// Bodies smaller than this are sent uncompressed (gzip framing would not pay for itself).
const GZIP_MIN_BYTES: usize = 512;

/// Default per-IP rate-limiter burst capacity.
pub const DEFAULT_RATE_LIMIT_BURST: f64 = 24.0;

/// Default per-IP rate-limiter steady refill rate (requests per second).
pub const DEFAULT_RATE_LIMIT_REFILL_PER_SEC: f64 = 4.0;

/// Maximum tracked IPs in the per-IP rate-limiter map (bounds memory under spoofed floods).
const MAX_TRACKED_IPS: usize = 1024;

/// Maximum concurrent HTTP sockets accepted from a single client IP (`H-6` Slowloris defense).
const MAX_CONCURRENT_CONNS_PER_IP: usize = 12;

/// Strict deadline to finish receiving HTTP request headers (`H-6` Slowloris defense).
const HEADER_READ_TIMEOUT: Duration = Duration::from_millis(1_500);

/// Strict zero-JS Content-Security-Policy applied to HTML pages and `/radar.svg` (`L-3`).
pub const CSP_VALUE: &str = "default-src 'none'; style-src 'self' 'unsafe-inline'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";

/// Derive the cookieless bootstrap CSRF token (`32` hex chars) from a Hub's private `csrf_secret`.
pub fn csrf_token_anon(secret: &[u8; 32]) -> String {
    let d = derive_key("lantern-v2-csrf-anon", &[secret]);
    hex::encode(&d[..16])
}

/// Derive a `bf_id`-bound guest CSRF token (`32` hex chars).
pub fn csrf_token_guest(secret: &[u8; 32], browser_fp: Fingerprint) -> String {
    let d = derive_key("lantern-v2-csrf-guest", &[secret, browser_fp.as_bytes()]);
    hex::encode(&d[..16])
}

/// Derive a `bf_desk`-bound Desk CSRF token (`32` hex chars).
pub fn csrf_token_desk(secret: &[u8; 32], desk_fp: Fingerprint) -> String {
    let d = derive_key("lantern-v2-csrf-desk", &[secret, desk_fp.as_bytes()]);
    hex::encode(&d[..16])
}

/// Configuration for the Zero-JS Shelter Hub server (`<16 KB` first load, see [`FIRST_LOAD_BUDGET_BYTES`]).
#[derive(Debug, Clone)]
pub struct HubConfig {
    pub listen_addr: String,
    pub blob_dir: Option<PathBuf>,
    /// Optional directory of offline `{z}/{x}/{y}.png` raster map tiles (+ optional `center.txt`).
    pub map_tiles_dir: Option<PathBuf>,
    pub rate_limit_burst: f64,
    pub rate_limit_refill_per_sec: f64,
    /// Private 32-byte root secret for deriving session-bound Desk, Guest, and bootstrap CSRF tokens.
    pub csrf_secret: [u8; 32],
    /// Cookieless bootstrap CSRF token derived from `csrf_secret`.
    pub csrf_nonce: String,
    /// Desk PIN unlocking desk mode; `None` disables desk mode.
    pub desk_pin: Option<DeskPin>,
}

impl HubConfig {
    /// Construct a default production Hub config with a random 256-bit private CSRF root secret.
    pub fn new(listen_addr: String, blob_dir: Option<PathBuf>, rng: &mut impl RngCore) -> Self {
        let mut csrf_secret = [0u8; 32];
        rng.fill_bytes(&mut csrf_secret);
        let csrf_nonce = csrf_token_anon(&csrf_secret);
        Self {
            listen_addr,
            blob_dir,
            map_tiles_dir: None,
            rate_limit_burst: DEFAULT_RATE_LIMIT_BURST,
            rate_limit_refill_per_sec: DEFAULT_RATE_LIMIT_REFILL_PER_SEC,
            csrf_secret,
            csrf_nonce,
            desk_pin: None,
        }
    }

    /// Set the private 32-byte CSRF root secret and synchronize the cookieless bootstrap `csrf_nonce`.
    pub fn set_csrf_secret(&mut self, secret: [u8; 32]) {
        self.csrf_secret = secret;
        self.csrf_nonce = csrf_token_anon(&secret);
    }
}

/// Per-IP token-bucket rate limiter (`BTreeMap`, deterministic & memory-bounded).
#[derive(Debug)]
struct TokenBucket {
    tokens: f64,
    last_refill: Instant,
}

#[derive(Debug)]
struct RateLimiter {
    burst: f64,
    refill_per_sec: f64,
    buckets: BTreeMap<IpAddr, TokenBucket>,
}

impl RateLimiter {
    fn new(burst: f64, refill_per_sec: f64) -> Self {
        Self {
            burst: burst.max(1.0),
            refill_per_sec: refill_per_sec.max(0.0),
            buckets: BTreeMap::new(),
        }
    }

    fn allow(&mut self, ip: IpAddr, now: Instant) -> bool {
        if self.buckets.len() >= MAX_TRACKED_IPS && !self.buckets.contains_key(&ip) {
            // Evict the stalest bucket to keep memory strictly bounded.
            if let Some((&oldest_ip, _)) = self.buckets.iter().min_by_key(|(_, b)| b.last_refill) {
                self.buckets.remove(&oldest_ip);
            }
        }
        let bucket = self.buckets.entry(ip).or_insert_with(|| TokenBucket {
            tokens: self.burst,
            last_refill: now,
        });
        let elapsed = now
            .saturating_duration_since(bucket.last_refill)
            .as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * self.refill_per_sec).min(self.burst);
        bucket.last_refill = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Bounded cache of verified `(canonical_path, byte_len, mtime) -> BlobHash` entries so repeated
/// downloads of large `.apk`/`.pmtiles`/`.uf2` files stream immediately without re-hashing or
/// holding `HubServerState`'s mutex, with single-flight deduplication preventing cold-cache
/// thundering herds when dozens of phones tap Download simultaneously.
const MAX_VERIFIED_BLOB_CACHE_ENTRIES: usize = 256;

type BlobCacheKey = (PathBuf, u64, Option<SystemTime>);
type BlobFlightOutcome = Result<BlobHash, &'static str>;

#[derive(Debug, Default)]
struct VerifiedBlobCache {
    entries: BTreeMap<BlobCacheKey, BlobHash>,
    in_flight: BTreeMap<BlobCacheKey, tokio::sync::watch::Receiver<Option<BlobFlightOutcome>>>,
    hash_computations: u64,
}

impl VerifiedBlobCache {
    fn get(&self, key: &BlobCacheKey) -> Option<BlobHash> {
        self.entries.get(key).copied()
    }

    fn insert(&mut self, key: BlobCacheKey, hash: BlobHash) {
        if self.entries.len() >= MAX_VERIFIED_BLOB_CACHE_ENTRIES && !self.entries.contains_key(&key)
        {
            self.entries.clear();
        }
        self.entries.insert(key, hash);
    }
}

enum BlobCacheLookup {
    Hit,
    Mismatch,
    Wait(tokio::sync::watch::Receiver<Option<BlobFlightOutcome>>),
    Leader(InFlightBlobGuard),
}

struct InFlightBlobGuard {
    cache: Arc<Mutex<VerifiedBlobCache>>,
    key: BlobCacheKey,
    tx: Option<tokio::sync::watch::Sender<Option<BlobFlightOutcome>>>,
}

impl InFlightBlobGuard {
    fn finish(mut self, outcome: BlobFlightOutcome) {
        if let Ok(mut g) = self.cache.lock() {
            g.in_flight.remove(&self.key);
            if let Ok(hash) = outcome {
                g.insert(self.key.clone(), hash);
            }
        }
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(Some(outcome));
        }
    }
}

impl Drop for InFlightBlobGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.tx.take() {
            if let Ok(mut g) = self.cache.lock() {
                g.in_flight.remove(&self.key);
            }
            let _ = tx.send(Some(Err("cancelled")));
        }
    }
}

const COOKIELESS_DOUBLE_TAP_TTL: Duration = Duration::from_secs(10);
const MAX_COOKIELESS_SUBMIT_CACHE: usize = 128;

#[derive(Debug, Clone, Copy)]
enum CoalescedTarget {
    CheckIn { slot: u16, inc: u32, seq: u64 },
    Post { slot: u8, inc: u32, seq: u32 },
}

#[derive(Debug, Clone, Copy)]
struct CookielessSubmitRecord {
    at: Instant,
    browser_secret: CookieSecret,
    target: CoalescedTarget,
}

fn cookieless_submit_digest(domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"lantern-cookieless-double-tap-v1:");
    h.update(&(domain.len() as u32).to_le_bytes());
    h.update(domain);
    for p in parts {
        h.update(&(p.len() as u32).to_le_bytes());
        h.update(p);
    }
    *h.finalize().as_bytes()
}

/// Callback sink invoked when a local or network [`SignedOpsTxV1`] newly commits in the Hub.
pub type OutboundTxSink = Box<dyn FnMut(&SignedOpsTxV1) + Send>;

/// Maximum number of nearby unlinked Hubs tracked from `0x23 HubBeaconV1` broadcasts (`D13`).
pub const MAX_DISCOVERED_HUBS: usize = 16;
/// How long a local Desk `[ Link & Sync ]` approval stays active waiting for the peer Desk (`15m`).
pub const LINK_APPROVAL_TTL: Duration = Duration::from_secs(15 * 60);
/// Default periodic `0x23 HubBeaconV1` discovery cadence (`90s`, jittered ±25%).
pub const HUB_BEACON_INTERVAL_SECS: u64 = 90;

/// A nearby unlinked Lantern Hub heard via a verified `0x23 HubBeaconV1` (`D13`).
#[derive(Debug, Clone)]
pub struct DiscoveredHub {
    pub hub_pk: PeerId,
    pub petname: String,
    pub flock_tag: FlockTag,
    pub has_ops: bool,
    pub peer_count: u8,
    pub last_heard: Instant,
    pub udp_addr: Option<SocketAddr>,
    pub approved_by_local_desk: bool,
}

/// Outcome of tapping `[ Link & Sync ]` on a discovered nearby Hub (`D13`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkOutcome {
    /// Local Desk approved the link and is waiting for the peer Desk to tap `[ Link & Sync ]`.
    WaitingForPeer,
    /// Link completed (grant issued or channel adopted & merged) and sync queued immediately.
    LinkedAndSynced,
}

/// Outcome of processing an inbound `0x28 RosterVouchV1` endorsement (`F-04`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RosterVouchOutcome {
    /// Endorsement verified against an unblocked coordinator, newly updated local `OpsConfig`,
    /// persisted to vault, and produced a `0x26`-wrapped (or bare) `0x28` frame for relay.
    NewlyApplied(Vec<u8>),
    /// Endorsement verified against an unblocked coordinator, and `peer_pk` was already authorized.
    AlreadyKnownVerified,
    /// Endorsement failed channel `flock_tag`, blocked-latch, or coordinator signature check.
    Rejected,
}

/// Bounded Trickle repair queue entry ordered at flush time by
/// `(triage_tier, prior_attempts, salted_rank, OpHash)` (`F-07`).
#[derive(Debug, Clone)]
struct TrickleRepairEntry {
    due_at: Instant,
    triage_tier: u8,
    prior_attempts: u8,
    salted_rank: u32,
    tx: SignedOpsTxV1,
}

/// Shared mutable state served by the `<4 KB` Zero-JS Shelter Hub.
pub struct HubServerState {
    pub runtime: OpsRuntime,
    pub petnames: BTreeMap<PeerId, String>,
    pub config: HubConfig,
    pub observed_epoch: u32,
    pub persistence: Option<Box<dyn OpsPersistence>>,
    /// Optional carrier sink invoked whenever a local or network [`SignedOpsTxV1`] newly commits.
    pub outbound_tx_sink: Option<OutboundTxSink>,
    /// Radio + mesh activity shown as header chips.
    pub link: HubLinkTracker,
    /// Desk PIN, desk sessions and PIN-failure lockouts.
    pub desk: DeskAccess,
    /// Which browser made each Hub-authored Board post.
    pub post_owners: PostOwners,
    /// Which browser+name or radio sender wrote each guest row.
    pub guest_rows: GuestRows,
    /// Where the ownership tables are saved after every change (`None`: memory only).
    owner_files: Option<OwnerFiles>,
    rate_limiter: RateLimiter,
    /// Independent mutex for lock-free disk streaming verification outside `HubServerState`.
    blob_cache: Arc<Mutex<VerifiedBlobCache>>,
    /// Stateless `0x22` 2-half reassembler for `173..=240B` `SignedOpsTxV1`s over `172B` MeshCore.
    pub half_reassembler: OpsHalfReassembler,
    /// Bounded outbound queue for immediate (<10ms) UDP eager push on local Hub commits.
    eager_udp_queue: Vec<SignedOpsTxV1>,
    /// Bounded outbound queue for immediate MeshCore `0x19` eager push on local Hub commits.
    eager_rf_queue: Vec<SignedOpsTxV1>,
    /// Wakes the async UDP sync loop immediately when a local write commits.
    udp_notify: Arc<Notify>,
    /// `RFC 6206` Trickle pending RF repairs (`<= MAX_TRICKLE_REPAIRS`) keyed by `OpHash` so
    /// overheard peer transmissions cancel duplicate broadcasts before `due_at`, while flushing
    /// in `(triage_tier, prior_attempts, salted_rank, OpHash)` order (`F-07`).
    trickle_repairs: BTreeMap<OpHash, TrickleRepairEntry>,
    /// Recently overheard `OpHash`es on RF (pruned after `TRICKLE_OVERHEARD_TTL`) to suppress echoes.
    overheard_rf_ops: BTreeMap<OpHash, Instant>,
    /// Optional 32-byte `.bfferry` AEAD secret enabling Desk Mode USB/phone sync bundle export & import.
    pub ferry_secret: Option<[u8; 32]>,
    /// Bounded `(origin_key, kind, q_code, body) -> seen_at` dedup cache preventing multi-repeater
    /// echoes of a single citizen `NEED`/`OFFER` from exhausting this Hub's Board post slots.
    recent_radio_aid_posts: BTreeMap<(String, u8, u8, String), Instant>,
    /// Bounded buffer of pre-encoded RF wire frames salvaged when a USB serial write fails mid-burst.
    unsent_rf_wire_queue: VecDeque<Vec<u8>>,
    /// Per-`(SocketAddr, OpHash)` repair counter + cooldown timestamp preventing infinite 60s UDP
    /// repair storms when a spoke Hub has not yet imported the latest team roster.
    udp_repair_cooldown: BTreeMap<(SocketAddr, OpHash), (u8, Instant)>,
    /// Per-`OpHash` RF repair counter + cooldown timestamp preventing infinite LoRa repair storms.
    rf_repair_backoff: BTreeMap<OpHash, (u8, Instant)>,
    /// Short-window (`10s`) idempotency table coalescing rapid cookie-less double/triple-taps on
    /// laggy shelter Wi-Fi before the first HTTP `303 Set-Cookie: bf_id=...` arrives at the phone.
    recent_cookieless_submits: BTreeMap<(IpAddr, [u8; 32]), CookielessSubmitRecord>,
    /// Bounded timestamps of recent `#lantern` channel proxy (`@Name` / `FOR Name:`) guest-slot
    /// allocations, capping burst sweeps to at most `4` new slots per `30` seconds (`D9`).
    recent_channel_proxy_allocs: VecDeque<Instant>,
    /// Bounded shell-side telemetry for Synced Hubs freshness and Field Team check-in clocks.
    pub telemetry: HubTelemetry,
    /// Bounded table (`<= 16`) of nearby unlinked Hubs heard via verified `0x23 HubBeaconV1` (`D13`).
    pub discovered_hubs: BTreeMap<PeerId, DiscoveredHub>,
    /// Local Desk `[ Link & Sync ]` approvals awaiting mutual confirmation (`15m` TTL).
    pending_link_approvals: BTreeMap<PeerId, Instant>,
    /// Verified `0x24 HubLinkGrantV1` frames received before local Desk clicked `[ Link & Sync ]`.
    pending_link_grants: BTreeMap<PeerId, (HubLinkGrantV1, Instant)>,
    /// Bounded outbound RF control frames (`0x23 HubBeaconV1`, `0x24 HubLinkGrantV1`, catch-up `0x20`).
    outbound_rf_control: VecDeque<Vec<u8>>,
    /// Bounded outbound UDP control frames (`None` = broadcast to active UDP peers, `Some(sa)` = unicast).
    outbound_udp_control: VecDeque<(Option<SocketAddr>, Vec<u8>)>,
    /// Monotonic local nonce counter for `HubBeaconV1` / `HubLinkGrantV1`.
    beacon_nonce: u32,
    /// Per-attached-transport radio link health (`0..N` simultaneous radios, `D10` / `D12`).
    registered_radio_transports: BTreeMap<usize, RadioLink>,
    /// Independent outbound/Trickle queues for additional simultaneous radio transports (`slot >= 1`;
    /// slot `0` uses the primary fields above for zero-overhead single-radio compatibility).
    extra_rf_slots: BTreeMap<usize, ExtraRadioSlotQueue>,
    /// Bounded BLAKE3 dedup ring (`<= 64`) preventing cross-radio control-frame relay loops.
    relayed_control_dedup: VecDeque<[u8; 32]>,
    /// Bounded map from committed AidPost `(author, slot, slot_inc, slot_seq)` -> radio DM origin
    /// (`pk:<12hex>` for MeshCore or `mt:<8hex>` for Meshtastic) so Desk match locks can DM parties.
    radio_post_origins: BTreeMap<(PeerId, u8, u32, u32), String>,
    /// Bounded map from normalized radio handle (`handle_key`, e.g. `"n44o"`) -> private radio DM
    /// origin (`pk:<12hex>` / `mt:<8hex>`), populated from MeshCore `CMD_GET_CONTACTS` / adverts,
    /// Meshtastic `NodeInfo`, and inbound DMs so match notifications also work after Hub restarts.
    radio_handle_origins: BTreeMap<String, String>,
    /// Bounded map from locked AidPost `(author, slot, slot_inc, slot_seq)` -> Desk handoff note
    /// (`<= 80B`, e.g. `"Meet at Bunker north door"`), shown on `/matches`, `/summary`, and owner phones.
    match_directions: BTreeMap<(PeerId, u8, u32, u32), String>,
    /// Bounded outbound private unicast radio DM queue (`(recipient_key, text)`, cap `64`).
    outbound_dm_queue: VecDeque<(String, String)>,
    /// Monotonic base instant used for stateless coarse-slot UDP cookie challenges (`F-09`).
    boot_instant: Instant,
    /// Per-Hub 256-bit secret keying stateless BLAKE3 UDP cookie tokens (`F-09`).
    udp_cookie_secret: [u8; 32],
    /// Bounded ring (`<= 64`) of `(salt_nonce, bucket_idx)` `0x27 SyncSubDigestV1` drill-downs
    /// already emitted by this Hub, preventing 3rd-leg sub-digest ping-pong (`F-07`).
    sent_sub_digests: VecDeque<(u32, u8)>,
    /// Per-transport LoRa Time-on-Air aware Trickle polite-listen windows `(min_ms, max_ms)`
    /// populated by [`crate::radio_transport::RadioBridgeSession`] (`F-07`).
    rf_trickle_windows_ms: BTreeMap<usize, (u64, u64)>,
    /// Verified or locally signed `0x28 RosterVouchV1` endorsements cached for active channel
    /// peers so 3+ Hub ad-hoc 1-tap links converge transitively (`F-04`).
    known_roster_vouches: BTreeMap<PeerId, RosterVouchV1>,
    /// Set `true` when peers join dynamically via 1-tap `Link & Sync`, `lantern1:` invite, or
    /// `0x28 RosterVouchV1` so transitive vouch re-announcements stay silent on static fleets.
    has_dynamic_roster_vouches: bool,
    /// Cooldown timestamp gating `0x28 RosterVouchV1` catch-up re-announcements (`30s`, `F-04`).
    last_roster_vouch_announce: Option<Instant>,
    /// Per-bucket flag tracking an unanswered `0x27 SyncSubDigestV1` drill-down so a dropped
    /// sub-digest or v1 digest-only peer falls back cleanly on the next round (`F-07`).
    sub_digest_awaiting_reply: [bool; 8],
}

/// Per-transport outbound and Trickle repair state for additional simultaneous radios (`slot >= 1`).
#[derive(Default)]
struct ExtraRadioSlotQueue {
    eager_rf_queue: Vec<SignedOpsTxV1>,
    unsent_rf_wire_queue: VecDeque<Vec<u8>>,
    outbound_rf_control: VecDeque<Vec<u8>>,
    trickle_repairs: BTreeMap<OpHash, TrickleRepairEntry>,
    overheard_rf_ops: BTreeMap<OpHash, Instant>,
    rf_repair_backoff: BTreeMap<OpHash, (u8, Instant)>,
}

/// Radio link lifecycle as observed by the Hub shell (explicit states, no boolean flags).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RadioLink {
    /// No radio configured: Wi-Fi portal (and optional UDP sync) only.
    NotConfigured,
    /// Serial port opened; waiting for the first bytes from the companion radio.
    Starting,
    /// Serial port opened, but the radio has sent nothing for `RADIO_ANSWER_TIMEOUT` (e.g. it is
    /// in firmware-update mode or runs firmware without a USB companion interface).
    NoAnswer,
    /// The companion radio has sent data since the port opened.
    Up,
    /// Opening or reading the serial port failed (e.g. unplugged).
    Down,
}

/// How long an author's update counts toward "Updates from N people today".
pub const AUTHOR_WINDOW: Duration = Duration::from_secs(24 * 60 * 60);

/// Shell-side mesh activity tracker. The wall clock lives here (imperative shell), never in
/// `lantern-ops`; every method takes `now` so tests drive it deterministically.
#[derive(Debug, Clone)]
pub struct HubLinkTracker {
    radio: RadioLink,
    last_heard: Option<Instant>,
    /// Verified op authors heard from the network, pruned to [`AUTHOR_WINDOW`] (bounded).
    authors_heard: BTreeMap<PeerId, Instant>,
}

/// Pure snapshot of [`HubLinkTracker`] at one instant, rendered into header chips.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HubStatusView {
    pub radio: RadioLink,
    pub last_heard_secs: Option<u64>,
    pub people_today: usize,
}

impl HubLinkTracker {
    pub fn new(radio: RadioLink) -> Self {
        Self {
            radio,
            last_heard: None,
            authors_heard: BTreeMap::new(),
        }
    }

    pub fn set_radio(&mut self, radio: RadioLink) {
        self.radio = radio;
    }

    /// Any inbound packet from the mesh or the UDP sync peer.
    pub fn note_heard(&mut self, now: Instant) {
        self.last_heard = Some(now);
    }

    /// Record the author of a verified op received from the network.
    pub fn note_author(&mut self, now: Instant, author: PeerId) {
        self.authors_heard.insert(author, now);
        self.authors_heard
            .retain(|_, t| now.saturating_duration_since(*t) < AUTHOR_WINDOW);
    }

    pub fn view(&self, now: Instant) -> HubStatusView {
        HubStatusView {
            radio: self.radio,
            last_heard_secs: self
                .last_heard
                .map(|t| now.saturating_duration_since(t).as_secs()),
            people_today: self
                .authors_heard
                .values()
                .filter(|t| now.saturating_duration_since(**t) < AUTHOR_WINDOW)
                .count(),
        }
    }
}

/// Plain-language "how long ago" for non-technical readers.
fn ago_label(secs: u64) -> String {
    match secs {
        0..60 => "just now".to_string(),
        60..3_600 => format!("{} min ago", secs / 60),
        3_600..86_400 => format!("{} h ago", secs / 3_600),
        _ => format!("{} days ago", secs / 86_400),
    }
}

/// Header status chips (plain language). Never claims more than the shell observed: "people"
/// counts authors of verified updates received, not radios in range.
pub fn render_status_chips(s: &HubStatusView) -> String {
    let mut out = String::new();
    match s.radio {
        RadioLink::NotConfigured => out.push_str("<span class=ch>Wi-Fi only</span>"),
        RadioLink::Starting => out.push_str("<span class=\"ch wn\"><i></i>Radio starting</span>"),
        RadioLink::NoAnswer => out.push_str(
            "<span class=\"ch wn\"><i></i>Radio not answering</span><span class=ch>Volunteers: press its reset button once</span>",
        ),
        RadioLink::Up => out.push_str("<span class=\"ch ok\"><i></i>Radio connected</span>"),
        RadioLink::Down => out.push_str(
            "<span class=\"ch wn\"><i></i>Radio offline</span><span class=ch>Your posts are saved here</span>",
        ),
    }
    match (s.radio, s.last_heard_secs) {
        (_, Some(secs)) => out.push_str(&format!(
            "<span class=ch>Heard from mesh {}</span>",
            ago_label(secs)
        )),
        (RadioLink::NotConfigured, None) => {}
        (_, None) => out.push_str("<span class=ch>No mesh messages yet</span>"),
    }
    match s.people_today {
        0 => {}
        1 => out.push_str("<span class=ch>Updates from 1 person today</span>"),
        n => out.push_str(&format!(
            "<span class=ch>Updates from {n} people today</span>"
        )),
    }
    out
}

impl HubServerState {
    /// Construct an in-memory Hub state (ideal for tests and embedded runners).
    pub fn new(
        mut runtime: OpsRuntime,
        petnames: BTreeMap<PeerId, String>,
        config: HubConfig,
        observed_epoch: u32,
        persistence: Option<Box<dyn OpsPersistence>>,
    ) -> Self {
        // Ensure this Hub's own PeerId is authorized in `hub_relays` so local guest check-ins
        // (`C2`) are accepted immediately.
        let self_id = runtime.state.config.self_id;
        if !runtime.state.config.hub_relays.contains(&self_id) {
            let mut members = runtime.state.config.members.clone();
            members.insert(self_id);
            let coordinators = runtime.state.config.coordinators.clone();
            let mut hub_relays = runtime.state.config.hub_relays.clone();
            hub_relays.insert(self_id);
            let _ = runtime.drive_event_with_persist(
                OpsEvent::ConfigureRoster {
                    members,
                    coordinators,
                    hub_relays,
                },
                |_| Ok(()),
            );
        }

        let rate_limiter =
            RateLimiter::new(config.rate_limit_burst, config.rate_limit_refill_per_sec);
        let desk = DeskAccess::new(config.desk_pin.clone());
        let observed_epoch =
            sanitize_observed_epoch(observed_epoch, runtime.state.committed.epoch_floor);
        let udp_cookie_secret = derive_key(
            "lantern-v1-udp-cookie-secret",
            &[
                &config.csrf_secret,
                runtime.local_kp.public_key().as_bytes(),
            ],
        );
        Self {
            runtime,
            petnames,
            config,
            observed_epoch,
            persistence,
            outbound_tx_sink: None,
            link: HubLinkTracker::new(RadioLink::NotConfigured),
            desk,
            post_owners: PostOwners::default(),
            guest_rows: GuestRows::default(),
            owner_files: None,
            rate_limiter,
            blob_cache: Arc::new(Mutex::new(VerifiedBlobCache::default())),
            half_reassembler: OpsHalfReassembler::default(),
            eager_udp_queue: Vec::new(),
            eager_rf_queue: Vec::new(),
            udp_notify: Arc::new(Notify::new()),
            trickle_repairs: BTreeMap::new(),
            overheard_rf_ops: BTreeMap::new(),
            ferry_secret: None,
            recent_radio_aid_posts: BTreeMap::new(),
            unsent_rf_wire_queue: VecDeque::new(),
            udp_repair_cooldown: BTreeMap::new(),
            rf_repair_backoff: BTreeMap::new(),
            recent_cookieless_submits: BTreeMap::new(),
            recent_channel_proxy_allocs: VecDeque::new(),
            telemetry: HubTelemetry::default(),
            discovered_hubs: BTreeMap::new(),
            pending_link_approvals: BTreeMap::new(),
            pending_link_grants: BTreeMap::new(),
            outbound_rf_control: VecDeque::new(),
            outbound_udp_control: VecDeque::new(),
            beacon_nonce: 1,
            registered_radio_transports: BTreeMap::new(),
            extra_rf_slots: BTreeMap::new(),
            relayed_control_dedup: VecDeque::new(),
            radio_post_origins: BTreeMap::new(),
            radio_handle_origins: BTreeMap::new(),
            match_directions: BTreeMap::new(),
            outbound_dm_queue: VecDeque::new(),
            boot_instant: Instant::now(),
            udp_cookie_secret,
            sent_sub_digests: VecDeque::new(),
            rf_trickle_windows_ms: BTreeMap::new(),
            known_roster_vouches: BTreeMap::new(),
            has_dynamic_roster_vouches: false,
            last_roster_vouch_announce: None,
            sub_digest_awaiting_reply: [false; 8],
        }
    }

    /// Record the private radio origin (`pk:<12hex>` or `mt:<8hex>`) of a radio-authored AidPost
    /// so Desk can send private match notifications back over LoRa.
    pub fn record_radio_post_origin(
        &mut self,
        post_key: (PeerId, u8, u32, u32),
        origin_key: String,
    ) {
        if !(origin_key.starts_with("pk:") || origin_key.starts_with("mt:")) {
            return;
        }
        if self.radio_post_origins.len() >= 512
            && !self.radio_post_origins.contains_key(&post_key)
            && let Some(first) = self.radio_post_origins.keys().next().copied()
        {
            self.radio_post_origins.remove(&first);
        }
        self.radio_post_origins.insert(post_key, origin_key);
    }

    /// Remember `handle -> pk:* / mt:*` from radio contact sync, adverts, or inbound DMs so
    /// pre-restart radio posts (`"<Handle>: ..."`) can still receive private match DMs.
    pub fn record_radio_handle_origin(&mut self, handle: &str, origin_key: &str) {
        if !(origin_key.starts_with("pk:") || origin_key.starts_with("mt:")) {
            return;
        }
        let Some(key) = handle_key(handle) else {
            return;
        };
        if self.radio_handle_origins.len() >= 256
            && !self.radio_handle_origins.contains_key(&key)
            && let Some(first) = self.radio_handle_origins.keys().next().cloned()
        {
            self.radio_handle_origins.remove(&first);
        }
        self.radio_handle_origins
            .insert(key, origin_key.to_string());
    }

    /// Resolve the private radio DM address (`pk:*` or `mt:*`) for a committed AidPost, first from
    /// exact post-origin tracking and falling back to `"<Handle>: ..."` lookup in live radio contacts.
    pub fn resolve_radio_post_origin(
        &self,
        post_key: &(PeerId, u8, u32, u32),
        body: &str,
    ) -> Option<String> {
        if let Some(exact) = self.radio_post_origins.get(post_key) {
            return Some(exact.clone());
        }
        let (prefix, _) = body.split_once(": ")?;
        let key = handle_key(prefix)?;
        self.radio_handle_origins.get(&key).cloned()
    }

    /// Record a short Desk coordination/handoff direction (`<= 80B`) for a locked Need/Offer match.
    pub fn record_match_direction(&mut self, post_key: (PeerId, u8, u32, u32), direction: String) {
        let clean = truncate_utf8(direction.trim(), 80);
        if clean.is_empty() {
            return;
        }
        if self.match_directions.len() >= 256
            && !self.match_directions.contains_key(&post_key)
            && let Some(first) = self.match_directions.keys().next().copied()
        {
            self.match_directions.remove(&first);
        }
        self.match_directions.insert(post_key, clean);
    }

    /// Queue a private unicast radio DM (`pk:<12hex>` or `mt:<8hex>`) for delivery by the matching
    /// attached radio transport. Never broadcasts to a group channel.
    pub fn enqueue_direct_dm(&mut self, recipient_key: String, text: String) {
        if !(recipient_key.starts_with("pk:") || recipient_key.starts_with("mt:")) {
            return;
        }
        let clean = truncate_utf8(text.trim(), 135);
        if clean.is_empty() {
            return;
        }
        if self.outbound_dm_queue.len() >= 64 {
            self.outbound_dm_queue.pop_front();
        }
        self.outbound_dm_queue.push_back((recipient_key, clean));
    }

    /// Drain queued private unicast DMs matching `transport_name` (`"meshcore"` -> `pk:*`,
    /// `"meshtastic"` -> `mt:*`), leaving DMs for other transports queued intact.
    pub fn drain_direct_dms_for(&mut self, transport_name: &str) -> Vec<(String, String)> {
        let want_prefix = match transport_name {
            "meshcore" => "pk:",
            "meshtastic" => "mt:",
            _ => return Vec::new(),
        };
        let mut matched = Vec::new();
        let mut keep = VecDeque::new();
        while let Some((k, v)) = self.outbound_dm_queue.pop_front() {
            if k.starts_with(want_prefix) {
                matched.push((k, v));
            } else {
                keep.push_back((k, v));
            }
        }
        self.outbound_dm_queue = keep;
        matched
    }

    /// Human-readable display name of this Hub (never falls back to raw hex).
    pub fn local_petname(&self) -> String {
        let self_id = self.runtime.state.config.self_id;
        self.petnames
            .get(&self_id)
            .map(|s| truncate_petname(s))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| humanize_channel_name(&self.runtime.channel_name))
    }

    /// Effective 32-byte ferry/sync channel secret for this Hub's active channel.
    pub fn effective_ferry_secret(&self) -> [u8; 32] {
        self.ferry_secret.unwrap_or_else(|| {
            derive_key(
                crate::ops_runtime::DOMAIN_V2_OPS_FERRY_CHANNEL_SECRET,
                &[&self.runtime.state.config.channel_id],
            )
        })
    }

    /// Sign a live `LNTI\x03` `lantern1:` team invite containing this Hub's `PeerId`, petname,
    /// `channel_auth_mode`, public `pq_burn_commits`, and all currently authorized unblocked peers.
    pub fn export_live_team_invite(&self) -> Result<String, OpsRuntimeError> {
        let ferry_secret = self.effective_ferry_secret();
        let cfg = &self.runtime.state.config;
        let blk = &self.runtime.state.blocked_latch;
        let peers: BTreeSet<PeerId> = cfg
            .members
            .iter()
            .chain(cfg.hub_relays.iter())
            .copied()
            .filter(|p| *p != cfg.self_id && !blk.contains(p))
            .collect();
        let local_pet = self.local_petname();
        LanternPeerInvite::sign_v3(
            &self.runtime.local_kp,
            &self.runtime.channel_name,
            &local_pet,
            cfg.channel_id,
            ferry_secret,
            &peers,
            cfg.channel_auth_mode,
            &cfg.pq_burn_commits,
        )
    }

    /// Sign a fresh `0x23 HubBeaconV1` advertising this Hub's hall name and channel state (`D13`).
    pub fn build_hub_beacon(&mut self) -> Result<HubBeaconV1, OpsRuntimeError> {
        self.beacon_nonce = self.beacon_nonce.wrapping_add(1).max(1);
        let flock_tag = FlockTag::derive(&self.runtime.state.config.channel_id);
        let has_ops = !self.runtime.state.committed.op_log.is_empty();
        let peer_count = self
            .runtime
            .state
            .config
            .members
            .len()
            .saturating_sub(1)
            .min(127) as u8;
        let petname = self.local_petname();
        Ok(HubBeaconV1::sign_with_peers(
            &self.runtime.local_kp,
            flock_tag,
            has_ops,
            peer_count,
            petname,
            self.beacon_nonce,
        )?)
    }

    fn push_rf_control(&mut self, frame: Vec<u8>) {
        if self.outbound_rf_control.len() >= 32 {
            self.outbound_rf_control.pop_front();
        }
        self.outbound_rf_control.push_back(frame.clone());
        for slot in self.extra_rf_slots.values_mut() {
            if slot.outbound_rf_control.len() >= 32 {
                slot.outbound_rf_control.pop_front();
            }
            slot.outbound_rf_control.push_back(frame.clone());
        }
    }

    /// Queue an immediate RF control frame (`0x25`, `0x27`, `0x28`, etc.) specifically onto
    /// attached radio transport `slot` (`0..N`).
    pub fn push_rf_control_to_slot(&mut self, slot: usize, frame: Vec<u8>) {
        if slot == 0 {
            if self.outbound_rf_control.len() >= 32 {
                self.outbound_rf_control.pop_front();
            }
            self.outbound_rf_control.push_back(frame);
        } else {
            let q = self.extra_rf_slots.entry(slot).or_default();
            if q.outbound_rf_control.len() >= 32 {
                q.outbound_rf_control.pop_front();
            }
            q.outbound_rf_control.push_back(frame);
        }
    }

    /// Record the active radio transport's LoRa Time-on-Air aware Trickle polite-listen window
    /// `(min_ms, max_ms)` for `slot` (`F-07`).
    pub fn set_rf_trickle_listen_window_ms(&mut self, slot: usize, window_ms: (u64, u64)) {
        self.rf_trickle_windows_ms.insert(slot, window_ms);
    }

    fn rf_trickle_delay_for(&self, slot: usize, salt_nonce: u32) -> Duration {
        let self_id = self.runtime.state.config.self_id;
        if let Some(&(min_ms, max_ms)) = self.rf_trickle_windows_ms.get(&slot) {
            let lo = min_ms.max(1);
            let span = max_ms.saturating_sub(lo).max(1);
            let d = derive_key(
                "lantern-v2-rf-trickle-listen",
                &[self_id.as_bytes(), &salt_nonce.to_le_bytes()],
            );
            let jitter = u64::from(u32::from_le_bytes([d[0], d[1], d[2], d[3]])) % span;
            Duration::from_millis(lo + jitter)
        } else {
            trickle_listen_delay(self_id, salt_nonce)
        }
    }

    fn already_sent_sub_digest(&self, salt_nonce: u32, bucket_idx: u8) -> bool {
        self.sent_sub_digests.contains(&(salt_nonce, bucket_idx))
    }

    fn record_sent_sub_digest(&mut self, salt_nonce: u32, bucket_idx: u8) {
        if self.sent_sub_digests.contains(&(salt_nonce, bucket_idx)) {
            return;
        }
        if self.sent_sub_digests.len() >= 64 {
            self.sent_sub_digests.pop_front();
        }
        self.sent_sub_digests.push_back((salt_nonce, bucket_idx));
    }

    fn count_local_unblocked_buckets(&self) -> [usize; 8] {
        let mut counts = [0usize; 8];
        let blk = &self.runtime.state.blocked_latch;
        for (h, tx) in &self.runtime.state.committed.op_log {
            if !blk.contains(&tx.signer) {
                counts[bucket_index(h)] += 1;
            }
        }
        counts
    }

    fn push_rf_control_for_other_transports(&mut self, src_slot: usize, frame: Vec<u8>) {
        let digest = *blake3::hash(&frame).as_bytes();
        if self.relayed_control_dedup.contains(&digest) {
            return;
        }
        if self.relayed_control_dedup.len() >= 64 {
            self.relayed_control_dedup.pop_front();
        }
        self.relayed_control_dedup.push_back(digest);
        if src_slot != 0 && self.registered_radio_transports.contains_key(&0) {
            if self.outbound_rf_control.len() >= 32 {
                self.outbound_rf_control.pop_front();
            }
            self.outbound_rf_control.push_back(frame.clone());
        }
        for (&id, slot) in &mut self.extra_rf_slots {
            if id == src_slot {
                continue;
            }
            if slot.outbound_rf_control.len() >= 32 {
                slot.outbound_rf_control.pop_front();
            }
            slot.outbound_rf_control.push_back(frame.clone());
        }
    }

    /// Register an attached [`crate::radio_transport::RadioTransport`] and return its slot ID (`0..N`).
    pub fn register_radio_transport(&mut self, initial: RadioLink) -> usize {
        let id = self
            .registered_radio_transports
            .keys()
            .next_back()
            .map_or(0, |k| k + 1);
        self.registered_radio_transports.insert(id, initial);
        if id > 0 {
            self.extra_rf_slots.entry(id).or_default();
        }
        self.refresh_aggregate_radio_link();
        id
    }

    /// Update one attached transport's link health and recompute the Hub's aggregate [`RadioLink`].
    pub fn set_transport_link(&mut self, transport_id: usize, status: RadioLink) {
        self.registered_radio_transports
            .insert(transport_id, status);
        if transport_id > 0 {
            self.extra_rf_slots.entry(transport_id).or_default();
        }
        self.refresh_aggregate_radio_link();
    }

    fn refresh_aggregate_radio_link(&mut self) {
        let agg = if self
            .registered_radio_transports
            .values()
            .any(|s| *s == RadioLink::Up)
        {
            RadioLink::Up
        } else if self
            .registered_radio_transports
            .values()
            .any(|s| *s == RadioLink::Starting)
        {
            RadioLink::Starting
        } else if self
            .registered_radio_transports
            .values()
            .any(|s| *s == RadioLink::NoAnswer)
        {
            RadioLink::NoAnswer
        } else if self
            .registered_radio_transports
            .values()
            .any(|s| *s == RadioLink::Down)
        {
            RadioLink::Down
        } else {
            RadioLink::NotConfigured
        };
        self.link.set_radio(agg);
    }

    /// Drain queued RF control frames for transport slot `slot`.
    pub fn drain_rf_control_frames_for(&mut self, slot: usize) -> Vec<Vec<u8>> {
        if slot == 0 {
            self.drain_rf_control_frames()
        } else {
            self.extra_rf_slots
                .get_mut(&slot)
                .map(|q| q.outbound_rf_control.drain(..).collect())
                .unwrap_or_default()
        }
    }

    /// Drain queued eager RF frames for transport slot `slot`.
    pub fn drain_eager_rf_frames_for(&mut self, slot: usize, max_mtu: usize) -> Vec<Vec<u8>> {
        if slot == 0 {
            self.drain_eager_rf_frames(max_mtu)
        } else {
            let mac_key = self.pq_channel_mac_key();
            if let Some(q) = self.extra_rf_slots.get_mut(&slot) {
                let mut out: Vec<Vec<u8>> = q.unsent_rf_wire_queue.drain(..).collect();
                for tx in std::mem::take(&mut q.eager_rf_queue) {
                    if let Ok(chunks) = encode_tx_for_mtu_pq(&tx, max_mtu, mac_key.as_ref()) {
                        out.extend(chunks);
                    }
                }
                out
            } else {
                Vec::new()
            }
        }
    }

    /// Re-queue unsent pre-encoded wire frames for transport slot `slot` after a serial disconnect.
    pub fn requeue_unsent_rf_frames_for(&mut self, slot: usize, unsent: &[Vec<u8>]) {
        if slot == 0 {
            self.requeue_unsent_rf_frames(unsent);
        } else if let Some(q) = self.extra_rf_slots.get_mut(&slot) {
            for frame in unsent.iter().rev() {
                if q.unsent_rf_wire_queue.len() >= 128 {
                    q.unsent_rf_wire_queue.pop_back();
                }
                q.unsent_rf_wire_queue.push_front(frame.clone());
            }
        }
    }

    /// Flush due Trickle-scheduled repairs for transport slot `slot` in
    /// `(triage_tier, prior_attempts, salted_rank, OpHash)` priority order (`F-07`).
    pub fn flush_due_rf_repairs_for(
        &mut self,
        slot: usize,
        now: Instant,
        max_mtu: usize,
        max_txs: usize,
    ) -> Vec<Vec<u8>> {
        if slot == 0 {
            return self.flush_due_rf_repairs(now, max_mtu, max_txs);
        }
        let mac_key = self.pq_channel_mac_key();
        let Some(q) = self.extra_rf_slots.get_mut(&slot) else {
            return Vec::new();
        };
        flush_trickle_repair_map(
            &mut q.trickle_repairs,
            &mut q.overheard_rf_ops,
            &mut q.rf_repair_backoff,
            now,
            max_mtu,
            max_txs,
            mac_key.as_ref(),
        )
    }

    fn enqueue_eager_rf_for_other_transports(&mut self, src_slot: usize, tx: SignedOpsTxV1) {
        let Ok(h) = tx.op_hash() else {
            return;
        };
        if !self.runtime.state.committed.op_log.contains_key(&h) {
            return;
        }
        if src_slot != 0 && self.registered_radio_transports.contains_key(&0) {
            if self.eager_rf_queue.len() >= MAX_EAGER_QUEUE_LEN {
                self.eager_rf_queue.remove(0);
            }
            self.eager_rf_queue.push(tx.clone());
        }
        for (&id, slot) in &mut self.extra_rf_slots {
            if id == src_slot {
                continue;
            }
            if slot.eager_rf_queue.len() >= MAX_EAGER_QUEUE_LEN {
                slot.eager_rf_queue.remove(0);
            }
            slot.eager_rf_queue.push(tx.clone());
        }
    }

    fn record_overheard_rf_tx_for(&mut self, slot: usize, tx: &SignedOpsTxV1, now: Instant) {
        if slot == 0 {
            record_overheard_rf_tx(self, tx, now);
            return;
        }
        let Ok(h) = tx.op_hash() else {
            return;
        };
        let Some(q) = self.extra_rf_slots.get_mut(&slot) else {
            return;
        };
        record_overheard_into_maps(
            &mut q.trickle_repairs,
            &mut q.overheard_rf_ops,
            &mut q.rf_repair_backoff,
            h,
            now,
        );
    }

    /// Ingest a normalized [`crate::radio_transport::RadioInbound`] event from `transport_id`
    /// (`0..N`), forwarding newly committed ops and verified discovery beacons to all OTHER
    /// attached radio transports + UDP (`D10` / `D12` dual-radio bridging).
    pub fn ingest_radio_inbound(
        &mut self,
        transport_id: usize,
        inbound: crate::radio_transport::RadioInbound,
        use_trickle: bool,
        now: Instant,
    ) -> Result<Vec<Vec<u8>>, OpsRuntimeError> {
        let (outbound, _ack) =
            self.ingest_radio_inbound_with_ack(transport_id, inbound, use_trickle, now)?;
        Ok(outbound)
    }

    /// Same as [`Self::ingest_radio_inbound`], also returning an optional private DM confirmation
    /// `(origin_key, receipt_text)` when an authenticated private radio DM (`!monotonic_only_on_help`)
    /// was accepted onto the board.
    #[allow(clippy::type_complexity)]
    pub fn ingest_radio_inbound_with_ack(
        &mut self,
        transport_id: usize,
        inbound: crate::radio_transport::RadioInbound,
        use_trickle: bool,
        now: Instant,
    ) -> Result<(Vec<Vec<u8>>, Option<(String, String)>), OpsRuntimeError> {
        let mut outbound_raw = Vec::new();
        let mut dm_ack: Option<(String, String)> = None;
        self.link.note_heard(now);
        match inbound {
            crate::radio_transport::RadioInbound::HumanText {
                handle,
                origin_key,
                text,
                monotonic_only_on_help,
            } => {
                let origin = if monotonic_only_on_help {
                    RadioTextOrigin::Channel {
                        channel_idx: 0,
                        sender: origin_key.as_deref(),
                    }
                } else if let Some(ref key) = origin_key {
                    RadioTextOrigin::Contact { pubkey_prefix: key }
                } else {
                    RadioTextOrigin::Legacy(None)
                };
                if let Some(ref key) = origin_key {
                    self.record_radio_handle_origin(&handle, key);
                }
                let accepted =
                    ingest_stock_radio_ops_text_with_origin(self, &handle, origin, &text, now)?;
                if accepted
                    && !monotonic_only_on_help
                    && let Some(key) = origin_key
                {
                    let hall = self.local_petname();
                    dm_ack = Some((key, format!("OK: logged on {hall}")));
                }
            }
            crate::radio_transport::RadioInbound::NodeHandleLearned { origin_key, handle } => {
                let new_handle = truncate_utf8(handle.trim(), MAX_GUEST_HANDLE_LEN);
                if !new_handle.is_empty() {
                    self.record_radio_handle_origin(&new_handle, &origin_key);
                }
                if let (Some(sender_key), false) = (handle_key(&origin_key), new_handle.is_empty())
                {
                    let self_id = self.runtime.state.config.self_id;
                    let matching = self
                        .guest_rows
                        .live_slots_for_radio_channel_sender(&sender_key, |slot| {
                            guest_row_version(self, slot)
                        });
                    for (slot, origin) in matching {
                        let subj = SubjectKey::Guest { hub: self_id, slot };
                        let Some(cur) = self.runtime.state.committed.roll_call.get(&subj).cloned()
                        else {
                            continue;
                        };
                        let is_placeholder =
                            cur.handle.starts_with("mt-") || cur.handle.starts_with("mc-");
                        if !is_placeholder || cur.handle == new_handle {
                            continue;
                        }
                        let epoch = self.observed_epoch;
                        let tx = self.runtime.state.build_local_tx(
                            &self.runtime.local_kp,
                            epoch,
                            &[OpsAtom::GuestCheckIn {
                                slot,
                                status: cur.status,
                                handle: new_handle.clone(),
                                note: cur.note.clone(),
                            }],
                        )?;
                        stage_guest_origin_for_commit(self, slot, tx.inc, tx.seq, Some(&origin));
                        if let Err(e) = commit_hub_local_tx(self, tx) {
                            rollback_staged_guest_origin(self);
                            return Err(e);
                        }
                        remember_guest_origin(self, slot, Some(origin));
                    }
                }
            }
            crate::radio_transport::RadioInbound::RawSyncFrame { payload } => {
                let auth_mode = self.runtime.state.config.channel_auth_mode;
                let mac_key = self.pq_channel_mac_key();
                if let Ok((frame, pq_auth)) =
                    decode_wire_frame_with_auth(&payload, auth_mode, mac_key.as_ref())
                {
                    match frame {
                        OpsWireFrame::SyncDigest(digest) => {
                            let local_digest =
                                compute_sync_digest(&self.runtime.state, digest.salt_nonce);
                            if digest.flock_tag == local_digest.flock_tag {
                                for burn in compute_repair_pq_burns(&self.runtime.state, &digest) {
                                    outbound_raw.push(self.wrap_wire_frame(burn.encode().to_vec()));
                                }
                                let local_counts = self.count_local_unblocked_buckets();
                                let mut drilldown_buckets = [false; 8];
                                for b in 0..8 {
                                    if local_digest.bucket_digests[b] == digest.bucket_digests[b] {
                                        self.sub_digest_awaiting_reply[b] = false;
                                    } else if local_counts[b] > SUB_DIGEST_BUCKET_THRESHOLD
                                        && digest.bucket_digests[b] != 0
                                    {
                                        if !self.sub_digest_awaiting_reply[b] {
                                            self.sub_digest_awaiting_reply[b] = true;
                                            drilldown_buckets[b] = true;
                                            if !self
                                                .already_sent_sub_digest(digest.salt_nonce, b as u8)
                                            {
                                                self.record_sent_sub_digest(
                                                    digest.salt_nonce,
                                                    b as u8,
                                                );
                                                let sub = compute_sync_sub_digest(
                                                    &self.runtime.state,
                                                    digest.salt_nonce,
                                                    b as u8,
                                                );
                                                outbound_raw.push(
                                                    self.wrap_wire_frame(sub.encode().to_vec()),
                                                );
                                            }
                                        } else {
                                            self.sub_digest_awaiting_reply[b] = false;
                                        }
                                    }
                                }
                                let repairs: Vec<SignedOpsTxV1> =
                                    compute_repair_ops(&self.runtime.state, &digest)
                                        .into_iter()
                                        .filter(|tx| {
                                            tx.op_hash()
                                                .map(|h| !drilldown_buckets[bucket_index(&h)])
                                                .unwrap_or(false)
                                        })
                                        .collect();
                                if !repairs.is_empty() {
                                    let delay =
                                        self.rf_trickle_delay_for(transport_id, digest.salt_nonce);
                                    let due = now + delay;
                                    if transport_id == 0 {
                                        schedule_or_emit_rf_repairs(
                                            repairs,
                                            digest.salt_nonce,
                                            use_trickle,
                                            due,
                                            now,
                                            mac_key.as_ref(),
                                            &mut self.trickle_repairs,
                                            &mut self.overheard_rf_ops,
                                            &mut self.rf_repair_backoff,
                                            &mut outbound_raw,
                                        );
                                    } else {
                                        let q =
                                            self.extra_rf_slots.entry(transport_id).or_default();
                                        schedule_or_emit_rf_repairs(
                                            repairs,
                                            digest.salt_nonce,
                                            use_trickle,
                                            due,
                                            now,
                                            mac_key.as_ref(),
                                            &mut q.trickle_repairs,
                                            &mut q.overheard_rf_ops,
                                            &mut q.rf_repair_backoff,
                                            &mut outbound_raw,
                                        );
                                    }
                                }
                            }
                        }
                        OpsWireFrame::SyncSubDigest(sub_digest) => {
                            let expected_tag =
                                FlockTag::derive(&self.runtime.state.config.channel_id);
                            if sub_digest.bucket_idx <= 7 && sub_digest.flock_tag == expected_tag {
                                self.sub_digest_awaiting_reply
                                    [usize::from(sub_digest.bucket_idx)] = false;
                                for burn in compute_sub_bucket_repair_pq_burns(
                                    &self.runtime.state,
                                    &sub_digest,
                                ) {
                                    outbound_raw.push(self.wrap_wire_frame(burn.encode().to_vec()));
                                }
                                let local_sub = compute_sync_sub_digest(
                                    &self.runtime.state,
                                    sub_digest.salt_nonce,
                                    sub_digest.bucket_idx,
                                );
                                let peer_may_have_missing = (0..64).any(|sb| {
                                    local_sub.sub_digests[sb] != sub_digest.sub_digests[sb]
                                        && sub_digest.sub_digests[sb] != 0
                                });
                                if peer_may_have_missing
                                    && !self.already_sent_sub_digest(
                                        sub_digest.salt_nonce,
                                        sub_digest.bucket_idx,
                                    )
                                {
                                    self.record_sent_sub_digest(
                                        sub_digest.salt_nonce,
                                        sub_digest.bucket_idx,
                                    );
                                    outbound_raw
                                        .push(self.wrap_wire_frame(local_sub.encode().to_vec()));
                                }
                                let repairs =
                                    compute_sub_bucket_repair_ops(&self.runtime.state, &sub_digest);
                                if !repairs.is_empty() {
                                    let delay = self
                                        .rf_trickle_delay_for(transport_id, sub_digest.salt_nonce);
                                    let due = now + delay;
                                    if transport_id == 0 {
                                        schedule_or_emit_rf_repairs(
                                            repairs,
                                            sub_digest.salt_nonce,
                                            use_trickle,
                                            due,
                                            now,
                                            mac_key.as_ref(),
                                            &mut self.trickle_repairs,
                                            &mut self.overheard_rf_ops,
                                            &mut self.rf_repair_backoff,
                                            &mut outbound_raw,
                                        );
                                    } else {
                                        let q =
                                            self.extra_rf_slots.entry(transport_id).or_default();
                                        schedule_or_emit_rf_repairs(
                                            repairs,
                                            sub_digest.salt_nonce,
                                            use_trickle,
                                            due,
                                            now,
                                            mac_key.as_ref(),
                                            &mut q.trickle_repairs,
                                            &mut q.overheard_rf_ops,
                                            &mut q.rf_repair_backoff,
                                            &mut outbound_raw,
                                        );
                                    }
                                }
                            }
                        }
                        OpsWireFrame::SignedTx(tx) => {
                            let unknown_pq_peer = pq_auth
                                && !self.runtime.state.config.is_known_principal(&tx.signer)
                                && !self.runtime.state.blocked_latch.contains(&tx.signer);
                            self.record_overheard_rf_tx_for(transport_id, &tx, now);
                            let bridge_copy = tx.clone();
                            if self.ingest_signed_tx(tx, now)? {
                                enqueue_eager_udp_only(self, bridge_copy.clone());
                                self.enqueue_eager_rf_for_other_transports(
                                    transport_id,
                                    bridge_copy,
                                );
                            } else if unknown_pq_peer {
                                outbound_raw
                                    .extend(self.maybe_request_or_catchup_roster_vouches(now));
                            }
                        }
                        OpsWireFrame::TxHalf(half) => {
                            let cfg = &self.runtime.state.config;
                            let blk = &self.runtime.state.blocked_latch;
                            let res = self.half_reassembler.push_half_authorized(half, |p| {
                                cfg.is_known_principal(p) && !blk.contains(p)
                            });
                            if let Ok(Some(tx)) = res {
                                self.record_overheard_rf_tx_for(transport_id, &tx, now);
                                let bridge_copy = tx.clone();
                                if self.ingest_signed_tx(tx, now)? {
                                    enqueue_eager_udp_only(self, bridge_copy.clone());
                                    self.enqueue_eager_rf_for_other_transports(
                                        transport_id,
                                        bridge_copy,
                                    );
                                }
                            }
                        }
                        OpsWireFrame::HubBeacon(beacon) => {
                            let is_foreign_valid = beacon.hub_pk
                                != self.runtime.state.config.self_id
                                && beacon.verify().is_ok();
                            let replies = self.ingest_hub_beacon(beacon, None, now)?;
                            outbound_raw.extend(replies);
                            if is_foreign_valid {
                                self.push_rf_control_for_other_transports(transport_id, payload);
                            }
                        }
                        OpsWireFrame::HubLinkGrant(grant) => {
                            let self_prefix: [u8; 8] =
                                self.runtime.state.config.self_id.0[..8].try_into().unwrap();
                            let for_other = grant.recipient_prefix8 != self_prefix
                                && grant.sender_prefix8 != self_prefix;
                            let replies = self.ingest_hub_link_grant(grant, None, now)?;
                            outbound_raw.extend(replies);
                            if for_other {
                                self.push_rf_control_for_other_transports(transport_id, payload);
                            }
                        }
                        OpsWireFrame::PqBurn(burn) => {
                            if let Some(wrapped) = self.ingest_pq_burn(burn, now)? {
                                self.push_rf_control_for_other_transports(
                                    transport_id,
                                    wrapped.clone(),
                                );
                                self.push_udp_control(None, wrapped);
                            }
                        }
                        OpsWireFrame::RosterVouch(vouch) => {
                            match self.ingest_roster_vouch(vouch, now)? {
                                RosterVouchOutcome::NewlyApplied(wrapped) => {
                                    self.push_rf_control_for_other_transports(
                                        transport_id,
                                        wrapped.clone(),
                                    );
                                    self.push_udp_control(None, wrapped);
                                    self.beacon_nonce = self.beacon_nonce.wrapping_add(1).max(1);
                                    outbound_raw.push(self.encode_sync_digest(self.beacon_nonce));
                                }
                                RosterVouchOutcome::AlreadyKnownVerified => {
                                    outbound_raw.extend(self.maybe_catchup_roster_vouches(now));
                                }
                                RosterVouchOutcome::Rejected => {}
                            }
                        }
                    }
                }
            }
        }
        Ok((outbound_raw, dm_ack))
    }

    fn push_udp_control(&mut self, target: Option<SocketAddr>, frame: Vec<u8>) {
        if self.outbound_udp_control.len() >= 32 {
            self.outbound_udp_control.pop_front();
        }
        self.outbound_udp_control.push_back((target, frame));
        self.udp_notify.notify_one();
    }

    /// Queue an immediate `0x23 HubBeaconV1` discovery broadcast on both radio and UDP (`D13`).
    pub fn queue_hub_beacon(&mut self) {
        if let Ok(b) = self.build_hub_beacon()
            && let Ok(raw) = b.encode()
        {
            self.push_rf_control(raw.clone());
            self.push_udp_control(None, raw);
        }
    }

    /// Drain queued RF control frames (`0x23 HubBeaconV1`, `0x24 HubLinkGrantV1`, catch-up `0x20`).
    pub fn drain_rf_control_frames(&mut self) -> Vec<Vec<u8>> {
        self.outbound_rf_control.drain(..).collect()
    }

    /// Drain queued UDP control frames (`(Option<SocketAddr>, raw_bytes)`).
    pub fn drain_udp_control_frames(&mut self) -> Vec<(Option<SocketAddr>, Vec<u8>)> {
        self.outbound_udp_control.drain(..).collect()
    }

    /// Prune expired `[ Link & Sync ]` approvals and buffered grants.
    fn prune_link_tables(&mut self, now: Instant) {
        self.pending_link_approvals
            .retain(|_, ts| now.saturating_duration_since(*ts) < LINK_APPROVAL_TTL);
        self.pending_link_grants
            .retain(|_, (_, ts)| now.saturating_duration_since(*ts) < LINK_APPROVAL_TTL);
        for d in self.discovered_hubs.values_mut() {
            d.approved_by_local_desk = self.pending_link_approvals.contains_key(&d.hub_pk);
        }
    }

    /// Authorize `peer` (and optionally record its `petname`) on this Hub's current channel and persist.
    fn authorize_peer_on_current_channel(
        &mut self,
        peer: PeerId,
        petname: Option<&str>,
    ) -> Result<usize, OpsRuntimeError> {
        let cfg = &self.runtime.state.config;
        if self.runtime.state.blocked_latch.contains(&peer) {
            return Err(OpsRuntimeError::Operation(
                "that Hub ID is blocked on this node".into(),
            ));
        }
        let before = cfg.members.len();
        let mut members = cfg.members.clone();
        let mut coordinators = cfg.coordinators.clone();
        let mut hub_relays = cfg.hub_relays.clone();
        validate_peer_key_and_prefix8(peer, &members)?;
        members.insert(peer);
        coordinators.insert(peer);
        hub_relays.insert(peer);
        let added = members.len().saturating_sub(before);
        self.runtime.drive_event_with_persist(
            OpsEvent::ConfigureRoster {
                members,
                coordinators,
                hub_relays,
            },
            |_| Ok(()),
        )?;
        if let Some(name) = petname {
            let clean = truncate_petname(name);
            if !clean.is_empty() {
                self.petnames.insert(peer, clean.clone());
                let fid = self.runtime.flock_id_hex.clone();
                if let Some(ref mut p) = self.persistence {
                    p.record_peer_petname(&fid, peer, &clean);
                }
            }
        }
        if let Some(ref mut p) = self.persistence {
            p.sync_runtime(&self.runtime)?;
        }
        self.udp_repair_cooldown.clear();
        self.rf_repair_backoff.clear();
        Ok(added)
    }

    fn make_link_grant_nonce(&mut self, peer: PeerId) -> [u8; 8] {
        self.beacon_nonce = self.beacon_nonce.wrapping_add(1).max(1);
        let h = derive_key(
            "lantern-v2-grant-nonce",
            &[
                self.runtime.state.config.self_id.as_bytes(),
                peer.as_bytes(),
                &self.beacon_nonce.to_le_bytes(),
            ],
        );
        let mut nonce = [0u8; 8];
        nonce.copy_from_slice(&h[..8]);
        nonce
    }

    /// Returns `true` when this Hub is already part of an active multi-Hub channel containing at
    /// least one unblocked peer other than `self_id` and `excluding_peer`.
    ///
    /// An established multi-Hub mesh never abandons its existing peers for a newly discovered
    /// standalone Hub (`F-04`): instead it issues a `0x24 HubLinkGrantV1` + `0x28 RosterVouchV1`
    /// inviting the newcomer to adopt and merge into the active mesh.
    fn is_established_multi_hub_mesh(&self, excluding_peer: PeerId) -> bool {
        let self_id = self.runtime.state.config.self_id;
        let blk = &self.runtime.state.blocked_latch;
        self.runtime.state.config.members.iter().any(|&p| {
            p != self_id
                && p != excluding_peer
                && !blk.contains(&p)
                && !self.pending_link_approvals.contains_key(&p)
        })
    }

    /// Process an inbound `0x23 HubBeaconV1` from RF or UDP (`D13`).
    /// Returns any immediate response wire frames (e.g., `0x24 HubLinkGrantV1` + `0x20 SyncDigestV1`)
    /// when local Desk already approved linking with this peer and this Hub is the deterministic winner.
    pub fn ingest_hub_beacon(
        &mut self,
        beacon: HubBeaconV1,
        src_udp: Option<SocketAddr>,
        now: Instant,
    ) -> Result<Vec<Vec<u8>>, OpsRuntimeError> {
        if beacon.verify().is_err() {
            return Ok(Vec::new());
        }
        let self_id = self.runtime.state.config.self_id;
        if beacon.hub_pk == self_id || self.runtime.state.blocked_latch.contains(&beacon.hub_pk) {
            return Ok(Vec::new());
        }
        self.prune_link_tables(now);

        if self.runtime.state.config.members.contains(&beacon.hub_pk) {
            let clean = truncate_petname(&beacon.petname);
            if !clean.is_empty()
                && self.petnames.get(&beacon.hub_pk).map(String::as_str) != Some(&clean)
            {
                self.petnames.insert(beacon.hub_pk, clean.clone());
                let fid = self.runtime.flock_id_hex.clone();
                if let Some(ref mut p) = self.persistence {
                    p.record_peer_petname(&fid, beacon.hub_pk, &clean);
                }
            }
            self.discovered_hubs.remove(&beacon.hub_pk);
            let local_tag = FlockTag::derive(&self.runtime.state.config.channel_id);
            if beacon.flock_tag != local_tag {
                let cid = self.runtime.state.config.channel_id;
                let ferry = self.effective_ferry_secret();
                let nonce = self.make_link_grant_nonce(beacon.hub_pk);
                if let Ok(grant) =
                    HubLinkGrantV1::seal(&self.runtime.local_kp, beacon.hub_pk, cid, ferry, nonce)
                {
                    let mut retry_replies = vec![grant.encode().to_vec()];
                    for vf in self.build_roster_vouch_frames() {
                        retry_replies.push(vf);
                    }
                    let salt = self.beacon_nonce.wrapping_add(1).max(1);
                    retry_replies.push(self.encode_sync_digest(salt));
                    return Ok(retry_replies);
                }
            }
            return Ok(Vec::new());
        }

        if self.discovered_hubs.len() >= MAX_DISCOVERED_HUBS
            && !self.discovered_hubs.contains_key(&beacon.hub_pk)
            && let Some((&oldest_pk, _)) = self
                .discovered_hubs
                .iter()
                .min_by_key(|(_, d)| d.last_heard)
        {
            self.discovered_hubs.remove(&oldest_pk);
        }
        let approved = self.pending_link_approvals.contains_key(&beacon.hub_pk);
        self.discovered_hubs.insert(
            beacon.hub_pk,
            DiscoveredHub {
                hub_pk: beacon.hub_pk,
                petname: truncate_petname(&beacon.petname),
                flock_tag: beacon.flock_tag,
                has_ops: beacon.has_ops,
                peer_count: beacon.peer_count,
                last_heard: now,
                udp_addr: src_udp,
                approved_by_local_desk: approved,
            },
        );

        let mut replies = Vec::new();
        if approved {
            let local_has_ops = !self.runtime.state.committed.op_log.is_empty();
            let local_peers = self
                .runtime
                .state
                .config
                .members
                .len()
                .saturating_sub(1)
                .min(127) as u8;
            let self_wins = self.is_established_multi_hub_mesh(beacon.hub_pk)
                || deterministic_link_winner_with_peers(
                    local_peers,
                    local_has_ops,
                    self_id,
                    beacon.peer_count,
                    beacon.has_ops,
                    beacon.hub_pk,
                ) == self_id;
            if self_wins {
                let can_promote_strict = self.runtime.state.config.channel_auth_mode
                    == ChannelAuthMode::StrictPqMac
                    || self.ferry_secret.is_some()
                    || self
                        .runtime
                        .state
                        .config
                        .members
                        .iter()
                        .all(|p| *p == self_id || *p == beacon.hub_pk);
                let _ =
                    self.authorize_peer_on_current_channel(beacon.hub_pk, Some(&beacon.petname));
                let cid = self.runtime.state.config.channel_id;
                let ferry = self.effective_ferry_secret();
                self.ferry_secret = Some(ferry);
                if can_promote_strict {
                    self.runtime.state.config.channel_auth_mode = ChannelAuthMode::StrictPqMac;
                }
                self.persist_current_channel_with_ferry(ferry)?;
                let nonce = self.make_link_grant_nonce(beacon.hub_pk);
                if let Ok(grant) =
                    HubLinkGrantV1::seal(&self.runtime.local_kp, beacon.hub_pk, cid, ferry, nonce)
                {
                    self.has_dynamic_roster_vouches = true;
                    self.last_roster_vouch_announce = None;
                    replies.push(grant.encode().to_vec());
                    for vf in self.build_roster_vouch_frames() {
                        if src_udp.is_some() {
                            self.push_rf_control(vf.clone());
                        }
                        self.push_udp_control(None, vf.clone());
                        replies.push(vf);
                    }
                    let salt = self.beacon_nonce.wrapping_add(1).max(1);
                    replies.push(self.encode_sync_digest(salt));
                }
            }
        }
        Ok(replies)
    }

    /// Record local Desk approval (`[ Link & Sync ]`) for a discovered nearby Hub (`D13`).
    pub fn approve_discovered_hub_link(
        &mut self,
        peer: PeerId,
        now: Instant,
    ) -> Result<LinkOutcome, OpsRuntimeError> {
        let self_id = self.runtime.state.config.self_id;
        if peer == self_id {
            return Err(OpsRuntimeError::Operation(
                "cannot link a Hub with itself".into(),
            ));
        }
        if self.runtime.state.blocked_latch.contains(&peer) {
            return Err(OpsRuntimeError::Operation(
                "that Hub has been revoked on this device".into(),
            ));
        }
        self.prune_link_tables(now);
        let Some(disc) = self.discovered_hubs.get(&peer).cloned() else {
            return Err(OpsRuntimeError::Operation(
                "that nearby Hub is no longer in the discovery list; tap Scan Nearby Hubs".into(),
            ));
        };
        validate_peer_key_and_prefix8(peer, &self.runtime.state.config.members)?;

        self.pending_link_approvals.insert(peer, now);
        if let Some(d) = self.discovered_hubs.get_mut(&peer) {
            d.approved_by_local_desk = true;
        }

        let self_is_established = self.is_established_multi_hub_mesh(peer);
        if !self_is_established
            && let Some((grant, _)) = self.pending_link_grants.remove(&peer)
            && let Ok((new_cid, new_ferry)) = grant.open(peer, &self.runtime.local_kp)
        {
            self.adopt_and_merge_channel_with_pq(
                new_cid,
                new_ferry,
                peer,
                Some(&disc.petname),
                &BTreeSet::from([peer]),
                disc.udp_addr,
                now,
                true,
                &BTreeMap::new(),
            )?;
            return Ok(LinkOutcome::LinkedAndSynced);
        }

        let local_has_ops = !self.runtime.state.committed.op_log.is_empty();
        let local_peers = self
            .runtime
            .state
            .config
            .members
            .len()
            .saturating_sub(1)
            .min(127) as u8;
        let self_wins = self_is_established
            || deterministic_link_winner_with_peers(
                local_peers,
                local_has_ops,
                self_id,
                disc.peer_count,
                disc.has_ops,
                peer,
            ) == self_id;
        if self_wins {
            let can_promote_strict = self.runtime.state.config.channel_auth_mode
                == ChannelAuthMode::StrictPqMac
                || self.ferry_secret.is_some()
                || self
                    .runtime
                    .state
                    .config
                    .members
                    .iter()
                    .all(|p| *p == self_id || *p == peer);
            self.authorize_peer_on_current_channel(peer, Some(&disc.petname))?;
            self.discovered_hubs.remove(&peer);
            let cid = self.runtime.state.config.channel_id;
            let ferry = self.effective_ferry_secret();
            self.ferry_secret = Some(ferry);
            if can_promote_strict {
                self.runtime.state.config.channel_auth_mode = ChannelAuthMode::StrictPqMac;
            }
            self.persist_current_channel_with_ferry(ferry)?;
            self.has_dynamic_roster_vouches = true;
            self.last_roster_vouch_announce = None;
            let nonce = self.make_link_grant_nonce(peer);
            let grant = HubLinkGrantV1::seal(&self.runtime.local_kp, peer, cid, ferry, nonce)?;
            let grant_bytes = grant.encode().to_vec();
            let vouch_frames = self.build_roster_vouch_frames();
            let salt = self.beacon_nonce.wrapping_add(1).max(1);
            let digest_bytes = self.encode_sync_digest(salt);
            self.push_rf_control(grant_bytes.clone());
            for vf in &vouch_frames {
                self.push_rf_control(vf.clone());
            }
            self.push_rf_control(digest_bytes.clone());
            self.push_udp_control(disc.udp_addr, grant_bytes);
            for vf in vouch_frames {
                self.push_udp_control(None, vf.clone());
                if let Some(sa) = disc.udp_addr {
                    self.push_udp_control(Some(sa), vf);
                }
            }
            self.push_udp_control(disc.udp_addr, digest_bytes);
            return Ok(LinkOutcome::LinkedAndSynced);
        }

        self.queue_hub_beacon();
        Ok(LinkOutcome::WaitingForPeer)
    }

    /// Process an inbound `0x24 HubLinkGrantV1` from RF or UDP (`D13`).
    /// Never adopts unless local Desk has approved `sender_pk` in `pending_link_approvals`!
    pub fn ingest_hub_link_grant(
        &mut self,
        grant: HubLinkGrantV1,
        src_udp: Option<SocketAddr>,
        now: Instant,
    ) -> Result<Vec<Vec<u8>>, OpsRuntimeError> {
        let self_id = self.runtime.state.config.self_id;
        if grant.recipient_prefix8 != self_id.prefix8() {
            return Ok(Vec::new());
        }
        self.prune_link_tables(now);

        let mut candidates: BTreeSet<PeerId> = self
            .discovered_hubs
            .keys()
            .chain(self.pending_link_approvals.keys())
            .copied()
            .filter(|p| {
                p.prefix8() == grant.sender_prefix8 && !self.runtime.state.blocked_latch.contains(p)
            })
            .collect();
        if candidates.len() != 1 {
            return Ok(Vec::new());
        }
        let sender_pk = candidates.pop_first().expect("checked len == 1");

        let Ok((new_cid, new_ferry)) = grant.open(sender_pk, &self.runtime.local_kp) else {
            return Ok(Vec::new());
        };
        if self.is_established_multi_hub_mesh(sender_pk)
            || (new_cid == self.runtime.state.config.channel_id
                && self.runtime.state.config.members.contains(&sender_pk))
        {
            return Ok(Vec::new());
        }

        if !self.pending_link_approvals.contains_key(&sender_pk) {
            if self.pending_link_grants.len() >= MAX_DISCOVERED_HUBS
                && !self.pending_link_grants.contains_key(&sender_pk)
                && let Some((&oldest_pk, _)) =
                    self.pending_link_grants.iter().min_by_key(|(_, (_, t))| *t)
            {
                self.pending_link_grants.remove(&oldest_pk);
            }
            self.pending_link_grants.insert(sender_pk, (grant, now));
            return Ok(Vec::new());
        }

        let peer_pet = self
            .discovered_hubs
            .get(&sender_pk)
            .map(|d| d.petname.clone());
        self.adopt_and_merge_channel_with_pq(
            new_cid,
            new_ferry,
            sender_pk,
            peer_pet.as_deref(),
            &BTreeSet::from([sender_pk]),
            src_udp,
            now,
            true,
            &BTreeMap::new(),
        )?;
        let salt = self.beacon_nonce.wrapping_add(1).max(1);
        let mac_key = self.pq_channel_mac_key();
        let mut replies = self.build_roster_vouch_frames();
        replies.push(self.encode_sync_digest(salt));
        for tx in self.runtime.state.committed.op_log.values() {
            if let Ok(chunks) = encode_tx_for_mtu_pq(tx, MAX_RAW_PAYLOAD_LEN, mac_key.as_ref()) {
                replies.extend(chunks);
            }
        }
        Ok(replies)
    }

    fn persist_current_channel_with_ferry(
        &mut self,
        ferry_secret: [u8; 32],
    ) -> Result<(), OpsRuntimeError> {
        if let Some(ref mut p) = self.persistence {
            let fid = self.runtime.flock_id_hex.clone();
            let g_txt = self.guest_rows.to_text();
            let p_txt = self.post_owners.to_text();
            p.adopt_channel_and_drop_old(
                &fid,
                &self.runtime,
                ferry_secret,
                &self.petnames,
                &g_txt,
                &p_txt,
            )?;
        }
        Ok(())
    }

    /// `D13` **Adopt & Merge**: switch this Hub to `(new_channel_id, new_ferry_secret)`, re-sign
    /// all live local guest check-ins, open/answered posts, blob pins, field teams, and bulletin
    /// into the adopted channel, preserve `StrictPqMac` + PQ burn state (`F-03`), remove the
    /// superseded channel from `LanternVault.channels`, and queue immediate sync.
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    pub fn adopt_and_merge_channel(
        &mut self,
        new_channel_id: [u8; 16],
        new_ferry_secret: [u8; 32],
        peer_pk: PeerId,
        peer_petname: Option<&str>,
        extra_peers: &BTreeSet<PeerId>,
        peer_udp: Option<SocketAddr>,
        now: Instant,
    ) -> Result<(), OpsRuntimeError> {
        self.adopt_and_merge_channel_with_pq(
            new_channel_id,
            new_ferry_secret,
            peer_pk,
            peer_petname,
            extra_peers,
            peer_udp,
            now,
            false,
            &BTreeMap::new(),
        )
    }

    /// `D13` + `D14` **Adopt & Merge** with monotonic `StrictPqMac` promotion and write-once
    /// `pq_burn_commits` + verified `pq_burn_proofs` preservation (`F-03`).
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    pub fn adopt_and_merge_channel_with_pq(
        &mut self,
        new_channel_id: [u8; 16],
        new_ferry_secret: [u8; 32],
        peer_pk: PeerId,
        peer_petname: Option<&str>,
        extra_peers: &BTreeSet<PeerId>,
        peer_udp: Option<SocketAddr>,
        _now: Instant,
        promote_strict_pq: bool,
        incoming_pq_commits: &BTreeMap<PeerId, [u8; 32]>,
    ) -> Result<(), OpsRuntimeError> {
        let old_fid = self.runtime.flock_id_hex.clone();
        let old_cfg = self.runtime.state.config.clone();
        let old_blk = self.runtime.state.blocked_latch.clone();
        let old_pq_proofs = self.runtime.state.committed.pq_burn_proofs.clone();
        let self_id = old_cfg.self_id;

        let mut local_guests: Vec<(u16, WelfareStatus, String, String, u32, Option<GuestOrigin>)> =
            Vec::new();
        for (subj, rec) in &self.runtime.state.committed.roll_call {
            if let SubjectKey::Guest { hub, slot } = *subj
                && hub == self_id
                && rec.has_checkin()
                && !rec.is_dismissed_live(&old_blk)
            {
                let origin = self.guest_rows.origin_of(slot, rec.inc, rec.seq);
                local_guests.push((
                    slot,
                    rec.status,
                    rec.handle.clone(),
                    rec.note.clone(),
                    rec.epoch_day,
                    origin,
                ));
            }
        }

        let mut local_posts: Vec<(
            u8,
            PostKind,
            QCode,
            Urgency,
            bool,
            Option<GeoPoint>,
            String,
            String,
            String,
            u32,
            Option<Fingerprint>,
        )> = Vec::new();
        for (bkey, rec) in &self.runtime.state.committed.board {
            if bkey.author != self_id || !rec.has_open_body {
                continue;
            }
            let is_closed =
                rec.author_closed || rec.coord_closers.iter().any(|c| !old_blk.contains(c));
            if is_closed {
                continue;
            }
            let owner = self
                .post_owners
                .owner_of(bkey.slot, rec.slot_inc, rec.slot_seq);
            local_posts.push((
                bkey.slot,
                rec.post_kind,
                rec.q_code,
                rec.urgency,
                rec.is_confirmed_live(&old_blk),
                rec.geo,
                rec.place.clone(),
                rec.body.clone(),
                rec.contact.clone(),
                rec.epoch_day,
                owner,
            ));
        }

        let mut local_blobs: Vec<(BlobHash, u32, u8, String)> = Vec::new();
        for (&bh, rec) in &self.runtime.state.committed.blob_pins {
            if let Some(ent) = rec.pinner_entries.get(&self_id) {
                local_blobs.push((bh, ent.size, ent.kind, ent.filename.clone()));
            } else if rec.pinners.contains(&self_id) {
                local_blobs.push((bh, rec.size, rec.kind, rec.filename.clone()));
            }
        }

        let mut local_teams: Vec<(
            u8,
            WelfareStatus,
            bool,
            u8,
            u8,
            Option<GeoPoint>,
            String,
            String,
            u32,
        )> = Vec::new();
        for (tkey, rec) in &self.runtime.state.committed.teams {
            if tkey.hub == self_id {
                local_teams.push((
                    tkey.slot,
                    rec.status,
                    rec.active_in_field,
                    rec.headcount,
                    rec.interval_mins,
                    rec.geo,
                    rec.callsign.clone(),
                    rec.sector.clone(),
                    rec.epoch_day,
                ));
            }
        }

        let local_bulletin: Option<(String, u32)> = self
            .runtime
            .state
            .committed
            .bulletins
            .get(&self_id)
            .filter(|b| !b.body.is_empty())
            .map(|b| (b.body.clone(), b.epoch_day));

        let mut members = BTreeSet::from([self_id]);
        let mut coordinators = BTreeSet::from([self_id]);
        let mut hub_relays = BTreeSet::from([self_id]);
        for &p in std::iter::once(&peer_pk).chain(extra_peers.iter()) {
            if !old_blk.contains(&p) {
                validate_peer_key_and_prefix8(p, &members)?;
                members.insert(p);
                coordinators.insert(p);
                hub_relays.insert(p);
            }
        }
        let mut new_cfg =
            OpsConfig::production(self_id, new_channel_id, members, coordinators, hub_relays);
        new_cfg.max_guests_per_hub = old_cfg.max_guests_per_hub;
        new_cfg.max_post_slots = old_cfg.max_post_slots;
        new_cfg.max_blobs_per_member = old_cfg.max_blobs_per_member;
        new_cfg.max_teams_per_hub = old_cfg.max_teams_per_hub;
        new_cfg.channel_auth_mode =
            if old_cfg.channel_auth_mode == ChannelAuthMode::StrictPqMac || promote_strict_pq {
                ChannelAuthMode::StrictPqMac
            } else {
                ChannelAuthMode::HybridOptional
            };
        new_cfg.pq_burn_commits = old_cfg.pq_burn_commits;
        for (&peer, &commit) in incoming_pq_commits {
            new_cfg.pq_burn_commits.entry(peer).or_insert(commit);
        }

        // Snapshot pre-migration state so a WAL persistence failure rolls back atomically (`P4`).
        let prev_flock_id = self.runtime.flock_id_hex.clone();
        let prev_state = self.runtime.state.clone();
        let prev_ferry_secret = self.ferry_secret;
        let prev_petnames = self.petnames.clone();
        let injected_disk_fail = std::mem::take(&mut self.runtime.inject_disk_fail_next);

        let new_fid = hex::encode(new_channel_id);
        let new_state = OpsState::new(new_cfg, self.observed_epoch);
        self.runtime.flock_id_hex = new_fid;
        self.runtime.state = new_state;
        // Re-apply verified PQ burn preimage proofs before unioning `old_blk` so both
        // `blocked_latch` and `committed.pq_burn_proofs` survive channel adoption (`F-03`).
        for (target, preimage) in old_pq_proofs {
            let _ = self
                .runtime
                .drive_event_with_persist(OpsEvent::ReceivePqBurn { target, preimage }, |_| Ok(()));
        }
        let _ = self.runtime.drain_outbound_pq_burns();
        self.runtime.state.blocked_latch.extend(old_blk);
        self.runtime.half_reassembler = OpsHalfReassembler::default();
        self.half_reassembler = OpsHalfReassembler::default();
        self.ferry_secret = Some(new_ferry_secret);

        if let Some(name) = peer_petname {
            let clean = truncate_petname(name);
            if !clean.is_empty() {
                self.petnames.insert(peer_pk, clean);
            }
        }

        let mut new_guest_rows = GuestRows::default();
        let mut new_post_owners = PostOwners::default();
        let mut resigned_txs: Vec<SignedOpsTxV1> = Vec::new();

        let mut guests_by_epoch: BTreeMap<
            u32,
            Vec<(u16, WelfareStatus, String, String, Option<GuestOrigin>)>,
        > = BTreeMap::new();
        for (slot, status, handle, note, epoch_day, origin) in local_guests {
            guests_by_epoch
                .entry(epoch_day)
                .or_default()
                .push((slot, status, handle, note, origin));
        }
        for (epoch_day, group) in guests_by_epoch {
            let mut slot_origins: BTreeMap<u16, GuestOrigin> = BTreeMap::new();
            let mut batch_input: Vec<(u16, WelfareStatus, String, String)> =
                Vec::with_capacity(group.len());
            for (slot, status, handle, note, origin) in group {
                if let Some(o) = origin {
                    slot_origins.insert(slot, o);
                }
                batch_input.push((slot, status, handle, note));
            }
            let start_inc = self.runtime.state.committed.local_inc;
            let start_seq = self.runtime.state.committed.local_seq.saturating_add(1);
            if let Ok(batched_txs) = OpsState::build_local_guest_batch_txs(
                &self.runtime.local_kp,
                &new_channel_id,
                start_inc,
                start_seq,
                epoch_day,
                &batch_input,
            ) {
                for tx in batched_txs {
                    let (inc, seq) = (tx.inc, tx.seq);
                    if self
                        .runtime
                        .drive_event_with_persist(
                            OpsEvent::LocalPublishTx { tx: tx.clone() },
                            |_| Ok(()),
                        )
                        .is_ok()
                    {
                        for atom in &tx.atoms {
                            if let OpsAtomWire::GuestCheckIn { slot, .. } = atom
                                && let Some(o) = slot_origins.get(slot)
                            {
                                new_guest_rows.record(*slot, inc, seq, o.clone());
                            }
                        }
                        resigned_txs.push(tx);
                    }
                }
            }
        }

        for (
            slot,
            post_kind,
            q_code,
            urgency,
            confirmed,
            geo,
            place,
            body,
            contact,
            epoch_day,
            owner,
        ) in local_posts
        {
            let (slot_inc, slot_seq) = (1u32, 1u32);
            let atom = OpsAtom::OpenPostV2 {
                slot,
                slot_inc,
                slot_seq,
                post_kind,
                q_code,
                urgency,
                confirmed,
                geo,
                place,
                body,
                contact,
            };
            if let Ok(tx) =
                self.runtime
                    .state
                    .build_local_tx(&self.runtime.local_kp, epoch_day, &[atom])
                && self
                    .runtime
                    .drive_event_with_persist(OpsEvent::LocalPublishTx { tx: tx.clone() }, |_| {
                        Ok(())
                    })
                    .is_ok()
            {
                if let Some(fp) = owner {
                    new_post_owners.record(slot, slot_inc, slot_seq, fp);
                }
                resigned_txs.push(tx);
            }
        }

        for (blob_hash, size, kind, filename) in local_blobs {
            let atom = OpsAtom::PinBlob {
                blob_hash,
                size,
                kind,
                filename,
            };
            if let Ok(tx) = self.runtime.state.build_local_tx(
                &self.runtime.local_kp,
                self.observed_epoch,
                &[atom],
            ) && self
                .runtime
                .drive_event_with_persist(OpsEvent::LocalPublishTx { tx: tx.clone() }, |_| Ok(()))
                .is_ok()
            {
                resigned_txs.push(tx);
            }
        }

        for (
            slot,
            status,
            active_in_field,
            headcount,
            interval_mins,
            geo,
            callsign,
            sector,
            epoch_day,
        ) in local_teams
        {
            let atom = OpsAtom::TeamCheckIn {
                slot,
                status,
                active_in_field,
                headcount,
                interval_mins,
                geo,
                callsign,
                sector,
            };
            if let Ok(tx) =
                self.runtime
                    .state
                    .build_local_tx(&self.runtime.local_kp, epoch_day, &[atom])
                && self
                    .runtime
                    .drive_event_with_persist(OpsEvent::LocalPublishTx { tx: tx.clone() }, |_| {
                        Ok(())
                    })
                    .is_ok()
            {
                resigned_txs.push(tx);
            }
        }

        if let Some((body, epoch_day)) = local_bulletin
            && let Ok(tx) =
                self.runtime
                    .state
                    .build_local_bulletin_tx(&self.runtime.local_kp, epoch_day, body)
            && self
                .runtime
                .drive_event_with_persist(OpsEvent::LocalPublishTx { tx: tx.clone() }, |_| Ok(()))
                .is_ok()
        {
            resigned_txs.push(tx);
        }

        let g_txt = new_guest_rows.to_text();
        let p_txt = new_post_owners.to_text();

        let persist_res: Result<(), OpsRuntimeError> = if injected_disk_fail {
            Err(OpsRuntimeError::Persistence(
                "WAL persistence failed during adopt_and_merge (disk full or voltage brownout)"
                    .into(),
            ))
        } else if let Some(ref mut p) = self.persistence {
            p.adopt_channel_and_drop_old(
                &old_fid,
                &self.runtime,
                new_ferry_secret,
                &self.petnames,
                &g_txt,
                &p_txt,
            )
        } else {
            Ok(())
        };
        if let Err(err) = persist_res {
            self.runtime.flock_id_hex = prev_flock_id;
            self.runtime.state = prev_state;
            self.ferry_secret = prev_ferry_secret;
            self.petnames = prev_petnames;
            return Err(err);
        }
        self.guest_rows = new_guest_rows;
        self.post_owners = new_post_owners;
        if let Some(files) = &self.owner_files {
            save_owner_file(&files.guests, &g_txt);
            save_owner_file(&files.posts, &p_txt);
        }

        self.discovered_hubs.remove(&peer_pk);
        self.pending_link_approvals.remove(&peer_pk);
        self.pending_link_grants.remove(&peer_pk);
        self.udp_repair_cooldown.clear();
        self.rf_repair_backoff.clear();
        self.trickle_repairs.clear();
        self.sent_sub_digests.clear();
        self.sub_digest_awaiting_reply = [false; 8];
        self.known_roster_vouches.clear();
        self.last_roster_vouch_announce = None;
        self.has_dynamic_roster_vouches = true;
        for tx in resigned_txs {
            enqueue_eager_tx(self, tx);
        }
        for vf in self.build_roster_vouch_frames() {
            self.push_rf_control(vf.clone());
            self.push_udp_control(None, vf.clone());
            if let Some(sa) = peer_udp {
                self.push_udp_control(Some(sa), vf);
            }
        }
        let salt = self.beacon_nonce.wrapping_add(1).max(1);
        let digest = self.encode_sync_digest(salt);
        self.push_rf_control(digest.clone());
        self.push_udp_control(peer_udp, digest);
        Ok(())
    }

    /// Authorize a peer Hub `64`-hex public key (ONLY if a same-`flock_tag` `HubBeaconV1` was heard)
    /// OR merge/adopt a signed `lantern1:` team invite, persisting to the vault and clearing
    /// anti-entropy repair cooldowns. Returns the number of newly added peer Hubs.
    pub fn pair_peer_or_invite(&mut self, raw_input: &str) -> Result<usize, OpsRuntimeError> {
        let trimmed = raw_input.trim();
        if trimmed.is_empty() {
            return Err(OpsRuntimeError::Operation(
                "enter a lantern1:... team invite or 64-hex Hub ID".into(),
            ));
        }
        let cfg = self.runtime.state.config.clone();
        let blk = self.runtime.state.blocked_latch.clone();
        let to_add: BTreeSet<PeerId> = if trimmed.starts_with("lantern1:") {
            let invite = LanternPeerInvite::verify_and_decode(trimmed)?;
            if blk.contains(&invite.inviter_pk) {
                return Err(OpsRuntimeError::Operation(
                    "that Hub ID is blocked on this node".into(),
                ));
            }
            if invite.channel_id != cfg.channel_id {
                let mut extra = invite.peer_pks.clone();
                extra.insert(invite.inviter_pk);
                let pet_opt = (!invite.inviter_petname.trim().is_empty())
                    .then_some(invite.inviter_petname.as_str());
                let promote_strict = invite.channel_auth_mode == ChannelAuthMode::StrictPqMac;
                self.adopt_and_merge_channel_with_pq(
                    invite.channel_id,
                    invite.ferry_secret,
                    invite.inviter_pk,
                    pet_opt,
                    &extra,
                    None,
                    Instant::now(),
                    promote_strict,
                    &invite.pq_burn_commits,
                )?;
                let added = self
                    .runtime
                    .state
                    .config
                    .members
                    .iter()
                    .filter(|p| **p != cfg.self_id)
                    .count();
                return Ok(added);
            }
            if !cfg.members.contains(&invite.inviter_pk) {
                return Err(OpsRuntimeError::Operation(
                    "team invite signer is not an authorized member of this Hub's channel".into(),
                ));
            }
            if self.ferry_secret.is_none()
                || invite.channel_auth_mode == ChannelAuthMode::StrictPqMac
            {
                self.ferry_secret = Some(invite.ferry_secret);
            }
            if invite.channel_auth_mode == ChannelAuthMode::StrictPqMac {
                self.runtime.state.config.channel_auth_mode = ChannelAuthMode::StrictPqMac;
            }
            for (&peer, &commit) in &invite.pq_burn_commits {
                let _ = self.runtime.drive_event_with_persist(
                    OpsEvent::RegisterPqBurnCommit { peer, commit },
                    |_| Ok(()),
                );
            }
            if !invite.inviter_petname.trim().is_empty() {
                let clean = truncate_petname(&invite.inviter_petname);
                if !clean.is_empty() {
                    self.petnames.insert(invite.inviter_pk, clean.clone());
                    let fid = self.runtime.flock_id_hex.clone();
                    if let Some(ref mut p) = self.persistence {
                        p.record_peer_petname(&fid, invite.inviter_pk, &clean);
                    }
                }
            }
            invite
                .all_peers()
                .into_iter()
                .filter(|p| !blk.contains(p))
                .collect()
        } else {
            let pid = PeerId::from_hex(trimmed)
                .map_err(|e| OpsRuntimeError::Operation(format!("invalid Hub ID hex: {e}")))?;
            if blk.contains(&pid) {
                return Err(OpsRuntimeError::Operation(
                    "that Hub ID is blocked on this node".into(),
                ));
            }
            let expected_tag = FlockTag::derive(&cfg.channel_id);
            let same_flock_beacon = self
                .discovered_hubs
                .get(&pid)
                .is_some_and(|d| d.flock_tag == expected_tag);
            if !cfg.members.contains(&pid) && !same_flock_beacon {
                return Err(OpsRuntimeError::Operation(
                    "raw 64-hex Hub ID requires a matching nearby Hub beacon; tap Link & Sync under Nearby Hubs or paste the lantern1:... invite token".into(),
                ));
            }
            if let Some(d) = self.discovered_hubs.remove(&pid)
                && !d.petname.is_empty()
            {
                self.petnames.insert(pid, d.petname.clone());
                let fid = self.runtime.flock_id_hex.clone();
                if let Some(ref mut p) = self.persistence {
                    p.record_peer_petname(&fid, pid, &d.petname);
                }
            }
            BTreeSet::from([pid])
        };

        let before_count = cfg.members.len();
        let mut members = cfg.members;
        let mut coordinators = cfg.coordinators;
        let mut hub_relays = cfg.hub_relays;
        for p in to_add {
            validate_peer_key_and_prefix8(p, &members)?;
            members.insert(p);
            coordinators.insert(p);
            hub_relays.insert(p);
        }
        let added = members.len().saturating_sub(before_count);
        self.runtime.drive_event_with_persist(
            OpsEvent::ConfigureRoster {
                members,
                coordinators,
                hub_relays,
            },
            |_| Ok(()),
        )?;
        if let Some(ref mut p) = self.persistence {
            p.sync_runtime(&self.runtime)?;
        }
        self.udp_repair_cooldown.clear();
        self.rf_repair_backoff.clear();
        if added > 0 {
            self.has_dynamic_roster_vouches = true;
            for vf in self.build_roster_vouch_frames() {
                self.push_rf_control(vf.clone());
                self.push_udp_control(None, vf);
            }
        }
        Ok(added)
    }

    /// Attach the channel's 32-byte `.bfferry` AEAD secret for Desk Mode USB/phone bundle sync.
    pub fn set_ferry_secret(&mut self, ferry_secret: [u8; 32]) {
        self.ferry_secret = Some(ferry_secret);
    }

    /// Refresh the Hub's advisory UTC-day clock from a shell wall-clock reading:
    /// - Rewound or pre-2026 clocks (`< MIN_PLAUSIBLE_EPOCH_DAY` or `< committed.epoch_floor`)
    ///   yield `observed_epoch = 0` (`ClockBadge::Unverified` -> `"Date unknown"`), never fabricating
    ///   stale multi-hundred-day ages after an off-grid Raspberry Pi battery swap!
    /// - Midnight rollovers advance `committed.epoch_floor` through the `P4` WAL gate (`ConfirmEpochJump`
    ///   when bootstrapping from `0`, or `AdvanceEpoch` within `+30d`).
    pub fn observe_wall_epoch(&mut self, raw_wall_epoch: u32) -> Result<(), OpsRuntimeError> {
        let floor = self.runtime.state.committed.epoch_floor;
        let effective = sanitize_observed_epoch(raw_wall_epoch, floor);
        self.observed_epoch = effective;
        if effective > floor {
            let ev = if floor == 0 {
                OpsEvent::ConfirmEpochJump {
                    confirmed_epoch: effective,
                }
            } else {
                OpsEvent::AdvanceEpoch {
                    observed_epoch: effective,
                }
            };
            let mut persistence = self.persistence.take();
            let fid = self.runtime.flock_id_hex.clone();
            let res = self.runtime.drive_event_with_persist(ev, |pending| {
                if let Some(ref mut p) = persistence {
                    p.save_pending_ops(&fid, pending)?;
                }
                Ok(())
            });
            self.persistence = persistence;
            res?;
        }
        Ok(())
    }

    /// Export all unblocked committed ops as an encrypted `.bfferry` bundle for USB/phone sneakernet.
    pub fn export_ferry_bytes<R: RngCore + rand::CryptoRng>(
        &self,
        rng: &mut R,
    ) -> Result<Vec<u8>, OpsRuntimeError> {
        let secret = self.ferry_secret.ok_or_else(|| {
            OpsRuntimeError::Operation("ferry sync secret is not configured on this Hub".into())
        })?;
        self.runtime.export_ferry_bundle(&secret, rng)
    }

    /// Decrypt, verify, and merge an inbound `.bfferry` USB/phone bundle into the live Hub through
    /// the `P4` WAL gate, immediately queueing any newly committed ops for eager RF + UDP relay!
    ///
    /// Returns `(decoded_ops_in_bundle, newly_committed_ops)`.
    pub fn import_ferry_bytes(
        &mut self,
        bundle_bytes: &[u8],
        now: Instant,
    ) -> Result<(usize, usize), OpsRuntimeError> {
        let secret = self.ferry_secret.ok_or_else(|| {
            OpsRuntimeError::Operation("ferry sync secret is not configured on this Hub".into())
        })?;
        let before: BTreeSet<OpHash> = self
            .runtime
            .state
            .committed
            .op_log
            .keys()
            .copied()
            .collect();
        let mut persistence = self.persistence.take();
        let fid = self.runtime.flock_id_hex.clone();
        let res = self
            .runtime
            .import_ferry_bundle(bundle_bytes, &secret, |pending| {
                if let Some(ref mut p) = persistence {
                    p.save_pending_ops(&fid, pending)?;
                }
                Ok(())
            });
        self.persistence = persistence;
        let decoded = res?;

        let self_id = self.runtime.state.config.self_id;
        let newly_added: Vec<SignedOpsTxV1> = self
            .runtime
            .state
            .committed
            .op_log
            .iter()
            .filter(|(h, _)| !before.contains(h))
            .map(|(_, tx)| tx.clone())
            .collect();
        if !newly_added.is_empty() {
            self.link.note_heard(now);
        }
        for tx in &newly_added {
            if tx.signer != self_id {
                self.link.note_author(now, tx.signer);
            }
            enqueue_eager_tx(self, tx.clone());
        }
        Ok((decoded, newly_added.len()))
    }

    /// Project the Hub's view, collapsing identical multi-Hub stock-radio echoes (`B6`) across
    /// distinct `hub_relays` with zero timers or wire changes while preserving local browser
    /// ownership (`post_owners`) so guests never lose their Close button.
    pub fn project_deduped_view(&self) -> ProjectedView {
        let raw = self.runtime.project_view();
        dedup_multi_hub_echoes_with_guest_rows(
            &raw,
            self.runtime.state.config.self_id,
            &self.runtime.state.config.hub_relays,
            &self.post_owners,
            Some(&self.guest_rows),
        )
    }

    /// Enqueue a newly committed local transaction for eager fanout across all attached radios + UDP.
    pub fn enqueue_eager_tx(&mut self, tx: SignedOpsTxV1) {
        enqueue_eager_tx(self, tx);
    }

    /// Drain newly committed local transactions queued for eager UDP push (`<= 64` bounded).
    pub fn drain_eager_udp_txs(&mut self) -> Vec<SignedOpsTxV1> {
        std::mem::take(&mut self.eager_udp_queue)
    }

    /// Handle to the async UDP wakeup primitive so multi-task sync loops wake on local writes.
    pub fn udp_notify(&self) -> Arc<Notify> {
        Arc::clone(&self.udp_notify)
    }

    /// Total full-file BLAKE3 verification passes executed across `/blob/<hash>` requests.
    pub fn blob_hash_computations(&self) -> u64 {
        self.blob_cache
            .lock()
            .map(|g| g.hash_computations)
            .unwrap_or(0)
    }

    /// Derive the 256-bit symmetric PQ-PSK channel MAC key (`D14`) when a channel `ferry_secret`
    /// is configured on this Hub.
    pub fn pq_channel_mac_key(&self) -> Option<[u8; 32]> {
        self.ferry_secret
            .map(|s| derive_pq_channel_mac_key(&self.runtime.state.config.channel_id, &s))
    }

    /// Wrap an inner ops wire frame in `0x26 PqChannelAuthV1` whenever a symmetric PQ-PSK channel
    /// MAC key is configured (`D14`).
    pub fn wrap_wire_frame(&self, inner: Vec<u8>) -> Vec<u8> {
        if let Some(key) = self.pq_channel_mac_key() {
            seal_pq_auth_frame(&key, &inner).unwrap_or(inner)
        } else {
            inner
        }
    }

    /// Encode this Hub's salted `SyncDigestV1` (`32B` bare or `49B` wrapped in `0x26`).
    pub fn encode_sync_digest(&self, salt: u32) -> Vec<u8> {
        self.wrap_wire_frame(
            compute_sync_digest(&self.runtime.state, salt)
                .encode()
                .to_vec(),
        )
    }

    /// Verify and apply an inbound or operator-issued `0x25 PqBurnRevocationV1` through the
    /// `P4` WAL gate (`D14`, `PQ-1`). Returns the `0x26`-wrapped (or bare) `0x25` frame if this
    /// Hub newly committed the revocation and should relay it across transports.
    pub fn ingest_pq_burn(
        &mut self,
        burn: PqBurnRevocationV1,
        now: Instant,
    ) -> Result<Option<Vec<u8>>, OpsRuntimeError> {
        if burn.flock_tag != FlockTag::derive(&self.runtime.state.config.channel_id) {
            return Ok(None);
        }
        let fid = self.runtime.flock_id_hex.clone();
        let persistence = &mut self.persistence;
        let _ = self.runtime.drive_event_with_persist(
            OpsEvent::ReceivePqBurn {
                target: burn.target,
                preimage: burn.preimage,
            },
            |pending| {
                if let Some(p) = persistence.as_mut() {
                    p.save_pending_ops(&fid, pending)?;
                }
                Ok(())
            },
        )?;
        let burns = self.runtime.drain_outbound_pq_burns();
        if burns.is_empty() {
            return Ok(None);
        }
        if let Some(p) = self.persistence.as_mut() {
            p.sync_runtime(&self.runtime)?;
        }
        self.link.note_heard(now);
        let wrapped = self.wrap_wire_frame(burns[0].encode().to_vec());
        Ok(Some(wrapped))
    }

    /// Apply a local operator-initiated PQ emergency burn (`--pq-burn` or `/desk`) and enqueue
    /// immediate `0x25` broadcast across all attached radios + UDP peers (`D14`, `P4`).
    pub fn trigger_local_pq_burn(
        &mut self,
        target: PeerId,
        preimage: [u8; 32],
        now: Instant,
    ) -> Result<bool, OpsRuntimeError> {
        let burn = PqBurnRevocationV1::new(&self.runtime.state.config.channel_id, target, preimage);
        if let Some(wrapped) = self.ingest_pq_burn(burn, now)? {
            self.push_rf_control(wrapped.clone());
            self.push_udp_control(None, wrapped);
            return Ok(true);
        }
        Ok(false)
    }

    /// Build `0x26`-wrapped (or bare) `0x28 RosterVouchV1` endorsement frames for all currently
    /// authorized, unblocked channel peers (`F-04`), including this Hub's own public
    /// `pq_burn_commit` (`peer_pk == self_id`) when registered so linked peers learn burn commits.
    pub fn build_roster_vouch_frames(&self) -> Vec<Vec<u8>> {
        let cfg = &self.runtime.state.config;
        let blk = &self.runtime.state.blocked_latch;
        let self_id = cfg.self_id;
        if !cfg.coordinators.contains(&self_id) || blk.contains(&self_id) {
            return self
                .known_roster_vouches
                .iter()
                .filter(|(p, _)| !blk.contains(p))
                .map(|(_, v)| self.wrap_wire_frame(v.encode()))
                .collect();
        }
        let peers: BTreeSet<PeerId> = cfg
            .members
            .iter()
            .chain(cfg.coordinators.iter())
            .chain(cfg.hub_relays.iter())
            .copied()
            .filter(|p| !blk.contains(p) && (*p != self_id || cfg.pq_burn_commits.contains_key(p)))
            .collect();
        let mut out = Vec::with_capacity(peers.len());
        for peer_pk in peers {
            let is_coord = cfg.coordinators.contains(&peer_pk);
            let is_hub = cfg.hub_relays.contains(&peer_pk);
            let commit = cfg.pq_burn_commits.get(&peer_pk).copied();
            if let Ok(vouch) = RosterVouchV1::sign(
                &self.runtime.local_kp,
                &cfg.channel_id,
                peer_pk,
                is_coord,
                is_hub,
                commit,
            ) {
                out.push(self.wrap_wire_frame(vouch.encode()));
            }
        }
        out
    }

    fn maybe_catchup_roster_vouches(&mut self, now: Instant) -> Vec<Vec<u8>> {
        const ROSTER_VOUCH_ANNOUNCE_COOLDOWN: Duration = Duration::from_secs(30);
        if !self.has_dynamic_roster_vouches || self.runtime.state.config.members.len() <= 2 {
            return Vec::new();
        }
        if self
            .last_roster_vouch_announce
            .is_some_and(|t| now.saturating_duration_since(t) < ROSTER_VOUCH_ANNOUNCE_COOLDOWN)
        {
            return Vec::new();
        }
        self.last_roster_vouch_announce = Some(now);
        self.build_roster_vouch_frames()
    }

    fn maybe_request_or_catchup_roster_vouches(&mut self, now: Instant) -> Vec<Vec<u8>> {
        const ROSTER_VOUCH_ANNOUNCE_COOLDOWN: Duration = Duration::from_secs(30);
        if !self.has_dynamic_roster_vouches {
            return Vec::new();
        }
        if self
            .last_roster_vouch_announce
            .is_some_and(|t| now.saturating_duration_since(t) < ROSTER_VOUCH_ANNOUNCE_COOLDOWN)
        {
            return Vec::new();
        }
        self.last_roster_vouch_announce = Some(now);
        self.build_roster_vouch_frames()
    }

    /// Verify and apply an inbound `0x28 RosterVouchV1` (`F-04`) against currently unblocked
    /// channel coordinators, persisting newly endorsed peers (and optional `pq_burn_commit`s)
    /// into `OpsConfig` and the `LNVT1` vault.
    pub fn ingest_roster_vouch(
        &mut self,
        vouch: RosterVouchV1,
        now: Instant,
    ) -> Result<RosterVouchOutcome, OpsRuntimeError> {
        let cid = self.runtime.state.config.channel_id;
        if vouch.flock_tag != FlockTag::derive(&cid) {
            return Ok(RosterVouchOutcome::Rejected);
        }
        let blk = &self.runtime.state.blocked_latch;
        if blk.contains(&vouch.peer_pk) {
            return Ok(RosterVouchOutcome::Rejected);
        }
        let coords = &self.runtime.state.config.coordinators;
        let Ok(voucher_pk) = vouch.verify_against_coordinators(&cid, coords, blk) else {
            return Ok(RosterVouchOutcome::Rejected);
        };
        self.pending_link_approvals.remove(&voucher_pk);
        self.pending_link_approvals.remove(&vouch.peer_pk);

        self.has_dynamic_roster_vouches = true;
        let cfg = &self.runtime.state.config;
        let was_member = cfg.members.contains(&vouch.peer_pk);
        let was_coord = cfg.coordinators.contains(&vouch.peer_pk);
        let was_hub = cfg.hub_relays.contains(&vouch.peer_pk);
        let had_commit = cfg.pq_burn_commits.contains_key(&vouch.peer_pk);

        let need_member = !was_member;
        let need_coord = vouch.is_coord && !was_coord;
        let need_hub = vouch.is_hub && !was_hub;
        let need_commit = vouch.pq_burn_commit.is_some() && !had_commit;

        self.known_roster_vouches
            .entry(vouch.peer_pk)
            .or_insert_with(|| vouch.clone());

        if !(need_member || need_coord || need_hub || need_commit) {
            return Ok(RosterVouchOutcome::AlreadyKnownVerified);
        }

        let mut members = cfg.members.clone();
        let mut coordinators = cfg.coordinators.clone();
        let mut hub_relays = cfg.hub_relays.clone();
        if !was_member {
            validate_peer_key_and_prefix8(vouch.peer_pk, &members)?;
            members.insert(vouch.peer_pk);
        }
        if vouch.is_coord {
            coordinators.insert(vouch.peer_pk);
        }
        if vouch.is_hub {
            hub_relays.insert(vouch.peer_pk);
        }
        self.runtime.drive_event_with_persist(
            OpsEvent::ConfigureRoster {
                members,
                coordinators,
                hub_relays,
            },
            |_| Ok(()),
        )?;
        if let Some(commit) = vouch.pq_burn_commit {
            let _ = self.runtime.drive_event_with_persist(
                OpsEvent::RegisterPqBurnCommit {
                    peer: vouch.peer_pk,
                    commit,
                },
                |_| Ok(()),
            );
        }
        if let Some(ref mut p) = self.persistence {
            p.sync_runtime(&self.runtime)?;
        }
        self.discovered_hubs.remove(&vouch.peer_pk);
        self.udp_repair_cooldown.clear();
        self.rf_repair_backoff.clear();
        self.last_roster_vouch_announce = None;
        self.link.note_heard(now);

        let self_id = self.runtime.state.config.self_id;
        let relay_vouch = if self.runtime.state.config.coordinators.contains(&self_id)
            && !self.runtime.state.blocked_latch.contains(&self_id)
        {
            let commit = self
                .runtime
                .state
                .config
                .pq_burn_commits
                .get(&vouch.peer_pk)
                .copied();
            RosterVouchV1::sign(
                &self.runtime.local_kp,
                &cid,
                vouch.peer_pk,
                self.runtime
                    .state
                    .config
                    .coordinators
                    .contains(&vouch.peer_pk),
                self.runtime
                    .state
                    .config
                    .hub_relays
                    .contains(&vouch.peer_pk),
                commit,
            )
            .unwrap_or(vouch)
        } else {
            vouch
        };
        Ok(RosterVouchOutcome::NewlyApplied(
            self.wrap_wire_frame(relay_vouch.encode()),
        ))
    }

    /// Drain newly committed local transactions (plus any salvaged frames from an interrupted USB
    /// write burst) queued for eager MeshCore RF push, encoded into `<= max_mtu` frames.
    pub fn drain_eager_rf_frames(&mut self, max_mtu: usize) -> Vec<Vec<u8>> {
        let mac_key = self.pq_channel_mac_key();
        let mut out: Vec<Vec<u8>> = self.unsent_rf_wire_queue.drain(..).collect();
        for tx in std::mem::take(&mut self.eager_rf_queue) {
            if let Ok(chunks) = encode_tx_for_mtu_pq(&tx, max_mtu, mac_key.as_ref()) {
                out.extend(chunks);
            }
        }
        out
    }

    /// Re-queue unsent pre-encoded RF wire frames when a USB serial write fails mid-burst so they
    /// transmit immediately upon USB cable reconnect without waiting 60s for a peer digest timer.
    pub fn requeue_unsent_rf_frames(&mut self, unsent: &[Vec<u8>]) {
        for frame in unsent.iter().rev() {
            if self.unsent_rf_wire_queue.len() >= 128 {
                self.unsent_rf_wire_queue.pop_back();
            }
            self.unsent_rf_wire_queue.push_front(frame.clone());
        }
    }

    /// Flush up to `max_txs` Trickle-scheduled RF repairs whose polite-listen window has elapsed
    /// at `now` in `(triage_tier, prior_attempts, salted_rank, OpHash)` priority order (`F-07`),
    /// encoding oversized ops via `0x22` halves so `<= max_mtu` is always honoured.
    pub fn flush_due_rf_repairs(
        &mut self,
        now: Instant,
        max_mtu: usize,
        max_txs: usize,
    ) -> Vec<Vec<u8>> {
        let mac_key = self.pq_channel_mac_key();
        flush_trickle_repair_map(
            &mut self.trickle_repairs,
            &mut self.overheard_rf_ops,
            &mut self.rf_repair_backoff,
            now,
            max_mtu,
            max_txs,
            mac_key.as_ref(),
        )
    }

    /// Load the saved ownership tables next to `vault_path` (`<vault>.guests` and
    /// `<vault>.posts`; a missing file is an empty table) and save them after every change, so
    /// returning guests keep their row and can still close their posts across restarts.
    ///
    /// A file that exists but does not parse is an error: the Hub refuses to guess.
    /// Load guest-row and post-closer ownership tables.
    ///
    /// When `LNVT1` vault persistence is attached (`D10` / WP-1.4), ownership tables live
    /// encrypted inside `LanternChannel` (`guest_rows_text` / `post_closers_text`). Any legacy
    /// plaintext `<vault>.guests` / `<vault>.posts` sidecars found on disk are imported into the
    /// encrypted vault, flushed atomically, and removed.
    pub fn persist_ownership_next_to(&mut self, vault_path: &Path) -> Result<(), OpsRuntimeError> {
        let files = OwnerFiles::next_to(vault_path);
        if let Some(persistence) = self.persistence.as_mut() {
            let fid = self.runtime.flock_id_hex.clone();
            let (vault_guests, vault_posts) = persistence.load_ownership(&fid)?;
            let mut migrated_guests = false;
            let mut migrated_posts = false;

            if !vault_guests.trim().is_empty() {
                self.guest_rows = GuestRows::parse(&vault_guests).map_err(|e| {
                    OpsRuntimeError::Operation(format!("in-vault guest ownership corrupt: {e}"))
                })?;
            } else if files.guests.exists() {
                self.guest_rows = load_owner_file(&files.guests, GuestRows::parse)?;
                migrated_guests = true;
            } else {
                self.guest_rows = GuestRows::default();
            }

            if !vault_posts.trim().is_empty() {
                self.post_owners = PostOwners::parse(&vault_posts).map_err(|e| {
                    OpsRuntimeError::Operation(format!("in-vault post ownership corrupt: {e}"))
                })?;
            } else if files.posts.exists() {
                self.post_owners = load_owner_file(&files.posts, PostOwners::parse)?;
                migrated_posts = true;
            } else {
                self.post_owners = PostOwners::default();
            }

            if migrated_guests || migrated_posts {
                let g_txt = self.guest_rows.to_text();
                let p_txt = self.post_owners.to_text();
                persistence.flush_ownership(&fid, &g_txt, &p_txt)?;
                if migrated_guests {
                    let _ = fs::remove_file(&files.guests);
                }
                if migrated_posts {
                    let _ = fs::remove_file(&files.posts);
                }
            }
            self.owner_files = None;
            return Ok(());
        }
        self.guest_rows = load_owner_file(&files.guests, GuestRows::parse)?;
        self.post_owners = load_owner_file(&files.posts, PostOwners::parse)?;
        self.owner_files = Some(files);
        Ok(())
    }

    /// Feed one inbound `SignedOpsTxV1` through Spine 5 with `P4` WAL persistence, update
    /// activity chips, and invoke `outbound_tx_sink` when newly committed.
    ///
    /// Returns `Ok(true)` if the transaction is newly committed in `op_log`.
    pub fn ingest_signed_tx(
        &mut self,
        tx: SignedOpsTxV1,
        now: Instant,
    ) -> Result<bool, OpsRuntimeError> {
        let author = tx.signer;
        let op_hash = tx.op_hash().ok();
        let already_had =
            op_hash.is_some_and(|h| self.runtime.state.committed.op_log.contains_key(&h));
        if already_had {
            if author != self.runtime.state.config.self_id {
                self.link.note_author(now, author);
                let now_secs = SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                self.telemetry
                    .record_hub_heard(author, now_secs, None, None);
            }
            return Ok(false);
        }
        let tx_for_sink = tx.clone();
        let ev = OpsEvent::ReceiveOpsBatch {
            carrier: author,
            carrier_sig_valid: true,
            ops: vec![tx],
        };
        let mut persistence = self.persistence.take();
        let fid = self.runtime.flock_id_hex.clone();
        let res = self.runtime.drive_event_with_persist(ev, |pending| {
            if let Some(ref mut p) = persistence {
                p.save_pending_ops(&fid, pending)?;
            }
            Ok(())
        });
        self.persistence = persistence;
        res?;
        let now_committed =
            op_hash.is_some_and(|h| self.runtime.state.committed.op_log.contains_key(&h));
        if now_committed && author != self.runtime.state.config.self_id {
            self.link.note_author(now, author);
            let now_secs = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            self.telemetry
                .record_hub_heard(author, now_secs, None, None);
        }
        let newly_committed = !already_had && now_committed;
        if newly_committed && let Some(ref mut sink) = self.outbound_tx_sink {
            sink(&tx_for_sink);
        }
        Ok(newly_committed)
    }

    fn check_rate_limit(&mut self, ip: IpAddr) -> bool {
        self.rate_limiter.allow(ip, Instant::now())
    }
}

// ============================================================================
// HTML Escaping & `<4 KB` Zero-JS Index Renderer
// ============================================================================

/// Escape untrusted text for safe inclusion in HTML text nodes and double-quoted attributes.
pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

fn short_peer(peer: &PeerId, petnames: &BTreeMap<PeerId, String>) -> String {
    if let Some(name) = petnames.get(peer) {
        return name.clone();
    }
    let h = peer.to_hex();
    format!("{}..", &h[..8])
}

fn format_trust(t: TrustBadge) -> &'static str {
    match t {
        TrustBadge::Verified => "Verified",
        TrustBadge::GuestViaHub => "At a Hall",
        TrustBadge::Quarantined => "<span class=q>Unverified</span>",
    }
}

/// Plain-language bulletin age for non-technical readers (day granularity, clockless `C7`).
fn bulletin_age_label(c: ClockBadge) -> String {
    match c {
        ClockBadge::Unverified => "Date unknown".to_string(),
        ClockBadge::AgeDays(0) => "Posted today".to_string(),
        ClockBadge::AgeDays(1) => "Posted yesterday".to_string(),
        ClockBadge::AgeDays(d) => format!("Posted {d} days ago"),
    }
}

/// Pinned coordinator bulletin bar (`C8`), or empty when nothing is pinned.
///
/// Worst case ~880 B (112 B body fully entity-escaped), always rendered ahead of the
/// size-capped Roll Call / Board sections so it can never be truncated away.
pub fn render_bulletin_card(view: &ProjectedView, petnames: &BTreeMap<PeerId, String>) -> String {
    let Some(b) = &view.bulletin else {
        return String::new();
    };
    format!(
        "<div class=pin><span class=pb>OFFICIAL NOTICE</span><span class=ptx>{}</span><span class=pm>FROM COORDINATOR · {} · {} · Verified</span></div>",
        html_escape(&b.body),
        html_escape(&short_peer(&b.author, petnames)),
        bulletin_age_label(b.clock),
    )
}

/// Plain-language age for tiles and cards (day granularity, clockless `C7`).
fn age_word(c: ClockBadge) -> String {
    match c {
        ClockBadge::Unverified => "Date unknown".to_string(),
        ClockBadge::AgeDays(0) => "Today".to_string(),
        ClockBadge::AgeDays(1) => "Yesterday".to_string(),
        ClockBadge::AgeDays(d) => format!("{d} days ago"),
    }
}

/// `n` followed by the singular or plural noun.
fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// Versioned stylesheet URL (`/s.css?v=<blake3 prefix>`), so browsers may cache it forever and
/// a new build still busts the cache.
fn stylesheet_href() -> &'static str {
    static HREF: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    HREF.get_or_init(|| {
        let digest = blake3::hash(HUB_STYLESHEET_CSS.as_bytes()).to_hex();
        format!("/s.css?v={}", &digest[..10])
    })
}

/// `<head>` shared by every Hub page. `title` must already be HTML-safe.
fn page_head_themed(title: &str, theme: HubTheme) -> String {
    let (cls, scheme) = match theme {
        HubTheme::Dark => ("", "dark"),
        HubTheme::Light => (" class=light", "light"),
    };
    format!(
        "<!doctype html><html lang=en-CA{cls}><meta charset=utf-8><meta name=viewport content=\"width=device-width,initial-scale=1\"><meta name=color-scheme content={scheme}><title>{title}</title><link rel=icon href=/logo.jpg><link rel=stylesheet href=\"{}\">",
        stylesheet_href()
    )
}

/// Headline counts shown in the Command & Resident Switchboard KPI cards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HubCounts {
    /// Roll Call rows pinned for HELP.
    pub need_help: usize,
    /// Board NEEDs with no responder yet.
    pub open_needs: usize,
    /// Roll Call rows checked in SAFE.
    pub checked_safe: usize,
    /// Live open OFFER posts ready to match/loan.
    pub ready_offers: usize,
    /// Open NEEDs that share a category with at least one open OFFER.
    pub possible_matches: usize,
    /// The Triage Rose category furthest short (see [`most_needed`]); `None` when nothing is.
    pub most_needed: Option<CategoryTally>,
}

impl HubCounts {
    pub fn of(view: &ProjectedView) -> Self {
        Self {
            need_help: view
                .roll_call_sorted
                .iter()
                .filter(|r| r.help_pinned_top)
                .count(),
            open_needs: view
                .board_sorted
                .iter()
                .filter(|p| p.unanswered_need_top)
                .count(),
            checked_safe: view
                .roll_call_sorted
                .iter()
                .filter(|r| r.status == WelfareStatus::Safe && r.trust != TrustBadge::Quarantined)
                .count(),
            ready_offers: view
                .board_sorted
                .iter()
                .filter(|p| {
                    p.post_kind == PostKind::Offer
                        && p.trust != TrustBadge::Quarantined
                        && p.lifecycle == PostLifecycleView::Open
                        && matches!(p.task_state, TaskState::Unassigned | TaskState::Hold)
                })
                .count(),
            possible_matches: match_groups(view).iter().map(|g| g.needs.len()).sum(),
            most_needed: most_needed(view),
        }
    }
}

/// The category with the most needs no offer covers ([`CategoryTally::short`]), from the same
/// tallies as the Triage Rose. Ties go to the category with more needs overall, then to Triage
/// Rose order, so the answer is deterministic. `None` when no category is short.
pub fn most_needed(view: &ProjectedView) -> Option<CategoryTally> {
    category_tallies(view)
        .into_iter()
        .filter(|t| t.short() > 0)
        .fold(None, |best: Option<CategoryTally>, t| match best {
            Some(b) if (b.short(), b.needs) >= (t.short(), t.needs) => Some(b),
            _ => Some(t),
        })
}

/// Scan `dir`, rebuild canonical `lantern-pack.json` atomically if changed, and sign `PinBlob`
/// transactions (`1` atom per tx so every tx stays `<= 240B`) for any unpinned files up to
/// `max_blobs_per_member`. Returns the number of newly pinned files (`C-2` / WP-1.3).
pub fn sync_blob_dir_pins(
    state: &mut HubServerState,
    dir: &Path,
) -> Result<usize, OpsRuntimeError> {
    let title = state.runtime.channel_name.clone();
    let built = pack::build_pack_manifest_from_dir(dir, &title)
        .map_err(|e| OpsRuntimeError::Operation(e.to_string()))?;
    let self_id = state.runtime.state.config.self_id;
    let max_pins = state.runtime.state.config.max_blobs_per_member;

    let mut desired: Vec<(BlobHash, String, u64, u8)> =
        Vec::with_capacity(built.manifest.items.len() + 1);
    desired.push((
        built.manifest_hash,
        built.manifest_filename,
        built.manifest_bytes_len,
        pack::PACK_MANIFEST_KIND,
    ));
    for item in built.manifest.items {
        let kind_byte = match item.kind {
            pack::PackItemKind::Map => 1,
            pack::PackItemKind::Apk => 2,
            pack::PackItemKind::Uf2 => 3,
            pack::PackItemKind::Guide => 4,
            pack::PackItemKind::Other => 0,
        };
        desired.push((item.blake3, item.filename, item.size, kind_byte));
    }

    let mut already_by_self: usize = state
        .runtime
        .state
        .committed
        .blob_pins
        .values()
        .filter(|rec| rec.pinners.contains(&self_id))
        .count();

    let mut newly_pinned = 0usize;
    for (blob_hash, filename, size_bytes, kind) in desired {
        let already_pinned = state
            .runtime
            .state
            .committed
            .blob_pins
            .get(&blob_hash)
            .is_some_and(|rec| rec.pinners.contains(&self_id));
        if already_pinned {
            continue;
        }
        if already_by_self >= usize::from(max_pins) {
            break;
        }
        if filename.len() > MAX_BLOB_FILENAME_LEN || !is_safe_single_filename(&filename) {
            continue;
        }
        let Ok(size) = u32::try_from(size_bytes) else {
            continue;
        };
        let atom = OpsAtom::PinBlob {
            blob_hash,
            size,
            kind,
            filename,
        };
        let tx = state.runtime.state.build_local_tx(
            &state.runtime.local_kp,
            state.observed_epoch,
            &[atom],
        )?;
        commit_hub_local_tx(state, tx)?;
        already_by_self += 1;
        newly_pinned += 1;
    }
    Ok(newly_pinned)
}

/// Permanently block `peer` on this Hub, flushing `blocked_latch` durably to `LNVT1` (`P6`).
pub fn block_peer_durable(state: &mut HubServerState, peer: PeerId) -> Result<(), OpsRuntimeError> {
    if peer == state.runtime.state.config.self_id {
        return Err(OpsRuntimeError::Operation(
            "cannot block this Hub's own key".into(),
        ));
    }
    let mut persistence = state.persistence.take();
    let fid = state.runtime.flock_id_hex.clone();
    let res = state
        .runtime
        .drive_event_with_persist(OpsEvent::BlockPeer { peer }, |pending| {
            if let Some(ref mut p) = persistence {
                p.save_pending_ops(&fid, pending)?;
            }
            Ok(())
        });
    state.persistence = persistence;
    res?;
    Ok(())
}

/// Per-request context shared by every page renderer.
#[derive(Clone, Copy)]
pub struct PageCtx<'a> {
    pub channel_name: &'a str,
    pub petnames: &'a BTreeMap<PeerId, String>,
    pub csrf_nonce: &'a str,
    pub status: HubStatusView,
    /// Who is viewing, and which posts they may close.
    pub rights: CloseRights<'a>,
    /// Whether this Hub has a desk PIN configured.
    pub desk_enabled: bool,
    /// Lantern Warm UI theme (`Dark` default; `Light` for outdoor daylight).
    pub theme: HubTheme,
    /// Optional shell-side synced hub telemetry for the Synced Hubs strip.
    pub telemetry: Option<&'a HubTelemetry>,
    /// Queued outbound LoRa/UDP frames waiting for TX.
    pub outbox_queued: usize,
    /// Shell-injected epoch seconds for pure freshness/overdue rendering.
    pub now_epoch_secs: u64,
    /// Whether offline `--map-tiles` are configured (shows a quiet `Map` link in the header).
    pub has_map_tiles: bool,
    /// Optional coordinator display name entered when signing in at `/desk`.
    pub coordinator_name: Option<&'a str>,
    /// Authorized unblocked remote Hub `PeerId`s shown on `/desk` with `Revoke Hub` controls.
    pub remote_peers: &'a [PeerId],
    /// Nearby unlinked Hubs heard over radio/UDP (`0x23 HubBeaconV1`, `D13`), shown on `/desk`.
    pub discovered_hubs: &'a [DiscoveredHub],
}

impl PageCtx<'_> {
    fn is_desk(&self) -> bool {
        self.rights.viewer == Viewer::Desk
    }
}

/// Site header shared by every page: brand pill, inline radio/mesh telemetry, and utility buttons.
pub fn render_header(ctx: &PageCtx<'_>, _counts: &HubCounts) -> String {
    let desk_chip = if ctx.is_desk() {
        "<a class=\"ch dk\" href=/desk><i></i>Desk</a>"
    } else if ctx.desk_enabled {
        "<a class=\"ch inf\" href=/desk>Desk PIN</a>"
    } else {
        ""
    };
    let theme_chip = match ctx.theme {
        HubTheme::Dark => {
            "<a class=\"ch inf thm\" href=\"/theme?m=light\" title=\"Switch to Daylight mode\" aria-label=\"Switch to Daylight mode\">☀</a>"
        }
        HubTheme::Light => {
            "<a class=\"ch inf thm\" href=\"/theme?m=dark\" title=\"Switch to Night mode\" aria-label=\"Switch to Night mode\">☾</a>"
        }
    };
    let map_chip = if ctx.has_map_tiles {
        "<a class=\"ch inf\" href=/map>Map</a>"
    } else {
        ""
    };
    format!(
        "<header class=hb><div class=w><div class=hr><a class=brand href=/><img class=lg src=/logo.jpg alt=\"\" width=34 height=34>Lantern</a><span class=chn>{}</span><div class=tlm>{}</div><div class=st>{theme_chip}<a class=\"ch inf\" href=/matches>Matches</a><a class=\"ch inf\" href=/info>Info &amp; Files</a><a class=\"ch inf\" href=/summary>Shift Sheet</a><a class=\"ch inf\" href=/guide>Quickstart</a>{map_chip}{desk_chip}</div></div></div></header>",
        html_escape(ctx.channel_name),
        render_status_chips(&ctx.status),
    )
}

// ============================================================================
// Roll Call tiles, filter & search (`GET /roll?s=<status>&q=<text>`)
// ============================================================================

/// Longest accepted search text (bytes); longer input is truncated on a char boundary.
pub const MAX_ROLL_QUERY_LEN: usize = MAX_GUEST_NOTE_LEN;

/// Parsed `GET /roll` query: optional status filter plus optional case-insensitive search
/// over names and notes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RollFilter {
    pub status: Option<WelfareStatus>,
    /// Trimmed, non-empty, at most [`MAX_ROLL_QUERY_LEN`] bytes.
    pub query: Option<String>,
}

/// Rejected `GET /roll` / `GET /board` query string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HubQueryError {
    UnknownStatus(String),
    UnknownPostKind(String),
    UnknownCategory(String),
}

impl std::fmt::Display for HubQueryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownStatus(s) => {
                write!(f, "unknown status filter '{s}' (use help, safe or away)")
            }
            Self::UnknownPostKind(k) => write!(f, "unknown post filter '{k}' (use need or offer)"),
            Self::UnknownCategory(c) => write!(
                f,
                "unknown category '{c}' (use med, h2o, pwr, shl, sar, tool, haz, com or other)"
            ),
        }
    }
}

/// Parse a raw `/roll` query string (`s=help&q=john`). An empty `s` means "all".
pub fn parse_roll_filter(raw_query: &str) -> Result<RollFilter, HubQueryError> {
    let params = parse_form_urlencoded(raw_query);
    let status = match params.get("s").map(|s| s.trim()) {
        None | Some("") => None,
        Some("help") => Some(WelfareStatus::Help),
        Some("safe") => Some(WelfareStatus::Safe),
        Some("away") | Some("evac") => Some(WelfareStatus::Away),
        Some(other) => return Err(HubQueryError::UnknownStatus(other.to_string())),
    };
    let query = params
        .get("q")
        .map(|q| truncate_utf8(q.trim(), MAX_ROLL_QUERY_LEN))
        .filter(|q| !q.is_empty());
    Ok(RollFilter { status, query })
}

/// A Board category filter: one of the eight Triage Rose categories, or everything else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoardCategory {
    Rose(QCode),
    /// Posts tagged with no category (or a code outside the eight).
    Other,
}

impl BoardCategory {
    fn admits(self, post: &PostView) -> bool {
        match self {
            Self::Rose(q) => post.q_code == q,
            Self::Other => !CATEGORIES.contains(&post.q_code),
        }
    }

    fn slug(self) -> String {
        match self {
            Self::Rose(q) => q.mnemonic().to_ascii_lowercase(),
            Self::Other => "other".to_string(),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Rose(q) => qcode_plain_name(q),
            Self::Other => "Other",
        }
    }

    fn description(self) -> &'static str {
        match self {
            Self::Rose(q) => qcode_description(q),
            Self::Other => "Anything that doesn't fit the categories above",
        }
    }

    /// Every filterable category, in Triage Rose order, then Other.
    pub fn all() -> impl Iterator<Item = BoardCategory> {
        CATEGORIES.into_iter().map(Self::Rose).chain([Self::Other])
    }
}

/// Parsed `GET /board` query: kind (`k=need|offer`), category (`c=med|h2o|...|other`) and
/// typo-tolerant search text (`q=`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BoardFilter {
    pub kind: Option<PostKind>,
    pub category: Option<BoardCategory>,
    /// Trimmed, non-empty, at most [`MAX_ROLL_QUERY_LEN`] bytes.
    pub query: Option<String>,
}

impl BoardFilter {
    /// `None` if filtered out; otherwise the search score ([`Score::Phrase`] with no query).
    /// Search covers the post text, its kind and category, and who posted it.
    fn score(&self, post: &PostView, author: &str) -> Option<Score> {
        if self.kind.is_some_and(|k| post.post_kind != k)
            || self.category.is_some_and(|c| !c.admits(post))
        {
            return None;
        }
        let Some(q) = &self.query else {
            return Some(Score::Phrase);
        };
        let kind = match post.post_kind {
            PostKind::Need => "need",
            PostKind::Offer => "offer",
        };
        let category = if post.q_code == QCode::NONE {
            ""
        } else {
            qcode_plain_name(post.q_code)
        };
        fuzzy_score(q, &format!("{} {kind} {category} {author}", post.body))
    }

    /// `/board` URL for this filter with the kind and category replaced (HTML-attribute safe).
    fn href_with(&self, kind: Option<PostKind>, category: Option<BoardCategory>) -> String {
        board_href(kind, category, self.query.as_deref())
    }
}

/// Parse a raw `/board` query string (`k=need&c=h2o&q=insulin`). Empty values mean "all";
/// unknown kinds and categories are rejected.
pub fn parse_board_filter(raw_query: &str) -> Result<BoardFilter, HubQueryError> {
    let params = parse_form_urlencoded(raw_query);
    let kind = match params.get("k").map(|s| s.trim()) {
        None | Some("") => None,
        Some("need") => Some(PostKind::Need),
        Some("offer") => Some(PostKind::Offer),
        Some(other) => return Err(HubQueryError::UnknownPostKind(other.to_string())),
    };
    let category = match params.get("c").map(|s| s.trim()) {
        None | Some("") => None,
        Some(code) => Some(
            BoardCategory::all()
                .find(|c| c.slug().eq_ignore_ascii_case(code))
                .ok_or_else(|| HubQueryError::UnknownCategory(code.to_string()))?,
        ),
    };
    let query = params
        .get("q")
        .map(|q| truncate_utf8(q.trim(), MAX_ROLL_QUERY_LEN))
        .filter(|q| !q.is_empty());
    Ok(BoardFilter {
        kind,
        category,
        query,
    })
}

/// `/board` URL for a kind, category and search text (HTML-attribute safe).
fn board_href(
    kind: Option<PostKind>,
    category: Option<BoardCategory>,
    query: Option<&str>,
) -> String {
    let mut params = Vec::new();
    match kind {
        Some(PostKind::Need) => params.push("k=need".to_string()),
        Some(PostKind::Offer) => params.push("k=offer".to_string()),
        None => {}
    }
    if let Some(c) = category {
        params.push(format!("c={}", c.slug()));
    }
    if let Some(q) = query {
        params.push(format!("q={}", percent_encode_query(q)));
    }
    if params.is_empty() {
        "/board".to_string()
    } else {
        format!("/board?{}", params.join("&amp;"))
    }
}

fn status_slug(s: WelfareStatus) -> &'static str {
    match s {
        WelfareStatus::Help => "help",
        WelfareStatus::Safe => "safe",
        WelfareStatus::Away => "away",
    }
}

/// Percent-encode a query value (RFC 3986 unreserved characters pass through).
fn percent_encode_query(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

impl RollFilter {
    /// `None` if the row is filtered out; otherwise how well it matched the search (rows match
    /// as [`Score::Phrase`] when there is no search text).
    fn score(&self, row: &CheckInView, name: &str) -> Option<Score> {
        if self.status.is_some_and(|s| row.status != s) {
            return None;
        }
        match &self.query {
            None => Some(Score::Phrase),
            Some(q) => fuzzy_score(q, &format!("{name} {}", row.note)),
        }
    }

    /// `/roll` URL for `status`, keeping this filter's search text. HTML-attribute safe.
    fn href_with_status(&self, status: Option<WelfareStatus>) -> String {
        let mut params = Vec::new();
        if let Some(s) = status {
            params.push(format!("s={}", status_slug(s)));
        }
        if let Some(q) = &self.query {
            params.push(format!("q={}", percent_encode_query(q)));
        }
        if params.is_empty() {
            "/roll".to_string()
        } else {
            format!("/roll?{}", params.join("&amp;"))
        }
    }
}

/// Display name for a Roll Call row (unescaped).
fn roll_name(row: &CheckInView, petnames: &BTreeMap<PeerId, String>) -> String {
    match row.subject {
        SubjectKey::Member(pid) => short_peer(&pid, petnames),
        SubjectKey::Guest { .. } => row.handle.clone(),
    }
}

/// One Roll Call tile: status, name, the note (at most 32 bytes, so it always fits) and age +
/// origin, all visible at once; nothing to tap open.
pub fn render_roll_tile(row: &CheckInView, petnames: &BTreeMap<PeerId, String>) -> String {
    let (cls, word) = if row.trust == TrustBadge::Quarantined {
        ("q", "Unverified")
    } else {
        match row.status {
            WelfareStatus::Help => ("h", "Need help"),
            WelfareStatus::Safe => ("s", "Safe"),
            WelfareStatus::Away => ("a", "Evac"),
        }
    };
    let via = match row.trust {
        TrustBadge::Verified => "member".to_string(),
        TrustBadge::GuestViaHub => match row.subject {
            SubjectKey::Guest { hub, .. } => {
                format!("at {}", html_escape(&short_peer(&hub, petnames)))
            }
            SubjectKey::Member(_) => "at this hall".to_string(),
        },
        TrustBadge::Quarantined => "Unverified".to_string(),
    };
    let note = if row.note.is_empty() {
        String::new()
    } else {
        format!("<p>{}</p>", html_escape(&row.note))
    };
    format!(
        "<div class=\"t {cls}\"><i>{word}</i><b>{}</b>{note}<small>{} · {via}</small></div>",
        html_escape(&roll_name(row, petnames)),
        age_word(row.clock),
    )
}

/// Filter chips (with live counts) and the search box shared by `GET /` and `GET /roll`.
/// `active` highlights the current chip; `None` means no chip is selected (overview).
fn render_roll_controls(
    view: &ProjectedView,
    filter: &RollFilter,
    active: Option<Option<WelfareStatus>>,
) -> String {
    let count = |s: WelfareStatus| {
        view.roll_call_sorted
            .iter()
            .filter(|r| r.status == s)
            .count()
    };
    let chip = |status: Option<WelfareStatus>, cls: &str, label: &str, n: usize| {
        let on = if active == Some(status) { " on" } else { "" };
        format!(
            "<a class=\"fc{cls}{on}\" href=\"{}\">{label} <b>{n}</b></a>",
            filter.href_with_status(status)
        )
    };
    let hidden_status = filter
        .status
        .filter(|_| active.is_some())
        .map(|s| format!("<input type=hidden name=s value={}>", status_slug(s)))
        .unwrap_or_default();
    format!(
        "<nav class=fl>{}{}{}{}</nav><form class=sr method=get action=/roll role=search>{hidden_status}<input type=search name=q value=\"{}\" placeholder=\"Find a name or note (typos OK)\" maxlength={MAX_ROLL_QUERY_LEN} aria-label=\"Search roll call\"><button>Find</button></form>",
        chip(None, "", "All", view.roll_call_sorted.len()),
        chip(
            Some(WelfareStatus::Help),
            " h",
            "Need help",
            count(WelfareStatus::Help)
        ),
        chip(
            Some(WelfareStatus::Safe),
            " s",
            "Safe",
            count(WelfareStatus::Safe)
        ),
        chip(
            Some(WelfareStatus::Away),
            " a",
            "Evac",
            count(WelfareStatus::Away)
        ),
        html_escape(filter.query.as_deref().unwrap_or("")),
    )
}

/// "See all" link closing a capped overview section.
fn see_all(href: &str, label: &str) -> String {
    format!("<a class=more href={href}>{label} →</a>")
}

/// Compact inline pill for the overview's `ROLL CALL · RECENT CHECK-INS` panel (no tall cards).
fn render_roll_chip(row: &CheckInView, ctx: &PageCtx<'_>) -> String {
    let (cls, tag) = if row.trust == TrustBadge::Quarantined {
        ("q", "UNVERIFIED")
    } else {
        match row.status {
            WelfareStatus::Help => ("h", "HELP"),
            WelfareStatus::Safe => ("s", "SAFE"),
            WelfareStatus::Away => ("a", "EVAC"),
        }
    };
    let name = html_escape(&roll_name(row, ctx.petnames));
    let note = if row.note.is_empty() {
        String::new()
    } else {
        format!("<span class=rcn> · {}</span>", html_escape(&row.note))
    };
    let desk_ctrl = render_desk_guest_actions(row, ctx, "/");
    format!("<span class=\"rc {cls}\"><b>{tag}</b> {name}{note}{desk_ctrl}</span>")
}

/// Compact Desk `Mark Safe` / `Dismiss` buttons for guest Roll Call entries (`D9` / WP-1.3).
fn render_desk_guest_actions(row: &CheckInView, ctx: &PageCtx<'_>, redirect: &str) -> String {
    if !ctx.is_desk() {
        return String::new();
    }
    let SubjectKey::Guest { hub, slot } = row.subject else {
        return String::new();
    };
    let csrf_esc = html_escape(ctx.csrf_nonce);
    let hub_hex = hub.to_hex();
    let mut out = String::new();
    if hub == ctx.rights.hub_id && row.status == WelfareStatus::Help {
        out.push_str(&format!(
            " <form class=cf style=\"display:inline\" method=post action=/desk/resolve-guest><input type=hidden name=csrf value=\"{csrf_esc}\"><input type=hidden name=hub value=\"{hub_hex}\"><input type=hidden name=slot value=\"{slot}\"><input type=hidden name=action value=safe><input type=hidden name=redirect value=\"{redirect}\"><button class=cb type=submit>Mark Safe</button></form>"
        ));
    }
    out.push_str(&format!(
        " <form class=cf style=\"display:inline\" method=post action=/desk/resolve-guest><input type=hidden name=csrf value=\"{csrf_esc}\"><input type=hidden name=hub value=\"{hub_hex}\"><input type=hidden name=slot value=\"{slot}\"><input type=hidden name=action value=dismiss><input type=hidden name=redirect value=\"{redirect}\"><button class=cb type=submit>Dismiss</button></form>"
    ));
    out
}

/// One row of the overview's `ACTIVE TRIAGE MATRIX` table (`GET /`).
fn render_triage_row(
    post: &PostView,
    petnames: &BTreeMap<PeerId, String>,
    matched: &BTreeSet<u8>,
    rights: &CloseRights<'_>,
    csrf_nonce: &str,
    coordinator_name: Option<&str>,
) -> String {
    let (sev_cls, sev_txt, data_k) = if post.post_kind == PostKind::Offer {
        ("s-off", "Offer", "off")
    } else {
        match post.urgency {
            Urgency::Emergency => ("s-emg", "Emergency", "urg"),
            Urgency::Urgent => ("s-urg", "Urgent", "urg"),
            Urgency::Standard => ("s-std", "Standard", "std"),
        }
    };
    let cat = if post.q_code == QCode::NONE {
        "OTHER"
    } else {
        qcode_short_name(post.q_code)
    };
    let cat_esc = html_escape(&cat.to_ascii_uppercase());
    let body = html_escape(&post.body);
    let place = if post.place.is_empty() {
        "—".to_string()
    } else {
        html_escape(&post.place)
    };
    let (st_cls, st_txt) = match &post.lifecycle {
        PostLifecycleView::Closed => ("st-m", "CLOSED".to_string()),
        PostLifecycleView::Answered(resps) => {
            let first = resps
                .first()
                .map(|p| html_escape(&short_peer(p, petnames)))
                .unwrap_or_else(|| "ANSWERED".to_string());
            ("st-k", format!("{first} · ✓"))
        }
        PostLifecycleView::Open => match post.task_state {
            TaskState::Assigned if !post.assigned_unit.is_empty() => {
                ("st-k", format!("{} · ✓", html_escape(&post.assigned_unit)))
            }
            TaskState::Matched => ("st-k", "MATCHED · ✓".to_string()),
            TaskState::Done => ("st-k", "DONE · ✓".to_string()),
            TaskState::Hold => ("st-a", "HOLD".to_string()),
            _ if post.post_kind == PostKind::Offer => ("st-k", "READY · ✓".to_string()),
            _ if is_matchable_post(post) && matched.contains(&post.q_code.to_byte()) => {
                ("st-k", "<a class=mt href=/matches>⇄ MATCH</a>".to_string())
            }
            _ if matches!(post.urgency, Urgency::Emergency | Urgency::Urgent) => {
                ("st-a", "UNASSIGNED".to_string())
            }
            _ => ("st-a", "OPEN".to_string()),
        },
    };
    let target_k = format!(
        "{}:{}:{}:{}",
        hex::encode(&post.key.author.0[..8]),
        post.key.slot,
        post.slot_inc,
        post.slot_seq,
    );
    let close_btn = if rights.may_close(post) {
        format!(" <button class=cb form=cl name=k value=\"{target_k}\">Close</button>")
    } else {
        String::new()
    };
    let contact_line = if post.contact.is_empty() {
        String::new()
    } else {
        format!(" <small class=sub>· {}</small>", html_escape(&post.contact))
    };
    let assign_drawer = if rights.viewer == Viewer::Desk
        && !matches!(post.lifecycle, PostLifecycleView::Closed)
        && post.trust != TrustBadge::Quarantined
    {
        let csrf_esc = html_escape(csrf_nonce);
        let unit_val = if post.assigned_unit.is_empty() {
            html_escape(coordinator_name.unwrap_or(""))
        } else {
            html_escape(&post.assigned_unit)
        };
        format!(
            "<details class=asgd><summary>Assign</summary><form method=post action=/assign><input type=hidden name=csrf value=\"{csrf_esc}\"><input type=hidden name=k value=\"{target_k}\"><input type=hidden name=confirmed value=1><select name=state aria-label=Status><option value=assigned>Assigned</option><option value=matched>Matched</option><option value=hold>Hold</option><option value=done>Done</option><option value=unassigned>Unassigned</option></select><input name=unit placeholder=Unit maxlength=16 value=\"{unit_val}\"><label style=\"font-size:11px\"><input type=checkbox name=keep_open value=1> Keep post open</label><button>Save</button></form></details>"
        )
    } else {
        String::new()
    };
    let age = age_word(post.clock);
    format!(
        "<tr data-k={data_k}><td class=\"sv {sev_cls}\"><i></i>{sev_txt}</td><td><span class=catb>{cat_esc}</span></td><td class=det>{body}{contact_line}{assign_drawer}</td><td class=pl>{place}</td><td class=stc><span class=\"stp {st_cls}\">{st_txt}</span>{close_btn}</td><td class=age>{age}</td></tr>"
    )
}

/// Render the zero-JS Shelter Hub overview (`GET /`).
///
/// Every list is count-capped ([`OVERVIEW_MAX_TILES`], [`OVERVIEW_MAX_POSTS`],
/// [`OVERVIEW_MAX_FILES`]) so the page stays inside [`FIRST_LOAD_BUDGET_BYTES`] regardless of
/// how busy the shelter is; HELP rows and unanswered NEEDs sort first so they are never the
/// ones pushed to the "See all" pages.
pub fn render_hub_index_html(ctx: &PageCtx<'_>, view: &ProjectedView) -> String {
    let (petnames, csrf_nonce) = (ctx.petnames, ctx.csrf_nonce);
    let csrf_esc = html_escape(csrf_nonce);
    let counts = HubCounts::of(view);
    let mut out = String::with_capacity(8 * 1024);
    out.push_str(&page_head_themed("Lantern", ctx.theme));
    out.push_str(&render_header(ctx, &counts));
    out.push_str("<main class=w>");
    if view.bulletin.is_some() {
        out.push_str(&render_bulletin_card(view, petnames));
    } else {
        out.push_str("<div class=qs><span class=qsb>OFFLINE HUB</span><span class=qst>No internet needed — check in, post a need or offer, or message by radio.</span><a href=/guide>Quickstart &amp; radio cheat sheet →</a></div>");
    }

    let radar_src = match ctx.theme {
        HubTheme::Dark => "/radar.svg",
        HubTheme::Light => "/radar.svg?t=light",
    };
    let tone = |n: usize, hot: &'static str| if n > 0 { hot } else { "z" };

    // 0. Situation strip (info cleanly separated from actions, non-sticky).
    out.push_str(&format!(
        "<nav class=kp aria-label=Summary><a class=\"k {}\" href=\"/roll?s=help\"><span>Need Help</span><b>{}</b></a><a class=\"k {}\" href=\"/board?k=need\"><span>Open Needs</span><b>{}</b></a><a class=\"k {}\" href=\"/roll?s=safe\"><span>Checked Safe</span><b>{}</b></a><a class=\"k {}\" href=\"/board?k=offer\"><span>Ready Offers</span><b>{}</b></a></nav>",
        tone(counts.need_help, "r"),
        counts.need_help,
        tone(counts.open_needs, "o"),
        counts.open_needs,
        tone(counts.checked_safe, "s"),
        counts.checked_safe,
        tone(counts.ready_offers, "f"),
        counts.ready_offers,
    ));

    // Hero 2-column deck: 2 always-visible action cards on the left, Needs vs. Offers chart on the right.
    out.push_str(&format!(
        "<div class=deck><div class=acts><div class=\"mod act act-ci\"><div class=mhd><span>Check In</span><span class=subh>Let neighbours know you&#39;re safe or need help</span></div><form method=post action=/checkin><input type=hidden name=csrf value=\"{csrf_esc}\"><div class=flw><label>Name / Household<input name=handle placeholder=\"e.g. Alex Chen (3)\" maxlength=20 required></label><label>Status<select name=status aria-label=Status><option value=safe>Safe</option><option value=help>Need Help</option><option value=away>Evac / Left Area</option></select></label><label>Location / Note<input name=note placeholder=\"e.g. Pine St N · heat ok\" maxlength=32></label><button class=btn-k>Post</button></div></form></div><div class=\"mod act act-post\"><div class=mhd><span>Post Need or Offer</span><a class=fh href=/rose#cats>What&#39;s each category?</a></div><form method=post action=/post><input type=hidden name=csrf value=\"{csrf_esc}\"><div class=flw><label>Kind<select name=kind><option value=need>Need</option><option value=offer>Offer</option></select></label><label>Category<select name=code aria-label=Category required><option value=\"\" disabled selected>Choose category…</option><option value=med>Medical</option><option value=h2o>Water</option><option value=pwr>Power</option><option value=shl>Shelter</option><option value=sar>Search &amp; rescue</option><option value=tool>Tools</option><option value=haz>Hazard</option><option value=com>Comms</option><option value=none>Other</option></select></label><label class=urg-f>Urgency<select name=urgency aria-label=Urgency><option value=standard>Standard</option><option value=urgent>Urgent</option><option value=emergency>Emergency</option></select></label></div><div class=\"flw flw2\"><label class=fpl>Place<input name=place placeholder=\"e.g. Pine St N\" maxlength=20></label><label class=fpl>Contact<input name=contact placeholder=\"Name or spot (e.g. Maria, gym)\" maxlength=18></label><label class=fdt>Details<input name=text placeholder=\"Supplies, skills, or help needed\" maxlength=64 required></label><button>Post</button></div></form></div></div><a class=rcard href=/rose><div class=rhead><span>Needs vs. Offers</span><span class=rx>EXPAND ↗</span></div><img class=rad src=\"{radar_src}\" width=352 height=330 alt=\"Needs vs. Offers by category. Open for details.\"></a></div>"
    ));

    // Field Teams (0x0B TeamCheckIn), when active.
    if !view.teams_sorted.is_empty() {
        out.push_str("<section id=teams class=\"mod ftmod\"><div class=mhd><span>Field Teams</span></div><div class=xpgrid>");
        for team in view.teams_sorted.iter().take(6) {
            let overdue_mins = ctx
                .telemetry
                .and_then(|t| t.team_last_heard_secs.get(&team.key).copied())
                .and_then(|heard| {
                    lantern_ops::team_overdue_minutes(
                        team.active_in_field,
                        team.interval_mins,
                        heard,
                        ctx.now_epoch_secs,
                    )
                });
            let is_alert = team.status == WelfareStatus::Help || overdue_mins.is_some();
            let cls = if is_alert { " over" } else { "" };
            let (st_top, st_bot) = if let Some(ov) = overdue_mins {
                ("OVERDUE".to_string(), format!("+{ov} min"))
            } else {
                match team.status {
                    WelfareStatus::Help => ("NEED HELP".to_string(), "URGENT".to_string()),
                    WelfareStatus::Safe => {
                        if team.active_in_field && team.interval_mins > 0 {
                            (
                                "ACTIVE".to_string(),
                                format!("Every {} min", team.interval_mins),
                            )
                        } else {
                            ("SAFE".to_string(), age_word(team.clock))
                        }
                    }
                    WelfareStatus::Away => ("EVAC".to_string(), age_word(team.clock)),
                }
            };
            let t_cls = if is_alert { "over" } else { "ok" };
            let cs = html_escape(&team.callsign);
            let sec = html_escape(&team.sector);
            let people_lbl = if team.headcount > 0 {
                format!(
                    " · {}",
                    plural(usize::from(team.headcount), "person", "people")
                )
            } else {
                String::new()
            };
            let sec_line = if sec.is_empty() {
                String::new()
            } else {
                format!("<small>Area: {sec}</small>")
            };
            out.push_str(&format!(
                "<div class=\"xpdr{cls}\"><div><b>{cs}{people_lbl}</b>{sec_line}</div><div class=\"xpt {t_cls}\"><span>{st_top}</span><b>{st_bot}</b></div></div>"
            ));
        }
        out.push_str("</div></section>");
    }

    // 1. Needs & Offers table, zero-JS filter pills.
    let posts = view.board_sorted.len();
    let visible_posts = &view.board_sorted[..posts.min(OVERVIEW_MAX_POSTS)];
    let urg_cnt = visible_posts
        .iter()
        .filter(|p| {
            p.post_kind == PostKind::Need
                && matches!(p.urgency, Urgency::Emergency | Urgency::Urgent)
        })
        .count();
    let off_cnt = visible_posts
        .iter()
        .filter(|p| p.post_kind == PostKind::Offer)
        .count();
    out.push_str("<section id=board class=\"mod bfwrap\"><input type=radio name=bf id=bf-all checked><input type=radio name=bf id=bf-urg><input type=radio name=bf id=bf-off>");
    out.push_str(&format!(
        "<div class=bfbar><span class=mht>Needs &amp; Offers</span><div class=bfp><label for=bf-all>All ({posts})</label><label for=bf-urg>Emergency &amp; Urgent ({urg_cnt})</label><label for=bf-off>Offers ({off_cnt})</label></div></div>"
    ));
    if posts == 0 {
        out.push_str("<p class=empty>No needs or offers posted yet.</p>");
    } else {
        let matched = matched_need_offer_codes(view);
        out.push_str("<div class=tmw><table class=tm><thead><tr><th>Urgency</th><th>Category</th><th>Details</th><th>Place</th><th>Status</th><th class=ar2>Age</th></tr></thead><tbody>");
        for post in visible_posts {
            out.push_str(&render_triage_row(
                post,
                petnames,
                &matched,
                &ctx.rights,
                csrf_nonce,
                ctx.coordinator_name,
            ));
        }
        out.push_str("</tbody></table></div>");
        if posts > OVERVIEW_MAX_POSTS {
            out.push_str(&see_all(
                "/board",
                &format!("See all {}", plural(posts, "post", "posts")),
            ));
        }
    }
    out.push_str("</section>");
    // Single shared hidden Close form referenced by `form=cl` buttons (zero JS, saves ~220B/row).
    out.push_str(&format!(
        "<form id=cl class=cf method=post action=/close><input type=hidden name=csrf value=\"{csrf_esc}\"></form>"
    ));

    // 2. Bottom 2-column row: Roll Call · Who's Checked In | Synced Hubs.
    let total = view.roll_call_sorted.len();
    out.push_str("<div class=bgrid>");
    out.push_str(&format!(
        "<section id=roll class=mod><div class=mhd><span>Roll Call · Who&#39;s Checked In</span><a class=mc2 href=/roll>{total} LOGGED</a></div>"
    ));
    if total == 0 {
        out.push_str("<p class=empty>No check-ins yet.</p>");
    } else {
        out.push_str("<div class=rcp>");
        for row in view.roll_call_sorted.iter().take(OVERVIEW_MAX_TILES) {
            out.push_str(&render_roll_chip(row, ctx));
        }
        out.push_str("</div>");
        if total > OVERVIEW_MAX_TILES {
            out.push_str(&see_all("/roll", &format!("See all {total} people")));
        }
    }
    out.push_str("</section>");

    let hubs_right = if ctx.outbox_queued > 0 {
        format!("{} queued", ctx.outbox_queued)
    } else {
        "Online".to_string()
    };
    let this_hall = html_escape(&short_peer(&ctx.rights.hub_id, petnames));
    out.push_str(&format!(
        "<section id=hubs class=mod><div class=mhd><span>Synced Hubs</span><span class=mc2>{hubs_right}</span></div><div class=hlist><div class=hrow><span>{this_hall}</span><span class=hk>This Hall</span></div>",
    ));
    if let Some(tel) = ctx.telemetry
        && !tel.hub_links.is_empty()
    {
        for (peer, stats) in tel.hub_links.iter().take(6) {
            let age_m = ctx.now_epoch_secs.saturating_sub(stats.last_heard_secs) / 60;
            let (cls, age_txt) = match hub_freshness(stats.last_heard_secs, ctx.now_epoch_secs) {
                HubFreshness::Live => ("hm", format!("Heard {age_m} min ago")),
                HubFreshness::Stale => ("ha", format!("Delayed · {age_m} min ago")),
                HubFreshness::Silent => ("hr2", format!("Silent · {} h ago", (age_m / 60).max(1))),
            };
            out.push_str(&format!(
                "<div class=hrow><span>{}</span><span class={cls}>{age_txt}</span></div>",
                html_escape(&short_peer(peer, petnames)),
            ));
        }
    } else {
        out.push_str("<div class=hrow><span class=hm>No other halls linked yet</span><span class=hm>Ready</span></div>");
    }
    out.push_str("</div></section></div>");

    // 3. Info & Files (`GET /blob/<blake3_hex>`), capped.
    if !view.blob_sorted.is_empty() {
        out.push_str("<section class=mod style=\"margin-top:12px\"><div class=mhd><span>Info &amp; Files</span><a class=mc2 href=/info>ALL FILES</a></div>");
        for pin in view.blob_sorted.iter().take(OVERVIEW_MAX_FILES) {
            let fname = html_escape(&pin.filename);
            let sz = format_human_size(pin.size);
            let role = file_role_label(&pin.filename);
            if pin.trust == TrustBadge::Verified {
                out.push_str(&format!(
                    "<div class=c style=\"--ac:var(--k)\"><div class=l>✓ Verified file</div><div><a href=\"/blob/{}\">{fname}</a><div class=sub>{sz}{role}</div></div></div>",
                    pin.blob_hash.to_hex(),
                ));
            } else {
                out.push_str(&format!(
                    "<div class=c style=\"--ac:var(--r)\"><div class=l>Unverified</div><div>{fname}<div class=sub>{sz}{role}</div></div></div>",
                ));
            }
        }
        if view.blob_sorted.len() > OVERVIEW_MAX_FILES {
            out.push_str(&see_all("/info", "All files"));
        }
        out.push_str("</section>");
    }
    out.push_str("</main>");
    out.push_str(&render_footer(ctx));
    out
}

/// Small footer: sign-out shortcut when Desk mode is active (Hub desk lives in the top bar).
fn render_footer(ctx: &PageCtx<'_>) -> String {
    if ctx.desk_enabled && ctx.is_desk() {
        "<footer class=w><a href=/desk>Desk mode is on · sign out</a></footer>".to_string()
    } else {
        String::new()
    }
}

/// Render `GET /roll`: the full Roll Call as tiles, filtered by status and/or search text.
pub fn render_roll_page_html(
    ctx: &PageCtx<'_>,
    view: &ProjectedView,
    filter: &RollFilter,
) -> String {
    let petnames = ctx.petnames;
    // Best matches first; ties keep the view's HELP-first order (stable sort).
    let mut scored: Vec<(Score, &CheckInView)> = view
        .roll_call_sorted
        .iter()
        .filter_map(|r| filter.score(r, &roll_name(r, petnames)).map(|s| (s, r)))
        .collect();
    scored.sort_by_key(|(s, _)| std::cmp::Reverse(*s));
    let shown: Vec<&CheckInView> = scored.into_iter().map(|(_, r)| r).collect();
    let total = view.roll_call_sorted.len();
    let mut out = String::with_capacity(8 * 1024);
    out.push_str(&page_head_themed("Lantern · Roll Call", ctx.theme));
    out.push_str(&render_header(ctx, &HubCounts::of(view)));
    out.push_str("<main class=w><a class=back href=/>← Overview</a>");
    out.push_str(&format!(
        "<section id=roll><h2>Roll Call <span>{total}</span></h2>"
    ));
    out.push_str(&render_roll_controls(view, filter, Some(filter.status)));
    let filtered = filter.status.is_some() || filter.query.is_some();
    if filtered {
        let mut what = Vec::new();
        if let Some(s) = filter.status {
            what.push(
                match s {
                    WelfareStatus::Help => "needing help",
                    WelfareStatus::Safe => "safe",
                    WelfareStatus::Away => "evacuated",
                }
                .to_string(),
            );
        }
        if let Some(q) = &filter.query {
            what.push(format!("matching “{}”", html_escape(q)));
        }
        out.push_str(&format!(
            "<p class=rs>{} of {total} {} · <a href=/roll>Clear</a></p>",
            shown.len(),
            what.join(", "),
        ));
    }
    if shown.is_empty() {
        out.push_str(if total == 0 {
            "<p class=empty>No check-ins yet.</p>"
        } else {
            "<p class=empty>No one matches. Try another name, or clear the filter.</p>"
        });
    } else {
        out.push_str("<div class=g>");
        for row in shown {
            if ctx.is_desk() {
                let tile = render_roll_tile(row, petnames);
                let actions = render_desk_guest_actions(row, ctx, "/roll");
                if actions.is_empty() {
                    out.push_str(&tile);
                } else if let Some(prefix) = tile.strip_suffix("</div>") {
                    out.push_str(prefix);
                    out.push_str("<div class=da>");
                    out.push_str(&actions);
                    out.push_str("</div></div>");
                } else {
                    out.push_str(&tile);
                }
            } else {
                out.push_str(&render_roll_tile(row, petnames));
            }
        }
        out.push_str("</div>");
    }
    out.push_str("</section></main>");
    out
}

// ============================================================================
// Stock Meshtastic/MeshCore Plain-Text Bridge Parser (`C2`)
// ============================================================================

/// Parsed inbound plain-text ops message from a stock Meshtastic or MeshCore radio.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StockRadioOpsSubmission {
    /// `HELP` / `SAFE` / `AWAY` (and synonyms): a Roll Call check-in via the Hub's
    /// `[Guest via Hub]` slot (`C2`).
    GuestCheckIn {
        status: WelfareStatus,
        q_code: QCode,
        note: String,
    },
    /// `NEED` / `OFFER`: a Mutual-Aid Board post published under the Hub's own key.
    /// Invariant: `q_code != QCode::NONE || !note.is_empty()` (a bare keyword is chatter).
    AidPost {
        kind: PostKind,
        q_code: QCode,
        note: String,
    },
}

impl StockRadioOpsSubmission {
    /// Format a `GuestCheckIn` note bounded to `MAX_GUEST_NOTE_LEN` (`32` UTF-8 bytes).
    fn guest_note(q_code: QCode, note: &str) -> String {
        let raw = if q_code == QCode::NONE {
            note.to_string()
        } else if note.is_empty() {
            format!("[{}]", q_code.mnemonic())
        } else {
            format!("[{}] {}", q_code.mnemonic(), note)
        };
        truncate_utf8(&raw, MAX_GUEST_NOTE_LEN)
    }

    /// Format an `AidPost` board body (`"<handle>: <note>"`) bounded to `MAX_POST_BODY_LEN`.
    fn aid_post_body(handle: &str, note: &str) -> String {
        let raw = if note.is_empty() {
            handle.to_string()
        } else {
            format!("{handle}: {note}")
        };
        truncate_utf8(&raw, MAX_POST_BODY_LEN)
    }
}

/// Truncate `s` to at most `max_bytes` UTF-8 bytes on a valid character boundary.
pub fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

/// Separator punctuation tolerated after a keyword or Q-Code token (`NEED:`, `MED:`, `HELP!`).
const STOCK_RADIO_TOKEN_SEPARATORS: [char; 4] = [':', '-', '!', ','];

/// Split `s` into its first whitespace-delimited token and the trimmed remainder.
fn split_first_token(s: &str) -> (&str, &str) {
    match s.find(char::is_whitespace) {
        Some(idx) => (&s[..idx], s[idx..].trim()),
        None => (s, ""),
    }
}

/// Parse a single Q-Code token (`MED`, `med:`, `water`), rejecting `NONE` and bare digits so
/// house numbers (`HELP 42 Oak St`) stay in the note.
fn parse_qcode_token(tok: &str) -> Option<QCode> {
    let tok = tok.trim_end_matches(STOCK_RADIO_TOKEN_SEPARATORS);
    if tok.is_empty() || tok.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    QCode::from_mnemonic(tok).filter(|q| *q != QCode::NONE)
}

/// Parse an inbound stock Meshtastic/MeshCore plain-text frame (`"SAFE ..."`, `"HELP ..."`,
/// `"AWAY ..."`, `"NEED ..."`, `"OFFER ..."`) into a structured [`StockRadioOpsSubmission`].
///
/// Accepted shapes (keyword and Q-Code are case-insensitive):
/// - `NEED insulin`, `NEED MED insulin`, `NEED MED: insulin`, `NEED: MED insulin`
/// - `NEED[MED] insulin`, `NEED[MED]: insulin`
/// - A keyword restated at the start of the free text is dropped once
///   (`NEED MED NEED insulin` -> note `insulin`), so it is not duplicated on display.
///
fn parse_urgency_token(raw: &str) -> Option<Urgency> {
    match raw
        .trim_matches(|c: char| !c.is_ascii_alphanumeric())
        .to_ascii_uppercase()
        .as_str()
    {
        "EMERGENCY" | "EMERG" | "CRITICAL" | "911" | "SOS" => Some(Urgency::Emergency),
        "URGENT" | "ASAP" => Some(Urgency::Urgent),
        _ => None,
    }
}

/// Scan free-text radio post details for explicit urgency words (`EMERGENCY`/`CRITICAL`/`911`/`SOS`
/// -> `Urgency::Emergency`; `URGENT`/`ASAP` -> `Urgency::Urgent`), returning the highest tier found.
fn scan_radio_urgency(text: &str) -> Urgency {
    let mut best = Urgency::Standard;
    for tok in text.split_whitespace() {
        if let Some(u) = parse_urgency_token(tok) {
            if u == Urgency::Emergency {
                return Urgency::Emergency;
            }
            if u == Urgency::Urgent && best == Urgency::Standard {
                best = Urgency::Urgent;
            }
        }
    }
    best
}

/// Returns `None` for non-ops chatter (and for a bare `NEED`/`OFFER` with neither Q-Code nor
/// text) so normal mesh chat is ignored safely.
pub fn parse_stock_radio_ops_text(raw: &str) -> Option<StockRadioOpsSubmission> {
    parse_stock_radio_ops_text_with_urgency(raw).map(|(sub, _)| sub)
}

/// Parse a stock-radio ops text frame together with any urgency tier promoted from explicit
/// `URGENT` / `EMERGENCY` keywords (`URGENT NEED MED insulin`, `NEED URGENT MED insulin`,
/// `NEED MED urgent`, `NEED MED chest pain emergency`, etc.).
pub fn parse_stock_radio_ops_text_with_urgency(
    raw: &str,
) -> Option<(StockRadioOpsSubmission, Urgency)> {
    enum Target {
        CheckIn(WelfareStatus),
        Aid(PostKind),
    }

    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (mut first_raw, mut rest_raw) = split_first_token(trimmed);
    let mut urgency = Urgency::Standard;

    // Optional leading urgency prefix before `NEED`/`OFFER`:
    // e.g. `URGENT NEED MED insulin` or `EMERGENCY NEED SAR trapped on roof`.
    if let Some(prefix_urg) = parse_urgency_token(first_raw)
        && !rest_raw.is_empty()
    {
        let (next_raw, after_next) = split_first_token(rest_raw);
        let next_kw = next_raw
            .trim_end_matches(STOCK_RADIO_TOKEN_SEPARATORS)
            .split_once('[')
            .map(|(k, _)| k)
            .unwrap_or_else(|| next_raw.trim_end_matches(STOCK_RADIO_TOKEN_SEPARATORS));
        if next_kw.eq_ignore_ascii_case("NEED") || next_kw.eq_ignore_ascii_case("OFFER") {
            urgency = prefix_urg;
            first_raw = next_raw;
            rest_raw = after_next;
        }
    }

    let first = first_raw.trim_end_matches(STOCK_RADIO_TOKEN_SEPARATORS);

    // Optional bracketed Q-Code glued to the keyword: `NEED[MED]` / `NEED[MED]:`.
    let (keyword_raw, bracket_q) = match first.split_once('[') {
        Some((kw, tail)) => {
            let inner = tail.strip_suffix(']')?;
            (kw, Some(parse_qcode_token(inner)?))
        }
        None => (first, None),
    };
    let target = match keyword_raw.to_ascii_uppercase().as_str() {
        "SAFE" | "OK" => Target::CheckIn(WelfareStatus::Safe),
        "HELP" | "SOS" => Target::CheckIn(WelfareStatus::Help),
        "AWAY" | "EVAC" => Target::CheckIn(WelfareStatus::Away),
        "NEED" => Target::Aid(PostKind::Need),
        "OFFER" => Target::Aid(PostKind::Offer),
        _ => return None,
    };

    // For Aid posts, allow an optional urgency word right after `NEED`/`OFFER` before the Q-Code:
    // e.g. `NEED URGENT MED insulin` or `NEED EMERGENCY H2O baby formula`.
    if matches!(target, Target::Aid(_)) {
        let (tok, rem) = split_first_token(rest_raw);
        if let Some(u) = parse_urgency_token(tok)
            && !rem.trim().is_empty()
        {
            if u == Urgency::Emergency || urgency == Urgency::Standard {
                urgency = u;
            }
            rest_raw = rem;
        }
    }

    // Q-Code: bracketed form wins; otherwise optionally peel one leading Q-Code token.
    let (q_code, after_q) = match bracket_q {
        Some(q) => (q, rest_raw),
        None => {
            let (tok, rem) = split_first_token(rest_raw);
            match parse_qcode_token(tok) {
                Some(q) => (q, rem),
                None => (QCode::NONE, rest_raw),
            }
        }
    };

    // Drop leading separator punctuation, then a single restated keyword
    // (`NEED MED NEED insulin`, `OFFER PWR: offer solar`).
    let after_q = after_q
        .trim_start_matches(STOCK_RADIO_TOKEN_SEPARATORS)
        .trim_start();
    let (tok, rem) = split_first_token(after_q);
    let restates_keyword = !tok.is_empty()
        && tok
            .trim_end_matches(STOCK_RADIO_TOKEN_SEPARATORS)
            .eq_ignore_ascii_case(keyword_raw);
    let mut note = if restates_keyword {
        rem.trim_start_matches(STOCK_RADIO_TOKEN_SEPARATORS)
            .trim_start()
    } else {
        after_q
    }
    .to_string();

    if matches!(target, Target::Aid(_)) {
        // Check for urgency word at start of note (peel it if more details follow, keep it if
        // the urgency word IS the whole message like `NEED MED urgent`), plus scan entire note.
        let (first_note_tok, note_rem) = split_first_token(&note);
        if let Some(u) = parse_urgency_token(first_note_tok) {
            if u == Urgency::Emergency || urgency == Urgency::Standard {
                urgency = u;
            }
            let clean_rem = note_rem
                .trim_start_matches(STOCK_RADIO_TOKEN_SEPARATORS)
                .trim_start();
            if !clean_rem.is_empty() {
                note = clean_rem.to_string();
            }
        }
        let body_urg = scan_radio_urgency(&note);
        if body_urg == Urgency::Emergency
            || (body_urg == Urgency::Urgent && urgency == Urgency::Standard)
        {
            urgency = body_urg;
        }
    }

    match target {
        Target::CheckIn(status) => Some((
            StockRadioOpsSubmission::GuestCheckIn {
                status,
                q_code,
                note,
            },
            Urgency::Standard,
        )),
        Target::Aid(_) if q_code == QCode::NONE && note.is_empty() => None,
        Target::Aid(kind) => Some((
            StockRadioOpsSubmission::AidPost { kind, q_code, note },
            urgency,
        )),
    }
}

/// Non-name English words that can follow `FOR` in normal check-in prose (`"SAFE for now"`,
/// `"AWAY for 3 days"`), excluded from unpunctuated inline `FOR <Name>` proxy detection.
const NON_SUBJECT_WORDS_AFTER_FOR: &[&str] = &[
    "now", "today", "tonight", "tomorrow", "here", "there", "good", "us", "all", "everyone", "me",
    "help", "water", "food", "fuel", "power", "days", "hours", "weeks", "a", "an", "the",
];

fn clean_proxy_subject(raw_subj: &str) -> Option<String> {
    let s = raw_subj
        .trim_matches(|c: char| {
            matches!(c, ':' | '-' | '!' | ',' | '|' | '[' | ']' | '@') || c.is_whitespace()
        })
        .trim();
    if s.is_empty() || s.len() > MAX_GUEST_HANDLE_LEN * 2 || s.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if parse_qcode_token(s).is_some() {
        return None;
    }
    Some(truncate_utf8(s, MAX_GUEST_HANDLE_LEN))
}

fn peel_inline_proxy_subject(note: &str) -> Option<(String, String)> {
    let trimmed = note.trim();
    if let Some(after_at) = trimmed.strip_prefix('@') {
        let (tok, rem) = split_first_token(after_at);
        let subj = clean_proxy_subject(tok)?;
        let clean_rem = rem
            .trim_start_matches(STOCK_RADIO_TOKEN_SEPARATORS)
            .trim_start()
            .to_string();
        return Some((subj, clean_rem));
    }
    if let Some(after_br) = trimmed.strip_prefix('[')
        && let Some((inner, rem)) = after_br.split_once(']')
        && inner.len() <= 32
    {
        let subj = clean_proxy_subject(inner)?;
        let clean_rem = rem
            .trim_start_matches(STOCK_RADIO_TOKEN_SEPARATORS)
            .trim_start()
            .to_string();
        return Some((subj, clean_rem));
    }
    let (first_tok, after_for) = split_first_token(trimmed);
    if first_tok.eq_ignore_ascii_case("for") && !after_for.is_empty() {
        // Multi-word `FOR Auntie Rose: warm by stove` / `FOR Sam | kids ok`
        for sep in [':', '|'] {
            if let Some((cand, rem)) = after_for.split_once(sep)
                && cand.len() <= 28
                && let Some(subj) = clean_proxy_subject(cand)
            {
                return Some((subj, rem.trim_start().to_string()));
            }
        }
        // Single-token `FOR Sam kids ok` (excluding prose words like `for now`, `for 3 days`).
        let (cand_tok, rem) = split_first_token(after_for);
        let cand_clean = cand_tok.trim_end_matches(STOCK_RADIO_TOKEN_SEPARATORS);
        if !NON_SUBJECT_WORDS_AFTER_FOR
            .iter()
            .any(|w| cand_clean.eq_ignore_ascii_case(w))
            && let Some(subj) = clean_proxy_subject(cand_clean)
        {
            let clean_rem = rem
                .trim_start_matches(STOCK_RADIO_TOKEN_SEPARATORS)
                .trim_start()
                .to_string();
            return Some((subj, clean_rem));
        }
    }
    None
}

/// Parse a stock-radio ops text frame together with an optional proxy neighbor name so multiple
/// rural households sharing ONE physical radio (`BobCabin`) can each check in under their own row:
/// - Prefix forms: `"FOR Maria: HELP insulin"`, `"@Maria HELP insulin"`, `"[Auntie Rose] SAFE warm"`
/// - Inline forms: `"HELP @Maria insulin"`, `"SAFE FOR Sam kids ok"`, `"HELP [Elena] tree on roof"`
///
/// Plain messages without a proxy subject (`"SAFE generator running"`) return `(None, submission)`
/// and continue updating the radio owner's own row.
pub fn parse_stock_radio_ops_proxy(raw: &str) -> Option<(Option<String>, StockRadioOpsSubmission)> {
    parse_stock_radio_ops_proxy_with_urgency(raw).map(|(p, sub, _)| (p, sub))
}

fn parse_stock_radio_ops_proxy_with_urgency(
    raw: &str,
) -> Option<(Option<String>, StockRadioOpsSubmission, Urgency)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    // 1. Check prefix subject BEFORE the ops keyword (`@Name ...`, `[Name] ...`, `FOR Name: ...`).
    if let Some(after_at) = trimmed.strip_prefix('@') {
        let (tok, tail) = split_first_token(after_at);
        let tail = tail
            .trim_start_matches(STOCK_RADIO_TOKEN_SEPARATORS)
            .trim_start();
        if let (Some(subj), Some((sub, urg))) = (
            clean_proxy_subject(tok),
            parse_stock_radio_ops_text_with_urgency(tail),
        ) {
            return Some((Some(subj), sub, urg));
        }
    }
    if let Some(after_br) = trimmed.strip_prefix('[')
        && let Some((inner, tail)) = after_br.split_once(']')
        && inner.len() <= 32
    {
        let tail = tail
            .trim_start_matches(STOCK_RADIO_TOKEN_SEPARATORS)
            .trim_start();
        if let (Some(subj), Some((sub, urg))) = (
            clean_proxy_subject(inner),
            parse_stock_radio_ops_text_with_urgency(tail),
        ) {
            return Some((Some(subj), sub, urg));
        }
    }
    let (first_tok, after_for) = split_first_token(trimmed);
    if first_tok.eq_ignore_ascii_case("for") && !after_for.is_empty() {
        for sep in [':', '|'] {
            if let Some((cand, tail)) = after_for.split_once(sep)
                && cand.len() <= 28
                && let (Some(subj), Some((sub, urg))) = (
                    clean_proxy_subject(cand),
                    parse_stock_radio_ops_text_with_urgency(tail.trim_start()),
                )
            {
                return Some((Some(subj), sub, urg));
            }
        }
        let (cand_tok, tail) = split_first_token(after_for);
        let tail = tail
            .trim_start_matches(STOCK_RADIO_TOKEN_SEPARATORS)
            .trim_start();
        if let (Some(subj), Some((sub, urg))) = (
            clean_proxy_subject(cand_tok),
            parse_stock_radio_ops_text_with_urgency(tail),
        ) {
            return Some((Some(subj), sub, urg));
        }
    }

    // 2. Parse standard keyword-first submission and inspect its note for an inline proxy subject.
    let (sub, urg) = parse_stock_radio_ops_text_with_urgency(trimmed)?;
    match sub {
        StockRadioOpsSubmission::GuestCheckIn {
            status,
            q_code,
            note,
        } => {
            if let Some((subj, clean_note)) = peel_inline_proxy_subject(&note) {
                Some((
                    Some(subj),
                    StockRadioOpsSubmission::GuestCheckIn {
                        status,
                        q_code,
                        note: clean_note,
                    },
                    urg,
                ))
            } else {
                Some((
                    None,
                    StockRadioOpsSubmission::GuestCheckIn {
                        status,
                        q_code,
                        note,
                    },
                    urg,
                ))
            }
        }
        StockRadioOpsSubmission::AidPost { kind, q_code, note } => {
            if let Some((subj, clean_note)) = peel_inline_proxy_subject(&note)
                && (q_code != QCode::NONE || !clean_note.is_empty())
            {
                Some((
                    Some(subj),
                    StockRadioOpsSubmission::AidPost {
                        kind,
                        q_code,
                        note: clean_note,
                    },
                    urg,
                ))
            } else {
                Some((
                    None,
                    StockRadioOpsSubmission::AidPost { kind, q_code, note },
                    urg,
                ))
            }
        }
    }
}

/// Commit a locally signed Hub transaction through the P4 WAL gate, sync the vault, and enqueue
/// the newly committed transaction for eager UDP + RF push (`<10ms` LAN / `<2s` LoRa latency).
fn commit_hub_local_tx(hub: &mut HubServerState, tx: SignedOpsTxV1) -> Result<(), OpsRuntimeError> {
    let eager_copy = tx.clone();
    if hub.persistence.is_none() {
        hub.runtime
            .drive_event_with_persist(OpsEvent::LocalPublishTx { tx }, |_| Ok(()))?;
        enqueue_eager_tx(hub, eager_copy);
        return Ok(());
    }
    // Split borrow via temporary persistence extraction to satisfy P4 WAL gate.
    let mut persistence = hub.persistence.take();
    let fid = hub.runtime.flock_id_hex.clone();
    let res = hub
        .runtime
        .drive_event_with_persist(OpsEvent::LocalPublishTx { tx }, |pending| {
            if let Some(ref mut p) = persistence {
                p.save_pending_ops(&fid, pending)?;
            }
            Ok(())
        });
    hub.persistence = persistence;
    res?;
    enqueue_eager_tx(hub, eager_copy);
    Ok(())
}

const MAX_EAGER_QUEUE_LEN: usize = 64;

fn enqueue_eager_udp_only(hub: &mut HubServerState, tx: SignedOpsTxV1) {
    let Ok(h) = tx.op_hash() else {
        return;
    };
    if !hub.runtime.state.committed.op_log.contains_key(&h) {
        return;
    }
    if hub.eager_udp_queue.len() >= MAX_EAGER_QUEUE_LEN {
        hub.eager_udp_queue.remove(0);
    }
    hub.eager_udp_queue.push(tx);
    hub.udp_notify.notify_one();
}

fn enqueue_eager_rf_only(hub: &mut HubServerState, tx: SignedOpsTxV1) {
    let Ok(h) = tx.op_hash() else {
        return;
    };
    if !hub.runtime.state.committed.op_log.contains_key(&h) {
        return;
    }
    if hub.eager_rf_queue.len() >= MAX_EAGER_QUEUE_LEN {
        hub.eager_rf_queue.remove(0);
    }
    hub.eager_rf_queue.push(tx.clone());
    for slot in hub.extra_rf_slots.values_mut() {
        if slot.eager_rf_queue.len() >= MAX_EAGER_QUEUE_LEN {
            slot.eager_rf_queue.remove(0);
        }
        slot.eager_rf_queue.push(tx.clone());
    }
}

fn enqueue_eager_tx(hub: &mut HubServerState, tx: SignedOpsTxV1) {
    let Ok(h) = tx.op_hash() else {
        return;
    };
    if !hub.runtime.state.committed.op_log.contains_key(&h) {
        return;
    }
    if let Some(ref mut sink) = hub.outbound_tx_sink {
        sink(&tx);
    }
    enqueue_eager_rf_only(hub, tx.clone());
    enqueue_eager_udp_only(hub, tx);
}

/// Committed `(inc, seq)` of this Hub's guest row in `slot`.
fn guest_row_version(hub: &HubServerState, slot: u16) -> Option<(u32, u64)> {
    let hub_id = hub.runtime.state.config.self_id;
    hub.runtime
        .state
        .committed
        .roll_call
        .get(&SubjectKey::Guest { hub: hub_id, slot })
        .map(|r| (r.inc, r.seq))
}

/// Sign a guest check-in. It overwrites `origin`'s previous row when that row is still theirs
/// (one row per person); otherwise the engine's `C2` slot policy picks a fresh or evictable row.
/// Returns the signed tx and the chosen slot.
fn build_guest_checkin_tx(
    hub: &HubServerState,
    origin: Option<&GuestOrigin>,
    status: WelfareStatus,
    handle: String,
    note: String,
) -> Result<(SignedOpsTxV1, u16), lantern_ops::WireError> {
    let hub_id = hub.runtime.state.config.self_id;
    let slot = origin
        .and_then(|o| {
            hub.guest_rows
                .reusable_slot(o, |s| guest_row_version(hub, s))
        })
        .unwrap_or_else(|| hub.runtime.state.select_guest_slot(hub_id));
    let atom = OpsAtom::GuestCheckIn {
        slot,
        status,
        handle,
        note,
    };
    let tx =
        hub.runtime
            .state
            .build_local_tx(&hub.runtime.local_kp, hub.observed_epoch, &[atom])?;
    Ok((tx, slot))
}

/// Stage a pending guest-row ownership update into `LNVT1` persistence BEFORE `commit_hub_local_tx`
/// so both the WAL delta and encrypted ownership table commit in a single atomic `fsync` (`D10`).
fn stage_guest_origin_for_commit(
    hub: &mut HubServerState,
    slot: u16,
    inc: u32,
    seq: u64,
    origin: Option<&GuestOrigin>,
) {
    let Some(o) = origin else {
        return;
    };
    if hub.persistence.is_some() {
        let mut preview = GuestRows::parse(&hub.guest_rows.to_text()).unwrap_or_default();
        preview.record(slot, inc, seq, o.clone());
        let txt = preview.to_text();
        let fid = hub.runtime.flock_id_hex.clone();
        if let Some(ref mut p) = hub.persistence {
            p.stage_ownership(&fid, Some(&txt), None);
        }
    }
}

/// Revert staged guest-row ownership text in memory if `commit_hub_local_tx` fails.
fn rollback_staged_guest_origin(hub: &mut HubServerState) {
    if hub.persistence.is_some() {
        let txt = hub.guest_rows.to_text();
        let fid = hub.runtime.flock_id_hex.clone();
        if let Some(ref mut p) = hub.persistence {
            p.stage_ownership(&fid, Some(&txt), None);
        }
    }
}

/// Stage a pending post-owner update into `LNVT1` persistence BEFORE `commit_hub_local_tx` so both
/// the WAL delta and encrypted ownership table commit in a single atomic `fsync` (`D10`).
fn stage_post_owner_for_commit(
    hub: &mut HubServerState,
    slot: u8,
    slot_inc: u32,
    slot_seq: u32,
    owner: Fingerprint,
) {
    if hub.persistence.is_some() {
        let mut preview = PostOwners::parse(&hub.post_owners.to_text()).unwrap_or_default();
        preview.record(slot, slot_inc, slot_seq, owner);
        let txt = preview.to_text();
        let fid = hub.runtime.flock_id_hex.clone();
        if let Some(ref mut p) = hub.persistence {
            p.stage_ownership(&fid, None, Some(&txt));
        }
    }
}

/// Revert staged post-owner text in memory if `commit_hub_local_tx` fails.
fn rollback_staged_post_owner(hub: &mut HubServerState) {
    if hub.persistence.is_some() {
        let txt = hub.post_owners.to_text();
        let fid = hub.runtime.flock_id_hex.clone();
        if let Some(ref mut p) = hub.persistence {
            p.stage_ownership(&fid, None, Some(&txt));
        }
    }
}

/// After a committed check-in, remember which origin wrote `slot` (and at which version), and
/// save the table if the Hub persists it (a failed save is logged; see [`save_owner_file`]).
fn remember_guest_origin(hub: &mut HubServerState, slot: u16, origin: Option<GuestOrigin>) {
    let (Some(o), Some((inc, seq))) = (origin, guest_row_version(hub, slot)) else {
        return;
    };
    hub.guest_rows.record(slot, inc, seq, o);
    if let Some(files) = &hub.owner_files {
        save_owner_file(&files.guests, &hub.guest_rows.to_text());
    }
}

/// After a committed Board post, remember which browser made it, and save the table if the
/// Hub persists it (same failure policy as [`remember_guest_origin`]).
fn remember_post_owner(
    hub: &mut HubServerState,
    slot: u8,
    slot_inc: u32,
    slot_seq: u32,
    owner: Fingerprint,
) {
    hub.post_owners.record(slot, slot_inc, slot_seq, owner);
    if let Some(files) = &hub.owner_files {
        save_owner_file(&files.posts, &hub.post_owners.to_text());
    }
}

/// Where a Hub saves its ownership tables: the vault path with `.guests` / `.posts` appended
/// (next to `.desk`).
#[derive(Debug, Clone)]
struct OwnerFiles {
    guests: PathBuf,
    posts: PathBuf,
}

impl OwnerFiles {
    fn next_to(vault_path: &Path) -> Self {
        let with = |ext: &str| {
            let mut p = vault_path.as_os_str().to_owned();
            p.push(ext);
            PathBuf::from(p)
        };
        Self {
            guests: with(".guests"),
            posts: with(".posts"),
        }
    }
}

fn load_owner_file<T: Default>(
    path: &Path,
    parse: impl Fn(&str) -> Result<T, OwnerFileError>,
) -> Result<T, OpsRuntimeError> {
    match fs::read_to_string(path) {
        Ok(text) => parse(text.trim_end_matches('\0')).map_err(|e| {
            OpsRuntimeError::Operation(format!(
                "ownership file {} is unreadable ({e}); delete it to start fresh (guests then lose their link to older rows and posts)",
                path.display()
            ))
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(T::default()),
        Err(e) => Err(e.into()),
    }
}

/// The change is already committed, so a failed save is logged rather than failing the
/// request: the next change rewrites the whole file.
fn save_owner_file(path: &Path, text: &str) {
    if let Err(e) = write_private_file_atomically(path, text.as_bytes()) {
        eprintln!(
            "lantern: could not save ownership table to {}: {e}",
            path.display()
        );
    }
}

static SIDECAR_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Write `bytes` to `path` via a uniquely named synced temp file and rename, so a crash or
/// concurrent writer leaves either the old or the new file, never a torn one or a `.tmp` collision.
/// The file is owner-only (0600) on Unix.
fn write_private_file_atomically(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let seq = SIDECAR_TMP_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".tmp.{}.{seq}", std::process::id()));
    let tmp = PathBuf::from(tmp);
    let write_res = (|| -> std::io::Result<()> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    sync_parent_dir(path);
    Ok(())
}

/// [`ingest_stock_radio_ops_text_as`] with the display handle doubling as the sender identity.
pub fn ingest_stock_radio_ops_text(
    hub: &mut HubServerState,
    sender_handle: &str,
    raw_text: &str,
) -> Result<bool, OpsRuntimeError> {
    ingest_stock_radio_ops_text_as(hub, sender_handle, Some(sender_handle), raw_text)
}

/// Submit a parsed stock-radio plain-text frame to the Hub (wall-clock `Instant::now()` wrapper
/// around [`ingest_stock_radio_ops_text_at`]).
pub fn ingest_stock_radio_ops_text_as(
    hub: &mut HubServerState,
    sender_handle: &str,
    sender_identity: Option<&str>,
    raw_text: &str,
) -> Result<bool, OpsRuntimeError> {
    ingest_stock_radio_ops_text_at(
        hub,
        sender_handle,
        sender_identity,
        raw_text,
        Instant::now(),
    )
}

/// Rate-limit window for `#lantern` channel proxy (`@Name` / `FOR Name:`) new guest slot allocations.
const CHANNEL_PROXY_ALLOC_WINDOW: Duration = Duration::from_secs(30);
/// Maximum new guest slot allocations from `#lantern` proxy syntax per [`CHANNEL_PROXY_ALLOC_WINDOW`].
const MAX_CHANNEL_PROXY_ALLOCS_PER_WINDOW: usize = 4;

/// Transport provenance of an inbound stock-radio text submission (`D9`).
#[derive(Debug, Clone)]
enum RadioTextOrigin<'a> {
    /// Unauthenticated MeshCore/Meshtastic channel text (`ChannelMsgRecv`): monotonic `HELP` protection.
    Channel {
        channel_idx: u8,
        sender: Option<&'a str>,
    },
    /// Pubkey-authenticated direct radio message (`ContactMsgRecv`): full `HELP -> SAFE` authority.
    Contact { pubkey_prefix: &'a str },
    /// Legacy API caller (`ingest_stock_radio_ops_text_at`).
    Legacy(Option<&'a str>),
}

/// Submit a parsed stock-radio plain-text frame to the Hub at explicit instant `now`:
/// - `HELP` / `SAFE` / `AWAY` -> Roll Call check-in in the Hub's `[Guest via Hub]` slot (`C2`).
///   Supports multi-neighbor proxy syntax (`@Name`, `FOR Name`, `[Name]`) so households sharing
///   one rural radio each receive and update their own slot (`(radio_id, subject_name)`).
/// - `NEED` / `OFFER` -> Mutual-Aid Board `OpenPost` signed by the Hub key, deduplicating
///   multi-repeater echoes of the same `(sender, kind, q_code, body)` within [`RADIO_AID_ECHO_TTL`].
pub fn ingest_stock_radio_ops_text_at(
    hub: &mut HubServerState,
    sender_handle: &str,
    sender_identity: Option<&str>,
    raw_text: &str,
    now: Instant,
) -> Result<bool, OpsRuntimeError> {
    ingest_stock_radio_ops_text_with_origin(
        hub,
        sender_handle,
        RadioTextOrigin::Legacy(sender_identity),
        raw_text,
        now,
    )
}

fn ingest_stock_radio_ops_text_with_origin(
    hub: &mut HubServerState,
    sender_handle: &str,
    origin_kind: RadioTextOrigin<'_>,
    raw_text: &str,
    now: Instant,
) -> Result<bool, OpsRuntimeError> {
    let Some((proxy_subject, parsed, urgency)) = parse_stock_radio_ops_proxy_with_urgency(raw_text)
    else {
        return Ok(false);
    };
    let is_proxy = proxy_subject.is_some();
    let base_handle = truncate_utf8(sender_handle.trim(), MAX_GUEST_HANDLE_LEN);
    let base_handle = if base_handle.is_empty() {
        "radio-guest".to_string()
    } else {
        base_handle
    };
    let (handle, sub_key_opt) = match proxy_subject {
        Some(subj) => {
            let sk = handle_key(&subj);
            let same_as_owner = sk.is_some() && sk == handle_key(&base_handle);
            (subj, if same_as_owner { None } else { sk })
        }
        None => (base_handle, None),
    };

    let combine_id = |raw_id: Option<&str>| -> Option<String> {
        raw_id
            .and_then(handle_key)
            .map(|base_id| match &sub_key_opt {
                Some(sk) => handle_key(&format!("{base_id}/{sk}")).unwrap_or(base_id),
                None => base_id,
            })
    };

    let (is_unauth_channel, dedup_id, primary_origin) = match origin_kind {
        RadioTextOrigin::Channel {
            channel_idx,
            sender,
        } => {
            let id = combine_id(sender);
            let origin = id.clone().map(|s| GuestOrigin::RadioChannel {
                channel_idx,
                sender: s,
            });
            (true, id, origin)
        }
        RadioTextOrigin::Contact { pubkey_prefix } => {
            let id = combine_id(Some(pubkey_prefix));
            let origin = id
                .clone()
                .map(|pk| GuestOrigin::RadioContact { pubkey_prefix: pk });
            (false, id, origin)
        }
        RadioTextOrigin::Legacy(sender_identity) => {
            let id = combine_id(sender_identity);
            let origin = id.clone().map(|sender| GuestOrigin::Radio { sender });
            (false, id, origin)
        }
    };

    let epoch = hub.observed_epoch;
    let raw_dm_origin: Option<String> = match origin_kind {
        RadioTextOrigin::Contact { pubkey_prefix } => Some(pubkey_prefix.to_string()),
        RadioTextOrigin::Channel {
            sender: Some(s), ..
        } if s.starts_with("mt:") => Some(s.to_string()),
        _ => None,
    };
    let (tx, radio_aid_post_key) = match parsed {
        StockRadioOpsSubmission::GuestCheckIn {
            status,
            q_code,
            note,
        } => {
            let note = StockRadioOpsSubmission::guest_note(q_code, &note);
            let self_id = hub.runtime.state.config.self_id;

            // D9 / C-3: Unauthenticated channel text (`ChannelMsgRecv`) MUST NOT overwrite an
            // active `WelfareStatus::Help` row with `Safe` or `Away` — allocate/update a separate
            // non-HELP slot so a spoofer 10 km away can never erase a real emergency.
            let mut effective_origin = primary_origin;
            let mut effective_handle = handle;
            if is_unauth_channel
                && status != WelfareStatus::Help
                && let Some(GuestOrigin::RadioChannel {
                    channel_idx,
                    ref sender,
                }) = effective_origin
                && let Some(existing_slot) = hub
                    .guest_rows
                    .reusable_slot(effective_origin.as_ref().unwrap(), |s| {
                        guest_row_version(hub, s)
                    })
                && hub
                    .runtime
                    .state
                    .committed
                    .roll_call
                    .get(&SubjectKey::Guest {
                        hub: self_id,
                        slot: existing_slot,
                    })
                    .is_some_and(|r| r.status == WelfareStatus::Help)
            {
                let alt_sender = handle_key(&format!("{sender}/nonhelp"))
                    .unwrap_or_else(|| format!("{sender}/nonhelp"));
                effective_origin = Some(GuestOrigin::RadioChannel {
                    channel_idx,
                    sender: alt_sender,
                });
                effective_handle =
                    truncate_utf8(&format!("{effective_handle} (radio)"), MAX_GUEST_HANDLE_LEN);
            }

            // D9: Rate-limit new guest slot allocations from `#lantern` proxy syntax (`@Name` /
            // `FOR Name:`) to at most 4 per 30 seconds so one radio burst cannot sweep the table.
            if is_unauth_channel && is_proxy {
                let is_existing_slot = effective_origin.as_ref().is_some_and(|o| {
                    hub.guest_rows
                        .reusable_slot(o, |s| guest_row_version(hub, s))
                        .is_some()
                });
                if !is_existing_slot {
                    while let Some(&front) = hub.recent_channel_proxy_allocs.front() {
                        if now.saturating_duration_since(front) >= CHANNEL_PROXY_ALLOC_WINDOW {
                            hub.recent_channel_proxy_allocs.pop_front();
                        } else {
                            break;
                        }
                    }
                    if hub.recent_channel_proxy_allocs.len() >= MAX_CHANNEL_PROXY_ALLOCS_PER_WINDOW
                    {
                        return Ok(false);
                    }
                    hub.recent_channel_proxy_allocs.push_back(now);
                }
            }

            let (tx, slot) = build_guest_checkin_tx(
                hub,
                effective_origin.as_ref(),
                status,
                effective_handle,
                note,
            )?;
            stage_guest_origin_for_commit(hub, slot, tx.inc, tx.seq, effective_origin.as_ref());
            if let Err(e) = commit_hub_local_tx(hub, tx) {
                rollback_staged_guest_origin(hub);
                return Err(e);
            }
            remember_guest_origin(hub, slot, effective_origin);
            return Ok(true);
        }
        StockRadioOpsSubmission::AidPost { kind, q_code, note } => {
            let self_id = hub.runtime.state.config.self_id;
            let body = StockRadioOpsSubmission::aid_post_body(&handle, &note);
            let dedup_sender = dedup_id
                .clone()
                .or_else(|| handle_key(&handle))
                .unwrap_or_default();
            let dedup_key = (dedup_sender, kind.rank(), q_code.to_byte(), body.clone());

            hub.recent_radio_aid_posts
                .retain(|_, seen| now.saturating_duration_since(*seen) < RADIO_AID_ECHO_TTL);
            let still_open_on_hub = hub.runtime.state.committed.board.iter().any(|(bk, rec)| {
                bk.author == self_id
                    && rec.has_open_body
                    && !rec.author_closed
                    && rec.coord_closers.is_empty()
                    && rec.post_kind == kind
                    && rec.q_code == q_code
                    && rec.body == body
            });
            if still_open_on_hub && hub.recent_radio_aid_posts.contains_key(&dedup_key) {
                return Ok(false);
            }
            if hub.recent_radio_aid_posts.len() >= 128
                && let Some((oldest_k, _)) = hub
                    .recent_radio_aid_posts
                    .iter()
                    .min_by_key(|(_, t)| *t)
                    .map(|(k, t)| (k.clone(), *t))
            {
                hub.recent_radio_aid_posts.remove(&oldest_k);
            }
            hub.recent_radio_aid_posts.insert(dedup_key, now);

            let (slot, slot_inc, slot_seq) = hub.runtime.state.select_post_slot(self_id);
            let atom = if urgency == Urgency::Standard {
                OpsAtom::OpenPost {
                    slot,
                    slot_inc,
                    slot_seq,
                    post_kind: kind,
                    q_code,
                    body,
                }
            } else {
                OpsAtom::OpenPostV2 {
                    slot,
                    slot_inc,
                    slot_seq,
                    post_kind: kind,
                    q_code,
                    urgency,
                    confirmed: false,
                    geo: None,
                    place: String::new(),
                    body,
                    contact: String::new(),
                }
            };
            let tx = hub
                .runtime
                .state
                .build_local_tx(&hub.runtime.local_kp, epoch, &[atom])?;
            (tx, (self_id, slot, slot_inc, slot_seq))
        }
    };
    commit_hub_local_tx(hub, tx)?;
    if let Some(origin_key) = raw_dm_origin {
        hub.record_radio_post_origin(radio_aid_post_key, origin_key);
    }
    Ok(true)
}

// ============================================================================
// HTTP/1.1 Parsing, Routing & Verified Blob Shelf (`C6`)
// ============================================================================

struct HttpRequest {
    method: String,
    path: String,
    /// Raw query string after `?` (without the `?`), parsed per-route.
    query: String,
    /// Optional `Host` header value (for `Origin` cross-site request validation).
    host: Option<String>,
    /// Optional `Origin` header value (validated against `Host` on all `POST` requests).
    origin: Option<String>,
    /// Optional `Content-Type` header value (for `multipart/form-data` boundary parsing).
    content_type: String,
    /// Client listed `gzip` (with non-zero q) in `Accept-Encoding`.
    accepts_gzip: bool,
    /// Hub cookies (`bf_id`, `bf_desk`); foreign or malformed cookies are dropped.
    cookies: HubCookies,
    body: String,
    /// Exact raw HTTP body bytes (preserving binary `.bfferry` uploads without UTF-8 lossy corruption).
    raw_body: Vec<u8>,
}

/// Whether an `Accept-Encoding` header value accepts `gzip` (honours an explicit `q=0`).
fn accept_encoding_allows_gzip(value: &str) -> bool {
    value.split(',').any(|item| {
        let mut parts = item.split(';').map(str::trim);
        let coding = parts.next().unwrap_or("");
        if !coding.eq_ignore_ascii_case("gzip") {
            return false;
        }
        !parts.any(|p| {
            p.strip_prefix("q=")
                .is_some_and(|q| q.trim().parse::<f32>().is_ok_and(|q| q <= 0.0))
        })
    })
}

struct HttpResponse {
    status: &'static str,
    content_type: &'static str,
    extra_headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResponse {
    fn text(status: &'static str, msg: &str) -> Self {
        Self {
            status,
            content_type: "text/plain; charset=utf-8",
            extra_headers: Vec::new(),
            body: msg.as_bytes().to_vec(),
        }
    }

    fn html(html: String) -> Self {
        Self {
            status: "200 OK",
            content_type: "text/html; charset=utf-8",
            extra_headers: vec![
                ("X-Content-Type-Options".into(), "nosniff".into()),
                ("Content-Security-Policy".into(), CSP_VALUE.into()),
            ],
            body: html.into_bytes(),
        }
    }

    fn html_error(status: &'static str, msg: &str) -> Self {
        let title = html_escape(status);
        let body_msg = html_escape(msg);
        let html = format!(
            "<!doctype html><html lang=en><head><meta charset=utf-8><meta name=viewport content=\"width=device-width,initial-scale=1\"><title>Lantern · {title}</title><style>body{{font:15px/1.5 system-ui,sans-serif;background:#14110f;color:#f7f1e8;margin:0;padding:32px 18px}}.card{{max-width:480px;margin:0 auto;background:#1d1815;border:1px solid rgba(255,235,210,.15);border-radius:12px;padding:22px}}h1{{margin:0 0 10px;font-size:18px;color:#fb923c}}p{{margin:0 0 16px;color:#f7f1e8}}a{{display:inline-block;padding:8px 14px;border-radius:8px;background:#f97316;color:#14110f;font-weight:700;text-decoration:none}}</style></head><body><div class=card><h1>{title}</h1><p>{body_msg}</p><a href=/>← Back to Board</a></div></body></html>"
        );
        Self {
            status,
            content_type: "text/html; charset=utf-8",
            extra_headers: vec![
                ("X-Content-Type-Options".into(), "nosniff".into()),
                ("Content-Security-Policy".into(), CSP_VALUE.into()),
                ("Cache-Control".into(), "no-store".into()),
            ],
            body: html.into_bytes(),
        }
    }

    /// Styled HTML `400 Bad Request` preserving user-typed fields so multi-byte/overlong text is
    /// never silently lost or mid-word truncated (`WP-2.3`).
    fn html_form_error(msg: &str, preserved: &[(&str, &str)]) -> Self {
        let body_msg = html_escape(msg);
        let mut fields_html = String::new();
        for (label, val) in preserved {
            if !val.is_empty() {
                fields_html.push_str(&format!(
                    "<div style=\"margin:8px 0\"><strong style=\"font-size:13px;color:#d6c7b5\">{}</strong><div style=\"margin-top:4px;padding:8px 10px;background:#14110f;border:1px solid rgba(255,235,210,.15);border-radius:8px;word-break:break-word\">{}</div></div>",
                    html_escape(label),
                    html_escape(val),
                ));
            }
        }
        let html = format!(
            "<!doctype html><html lang=en><head><meta charset=utf-8><meta name=viewport content=\"width=device-width,initial-scale=1\"><title>Lantern · Please shorten your text</title><style>body{{font:15px/1.5 system-ui,sans-serif;background:#14110f;color:#f7f1e8;margin:0;padding:32px 18px}}.card{{max-width:520px;margin:0 auto;background:#1d1815;border:1px solid rgba(255,235,210,.15);border-radius:12px;padding:22px}}h1{{margin:0 0 10px;font-size:18px;color:#fb923c}}p{{margin:0 0 14px;color:#f7f1e8}}a{{display:inline-block;margin-top:14px;padding:8px 14px;border-radius:8px;background:#f97316;color:#14110f;font-weight:700;text-decoration:none}}</style></head><body><div class=card><h1>Text too long for radio</h1><p>{body_msg}</p>{fields_html}<a href=/>← Back to Board</a></div></body></html>"
        );
        Self {
            status: "400 Bad Request",
            content_type: "text/html; charset=utf-8",
            extra_headers: vec![
                ("X-Content-Type-Options".into(), "nosniff".into()),
                ("Content-Security-Policy".into(), CSP_VALUE.into()),
                ("Cache-Control".into(), "no-store".into()),
            ],
            body: html.into_bytes(),
        }
    }

    fn with_header(mut self, name: &str, value: String) -> Self {
        self.extra_headers.push((name.to_string(), value));
        self
    }

    fn redirect(location: &str) -> Self {
        Self {
            status: "303 See Other",
            content_type: "text/plain; charset=utf-8",
            extra_headers: vec![("Location".into(), location.to_string())],
            body: Vec::new(),
        }
    }

    /// Gzip text/SVG bodies for clients that accept it. Binary bodies (logo, blobs) and tiny
    /// bodies are left as-is.
    fn gzip_if_accepted(mut self, accepts_gzip: bool) -> Self {
        let compressible = self.content_type.starts_with("text/")
            || self.content_type.starts_with("image/svg+xml");
        if !accepts_gzip || !compressible || self.body.len() < GZIP_MIN_BYTES {
            return self;
        }
        self.body = gzip_bytes(&self.body);
        self.extra_headers
            .push(("Content-Encoding".into(), "gzip".into()));
        self.extra_headers
            .push(("Vary".into(), "Accept-Encoding".into()));
        self
    }

    fn to_wire_bytes(&self) -> Vec<u8> {
        let mut hdr = format!(
            "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
            self.status,
            self.content_type,
            self.body.len()
        );
        for (k, v) in &self.extra_headers {
            hdr.push_str(&format!("{k}: {v}\r\n"));
        }
        hdr.push_str("\r\n");
        let mut out = hdr.into_bytes();
        out.extend_from_slice(&self.body);
        out
    }
}

/// Gzip `body` at maximum compression (hub pages are small; CPU is cheap next to airtime).
pub fn gzip_bytes(body: &[u8]) -> Vec<u8> {
    use flate2::{Compression, write::GzEncoder};
    use std::io::Write;
    let mut enc = GzEncoder::new(Vec::with_capacity(body.len() / 2), Compression::best());
    enc.write_all(body).expect("gzip into Vec<u8> cannot fail");
    enc.finish().expect("gzip into Vec<u8> cannot fail")
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_form_urlencoded(body: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pair in body.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (percent_decode(k), percent_decode(v)),
            None => (percent_decode(pair), String::new()),
        };
        map.insert(k, v);
    }
    map
}

fn ct_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

fn parse_content_length(header_str: &str) -> Result<usize, ()> {
    for line in header_str.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            return v.trim().parse::<usize>().map_err(|_| ());
        }
    }
    Ok(0)
}

async fn read_bounded_request<S: AsyncRead + Unpin>(
    stream: &mut S,
    is_valid_desk_session: impl Fn(CookieSecret) -> bool,
) -> Result<HttpRequest, HttpResponse> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 2048];
    let mut header_end: Option<usize> = None;
    let mut expected_total: Option<usize> = None;
    let mut max_allowed: usize = MAX_REQUEST_BYTES;
    let header_deadline = tokio::time::Instant::now() + HEADER_READ_TIMEOUT;

    let read_res = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let n = if header_end.is_none() {
                match tokio::time::timeout_at(header_deadline, stream.read(&mut tmp)).await {
                    Ok(Ok(n)) => n,
                    Ok(Err(_)) => {
                        return Err(HttpResponse::text("400 Bad Request", "socket read error"));
                    }
                    Err(_) => {
                        return Err(HttpResponse::text(
                            "408 Request Timeout",
                            "header read timeout",
                        ));
                    }
                }
            } else {
                stream
                    .read(&mut tmp)
                    .await
                    .map_err(|_| HttpResponse::text("400 Bad Request", "socket read error"))?
            };
            if n == 0 {
                break;
            }
            if header_end.is_none() && buf.len().saturating_add(n) > MAX_REQUEST_BYTES {
                return Err(HttpResponse::html_error(
                    "413 Payload Too Large",
                    &format!("That request is larger than the {MAX_REQUEST_BYTES}-byte limit."),
                ));
            }
            if buf.len().saturating_add(n) > max_allowed {
                return Err(HttpResponse::html_error(
                    "413 Payload Too Large",
                    &format!("That upload is larger than the {max_allowed}-byte limit."),
                ));
            }
            buf.extend_from_slice(&tmp[..n]);

            if header_end.is_none()
                && let Some(hend) = find_header_end(&buf)
            {
                header_end = Some(hend);
                let hdr_str = std::str::from_utf8(&buf[..hend]).map_err(|_| {
                    HttpResponse::html_error("400 Bad Request", "Invalid request headers.")
                })?;
                let cl = parse_content_length(hdr_str).map_err(|_| {
                    HttpResponse::html_error("400 Bad Request", "Invalid Content-Length header.")
                })?;
                if is_authenticated_desk_ferry_upload_header(hdr_str, &is_valid_desk_session) {
                    max_allowed = MAX_DESK_FERRY_REQUEST_BYTES;
                }
                let total = hend.saturating_add(cl);
                if total > max_allowed {
                    return Err(HttpResponse::html_error(
                        "413 Payload Too Large",
                        &format!("That upload is larger than the {max_allowed}-byte limit."),
                    ));
                }
                expected_total = Some(total);
            }

            if let Some(total) = expected_total
                && buf.len() >= total
            {
                break;
            }
        }
        Ok::<(), HttpResponse>(())
    })
    .await;

    match read_res {
        Ok(Ok(())) => {}
        Ok(Err(resp)) => return Err(resp),
        Err(_) => return Err(HttpResponse::text("408 Request Timeout", "read timeout")),
    }

    let Some(hend) = header_end else {
        return Err(HttpResponse::text(
            "400 Bad Request",
            "incomplete HTTP headers",
        ));
    };
    let hdr_str = std::str::from_utf8(&buf[..hend])
        .map_err(|_| HttpResponse::text("400 Bad Request", "invalid header UTF-8"))?;
    let mut lines = hdr_str.lines();
    let req_line = lines
        .next()
        .ok_or_else(|| HttpResponse::text("400 Bad Request", "empty request"))?;
    let mut parts = req_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| HttpResponse::text("400 Bad Request", "missing method"))?
        .to_string();
    let target = parts
        .next()
        .ok_or_else(|| HttpResponse::text("400 Bad Request", "missing path"))?;
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target.to_string(), String::new()),
    };
    let mut host = None;
    let mut origin = None;
    let mut content_type = String::new();
    let mut accepts_gzip = false;
    let mut cookies = HubCookies::default();
    for line in lines {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let k = k.trim();
        if k.eq_ignore_ascii_case("accept-encoding") {
            accepts_gzip |= accept_encoding_allows_gzip(v);
        } else if k.eq_ignore_ascii_case("cookie") {
            cookies.absorb_header(v);
        } else if k.eq_ignore_ascii_case("content-type") {
            content_type = v.trim().to_string();
        } else if k.eq_ignore_ascii_case("host") {
            let h = v.trim();
            if !h.is_empty() {
                host = Some(h.to_string());
            }
        } else if k.eq_ignore_ascii_case("origin") {
            let o = v.trim();
            if !o.is_empty() {
                origin = Some(o.to_string());
            }
        }
    }

    let body_end = expected_total.unwrap_or(buf.len()).min(buf.len());
    let raw_body = buf[hend..body_end].to_vec();
    let body = String::from_utf8_lossy(&raw_body).into_owned();

    Ok(HttpRequest {
        method,
        path,
        query,
        host,
        origin,
        content_type,
        accepts_gzip,
        cookies,
        body,
        raw_body,
    })
}

/// Only `POST /desk/ferry` carrying an active, non-expired `bf_desk` session cookie may exceed
/// `MAX_REQUEST_BYTES` (up to `MAX_DESK_FERRY_REQUEST_BYTES`), keeping all unauthenticated or
/// dummy-cookie requests strictly `<= 8 KB` (`H-6`).
fn is_authenticated_desk_ferry_upload_header(
    hdr_str: &str,
    is_valid_desk_session: &impl Fn(CookieSecret) -> bool,
) -> bool {
    let mut lines = hdr_str.lines();
    let Some(req_line) = lines.next() else {
        return false;
    };
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let path = target.split('?').next().unwrap_or("");
    if !method.eq_ignore_ascii_case("POST") || path != "/desk/ferry" {
        return false;
    }
    let mut cookies = HubCookies::default();
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("cookie")
        {
            cookies.absorb_header(v);
        }
    }
    cookies.desk.is_some_and(is_valid_desk_session)
}

/// Parse an RFC 7578 `multipart/form-data` body for `POST /desk/ferry`, preserving exact binary
/// `.bfferry` bytes (`name="bundle"`) alongside the hidden `name="csrf"` field.
fn parse_multipart_ferry_form(content_type: &str, raw_body: &[u8]) -> Option<(String, Vec<u8>)> {
    let mut parts_iter = content_type.split(';').map(str::trim);
    let mime = parts_iter.next()?;
    if !mime.eq_ignore_ascii_case("multipart/form-data") {
        return None;
    }
    let boundary = parts_iter.find_map(|param| {
        let (k, v) = param.split_once('=')?;
        if k.trim().eq_ignore_ascii_case("boundary") {
            let b = v.trim().trim_matches('"');
            (!b.is_empty() && b.len() <= 128).then_some(b)
        } else {
            None
        }
    })?;

    let mut delim = Vec::with_capacity(boundary.len() + 2);
    delim.extend_from_slice(b"--");
    delim.extend_from_slice(boundary.as_bytes());

    let mut csrf_val: Option<String> = None;
    let mut bundle_bytes: Option<Vec<u8>> = None;

    let mut pos = find_subslice(raw_body, &delim)?;
    loop {
        let after_delim = pos + delim.len();
        if raw_body.get(after_delim..after_delim + 2) == Some(b"--") {
            break;
        }
        let part_start = if raw_body.get(after_delim..after_delim + 2) == Some(b"\r\n") {
            after_delim + 2
        } else if raw_body.get(after_delim) == Some(&b'\n') {
            after_delim + 1
        } else {
            return None;
        };
        let rest = &raw_body[part_start..];
        let (part_len, next_delim_rel) = find_next_multipart_boundary(rest, &delim)?;
        let part_slice = &rest[..part_len];

        if let Some(hend) = find_header_end(part_slice) {
            let part_hdr = std::str::from_utf8(&part_slice[..hend]).ok()?;
            let part_data = &part_slice[hend..];
            let field_name = extract_multipart_field_name(part_hdr);
            match field_name.as_deref() {
                Some("csrf") => {
                    csrf_val = Some(std::str::from_utf8(part_data).ok()?.trim().to_string());
                }
                Some("bundle") => {
                    bundle_bytes = Some(part_data.to_vec());
                }
                _ => {}
            }
        }
        pos = part_start + next_delim_rel;
    }

    Some((csrf_val?, bundle_bytes?))
}

/// Locate the RFC 7578 line-prefixed multipart delimiter (`\r\n--<boundary>` or `\n--<boundary>`)
/// so `--<boundary>` occurring by chance inside uniform AEAD ciphertext never truncates a binary upload!
/// Returns `(part_end_offset_before_eol, delimiter_start_offset)`.
fn find_next_multipart_boundary(rest: &[u8], delim: &[u8]) -> Option<(usize, usize)> {
    let mut search_from = 0usize;
    while search_from < rest.len() {
        let rel = find_subslice(&rest[search_from..], delim)?;
        let idx = search_from + rel;
        if idx >= 2 && &rest[idx - 2..idx] == b"\r\n" {
            return Some((idx - 2, idx));
        }
        if idx >= 1 && rest[idx - 1] == b'\n' {
            return Some((idx - 1, idx));
        }
        search_from = idx + 1;
    }
    None
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn extract_multipart_field_name(part_hdr: &str) -> Option<String> {
    for line in part_hdr.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        if !k.trim().eq_ignore_ascii_case("content-disposition") {
            continue;
        }
        for seg in v.split(';').map(str::trim) {
            if let Some((pk, pv)) = seg.split_once('=')
                && pk.trim().eq_ignore_ascii_case("name")
            {
                return Some(pv.trim().trim_matches('"').to_string());
            }
        }
    }
    None
}

fn is_safe_single_filename(name: &str) -> bool {
    if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains('\0') {
        return false;
    }
    let mut comps = Path::new(name).components();
    matches!(comps.next(), Some(Component::Normal(_))) && comps.next().is_none()
}

/// Maximum manifest file size read when resolving `PackManifestV1` JSON (`128 KiB`).
const MAX_PACK_MANIFEST_BYTES: u64 = 128 * 1024;

/// Streaming chunk size for BLAKE3 verification and HTTP body transfer (`16 KiB`).
const BLOB_STREAM_CHUNK_BYTES: usize = 16 * 1024;

/// Resolved, authorized file-streaming plan produced under `HubServerState`'s lock and executed
/// completely outside the lock so large `.apk`/`.pmtiles`/`.uf2` downloads never block the hub.
struct BlobServePlan {
    canon_file: PathBuf,
    expected_hash: BlobHash,
    disp_name: String,
}

fn sanitize_disp_name(filename: &str, hash: BlobHash) -> String {
    let safe: String = filename
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .collect();
    if safe.is_empty() { hash.to_hex() } else { safe }
}

fn resolve_safe_blob_file(
    blob_dir: &Path,
    filename: &str,
    blob_hash: BlobHash,
) -> Result<PathBuf, HttpResponse> {
    if !is_safe_single_filename(filename) {
        return Err(HttpResponse::text(
            "403 Forbidden",
            "unsafe pinned filename",
        ));
    }
    let Ok(canon_dir) = fs::canonicalize(blob_dir) else {
        return Err(HttpResponse::text(
            "404 Not Found",
            "blob directory unavailable",
        ));
    };
    let cand_by_name = blob_dir.join(filename);
    let cand_by_hex = blob_dir.join(blob_hash.to_hex());
    let candidate = if cand_by_name.exists() {
        cand_by_name
    } else if cand_by_hex.exists() {
        cand_by_hex
    } else {
        return Err(HttpResponse::text(
            "404 Not Found",
            "pinned file not present on disk",
        ));
    };
    let Ok(canon_file) = fs::canonicalize(&candidate) else {
        return Err(HttpResponse::text(
            "404 Not Found",
            "cannot resolve pinned file",
        ));
    };
    if !canon_file.starts_with(&canon_dir) {
        return Err(HttpResponse::text(
            "403 Forbidden",
            "path traversal outside blob_dir rejected",
        ));
    }
    Ok(canon_file)
}

static PACK_MANIFEST_DISK_READS: AtomicU64 = AtomicU64::new(0);

/// Total physical disk read + BLAKE3 + JSON parse passes executed for `PackManifestV1` files.
pub fn pack_manifest_disk_reads() -> u64 {
    PACK_MANIFEST_DISK_READS.load(AtomicOrdering::Relaxed)
}

const MAX_VERIFIED_MANIFEST_CACHE_ENTRIES: usize = 32;
type ManifestCacheKey = (PathBuf, u64, Option<SystemTime>, BlobHash);

static VERIFIED_MANIFEST_CACHE: std::sync::LazyLock<
    Mutex<BTreeMap<ManifestCacheKey, PackManifestV1>>,
> = std::sync::LazyLock::new(|| Mutex::new(BTreeMap::new()));

/// Read, BLAKE3-verify, and parse a pinned `PackManifestV1` JSON file on disk, caching verified
/// `(canon_path, file_len, mtime, expected_hash)` results and capping reads with `.take()` so
/// concurrent `GET /info` and pack-child `/blob/` requests neither re-hash from SD card inside
/// `HubServerState`'s mutex nor read unbounded bytes if a file grows after `metadata()`.
fn load_verified_manifest_file(
    blob_dir: &Path,
    filename: &str,
    expected_hash: BlobHash,
) -> Option<PackManifestV1> {
    let canon = resolve_safe_blob_file(blob_dir, filename, expected_hash).ok()?;
    let meta = fs::metadata(&canon).ok()?;
    if meta.len() > MAX_PACK_MANIFEST_BYTES {
        return None;
    }
    let cache_key = (
        canon.clone(),
        meta.len(),
        meta.modified().ok(),
        expected_hash,
    );
    if let Ok(guard) = VERIFIED_MANIFEST_CACHE.lock()
        && let Some(cached) = guard.get(&cache_key)
    {
        return Some(cached.clone());
    }

    PACK_MANIFEST_DISK_READS.fetch_add(1, AtomicOrdering::Relaxed);
    let f = File::open(&canon).ok()?;
    let cap = MAX_PACK_MANIFEST_BYTES.saturating_add(1);
    let mut bytes = Vec::with_capacity((meta.len() as usize).min(MAX_PACK_MANIFEST_BYTES as usize));
    f.take(cap).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 > MAX_PACK_MANIFEST_BYTES {
        return None;
    }
    let digest = blake3::hash(&bytes);
    if digest.as_bytes() != expected_hash.as_bytes() {
        return None;
    }
    let parsed = parse_pack_manifest_v1(&bytes).ok()?;
    if let Ok(mut guard) = VERIFIED_MANIFEST_CACHE.lock() {
        if guard.len() >= MAX_VERIFIED_MANIFEST_CACHE_ENTRIES && !guard.contains_key(&cache_key) {
            guard.clear();
        }
        guard.insert(cache_key, parsed.clone());
    }
    Some(parsed)
}

/// Load all live `TrustBadge::Verified` pack manifests (`C6`) from `view` + `blob_dir`.
fn load_live_pack_manifests(
    view: &ProjectedView,
    blob_dir: Option<&Path>,
) -> Vec<(BlobHash, PackManifestV1)> {
    let Some(dir) = blob_dir else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for pin in &view.blob_sorted {
        if pin.trust == TrustBadge::Verified
            && is_pack_manifest_pin(pin.kind, &pin.filename)
            && let Some(manifest) = load_verified_manifest_file(dir, &pin.filename, pin.blob_hash)
        {
            out.push((pin.blob_hash, manifest));
        }
    }
    out
}

/// Authorize `GET /blob/<blake3_hex>` under the short `HubServerState` lock without reading the
/// target blob into memory.
fn authorize_verified_blob(
    state: &HubServerState,
    raw_hex_segment: &str,
) -> Result<BlobServePlan, HttpResponse> {
    // Reject any path traversal or extra path segments immediately (`403 Forbidden`).
    if raw_hex_segment.contains("..")
        || raw_hex_segment.contains('/')
        || raw_hex_segment.contains('\\')
        || raw_hex_segment.contains('%')
    {
        return Err(HttpResponse::text(
            "403 Forbidden",
            "path traversal rejected",
        ));
    }

    let Ok(blob_hash) = BlobHash::from_hex(raw_hex_segment) else {
        return Err(HttpResponse::text(
            "400 Bad Request",
            "invalid 64-hex BLAKE3 digest",
        ));
    };

    let view = state.runtime.project_view();

    // 1. Direct BlobPin check.
    if let Some(pin) = view.blob_view.get(&blob_hash) {
        // C6: Strictly require TrustBadge::Verified (at least one unblocked active pinner).
        if pin.trust != TrustBadge::Verified {
            return Err(HttpResponse::text(
                "403 Forbidden",
                "blob pin is quarantined (no active unblocked pinners)",
            ));
        }
        let Some(ref blob_dir) = state.config.blob_dir else {
            return Err(HttpResponse::html_error(
                "404 Not Found",
                "Info & Files folder is not configured on this Hub.",
            ));
        };
        let canon_file = resolve_safe_blob_file(blob_dir, &pin.filename, blob_hash)?;
        return Ok(BlobServePlan {
            canon_file,
            expected_hash: blob_hash,
            disp_name: sanitize_disp_name(&pin.filename, blob_hash),
        });
    }

    // 2. Child file covered by a live `TrustBadge::Verified` PackManifestV1 (`C6`).
    let Some(ref blob_dir) = state.config.blob_dir else {
        return Err(HttpResponse::text("404 Not Found", "blob not pinned"));
    };

    let mut quarantined_child = false;
    for pin in &view.blob_sorted {
        if !is_pack_manifest_pin(pin.kind, &pin.filename) {
            continue;
        }
        let Some(manifest) = load_verified_manifest_file(blob_dir, &pin.filename, pin.blob_hash)
        else {
            continue;
        };
        if let Some(item) = manifest.items.iter().find(|it| it.blake3 == blob_hash) {
            if pin.trust == TrustBadge::Verified {
                let canon_file = resolve_safe_blob_file(blob_dir, &item.filename, blob_hash)?;
                return Ok(BlobServePlan {
                    canon_file,
                    expected_hash: blob_hash,
                    disp_name: sanitize_disp_name(&item.filename, blob_hash),
                });
            }
            quarantined_child = true;
        }
    }

    if quarantined_child {
        return Err(HttpResponse::text(
            "403 Forbidden",
            "pack manifest is quarantined (no active unblocked pinners)",
        ));
    }

    Err(HttpResponse::text("404 Not Found", "blob not pinned"))
}

/// Maximum simultaneous HTTP/1.1 client connections served before backpressuring accept/spawn.
pub const MAX_CONCURRENT_HTTP_CONNECTIONS: usize = 128;

/// Per-write / per-16 KiB-chunk TCP send timeout so half-dead captive-portal sockets (phones
/// walking out of Wi-Fi range without sending `FIN`/`RST`) cannot leak tasks or open FDs.
const HTTP_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

async fn write_all_bounded<S: AsyncWrite + Unpin>(stream: &mut S, bytes: &[u8]) -> bool {
    matches!(
        tokio::time::timeout(HTTP_WRITE_TIMEOUT, stream.write_all(bytes)).await,
        Ok(Ok(()))
    )
}

async fn shutdown_bounded<S: AsyncWrite + Unpin>(stream: &mut S) {
    let _ = tokio::time::timeout(Duration::from_secs(1), stream.shutdown()).await;
}

/// Stream a verified blob directly from disk to the HTTP client **outside** `HubServerState`'s
/// mutex, using single-flight `(path, len, mtime) -> BlobHash` verification and 16 KiB chunks so
/// large `.apk`/`.pmtiles`/`.uf2` downloads never freeze the hub, saturate SD I/O under cold-cache
/// thundering herds, or hang on half-dead captive-portal sockets.
async fn stream_verified_blob<S: AsyncWrite + Unpin>(
    stream: &mut S,
    plan: BlobServePlan,
    cache: &Arc<Mutex<VerifiedBlobCache>>,
) {
    let Ok(mut file) = File::open(&plan.canon_file) else {
        let resp = HttpResponse::text("404 Not Found", "failed to open pinned file");
        let _ = write_all_bounded(stream, &resp.to_wire_bytes()).await;
        return;
    };
    let Ok(meta) = file.metadata() else {
        let resp = HttpResponse::text("500 Internal Server Error", "file metadata error");
        let _ = write_all_bounded(stream, &resp.to_wire_bytes()).await;
        return;
    };
    let file_len = meta.len();
    let cache_key = (plan.canon_file.clone(), file_len, meta.modified().ok());

    let lookup = {
        let mut guard = match cache.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if let Some(cached_hash) = guard.get(&cache_key) {
            if cached_hash == plan.expected_hash {
                BlobCacheLookup::Hit
            } else {
                BlobCacheLookup::Mismatch
            }
        } else if let Some(rx) = guard.in_flight.get(&cache_key) {
            BlobCacheLookup::Wait(rx.clone())
        } else {
            guard.hash_computations = guard.hash_computations.saturating_add(1);
            let (tx, rx) = tokio::sync::watch::channel(None);
            guard.in_flight.insert(cache_key.clone(), rx);
            BlobCacheLookup::Leader(InFlightBlobGuard {
                cache: Arc::clone(cache),
                key: cache_key.clone(),
                tx: Some(tx),
            })
        }
    };

    match lookup {
        BlobCacheLookup::Hit => {}
        BlobCacheLookup::Mismatch => {
            let resp = HttpResponse::text(
                "403 Forbidden",
                "BLAKE3 digest mismatch against verified pin",
            );
            let _ = write_all_bounded(stream, &resp.to_wire_bytes()).await;
            return;
        }
        BlobCacheLookup::Wait(mut rx) => {
            let outcome = loop {
                if let Some(res) = *rx.borrow_and_update() {
                    break res;
                }
                if rx.changed().await.is_err() {
                    break Err("cancelled");
                }
            };
            match outcome {
                Ok(h) if h == plan.expected_hash => {}
                Ok(_) | Err("mismatch") => {
                    let resp = HttpResponse::text(
                        "403 Forbidden",
                        "BLAKE3 digest mismatch against verified pin",
                    );
                    let _ = write_all_bounded(stream, &resp.to_wire_bytes()).await;
                    return;
                }
                Err(_) => {
                    let resp =
                        HttpResponse::text("500 Internal Server Error", "file verification error");
                    let _ = write_all_bounded(stream, &resp.to_wire_bytes()).await;
                    return;
                }
            }
        }
        BlobCacheLookup::Leader(flight_guard) => {
            let expected = plan.expected_hash;
            let verify_res =
                tokio::task::spawn_blocking(move || -> Result<(File, BlobHash), &'static str> {
                    let mut hasher = blake3::Hasher::new();
                    let mut buf = [0u8; BLOB_STREAM_CHUNK_BYTES];
                    let mut hashed_len = 0u64;
                    loop {
                        match file.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                hasher.update(&buf[..n]);
                                hashed_len = hashed_len.saturating_add(n as u64);
                            }
                            Err(_) => return Err("read_err"),
                        }
                    }
                    let digest = hasher.finalize();
                    if hashed_len != file_len || digest.as_bytes() != expected.as_bytes() {
                        return Err("mismatch");
                    }
                    file.seek(SeekFrom::Start(0)).map_err(|_| "seek_err")?;
                    Ok((file, expected))
                })
                .await;

            match verify_res {
                Ok(Ok((verified_file, verified_hash))) => {
                    file = verified_file;
                    flight_guard.finish(Ok(verified_hash));
                }
                Ok(Err("mismatch")) => {
                    flight_guard.finish(Err("mismatch"));
                    let resp = HttpResponse::text(
                        "403 Forbidden",
                        "BLAKE3 digest mismatch against verified pin",
                    );
                    let _ = write_all_bounded(stream, &resp.to_wire_bytes()).await;
                    return;
                }
                _ => {
                    flight_guard.finish(Err("io_err"));
                    let resp =
                        HttpResponse::text("500 Internal Server Error", "file verification error");
                    let _ = write_all_bounded(stream, &resp.to_wire_bytes()).await;
                    return;
                }
            }
        }
    }

    let head = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: application/octet-stream\r\n\
         Content-Length: {file_len}\r\n\
         Connection: close\r\n\
         Content-Disposition: attachment; filename=\"{}\"\r\n\
         X-Content-Type-Options: nosniff\r\n\
         \r\n",
        plan.disp_name
    );
    if !write_all_bounded(stream, head.as_bytes()).await {
        return;
    }

    let mut remaining = file_len;
    let mut buf = [0u8; BLOB_STREAM_CHUNK_BYTES];
    while remaining > 0 {
        let to_read = (remaining as usize).min(buf.len());
        match file.read(&mut buf[..to_read]) {
            Ok(0) => break,
            Ok(n) => {
                if !write_all_bounded(stream, &buf[..n]).await {
                    return;
                }
                remaining -= n as u64;
            }
            Err(_) => break,
        }
    }
}

/// Render `GET /info`: zero-JS Offline Info Pack & Verified App/Firmware Shelf.
///
/// Combines baked Canada-wide setup/orientation sheets (always available even with an empty
/// `--blob-dir`, with zero self-authored medical advice and zero QR codes in print) plus
/// coordinator-pinned `PackManifestV1` sections (`C6` verified) and standalone verified pins.
pub fn render_info_page_html(
    ctx: &PageCtx<'_>,
    view: &ProjectedView,
    blob_dir: Option<&Path>,
) -> String {
    let mut out = String::with_capacity(4096);
    out.push_str(&page_head_themed("Lantern · Info &amp; Files", ctx.theme));
    out.push_str(&render_header(ctx, &HubCounts::of(view)));
    out.push_str("<main class=w><a class=back href=/>← Overview</a>");

    // 1. Coordinator-pinned Verified Info Packs (`PackManifestV1`).
    let manifests = load_live_pack_manifests(view, blob_dir);
    let mut covered_hashes: BTreeSet<BlobHash> = BTreeSet::new();
    for (manifest_hash, manifest) in &manifests {
        covered_hashes.insert(*manifest_hash);
        let pack_title = html_escape(&manifest.title);
        out.push_str(&format!("<h2>Info &amp; Files · {pack_title}</h2>"));
        let mut by_section: BTreeMap<&str, Vec<&pack::PackItemV1>> = BTreeMap::new();
        for item in &manifest.items {
            covered_hashes.insert(item.blake3);
            by_section
                .entry(item.section.as_str())
                .or_default()
                .push(item);
        }
        for (section, items) in by_section {
            out.push_str(&format!("<div class=cat>{}</div>", html_escape(section)));
            for item in items {
                let hex = item.blake3.to_hex();
                let short_hex = &hex[..12];
                let sz = format_human_size(item.size.min(u32::MAX as u64) as u32);
                let kind_label = item.kind.as_str().to_ascii_uppercase();
                out.push_str(&format!(
                    "<div class=c style=\"--ac:var(--k)\"><div class=l>{kind_label}</div><div class=br><div><a href=\"/blob/{hex}\">{}</a><div class=sub>{} · {sz} · ✓ Verified file<details><summary>Technical details</summary><code>blake3:{short_hex}</code></details></div></div><a class=mc href=\"/blob/{hex}\">Download</a></div></div>",
                    html_escape(&item.title),
                    html_escape(&item.filename),
                ));
            }
        }
    }

    // 2. Standalone Verified Files not already inside a pack manifest.
    let standalone: Vec<_> = view
        .blob_sorted
        .iter()
        .filter(|p| {
            p.trust == TrustBadge::Verified
                && !covered_hashes.contains(&p.blob_hash)
                && !is_pack_manifest_pin(p.kind, &p.filename)
        })
        .collect();
    if !standalone.is_empty() {
        out.push_str("<h2>Info &amp; Files</h2>");
        for pin in standalone {
            let hex = pin.blob_hash.to_hex();
            let short_hex = &hex[..12];
            let fname = html_escape(&pin.filename);
            let sz = format_human_size(pin.size);
            let role = file_role_label(&pin.filename);
            out.push_str(&format!(
                "<div class=c style=\"--ac:var(--k)\"><div class=l>✓ Verified file</div><div class=br><div><a href=\"/blob/{hex}\">{fname}</a><div class=sub>{sz}{role}<details><summary>Technical details</summary><code>blake3:{short_hex}</code></details></div></div><a class=mc href=\"/blob/{hex}\">Download</a></div></div>"
            ));
        }
    }

    // 3. Baked Core Guides (collapsed by default so `.uf2` radio flashing never overwhelms evacuees).
    out.push_str("<h2>Offline Basics (Built-In)</h2>");
    for sheet in BAKED_INFO_SHEETS {
        let body_html = html_escape(sheet.body.trim()).replace('\n', "<br>");
        out.push_str(&format!(
            "<details class=pin><summary class=ph>{}<span>{}</span></summary><p class=info-b>{body_html}</p></details>",
            html_escape(sheet.title),
            html_escape(sheet.section),
        ));
    }
    out.push_str("</main>");
    out
}

/// Who sent this request: a live desk session, or a guest (with their browser id if any).
fn viewer_of(state: &HubServerState, cookies: &HubCookies, now: Instant) -> Viewer {
    if state.desk.is_desk(cookies.desk, now) {
        Viewer::Desk
    } else {
        Viewer::Guest {
            browser: cookies.browser.map(|b| b.fingerprint()),
        }
    }
}

/// Build the per-request page context for `viewer`.
fn page_ctx<'a>(
    state: &'a HubServerState,
    cookies: &HubCookies,
    viewer: Viewer,
    theme: HubTheme,
    csrf_nonce: &'a str,
    remote_peers: &'a [PeerId],
    now: Instant,
) -> PageCtx<'a> {
    let cfg = &state.runtime.state.config;
    let coordinator_name = if viewer == Viewer::Desk {
        state.desk.coordinator_name(cookies.desk, now)
    } else {
        None
    };
    PageCtx {
        channel_name: &state.runtime.channel_name,
        petnames: &state.petnames,
        csrf_nonce,
        status: state.link.view(now),
        rights: CloseRights {
            viewer,
            hub_id: cfg.self_id,
            hub_is_coordinator: cfg.coordinators.contains(&cfg.self_id),
            owners: &state.post_owners,
        },
        desk_enabled: state.desk.enabled(),
        theme,
        telemetry: Some(&state.telemetry),
        outbox_queued: state.eager_rf_queue.len() + state.unsent_rf_wire_queue.len(),
        now_epoch_secs: SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        has_map_tiles: state.config.map_tiles_dir.is_some(),
        coordinator_name,
        remote_peers,
        discovered_hubs: &[],
    }
}

/// Compute the per-session CSRF token rendered into HTML forms for `(cookies, viewer)`.
fn session_csrf_token(state: &HubServerState, cookies: &HubCookies, viewer: Viewer) -> String {
    let secret = &state.config.csrf_secret;
    match viewer {
        Viewer::Desk => {
            if let Some(d) = cookies.desk {
                csrf_token_desk(secret, d.fingerprint())
            } else {
                csrf_token_anon(secret)
            }
        }
        Viewer::Guest { browser: Some(fp) } => csrf_token_guest(secret, fp),
        Viewer::Guest { browser: None } => csrf_token_anon(secret),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CsrfScope {
    /// Desk-only mutations (`/desk/logout`, `/desk/pair`, `/desk/ferry`, `/assign`, `/team`, etc.):
    /// MUST carry a live Desk session AND a Desk-bound CSRF token.
    DeskOnly,
    /// Guest or Desk board writes (`/checkin`, `/post`): Desk requires Desk token; cookied guest
    /// accepts guest token or cookieless bootstrap token; cookieless guest requires bootstrap token.
    GuestOrDesk,
    /// `POST /close`: Desk requires Desk token; Guest requires matching `bf_id`-bound token.
    ClosePost,
    /// `POST /desk/login`: accepts Desk token (if already Desk), Guest token (if `bf_id` present),
    /// or cookieless bootstrap token.
    DeskLogin,
}

/// Verify optional HTTP `Origin` header matches `Host` on all `POST` requests (`H-3`).
fn verify_post_origin(req: &HttpRequest) -> Result<(), HttpResponse> {
    let Some(ref origin_raw) = req.origin else {
        return Ok(());
    };
    let Some(ref host_raw) = req.host else {
        return Err(HttpResponse::html_error(
            "403 Forbidden",
            "Cross-site request rejected (missing Host header).",
        ));
    };
    let origin = origin_raw.trim();
    let after_scheme = origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"))
        .or_else(|| {
            let lower = origin.to_ascii_lowercase();
            if lower.starts_with("http://") {
                Some(&origin[7..])
            } else if lower.starts_with("https://") {
                Some(&origin[8..])
            } else {
                None
            }
        });
    let Some(authority) = after_scheme else {
        return Err(HttpResponse::html_error(
            "403 Forbidden",
            "Cross-site request rejected (invalid Origin).",
        ));
    };
    if authority.contains('/') || !authority.eq_ignore_ascii_case(host_raw.trim()) {
        return Err(HttpResponse::html_error(
            "403 Forbidden",
            "Cross-site request rejected (Origin does not match Host).",
        ));
    }
    Ok(())
}

/// Checks a raw CSRF string against the caller's session scope (`H-3`); `Err` carries `403`.
fn require_csrf_token(
    state: &HubServerState,
    cookies: &HubCookies,
    viewer: Viewer,
    scope: CsrfScope,
    csrf: &str,
) -> Result<(), HttpResponse> {
    let secret = &state.config.csrf_secret;
    let anon = csrf_token_anon(secret);
    let ok = match scope {
        CsrfScope::DeskOnly => match (viewer, cookies.desk) {
            (Viewer::Desk, Some(d)) => ct_eq(csrf, &csrf_token_desk(secret, d.fingerprint())),
            _ => false,
        },
        CsrfScope::GuestOrDesk => match viewer {
            Viewer::Desk => cookies
                .desk
                .is_some_and(|d| ct_eq(csrf, &csrf_token_desk(secret, d.fingerprint()))),
            Viewer::Guest { browser: Some(fp) } => {
                ct_eq(csrf, &csrf_token_guest(secret, fp)) || ct_eq(csrf, &anon)
            }
            Viewer::Guest { browser: None } => ct_eq(csrf, &anon),
        },
        CsrfScope::ClosePost => match viewer {
            Viewer::Desk => cookies
                .desk
                .is_some_and(|d| ct_eq(csrf, &csrf_token_desk(secret, d.fingerprint()))),
            Viewer::Guest { browser: Some(fp) } => ct_eq(csrf, &csrf_token_guest(secret, fp)),
            Viewer::Guest { browser: None } => false,
        },
        CsrfScope::DeskLogin => match viewer {
            Viewer::Desk => {
                cookies
                    .desk
                    .is_some_and(|d| ct_eq(csrf, &csrf_token_desk(secret, d.fingerprint())))
                    || ct_eq(csrf, &anon)
            }
            Viewer::Guest { browser: Some(fp) } => {
                ct_eq(csrf, &csrf_token_guest(secret, fp)) || ct_eq(csrf, &anon)
            }
            Viewer::Guest { browser: None } => ct_eq(csrf, &anon),
        },
    };
    if ok {
        Ok(())
    } else {
        Err(HttpResponse::html_error(
            "403 Forbidden",
            "Invalid or expired form token. Go back, refresh the page, and try again.",
        ))
    }
}

/// `GET /desk` notice (`?e=...` or `?ok=...`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeskNotice {
    None,
    WrongPin,
    LockedOut,
    FerryImported { added: usize, total: usize },
    FerryInvalid,
    PeersPaired { added: usize },
    PairInvalid,
    BulletinUpdated,
    BulletinCleared,
    BulletinInvalid,
    BlobsRescanned { pinned: usize },
    BlobsNoDir,
    PeerBlocked,
    PeerBlockInvalid,
    PqBurned,
    PqBurnInvalid,
    HubScanSent,
    HubLinkWaiting,
    HubLinked,
    HubLinkInvalid,
}

/// Parse the `/desk` query string. Unknown notices are rejected, not ignored.
pub fn parse_desk_notice(raw_query: &str) -> Result<DeskNotice, HubQueryError> {
    let params = parse_form_urlencoded(raw_query);
    if let Some(ok) = params.get("ok").map(|s| s.trim())
        && !ok.is_empty()
    {
        return match ok {
            "ferry" => {
                let added = params
                    .get("n")
                    .and_then(|s| s.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                let total = params
                    .get("t")
                    .and_then(|s| s.trim().parse::<usize>().ok())
                    .unwrap_or(added);
                Ok(DeskNotice::FerryImported { added, total })
            }
            "pair" => {
                let added = params
                    .get("n")
                    .and_then(|s| s.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                Ok(DeskNotice::PeersPaired { added })
            }
            "bulletin" => Ok(DeskNotice::BulletinUpdated),
            "bulletin_cleared" => Ok(DeskNotice::BulletinCleared),
            "blobs" => {
                let pinned = params
                    .get("n")
                    .and_then(|s| s.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                Ok(DeskNotice::BlobsRescanned { pinned })
            }
            "blocked" => Ok(DeskNotice::PeerBlocked),
            "pq_burn" => Ok(DeskNotice::PqBurned),
            "scan" => Ok(DeskNotice::HubScanSent),
            "link_wait" => Ok(DeskNotice::HubLinkWaiting),
            "linked" => Ok(DeskNotice::HubLinked),
            other => Err(HubQueryError::UnknownStatus(other.to_string())),
        };
    }
    match params.get("e").map(|s| s.trim()) {
        None | Some("") => Ok(DeskNotice::None),
        Some("pin") => Ok(DeskNotice::WrongPin),
        Some("locked") => Ok(DeskNotice::LockedOut),
        Some("ferry") => Ok(DeskNotice::FerryInvalid),
        Some("pair") => Ok(DeskNotice::PairInvalid),
        Some("bulletin") => Ok(DeskNotice::BulletinInvalid),
        Some("blobs") => Ok(DeskNotice::BlobsNoDir),
        Some("block") => Ok(DeskNotice::PeerBlockInvalid),
        Some("pq_burn") => Ok(DeskNotice::PqBurnInvalid),
        Some("link") => Ok(DeskNotice::HubLinkInvalid),
        Some(other) => Err(HubQueryError::UnknownStatus(other.to_string())),
    }
}

/// Render `GET /desk`: PIN form, or the signed-in desk panel (Official Notice, Team Hubs, Field Teams, Info & Files rescan, USB sync).
pub fn render_desk_page_html(
    ctx: &PageCtx<'_>,
    view: &ProjectedView,
    notice: DeskNotice,
) -> String {
    let csrf_esc = html_escape(ctx.csrf_nonce);
    let hub_id_hex = ctx.rights.hub_id.to_hex();
    let mut out = String::with_capacity(4096);
    out.push_str(&page_head_themed("Lantern · Hub desk", ctx.theme));
    out.push_str(&render_header(ctx, &HubCounts::of(view)));
    out.push_str("<main class=w><a class=back href=/>← Overview</a><h2>Hub desk</h2>");
    if !ctx.desk_enabled {
        out.push_str("<p class=empty>Desk mode isn't set up on this Hub. Start Lantern with <code>--init</code> to create a desk PIN.</p></main>");
        return out;
    }
    if ctx.is_desk() {
        let scope = if ctx.rights.hub_is_coordinator {
            "any post on the Board"
        } else {
            "any post made at this Hub (posts from the mesh can only be closed by their author, because this Hub isn't a coordinator)"
        };
        let signed_in_as = ctx
            .coordinator_name
            .map(|n| format!(" Signed in as <b>{}</b>.", html_escape(n)))
            .unwrap_or_default();
        let status_banner = match notice {
            DeskNotice::FerryImported { added, total } => format!(
                "<p class=rs><b>Sync File merged:</b> {added} new update(s) imported ({total} verified in file) and queued for local radio/Wi-Fi relay.</p>"
            ),
            DeskNotice::FerryInvalid => {
                "<p class=bad>That Sync File couldn't be opened. Make sure both Hubs are linked to the same hall network and select a <code>.lantern-sync</code> (or <code>.bfferry</code>) file.</p>".to_string()
            }
            DeskNotice::PeersPaired { added } => format!(
                "<p class=rs><b>Team updated:</b> {added} new Hub(s) added to this channel's trusted roster.</p>"
            ),
            DeskNotice::PairInvalid => {
                "<p class=bad>That Hub ID or team invite couldn't be verified for this channel.</p>".to_string()
            }
            DeskNotice::BulletinUpdated => {
                "<p class=rs><b>Official Notice pinned</b> and queued for radio/Wi-Fi sync.</p>".to_string()
            }
            DeskNotice::BulletinCleared => {
                "<p class=rs><b>Official Notice cleared</b> across synced halls.</p>".to_string()
            }
            DeskNotice::BulletinInvalid => {
                "<p class=bad>Official Notice could not be published (keep it under 112 bytes).</p>".to_string()
            }
            DeskNotice::BlobsRescanned { pinned } => format!(
                "<p class=rs><b>Info &amp; Files rescanned:</b> {pinned} new verified file(s) pinned.</p>"
            ),
            DeskNotice::BlobsNoDir => {
                "<p class=bad>No files folder is configured on this Hub (start Lantern with <code>--blob-dir</code>).</p>".to_string()
            }
            DeskNotice::PeerBlocked => {
                "<p class=rs><b>Hub revoked:</b> future updates from that key will be dropped and its rows marked unverified.</p>".to_string()
            }
            DeskNotice::PeerBlockInvalid => {
                "<p class=bad>Could not revoke that Hub ID.</p>".to_string()
            }
            DeskNotice::PqBurned => {
                "<p class=rs><b>Emergency PQ Revoke broadcast:</b> stolen Hub permanently quarantined across LoRa, Wi-Fi, and Sync Files.</p>".to_string()
            }
            DeskNotice::PqBurnInvalid => {
                "<p class=bad>Invalid PQ Burn Token (expected <code>&lt;hub_64hex&gt;:&lt;preimage_64hex&gt;</code> matching offline <code>BURN-CODES.txt</code>).</p>".to_string()
            }
            DeskNotice::HubScanSent => {
                "<p class=rs><b>Nearby Hub scan sent</b> over radio and local Wi-Fi. Refresh in a few seconds to see responding halls.</p>".to_string()
            }
            DeskNotice::HubLinkWaiting => {
                "<p class=rs><b>Link approved on this Hub.</b> Ask the coordinator at the other hall to tap <b>Link &amp; Sync</b> on their Hub desk (confirming the two match words).</p>".to_string()
            }
            DeskNotice::HubLinked => {
                "<p class=rs><b>Hall linked &amp; syncing:</b> boards and check-ins are merging now.</p>".to_string()
            }
            DeskNotice::HubLinkInvalid => {
                "<p class=bad>Could not link that nearby Hub. Tap <b>Scan Nearby Hubs</b> and try again.</p>".to_string()
            }
            _ => String::new(),
        };
        out.push_str(&format!(
            "<div class=desk><p><b>Desk mode is on in this browser.</b>{signed_in_as} You can close {scope}. It turns off by itself after {} hours, or when you sign out.</p>{status_banner}<form method=post action=/desk/logout><input type=hidden name=csrf value=\"{csrf_esc}\"><button>Sign out of desk mode</button></form></div>",
            DESK_SESSION_TTL.as_secs() / 3600
        ));
        let cur_bulletin = view
            .bulletin
            .as_ref()
            .map(|b| html_escape(&b.body))
            .unwrap_or_default();
        out.push_str(&format!(
            "<h2>Official Notice</h2><div class=desk><form method=post action=/desk/bulletin><input type=hidden name=csrf value=\"{csrf_esc}\"><input name=body value=\"{cur_bulletin}\" placeholder=\"Pin an official notice for all synced halls (max 112 bytes)\" maxlength={MAX_BULLETIN_LEN} aria-label=\"Official Notice\"><button name=action value=pin>Pin Notice</button> <button name=action value=clear formnovalidate>Clear Notice</button></form></div>"
        ));
        let mut nearby_html = String::new();
        if ctx.discovered_hubs.is_empty() {
            nearby_html.push_str("<p class=empty>No unlinked nearby Hubs heard yet.</p>");
        } else {
            nearby_html.push_str("<ul>");
            for dh in ctx.discovered_hubs {
                let (w1, w2) = hub_sas_words(ctx.rights.hub_id, dh.hub_pk);
                let name_esc = html_escape(&dh.petname);
                let pk_hex = dh.hub_pk.to_hex();
                let btn = if dh.approved_by_local_desk {
                    "<span class=meta>Waiting for other hall to tap Link &amp; Sync</span>"
                        .to_string()
                } else {
                    format!(
                        "<form style=\"display:inline\" method=post action=/desk/link-hub><input type=hidden name=csrf value=\"{csrf_esc}\"><input type=hidden name=peer value=\"{pk_hex}\"><button>Link &amp; Sync</button></form>"
                    )
                };
                nearby_html.push_str(&format!(
                    "<li>Nearby Hub heard over radio: “<b>{name_esc}</b>” · Match words: <b>{w1} {w2}</b> · {btn}</li>"
                ));
            }
            nearby_html.push_str("</ul>");
        }
        out.push_str(&format!(
            "<h2>Nearby Hubs</h2><div class=desk>{nearby_html}<form method=post action=/desk/scan-hubs><input type=hidden name=csrf value=\"{csrf_esc}\"><button>Scan Nearby Hubs</button></form></div>"
        ));
        let mut peer_list = String::new();
        if !ctx.remote_peers.is_empty() {
            peer_list.push_str("<ul>");
            for peer in ctx.remote_peers {
                let p_hex = peer.to_hex();
                let p_label = html_escape(&short_peer(peer, ctx.petnames));
                peer_list.push_str(&format!(
                    "<li>{p_label} <code>{}</code> <form style=\"display:inline\" method=post action=/desk/block-peer><input type=hidden name=csrf value=\"{csrf_esc}\"><input type=hidden name=peer value=\"{p_hex}\"><button class=cb>Revoke Hub</button></form></li>",
                    &p_hex[..12]
                ));
            }
            peer_list.push_str("</ul>");
        }
        out.push_str(&format!(
            "<h2>Team Hubs</h2><div class=desk><p>This Hub's ID: <code>{hub_id_hex}</code></p><p><a class=mc href=/desk/invite.txt>View / Copy Team Invite</a></p>{peer_list}<form method=post action=/desk/pair><input type=hidden name=csrf value=\"{csrf_esc}\"><input name=peer placeholder=\"Paste lantern1:... team invite\" autocomplete=off maxlength=5000 required aria-label=\"Team invite\"><button>Add to Team</button></form></div>"
        ));
        out.push_str(&format!(
            "<h2>Emergency PQ Revoke</h2><div class=desk><p>If a field Hub is stolen, paste its offline <code>BURN-CODES.txt</code> token (<code>&lt;hub_id&gt;:&lt;preimage&gt;</code>) to permanently quarantine it across radio and Wi-Fi.</p><form method=post action=/desk/pq-burn><input type=hidden name=csrf value=\"{csrf_esc}\"><input name=token placeholder=\"64-hex Hub ID : 64-hex PQ burn preimage\" autocomplete=off maxlength=160 required aria-label=\"PQ Burn Token\"><button class=cb>Emergency PQ Revoke</button></form></div>"
        ));
        out.push_str(&format!(
            "<h2>Info &amp; Files</h2><div class=desk><p>Scan the Hub's offline files folder and pin verified BLAKE3 hashes for neighbours to download.</p><form method=post action=/desk/rescan-blobs><input type=hidden name=csrf value=\"{csrf_esc}\"><button>Rescan Info &amp; Files</button></form></div>"
        ));
        out.push_str(&format!(
            "<h2>Field Team Check-In</h2><div class=desk><form method=post action=/team><input type=hidden name=csrf value=\"{csrf_esc}\"><input name=callsign placeholder=\"Team (e.g. SAR Team 2)\" maxlength=16 required><input name=sector placeholder=\"Sector / Area\" maxlength=24><input name=headcount type=number min=1 max=99 value=4 aria-label=People style=\"width:68px\"><select name=status><option value=safe>Safe</option><option value=help>Need Help</option><option value=away>Evac</option></select><input name=interval type=number min=0 max=240 value=30 aria-label=\"Check-in minutes\" style=\"width:72px\"><button>Log Team</button></form></div>"
        ));
        out.push_str(&format!(
            "<h2>USB / Phone Sync File</h2><div class=desk><p>Carry updates between halls out of radio range on a USB drive or phone (encrypted <code>.lantern-sync</code> file).</p><p><a class=mc href=/desk/ferry.lantern-sync>Download Sync File (.lantern-sync)</a></p><form method=post action=/desk/ferry enctype=multipart/form-data><input type=hidden name=csrf value=\"{csrf_esc}\"><input type=file name=bundle accept=.lantern-sync,.bfferry,application/octet-stream required aria-label=\"Sync File\"><button>Upload Sync File</button></form></div></main>"
        ));
        return out;
    }
    let msg = match notice {
        DeskNotice::WrongPin => {
            "<p class=bad>That PIN didn't work. Check the PIN file on the Hub and try again.</p>"
        }
        DeskNotice::LockedOut => {
            "<p class=bad>Too many wrong PINs from this device. Wait 10 minutes, then try again.</p>"
        }
        _ => "",
    };
    out.push_str(&format!(
        "<div class=desk><p>For shelter staff. The desk PIN is in the <code>.desk</code> file next to the Hub's vault.</p>{msg}<form method=post action=/desk/login><input type=hidden name=csrf value=\"{csrf_esc}\"><input name=name placeholder=\"Your name (optional)\" maxlength=24 aria-label=\"Coordinator name\"><input name=pin placeholder=\"Desk PIN\" autocomplete=off autocapitalize=characters maxlength=16 required aria-label=\"Desk PIN\"><button>Sign in</button></form></div></main>"
    ));
    out
}

/// Select a bounded local team slot in `0..max_teams_per_hub`: reuses a slot with the same
/// case-insensitive callsign first, then an empty slot, then the oldest non-`Help` slot.
fn select_local_team_slot(state: &HubServerState, hub: PeerId, callsign: &str) -> u8 {
    let cap = state.runtime.state.config.max_teams_per_hub.max(1);
    let teams = &state.runtime.state.committed.teams;
    for slot in 0..cap {
        if let Some(rec) = teams.get(&TeamKey { hub, slot })
            && rec.callsign.eq_ignore_ascii_case(callsign)
        {
            return slot;
        }
    }
    for slot in 0..cap {
        if !teams.contains_key(&TeamKey { hub, slot }) {
            return slot;
        }
    }
    let mut best_slot = 0u8;
    let mut best_is_help = true;
    let mut best_ver = (u32::MAX, u64::MAX);
    for slot in 0..cap {
        let rec = &teams[&TeamKey { hub, slot }];
        let is_help = rec.status == WelfareStatus::Help;
        let ver = (rec.inc, rec.seq);
        let better = (!is_help && best_is_help) || (is_help == best_is_help && ver < best_ver);
        if better {
            best_slot = slot;
            best_is_help = is_help;
            best_ver = ver;
        }
    }
    best_slot
}

/// Checks the form's session-bound CSRF nonce; `Err` carries the ready 403.
fn require_csrf(
    state: &HubServerState,
    cookies: &HubCookies,
    viewer: Viewer,
    scope: CsrfScope,
    form: &BTreeMap<String, String>,
) -> Result<(), HttpResponse> {
    let csrf = form.get("csrf").map(String::as_str).unwrap_or("");
    require_csrf_token(state, cookies, viewer, scope, csrf)
}

/// The browser's identity, minting one (and its `Set-Cookie`) if it has none yet.
fn browser_identity(cookies: &HubCookies) -> (CookieSecret, Option<String>) {
    match cookies.browser {
        Some(b) => (b, None),
        None => {
            let b = CookieSecret::generate(&mut rand::rngs::OsRng);
            let cookie = set_cookie(
                BROWSER_COOKIE,
                &b,
                BROWSER_COOKIE_MAX_AGE_SECS,
                SameSite::Lax,
            );
            (b, Some(cookie))
        }
    }
}

/// `303 → location`, setting the browser cookie when one was just minted.
fn redirect_with(location: &str, new_cookie: Option<String>) -> HttpResponse {
    match new_cookie {
        Some(c) => HttpResponse::redirect(location).with_header("Set-Cookie", c),
        None => HttpResponse::redirect(location),
    }
}

/// Parse a compact post target key `"<author_prefix_hex>:<slot>:<slot_inc>:<slot_seq>"`.
fn parse_post_target_key(
    state: &HubServerState,
    k: &str,
) -> Result<(PeerId, u8, u32, u32), HttpResponse> {
    let bad = |m: &str| HttpResponse::text("400 Bad Request", m);
    let parts: Vec<&str> = k.split(':').collect();
    if parts.len() != 4 {
        return Err(bad("invalid close key"));
    }
    let pfx = hex::decode(parts[0]).map_err(|_| bad("invalid author prefix"))?;
    let slot = parts[1].parse::<u8>().map_err(|_| bad("invalid slot"))?;
    let slot_inc = parts[2]
        .parse::<u32>()
        .map_err(|_| bad("invalid slot_inc"))?;
    let slot_seq = parts[3]
        .parse::<u32>()
        .map_err(|_| bad("invalid slot_seq"))?;
    let author = state
        .runtime
        .state
        .config
        .members
        .iter()
        .find(|p| p.0.starts_with(&pfx))
        .copied()
        .ok_or_else(|| HttpResponse::text("404 Not Found", "author not found"))?;
    Ok((author, slot, slot_inc, slot_seq))
}

/// Parse the Close form's target `(author, slot, slot_inc, slot_seq)`.
fn parse_close_target(
    state: &HubServerState,
    form: &BTreeMap<String, String>,
) -> Result<(PeerId, u8, u32, u32), HttpResponse> {
    let bad = |m: &str| HttpResponse::text("400 Bad Request", m);
    if let Some(k) = form.get("k") {
        parse_post_target_key(state, k)
    } else {
        let author_bytes = hex::decode(form.get("a").map(String::as_str).unwrap_or(""))
            .map_err(|_| bad("invalid author"))?;
        let author: [u8; 32] = author_bytes
            .try_into()
            .map_err(|_| bad("invalid author length"))?;
        let num = |k: &str| form.get(k).map(String::as_str).unwrap_or("");
        let slot = num("s").parse::<u8>().map_err(|_| bad("invalid slot"))?;
        let slot_inc = num("i")
            .parse::<u32>()
            .map_err(|_| bad("invalid slot_inc"))?;
        let slot_seq = num("q")
            .parse::<u32>()
            .map_err(|_| bad("invalid slot_seq"))?;
        Ok((PeerId(author), slot, slot_inc, slot_seq))
    }
}

fn check_utf8_len(field_label: &str, value: &str, max_bytes: usize) -> Result<(), String> {
    if value.len() <= max_bytes {
        return Ok(());
    }
    let truncated = truncate_utf8(value, max_bytes);
    let excess_chars = value
        .chars()
        .count()
        .saturating_sub(truncated.chars().count())
        .max(1);
    Err(format!(
        "Please shorten {field_label} by {excess_chars} character{} (currently {} bytes, max {max_bytes} bytes for radio).",
        if excess_chars == 1 { "" } else { "s" },
        value.len(),
    ))
}

fn render_index_notice_banner(query: &str) -> &'static str {
    let params = parse_form_urlencoded(query);
    match params.get("notice").map(|s| s.trim()) {
        Some("checked_in") => "<div class=rs role=status>✓ Check-in saved</div>",
        Some("posted") => "<div class=rs role=status>✓ Post added to Needs &amp; Offers</div>",
        Some("closed") => "<div class=rs role=status>✓ Post marked closed</div>",
        Some("assigned") => "<div class=rs role=status>✓ Assignment saved</div>",
        Some("team_logged") => "<div class=rs role=status>✓ Field team check-in saved</div>",
        Some("resolved") => "<div class=rs role=status>✓ Roll Call updated</div>",
        _ => "",
    }
}

fn handle_request(state: &mut HubServerState, peer_ip: IpAddr, req: HttpRequest) -> HttpResponse {
    if !state.check_rate_limit(peer_ip) {
        return HttpResponse::html_error(
            "429 Too Many Requests",
            "Too many requests right now. Wait a few seconds and try again.",
        );
    }
    if req.method == "POST"
        && let Err(resp) = verify_post_origin(&req)
    {
        return resp;
    }
    let now = Instant::now();
    let viewer = viewer_of(state, &req.cookies, now);
    let theme = req.cookies.theme;
    let req_csrf = session_csrf_token(state, &req.cookies, viewer);
    let remote_peers: Vec<PeerId> = {
        let cfg = &state.runtime.state.config;
        let blk = &state.runtime.state.blocked_latch;
        cfg.members
            .iter()
            .copied()
            .filter(|p| *p != cfg.self_id && !blk.contains(p))
            .collect()
    };

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/") => {
            let view = state.project_deduped_view();
            let mut html = render_hub_index_html(
                &page_ctx(
                    state,
                    &req.cookies,
                    viewer,
                    theme,
                    &req_csrf,
                    &remote_peers,
                    now,
                ),
                &view,
            );
            let mut top_banners = String::new();
            let banner = render_index_notice_banner(&req.query);
            if !banner.is_empty() {
                top_banners.push_str(banner);
            }
            if let Some(fp) = req.cookies.browser.map(|b| b.fingerprint()) {
                let my_matched = render_owner_matched_banner(
                    &view,
                    state.runtime.state.config.self_id,
                    &state.post_owners,
                    &state.match_directions,
                    &fp,
                );
                top_banners.push_str(&my_matched);
            }
            if !top_banners.is_empty()
                && let Some(pos) = html.find("<main class=w>")
            {
                let insert_at = pos + "<main class=w>".len();
                html.insert_str(insert_at, &top_banners);
            }
            HttpResponse::html(html)
        }
        ("GET", "/theme") => {
            let mut next_theme = HubTheme::Dark;
            for pair in req.query.split('&') {
                if let Some(("m", v)) = pair.split_once('=')
                    && let Some(parsed) = HubTheme::parse(v)
                {
                    next_theme = parsed;
                }
            }
            HttpResponse {
                status: "303 See Other",
                content_type: "text/plain; charset=utf-8",
                extra_headers: vec![
                    ("Location".into(), "/".into()),
                    ("Set-Cookie".into(), set_theme_cookie(next_theme)),
                    ("Cache-Control".into(), "no-store".into()),
                ],
                body: Vec::new(),
            }
        }
        ("GET", "/summary") => {
            let view = state.project_deduped_view();
            HttpResponse::html(render_shift_summary_html(
                &page_ctx(
                    state,
                    &req.cookies,
                    viewer,
                    theme,
                    &req_csrf,
                    &remote_peers,
                    now,
                ),
                &view,
            ))
        }
        ("GET", "/guide") => {
            let view = state.project_deduped_view();
            HttpResponse::html(render_guide_page_html(
                &page_ctx(
                    state,
                    &req.cookies,
                    viewer,
                    theme,
                    &req_csrf,
                    &remote_peers,
                    now,
                ),
                &view,
            ))
        }
        ("GET", "/map") => {
            let view = state.project_deduped_view();
            let tile_vp = state
                .config
                .map_tiles_dir
                .as_deref()
                .and_then(|dir| resolve_tile_viewport(dir, &req.query));
            HttpResponse::html(render_map_page_html(
                &page_ctx(
                    state,
                    &req.cookies,
                    viewer,
                    theme,
                    &req_csrf,
                    &remote_peers,
                    now,
                ),
                &view,
                tile_vp,
            ))
        }
        ("GET", path) if path.starts_with("/tile/") => {
            let Some((z, x, y)) = parse_tile_path(path) else {
                return HttpResponse::text("400 Bad Request", "invalid tile coordinates");
            };
            let Some(ref dir) = state.config.map_tiles_dir else {
                return HttpResponse::text("404 Not Found", "offline map tiles not configured");
            };
            let tile_path = dir
                .join(z.to_string())
                .join(x.to_string())
                .join(format!("{y}.png"));
            match fs::metadata(&tile_path) {
                Ok(m) if m.is_file() && m.len() <= 512 * 1024 => match fs::read(&tile_path) {
                    Ok(bytes) => {
                        let ct = if bytes.starts_with(&[0xFF, 0xD8]) {
                            "image/jpeg"
                        } else {
                            "image/png"
                        };
                        HttpResponse {
                            status: "200 OK",
                            content_type: ct,
                            extra_headers: vec![
                                ("Cache-Control".into(), "public, max-age=86400".into()),
                                ("X-Content-Type-Options".into(), "nosniff".into()),
                            ],
                            body: bytes,
                        }
                    }
                    Err(_) => HttpResponse::text("404 Not Found", "tile unreadable"),
                },
                _ => HttpResponse::text("404 Not Found", "tile not found"),
            }
        }
        ("GET", "/map.svg") => HttpResponse::text("404 Not Found", "not found"),
        ("GET", "/roll") => {
            let filter = match parse_roll_filter(&req.query) {
                Ok(f) => f,
                Err(e) => return HttpResponse::html_error("400 Bad Request", &e.to_string()),
            };
            let view = state.project_deduped_view();
            HttpResponse::html(render_roll_page_html(
                &page_ctx(
                    state,
                    &req.cookies,
                    viewer,
                    theme,
                    &req_csrf,
                    &remote_peers,
                    now,
                ),
                &view,
                &filter,
            ))
        }
        ("GET", "/board") => {
            let filter = match parse_board_filter(&req.query) {
                Ok(f) => f,
                Err(e) => return HttpResponse::html_error("400 Bad Request", &e.to_string()),
            };
            let view = state.project_deduped_view();
            HttpResponse::html(render_full_board_html(
                &page_ctx(
                    state,
                    &req.cookies,
                    viewer,
                    theme,
                    &req_csrf,
                    &remote_peers,
                    now,
                ),
                &view,
                filter,
            ))
        }
        ("GET", "/matches") => {
            let view = state.project_deduped_view();
            HttpResponse::html(render_matches_page_with_directions(
                &page_ctx(
                    state,
                    &req.cookies,
                    viewer,
                    theme,
                    &req_csrf,
                    &remote_peers,
                    now,
                ),
                &view,
                &state.match_directions,
                &req.query,
            ))
        }
        ("GET", "/info") => {
            let view = state.project_deduped_view();
            HttpResponse::html(render_info_page_html(
                &page_ctx(
                    state,
                    &req.cookies,
                    viewer,
                    theme,
                    &req_csrf,
                    &remote_peers,
                    now,
                ),
                &view,
                state.config.blob_dir.as_deref(),
            ))
        }
        ("GET", "/rose") => {
            let view = state.project_deduped_view();
            HttpResponse::html(render_rose_page_html(
                &page_ctx(
                    state,
                    &req.cookies,
                    viewer,
                    theme,
                    &req_csrf,
                    &remote_peers,
                    now,
                ),
                &view,
            ))
        }
        ("GET", "/desk") => {
            let notice = match parse_desk_notice(&req.query) {
                Ok(n) => n,
                Err(e) => return HttpResponse::html_error("400 Bad Request", &e.to_string()),
            };
            let view = state.project_deduped_view();
            let discovered: Vec<DiscoveredHub> = state.discovered_hubs.values().cloned().collect();
            let mut ctx = page_ctx(
                state,
                &req.cookies,
                viewer,
                theme,
                &req_csrf,
                &remote_peers,
                now,
            );
            ctx.discovered_hubs = &discovered;
            HttpResponse::html(render_desk_page_html(&ctx, &view, notice))
        }
        ("GET", "/s.css") => {
            // The page links a content-hashed URL, so that exact version never changes.
            let versioned = stylesheet_href().strip_prefix("/s.css?") == Some(req.query.as_str());
            let cache = if versioned {
                "public, max-age=31536000, immutable"
            } else {
                "no-cache"
            };
            HttpResponse {
                status: "200 OK",
                content_type: "text/css; charset=utf-8",
                extra_headers: vec![
                    ("Cache-Control".into(), cache.into()),
                    ("X-Content-Type-Options".into(), "nosniff".into()),
                ],
                body: HUB_STYLESHEET_CSS.as_bytes().to_vec(),
            }
        }
        ("GET", "/logo.jpg") => HttpResponse {
            status: "200 OK",
            content_type: "image/jpeg",
            extra_headers: vec![
                ("Cache-Control".into(), "public, max-age=86400".into()),
                ("X-Content-Type-Options".into(), "nosniff".into()),
            ],
            body: HUB_LOGO_JPG.to_vec(),
        },
        ("GET", "/radar.svg") => {
            let mut svg_theme = theme;
            for pair in req.query.split('&') {
                if let Some(("t", v)) = pair.split_once('=')
                    && let Some(parsed) = HubTheme::parse(v)
                {
                    svg_theme = parsed;
                }
            }
            let view = state.project_deduped_view();
            let svg = render_needs_offers_radar_svg_themed(&view, svg_theme);
            HttpResponse {
                status: "200 OK",
                content_type: "image/svg+xml; charset=utf-8",
                extra_headers: vec![
                    ("Cache-Control".into(), "no-store".into()),
                    ("X-Content-Type-Options".into(), "nosniff".into()),
                    ("Content-Security-Policy".into(), CSP_VALUE.into()),
                ],
                body: svg.into_bytes(),
            }
        }
        ("GET", path) if path.starts_with("/blob/") => {
            HttpResponse::text("500 Internal Server Error", "blob route must stream")
        }
        ("POST", "/checkin") => {
            let form = parse_form_urlencoded(&req.body);
            if let Err(resp) =
                require_csrf(state, &req.cookies, viewer, CsrfScope::GuestOrDesk, &form)
            {
                return resp;
            }
            let raw_handle = form.get("handle").map(|s| s.trim()).unwrap_or("");
            if raw_handle.is_empty() {
                return HttpResponse::html_error(
                    "400 Bad Request",
                    "Please enter a Name or Household to check in.",
                );
            }
            let raw_note = form.get("note").map(|s| s.trim()).unwrap_or("");
            if let Err(msg) = check_utf8_len("Name / Household", raw_handle, MAX_GUEST_HANDLE_LEN) {
                return HttpResponse::html_form_error(
                    &msg,
                    &[
                        ("Name / Household", raw_handle),
                        ("Location / Note", raw_note),
                    ],
                );
            }
            if let Err(msg) = check_utf8_len("Location / Note", raw_note, MAX_GUEST_NOTE_LEN) {
                return HttpResponse::html_form_error(
                    &msg,
                    &[
                        ("Name / Household", raw_handle),
                        ("Location / Note", raw_note),
                    ],
                );
            }
            let handle = raw_handle.to_string();
            let status_raw = form.get("status").map(String::as_str).unwrap_or("safe");
            let Ok(status) = parse_welfare_status(status_raw) else {
                return HttpResponse::html_error(
                    "400 Bad Request",
                    "Please choose Safe, Need Help, or Evac / Left Area.",
                );
            };
            let note = raw_note.to_string();
            let norm_name = handle_key(&handle);
            let tap_key = if req.cookies.browser.is_none() {
                let key_name = norm_name.as_deref().unwrap_or(handle.as_str());
                let digest = cookieless_submit_digest(
                    b"checkin",
                    &[key_name.as_bytes(), &[status.to_byte()], note.as_bytes()],
                );
                state
                    .recent_cookieless_submits
                    .retain(|_, r| now.saturating_duration_since(r.at) < COOKIELESS_DOUBLE_TAP_TTL);
                if let Some(&rec) = state.recent_cookieless_submits.get(&(peer_ip, digest))
                    && let CoalescedTarget::CheckIn { slot, inc, seq } = rec.target
                    && guest_row_version(state, slot) == Some((inc, seq))
                {
                    let cookie = set_cookie(
                        BROWSER_COOKIE,
                        &rec.browser_secret,
                        BROWSER_COOKIE_MAX_AGE_SECS,
                        SameSite::Lax,
                    );
                    return redirect_with("/", Some(cookie));
                }
                Some((peer_ip, digest))
            } else {
                None
            };
            // Same browser + same name updates that person's row instead of adding another.
            let (browser, new_cookie) = browser_identity(&req.cookies);
            let origin = norm_name.map(|name| GuestOrigin::Browser {
                browser: browser.fingerprint(),
                name,
            });
            let (tx, slot) =
                match build_guest_checkin_tx(state, origin.as_ref(), status, handle, note) {
                    Ok(t) => t,
                    Err(e) => {
                        return HttpResponse::text(
                            "400 Bad Request",
                            &format!("invalid check-in: {e}"),
                        );
                    }
                };
            stage_guest_origin_for_commit(state, slot, tx.inc, tx.seq, origin.as_ref());
            if let Err(e) = commit_hub_local_tx(state, tx) {
                rollback_staged_guest_origin(state);
                return HttpResponse::text(
                    "500 Internal Server Error",
                    &format!("checkin failed: {e}"),
                );
            }
            remember_guest_origin(state, slot, origin);
            if let Some(k) = tap_key
                && let Some((inc, seq)) = guest_row_version(state, slot)
            {
                if state.recent_cookieless_submits.len() >= MAX_COOKIELESS_SUBMIT_CACHE
                    && !state.recent_cookieless_submits.contains_key(&k)
                    && let Some((&oldest_k, _)) = state
                        .recent_cookieless_submits
                        .iter()
                        .min_by_key(|(_, r)| r.at)
                {
                    state.recent_cookieless_submits.remove(&oldest_k);
                }
                state.recent_cookieless_submits.insert(
                    k,
                    CookielessSubmitRecord {
                        at: now,
                        browser_secret: browser,
                        target: CoalescedTarget::CheckIn { slot, inc, seq },
                    },
                );
            }
            redirect_with("/?notice=checked_in", new_cookie)
        }
        ("POST", "/post") => {
            let form = parse_form_urlencoded(&req.body);
            if let Err(resp) =
                require_csrf(state, &req.cookies, viewer, CsrfScope::GuestOrDesk, &form)
            {
                return resp;
            }
            let kind = match form
                .get("kind")
                .map(|s| s.trim().to_ascii_lowercase())
                .as_deref()
            {
                Some("need") => PostKind::Need,
                Some("offer") => PostKind::Offer,
                _ => {
                    return HttpResponse::html_error(
                        "400 Bad Request",
                        "Please choose whether you are posting a Need or an Offer.",
                    );
                }
            };
            let q_code = match parse_qcode(form.get("code").map(String::as_str)) {
                Ok(q) => q,
                Err(_) => {
                    return HttpResponse::html_error(
                        "400 Bad Request",
                        "Please choose a valid category for your post.",
                    );
                }
            };
            let raw_text = form.get("text").map(|s| s.trim()).unwrap_or("");
            let raw_place = form.get("place").map(|s| s.trim()).unwrap_or("");
            let raw_contact = form.get("contact").map(|s| s.trim()).unwrap_or("");
            if raw_text.is_empty() {
                return HttpResponse::html_error(
                    "400 Bad Request",
                    "Please enter a short description in Details.",
                );
            }
            for (lbl, val, max_b) in [
                ("Details", raw_text, MAX_POST_BODY_LEN),
                ("Place", raw_place, MAX_POST_PLACE_LEN),
                ("Contact", raw_contact, MAX_POST_CONTACT_LEN),
            ] {
                if let Err(msg) = check_utf8_len(lbl, val, max_b) {
                    return HttpResponse::html_form_error(
                        &msg,
                        &[
                            ("Details", raw_text),
                            ("Place", raw_place),
                            ("Contact", raw_contact),
                        ],
                    );
                }
            }
            let text = raw_text.to_string();
            let self_id = state.runtime.state.config.self_id;
            let tap_key = if req.cookies.browser.is_none() {
                let kind_b = match kind {
                    PostKind::Need => 0u8,
                    PostKind::Offer => 1u8,
                };
                let digest = cookieless_submit_digest(
                    b"post",
                    &[&[kind_b], &[q_code.to_byte()], text.as_bytes()],
                );
                state
                    .recent_cookieless_submits
                    .retain(|_, r| now.saturating_duration_since(r.at) < COOKIELESS_DOUBLE_TAP_TTL);
                if let Some(&rec) = state.recent_cookieless_submits.get(&(peer_ip, digest))
                    && let CoalescedTarget::Post { slot, inc, seq } = rec.target
                    && state
                        .runtime
                        .project_view()
                        .board_view
                        .get(&BoardKey {
                            author: self_id,
                            slot,
                        })
                        .is_some_and(|p| {
                            p.slot_inc == inc
                                && p.slot_seq == seq
                                && !matches!(p.lifecycle, PostLifecycleView::Closed)
                        })
                {
                    let cookie = set_cookie(
                        BROWSER_COOKIE,
                        &rec.browser_secret,
                        BROWSER_COOKIE_MAX_AGE_SECS,
                        SameSite::Lax,
                    );
                    return redirect_with("/", Some(cookie));
                }
                Some((peer_ip, digest))
            } else {
                None
            };
            let (browser, new_cookie) = browser_identity(&req.cookies);
            let (slot, slot_inc, slot_seq) = state.runtime.state.select_post_slot(self_id);
            let urgency = parse_urgency(form.get("urgency").map(String::as_str));
            let place = truncate_utf8(
                form.get("place").map(String::as_str).unwrap_or("").trim(),
                MAX_POST_PLACE_LEN,
            );
            let contact = truncate_utf8(
                form.get("contact").map(String::as_str).unwrap_or("").trim(),
                MAX_POST_CONTACT_LEN,
            );
            let geo = form.get("coords").and_then(|s| parse_geo_coords(s));
            let atom = if urgency != Urgency::Standard
                || !place.is_empty()
                || !contact.is_empty()
                || geo.is_some()
                || viewer == Viewer::Desk
            {
                OpsAtom::OpenPostV2 {
                    slot,
                    slot_inc,
                    slot_seq,
                    post_kind: kind,
                    q_code,
                    urgency,
                    confirmed: viewer == Viewer::Desk,
                    geo,
                    place,
                    body: text,
                    contact,
                }
            } else {
                OpsAtom::OpenPost {
                    slot,
                    slot_inc,
                    slot_seq,
                    post_kind: kind,
                    q_code,
                    body: text,
                }
            };
            let tx = match state.runtime.state.build_local_tx(
                &state.runtime.local_kp,
                state.observed_epoch,
                &[atom],
            ) {
                Ok(t) => t,
                Err(e) => {
                    return HttpResponse::text("400 Bad Request", &format!("invalid post: {e}"));
                }
            };
            stage_post_owner_for_commit(state, slot, slot_inc, slot_seq, browser.fingerprint());
            if let Err(e) = commit_hub_local_tx(state, tx) {
                rollback_staged_post_owner(state);
                return HttpResponse::text(
                    "500 Internal Server Error",
                    &format!("post failed: {e}"),
                );
            }
            remember_post_owner(state, slot, slot_inc, slot_seq, browser.fingerprint());
            if let Some(k) = tap_key {
                if state.recent_cookieless_submits.len() >= MAX_COOKIELESS_SUBMIT_CACHE
                    && !state.recent_cookieless_submits.contains_key(&k)
                    && let Some((&oldest_k, _)) = state
                        .recent_cookieless_submits
                        .iter()
                        .min_by_key(|(_, r)| r.at)
                {
                    state.recent_cookieless_submits.remove(&oldest_k);
                }
                state.recent_cookieless_submits.insert(
                    k,
                    CookielessSubmitRecord {
                        at: now,
                        browser_secret: browser,
                        target: CoalescedTarget::Post {
                            slot,
                            inc: slot_inc,
                            seq: slot_seq,
                        },
                    },
                );
            }
            redirect_with("/?notice=posted", new_cookie)
        }
        ("POST", "/close") => {
            let form = parse_form_urlencoded(&req.body);
            if let Err(resp) =
                require_csrf(state, &req.cookies, viewer, CsrfScope::ClosePost, &form)
            {
                return resp;
            }
            let (target_author, slot, slot_inc, slot_seq) = match parse_close_target(state, &form) {
                Ok(t) => t,
                Err(resp) => return resp,
            };
            let view = state.runtime.project_view();
            let Some(post) = view
                .board_view
                .get(&BoardKey {
                    author: target_author,
                    slot,
                })
                .filter(|p| p.slot_inc == slot_inc && p.slot_seq == slot_seq)
            else {
                return HttpResponse::html_error(
                    "404 Not Found",
                    "That post could not be found (it may already have been closed or replaced).",
                );
            };
            // Authorize before the Hub signs anything with its (coordinator) key.
            if !page_ctx(
                state,
                &req.cookies,
                viewer,
                theme,
                &req_csrf,
                &remote_peers,
                now,
            )
            .rights
            .may_close(post)
            {
                return HttpResponse::html_error(
                    "403 Forbidden",
                    "Only the person who posted this, from the same phone, or the Hub desk can close it.",
                );
            }
            let atom = OpsAtom::ClosePost {
                target_author,
                slot,
                slot_inc,
                slot_seq,
            };
            let tx = match state.runtime.state.build_local_tx(
                &state.runtime.local_kp,
                state.observed_epoch,
                &[atom],
            ) {
                Ok(t) => t,
                Err(e) => {
                    return HttpResponse::html_error(
                        "403 Forbidden",
                        &format!("Could not close that post: {e}"),
                    );
                }
            };
            if let Err(e) = commit_hub_local_tx(state, tx) {
                return HttpResponse::html_error(
                    "500 Internal Server Error",
                    &format!("Could not save closing update: {e}"),
                );
            }
            HttpResponse::redirect("/?notice=closed")
        }
        ("POST", "/assign") => {
            let form = parse_form_urlencoded(&req.body);
            if let Err(resp) = require_csrf(state, &req.cookies, viewer, CsrfScope::DeskOnly, &form)
            {
                return resp;
            }
            if viewer != Viewer::Desk {
                return HttpResponse::html_error(
                    "403 Forbidden",
                    "Coordinator Desk login is required to assign or confirm posts.",
                );
            }
            let (target_author, slot, slot_inc, slot_seq) = match parse_close_target(state, &form) {
                Ok(t) => t,
                Err(resp) => return resp,
            };
            let bkey = BoardKey {
                author: target_author,
                slot,
            };
            let Some(rec) = state.runtime.state.committed.board.get(&bkey) else {
                return HttpResponse::html_error("404 Not Found", "Post not found.");
            };
            if rec.slot_inc != slot_inc || rec.slot_seq != slot_seq {
                return HttpResponse::html_error("404 Not Found", "That post has been replaced.");
            }
            let already_closed = rec.author_closed
                || rec
                    .coord_closers
                    .iter()
                    .any(|c| !state.runtime.state.blocked_latch.contains(c));
            let self_id = state.runtime.state.config.self_id;
            let Ok(next_lamport) =
                rec.next_assign_lamport_for(self_id, &state.runtime.state.blocked_latch)
            else {
                return HttpResponse::html_error(
                    "400 Bad Request",
                    "Assignment counter reached maximum limit for this post.",
                );
            };
            let task_state = parse_task_state(form.get("state").map(String::as_str));
            let keep_open = form
                .get("keep_open")
                .is_some_and(|v| !v.is_empty() && v != "0" && v != "false");
            let unit = truncate_utf8(
                form.get("unit").map(String::as_str).unwrap_or("").trim(),
                MAX_ASSIGNED_UNIT_LEN,
            );
            let confirmed = form
                .get("confirmed")
                .map(|v| !v.is_empty() && v != "0" && v != "false")
                .unwrap_or(true);
            let mut atoms = vec![OpsAtom::AssignPost {
                target_author,
                slot,
                slot_inc,
                slot_seq,
                lamport: next_lamport,
                state: task_state,
                confirmed,
                unit,
            }];
            // WP-2.3: When Desk marks an Open post Done, auto-close it unless "Keep post open" is ticked.
            if task_state == TaskState::Done && !already_closed && !keep_open {
                atoms.push(OpsAtom::ClosePost {
                    target_author,
                    slot,
                    slot_inc,
                    slot_seq,
                });
            }
            let tx = match state.runtime.state.build_local_tx(
                &state.runtime.local_kp,
                state.observed_epoch,
                &atoms,
            ) {
                Ok(t) => t,
                Err(e) => {
                    return HttpResponse::html_error(
                        "400 Bad Request",
                        &format!("Could not save assignment: {e}"),
                    );
                }
            };
            if let Err(e) = commit_hub_local_tx(state, tx) {
                return HttpResponse::html_error(
                    "500 Internal Server Error",
                    &format!("Could not save assignment: {e}"),
                );
            }
            if task_state == TaskState::Unassigned {
                state
                    .match_directions
                    .remove(&(target_author, slot, slot_inc, slot_seq));
            }
            let back = if form.get("back").map(String::as_str) == Some("matches") {
                "/matches?notice=unlocked"
            } else {
                "/?notice=assigned"
            };
            HttpResponse::redirect(back)
        }
        ("POST", "/match-claim") => {
            let form = parse_form_urlencoded(&req.body);
            if let Err(resp) = require_csrf(state, &req.cookies, viewer, CsrfScope::DeskOnly, &form)
            {
                return resp;
            }
            if viewer != Viewer::Desk {
                return HttpResponse::html_error(
                    "403 Forbidden",
                    "Coordinator Desk login is required to lock a match.",
                );
            }
            let Some(need_raw) = form.get("need").map(String::as_str) else {
                return HttpResponse::text("400 Bad Request", "missing need key");
            };
            let Some(offer_raw) = form.get("offer").map(String::as_str) else {
                return HttpResponse::text("400 Bad Request", "missing offer key");
            };
            let need_t = match parse_post_target_key(state, need_raw) {
                Ok(t) => t,
                Err(resp) => return resp,
            };
            let offer_t = match parse_post_target_key(state, offer_raw) {
                Ok(t) => t,
                Err(resp) => return resp,
            };
            if need_t == offer_t {
                return HttpResponse::text("400 Bad Request", "need and offer must be distinct");
            }
            let need_rec = match state.runtime.state.committed.board.get(&BoardKey {
                author: need_t.0,
                slot: need_t.1,
            }) {
                Some(r) if r.slot_inc == need_t.2 && r.slot_seq == need_t.3 => r.clone(),
                _ => return HttpResponse::html_error("404 Not Found", "Need post not found."),
            };
            let offer_rec = match state.runtime.state.committed.board.get(&BoardKey {
                author: offer_t.0,
                slot: offer_t.1,
            }) {
                Some(r) if r.slot_inc == offer_t.2 && r.slot_seq == offer_t.3 => r.clone(),
                _ => return HttpResponse::html_error("404 Not Found", "Offer post not found."),
            };
            if need_rec.post_kind != PostKind::Need || offer_rec.post_kind != PostKind::Offer {
                return HttpResponse::text(
                    "400 Bad Request",
                    "match must pair one Need with one Offer",
                );
            }
            let keep_offer = form
                .get("keep_offer")
                .is_some_and(|v| !v.is_empty() && v != "0" && v != "false");
            let raw_unit = form.get("unit").map(String::as_str).unwrap_or("").trim();
            let raw_dir = form
                .get("direction")
                .map(String::as_str)
                .unwrap_or("")
                .trim();
            let direction = truncate_utf8(raw_dir, 80);

            let self_id = state.runtime.state.config.self_id;
            let Ok(need_lamport) =
                need_rec.next_assign_lamport_for(self_id, &state.runtime.state.blocked_latch)
            else {
                return HttpResponse::html_error("400 Bad Request", "Need counter overflow.");
            };
            let Ok(offer_lamport) =
                offer_rec.next_assign_lamport_for(self_id, &state.runtime.state.blocked_latch)
            else {
                return HttpResponse::html_error("400 Bad Request", "Offer counter overflow.");
            };

            let need_unit = if !raw_unit.is_empty() {
                truncate_utf8(raw_unit, MAX_ASSIGNED_UNIT_LEN)
            } else if !offer_rec.contact.is_empty() {
                truncate_utf8(&offer_rec.contact, MAX_ASSIGNED_UNIT_LEN)
            } else {
                truncate_utf8(&offer_rec.body, MAX_ASSIGNED_UNIT_LEN)
            };
            let offer_unit = if !raw_unit.is_empty() {
                truncate_utf8(raw_unit, MAX_ASSIGNED_UNIT_LEN)
            } else if !need_rec.contact.is_empty() {
                truncate_utf8(&need_rec.contact, MAX_ASSIGNED_UNIT_LEN)
            } else {
                truncate_utf8(&need_rec.body, MAX_ASSIGNED_UNIT_LEN)
            };

            let mut atoms = vec![OpsAtom::AssignPost {
                target_author: need_t.0,
                slot: need_t.1,
                slot_inc: need_t.2,
                slot_seq: need_t.3,
                lamport: need_lamport,
                state: TaskState::Matched,
                confirmed: true,
                unit: need_unit,
            }];
            if !keep_offer {
                atoms.push(OpsAtom::AssignPost {
                    target_author: offer_t.0,
                    slot: offer_t.1,
                    slot_inc: offer_t.2,
                    slot_seq: offer_t.3,
                    lamport: offer_lamport,
                    state: TaskState::Matched,
                    confirmed: true,
                    unit: offer_unit,
                });
            }

            let tx = match state.runtime.state.build_local_tx(
                &state.runtime.local_kp,
                state.observed_epoch,
                &atoms,
            ) {
                Ok(t) => t,
                Err(e) => {
                    return HttpResponse::html_error(
                        "400 Bad Request",
                        &format!("Could not lock match: {e}"),
                    );
                }
            };
            if let Err(e) = commit_hub_local_tx(state, tx) {
                return HttpResponse::html_error(
                    "500 Internal Server Error",
                    &format!("Could not save match: {e}"),
                );
            }

            if !direction.is_empty() {
                state.record_match_direction(need_t, direction.clone());
                if !keep_offer {
                    state.record_match_direction(offer_t, direction.clone());
                }
            }

            // Enqueue private unicast radio DMs to whichever party(ies) submitted via LoRa!
            let hall = state.local_petname();
            let code = if need_rec.q_code == QCode::NONE {
                "AID"
            } else {
                need_rec.q_code.mnemonic()
            };
            let suffix = match (raw_unit.is_empty(), direction.is_empty()) {
                (true, true) => format!("Check in at {hall} desk."),
                (false, true) => format!("Assigned: {}.", truncate_utf8(raw_unit, 16)),
                (true, false) => format!("Dir: {}", truncate_utf8(&direction, 60)),
                (false, false) => format!(
                    "{}: {}",
                    truncate_utf8(raw_unit, 16),
                    truncate_utf8(&direction, 48)
                ),
            };
            let mut dm_sent = 0usize;
            if let Some(need_origin) = state.resolve_radio_post_origin(&need_t, &need_rec.body) {
                let offer_short = truncate_utf8(&offer_rec.body, 32);
                let msg = format!("MATCH ({code}): '{offer_short}' @ {hall}. {suffix}");
                state.enqueue_direct_dm(need_origin, msg);
                dm_sent += 1;
            }
            if let Some(offer_origin) = state.resolve_radio_post_origin(&offer_t, &offer_rec.body) {
                let need_short = truncate_utf8(&need_rec.body, 32);
                let msg = format!("MATCH ({code}): for '{need_short}' @ {hall}. {suffix}");
                state.enqueue_direct_dm(offer_origin, msg);
                dm_sent += 1;
            }

            let target = if dm_sent > 0 {
                "/matches?notice=matched_dm"
            } else {
                "/matches?notice=matched"
            };
            HttpResponse::redirect(target)
        }
        ("POST", "/team") => {
            let form = parse_form_urlencoded(&req.body);
            if let Err(resp) = require_csrf(state, &req.cookies, viewer, CsrfScope::DeskOnly, &form)
            {
                return resp;
            }
            if viewer != Viewer::Desk {
                return HttpResponse::html_error(
                    "403 Forbidden",
                    "Coordinator Desk login is required to log field teams.",
                );
            }
            let callsign = truncate_utf8(
                form.get("callsign")
                    .map(String::as_str)
                    .unwrap_or("")
                    .trim(),
                MAX_TEAM_CALLSIGN_LEN,
            );
            if callsign.is_empty() {
                return HttpResponse::text("400 Bad Request", "team callsign is required");
            }
            let status = match parse_welfare_status(
                form.get("status").map(String::as_str).unwrap_or("safe"),
            ) {
                Ok(s) => s,
                Err(e) => return HttpResponse::text("400 Bad Request", &e.to_string()),
            };
            let headcount: u8 = form
                .get("headcount")
                .and_then(|v| v.trim().parse().ok())
                .unwrap_or(1);
            let interval_mins: u8 = form
                .get("interval")
                .and_then(|v| v.trim().parse().ok())
                .unwrap_or(30);
            let sector = truncate_utf8(
                form.get("sector").map(String::as_str).unwrap_or("").trim(),
                MAX_TEAM_SECTOR_LEN,
            );
            let active_in_field = form
                .get("active")
                .map(|v| v != "0" && v != "false")
                .unwrap_or(true);
            let geo = form.get("coords").and_then(|s| parse_geo_coords(s));
            let self_id = state.runtime.state.config.self_id;
            let slot = select_local_team_slot(state, self_id, &callsign);
            let atom = OpsAtom::TeamCheckIn {
                slot,
                status,
                active_in_field,
                headcount,
                interval_mins,
                geo,
                callsign,
                sector,
            };
            let tx = match state.runtime.state.build_local_tx(
                &state.runtime.local_kp,
                state.observed_epoch,
                &[atom],
            ) {
                Ok(t) => t,
                Err(e) => {
                    return HttpResponse::text(
                        "400 Bad Request",
                        &format!("invalid team check-in: {e}"),
                    );
                }
            };
            if let Err(e) = commit_hub_local_tx(state, tx) {
                return HttpResponse::text(
                    "500 Internal Server Error",
                    &format!("team check-in failed: {e}"),
                );
            }
            let now_secs = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            state
                .telemetry
                .record_team_heard(TeamKey { hub: self_id, slot }, now_secs);
            HttpResponse::redirect("/?notice=team_logged")
        }
        ("POST", "/desk/login") => {
            let form = parse_form_urlencoded(&req.body);
            if let Err(resp) =
                require_csrf(state, &req.cookies, viewer, CsrfScope::DeskLogin, &form)
            {
                return resp;
            }
            let attempt = form.get("pin").map(String::as_str).unwrap_or("");
            let coord_name = form.get("name").map(String::as_str);
            match state.desk.login_with_name(
                peer_ip,
                attempt,
                coord_name,
                now,
                &mut rand::rngs::OsRng,
            ) {
                DeskLogin::Granted(session) => HttpResponse::redirect("/").with_header(
                    "Set-Cookie",
                    set_cookie(
                        DESK_COOKIE,
                        &session,
                        DESK_SESSION_TTL.as_secs(),
                        SameSite::Strict,
                    ),
                ),
                DeskLogin::WrongPin => HttpResponse::redirect("/desk?e=pin"),
                DeskLogin::LockedOut => HttpResponse::redirect("/desk?e=locked"),
                DeskLogin::NotConfigured => HttpResponse::redirect("/desk"),
            }
        }
        ("POST", "/desk/logout") => {
            let form = parse_form_urlencoded(&req.body);
            if let Err(resp) = require_csrf(state, &req.cookies, viewer, CsrfScope::DeskOnly, &form)
            {
                return resp;
            }
            state.desk.logout(req.cookies.desk);
            HttpResponse::redirect("/").with_header("Set-Cookie", expire_cookie(DESK_COOKIE))
        }
        ("GET", "/desk/ferry.lantern-sync" | "/desk/ferry.bfferry") => {
            if !matches!(viewer, Viewer::Desk) {
                return HttpResponse::html_error(
                    "403 Forbidden",
                    "Sign in at /desk first to download a Sync File.",
                );
            }
            let bytes = match state.export_ferry_bytes(&mut rand::rngs::OsRng) {
                Ok(b) => b,
                Err(e) => {
                    return HttpResponse::html_error(
                        "500 Internal Server Error",
                        &format!("Could not export Sync File: {e}"),
                    );
                }
            };
            let slug: String = state
                .runtime
                .channel_name
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '-' {
                        c
                    } else {
                        '-'
                    }
                })
                .collect();
            HttpResponse {
                status: "200 OK",
                content_type: "application/octet-stream",
                extra_headers: vec![
                    ("Cache-Control".into(), "no-store".into()),
                    ("X-Content-Type-Options".into(), "nosniff".into()),
                    (
                        "Content-Disposition".into(),
                        format!("attachment; filename=\"lantern-{slug}.lantern-sync\""),
                    ),
                ],
                body: bytes,
            }
        }
        ("POST", "/desk/ferry") => {
            if !matches!(viewer, Viewer::Desk) {
                return HttpResponse::html_error(
                    "403 Forbidden",
                    "Sign in at /desk first to upload a Sync File.",
                );
            }
            let is_multipart = req
                .content_type
                .to_ascii_lowercase()
                .starts_with("multipart/form-data");
            let (csrf_str, bundle_bytes) = if is_multipart {
                match parse_multipart_ferry_form(&req.content_type, &req.raw_body) {
                    Some(pair) => pair,
                    None => return HttpResponse::redirect("/desk?e=ferry"),
                }
            } else {
                let qmap = parse_form_urlencoded(&req.query);
                let csrf = qmap.get("csrf").cloned().unwrap_or_default();
                (csrf, req.raw_body)
            };
            if let Err(resp) =
                require_csrf_token(state, &req.cookies, viewer, CsrfScope::DeskOnly, &csrf_str)
            {
                return resp;
            }
            if bundle_bytes.is_empty() {
                return if is_multipart {
                    HttpResponse::redirect("/desk?e=ferry")
                } else {
                    HttpResponse::text("400 Bad Request", "empty .bfferry bundle")
                };
            }
            match state.import_ferry_bytes(&bundle_bytes, now) {
                Ok((total, added)) => {
                    HttpResponse::redirect(&format!("/desk?ok=ferry&n={added}&t={total}"))
                }
                Err(e) => {
                    if is_multipart {
                        HttpResponse::redirect("/desk?e=ferry")
                    } else {
                        HttpResponse::text("400 Bad Request", &format!("invalid .bfferry: {e}"))
                    }
                }
            }
        }
        ("GET", "/desk/invite.txt") => {
            if !matches!(viewer, Viewer::Desk) {
                return HttpResponse::text(
                    "403 Forbidden",
                    "Sign in at /desk first to view this Hub's team invite.",
                );
            }
            match state.export_live_team_invite() {
                Ok(invite) => {
                    let self_hex = state.runtime.state.config.self_id.to_hex();
                    let peer_count = state.runtime.state.config.members.len();
                    HttpResponse::text(
                        "200 OK",
                        &format!(
                            "hub_pubkey={self_hex}\nteam_hubs={peer_count}\npeer_invite={invite}\n"
                        ),
                    )
                    .with_header("Cache-Control", "no-store".into())
                    .with_header("X-Content-Type-Options", "nosniff".into())
                }
                Err(e) => HttpResponse::text(
                    "500 Internal Server Error",
                    &format!("invite export failed: {e}"),
                ),
            }
        }
        ("POST", "/desk/pair") => {
            if !matches!(viewer, Viewer::Desk) {
                return HttpResponse::html_error(
                    "403 Forbidden",
                    "Sign in at /desk first to pair peer Hubs.",
                );
            }
            let form = parse_form_urlencoded(&req.body);
            if let Err(resp) = require_csrf(state, &req.cookies, viewer, CsrfScope::DeskOnly, &form)
            {
                return resp;
            }
            let raw_peer = form.get("peer").map(String::as_str).unwrap_or("");
            match state.pair_peer_or_invite(raw_peer) {
                Ok(added) => HttpResponse::redirect(&format!("/desk?ok=pair&n={added}")),
                Err(_) => HttpResponse::redirect("/desk?e=pair"),
            }
        }
        ("POST", "/desk/scan-hubs") => {
            if viewer != Viewer::Desk {
                return HttpResponse::html_error(
                    "403 Forbidden",
                    "Sign in at /desk first to scan for nearby Hubs.",
                );
            }
            let form = parse_form_urlencoded(&req.body);
            if let Err(resp) = require_csrf(state, &req.cookies, viewer, CsrfScope::DeskOnly, &form)
            {
                return resp;
            }
            state.queue_hub_beacon();
            HttpResponse::redirect("/desk?ok=scan")
        }
        ("POST", "/desk/link-hub") => {
            if viewer != Viewer::Desk {
                return HttpResponse::html_error(
                    "403 Forbidden",
                    "Sign in at /desk first to link nearby Hubs.",
                );
            }
            let form = parse_form_urlencoded(&req.body);
            if let Err(resp) = require_csrf(state, &req.cookies, viewer, CsrfScope::DeskOnly, &form)
            {
                return resp;
            }
            let raw_peer = form.get("peer").map(String::as_str).unwrap_or("").trim();
            let Ok(peer) = PeerId::from_hex(raw_peer) else {
                return HttpResponse::redirect("/desk?e=link");
            };
            match state.approve_discovered_hub_link(peer, now) {
                Ok(LinkOutcome::LinkedAndSynced) => HttpResponse::redirect("/desk?ok=linked"),
                Ok(LinkOutcome::WaitingForPeer) => HttpResponse::redirect("/desk?ok=link_wait"),
                Err(_) => HttpResponse::redirect("/desk?e=link"),
            }
        }
        ("POST", "/desk/bulletin") => {
            if viewer != Viewer::Desk {
                return HttpResponse::html_error(
                    "403 Forbidden",
                    "Sign in at /desk first to publish or clear an Official Notice.",
                );
            }
            let form = parse_form_urlencoded(&req.body);
            if let Err(resp) = require_csrf(state, &req.cookies, viewer, CsrfScope::DeskOnly, &form)
            {
                return resp;
            }
            let is_clear = form
                .get("action")
                .is_some_and(|a| a.eq_ignore_ascii_case("clear"));
            let body = if is_clear {
                String::new()
            } else {
                form.get("body")
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default()
            };
            if body.len() > MAX_BULLETIN_LEN {
                return HttpResponse::redirect("/desk?e=bulletin");
            }
            let tx = match state.runtime.state.build_local_bulletin_tx(
                &state.runtime.local_kp,
                state.observed_epoch,
                body.clone(),
            ) {
                Ok(t) => t,
                Err(_) => return HttpResponse::redirect("/desk?e=bulletin"),
            };
            if commit_hub_local_tx(state, tx).is_err() {
                return HttpResponse::redirect("/desk?e=bulletin");
            }
            if body.is_empty() {
                HttpResponse::redirect("/desk?ok=bulletin_cleared")
            } else {
                HttpResponse::redirect("/desk?ok=bulletin")
            }
        }
        ("POST", "/desk/rescan-blobs") => {
            if viewer != Viewer::Desk {
                return HttpResponse::html_error(
                    "403 Forbidden",
                    "Sign in at /desk first to rescan Info & Files.",
                );
            }
            let form = parse_form_urlencoded(&req.body);
            if let Err(resp) = require_csrf(state, &req.cookies, viewer, CsrfScope::DeskOnly, &form)
            {
                return resp;
            }
            let Some(dir) = state.config.blob_dir.clone() else {
                return HttpResponse::redirect("/desk?e=blobs");
            };
            match sync_blob_dir_pins(state, &dir) {
                Ok(pinned) => HttpResponse::redirect(&format!("/desk?ok=blobs&n={pinned}")),
                Err(_) => HttpResponse::redirect("/desk?e=blobs"),
            }
        }
        ("POST", "/desk/resolve-guest") => {
            if viewer != Viewer::Desk {
                return HttpResponse::html_error(
                    "403 Forbidden",
                    "Sign in at /desk first to resolve or dismiss guest Roll Call entries.",
                );
            }
            let form = parse_form_urlencoded(&req.body);
            if let Err(resp) = require_csrf(state, &req.cookies, viewer, CsrfScope::DeskOnly, &form)
            {
                return resp;
            }
            let Ok(hub) = PeerId::from_hex(form.get("hub").map(String::as_str).unwrap_or(""))
            else {
                return HttpResponse::html_error("400 Bad Request", "Invalid hub ID.");
            };
            let Ok(slot) = form
                .get("slot")
                .map(String::as_str)
                .unwrap_or("")
                .parse::<u16>()
            else {
                return HttpResponse::html_error("400 Bad Request", "Invalid guest slot.");
            };
            let action = form.get("action").map(String::as_str).unwrap_or("dismiss");
            let redirect_to = match form.get("redirect").map(String::as_str) {
                Some("/roll") => "/roll",
                _ => "/?notice=resolved",
            };
            let self_id = state.runtime.state.config.self_id;
            let atom = if action == "safe" && hub == self_id {
                let Some(existing) = state
                    .runtime
                    .state
                    .committed
                    .roll_call
                    .get(&SubjectKey::Guest { hub, slot })
                    .cloned()
                else {
                    return HttpResponse::html_error("404 Not Found", "Check-in row not found.");
                };
                let note = if existing.note.is_empty() {
                    "Resolved at desk".to_string()
                } else {
                    existing.note
                };
                OpsAtom::GuestCheckIn {
                    slot,
                    status: WelfareStatus::Safe,
                    handle: existing.handle,
                    note,
                }
            } else if action == "dismiss" || action == "keep" {
                let disp_action = if action == "keep" {
                    ClearQuarantineAction::Keep
                } else {
                    ClearQuarantineAction::Dismiss
                };
                let existing = state
                    .runtime
                    .state
                    .committed
                    .roll_call
                    .get(&SubjectKey::Guest { hub, slot });
                let target_inc = form
                    .get("inc")
                    .and_then(|s| s.parse::<u32>().ok())
                    .or_else(|| existing.map(|r| r.inc))
                    .unwrap_or(0);
                let target_seq = form
                    .get("seq")
                    .and_then(|s| s.parse::<u64>().ok())
                    .or_else(|| existing.map(|r| r.seq))
                    .unwrap_or(0);
                if target_inc > 0 && target_seq > 0 {
                    OpsAtom::SetGuestDisposition {
                        action: disp_action,
                        hub,
                        slot,
                        target_inc,
                        target_seq,
                    }
                } else {
                    OpsAtom::ClearQuarantine {
                        action: disp_action,
                        hub,
                        slot,
                    }
                }
            } else {
                return HttpResponse::html_error("400 Bad Request", "Unsupported resolve action.");
            };
            let tx = match state.runtime.state.build_local_tx(
                &state.runtime.local_kp,
                state.observed_epoch,
                &[atom],
            ) {
                Ok(t) => t,
                Err(e) => {
                    return HttpResponse::html_error(
                        "400 Bad Request",
                        &format!("Could not resolve guest row: {e}"),
                    );
                }
            };
            if let Err(e) = commit_hub_local_tx(state, tx) {
                return HttpResponse::html_error(
                    "500 Internal Server Error",
                    &format!("Resolve failed: {e}"),
                );
            }
            HttpResponse::redirect(redirect_to)
        }
        ("POST", "/desk/block-peer") => {
            if viewer != Viewer::Desk {
                return HttpResponse::html_error(
                    "403 Forbidden",
                    "Sign in at /desk first to revoke a peer Hub.",
                );
            }
            let form = parse_form_urlencoded(&req.body);
            if let Err(resp) = require_csrf(state, &req.cookies, viewer, CsrfScope::DeskOnly, &form)
            {
                return resp;
            }
            let Ok(peer) = PeerId::from_hex(form.get("peer").map(String::as_str).unwrap_or(""))
            else {
                return HttpResponse::redirect("/desk?e=block");
            };
            match block_peer_durable(state, peer) {
                Ok(()) => HttpResponse::redirect("/desk?ok=blocked"),
                Err(_) => HttpResponse::redirect("/desk?e=block"),
            }
        }
        ("POST", "/desk/pq-burn") => {
            if viewer != Viewer::Desk {
                return HttpResponse::html_error(
                    "403 Forbidden",
                    "Sign in at /desk first to trigger an Emergency PQ Revoke.",
                );
            }
            let form = parse_form_urlencoded(&req.body);
            if let Err(resp) = require_csrf(state, &req.cookies, viewer, CsrfScope::DeskOnly, &form)
            {
                return resp;
            }
            let Some((target, mut preimage)) = parse_desk_pq_burn_form(&form) else {
                return HttpResponse::redirect("/desk?e=pq_burn");
            };
            if target == state.runtime.state.config.self_id {
                zeroize::Zeroize::zeroize(&mut preimage);
                return HttpResponse::redirect("/desk?e=pq_burn");
            }
            let outcome = state.trigger_local_pq_burn(target, preimage, now);
            let already_burned = state
                .runtime
                .state
                .committed
                .pq_burn_proofs
                .get(&target)
                .is_some_and(|p| p == &preimage);
            zeroize::Zeroize::zeroize(&mut preimage);
            match outcome {
                Ok(true) => HttpResponse::redirect("/desk?ok=pq_burn"),
                Ok(false) if already_burned => HttpResponse::redirect("/desk?ok=pq_burn"),
                _ => HttpResponse::redirect("/desk?e=pq_burn"),
            }
        }
        ("GET", path) if is_captive_portal_probe_path(path) => HttpResponse {
            status: "302 Found",
            content_type: "text/plain; charset=utf-8",
            extra_headers: vec![
                ("Location".into(), "/".into()),
                ("Cache-Control".into(), "no-store".into()),
            ],
            body: b"Lantern Neighborhood Hub -> /\n".to_vec(),
        },
        _ => HttpResponse::text("404 Not Found", "not found"),
    }
}

/// Standard iOS/macOS, Android/ChromeOS, Windows NCSI, and Firefox/Linux Captive Network Assistant
/// (CNA) detection paths so phones joining an offline shelter Wi-Fi AP with wildcard DNS
/// immediately pop open the Lantern check-in sheet instead of silently dropping Wi-Fi.
fn is_captive_portal_probe_path(path: &str) -> bool {
    matches!(
        path,
        "/hotspot-detect.html"
            | "/library/test/success.html"
            | "/generate_204"
            | "/gen_204"
            | "/connectivitycheck/generate_204"
            | "/mobile/status.php"
            | "/connecttest.txt"
            | "/ncsi.txt"
            | "/redirect"
            | "/canonical.html"
            | "/success.txt"
            | "/check_network_status.txt"
    )
}

/// Per-IP active connection tracker preventing a single client from exhausting all `128` HTTP
/// worker permits with Slowloris sockets (`H-6`).
#[derive(Default)]
struct PerIpConnTracker {
    active: Mutex<BTreeMap<IpAddr, usize>>,
}

struct PerIpConnGuard {
    tracker: Arc<PerIpConnTracker>,
    ip: IpAddr,
}

impl PerIpConnTracker {
    fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<PerIpConnGuard> {
        let mut map = match self.active.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        let count = map.entry(ip).or_insert(0);
        if *count >= MAX_CONCURRENT_CONNS_PER_IP {
            return None;
        }
        *count += 1;
        Some(PerIpConnGuard {
            tracker: Arc::clone(self),
            ip,
        })
    }
}

impl Drop for PerIpConnGuard {
    fn drop(&mut self) {
        let mut map = match self.tracker.active.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if let Some(c) = map.get_mut(&self.ip) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                map.remove(&self.ip);
            }
        }
    }
}

/// Serve a single HTTP/1.1 request/response over any async byte stream (`TcpStream` in production,
/// or `tokio::io::duplex` in sandboxed integration tests).
pub async fn handle_http_stream<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    peer_ip: IpAddr,
    state: Arc<Mutex<HubServerState>>,
) {
    let st_for_desk = Arc::clone(&state);
    let req = match read_bounded_request(&mut stream, move |cookie| {
        let guard = match st_for_desk.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        guard.desk.is_desk(Some(cookie), Instant::now())
    })
    .await
    {
        Ok(req) => req,
        Err(err_resp) => {
            let _ = write_all_bounded(&mut stream, &err_resp.to_wire_bytes()).await;
            shutdown_bounded(&mut stream).await;
            return;
        }
    };

    if req.method == "GET" && req.path.starts_with("/blob/") {
        let seg = &req.path["/blob/".len()..];
        let auth_result: Result<(BlobServePlan, Arc<Mutex<VerifiedBlobCache>>), HttpResponse> = {
            let mut guard = match state.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            if !guard.check_rate_limit(peer_ip) {
                Err(HttpResponse::text(
                    "429 Too Many Requests",
                    "rate limit exceeded",
                ))
            } else {
                authorize_verified_blob(&guard, seg)
                    .map(|plan| (plan, Arc::clone(&guard.blob_cache)))
            }
        };
        match auth_result {
            Ok((plan, cache)) => stream_verified_blob(&mut stream, plan, &cache).await,
            Err(err_resp) => {
                let _ = write_all_bounded(&mut stream, &err_resp.to_wire_bytes()).await;
            }
        }
        shutdown_bounded(&mut stream).await;
        return;
    }

    let accepts_gzip = req.accepts_gzip;
    let resp = {
        let mut guard = match state.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        handle_request(&mut guard, peer_ip, req)
    }
    .gzip_if_accepted(accepts_gzip);
    let wire = resp.to_wire_bytes();
    let _ = write_all_bounded(&mut stream, &wire).await;
    shutdown_bounded(&mut stream).await;
}

async fn handle_connection(
    stream: TcpStream,
    peer_addr: SocketAddr,
    state: Arc<Mutex<HubServerState>>,
) {
    handle_http_stream(stream, peer_addr.ip(), state).await;
}

async fn reject_busy_stream<S: AsyncWrite + Unpin>(mut stream: S, reason: &str) {
    let resp = HttpResponse::html_error("503 Service Unavailable", reason);
    let _ = tokio::time::timeout(
        Duration::from_millis(250),
        stream.write_all(&resp.to_wire_bytes()),
    )
    .await;
    let _ = tokio::time::timeout(Duration::from_millis(100), stream.shutdown()).await;
}

/// Serve virtual or accepted byte streams through the exact Hub connection spawner, bounded by
/// [`MAX_CONCURRENT_HTTP_CONNECTIONS`] and per-IP concurrency cap (`H-6`).
pub async fn serve_hub_channel<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    mut rx: tokio::sync::mpsc::UnboundedReceiver<(S, IpAddr)>,
    state: Arc<Mutex<HubServerState>>,
) {
    let sem = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_HTTP_CONNECTIONS));
    let per_ip = Arc::new(PerIpConnTracker::default());
    while let Some((stream, peer_ip)) = rx.recv().await {
        let Some(ip_guard) = per_ip.try_acquire(peer_ip) else {
            tokio::spawn(reject_busy_stream(
                stream,
                "Too many open connections from this device. Wait a moment and try again.",
            ));
            continue;
        };
        let Ok(permit) = sem.clone().try_acquire_owned() else {
            drop(ip_guard);
            tokio::spawn(reject_busy_stream(
                stream,
                "The Hub is busy right now. Wait a moment and refresh.",
            ));
            continue;
        };
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            let _ip_guard = ip_guard;
            let _permit = permit;
            handle_http_stream(stream, peer_ip, st).await;
        });
    }
}

/// Serve the `<4 KB` Zero-JS Shelter Hub HTTP/1.1 listener asynchronously until aborted, bounded by
/// [`MAX_CONCURRENT_HTTP_CONNECTIONS`] and per-IP concurrency cap (`H-6`).
pub async fn serve_hub(
    listener: TcpListener,
    state: Arc<Mutex<HubServerState>>,
) -> std::io::Result<()> {
    let sem = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_HTTP_CONNECTIONS));
    let per_ip = Arc::new(PerIpConnTracker::default());
    loop {
        let (stream, peer_addr) = listener.accept().await?;
        let Some(ip_guard) = per_ip.try_acquire(peer_addr.ip()) else {
            tokio::spawn(reject_busy_stream(
                stream,
                "Too many open connections from this device. Wait a moment and try again.",
            ));
            continue;
        };
        let Ok(permit) = sem.clone().try_acquire_owned() else {
            drop(ip_guard);
            tokio::spawn(reject_busy_stream(
                stream,
                "The Hub is busy right now. Wait a moment and refresh.",
            ));
            continue;
        };
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            let _ip_guard = ip_guard;
            let _permit = permit;
            handle_connection(stream, peer_addr, st).await;
        });
    }
}

// ============================================================================
// File-Shelf Helpers & MeshCore Civic Bridge + Shared UDP Sync (`v1`)
// ============================================================================

/// Embedded Lantern brand emblem served at `GET /logo.jpg`: 72x72 JPEG (~3 KB) downscaled from
/// the 192 px master `assets/lantern-logo.png`; shown at 36 CSS px so it is crisp at 2x DPR.
pub const HUB_LOGO_JPG: &[u8] = include_bytes!("../assets/lantern-logo-72.jpg");

/// Zero-JS Field Instrument stylesheet served at `GET /s.css?v=<hash>` (Night Glass default + Braun/OP-1 Daylight `html.light`).
pub const HUB_STYLESHEET_CSS: &str = r#":root{--bg:#14110f;--s:#1d1815;--s2:#161210;--tk:#26201c;--b:rgba(255,235,210,.11);--bh:rgba(255,235,210,.22);--t:#f7f1e8;--m:#b0a394;--a:#f97316;--as:#fb923c;--ad:rgba(249,115,22,.14);--r:#ef4444;--rh:#f87171;--rd:rgba(239,68,68,.15);--mt:#38322c;--k:#38bdf8;--ks:rgba(56,189,248,.13);--mono:ui-monospace,SFMono-Regular,Menlo,Monaco,monospace;--serif:Georgia,"Iowan Old Style",serif}
html.light{--bg:#ede8e0;--s:#faf7f2;--s2:#f1ece4;--tk:#fff;--b:rgba(28,22,18,.12);--bh:rgba(28,22,18,.24);--t:#1a1613;--m:#635a52;--a:#c9580c;--as:#b54a06;--ad:rgba(201,88,12,.12);--r:#d12f23;--rh:#b91c1c;--rd:rgba(209,47,35,.10);--mt:#dcd4c8;--k:#0284c7;--ks:rgba(2,132,199,.10)}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{font:14px/1.45 -apple-system,BlinkMacSystemFont,"Inter",system-ui,sans-serif;background:radial-gradient(ellipse at 18% 0%,rgba(245,158,11,.08),transparent 52%),var(--bg);color:var(--t);margin:0}
html.light body{background:var(--bg)}
.w{max-width:1160px;margin:0 auto;padding:0 18px}
main.w{padding-bottom:48px}
a{color:var(--k);text-decoration:none;font-weight:600}
a:hover{text-decoration:underline}
h2{font:700 12px/1 inherit;letter-spacing:.04em;color:var(--m);margin:20px 0 10px;text-transform:uppercase}
h2 span{color:var(--t);background:var(--s2);border:1px solid var(--b);border-radius:6px;padding:2px 7px;margin-left:6px;letter-spacing:0;font-family:var(--mono)}
.hb{background:var(--s);border-bottom:1px solid var(--b);padding:11px 0;margin-bottom:16px}
section,h2{scroll-margin-top:64px}
.hr{display:flex;align-items:center;gap:12px;flex-wrap:nowrap}
.brand{font:700 22px/1 var(--serif);letter-spacing:-.01em;color:var(--t);display:inline-flex;align-items:center;gap:10px;white-space:nowrap}
.brand:hover{text-decoration:none;color:var(--as)}
.lg{width:34px;height:34px;border-radius:8px;border:1px solid rgba(245,158,11,.38);box-shadow:0 0 14px rgba(245,158,11,.22);display:block}
.chn{font:600 12px/1 var(--mono);color:var(--m);background:var(--s2);border:1px solid var(--b);border-radius:6px;padding:5px 10px;white-space:nowrap}
.tlm{display:flex;align-items:center;gap:12px;flex-wrap:wrap;min-width:0;margin-left:4px}
.tlm .ch{border:0;background:transparent;padding:0;font-size:11.5px;letter-spacing:.03em;color:var(--m);text-transform:none}
.st{display:flex;flex-wrap:nowrap;align-items:center;gap:6px;margin-left:auto}
.ch{font:600 11.5px/1 var(--mono);letter-spacing:.04em;color:var(--m);border:1px solid var(--b);border-radius:7px;padding:7px 11px;background:var(--s2);white-space:nowrap}
.ch i{display:inline-block;width:7px;height:7px;border-radius:50%;background:var(--d);margin-right:6px;vertical-align:0;box-shadow:0 0 6px var(--d)}
.ok{--d:var(--k);color:var(--k)}
.wn{--d:var(--a);color:var(--as)}
.ch.inf{color:var(--t);background:var(--s2)}
.ch.inf:hover{text-decoration:none;border-color:var(--a);color:var(--as)}
.ch.thm{padding:6px 10px;font-size:14px;line-height:1}
.kp{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin:0 0 14px}
.k{display:flex;align-items:center;gap:12px;padding:11px 15px;border-radius:10px;border:1px solid var(--b);background:var(--s);color:var(--m);font:600 12px/1.1 inherit;transition:border-color .15s}
.k b{order:-1;font:700 24px/1 var(--mono);color:var(--t);font-variant-numeric:tabular-nums;letter-spacing:-.02em}
.k:hover{text-decoration:none;border-color:var(--bh)}
.k.z b{color:var(--m)}
.k.r{border-color:rgba(239,68,68,.42);background:linear-gradient(150deg,var(--rd),var(--s2) 68%)}
.k.r b{color:var(--rh)}
.k.o b{color:var(--as)}
.k.s b{color:var(--k)}
.k.f b{color:var(--t)}
@keyframes p{50%{opacity:.25}}
.back{display:inline-block;font:600 12px/1 var(--mono);text-transform:uppercase;letter-spacing:.06em;margin:2px 0 6px}
.c{background:var(--s);border:1px solid var(--b);border-left:3px solid var(--ac,var(--a));border-radius:10px;padding:10px 14px;margin:8px 0;display:grid;grid-template-columns:minmax(120px,26%) 1fr;gap:4px 14px;align-items:center}
.c:hover{border-top-color:var(--bh);border-right-color:var(--bh);border-bottom-color:var(--bh)}
.l{font:700 11.5px/1.3 var(--mono);color:var(--ac,var(--t));letter-spacing:.04em}
.sub{font-size:11.5px;color:var(--m);margin-top:2px}
.deck{display:grid;grid-template-columns:1fr 360px;gap:16px;margin:14px 0;align-items:stretch}
.mod{background:var(--s);border:1px solid var(--b);border-radius:12px;padding:16px}
.mhd{display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;padding-bottom:10px;border-bottom:1px solid var(--b);font:700 13px/1 inherit;color:var(--t)}
.mhd .mc2{color:var(--as);font:600 10.5px/1 var(--mono);letter-spacing:.08em}
.rcard{display:flex;flex-direction:column;background:var(--s);border:1px solid var(--b);border-radius:12px;padding:16px;color:inherit;font-weight:inherit;transition:border-color .15s}
a.rcard:hover{text-decoration:none;border-color:var(--a)}
.rx{color:var(--as);font:600 10.5px/1 var(--mono);letter-spacing:.08em}
.rbig{max-width:440px;margin:10px auto 14px}
.rleg{display:grid;grid-template-columns:repeat(4,1fr);gap:8px;margin:0 0 14px}
.rl{display:flex;align-items:center;gap:8px;padding:8px 11px;border-radius:8px;border:1px solid var(--b);background:var(--s);font-size:12px;color:var(--m)}
.rl b{font:600 10px/1 var(--mono);letter-spacing:.08em;display:block;margin-bottom:2px}
.rl i{width:7px;height:7px;border-radius:50%;flex:none}
.rl.rcr i{background:var(--r)}.rl.rcr b{color:var(--rh)}
.rl.rgp i{background:var(--a)}.rl.rgp b{color:var(--as)}
.rl.rmt i{background:var(--m)}.rl.rmt b{color:var(--t)}
.rl.rsr i{background:var(--k)}.rl.rsr b{color:var(--k)}
.rt{width:100%;border-collapse:collapse;margin:0 0 16px;font-size:14px}
.rt th{text-align:left;font:700 10.5px/1 var(--mono);letter-spacing:.08em;text-transform:uppercase;color:var(--m);padding:8px 10px;border-bottom:1px solid var(--b)}
.rt td{padding:9px 10px;border-bottom:1px solid var(--b)}
.kr{color:var(--r)}
.km{color:var(--m)}
.kk{color:var(--k)}
.ok2{color:var(--t)}
.z{color:var(--m)}
.rhead{display:flex;justify-content:space-between;align-items:center;font:700 13px/1 inherit;color:var(--t);margin-bottom:12px;padding-bottom:10px;border-bottom:1px solid var(--b)}
.rad{width:100%;height:auto;display:block;border-radius:9px;background:var(--s2);border:1px solid var(--b);margin:auto 0}
.acts{display:flex;flex-direction:column;gap:14px}
.act{flex:1;display:flex;flex-direction:column;justify-content:center}
.act form{margin:0}
.subh{font:500 12px/1 inherit;color:var(--m)}
.act-ci:has(select[name=status] option[value=help]:checked){border-color:rgba(239,68,68,.55);background:linear-gradient(150deg,var(--rd),var(--s) 65%)}
.act-ci:has(select[name=status] option[value=help]:checked) .btn-k{background:var(--r);color:#fff}
.flw{display:flex;flex-wrap:wrap;gap:10px;align-items:flex-end}
.flw2{margin-top:10px}
.flw label{flex:1;min-width:120px;display:flex;flex-direction:column;gap:5px;font:600 11.5px/1 inherit;color:var(--m)}
.flw label:has(select){flex:0 0 auto;min-width:105px}
.act-post .flw label:has(select){flex:1 1 110px}
.flw .fpl{flex:1 1 140px}
.flw .fdt{flex:2 1 200px}
.act-post form:has(select[name=kind] option[value=offer]:checked) .urg-f{display:none}
.ftmod{margin:0 0 14px}
input,select,button{background:var(--bg);color:var(--t);border:1px solid var(--b);border-radius:8px;padding:9px 11px;font:inherit;font-size:13.5px;transition:border-color .15s}
input:focus,select:focus{outline:none;border-color:var(--a)}
button{background:var(--a);color:#14110f;border:0;font:700 13.5px/1 inherit;cursor:pointer;padding:10px 18px;white-space:nowrap;transition:filter .15s,transform .1s}
button:hover{filter:brightness(1.08)}
button:active{transform:scale(.98)}
.btn-k{background:var(--k);color:#0b1924}
.btn-r{background:var(--r);color:#fff}
.ftsec{margin-top:auto;padding-top:14px}
.ftlbl{font:600 10.5px/1 var(--mono);letter-spacing:.1em;text-transform:uppercase;color:var(--m);margin-bottom:8px}
.xpgrid{display:grid;grid-template-columns:repeat(2,1fr);gap:10px}
.xpdr{background:var(--s2);border:1px solid var(--b);border-radius:9px;padding:10px 13px;display:flex;justify-content:space-between;align-items:center;gap:10px;font-family:var(--mono)}
.xpdr.over,.xpdr.h{border-color:rgba(239,68,68,.55);background:var(--rd)}
.xpdr b{font-size:12.5px;letter-spacing:.04em;display:block;color:var(--t)}
.xpdr small{font-size:10px;color:var(--m);display:block;margin-top:3px;letter-spacing:.04em}
.xpt{font-size:11px;font-weight:700;text-align:right;white-space:nowrap;display:flex;flex-direction:column;gap:2px}
.xpt span{font-size:10px;letter-spacing:.06em}
.xpt b{font-size:12px}
.xpt.ok,.xpt.ok b{color:var(--k)}
.xpt.over,.xpt.over b{color:var(--rh)}
.bfwrap input[type=radio]{position:absolute;opacity:0;pointer-events:none}
.bfbar{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:8px;margin-bottom:10px;padding-bottom:10px;border-bottom:1px solid var(--b)}
.mht{font:700 13.5px/1 inherit;color:var(--t)}
.bfp{display:flex;gap:6px;flex-wrap:wrap}
.bfp label{font:600 11px/1 var(--mono);letter-spacing:.05em;padding:6px 10px;border-radius:7px;border:1px solid var(--b);background:var(--s2);color:var(--m);cursor:pointer}
#bf-all:checked~.bfbar label[for=bf-all],#bf-urg:checked~.bfbar label[for=bf-urg],#bf-off:checked~.bfbar label[for=bf-off]{background:var(--ad);border-color:var(--a);color:var(--as);font-weight:700}
#bf-urg:checked~.tmw tr[data-k=off],#bf-urg:checked~.tmw tr[data-k=std],#bf-off:checked~.tmw tr[data-k=urg],#bf-off:checked~.tmw tr[data-k=std]{display:none}
.tmw{overflow-x:auto}
.tm{width:100%;border-collapse:collapse;font-size:14px}
.tm th{text-align:left;font:600 10.5px/1 var(--mono);letter-spacing:.09em;text-transform:uppercase;color:var(--m);padding:6px 12px 10px 0;border-bottom:1px solid var(--b)}
.tm td{padding:13px 12px 13px 0;border-bottom:1px solid var(--b);vertical-align:middle}
.tm tbody tr:last-child td{border-bottom:0}
.sv{font:700 13px/1 inherit;white-space:nowrap}
.sv i{display:inline-block;width:7px;height:7px;border-radius:50%;margin-right:7px;vertical-align:1px}
.s-emg{color:var(--rh)}.s-emg i{background:var(--r);box-shadow:0 0 6px var(--r)}
.s-urg{color:var(--as)}.s-urg i{background:var(--a)}
.s-std{color:var(--m)}.s-std i{background:var(--bh)}
.s-off{color:var(--k)}.s-off i{background:var(--k)}
.catb{display:inline-block;font:600 10.5px/1 var(--mono);letter-spacing:.06em;padding:4px 8px;border-radius:6px;border:1px solid var(--b);background:var(--s2);color:var(--t);white-space:nowrap}
.det{color:var(--t);line-height:1.4;min-width:220px}
.pl{font:500 12.5px/1.3 var(--mono);color:var(--m);white-space:nowrap}
.stc{white-space:nowrap}
.stp{display:inline-block;min-width:96px;text-align:center;font:600 10.5px/1 var(--mono);letter-spacing:.05em;padding:5px 10px;border-radius:6px;border:1px solid var(--b)}
.st-k{color:var(--k);border-color:rgba(56,189,248,.42);background:var(--ks)}
.st-a{color:var(--as);border-color:rgba(249,115,22,.42);background:var(--ad)}
.st-m{color:var(--m);background:var(--s2)}
.age,.ar2{text-align:right;font:500 12px/1 var(--mono);color:var(--m);white-space:nowrap;padding-right:0}
.bgrid{display:grid;grid-template-columns:1.45fr 1fr;gap:16px;margin-top:16px;align-items:start}
.rcp{display:flex;flex-wrap:wrap;gap:8px}
.rc{display:inline-flex;align-items:center;gap:6px;padding:7px 12px;border-radius:8px;border:1px solid var(--b);background:var(--s2);font-size:13px;color:var(--t)}
.rc b{font:700 10.5px/1 var(--mono);letter-spacing:.05em}
.rc.h{border-color:rgba(239,68,68,.5);background:var(--rd)}
.rc.h b{color:var(--rh)}
.rc.s b{color:var(--k)}
.rc.a b{color:var(--m)}
.rc.q{border-style:dashed;opacity:.85}
.rc.q b{color:var(--as)}
.rcn{color:var(--m)}
.hlist{display:flex;flex-direction:column}
.hrow{display:flex;justify-content:space-between;align-items:center;gap:10px;padding:9px 0;border-bottom:1px solid var(--b);font:500 13px/1.2 var(--mono)}
.hrow:last-child{border-bottom:0;padding-bottom:0}
.hrow:first-child{padding-top:2px}
.hk{color:var(--k);font-weight:700;font-size:11px;letter-spacing:.06em}
.hm{color:var(--m);font-size:12px}
.ha{color:var(--as);font-size:12px}
.hr2{color:var(--rh);font-size:12px}
.fl{display:flex;flex-wrap:wrap;gap:6px;margin:0 0 8px}
.fc{font:600 11.5px/1 var(--mono);letter-spacing:.04em;text-transform:uppercase;color:var(--t);border:1px solid var(--b);background:var(--s);border-radius:7px;padding:6px 10px}
.fc b{color:var(--m);margin-left:4px}
.fc.h b{color:var(--r)}
.fc.s b{color:var(--k)}
.fc.a b{color:var(--as)}
.fc:hover{text-decoration:none;border-color:var(--a)}
.fc.on{background:var(--ad);border-color:var(--a);color:var(--as)}
.fc.on b{color:var(--as)}
.fc.zc{opacity:.5}
.sr{display:flex;gap:6px;margin:0 0 12px;max-width:440px}
.g{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:8px}
.t{--c:var(--m);min-width:0;min-height:92px;display:flex;flex-direction:column;gap:3px;padding:9px 11px;background:var(--s);border:1px solid var(--b);border-top:3px solid var(--c);border-radius:10px}
.t i{font:700 10px/1.1 var(--mono);letter-spacing:.08em;text-transform:uppercase;color:var(--c);font-style:normal;margin-bottom:2px}
.t.h i::before{content:"";display:inline-block;width:7px;height:7px;border-radius:50%;background:var(--r);margin:0 6px 0 0;vertical-align:0;box-shadow:0 0 8px var(--r);animation:p 1.8s infinite}
.t b{font-size:14.5px;line-height:1.2;overflow-wrap:anywhere}
.t p{margin:0;font-size:12.5px;line-height:1.3;overflow-wrap:anywhere;color:var(--m)}
.t small{margin-top:auto;padding-top:4px;color:var(--m);font:500 10.5px/1 var(--mono)}
.t.h{--c:var(--r);background:linear-gradient(180deg,var(--rd),var(--s));border-color:rgba(239,68,68,.45)}
.t.s{--c:var(--k)}
.t.a{--c:var(--a)}
.t.q{border-style:dashed;opacity:.8}
.pg{display:grid;grid-template-columns:repeat(auto-fill,minmax(240px,1fr));gap:8px}
.pt{min-width:0;min-height:126px;display:flex;flex-direction:column;gap:6px;padding:11px 12px;background:var(--s);border:1px solid var(--b);border-top:3px solid var(--ac,var(--a));border-radius:10px}
.pt .l{font-size:11px;letter-spacing:.05em}
.pt .bb{margin:0;font-size:14.5px;line-height:1.35;overflow-wrap:anywhere}
.pf{margin-top:auto;display:flex;justify-content:space-between;align-items:flex-end;gap:8px}
.pf .sub{margin:0;line-height:1.35;font-family:var(--mono);font-size:10.5px}
.cd{display:block;color:var(--m);font-size:12px;margin-top:2px}
.fh{float:right;font:600 11px/1 var(--mono);text-transform:none;letter-spacing:0}
.rs{color:var(--m);margin:0 0 10px}
.empty{color:var(--m);border:1px dashed var(--b);border-radius:10px;padding:14px;text-align:center;font-family:var(--mono);font-size:12px;margin:0}
.more{display:inline-block;margin:10px 0 0;font:600 11.5px/1 var(--mono);text-transform:uppercase;letter-spacing:.06em}
.hint{color:var(--m)}
.q{color:var(--r);font-weight:700}
.br{display:flex;justify-content:space-between;align-items:center;gap:10px}
.cf{display:none}
a.mc{font:600 11px/1 var(--mono);text-transform:uppercase;letter-spacing:.05em;color:var(--as);border:1px solid rgba(249,115,22,.45);background:var(--ad);border-radius:7px;padding:5px 9px}
a.mc:hover{text-decoration:none}
.cat{font:700 11px/1 var(--mono);letter-spacing:.1em;color:var(--as);margin:16px 0 4px}
.cat span{color:var(--m);font-weight:500;letter-spacing:0}
.pr{display:grid;grid-template-columns:1fr 30px 1fr;align-items:center}
.pr .c{grid-template-columns:1fr}
.ar{text-align:center;color:var(--as);font:700 18px var(--mono)}
.pin{display:flex;align-items:center;gap:12px;flex-wrap:wrap;background:linear-gradient(90deg,var(--ad),var(--s) 44%);border:1px solid rgba(249,115,22,.38);border-radius:10px;padding:11px 15px;margin:0 0 14px}
.pb{font:700 10px/1 var(--mono);letter-spacing:.08em;background:var(--a);color:#14110f;padding:4px 8px;border-radius:5px;white-space:nowrap}
.ptx{font-size:14px;color:var(--t);flex:1;min-width:180px;overflow-wrap:anywhere}
.pm{font:600 10.5px/1 var(--mono);letter-spacing:.05em;color:var(--as);margin-left:auto;white-space:nowrap}
details.pin{display:block}
details.pin summary{cursor:pointer;list-style:none;display:flex;justify-content:space-between;align-items:center;gap:10px;font:700 11px/1.2 var(--mono);letter-spacing:.08em;text-transform:uppercase;color:var(--as)}
details.pin summary span{color:var(--m);font-weight:600;letter-spacing:0;margin-left:auto}
details.pin summary::-webkit-details-marker{display:none}
details.pin summary::before{content:"▸ ";color:var(--as);margin-right:4px}
details.pin[open] summary::before{content:"▾ "}
.pin p.info-b{margin:10px 0 0;font-size:13.5px;line-height:1.55}
.qs{display:flex;align-items:center;gap:10px;flex-wrap:wrap;padding:10px 14px;margin:0 0 14px;border:1px solid var(--b);border-radius:10px;background:var(--s);font-size:13.5px;color:var(--m)}
.qsb{font:700 10px/1 var(--mono);letter-spacing:.08em;color:var(--as);background:var(--ad);border:1px solid rgba(249,115,22,.35);padding:3px 8px;border-radius:5px}
.qst{flex:1;min-width:180px}
.qs a{font:600 11.5px/1 var(--mono);letter-spacing:.04em;margin-left:auto}
.mt{font:700 9.5px/1 var(--mono);color:var(--as);border:1px solid var(--a);border-radius:5px;padding:2px 5px;margin-left:5px;vertical-align:1px}
.cb{background:transparent;color:var(--m);border:1px solid var(--bh);padding:4px 9px;font:600 10.5px/1 var(--mono);text-transform:uppercase;border-radius:6px;margin-left:6px}
.cb:hover{color:var(--rh);border-color:var(--r);filter:none}
.ch.dk{--d:#14110f;color:#14110f;background:var(--a);border-color:var(--a)}
.ch.dk i{background:#14110f;box-shadow:none}
.desk{background:var(--s);border:1px solid var(--b);border-radius:12px;padding:14px;max-width:560px}
.desk p{margin:0 0 10px}
.desk form{display:flex;gap:8px;flex-wrap:wrap}
.bad{color:var(--rh);font-weight:600}
code{font:12px var(--mono);background:var(--s2);border:1px solid var(--b);border-radius:5px;padding:1px 5px}
footer{padding-bottom:28px;font:500 12px/1 var(--mono)}
footer a{color:var(--m)}
.mpt{cursor:pointer;font:600 11px/1 var(--mono);color:var(--k);border:1px solid var(--b);border-radius:6px;padding:4px 8px;background:var(--s)}
.tctrl{display:flex;flex-wrap:wrap;gap:6px;align-items:center;margin:8px 0}
.tmap{position:relative;width:100%;aspect-ratio:4/3;overflow:hidden;border:1px solid var(--b);border-radius:12px;background:var(--s);margin:8px 0 14px}
.tgrid{display:grid;grid-template-columns:repeat(4,1fr);width:100%;height:100%}
.tgrid img{display:block;width:100%;height:100%;object-fit:cover;filter:invert(1) hue-rotate(180deg) brightness(.86) contrast(.92) sepia(.12)}
html.light .tgrid img{filter:none}
.tovr{position:absolute;inset:0;width:100%;height:100%;pointer-events:none}
.emg,.urg,.asg{font:700 9.5px/1 var(--mono);border-radius:5px;padding:2px 5px;margin-left:5px;vertical-align:1px}
.emg{background:var(--r);color:#fff}
.urg{border:1px solid var(--a);color:var(--as);background:var(--ad)}
.asg{border:1px solid var(--k);color:var(--k);background:var(--ks)}
.asgd{margin-top:6px;font-size:11.5px}
.asgd summary{cursor:pointer;color:var(--k);font:600 10.5px/1 var(--mono);text-transform:uppercase;letter-spacing:.05em}
.asgd form{display:flex;flex-wrap:wrap;gap:4px;margin-top:5px}
.asgd select,.asgd input{padding:4px 6px;font-size:11.5px;min-width:0}
.asgd button{padding:5px 8px;font-size:10.5px}
.sum h2{margin-top:16px}
.sum table{width:100%;border-collapse:collapse;font-size:13px;margin:6px 0 14px}
.sum th,.sum td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--b)}
.gcard{background:var(--s);border:1px solid var(--b);border-radius:12px;padding:12px 14px;margin:10px 0}
.gcard p,.gcard li{margin:5px 0;line-height:1.5}
.gcard ol,.gcard ul{margin:6px 0 0;padding-left:20px}
@media(max-width:920px){.hr{flex-wrap:wrap}.st{flex-wrap:wrap;margin-left:0;width:100%}.deck,.bgrid{grid-template-columns:1fr}.xpgrid{grid-template-columns:1fr}}
@media(max-width:680px){.pr{grid-template-columns:1fr}.c{grid-template-columns:1fr}.ar{transform:rotate(90deg)}.kp,.rleg{grid-template-columns:repeat(2,1fr);gap:8px}.k b{font-size:22px}.tkeys{grid-template-columns:1fr}.rcard{max-width:360px;width:100%;justify-self:center}.rt{font-size:13px}.rt th,.rt td{padding:7px 4px}.pg{grid-template-columns:1fr}.fl.sc{flex-wrap:nowrap;overflow-x:auto;-webkit-overflow-scrolling:touch;scrollbar-width:none;padding-bottom:2px;margin-right:-16px;padding-right:16px}.fl.sc::-webkit-scrollbar{display:none}.fl.sc .fc{flex:none}}
@media(prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}
@media print{body{background:#fff!important;background-image:none!important;color:#000!important}.hb,footer,.back{display:none!important}a{color:#000!important}}
"#;

/// The eight canonical disaster categories, in Triage Rose order (clockwise from the top).
pub const CATEGORIES: [QCode; 8] = [
    QCode::Med,
    QCode::H2o,
    QCode::Pwr,
    QCode::Shl,
    QCode::Sar,
    QCode::Tool,
    QCode::Haz,
    QCode::Com,
];

/// Live (not closed, not quarantined) Needs and Offers in one category.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CategoryTally {
    pub q_code: QCode,
    pub needs: u32,
    pub offers: u32,
    /// Whether any live Need in this category is flagged `Urgency::Emergency`.
    pub has_emergency: bool,
}

impl CategoryTally {
    /// Needs with no offer to cover them.
    pub fn short(&self) -> u32 {
        self.needs.saturating_sub(self.offers)
    }
    /// Offers beyond the needs in this category.
    pub fn spare(&self) -> u32 {
        self.offers.saturating_sub(self.needs)
    }
}

/// Per-category counts shared by the Triage Rose and `GET /rose`, so the chart and the table
/// can never disagree.
pub fn category_tallies(view: &ProjectedView) -> [CategoryTally; 8] {
    let mut tallies = CATEGORIES.map(|q_code| CategoryTally {
        q_code,
        needs: 0,
        offers: 0,
        has_emergency: false,
    });
    for post in view.board_sorted.iter().filter(|p| is_live_post(p)) {
        if let Some(t) = tallies.iter_mut().find(|t| t.q_code == post.q_code) {
            match post.post_kind {
                PostKind::Need => {
                    t.needs += 1;
                    if post.urgency == Urgency::Emergency {
                        t.has_emergency = true;
                    }
                }
                PostKind::Offer => t.offers += 1,
            }
        }
    }
    tallies
}

/// What a category covers, in plain words (shown on `/rose` and the filtered Board).
pub fn qcode_description(q: QCode) -> &'static str {
    match q {
        QCode::Med => "Medicine, first aid, a nurse or doctor, prescriptions",
        QCode::H2o => "Drinking water, filters, containers",
        QCode::Pwr => "Charging, batteries, generators, fuel",
        QCode::Shl => "A place to sleep, blankets, tents, warmth",
        QCode::Sar => "Someone missing or trapped",
        QCode::Tool => "Tools, equipment or hands to help: saws, ladders, a vehicle",
        QCode::Haz => "Danger to report or fix: gas leak, downed power line, fire, flooding",
        QCode::Com => "Reaching people: phones, radios, messages",
        QCode::Custom(_) => "Anything else",
    }
}

/// One-word category label that fits around the Triage Rose.
pub fn qcode_short_name(q: QCode) -> &'static str {
    match q {
        QCode::Sar => "Rescue",
        other => qcode_plain_name(other),
    }
}

/// 3-letter uppercase tactical sector code for the Triage Rose axes (`MED`, `WTR`, `PWR`, etc.).
pub fn qcode_rose_code(q: QCode) -> &'static str {
    match q {
        QCode::Med => "MED",
        QCode::H2o => "WTR",
        QCode::Pwr => "PWR",
        QCode::Shl => "SHL",
        QCode::Sar => "RSC",
        QCode::Tool => "TLS",
        QCode::Haz => "HZD",
        QCode::Com => "COM",
        QCode::Custom(_) => "OTH",
    }
}

/// Render `GET /rose`: the Triage Rose at full size, what its colours mean, a per-category
/// table, and how to tag a post from a stock radio.
pub fn render_rose_page_html(ctx: &PageCtx<'_>, view: &ProjectedView) -> String {
    let tallies = category_tallies(view);
    let mut out = String::with_capacity(4096);
    out.push_str(&page_head_themed("Lantern · Needs vs. Offers", ctx.theme));
    out.push_str(&render_header(ctx, &HubCounts::of(view)));
    let radar_src = match ctx.theme {
        HubTheme::Dark => "/radar.svg",
        HubTheme::Light => "/radar.svg?t=light",
    };
    out.push_str("<main class=w><a class=back href=/>← Overview</a><h2>Needs vs. Offers</h2>");
    out.push_str("<div class=rleg><div class=\"rl rcr\"><i></i><div><b>URGENT</b>Emergency need</div></div><div class=\"rl rgp\"><i></i><div><b>GAP</b>Unmet need</div></div><div class=\"rl rmt\"><i></i><div><b>MATCHED</b>Need + offer</div></div><div class=\"rl rsr\"><i></i><div><b>SURPLUS</b>Spare offer</div></div></div>");
    out.push_str(&format!("<div class=rbig><img class=rad src=\"{radar_src}\" width=352 height=330 alt=\"Needs vs. Offers chart. The table below has the same numbers.\"></div>"));
    out.push_str("<table class=rt id=cats><thead><tr><th>Category</th><th>Needs</th><th>Offers</th><th>Status</th><th>Radio code</th></tr></thead><tbody>");
    for t in &tallies {
        let status = match (t.short(), t.spare()) {
            (0, 0) if t.needs == 0 => "<span class=z>None posted</span>".to_string(),
            (0, 0) => "<span class=ok2>Covered</span>".to_string(),
            (short, _) if short > 0 => format!("<span class=kr>{short} short</span>"),
            (_, spare) => format!("<span class=kk>{spare} spare</span>"),
        };
        let slug = BoardCategory::Rose(t.q_code).slug();
        out.push_str(&format!(
            "<tr><td><a href=\"/board?c={slug}\">{}</a><small class=cd>{}</small></td><td>{}</td><td>{}</td><td>{status}</td><td><code>{}</code></td></tr>",
            html_escape(qcode_plain_name(t.q_code)),
            html_escape(qcode_description(t.q_code)),
            t.needs,
            t.offers,
            t.q_code.mnemonic(),
        ));
    }
    out.push_str("</tbody></table>");
    out.push_str("<div class=desk><p><b>Texting from a MeshCore radio?</b> DM the Hub contact (private) or use <code>#lantern</code>, starting with <code>NEED</code> or <code>OFFER</code>, a code, and details — e.g. <code>NEED H2O urgent 20L</code> or <code>OFFER PWR phone charging</code>. To check in, send <code>SAFE</code>, <code>HELP</code> or <code>EVAC</code> with a short note.</p></div>");
    out.push_str("<p class=more><a href=/matches>See possible matches →</a></p></main>");
    out
}

/// Outer radius of the Triage Rose status rim (SVG units); its highlight reaches `+ 2`.
pub const ROSE_RIM_OUT: f64 = 109.0;
/// Minimum clear space between the rim highlight and the nearest corner of any label.
pub const ROSE_LABEL_GAP: f64 = 6.0;
/// Triage Rose `viewBox` as `(x, y, width, height)`.
pub const ROSE_VIEWBOX: (f64, f64, f64, f64) = (-176.0, -148.0, 352.0, 330.0);
/// Vertical extent of a two-line axis label relative to its anchor `y`.
pub const ROSE_LABEL_Y_SPAN: (f64, f64) = (-9.0, 14.0);

/// Anchor `(x, y, text-anchor)` for axis `i`'s label.
///
/// Top and bottom labels are centred on their axis; every other label is anchored on its inner
/// edge and grows outward. Each is pushed out along its axis just far enough that the label's
/// point nearest the centre clears the rim by [`ROSE_LABEL_GAP`], whatever the word's length.
pub fn rose_label_position(i: usize) -> (f64, f64, &'static str) {
    let rad = (i as f64 * 45.0 - 90.0).to_radians();
    let (dx, dy) = (rad.cos(), rad.sin());
    // Top and bottom labels are centred on their axis (their box spans x = 0); the rest are
    // anchored on their inner edge.
    let (dx, anchor) = if dx.abs() < 1e-6 {
        (0.0, "middle")
    } else if dx > 0.0 {
        (dx, "start")
    } else {
        (dx, "end")
    };
    let clear = ROSE_RIM_OUT + 2.0 + ROSE_LABEL_GAP;
    let (top, bottom) = ROSE_LABEL_Y_SPAN;
    let mut r = ROSE_RIM_OUT;
    loop {
        let (x, y) = (r * dx, r * dy);
        // Nearest point of the label box to the centre: the anchor edge, and the label's
        // vertical span clamped towards y = 0.
        let near_y = 0.0f64.clamp(y + top, y + bottom);
        if x.hypot(near_y) >= clear {
            return (x, y, anchor);
        }
        r += 0.5;
    }
}

/// Render the calibrated Night-Glass 8-sector Triage Rose SVG (default dark theme).
pub fn render_needs_offers_radar_svg(view: &ProjectedView) -> String {
    render_needs_offers_radar_svg_themed(view, HubTheme::Dark)
}

/// Render a zero-JS 8-sector 45° Nightingale Rose (Coxcomb) SVG calibrated for Field Instrument
/// Night Glass (`HubTheme::Dark`) or Braun/OP-1 Daylight (`HubTheme::Light`) across the 8 canonical
/// disaster Q-Codes (`MED`, `H2O`, `PWR`, `SHL`, `SAR`, `TOOL`, `HAZ`, `COM`).
pub fn render_needs_offers_radar_svg_themed(view: &ProjectedView, theme: HubTheme) -> String {
    let tallies = category_tallies(view);
    let needs: [u32; 8] = std::array::from_fn(|i| tallies[i].needs);
    let offers: [u32; 8] = std::array::from_fn(|i| tallies[i].offers);

    let (
        bg,
        ring,
        track,
        matched_fill,
        crit_fill,
        crit_rim,
        gap_fill,
        gap_rim,
        surplus_fill,
        surplus_stroke,
        lbl_crit,
        lbl_gap,
        lbl_surplus,
        lbl_muted,
        hub_bg,
        hub_stroke,
        hub_crit,
        hub_gap,
        hub_ok,
        pill_bg,
        pill_stroke,
    ) = match theme {
        HubTheme::Dark => (
            "#14110f",
            "#2d2621",
            "rgba(255,235,210,0.06)",
            "#38322c",
            "#ef4444",
            "#f87171",
            "#f97316",
            "#fb923c",
            "#1a5c78",
            "#38bdf8",
            "#f87171",
            "#fdba74",
            "#7dd3fc",
            "#9c8f81",
            "#1d1815",
            "#4b4037",
            "#ef4444",
            "#f97316",
            "#38bdf8",
            "#1d1815",
            "#322a24",
        ),
        HubTheme::Light => (
            "#f1ece4",
            "#d5cdc2",
            "rgba(28,22,18,0.07)",
            "#d5cdc2",
            "#d12f23",
            "#d12f23",
            "#ea580c",
            "#ea580c",
            "#bae6fd",
            "#0284c7",
            "#b91c1c",
            "#c2410c",
            "#0369a1",
            "#635a52",
            "#faf7f2",
            "#b8aea2",
            "#d12f23",
            "#ea580c",
            "#0284c7",
            "#faf7f2",
            "#d5cdc2",
        ),
    };

    let step = 45.0f64;
    let gap = 4.2f64;
    let r_core = 24.0f64;
    let r_max = 96.0f64;
    let r_rim_in = 103.0f64;
    let r_rim_out = ROSE_RIM_OUT;

    let max_val = needs
        .iter()
        .chain(offers.iter())
        .copied()
        .max()
        .unwrap_or(0)
        .max(3) as f64;
    let scale = |v: u32| -> f64 { r_core + (v as f64 / max_val) * (r_max - r_core) };

    let polar = |r: f64, deg: f64| -> (f64, f64) {
        let rad = (deg - 90.0).to_radians();
        (r * rad.cos(), r * rad.sin())
    };
    let annular_wedge = |r_in: f64, r_out: f64, a0: f64, a1: f64| -> String {
        let (x0, y0) = polar(r_in, a0);
        let (x1, y1) = polar(r_out, a0);
        let (x2, y2) = polar(r_out, a1);
        let (x3, y3) = polar(r_in, a1);
        let large = if (a1 - a0) > 180.0 { 1 } else { 0 };
        format!(
            "M {x0:.2} {y0:.2} L {x1:.2} {y1:.2} A {r_out:.2} {r_out:.2} 0 {large} 1 {x2:.2} {y2:.2} L {x3:.2} {y3:.2} A {r_in:.2} {r_in:.2} 0 {large} 0 {x0:.2} {y0:.2} Z"
        )
    };

    let mut svg = String::with_capacity(4096);
    svg.push_str(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"-176 -148 352 330\" role=\"img\" aria-label=\"Nightingale Rose chart showing critical deficits, unmet gaps, and surplus offers across 8 community domains\">",
    );
    svg.push_str("<style>text{font-family:ui-monospace,SFMono-Regular,Menlo,monospace}</style>");
    svg.push_str(&format!(
        "<rect x=\"-176\" y=\"-148\" width=\"352\" height=\"330\" fill=\"{bg}\"/>"
    ));

    // Concentric guide rings + subtle outer status track
    for (idx, f) in [0.33f64, 0.66, 1.0].iter().enumerate() {
        let r = r_core + f * (r_max - r_core);
        let dash = if idx == 0 { "none" } else { "2 4" };
        svg.push_str(&format!(
            "<circle cx=\"0\" cy=\"0\" r=\"{r:.1}\" fill=\"none\" stroke=\"{ring}\" stroke-width=\"1\" stroke-dasharray=\"{dash}\"/>"
        ));
    }
    svg.push_str(&format!(
        "<circle cx=\"0\" cy=\"0\" r=\"{:.1}\" fill=\"none\" stroke=\"{track}\" stroke-width=\"{:.1}\"/>",
        (r_rim_in + r_rim_out) / 2.0,
        r_rim_out - r_rim_in
    ));

    let mut total_unmet: u32 = 0;
    let mut any_crit_deficit = false;
    for (i, tally) in tallies.iter().enumerate() {
        let name = tally.q_code.mnemonic();
        let plain = html_escape(qcode_plain_name(tally.q_code));
        let label = html_escape(qcode_short_name(tally.q_code));
        let a_start = (i as f64) * step - step / 2.0 + gap / 2.0;
        let a_end = ((i + 1) as f64) * step - step / 2.0 - gap / 2.0;

        let n = needs[i];
        let o = offers[i];
        let matched = n.min(o);
        let deficit = n.saturating_sub(o);
        let surplus = o.saturating_sub(n);
        let is_crit = deficit > 0 && tally.has_emergency;
        if is_crit {
            any_crit_deficit = true;
        }
        total_unmet += deficit;

        let summary = if is_crit {
            format!("-{deficit} critical")
        } else if deficit > 0 {
            format!("-{deficit} unmet")
        } else if surplus > 0 {
            format!("+{surplus} surplus")
        } else {
            "balanced".to_string()
        };
        svg.push_str(&format!(
            "<g><title>{plain} · {name}: {n} needs, {o} offers ({summary})</title>"
        ));

        let r_matched = scale(matched);
        if matched > 0 {
            svg.push_str(&format!(
                "<path d=\"{}\" fill=\"{matched_fill}\"/>",
                annular_wedge(r_core, r_matched, a_start, a_end)
            ));
        }
        if deficit > 0 {
            let r_need = scale(n);
            let (w_fill, w_rim) = if is_crit {
                (crit_fill, crit_rim)
            } else {
                (gap_fill, gap_rim)
            };
            svg.push_str(&format!(
                "<path d=\"{}\" fill=\"{w_fill}\" fill-opacity=\"0.92\"/>",
                annular_wedge(r_matched, r_need, a_start, a_end)
            ));
            svg.push_str(&format!(
                "<path d=\"{}\" fill=\"{w_rim}\"/>",
                annular_wedge(r_rim_in, r_rim_out + 1.5, a_start, a_end)
            ));
        } else if surplus > 0 {
            let r_offer = scale(o);
            svg.push_str(&format!(
                "<path d=\"{}\" fill=\"{surplus_fill}\" stroke=\"{surplus_stroke}\" stroke-width=\"1.2\"/>",
                annular_wedge(r_matched, r_offer, a_start, a_end)
            ));
            svg.push_str(&format!(
                "<path d=\"{}\" fill=\"{surplus_stroke}\"/>",
                annular_wedge(r_rim_in + 1.0, r_rim_out, a_start, a_end)
            ));
        }

        let (lx, ly, anchor) = rose_label_position(i);
        let (label_color, delta_opt) = if is_crit {
            (lbl_crit, Some(format!("-{deficit}")))
        } else if deficit > 0 {
            (lbl_gap, Some(format!("-{deficit}")))
        } else if surplus > 0 {
            (lbl_surplus, Some(format!("+{surplus}")))
        } else {
            (lbl_muted, None)
        };
        if let Some(delta) = delta_opt {
            svg.push_str(&format!(
                "<text x=\"{lx:.1}\" y=\"{:.1}\" text-anchor=\"{anchor}\" dominant-baseline=\"middle\" fill=\"{label_color}\" font-size=\"10.5\" font-weight=\"700\">{label}</text><text x=\"{lx:.1}\" y=\"{:.1}\" text-anchor=\"{anchor}\" dominant-baseline=\"middle\" fill=\"{label_color}\" font-size=\"9.5\" font-weight=\"700\">{delta}</text></g>",
                ly - 3.0,
                ly + 9.0
            ));
        } else {
            svg.push_str(&format!(
                "<text x=\"{lx:.1}\" y=\"{ly:.1}\" text-anchor=\"{anchor}\" dominant-baseline=\"middle\" fill=\"{label_color}\" font-size=\"10\" font-weight=\"600\">{label}</text></g>"
            ));
        }
    }

    // Center instrument hub showing plain SHORT count (no zero-padding).
    let hub_fill = if any_crit_deficit {
        hub_crit
    } else if total_unmet > 0 {
        hub_gap
    } else {
        hub_ok
    };
    svg.push_str(&format!(
        "<circle cx=\"0\" cy=\"0\" r=\"{r_core:.0}\" fill=\"{hub_bg}\" stroke=\"{hub_stroke}\" stroke-width=\"1.4\"/><text x=\"0\" y=\"-4\" text-anchor=\"middle\" dominant-baseline=\"middle\" fill=\"{hub_fill}\" font-size=\"17\" font-weight=\"800\">{total_unmet}</text><text x=\"0\" y=\"9.5\" text-anchor=\"middle\" dominant-baseline=\"middle\" fill=\"{lbl_muted}\" font-size=\"6.8\" font-weight=\"700\" letter-spacing=\"0.8\">SHORT</text>"
    ));

    // Bottom 3-pill legend (URGENT / GAP / SURPLUS)
    svg.push_str(&format!(
        "<rect x=\"-155\" y=\"150\" width=\"98\" height=\"24\" rx=\"6\" fill=\"{pill_bg}\" stroke=\"{pill_stroke}\"/><circle cx=\"-123\" cy=\"162\" r=\"3.2\" fill=\"{hub_crit}\"/><text x=\"-113\" y=\"163\" dominant-baseline=\"middle\" fill=\"{lbl_crit}\" font-size=\"9.5\" font-weight=\"600\" letter-spacing=\"0.8\">URGENT</text>"
    ));
    svg.push_str(&format!(
        "<rect x=\"-49\" y=\"150\" width=\"98\" height=\"24\" rx=\"6\" fill=\"{pill_bg}\" stroke=\"{pill_stroke}\"/><circle cx=\"-14\" cy=\"162\" r=\"3.2\" fill=\"{hub_gap}\"/><text x=\"-4\" y=\"163\" dominant-baseline=\"middle\" fill=\"{lbl_gap}\" font-size=\"9.5\" font-weight=\"600\" letter-spacing=\"0.8\">GAP</text>"
    ));
    svg.push_str(&format!(
        "<rect x=\"57\" y=\"150\" width=\"98\" height=\"24\" rx=\"6\" fill=\"{pill_bg}\" stroke=\"{pill_stroke}\"/><circle cx=\"77\" cy=\"162\" r=\"3.2\" fill=\"{hub_ok}\"/><text x=\"87\" y=\"163\" dominant-baseline=\"middle\" fill=\"{lbl_surplus}\" font-size=\"9.5\" font-weight=\"600\" letter-spacing=\"0.8\">SURPLUS</text>"
    ));
    svg.push_str("</svg>");
    svg
}

/// Whether a post is still on the board for the radar and Close button (not Closed, not Quarantined).
fn is_live_post(post: &PostView) -> bool {
    post.trust != TrustBadge::Quarantined && !matches!(post.lifecycle, PostLifecycleView::Closed)
}

/// Whether a post can take part in a possible match: still `Open` (no responder yet) and verified.
/// Includes `QCode::NONE` ("Other") so uncategorized Needs and Offers still surface on `/matches`.
fn is_matchable_post(post: &PostView) -> bool {
    post.trust == TrustBadge::Verified
        && post.lifecycle == PostLifecycleView::Open
        && matches!(post.task_state, TaskState::Unassigned | TaskState::Hold)
}

/// One Q-Code category holding at least one matchable `Need` **and** one matchable `Offer`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchGroup<'a> {
    pub q_code: QCode,
    pub needs: Vec<&'a PostView>,
    pub offers: Vec<&'a PostView>,
}

/// Group open Needs and Offers that share a Q-Code into possible matches.
///
/// Pure projection over the committed view. Groups are ordered by Q-Code byte; posts keep the
/// view's board order (unanswered NEED first). Drives the header chip, `GET /matches`, the
/// `⇄ MATCH` card badge, and the radar axis highlight.
pub fn match_groups(view: &ProjectedView) -> Vec<MatchGroup<'_>> {
    let mut by_code: BTreeMap<u8, MatchGroup<'_>> = BTreeMap::new();
    for post in view.board_sorted.iter().filter(|p| is_matchable_post(p)) {
        let group = by_code
            .entry(post.q_code.to_byte())
            .or_insert_with(|| MatchGroup {
                q_code: post.q_code,
                needs: Vec::new(),
                offers: Vec::new(),
            });
        match post.post_kind {
            PostKind::Need => group.needs.push(post),
            PostKind::Offer => group.offers.push(post),
        }
    }
    by_code
        .into_values()
        .filter(|g| !g.needs.is_empty() && !g.offers.is_empty())
        .collect()
}

/// Q-Code bytes that currently have a possible match.
pub fn matched_need_offer_codes(view: &ProjectedView) -> BTreeSet<u8> {
    match_groups(view)
        .iter()
        .map(|g| g.q_code.to_byte())
        .collect()
}

/// Plain-language category name for non-technical guests (`H2O` -> `Water`).
pub fn qcode_plain_name(q: QCode) -> &'static str {
    match q {
        QCode::Med => "Medical",
        QCode::H2o => "Water",
        QCode::Pwr => "Power",
        QCode::Shl => "Shelter",
        QCode::Sar => "Search & rescue",
        QCode::Tool => "Tools",
        QCode::Haz => "Hazard",
        QCode::Com => "Comms",
        QCode::Custom(_) => "Other",
    }
}

/// Render `GET /matches`: possible Need/Offer pairs grouped by category (zero JS).
pub fn render_matches_html(ctx: &PageCtx<'_>, view: &ProjectedView) -> String {
    let empty_dirs = BTreeMap::new();
    render_matches_page_with_directions(ctx, view, &empty_dirs, "")
}

/// Render `GET /matches` together with Desk **Lock Match & Notify** controls, active locked matches,
/// and Desk coordination directions (zero JS).
fn render_matches_page_with_directions(
    ctx: &PageCtx<'_>,
    view: &ProjectedView,
    directions: &BTreeMap<(PeerId, u8, u32, u32), String>,
    query: &str,
) -> String {
    let petnames = ctx.petnames;
    let groups = match_groups(view);
    let mut out = String::with_capacity(3072);
    out.push_str(&page_head_themed("Lantern · Matches", ctx.theme));
    out.push_str(&render_header(ctx, &HubCounts::of(view)));
    let needs: usize = groups.iter().map(|g| g.needs.len()).sum();
    out.push_str("<main class=w>");
    if query.contains("notice=matched_dm") {
        out.push_str(
            "<div class=nt>✓ Match locked &amp; private radio DM(s) queued for delivery.</div>",
        );
    } else if query.contains("notice=matched") {
        out.push_str(
            "<div class=nt>✓ Match locked and removed from the available offer pool.</div>",
        );
    } else if query.contains("notice=unlocked") {
        out.push_str("<div class=nt>✓ Post unlocked and returned to the open pool.</div>");
    }
    out.push_str(&format!(
        "<a class=back href=/>← Overview</a><h2>Possible matches <span>{needs}</span></h2><p class=hint>Someone nearby may already have what's needed. Desk staff can lock a match to claim the offer out of the pool and notify both parties.</p>"
    ));
    if groups.is_empty() {
        out.push_str("<div class=c style=\"--ac:var(--m)\"><div class=l>none yet</div><div class=sub>Matches appear when an open unmatched Need and Offer share a category.</div></div>");
    }
    let post_key_str = |p: &PostView| -> String {
        format!(
            "{}:{}:{}:{}",
            hex::encode(&p.key.author.0[..8]),
            p.key.slot,
            p.slot_inc,
            p.slot_seq
        )
    };
    let side = |posts: &[&PostView], kind: &str, ac: &str| -> String {
        posts
            .iter()
            .map(|p| {
                let mut meta_parts: Vec<String> = Vec::new();
                if !p.contact.is_empty() {
                    meta_parts.push(format!("Contact: {}", html_escape(&p.contact)));
                }
                if !p.place.is_empty() {
                    meta_parts.push(html_escape(&p.place));
                }
                meta_parts.push(html_escape(&short_peer(&p.key.author, petnames)));
                meta_parts.push(age_word(p.clock));
                format!(
                    "<div class=c style=\"--ac:{ac}\"><div class=l>{kind}</div><div>{}<div class=sub>{}</div></div></div>",
                    html_escape(&p.body),
                    meta_parts.join(" · "),
                )
            })
            .collect()
    };
    let is_desk = ctx.rights.viewer == Viewer::Desk;
    let csrf_esc = html_escape(ctx.csrf_nonce);
    for g in &groups {
        let cat_head = if g.q_code == QCode::NONE {
            "OTHER".to_string()
        } else {
            format!(
                "{} · {}",
                html_escape(&qcode_plain_name(g.q_code).to_uppercase()),
                g.q_code.mnemonic()
            )
        };
        out.push_str(&format!(
            "<div class=cat>{cat_head} <span>{} · {}</span></div><div class=pr><div>{}</div><div class=ar>⇄</div><div>{}</div></div>",
            plural(g.needs.len(), "need", "needs"),
            plural(g.offers.len(), "offer", "offers"),
            side(&g.needs, "NEED", "var(--r)"),
            side(&g.offers, "OFFER", "var(--k)"),
        ));
        if is_desk {
            let need_opts: String = g
                .needs
                .iter()
                .map(|p| {
                    format!(
                        "<option value=\"{}\">NEED: {}</option>",
                        post_key_str(p),
                        html_escape(&truncate_utf8(&p.body, 36))
                    )
                })
                .collect();
            let offer_opts: String = g
                .offers
                .iter()
                .map(|p| {
                    format!(
                        "<option value=\"{}\">OFFER: {}</option>",
                        post_key_str(p),
                        html_escape(&truncate_utf8(&p.body, 36))
                    )
                })
                .collect();
            let default_unit = html_escape(ctx.coordinator_name.unwrap_or(""));
            out.push_str(&format!(
                "<form class=desk method=post action=/match-claim style=\"margin-top:8px\"><input type=hidden name=csrf value=\"{csrf_esc}\"><div class=flw><label>Need<select name=need>{need_opts}</select></label><label>Offer to lock<select name=offer>{offer_opts}</select></label><label>Runner / Unit<input name=unit maxlength=16 placeholder=\"e.g. Runner Sam\" value=\"{default_unit}\"></label></div><div class=flw><label style=\"flex:2\">Direction for both parties (sent via private radio DM &amp; phone banner)<input name=direction maxlength=80 placeholder=\"e.g. Meet at Bunker north door\"></label><label style=\"display:flex;align-items:center;gap:6px;font-size:12px\"><input type=checkbox name=keep_offer value=1 style=\"width:auto\"> Keep offer open (bulk)</label><button class=btn-k>Lock Match &amp; Notify</button></div></form>"
            ));
        }
    }

    // Active locked / dispatched matches (so Desk and guests see what's in flight, and Desk can unlock).
    let locked: Vec<&PostView> = view
        .board_sorted
        .iter()
        .filter(|p| {
            p.trust == TrustBadge::Verified
                && p.lifecycle == PostLifecycleView::Open
                && matches!(p.task_state, TaskState::Matched | TaskState::Assigned)
        })
        .collect();
    if !locked.is_empty() {
        out.push_str(&format!(
            "<h2 style=\"margin-top:24px\">Locked &amp; Dispatched <span>{}</span></h2>",
            locked.len()
        ));
        for p in locked {
            let kind = if p.post_kind == PostKind::Need {
                "NEED"
            } else {
                "OFFER"
            };
            let ac = if p.post_kind == PostKind::Need {
                "var(--r)"
            } else {
                "var(--k)"
            };
            let cat = html_escape(qcode_plain_name(p.q_code));
            let pk = (p.key.author, p.key.slot, p.slot_inc, p.slot_seq);
            let dir_html = directions
                .get(&pk)
                .map(|d| format!(" · <b>Direction:</b> {}", html_escape(d)))
                .unwrap_or_default();
            let unit_html = if p.assigned_unit.is_empty() {
                String::new()
            } else {
                format!(" · Assigned: {}", html_escape(&p.assigned_unit))
            };
            let unlock_btn = if is_desk {
                format!(
                    "<form method=post action=/assign style=\"display:inline;margin-left:8px\"><input type=hidden name=csrf value=\"{csrf_esc}\"><input type=hidden name=k value=\"{}\"><input type=hidden name=state value=unassigned><input type=hidden name=back value=matches><button class=btn-s>Unlock</button></form>",
                    post_key_str(p)
                )
            } else {
                String::new()
            };
            out.push_str(&format!(
                "<div class=c style=\"--ac:{ac}\"><div class=l>{kind} · {cat} · MATCHED</div><div>{}<div class=sub>{}{unit_html}{dir_html}{unlock_btn}</div></div></div>",
                html_escape(&p.body),
                html_escape(&short_peer(&p.key.author, petnames)),
            ));
        }
    }
    out.push_str("</main>");
    out
}

/// Render a zero-JS personal match alert banner on `GET /` for a shelter guest's Wi-Fi phone
/// whenever one of their own posts (`post_owners`) has been locked/matched by Desk.
fn render_owner_matched_banner(
    view: &ProjectedView,
    self_id: PeerId,
    owners: &PostOwners,
    directions: &BTreeMap<(PeerId, u8, u32, u32), String>,
    browser_fp: &Fingerprint,
) -> String {
    let mut out = String::new();
    for p in &view.board_sorted {
        if p.lifecycle != PostLifecycleView::Open
            || !matches!(p.task_state, TaskState::Matched | TaskState::Assigned)
        {
            continue;
        }
        if p.key.author != self_id || !owners.owns(p.key.slot, p.slot_inc, p.slot_seq, *browser_fp)
        {
            continue;
        }
        let kind_word = if p.post_kind == PostKind::Need {
            "need"
        } else {
            "offer"
        };
        let cat = html_escape(qcode_plain_name(p.q_code));
        let unit = if p.assigned_unit.is_empty() {
            String::new()
        } else {
            format!(" · Assigned: {}", html_escape(&p.assigned_unit))
        };
        let pk = (p.key.author, p.key.slot, p.slot_inc, p.slot_seq);
        let dir = directions
            .get(&pk)
            .map(|d| format!(" · Direction: <b>{}</b>", html_escape(d)))
            .unwrap_or_default();
        out.push_str(&format!(
            "<div class=nt>✓ MATCHED — Your {cat} {kind_word} (&ldquo;{}&rdquo;) is matched{unit}{dir}</div>",
            html_escape(&truncate_utf8(&p.body, 36)),
        ));
    }
    out
}

/// Render one Mutual-Aid Board tile (shared by `GET /` and `GET /board`, inside a `.pg` grid).
fn render_board_card(
    post: &PostView,
    petnames: &BTreeMap<PeerId, String>,
    matched: &BTreeSet<u8>,
    rights: &CloseRights<'_>,
    csrf_nonce: &str,
) -> String {
    let kind = match post.post_kind {
        PostKind::Need => "NEED",
        PostKind::Offer => "OFFER",
    };
    let q = if post.q_code == QCode::NONE {
        String::new()
    } else {
        format!(" · {}", html_escape(qcode_plain_name(post.q_code)))
    };
    let badge = if is_matchable_post(post) && matched.contains(&post.q_code.to_byte()) {
        "<a class=mt href=/matches>⇄ MATCH</a>"
    } else {
        ""
    };
    let urg_badge = match post.urgency {
        Urgency::Emergency => "<span class=emg>EMERGENCY</span>",
        Urgency::Urgent => "<span class=urg>URGENT</span>",
        Urgency::Standard => "",
    };
    let assign_badge = match post.task_state {
        TaskState::Assigned if !post.assigned_unit.is_empty() => {
            format!(
                "<span class=asg>{}</span>",
                html_escape(&post.assigned_unit)
            )
        }
        TaskState::Matched => "<span class=asg>MATCHED</span>".to_string(),
        TaskState::Hold => "<span class=urg>HOLD</span>".to_string(),
        TaskState::Done => "<span class=asg>DONE</span>".to_string(),
        _ => String::new(),
    };
    let place_line = match (post.place.is_empty(), post.contact.is_empty()) {
        (true, true) => String::new(),
        (false, true) => format!("<div class=sub>{}</div>", html_escape(&post.place)),
        (true, false) => format!(
            "<div class=sub>Contact: {}</div>",
            html_escape(&post.contact)
        ),
        (false, false) => format!(
            "<div class=sub>{} · Contact: {}</div>",
            html_escape(&post.place),
            html_escape(&post.contact)
        ),
    };
    let (life, ac) = match &post.lifecycle {
        PostLifecycleView::Open => (
            if post.confirmed {
                "Open · Confirmed".to_string()
            } else {
                "Open".to_string()
            },
            if post.urgency == Urgency::Emergency {
                "#e05246"
            } else if post.post_kind == PostKind::Need {
                "var(--r)"
            } else {
                "var(--k)"
            },
        ),
        PostLifecycleView::Answered(resps) => {
            let names: Vec<String> = resps
                .iter()
                .map(|p| html_escape(&short_peer(p, petnames)))
                .collect();
            (format!("Answered by {}", names.join(", ")), "var(--a)")
        }
        PostLifecycleView::Closed => ("Closed".to_string(), "var(--m)"),
    };
    let body = html_escape(&post.body);
    let target_k = format!(
        "{}:{}:{}:{}",
        hex::encode(&post.key.author.0[..8]),
        post.key.slot,
        post.slot_inc,
        post.slot_seq,
    );
    let close_btn = if rights.may_close(post) {
        format!("<button class=cb form=cl name=k value=\"{target_k}\">Close</button>")
    } else {
        String::new()
    };
    let assign_drawer = if rights.viewer == Viewer::Desk
        && !matches!(post.lifecycle, PostLifecycleView::Closed)
        && post.trust != TrustBadge::Quarantined
    {
        let csrf_esc = html_escape(csrf_nonce);
        let unit_val = html_escape(&post.assigned_unit);
        format!(
            "<details class=asgd><summary>Assign / Confirm</summary><form method=post action=/assign><input type=hidden name=csrf value=\"{csrf_esc}\"><input type=hidden name=k value=\"{target_k}\"><input type=hidden name=confirmed value=1><select name=state aria-label=Status><option value=assigned>Assigned</option><option value=matched>Matched</option><option value=hold>Hold</option><option value=done>Done</option><option value=unassigned>Unassigned</option></select><input name=unit placeholder=Unit maxlength=16 value=\"{unit_val}\"><label style=\"font-size:11px\"><input type=checkbox name=keep_open value=1> Keep post open</label><button>Save</button></form></details>"
        )
    } else {
        String::new()
    };
    let data_k = if post.post_kind == PostKind::Offer {
        "off"
    } else if matches!(post.urgency, Urgency::Emergency | Urgency::Urgent) {
        "urg"
    } else {
        "std"
    };
    format!(
        "<div class=pt data-k={data_k} style=\"--ac:{ac}\"><div class=l>{kind}{q}{badge}{urg_badge}{assign_badge}</div><p class=bb>{body}</p>{place_line}<div class=pf><div class=sub>{life}<br>{} · {}</div>{close_btn}</div>{assign_drawer}</div>",
        // Every web and stock-radio post is signed by this Hub on someone's behalf, so the
        // signature only vouches for the Hub, not the person (`#13`).
        if post.key.author == rights.hub_id && post.trust == TrustBadge::Verified {
            "Posted at this Hub"
        } else {
            format_trust(post.trust)
        },
        age_word(post.clock),
    )
}

/// Parsed zero-JS tile-map viewport (`4 × 3` grid of `256×256` tiles = `1024×768`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TileViewport {
    pub z: u8,
    pub min_z: u8,
    pub max_z: u8,
    /// Top-left tile X index of the 4×3 grid.
    pub x0: u32,
    /// Top-left tile Y index of the 4×3 grid.
    pub y0: u32,
    /// Optional Hub center `(lat_deg, lon_deg)` from `center.txt`.
    pub hub_center: Option<(f64, f64)>,
}

/// Strictly parse `/tile/<z>/<x>/<y>.png` (integer-only, zero path traversal).
pub fn parse_tile_path(path: &str) -> Option<(u8, u32, u32)> {
    let rest = path.strip_prefix("/tile/")?.strip_suffix(".png")?;
    let mut parts = rest.split('/');
    let z: u8 = parts.next()?.parse().ok()?;
    let x: u32 = parts.next()?.parse().ok()?;
    let y: u32 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || z > 18 {
        return None;
    }
    let max_coord = 1u32.checked_shl(u32::from(z))?;
    if x >= max_coord || y >= max_coord {
        return None;
    }
    Some((z, x, y))
}

/// Standard Slippy-Map Web Mercator projection (`lat/lon` degrees -> fractional tile `(x, y)`).
pub fn lat_lon_to_tile_xy(lat_deg: f64, lon_deg: f64, z: u8) -> (f64, f64) {
    let n = (1u64 << u32::from(z.min(18))) as f64;
    let lat_rad = lat_deg.clamp(-85.0511, 85.0511).to_radians();
    let x = (lon_deg + 180.0) / 360.0 * n;
    let y = (1.0 - (lat_rad.tan() + 1.0 / lat_rad.cos()).ln() / std::f64::consts::PI) / 2.0 * n;
    (x, y)
}

fn read_tile_center(dir: &Path) -> Option<(f64, f64, u8)> {
    let raw = fs::read_to_string(dir.join("center.txt")).ok()?;
    let mut it = raw.split_whitespace();
    let lat: f64 = it.next()?.parse().ok()?;
    let lon: f64 = it.next()?.parse().ok()?;
    let z: u8 = it.next().and_then(|s| s.parse().ok()).unwrap_or(13).min(18);
    if (-85.0511..=85.0511).contains(&lat) && (-180.0..=180.0).contains(&lon) {
        Some((lat, lon, z))
    } else {
        None
    }
}

/// Resolve the `4×3` tile viewport from optional `?z=&x=&y=` query params and `<dir>/center.txt`,
/// clamping zoom strictly to the numeric zoom directories actually present on disk.
pub fn resolve_tile_viewport(dir: &Path, query: &str) -> Option<TileViewport> {
    if !dir.is_dir() {
        return None;
    }
    let mut min_z = u8::MAX;
    let mut max_z = 0u8;
    let mut first_tile: Option<(u8, u32, u32)> = None;
    if let Ok(z_entries) = fs::read_dir(dir) {
        for ze in z_entries.flatten() {
            if ze.path().is_dir()
                && let Ok(z) = ze.file_name().to_string_lossy().parse::<u8>()
                && (1..=18).contains(&z)
            {
                min_z = min_z.min(z);
                max_z = max_z.max(z);
                if first_tile.is_none()
                    && let Ok(x_entries) = fs::read_dir(ze.path())
                {
                    for xe in x_entries.flatten() {
                        if let Ok(x) = xe.file_name().to_string_lossy().parse::<u32>()
                            && let Ok(y_entries) = fs::read_dir(xe.path())
                        {
                            for ye in y_entries.flatten() {
                                let name = ye.file_name();
                                let ns = name.to_string_lossy();
                                if let Some(ys) = ns.strip_suffix(".png")
                                    && let Ok(y) = ys.parse::<u32>()
                                {
                                    first_tile =
                                        Some((z, x.saturating_sub(1), y.saturating_sub(1)));
                                    break;
                                }
                            }
                        }
                        if first_tile.is_some() {
                            break;
                        }
                    }
                }
            }
        }
    }
    if min_z > max_z {
        return None;
    }

    let center = read_tile_center(dir);
    let (def_z, def_x0, def_y0, hub_center) = if let Some((lat, lon, z)) = center {
        let cz = z.clamp(min_z, max_z);
        let (fx, fy) = lat_lon_to_tile_xy(lat, lon, cz);
        let x0 = (fx.floor() as u32).saturating_sub(2);
        let y0 = (fy.floor() as u32).saturating_sub(1);
        (cz, x0, y0, Some((lat, lon)))
    } else {
        let (z, x0, y0) = first_tile?;
        (z, x0, y0, None)
    };

    let mut z = def_z;
    let mut x0 = def_x0;
    let mut y0 = def_y0;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            match k {
                "z" => {
                    if let Ok(pz) = v.parse::<u8>() {
                        z = pz.clamp(min_z, max_z);
                    }
                }
                "x" => {
                    if let Ok(px) = v.parse::<u32>() {
                        x0 = px;
                    }
                }
                "y" => {
                    if let Ok(py) = v.parse::<u32>() {
                        y0 = py;
                    }
                }
                _ => {}
            }
        }
    }
    let max_coord = (1u32 << u32::from(z)).saturating_sub(1);
    x0 = x0.min(max_coord.saturating_sub(3));
    y0 = y0.min(max_coord.saturating_sub(2));
    Some(TileViewport {
        z,
        min_z,
        max_z,
        x0,
        y0,
        hub_center,
    })
}

/// Parse `"lat, lon"` or `"lat lon"` into a validated [`GeoPoint`].
pub fn parse_geo_coords(raw: &str) -> Option<GeoPoint> {
    let cleaned = raw.replace(',', " ");
    let mut parts = cleaned.split_whitespace();
    let lat: f64 = parts.next()?.parse().ok()?;
    let lon: f64 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || !lat.is_finite() || !lon.is_finite() {
        return None;
    }
    GeoPoint::new((lat * 1e5).round() as i32, (lon * 1e5).round() as i32)
}

/// Render `GET /map`: optional read-only zero-JS offline `4×3` pan/zoom reference map
/// (when `--map-tiles` is configured) with any GPS-tagged items overlaid cleanly.
pub fn render_map_page_html(
    ctx: &PageCtx<'_>,
    view: &ProjectedView,
    tile_vp: Option<TileViewport>,
) -> String {
    let counts = HubCounts::of(view);
    let mut out = String::with_capacity(6144);
    out.push_str(&page_head_themed("Local Area Map · Lantern", ctx.theme));
    out.push_str(&render_header(ctx, &counts));
    out.push_str("<main class=\"w sum\"><a class=back href=/>← Overview</a>");
    if let Some(vp) = tile_vp {
        let z_in = vp.z.saturating_add(1).min(vp.max_z);
        let x_in = (vp.x0 + 2).saturating_mul(2).saturating_sub(2);
        let y_in = (vp.y0 + 1).saturating_mul(2).saturating_sub(1);
        let z_out = vp.z.saturating_sub(1).max(vp.min_z);
        let x_out = ((vp.x0 + 2) / 2).saturating_sub(2);
        let y_out = vp.y0.div_ceil(2).saturating_sub(1);
        let x_w = vp.x0.saturating_sub(1);
        let x_e = vp.x0.saturating_add(1);
        let y_n = vp.y0.saturating_sub(1);
        let y_s = vp.y0.saturating_add(1);

        let zoom_in_btn = if vp.z < vp.max_z {
            format!("<a class=mpt href=\"/map?z={z_in}&amp;x={x_in}&amp;y={y_in}\">+ Zoom in</a>")
        } else {
            "<span class=mpt style=\"opacity:.45;cursor:default\">+ Zoom in</span>".to_string()
        };
        let zoom_out_btn = if vp.z > vp.min_z {
            format!(
                "<a class=mpt href=\"/map?z={z_out}&amp;x={x_out}&amp;y={y_out}\">− Zoom out</a>"
            )
        } else {
            "<span class=mpt style=\"opacity:.45;cursor:default\">− Zoom out</span>".to_string()
        };

        out.push_str(&format!(
            "<h2>Local Area Map · {} <span>Offline Tiles · Z{} (Z{}–Z{})</span></h2>\
<nav class=tctrl aria-label=\"Map controls\">\
{zoom_in_btn}{zoom_out_btn}\
<a class=mpt href=\"/map?z={}&amp;x={x_w}&amp;y={}\">← W</a>\
<a class=mpt href=\"/map?z={}&amp;x={}&amp;y={y_n}\">↑ N</a>\
<a class=mpt href=\"/map?z={}&amp;x={}&amp;y={y_s}\">↓ S</a>\
<a class=mpt href=\"/map?z={}&amp;x={x_e}&amp;y={}\">→ E</a>\
<a class=mpt href=/map>⌖ Center</a>\
</nav><div class=tmap><div class=tgrid>",
            html_escape(ctx.channel_name),
            vp.z,
            vp.min_z,
            vp.max_z,
            vp.z,
            vp.y0,
            vp.z,
            vp.x0,
            vp.z,
            vp.x0,
            vp.z,
            vp.y0,
        ));
        for dy in 0..3u32 {
            for dx in 0..4u32 {
                let tx = vp.x0 + dx;
                let ty = vp.y0 + dy;
                out.push_str(&format!(
                    "<img src=\"/tile/{}/{tx}/{ty}.png\" alt=\"\" width=256 height=256>",
                    vp.z
                ));
            }
        }
        out.push_str(
            "</div><svg class=tovr xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 1024 768\">",
        );
        let project = |lat: f64, lon: f64| -> Option<(f64, f64)> {
            let (fx, fy) = lat_lon_to_tile_xy(lat, lon, vp.z);
            let px = (fx - vp.x0 as f64) * 256.0;
            let py = (fy - vp.y0 as f64) * 256.0;
            if (0.0..=1024.0).contains(&px) && (0.0..=768.0).contains(&py) {
                Some((px, py))
            } else {
                None
            }
        };
        if let Some((hlat, hlon)) = vp.hub_center
            && let Some((hx, hy)) = project(hlat, hlon)
        {
            let hlbl = html_escape(ctx.channel_name);
            out.push_str(&format!(
                "<g transform=\"translate({hx:.1},{hy:.1})\"><circle r=\"16\" fill=\"rgba(92,164,234,0.28)\" stroke=\"#5ca4ea\" stroke-width=\"2\"/><circle r=\"6\" fill=\"#5ca4ea\" stroke=\"#fff\" stroke-width=\"2\"/><text x=\"12\" y=\"4\" fill=\"#fff\" stroke=\"#110e0b\" stroke-width=\"3\" paint-order=\"stroke\" font-family=\"monospace\" font-size=\"13\" font-weight=\"700\">{hlbl} (HUB)</text></g>"
            ));
        }
        for p in view.board_sorted.iter().filter(|p| {
            p.lifecycle != PostLifecycleView::Closed && p.trust != TrustBadge::Quarantined
        }) {
            if let Some(g) = p.geo
                && let Some((px, py)) =
                    project(f64::from(g.lat_e5) / 1e5, f64::from(g.lon_e5) / 1e5)
            {
                let fill = match (p.post_kind, p.urgency) {
                    (_, Urgency::Emergency) => "#e05246",
                    (PostKind::Need, _) => "#e8833a",
                    (PostKind::Offer, _) => "#5ca4ea",
                };
                let lbl = html_escape(if !p.place.is_empty() {
                    &p.place
                } else {
                    p.q_code.mnemonic()
                });
                out.push_str(&format!(
                    "<g transform=\"translate({px:.1},{py:.1})\"><circle r=\"13\" fill=\"rgba(0,0,0,0.35)\" stroke=\"{fill}\" stroke-width=\"2\"/><circle r=\"5.5\" fill=\"{fill}\" stroke=\"#fff\" stroke-width=\"1.5\"/><text x=\"11\" y=\"4\" fill=\"#fff\" stroke=\"#110e0b\" stroke-width=\"3\" paint-order=\"stroke\" font-family=\"monospace\" font-size=\"12\" font-weight=\"700\">{lbl}</text></g>"
                ));
            }
        }
        for t in &view.teams_sorted {
            if let Some(g) = t.geo
                && let Some((px, py)) =
                    project(f64::from(g.lat_e5) / 1e5, f64::from(g.lon_e5) / 1e5)
            {
                let fill = if t.status == WelfareStatus::Help {
                    "#e05246"
                } else {
                    "#5ca4ea"
                };
                let cs = html_escape(&t.callsign);
                out.push_str(&format!(
                    "<g transform=\"translate({px:.1},{py:.1})\"><rect x=\"-7\" y=\"-7\" width=\"14\" height=\"14\" rx=\"3\" fill=\"{fill}\" stroke=\"#fff\" stroke-width=\"1.8\"/><text x=\"12\" y=\"4\" fill=\"#fff\" stroke=\"#110e0b\" stroke-width=\"3\" paint-order=\"stroke\" font-family=\"monospace\" font-size=\"12\" font-weight=\"700\">{cs} ({})</text></g>",
                    t.headcount
                ));
            }
        }
        out.push_str("</svg></div>");
    } else {
        out.push_str(&format!(
            "<h2>Local Area Map · {}</h2><p class=empty>No offline map tiles configured on this Hub. Start Lantern with <code>--map-tiles &lt;dir&gt;</code> (or check <a href=/info>Info &amp; files</a> for static maps).</p>",
            html_escape(ctx.channel_name)
        ));
    }

    if !view.teams_sorted.is_empty() {
        out.push_str("<h2>Field Teams on Map</h2><table><thead><tr><th>Team</th><th>People</th><th>Sector</th><th>Status</th></tr></thead><tbody>");
        for t in &view.teams_sorted {
            let st = match t.status {
                WelfareStatus::Help => "NEED HELP",
                WelfareStatus::Safe => "Safe",
                WelfareStatus::Away => "Evac",
            };
            out.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{st}</td></tr>",
                html_escape(&t.callsign),
                t.headcount,
                html_escape(&t.sector),
            ));
        }
        out.push_str("</tbody></table>");
    }

    out.push_str("<h2>Mapped Needs &amp; Offers</h2><table><thead><tr><th>Urgency</th><th>Category</th><th>Place / Details</th><th>Assigned</th></tr></thead><tbody>");
    for p in view
        .board_sorted
        .iter()
        .filter(|p| p.lifecycle != PostLifecycleView::Closed && p.trust != TrustBadge::Quarantined)
    {
        let urg = match (p.post_kind, p.urgency) {
            (PostKind::Offer, _) => "Offer",
            (_, Urgency::Emergency) => "Emergency",
            (_, Urgency::Urgent) => "Urgent",
            (_, Urgency::Standard) => "Standard",
        };
        let place = if p.place.is_empty() {
            html_escape(&p.body)
        } else {
            format!(
                "<b>{}</b> — {}",
                html_escape(&p.place),
                html_escape(&p.body)
            )
        };
        let unit = if p.assigned_unit.is_empty() {
            "Unassigned".to_string()
        } else {
            html_escape(&p.assigned_unit)
        };
        out.push_str(&format!(
            "<tr><td>{urg}</td><td>{}</td><td>{place}</td><td>{unit}</td></tr>",
            html_escape(qcode_plain_name(p.q_code)),
        ));
    }
    out.push_str("</tbody></table></main>");
    out.push_str(&render_footer(ctx));
    out
}

/// Render `GET /guide`: plain-language resident quickstart & stock-radio message cheat sheet.
pub fn render_guide_page_html(ctx: &PageCtx<'_>, view: &ProjectedView) -> String {
    let counts = HubCounts::of(view);
    let mut out = String::with_capacity(5120);
    out.push_str(&page_head_themed("Quickstart · Lantern", ctx.theme));
    out.push_str(&render_header(ctx, &counts));
    out.push_str("<main class=\"w sum\"><a class=back href=/>← Overview</a>");
    out.push_str(&format!(
        "<h2>Quickstart Guide · {} <span>Print (Ctrl/Cmd+P)</span></h2>",
        html_escape(ctx.channel_name)
    ));
    out.push_str(
        "<div class=gcard><p><b>What is Lantern?</b> This board runs right here on local Wi-Fi — no cell service or internet required. Updates sync with other Lantern hubs over radio or USB so residents, volunteers, and emergency crews share one clear picture.</p></div>",
    );
    out.push_str(
        "<h2>1. Using This Page</h2><div class=gcard><ol>\
<li><b>Check In:</b> Enter your name, pick <b>Safe</b> or <b>Need Help</b>, and add a short note. Sending again with the same name from your phone updates your status.</li>\
<li><b>Post a Need or Offer:</b> Choose <b>Need</b> or <b>Offer</b>, a category, urgency (<b>Emergency</b>, <b>Urgent</b>, or <b>Standard</b>), and a landmark like <code>12th St S</code> or <code>Rec Centre</code>.</li>\
<li><b>Close When Resolved:</b> You can close posts made from your own phone. Keep posts short so they fit over long-range radio.</li>\
</ol></div>",
    );
    out.push_str(
        "<h2>2. Radio Message Cheat Sheet (MeshCore)</h2><div class=gcard>\
<p>If you are out of Wi-Fi range with a handheld MeshCore radio, join the <code>#lantern</code> hashtag channel (no key needed) and start your message with one of these keywords — it will appear on the board automatically:</p>\
<table><thead><tr><th>To do this</th><th>Send this format</th><th>Example</th></tr></thead><tbody>\
<tr><td>Check in safe</td><td><code>SAFE [note]</code> or <code>OK</code></td><td><code>SAFE all good at home</code></td></tr>\
<tr><td>Ask for help</td><td><code>HELP [code] [note]</code> or <code>SOS</code></td><td><code>HELP MED need insulin</code></td></tr>\
<tr><td>Mark evacuated / left area</td><td><code>EVAC [note]</code> or <code>AWAY</code></td><td><code>EVAC heading west on Hwy 1</code></td></tr>\
<tr><td>Post a need</td><td><code>NEED [code] [details]</code></td><td><code>NEED H2O 20L drinking water</code></td></tr>\
<tr><td>Post an offer</td><td><code>OFFER [code] [details]</code></td><td><code>OFFER PWR 3kW generator ready</code></td></tr>\
</tbody></table>\
<p class=sub>Category codes (optional — also accepted as <code>NEED[MED]: ...</code>): see live counts on <a href=/rose>Needs vs. Offers</a>.</p>\
<table><thead><tr><th>Code</th><th>Category</th><th>Examples</th></tr></thead><tbody>",
    );
    for q in CATEGORIES {
        out.push_str(&format!(
            "<tr><td><code>{}</code></td><td>{}</td><td class=sub>{}</td></tr>",
            html_escape(q.mnemonic()),
            html_escape(qcode_plain_name(q)),
            html_escape(qcode_description(q)),
        ));
    }
    out.push_str(
        "</tbody></table></div>\
<h2>3. For Volunteers &amp; Coordinators</h2><div class=gcard><ul>\
<li><b><a href=/desk>Hub desk</a>:</b> Sign in with the desk PIN to assign teams, confirm reports, log field teams, pin an official notice, link nearby halls, or carry a Sync File (<code>.lantern-sync</code>) on USB.</li>\
<li><b><a href=/summary>Shift summary</a>:</b> Print (<code>Ctrl/Cmd+P</code>) a clean black-and-white handover sheet for incoming volunteers, Fire, SAR, or Municipal EOC staff.</li>\
<li><b><a href=/info>Info &amp; files</a>:</b> Download verified offline guides, maps, and apps stored on this Hub.</li>\
</ul></div></main>",
    );
    out.push_str(&render_footer(ctx));
    out
}

/// Render `GET /summary`: printable, plain-language Shift Summary formatted for Canadian ICS handover.
pub fn render_shift_summary_html(ctx: &PageCtx<'_>, view: &ProjectedView) -> String {
    let counts = HubCounts::of(view);
    let mut out = String::with_capacity(4096);
    out.push_str(&page_head_themed("Shift Summary · Lantern", ctx.theme));
    out.push_str(&render_header(ctx, &counts));
    out.push_str("<main class=\"w sum\"><a class=back href=/>← Overview</a>");
    out.push_str(&format!(
        "<h2>Shift Summary · {} <span>Print (Ctrl/Cmd+P)</span></h2>",
        html_escape(ctx.channel_name)
    ));
    out.push_str(&render_bulletin_card(view, ctx.petnames));

    let safe = view
        .roll_call_sorted
        .iter()
        .filter(|r| r.status == WelfareStatus::Safe)
        .count();
    let help = counts.need_help;
    let away = view
        .roll_call_sorted
        .iter()
        .filter(|r| r.status == WelfareStatus::Away)
        .count();
    out.push_str(&format!(
        "<h2>People Checked In <span>{}</span></h2><p class=sub>Safe: {safe} · Need Help: {help} · Evac: {away}</p>",
        view.roll_call_sorted.len()
    ));

    let help_rows: Vec<&CheckInView> = view
        .roll_call_sorted
        .iter()
        .filter(|r| r.status == WelfareStatus::Help && r.trust != TrustBadge::Quarantined)
        .collect();
    if !help_rows.is_empty() {
        out.push_str(&format!(
            "<h2>Urgent Help Check-Ins (Roll Call) <span>{}</span></h2><table><thead><tr><th>Person / Household</th><th>Location / Note</th><th>Hall</th><th>Age</th></tr></thead><tbody>",
            help_rows.len()
        ));
        for r in help_rows {
            let name = html_escape(&roll_name(r, ctx.petnames));
            let note = if r.note.is_empty() {
                "—".to_string()
            } else {
                html_escape(&r.note)
            };
            let hall = match r.subject {
                SubjectKey::Guest { hub, .. } => html_escape(&short_peer(&hub, ctx.petnames)),
                SubjectKey::Member(pid) => html_escape(&short_peer(&pid, ctx.petnames)),
            };
            let age = age_word(r.clock);
            out.push_str(&format!(
                "<tr><td><b>{name}</b></td><td>{note}</td><td>{hall}</td><td>{age}</td></tr>"
            ));
        }
        out.push_str("</tbody></table>");
    }

    if !view.teams_sorted.is_empty() {
        out.push_str("<h2>Field Teams</h2><table><thead><tr><th>Team</th><th>People</th><th>Sector</th><th>Status</th></tr></thead><tbody>");
        for t in &view.teams_sorted {
            let st = match t.status {
                WelfareStatus::Help => "NEED HELP",
                WelfareStatus::Safe => "Safe",
                WelfareStatus::Away => "Evac",
            };
            out.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{st}</td></tr>",
                html_escape(&t.callsign),
                t.headcount,
                html_escape(&t.sector),
            ));
        }
        out.push_str("</tbody></table>");
    }

    out.push_str("<h2>Open Needs &amp; Offers</h2><table><thead><tr><th>Urgency</th><th>Category</th><th>Details &amp; Place</th><th>Status / Unit</th></tr></thead><tbody>");
    for p in view
        .board_sorted
        .iter()
        .filter(|p| p.lifecycle != PostLifecycleView::Closed)
    {
        let urg = match (p.post_kind, p.urgency) {
            (PostKind::Offer, _) => "Offer",
            (_, Urgency::Emergency) => "Emergency",
            (_, Urgency::Urgent) => "Urgent",
            (_, Urgency::Standard) => "Standard",
        };
        let unit = if !p.assigned_unit.is_empty() {
            html_escape(&p.assigned_unit)
        } else {
            "Unassigned".to_string()
        };
        let place = if p.place.is_empty() {
            String::new()
        } else {
            format!(" ({})", html_escape(&p.place))
        };
        out.push_str(&format!(
            "<tr><td>{urg}</td><td>{}</td><td>{}{place}</td><td>{unit}</td></tr>",
            html_escape(qcode_plain_name(p.q_code)),
            html_escape(&p.body),
        ));
    }
    out.push_str("</tbody></table></main>");
    out.push_str(&render_footer(ctx));
    out
}

/// Render the full Mutual-Aid Board (`GET /board?k=&c=&q=`): kind chips, a chip per category,
/// typo-tolerant search, and the matching posts as tiles (best matches first).
pub fn render_full_board_html(
    ctx: &PageCtx<'_>,
    view: &ProjectedView,
    filter: BoardFilter,
) -> String {
    let (kind, category) = (filter.kind, filter.category);
    let (petnames, csrf_nonce) = (ctx.petnames, ctx.csrf_nonce);
    let csrf_esc = html_escape(csrf_nonce);
    let author = |p: &PostView| short_peer(&p.key.author, petnames);
    // Counts for a chip: the filter with that chip's kind/category swapped in.
    let count_with = |k: Option<PostKind>, c: Option<BoardCategory>| {
        let f = BoardFilter {
            kind: k,
            category: c,
            query: filter.query.clone(),
        };
        view.board_sorted
            .iter()
            .filter(|p| f.score(p, &author(p)).is_some())
            .count()
    };

    let mut out = String::with_capacity(8 * 1024);
    out.push_str(&page_head_themed("Lantern · Needs &amp; Offers", ctx.theme));
    out.push_str(&render_header(ctx, &HubCounts::of(view)));
    out.push_str("<main class=w><a class=back href=/>← Overview</a>");
    out.push_str(&render_bulletin_card(view, petnames));
    out.push_str(&format!(
        "<h2>Needs &amp; Offers <span>{}</span></h2>",
        view.board_sorted.len()
    ));

    let kind_chip = |want: Option<PostKind>, cls: &str, label: &str| {
        let on = if kind == want { " on" } else { "" };
        format!(
            "<a class=\"fc{cls}{on}\" href=\"{}\">{label} <b>{}</b></a>",
            filter.href_with(want, category),
            count_with(want, category)
        )
    };
    out.push_str(&format!(
        "<nav class=fl>{}{}{}</nav>",
        kind_chip(None, "", "All"),
        kind_chip(Some(PostKind::Need), " h", "Needs"),
        kind_chip(Some(PostKind::Offer), " s", "Offers"),
    ));

    // Category chips: wrap on wide screens; one sideways-scrolling row on phones, bleeding to
    // the screen edge so the cut-off chip shows there is more.
    out.push_str("<nav class=\"fl sc\" aria-label=Categories>");
    let on = if category.is_none() { " on" } else { "" };
    out.push_str(&format!(
        "<a class=\"fc{on}\" href=\"{}\">Any category <b>{}</b></a>",
        filter.href_with(kind, None),
        count_with(kind, None)
    ));
    for c in BoardCategory::all() {
        let n = count_with(kind, Some(c));
        let on = if category == Some(c) { " on" } else { "" };
        let zero = if n == 0 { " zc" } else { "" };
        out.push_str(&format!(
            "<a class=\"fc{on}{zero}\" href=\"{}\">{} <b>{n}</b></a>",
            filter.href_with(kind, Some(c)),
            html_escape(c.name()),
        ));
    }
    out.push_str("</nav>");

    // Search keeps the chosen kind and category.
    let hidden = |name: &str, value: Option<String>| {
        value
            .map(|v| {
                format!(
                    "<input type=hidden name={name} value=\"{}\">",
                    html_escape(&v)
                )
            })
            .unwrap_or_default()
    };
    out.push_str(&format!(
        "<form class=sr method=get action=/board role=search>{}{}<input type=search name=q value=\"{}\" placeholder=\"Search posts (typos OK)\" maxlength={MAX_ROLL_QUERY_LEN} aria-label=\"Search the board\"><button>Find</button></form>",
        hidden(
            "k",
            kind.map(|k| match k {
                PostKind::Need => "need".to_string(),
                PostKind::Offer => "offer".to_string(),
            })
        ),
        hidden("c", category.map(|c| c.slug())),
        html_escape(filter.query.as_deref().unwrap_or("")),
    ));

    if let Some(c) = category {
        out.push_str(&format!(
            "<p class=rs><b>{}</b>: {}</p>",
            html_escape(c.name()),
            html_escape(c.description()),
        ));
    }

    // Best matches first; ties keep the view's unanswered-NEED-first order (stable sort).
    let mut scored: Vec<(Score, &PostView)> = view
        .board_sorted
        .iter()
        .filter_map(|p| filter.score(p, &author(p)).map(|s| (s, p)))
        .collect();
    scored.sort_by_key(|(s, _)| std::cmp::Reverse(*s));
    let filtered = kind.is_some() || category.is_some() || filter.query.is_some();
    if filtered {
        let matching = filter
            .query
            .as_ref()
            .map(|q| format!(" matching “{}”", html_escape(q)))
            .unwrap_or_default();
        out.push_str(&format!(
            "<p class=rs>{} of {} posts{matching} · <a href=/board>Clear</a></p>",
            scored.len(),
            view.board_sorted.len(),
        ));
    }
    if scored.is_empty() {
        out.push_str(if view.board_sorted.is_empty() {
            "<p class=empty>No posts yet.</p>"
        } else {
            "<p class=empty>Nothing matches. Try another word, or clear the filters.</p>"
        });
    } else {
        let matched = matched_need_offer_codes(view);
        out.push_str("<div class=pg>");
        for (_, post) in scored {
            out.push_str(&render_board_card(
                post,
                petnames,
                &matched,
                &ctx.rights,
                ctx.csrf_nonce,
            ));
        }
        out.push_str("</div>");
    }
    out.push_str(&format!(
        "<form id=cl class=cf method=post action=/close><input type=hidden name=csrf value=\"{csrf_esc}\"></form></main>"
    ));
    out
}

/// Format a byte count compactly for the `<4 KB` file shelf (`70B`, `118KB`, `14.2MB`).
pub fn format_human_size(bytes: u32) -> String {
    if bytes < 1024 {
        format!("{bytes}B")
    } else if bytes < 1024 * 1024 {
        format!("{}KB", bytes / 1024)
    } else {
        let tenths = (bytes as u64 * 10) / (1024 * 1024);
        format!("{}.{}MB", tenths / 10, tenths % 10)
    }
}

/// Optional compact role hint for `.apk` Android installers and `.uf2` radio firmware.
pub fn file_role_label(filename: &str) -> &'static str {
    let lower = filename.to_ascii_lowercase();
    if lower.ends_with(".apk") {
        " · Android App"
    } else if lower.ends_with(".uf2") {
        " · Radio FW"
    } else {
        ""
    }
}

/// How long an overheard RF `OpHash` suppresses duplicate Trickle repairs (`RFC 6206`).
pub const TRICKLE_OVERHEARD_TTL: Duration = Duration::from_secs(15);
/// Cooldown window after an `OpHash` has already been pushed `MAX_REPAIR_ATTEMPTS_BEFORE_COOLDOWN`
/// times to a UDP peer that keeps reporting differing buckets (e.g. partial roster mid-rollout).
pub const REPAIR_UNACCEPTED_COOLDOWN: Duration = Duration::from_secs(600);
/// Number of UDP repair transmissions allowed per `(SocketAddr, OpHash)` before dampening kicks in.
const MAX_REPAIR_ATTEMPTS_BEFORE_COOLDOWN: u8 = 3;
/// Broadcast LoRa RF repair budget per `OpHash` across all hidden-terminal RF neighbors combined
/// (accommodating 2-half `0x22` frame loss across multi-hop chains before a 3-minute cooldown).
const RF_REPAIR_UNACCEPTED_COOLDOWN: Duration = Duration::from_secs(180);
const MAX_RF_REPAIR_ATTEMPTS_BEFORE_COOLDOWN: u8 = 10;
/// Maximum transactions flushed per MeshCore `0x19` step so serial/TX ring buffers never overflow.
pub const MAX_RF_REPAIR_TXS_PER_STEP: usize = 8;
/// Maximum Trickle-pending repair entries buffered per radio slot (`<= 256` memory cap, `F-07`).
pub const MAX_TRICKLE_REPAIRS: usize = 256;
/// Maximum speculative full-bucket RF repair transactions scheduled per received `SyncDigestV1`
/// across crowded buckets (`> SUB_DIGEST_BUCKET_THRESHOLD` ops) before waiting for the next salted
/// digest / sub-digest (`F-07`).
pub const MAX_SPECULATIVE_RF_REPAIRS_PER_DIGEST: usize = 8;
/// Bucket population threshold above which full-bucket RF dumps are speculative (`> 4` ops;
/// small buckets `<= 4` repair directly without sub-digest drill-down, `F-07`).
pub const SUB_DIGEST_BUCKET_THRESHOLD: usize = 4;
/// UDP-only stateless cookie challenge/response wire tag (`25 B` raw / `42 B` `0x26`-MAC'd, `F-09`).
pub const OPS_TAG_UDP_COOKIE_V1: u8 = 0x29;
/// Exact raw byte length of a stateless `0x29` UDP cookie control datagram (`F-09`).
pub const UDP_COOKIE_RAW_LEN: usize = 25;
const UDP_COOKIE_MAGIC: &[u8; 7] = b"LNUDPCK";
const UDP_COOKIE_MODE_CHALLENGE: u8 = 0x01;
const UDP_COOKIE_MODE_RESPONSE: u8 = 0x02;
const UDP_COOKIE_SLOT_SECS: u64 = 60;
/// Inter-frame pacing delay when writing multi-frame bursts to a MeshCore Companion UART (`65ms`).
pub(crate) const MESHCORE_UART_PACE: Duration = Duration::from_millis(65);
/// Dynamic UDP peer table cap & expiry (`15 min`).
const MAX_UDP_PEERS: usize = 64;
const UDP_PEER_TTL: Duration = Duration::from_secs(15 * 60);
const DOMAIN_V2_TRICKLE_JITTER: &str = "blackfeather-v2-ops-trickle-jitter";

/// Stock MeshCore / Meshtastic radio role on a Lantern Hub (`bridge|dm-only|sync-only`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MeshCoreBridgeMode {
    /// Ingest plain-text `chN` AND private DM `HELP`/`SAFE`/`NEED`/`OFFER` messages, plus binary sync.
    #[default]
    Bridge,
    /// Ingest ONLY private direct messages addressed to this Hub radio (ignoring broadcast `chN`
    /// group chatter so check-ins/posts stay private to the board), plus binary sync.
    DmOnly,
    /// Ignore all plain-text chatter (both channel and DM) while syncing binary ops frames.
    SyncOnly,
}

impl std::str::FromStr for MeshCoreBridgeMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "bridge" => Ok(Self::Bridge),
            "dm-only" | "dmonly" | "dm_only" => Ok(Self::DmOnly),
            "sync-only" | "synconly" | "sync_only" => Ok(Self::SyncOnly),
            other => Err(format!(
                "unknown radio mode '{other}' (expected 'bridge', 'dm-only', or 'sync-only')"
            )),
        }
    }
}

/// Configuration for the standalone `lantern` civic bridge & shared multi-peer UDP sync loop.
#[derive(Debug, Clone)]
pub struct MeshCoreCivicConfig {
    pub meshcore_port: Option<PathBuf>,
    pub meshcore_mode: MeshCoreBridgeMode,
    /// MeshCore channel slot monitored for structured radio ops (default `1` = `#lantern`).
    pub channel_idx: u8,
    /// MeshCore channel slot used for optional discovery beacons (default `0` = `Public`).
    pub beacon_channel_idx: u8,
    pub wifi_ssid: String,
    pub beacon_interval_secs: u64,
    pub udp_bind: Option<String>,
    pub udp_peers: Vec<String>,
    pub sync_interval_secs: u64,
    /// Desk PIN unlocking desk mode in the browser; `None` disables desk mode.
    pub desk_pin: Option<DeskPin>,
    /// Optional directory of offline `{z}/{x}/{y}.png` raster map tiles (+ optional `center.txt`).
    pub map_tiles_dir: Option<PathBuf>,
    /// Maximum isolated guest slots retained per Hub (`1..=4096`, default `1024`, `D8`).
    pub max_guests_per_hub: u16,
    /// Optional USB serial port of a stock Meshtastic radio (e.g. `/dev/ttyUSB0`, `D12`).
    pub meshtastic_port: Option<PathBuf>,
    /// Meshtastic radio role (`bridge` vs `sync-only`).
    pub meshtastic_mode: MeshCoreBridgeMode,
    /// Meshtastic channel slot used for Lantern text & `PRIVATE_APP` sync (default `1` = `"lantern"`).
    pub meshtastic_channel_idx: u8,
    /// Automatically provision secondary channel `"lantern"` (`PSK = SHA256("#lantern")[0..16]`)
    /// if absent during initial config sync.
    pub meshtastic_provision_channel: bool,
    /// Meshtastic LoRa `hop_limit` (`1..=7`, default `3`) for `PRIVATE_APP` CRDT sync broadcasts.
    pub meshtastic_hop_limit: u8,
}

/// Bounded bidirectional UDP peer table tracking both static `--udp-peer` endpoints and
/// dynamically learned spoke `SocketAddr`s (`BTreeMap`, deterministic & memory-bounded).
#[derive(Debug, Clone, Default)]
pub struct UdpPeerTable {
    /// `None` = static configured peer (never expires); `Some(t)` = dynamically learned at `t`.
    peers: BTreeMap<SocketAddr, Option<Instant>>,
}

impl UdpPeerTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_static(&mut self, addr: SocketAddr) {
        self.peers.insert(addr, None);
    }

    /// Record a dynamically heard peer `SocketAddr` (returns `true` if newly learned).
    pub fn touch(&mut self, addr: SocketAddr, now: Instant) -> bool {
        self.prune(now);
        if let Some(slot) = self.peers.get_mut(&addr) {
            if slot.is_some() {
                *slot = Some(now);
            }
            return false;
        }
        if self.peers.len() >= MAX_UDP_PEERS
            && let Some((&oldest_addr, _)) = self
                .peers
                .iter()
                .filter_map(|(a, t)| t.map(|ts| (a, ts)))
                .min_by_key(|(_, ts)| *ts)
        {
            self.peers.remove(&oldest_addr);
        }
        if self.peers.len() < MAX_UDP_PEERS {
            self.peers.insert(addr, Some(now));
            true
        } else {
            false
        }
    }

    pub fn prune(&mut self, now: Instant) {
        self.peers.retain(|_, ts| match ts {
            None => true,
            Some(t) => now.saturating_duration_since(*t) < UDP_PEER_TTL,
        });
    }

    pub fn is_known(&mut self, addr: SocketAddr, now: Instant) -> bool {
        self.prune(now);
        self.peers.contains_key(&addr)
    }

    pub fn active_addrs(&mut self, now: Instant) -> Vec<SocketAddr> {
        self.prune(now);
        self.peers.keys().copied().collect()
    }
}

/// Pure read-time deduplication of multi-Hub stock-radio echoes (`B6`, refined by `WP-2.3`):
/// - Collapses cross-Hub radio-bridge echoes sharing identical `(lowercase_handle, status, q_code, note)`
///   to the canonical highest-`(inc, seq, hub)` row, while NEVER collapsing distinct Wi-Fi guests
///   who happen to share a first name with an empty note (or a local browser origin) at different halls!
/// - Collapses `Open` Board posts authored by **distinct** `hub_relays` sharing identical
///   `(post_kind, q_code, body)` (preferring `self_id` when locally browser-owned in `post_owners`).
pub fn dedup_multi_hub_echoes(
    raw: &ProjectedView,
    self_id: PeerId,
    hub_relays: &BTreeSet<PeerId>,
    post_owners: &PostOwners,
) -> ProjectedView {
    dedup_multi_hub_echoes_with_guest_rows(raw, self_id, hub_relays, post_owners, None)
}

fn is_guest_echo_candidate(
    row: &CheckInView,
    self_id: PeerId,
    guest_rows: Option<&GuestRows>,
) -> bool {
    let SubjectKey::Guest { hub, slot } = row.subject else {
        return false;
    };
    if hub == self_id && guest_rows.is_some_and(|gr| gr.is_browser_origin(slot, row.inc, row.seq)) {
        return false;
    }
    let h_low = row.handle.trim().to_ascii_lowercase();
    let is_radio_prefix = h_low.starts_with("mc-") || h_low.starts_with("mt-");
    // Distinct Wi-Fi guests sharing a common first name ("Maria", empty note) at two different
    // halls MUST stay separate; only radio-prefixed handles or rows carrying an identical non-empty
    // radio note are candidates for multi-Hub repeater echo dedup.
    is_radio_prefix || !row.note.trim().is_empty()
}

pub fn dedup_multi_hub_echoes_with_guest_rows(
    raw: &ProjectedView,
    self_id: PeerId,
    hub_relays: &BTreeSet<PeerId>,
    post_owners: &PostOwners,
    guest_rows: Option<&GuestRows>,
) -> ProjectedView {
    // 1. Deduplicate echoed radio `[Guest via Hub]` rows across distinct Hubs.
    type GuestEchoSig = (String, u8, u8, String);
    let mut best_guest: BTreeMap<GuestEchoSig, (u32, u64, PeerId, SubjectKey)> = BTreeMap::new();
    for row in &raw.roll_call_sorted {
        if let SubjectKey::Guest { hub, .. } = row.subject
            && is_guest_echo_candidate(row, self_id, guest_rows)
        {
            let sig: GuestEchoSig = (
                row.handle.trim().to_ascii_lowercase(),
                row.status.rank(),
                row.q_code.to_byte(),
                row.note.clone(),
            );
            let cand = (row.inc, row.seq, hub, row.subject);
            match best_guest.get_mut(&sig) {
                None => {
                    best_guest.insert(sig, cand);
                }
                Some(cur) => {
                    // Only collapse across DISTINCT hubs; two different slots on the SAME hub stay distinct!
                    if cur.2 != hub && (cand.0, cand.1, cand.2) > (cur.0, cur.1, cur.2) {
                        *cur = cand;
                    }
                }
            }
        }
    }
    let keep_guest_subjects: BTreeSet<SubjectKey> =
        best_guest.values().map(|(_, _, _, s)| *s).collect();
    // Keep all Member rows, all non-echo-candidate Wi-Fi rows, all rows on the winning hub for
    // that signature, AND any same-hub distinct slots.
    let mut seen_echo_hub: BTreeMap<GuestEchoSig, PeerId> = BTreeMap::new();
    for (sig, (_, _, hub, _)) in &best_guest {
        seen_echo_hub.insert(sig.clone(), *hub);
    }

    let roll_call_sorted: Vec<CheckInView> = raw
        .roll_call_sorted
        .iter()
        .filter(|row| match row.subject {
            SubjectKey::Member(_) => true,
            SubjectKey::Guest { hub, .. } => {
                if !is_guest_echo_candidate(row, self_id, guest_rows)
                    || keep_guest_subjects.contains(&row.subject)
                {
                    return true;
                }
                let sig = (
                    row.handle.trim().to_ascii_lowercase(),
                    row.status.rank(),
                    row.q_code.to_byte(),
                    row.note.clone(),
                );
                seen_echo_hub.get(&sig).copied() == Some(hub)
            }
        })
        .cloned()
        .collect();
    let roll_call_view: BTreeMap<SubjectKey, CheckInView> = roll_call_sorted
        .iter()
        .map(|r| (r.subject, r.clone()))
        .collect();

    // 2. Deduplicate echoed `Open` Board posts across distinct `hub_relays`.
    type PostEchoSig = (u8, u8, String);
    let mut best_hub_post: BTreeMap<PostEchoSig, (bool, u32, u32, PeerId)> = BTreeMap::new();
    for p in &raw.board_sorted {
        if p.lifecycle == PostLifecycleView::Open && hub_relays.contains(&p.key.author) {
            let local_owned = p.key.author == self_id
                && post_owners.has_owner(p.key.slot, p.slot_inc, p.slot_seq);
            let sig: PostEchoSig = (p.post_kind.rank(), p.q_code.to_byte(), p.body.clone());
            let cand = (local_owned, p.slot_inc, p.slot_seq, p.key.author);
            match best_hub_post.get_mut(&sig) {
                None => {
                    best_hub_post.insert(sig, cand);
                }
                Some(cur) => {
                    if cur.3 != p.key.author && cand > *cur {
                        *cur = cand;
                    }
                }
            }
        }
    }

    let board_sorted: Vec<PostView> = raw
        .board_sorted
        .iter()
        .filter(|p| {
            if p.lifecycle == PostLifecycleView::Open && hub_relays.contains(&p.key.author) {
                let sig = (p.post_kind.rank(), p.q_code.to_byte(), p.body.clone());
                if let Some(&(_, _, _, win_hub)) = best_hub_post.get(&sig) {
                    return p.key.author == win_hub;
                }
            }
            true
        })
        .cloned()
        .collect();
    let board_view: BTreeMap<BoardKey, PostView> =
        board_sorted.iter().map(|p| (p.key, p.clone())).collect();

    ProjectedView {
        roll_call_view,
        roll_call_sorted,
        board_view,
        board_sorted,
        blob_view: raw.blob_view.clone(),
        blob_sorted: raw.blob_sorted.clone(),
        bulletin: raw.bulletin.clone(),
        teams_view: raw.teams_view.clone(),
        teams_sorted: raw.teams_sorted.clone(),
    }
}

/// Export a signed `lantern1:...` peer invite and this Hub's `PeerId` from `vault`.
pub fn export_peer_invite_from_vault(
    vault: &LanternVault,
    channel_query: &str,
) -> Result<(PeerId, String), OpsRuntimeError> {
    vault.export_peer_invite(channel_query)
}

/// Join `vault` to a peer Hub's channel & roster using a verified `lantern1:...` invite (`B1`).
/// Returns `(self_peer_id, channel_name)`.
pub fn join_vault_with_peer_invite(
    vault: &mut LanternVault,
    invite_token: &str,
) -> Result<(PeerId, String), OpsRuntimeError> {
    vault.join_with_peer_invite(invite_token)
}

/// Authorize a peer Hub `PeerId` (`64`-hex Ed25519 pubkey) as `members + coordinators + hub_relays`
/// on `channel_query` inside `vault` (`--allow-peer`).
pub fn allow_peer_in_vault(
    vault: &mut LanternVault,
    channel_query: &str,
    peer_hex: &str,
) -> Result<PeerId, OpsRuntimeError> {
    vault.allow_peer(channel_query, peer_hex)
}

/// Deterministic `RFC 6206` Trickle listen window (`150..1150 ms`) derived from `(self_id, salt)`.
pub fn trickle_listen_delay(self_id: PeerId, salt_nonce: u32) -> Duration {
    let d = derive_key(
        DOMAIN_V2_TRICKLE_JITTER,
        &[self_id.as_bytes(), &salt_nonce.to_le_bytes()],
    );
    let jitter_ms = u16::from_le_bytes([d[0], d[1]]) % 1000;
    Duration::from_millis(150 + u64::from(jitter_ms))
}

/// Deterministic `RFC 6206` Trickle heartbeat interval in `[0.75 * base, 1.25 * base]`.
pub fn trickle_jittered_interval(base_secs: u64, self_id: PeerId, round: u32) -> Duration {
    let base_ms = base_secs.max(1).saturating_mul(1000);
    let span_ms = (base_ms / 2).max(1);
    let min_ms = base_ms.saturating_sub(base_ms / 4);
    let d = derive_key(
        DOMAIN_V2_TRICKLE_JITTER,
        &[b"interval", self_id.as_bytes(), &round.to_le_bytes()],
    );
    let off = u64::from(u32::from_le_bytes([d[0], d[1], d[2], d[3]])) % span_ms;
    Duration::from_millis(min_ms + off)
}

/// Render a compact 1-line civic beacon suitable for a MeshCore channel (`<= 140B`).
pub fn format_civic_beacon(state: &HubServerState, wifi_ssid: &str) -> String {
    let view = state.project_deduped_view();
    let help = view
        .roll_call_sorted
        .iter()
        .filter(|r| r.help_pinned_top)
        .count();
    let needs = view
        .board_sorted
        .iter()
        .filter(|p| p.unanswered_need_top)
        .count();
    format!(
        "Lantern Hub [{}]: {help} HELP, {needs} NEED | Join {LANTERN_HASHTAG_CHANNEL} or Wi-Fi: {wifi_ssid}",
        state.runtime.channel_name
    )
}

/// Ingest a single inbound [`MeshCoreEvent`] into [`HubServerState`] in default `Bridge` mode
/// with immediate `<= 172B` (`0x21` / `0x22` 2-half) repair encoding.
pub fn ingest_meshcore_event(
    state: &mut HubServerState,
    ev: &MeshCoreEvent,
    filter_channel_idx: Option<u8>,
    now: Instant,
) -> Result<Vec<Vec<u8>>, OpsRuntimeError> {
    ingest_meshcore_event_with_mode(
        state,
        ev,
        filter_channel_idx,
        MeshCoreBridgeMode::Bridge,
        false,
        now,
    )
}

/// Mode- and Trickle-aware [`MeshCoreEvent`] handler:
/// - `Bridge` vs `SyncOnly` controls whether plain-text `chN` messages are ingested (`B6`).
/// - `RawDataPush`: decodes `0x20` `SyncDigestV1`, `0x21` `SignedOpsTxV1`, AND `0x22` `OpsTxHalfV1`
///   (`B3`), encoding oversized `173..=240B` ops as two `<= 130B` halves (`<= MAX_RAW_PAYLOAD_LEN`).
/// - When `use_trickle == true`, `SyncDigestV1` schedules repairs into `state.trickle_repairs`
///   with an `RFC 6206` polite-listen window so overheard neighbor repairs suppress duplicates (`B5`)!
pub fn ingest_meshcore_event_with_mode(
    state: &mut HubServerState,
    ev: &MeshCoreEvent,
    filter_channel_idx: Option<u8>,
    mode: MeshCoreBridgeMode,
    use_trickle: bool,
    now: Instant,
) -> Result<Vec<Vec<u8>>, OpsRuntimeError> {
    let mut outbound_raw = Vec::new();
    if matches!(
        ev,
        MeshCoreEvent::ChannelMsgRecv { .. }
            | MeshCoreEvent::ContactMsgRecv { .. }
            | MeshCoreEvent::RawDataPush { .. }
    ) {
        state.link.note_heard(now);
    }
    match ev {
        MeshCoreEvent::ChannelMsgRecv {
            channel_idx, text, ..
        } => {
            if mode != MeshCoreBridgeMode::Bridge {
                return Ok(outbound_raw);
            }
            if let Some(want) = filter_channel_idx
                && *channel_idx != want
            {
                return Ok(outbound_raw);
            }
            let (handle, identity, body) = match text.split_once(": ") {
                Some((sender, rest))
                    if !sender.trim().is_empty()
                        && !sender.contains('\n')
                        && parse_stock_radio_ops_proxy(rest).is_some() =>
                {
                    let name = sender.trim().to_string();
                    let identity = format!("ch{channel_idx}:{name}");
                    (name, Some(identity), rest)
                }
                _ => (format!("mc-ch{channel_idx}"), None, text.as_str()),
            };
            if ingest_stock_radio_ops_text_with_origin(
                state,
                &handle,
                RadioTextOrigin::Channel {
                    channel_idx: *channel_idx,
                    sender: identity.as_deref(),
                },
                body,
                now,
            )? {
                eprintln!("[meshcore] ingested ch{channel_idx} from '{handle}': {body}");
            }
        }
        MeshCoreEvent::ContactMsgRecv {
            pubkey_prefix,
            text,
            ..
        } => {
            if mode == MeshCoreBridgeMode::SyncOnly {
                return Ok(outbound_raw);
            }
            let handle = format!("mc-{}", hex::encode(&pubkey_prefix[..3]));
            let identity = format!("pk:{}", hex::encode(pubkey_prefix));
            ingest_stock_radio_ops_text_with_origin(
                state,
                &handle,
                RadioTextOrigin::Contact {
                    pubkey_prefix: &identity,
                },
                text,
                now,
            )?;
        }
        MeshCoreEvent::RawDataPush { payload, .. } => {
            let auth_mode = state.runtime.state.config.channel_auth_mode;
            let mac_key = state.pq_channel_mac_key();
            if let Ok((frame, pq_auth)) =
                decode_wire_frame_with_auth(payload, auth_mode, mac_key.as_ref())
            {
                match frame {
                    OpsWireFrame::SyncDigest(digest) => {
                        let local_digest =
                            compute_sync_digest(&state.runtime.state, digest.salt_nonce);
                        if digest.flock_tag == local_digest.flock_tag {
                            for burn in compute_repair_pq_burns(&state.runtime.state, &digest) {
                                outbound_raw.push(state.wrap_wire_frame(burn.encode().to_vec()));
                            }
                            let local_counts = state.count_local_unblocked_buckets();
                            let mut drilldown_buckets = [false; 8];
                            for b in 0..8 {
                                if local_digest.bucket_digests[b] == digest.bucket_digests[b] {
                                    state.sub_digest_awaiting_reply[b] = false;
                                } else if local_counts[b] > SUB_DIGEST_BUCKET_THRESHOLD
                                    && digest.bucket_digests[b] != 0
                                {
                                    if !state.sub_digest_awaiting_reply[b] {
                                        state.sub_digest_awaiting_reply[b] = true;
                                        drilldown_buckets[b] = true;
                                        if !state
                                            .already_sent_sub_digest(digest.salt_nonce, b as u8)
                                        {
                                            state
                                                .record_sent_sub_digest(digest.salt_nonce, b as u8);
                                            let sub = compute_sync_sub_digest(
                                                &state.runtime.state,
                                                digest.salt_nonce,
                                                b as u8,
                                            );
                                            outbound_raw
                                                .push(state.wrap_wire_frame(sub.encode().to_vec()));
                                        }
                                    } else {
                                        state.sub_digest_awaiting_reply[b] = false;
                                    }
                                }
                            }
                            let repairs: Vec<SignedOpsTxV1> =
                                compute_repair_ops(&state.runtime.state, &digest)
                                    .into_iter()
                                    .filter(|tx| {
                                        tx.op_hash()
                                            .map(|h| !drilldown_buckets[bucket_index(&h)])
                                            .unwrap_or(false)
                                    })
                                    .collect();
                            if !repairs.is_empty() {
                                let delay = state.rf_trickle_delay_for(0, digest.salt_nonce);
                                let due = now + delay;
                                schedule_or_emit_rf_repairs(
                                    repairs,
                                    digest.salt_nonce,
                                    use_trickle,
                                    due,
                                    now,
                                    mac_key.as_ref(),
                                    &mut state.trickle_repairs,
                                    &mut state.overheard_rf_ops,
                                    &mut state.rf_repair_backoff,
                                    &mut outbound_raw,
                                );
                            }
                        }
                    }
                    OpsWireFrame::SyncSubDigest(sub_digest) => {
                        let expected_tag = FlockTag::derive(&state.runtime.state.config.channel_id);
                        if sub_digest.bucket_idx <= 7 && sub_digest.flock_tag == expected_tag {
                            state.sub_digest_awaiting_reply[usize::from(sub_digest.bucket_idx)] =
                                false;
                            for burn in compute_sub_bucket_repair_pq_burns(
                                &state.runtime.state,
                                &sub_digest,
                            ) {
                                outbound_raw.push(state.wrap_wire_frame(burn.encode().to_vec()));
                            }
                            let local_sub = compute_sync_sub_digest(
                                &state.runtime.state,
                                sub_digest.salt_nonce,
                                sub_digest.bucket_idx,
                            );
                            let peer_may_have_missing = (0..64).any(|sb| {
                                local_sub.sub_digests[sb] != sub_digest.sub_digests[sb]
                                    && sub_digest.sub_digests[sb] != 0
                            });
                            if peer_may_have_missing
                                && !state.already_sent_sub_digest(
                                    sub_digest.salt_nonce,
                                    sub_digest.bucket_idx,
                                )
                            {
                                state.record_sent_sub_digest(
                                    sub_digest.salt_nonce,
                                    sub_digest.bucket_idx,
                                );
                                outbound_raw
                                    .push(state.wrap_wire_frame(local_sub.encode().to_vec()));
                            }
                            let repairs =
                                compute_sub_bucket_repair_ops(&state.runtime.state, &sub_digest);
                            if !repairs.is_empty() {
                                let delay = state.rf_trickle_delay_for(0, sub_digest.salt_nonce);
                                let due = now + delay;
                                schedule_or_emit_rf_repairs(
                                    repairs,
                                    sub_digest.salt_nonce,
                                    use_trickle,
                                    due,
                                    now,
                                    mac_key.as_ref(),
                                    &mut state.trickle_repairs,
                                    &mut state.overheard_rf_ops,
                                    &mut state.rf_repair_backoff,
                                    &mut outbound_raw,
                                );
                            }
                        }
                    }
                    OpsWireFrame::SignedTx(tx) => {
                        let unknown_pq_peer = pq_auth
                            && !state.runtime.state.config.is_known_principal(&tx.signer)
                            && !state.runtime.state.blocked_latch.contains(&tx.signer);
                        record_overheard_rf_tx(state, &tx, now);
                        let bridge_copy = tx.clone();
                        if state.ingest_signed_tx(tx, now)? {
                            enqueue_eager_udp_only(state, bridge_copy);
                        } else if unknown_pq_peer {
                            outbound_raw.extend(state.maybe_request_or_catchup_roster_vouches(now));
                        }
                    }
                    OpsWireFrame::TxHalf(half) => {
                        let cfg = &state.runtime.state.config;
                        let blk = &state.runtime.state.blocked_latch;
                        let res = state.half_reassembler.push_half_authorized(half, |p| {
                            cfg.is_known_principal(p) && !blk.contains(p)
                        });
                        if let Ok(Some(tx)) = res {
                            record_overheard_rf_tx(state, &tx, now);
                            let bridge_copy = tx.clone();
                            if state.ingest_signed_tx(tx, now)? {
                                enqueue_eager_udp_only(state, bridge_copy);
                            }
                        }
                    }
                    OpsWireFrame::HubBeacon(beacon) => {
                        let replies = state.ingest_hub_beacon(beacon, None, now)?;
                        outbound_raw.extend(replies);
                    }
                    OpsWireFrame::HubLinkGrant(grant) => {
                        let replies = state.ingest_hub_link_grant(grant, None, now)?;
                        outbound_raw.extend(replies);
                    }
                    OpsWireFrame::PqBurn(burn) => {
                        if let Some(wrapped) = state.ingest_pq_burn(burn, now)? {
                            state.push_udp_control(None, wrapped.clone());
                            outbound_raw.push(wrapped);
                        }
                    }
                    OpsWireFrame::RosterVouch(vouch) => {
                        match state.ingest_roster_vouch(vouch, now)? {
                            RosterVouchOutcome::NewlyApplied(wrapped) => {
                                state.push_udp_control(None, wrapped.clone());
                                outbound_raw.push(wrapped);
                                state.beacon_nonce = state.beacon_nonce.wrapping_add(1).max(1);
                                outbound_raw.push(state.encode_sync_digest(state.beacon_nonce));
                            }
                            RosterVouchOutcome::AlreadyKnownVerified => {
                                outbound_raw.extend(state.maybe_catchup_roster_vouches(now));
                            }
                            RosterVouchOutcome::Rejected => {}
                        }
                    }
                }
            }
        }
        _ => {}
    }
    Ok(outbound_raw)
}

/// Parse `<target_pk_64hex>:<preimage_64hex>` (or optional `"Burn Token:"` prefix, or separate
/// `target`/`peer` + `preimage` fields) submitted to `POST /desk/pq-burn` (`F-11`).
fn parse_desk_pq_burn_form(form: &BTreeMap<String, String>) -> Option<(PeerId, [u8; 32])> {
    let combined = form
        .get("token")
        .or_else(|| form.get("burn_token"))
        .or_else(|| form.get("burn"))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());
    let (pk_str, pre_str) = if let Some(raw) = combined {
        let stripped = raw
            .strip_prefix("Burn Token:")
            .or_else(|| raw.strip_prefix("burn token:"))
            .unwrap_or(raw)
            .trim();
        let (a, b) = stripped.split_once(':')?;
        (a.trim(), b.trim())
    } else {
        let a = form
            .get("target")
            .or_else(|| form.get("peer"))
            .map(|s| s.trim())?;
        let b = form.get("preimage").map(|s| s.trim())?;
        (a, b)
    };
    let target = PeerId::from_hex(pk_str).ok()?;
    let mut pre_vec = hex::decode(pre_str).ok()?;
    if pre_vec.len() != 32 {
        zeroize::Zeroize::zeroize(&mut pre_vec);
        return None;
    }
    let mut preimage = [0u8; 32];
    preimage.copy_from_slice(&pre_vec);
    zeroize::Zeroize::zeroize(&mut pre_vec);
    Some((target, preimage))
}

/// Classify a [`SignedOpsTxV1`] into its life-safety RF repair priority tier (`1..=5`, `F-07`):
/// `PqBurn (0) < SetBulletin (1) < Help CheckIn (2) < Open Need / AssignPost (3) < Team / Vouch / Close (4) < Safe / Offer / PinBlob (5)`.
pub fn tx_triage_tier(tx: &SignedOpsTxV1) -> u8 {
    tx.atoms
        .iter()
        .map(|atom| match atom {
            OpsAtomWire::SetBulletin { .. } => 1,
            OpsAtomWire::MemberCheckIn {
                status: WelfareStatus::Help,
                ..
            }
            | OpsAtomWire::GuestCheckIn {
                status: WelfareStatus::Help,
                ..
            } => 2,
            OpsAtomWire::OpenPost {
                post_kind: PostKind::Need,
                ..
            }
            | OpsAtomWire::OpenPostV2 {
                post_kind: PostKind::Need,
                ..
            }
            | OpsAtomWire::AssignPost { .. } => 3,
            OpsAtomWire::TeamCheckIn { .. }
            | OpsAtomWire::MarkAnswered { .. }
            | OpsAtomWire::ClosePost { .. }
            | OpsAtomWire::ClearQuarantine { .. }
            | OpsAtomWire::SetGuestDisposition { .. } => 4,
            OpsAtomWire::MemberCheckIn { .. }
            | OpsAtomWire::GuestCheckIn { .. }
            | OpsAtomWire::OpenPost { .. }
            | OpsAtomWire::OpenPostV2 { .. }
            | OpsAtomWire::PinBlob { .. } => 5,
        })
        .min()
        .unwrap_or(5)
}

fn salted_repair_rank(op_hash: &OpHash, salt_nonce: u32) -> u32 {
    let d = derive_key(
        "lantern-v1-trickle-repair-rank",
        &[op_hash.as_bytes(), &salt_nonce.to_le_bytes()],
    );
    u32::from_le_bytes([d[0], d[1], d[2], d[3]])
}

#[allow(clippy::too_many_arguments)]
fn schedule_or_emit_rf_repairs(
    repairs: Vec<SignedOpsTxV1>,
    salt_nonce: u32,
    use_trickle: bool,
    due: Instant,
    now: Instant,
    mac_key: Option<&[u8; 32]>,
    trickle_repairs: &mut BTreeMap<OpHash, TrickleRepairEntry>,
    overheard_rf_ops: &mut BTreeMap<OpHash, Instant>,
    rf_repair_backoff: &mut BTreeMap<OpHash, (u8, Instant)>,
    outbound_raw: &mut Vec<Vec<u8>>,
) {
    rf_repair_backoff
        .retain(|_, (_, t)| now.saturating_duration_since(*t) < RF_REPAIR_UNACCEPTED_COOLDOWN);
    overheard_rf_ops.retain(|_, t| now.saturating_duration_since(*t) < TRICKLE_OVERHEARD_TTL);

    let mut bucket_counts = [0usize; 8];
    let mut with_hashes: Vec<(OpHash, SignedOpsTxV1)> = Vec::with_capacity(repairs.len());
    for tx in repairs {
        if let Ok(h) = tx.op_hash() {
            bucket_counts[bucket_index(&h)] += 1;
            with_hashes.push((h, tx));
        }
    }

    let mut ranked: Vec<(u8, u8, u32, OpHash, SignedOpsTxV1)> = with_hashes
        .into_iter()
        .filter_map(|(h, tx)| {
            if use_trickle && overheard_rf_ops.contains_key(&h) {
                return None;
            }
            let attempts = rf_repair_backoff.get(&h).map_or(0, |(cnt, _)| *cnt);
            if attempts >= MAX_RF_REPAIR_ATTEMPTS_BEFORE_COOLDOWN {
                return None;
            }
            let tier = tx_triage_tier(&tx);
            let rank = salted_repair_rank(&h, salt_nonce);
            Some((tier, attempts, rank, h, tx))
        })
        .collect();
    ranked.sort_by_key(|(tier, attempts, rank, h, _)| (*tier, *attempts, *rank, *h));

    let has_speculative_bucket = bucket_counts
        .iter()
        .any(|&c| c > SUB_DIGEST_BUCKET_THRESHOLD);
    if has_speculative_bucket {
        ranked.truncate(MAX_SPECULATIVE_RF_REPAIRS_PER_DIGEST);
    }

    if use_trickle {
        for (tier, attempts, rank, h, tx) in ranked {
            if let Some(cur) = trickle_repairs.get_mut(&h) {
                if due < cur.due_at {
                    cur.due_at = due;
                }
                cur.triage_tier = cur.triage_tier.min(tier);
                cur.prior_attempts = attempts;
                cur.salted_rank = rank;
                continue;
            }
            if trickle_repairs.len() >= MAX_TRICKLE_REPAIRS
                && let Some((&worst_h, worst_e)) = trickle_repairs.iter().max_by_key(|(wh, we)| {
                    (we.triage_tier, we.prior_attempts, we.salted_rank, **wh)
                })
            {
                if (tier, attempts, rank, h)
                    < (
                        worst_e.triage_tier,
                        worst_e.prior_attempts,
                        worst_e.salted_rank,
                        worst_h,
                    )
                {
                    trickle_repairs.remove(&worst_h);
                } else {
                    continue;
                }
            }
            trickle_repairs.insert(
                h,
                TrickleRepairEntry {
                    due_at: due,
                    triage_tier: tier,
                    prior_attempts: attempts,
                    salted_rank: rank,
                    tx,
                },
            );
        }
    } else {
        for (_, _, _, h, tx) in ranked {
            if outbound_raw.len() >= MAX_RF_REPAIR_TXS_PER_STEP * 2 {
                break;
            }
            if let Ok(chunks) = encode_tx_for_mtu_pq(&tx, MAX_RAW_PAYLOAD_LEN, mac_key) {
                record_rf_repair_attempt(rf_repair_backoff, h, now);
                outbound_raw.extend(chunks);
            }
        }
    }
}

fn record_rf_repair_attempt(
    rf_repair_backoff: &mut BTreeMap<OpHash, (u8, Instant)>,
    h: OpHash,
    now: Instant,
) {
    if rf_repair_backoff.len() >= 256
        && !rf_repair_backoff.contains_key(&h)
        && let Some((&oldest_h, _)) = rf_repair_backoff.iter().min_by_key(|(_, (_, t))| *t)
    {
        rf_repair_backoff.remove(&oldest_h);
    }
    rf_repair_backoff
        .entry(h)
        .and_modify(|(cnt, ts)| {
            *cnt = cnt.saturating_add(1);
            *ts = now;
        })
        .or_insert((1, now));
}

fn flush_trickle_repair_map(
    trickle_repairs: &mut BTreeMap<OpHash, TrickleRepairEntry>,
    overheard_rf_ops: &mut BTreeMap<OpHash, Instant>,
    rf_repair_backoff: &mut BTreeMap<OpHash, (u8, Instant)>,
    now: Instant,
    max_mtu: usize,
    max_txs: usize,
    mac_key: Option<&[u8; 32]>,
) -> Vec<Vec<u8>> {
    overheard_rf_ops.retain(|_, t| now.saturating_duration_since(*t) < TRICKLE_OVERHEARD_TTL);
    rf_repair_backoff
        .retain(|_, (_, t)| now.saturating_duration_since(*t) < RF_REPAIR_UNACCEPTED_COOLDOWN);
    let overheard_keys: Vec<OpHash> = overheard_rf_ops.keys().copied().collect();
    for h in overheard_keys {
        trickle_repairs.remove(&h);
    }
    let mut due_entries: Vec<(u8, u8, u32, OpHash)> = trickle_repairs
        .iter()
        .filter(|(_, e)| e.due_at <= now)
        .map(|(h, e)| (e.triage_tier, e.prior_attempts, e.salted_rank, *h))
        .collect();
    due_entries.sort_unstable();
    due_entries.truncate(max_txs.max(1));

    let mut out = Vec::new();
    for (_, _, _, h) in due_entries {
        if let Some(entry) = trickle_repairs.remove(&h)
            && let Ok(chunks) = encode_tx_for_mtu_pq(&entry.tx, max_mtu, mac_key)
        {
            record_rf_repair_attempt(rf_repair_backoff, h, now);
            out.extend(chunks);
        }
    }
    out
}

fn record_overheard_into_maps(
    trickle_repairs: &mut BTreeMap<OpHash, TrickleRepairEntry>,
    overheard_rf_ops: &mut BTreeMap<OpHash, Instant>,
    rf_repair_backoff: &mut BTreeMap<OpHash, (u8, Instant)>,
    h: OpHash,
    now: Instant,
) {
    overheard_rf_ops.retain(|_, t| now.saturating_duration_since(*t) < TRICKLE_OVERHEARD_TTL);
    if overheard_rf_ops.len() >= 128
        && !overheard_rf_ops.contains_key(&h)
        && let Some((&oldest_h, _)) = overheard_rf_ops.iter().min_by_key(|(_, t)| *t)
    {
        overheard_rf_ops.remove(&oldest_h);
    }
    overheard_rf_ops.insert(h, now);
    trickle_repairs.remove(&h);
    // Mark that `h` was already broadcast on the shared RF medium in this cooldown window so
    // unsent `prior_attempts == 0` ops in the same bucket sweep ahead on the next digest round,
    // without letting neighbor overhears hit the local hard cooldown ceiling.
    if rf_repair_backoff.len() < 256 || rf_repair_backoff.contains_key(&h) {
        let cap = MAX_RF_REPAIR_ATTEMPTS_BEFORE_COOLDOWN
            .saturating_sub(1)
            .max(1);
        rf_repair_backoff
            .entry(h)
            .and_modify(|(cnt, ts)| {
                if *cnt < cap {
                    *cnt += 1;
                }
                *ts = now;
            })
            .or_insert((1, now));
    }
}

fn record_overheard_rf_tx(state: &mut HubServerState, tx: &SignedOpsTxV1, now: Instant) {
    let Ok(h) = tx.op_hash() else {
        return;
    };
    record_overheard_into_maps(
        &mut state.trickle_repairs,
        &mut state.overheard_rf_ops,
        &mut state.rf_repair_backoff,
        h,
        now,
    );
}

fn encode_udp_cookie_raw(mode: u8, token16: &[u8; 16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(UDP_COOKIE_RAW_LEN);
    out.push(OPS_TAG_UDP_COOKIE_V1);
    out.extend_from_slice(UDP_COOKIE_MAGIC);
    out.push(mode);
    out.extend_from_slice(token16);
    debug_assert_eq!(out.len(), UDP_COOKIE_RAW_LEN);
    out
}

const UDP_COOKIE_MODE_MUTUAL: u8 = 0x03;
const UDP_COOKIE_MUTUAL_RAW_LEN: usize = UDP_COOKIE_RAW_LEN + 16;

fn encode_udp_cookie_mutual_raw(echo_token16: &[u8; 16], counter_token16: &[u8; 16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(UDP_COOKIE_MUTUAL_RAW_LEN);
    out.push(OPS_TAG_UDP_COOKIE_V1);
    out.extend_from_slice(UDP_COOKIE_MAGIC);
    out.push(UDP_COOKIE_MODE_MUTUAL);
    out.extend_from_slice(echo_token16);
    out.extend_from_slice(counter_token16);
    debug_assert_eq!(out.len(), UDP_COOKIE_MUTUAL_RAW_LEN);
    out
}

fn try_decode_udp_cookie_frame(
    payload: &[u8],
    auth_mode: ChannelAuthMode,
    mac_key: Option<&[u8; 32]>,
) -> Option<(u8, [u8; 16], Option<[u8; 16]>)> {
    let inner = if payload.first() == Some(&OPS_TAG_PQ_AUTH_V1) {
        let key = mac_key?;
        open_pq_auth_frame(key, payload).ok()?
    } else {
        if auth_mode == ChannelAuthMode::StrictPqMac {
            return None;
        }
        payload
    };
    if inner.len() < UDP_COOKIE_RAW_LEN
        || inner[0] != OPS_TAG_UDP_COOKIE_V1
        || &inner[1..8] != UDP_COOKIE_MAGIC
    {
        return None;
    }
    let mode = inner[8];
    if mode == UDP_COOKIE_MODE_MUTUAL {
        if inner.len() != UDP_COOKIE_MUTUAL_RAW_LEN {
            return None;
        }
        let mut token = [0u8; 16];
        token.copy_from_slice(&inner[9..25]);
        let mut counter = [0u8; 16];
        counter.copy_from_slice(&inner[25..41]);
        return Some((mode, token, Some(counter)));
    }
    if inner.len() != UDP_COOKIE_RAW_LEN
        || (mode != UDP_COOKIE_MODE_CHALLENGE && mode != UDP_COOKIE_MODE_RESPONSE)
    {
        return None;
    }
    let mut token = [0u8; 16];
    token.copy_from_slice(&inner[9..25]);
    Some((mode, token, None))
}

fn compute_udp_cookie_token(
    secret: &[u8; 32],
    flock_tag: FlockTag,
    src: SocketAddr,
    slot: u64,
) -> [u8; 16] {
    let mut h = blake3::Hasher::new_keyed(secret);
    h.update(b"LNUDPCOOKIE1");
    h.update(&flock_tag.0);
    match src {
        SocketAddr::V4(v4) => {
            h.update(&[4u8]);
            h.update(&v4.ip().octets());
            h.update(&v4.port().to_le_bytes());
        }
        SocketAddr::V6(v6) => {
            h.update(&[6u8]);
            h.update(&v6.ip().octets());
            h.update(&v6.port().to_le_bytes());
        }
    }
    h.update(&slot.to_le_bytes());
    let full = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&full.as_bytes()[..16]);
    out
}

fn ct_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn issue_udp_cookie_challenge(state: &HubServerState, src: SocketAddr, now: Instant) -> Vec<u8> {
    let slot = now.saturating_duration_since(state.boot_instant).as_secs() / UDP_COOKIE_SLOT_SECS;
    let flock_tag = FlockTag::derive(&state.runtime.state.config.channel_id);
    let token = compute_udp_cookie_token(&state.udp_cookie_secret, flock_tag, src, slot);
    state.wrap_wire_frame(encode_udp_cookie_raw(UDP_COOKIE_MODE_CHALLENGE, &token))
}

fn verify_udp_cookie_response(
    state: &HubServerState,
    src: SocketAddr,
    token: &[u8; 16],
    now: Instant,
) -> bool {
    let cur_slot =
        now.saturating_duration_since(state.boot_instant).as_secs() / UDP_COOKIE_SLOT_SECS;
    let flock_tag = FlockTag::derive(&state.runtime.state.config.channel_id);
    let expected_cur = compute_udp_cookie_token(&state.udp_cookie_secret, flock_tag, src, cur_slot);
    if ct_eq_16(token, &expected_cur) {
        return true;
    }
    if cur_slot > 0 {
        let expected_prev =
            compute_udp_cookie_token(&state.udp_cookie_secret, flock_tag, src, cur_slot - 1);
        if ct_eq_16(token, &expected_prev) {
            return true;
        }
    }
    false
}

/// Process one inbound UDP datagram (`0x20`, `0x21`, or `0x22`) from `src`:
/// - Auto-learns `src` in `peer_table` when `flock_tag` / signature is valid (`B4` bidirectional hub-and-spoke!).
/// - Replies with missing repairs PLUS a reciprocal `SyncDigestV1` when `src` may hold ops we lack.
/// - Relays newly committed eager `SignedTx`s to all other peers in `peer_table` (`<10ms` spoke-to-spoke!).
pub fn ingest_udp_datagram(
    state: &mut HubServerState,
    peer_table: &mut UdpPeerTable,
    src: SocketAddr,
    payload: &[u8],
    reply_salt: u32,
    now: Instant,
) -> Result<Vec<(SocketAddr, Vec<u8>)>, OpsRuntimeError> {
    let auth_mode = state.runtime.state.config.channel_auth_mode;
    let mac_key = state.pq_channel_mac_key();
    if let Some((cookie_mode, token16, opt_counter16)) =
        try_decode_udp_cookie_frame(payload, auth_mode, mac_key.as_ref())
    {
        return match cookie_mode {
            UDP_COOKIE_MODE_CHALLENGE => {
                // Automatically echo the stateless cookie response (piggybacking our own counter-
                // challenge when `src` is not yet in `peer_table`) plus our current SyncDigestV1
                // so mutual dynamic-IP verification completes in 1 RTT (`F-09`).
                let echo = if peer_table.is_known(src, now) {
                    state.wrap_wire_frame(encode_udp_cookie_raw(UDP_COOKIE_MODE_RESPONSE, &token16))
                } else {
                    let slot = now.saturating_duration_since(state.boot_instant).as_secs()
                        / UDP_COOKIE_SLOT_SECS;
                    let flock_tag = FlockTag::derive(&state.runtime.state.config.channel_id);
                    let counter =
                        compute_udp_cookie_token(&state.udp_cookie_secret, flock_tag, src, slot);
                    state.wrap_wire_frame(encode_udp_cookie_mutual_raw(&token16, &counter))
                };
                let our_digest = state.encode_sync_digest(reply_salt);
                Ok(vec![(src, echo), (src, our_digest)])
            }
            UDP_COOKIE_MODE_MUTUAL => {
                if verify_udp_cookie_response(state, src, &token16, now) {
                    peer_table.touch(src, now);
                    let mut replies = Vec::with_capacity(2);
                    if let Some(counter16) = opt_counter16 {
                        replies.push((
                            src,
                            state.wrap_wire_frame(encode_udp_cookie_raw(
                                UDP_COOKIE_MODE_RESPONSE,
                                &counter16,
                            )),
                        ));
                    }
                    replies.push((src, state.encode_sync_digest(reply_salt)));
                    Ok(replies)
                } else {
                    Ok(Vec::new())
                }
            }
            UDP_COOKIE_MODE_RESPONSE => {
                if verify_udp_cookie_response(state, src, &token16, now) {
                    peer_table.touch(src, now);
                    Ok(vec![(src, state.encode_sync_digest(reply_salt))])
                } else {
                    Ok(Vec::new())
                }
            }
            _ => Ok(Vec::new()),
        };
    }
    let Ok((frame, pq_authenticated)) =
        decode_wire_frame_with_auth(payload, auth_mode, mac_key.as_ref())
    else {
        return Ok(Vec::new());
    };
    let mut outbound = Vec::new();
    match frame {
        OpsWireFrame::SyncDigest(digest) => {
            let local_matching = compute_sync_digest(&state.runtime.state, digest.salt_nonce);
            if digest.flock_tag != local_matching.flock_tag {
                return Ok(Vec::new());
            }
            // H-5 + F-09:
            // - Static `--udp-peer` entries and already cookie-verified dynamic peers in
            //   `UdpPeerTable` bypass the cookie challenge for instant 1-RTT repair.
            // - An unknown dynamic `SocketAddr` presenting a valid `0x26`-MAC'd `49 B` digest MUST
            //   first echo a stateless BLAKE3 UDP cookie (`25 B` raw / `42 B` `0x26`-MAC'd < `49 B`)
            //   before entering `UdpPeerTable` or triggering a multi-packet bucket dump, defeating
            //   captured-packet spoofed-IP table eviction and reflection amplification!
            // - Unauthenticated bare digests from unknown IPs drop with zero bytes.
            if peer_table.is_known(src, now) {
                peer_table.touch(src, now);
            } else if pq_authenticated {
                let challenge = issue_udp_cookie_challenge(state, src, now);
                return Ok(vec![(src, challenge)]);
            } else {
                return Ok(Vec::new());
            }
            for burn in compute_repair_pq_burns(&state.runtime.state, &digest) {
                outbound.push((src, state.wrap_wire_frame(burn.encode().to_vec())));
            }
            state
                .udp_repair_cooldown
                .retain(|_, (_, t)| now.saturating_duration_since(*t) < REPAIR_UNACCEPTED_COOLDOWN);
            let repairs = compute_repair_ops(&state.runtime.state, &digest);
            emit_udp_repairs_with_cooldown(state, src, repairs, now, &mut outbound);
        }
        OpsWireFrame::SyncSubDigest(sub_digest) => {
            let expected_tag = FlockTag::derive(&state.runtime.state.config.channel_id);
            if sub_digest.bucket_idx > 7 || sub_digest.flock_tag != expected_tag {
                return Ok(Vec::new());
            }
            if peer_table.is_known(src, now) {
                peer_table.touch(src, now);
            } else if pq_authenticated {
                let challenge = issue_udp_cookie_challenge(state, src, now);
                return Ok(vec![(src, challenge)]);
            } else {
                return Ok(Vec::new());
            }
            for burn in compute_sub_bucket_repair_pq_burns(&state.runtime.state, &sub_digest) {
                outbound.push((src, state.wrap_wire_frame(burn.encode().to_vec())));
            }
            let local_sub = compute_sync_sub_digest(
                &state.runtime.state,
                sub_digest.salt_nonce,
                sub_digest.bucket_idx,
            );
            let peer_may_have_missing = (0..64).any(|sb| {
                local_sub.sub_digests[sb] != sub_digest.sub_digests[sb]
                    && sub_digest.sub_digests[sb] != 0
            });
            if peer_may_have_missing
                && !state.already_sent_sub_digest(sub_digest.salt_nonce, sub_digest.bucket_idx)
            {
                state.record_sent_sub_digest(sub_digest.salt_nonce, sub_digest.bucket_idx);
                outbound.push((src, state.wrap_wire_frame(local_sub.encode().to_vec())));
            }
            state
                .udp_repair_cooldown
                .retain(|_, (_, t)| now.saturating_duration_since(*t) < REPAIR_UNACCEPTED_COOLDOWN);
            let repairs = compute_sub_bucket_repair_ops(&state.runtime.state, &sub_digest);
            emit_udp_repairs_with_cooldown(state, src, repairs, now, &mut outbound);
        }
        OpsWireFrame::SignedTx(tx) => {
            let unknown_pq_peer = pq_authenticated
                && !state.runtime.state.config.is_known_principal(&tx.signer)
                && !state.runtime.state.blocked_latch.contains(&tx.signer);
            absorb_and_relay_udp_tx(state, peer_table, src, tx, reply_salt, now, &mut outbound)?;
            if unknown_pq_peer && peer_table.is_known(src, now) {
                for vf in state.maybe_request_or_catchup_roster_vouches(now) {
                    outbound.push((src, vf));
                }
            }
        }
        OpsWireFrame::TxHalf(half) => {
            let cfg = &state.runtime.state.config;
            let blk = &state.runtime.state.blocked_latch;
            let res = state
                .half_reassembler
                .push_half_authorized(half, |p| cfg.is_known_principal(p) && !blk.contains(p));
            if let Ok(Some(tx)) = res {
                absorb_and_relay_udp_tx(
                    state,
                    peer_table,
                    src,
                    tx,
                    reply_salt,
                    now,
                    &mut outbound,
                )?;
            }
        }
        OpsWireFrame::HubBeacon(beacon) => {
            let pk = beacon.hub_pk;
            let replies = state.ingest_hub_beacon(beacon, Some(src), now)?;
            if state.runtime.state.config.members.contains(&pk)
                && !state.runtime.state.blocked_latch.contains(&pk)
            {
                peer_table.touch(src, now);
            }
            for raw in replies {
                outbound.push((src, raw));
            }
        }
        OpsWireFrame::HubLinkGrant(grant) => {
            let replies = state.ingest_hub_link_grant(grant, Some(src), now)?;
            if !replies.is_empty() {
                peer_table.touch(src, now);
                for raw in replies {
                    outbound.push((src, raw));
                }
            }
        }
        OpsWireFrame::PqBurn(burn) => {
            if let Some(wrapped) = state.ingest_pq_burn(burn, now)? {
                peer_table.touch(src, now);
                state.push_rf_control(wrapped.clone());
                for peer_addr in peer_table.active_addrs(now) {
                    if peer_addr != src {
                        outbound.push((peer_addr, wrapped.clone()));
                    }
                }
            }
        }
        OpsWireFrame::RosterVouch(vouch) => match state.ingest_roster_vouch(vouch, now)? {
            RosterVouchOutcome::NewlyApplied(wrapped) => {
                peer_table.touch(src, now);
                state.push_rf_control(wrapped.clone());
                for peer_addr in peer_table.active_addrs(now) {
                    if peer_addr != src {
                        outbound.push((peer_addr, wrapped.clone()));
                    }
                }
                outbound.push((src, state.encode_sync_digest(reply_salt)));
            }
            RosterVouchOutcome::AlreadyKnownVerified => {
                if peer_table.is_known(src, now) {
                    peer_table.touch(src, now);
                    for vf in state.maybe_catchup_roster_vouches(now) {
                        outbound.push((src, vf));
                    }
                } else if pq_authenticated {
                    outbound.push((src, issue_udp_cookie_challenge(state, src, now)));
                }
            }
            RosterVouchOutcome::Rejected => {}
        },
    }
    Ok(outbound)
}

fn emit_udp_repairs_with_cooldown(
    state: &mut HubServerState,
    src: SocketAddr,
    repairs: Vec<SignedOpsTxV1>,
    now: Instant,
    outbound: &mut Vec<(SocketAddr, Vec<u8>)>,
) {
    for tx in repairs {
        let Ok(h) = tx.op_hash() else {
            continue;
        };
        if state
            .udp_repair_cooldown
            .get(&(src, h))
            .is_some_and(|(cnt, _)| *cnt >= MAX_REPAIR_ATTEMPTS_BEFORE_COOLDOWN)
        {
            continue;
        }
        if let Ok(raw_inner) = tx.encode() {
            let raw = state.wrap_wire_frame(raw_inner);
            if state.udp_repair_cooldown.len() >= 512
                && !state.udp_repair_cooldown.contains_key(&(src, h))
                && let Some((oldest_k, _)) = state
                    .udp_repair_cooldown
                    .iter()
                    .min_by_key(|(_, (_, t))| *t)
                    .map(|(k, v)| (*k, *v))
            {
                state.udp_repair_cooldown.remove(&oldest_k);
            }
            state
                .udp_repair_cooldown
                .entry((src, h))
                .and_modify(|(cnt, ts)| {
                    *cnt = cnt.saturating_add(1);
                    *ts = now;
                })
                .or_insert((1, now));
            outbound.push((src, raw));
        }
    }
}

fn absorb_and_relay_udp_tx(
    state: &mut HubServerState,
    peer_table: &mut UdpPeerTable,
    src: SocketAddr,
    tx: SignedOpsTxV1,
    reply_salt: u32,
    now: Instant,
    outbound: &mut Vec<(SocketAddr, Vec<u8>)>,
) -> Result<(), OpsRuntimeError> {
    let Ok(op_hash) = tx.op_hash() else {
        return Ok(());
    };
    let is_verified_roster_tx = {
        let cfg = &state.runtime.state.config;
        let blk = &state.runtime.state.blocked_latch;
        cfg.is_known_principal(&tx.signer)
            && !blk.contains(&tx.signer)
            && tx.verify(&cfg.channel_id).is_ok()
    };
    if !is_verified_roster_tx {
        return Ok(());
    }
    let raw_relay = tx.encode().ok().map(|r| state.wrap_wire_frame(r));
    let rf_bridge_copy = tx.clone();
    let newly_committed = state.ingest_signed_tx(tx, now)?;
    let now_committed = state.runtime.state.committed.op_log.contains_key(&op_hash);
    if !peer_table.is_known(src, now) && !newly_committed {
        // Replayed already-known SignedTx from an unknown SocketAddr: require cookie echo first (`F-09`).
        outbound.push((src, issue_udp_cookie_challenge(state, src, now)));
        return Ok(());
    }
    let newly_learned = peer_table.touch(src, now);
    if newly_learned {
        let our_digest = state.encode_sync_digest(reply_salt);
        outbound.push((src, our_digest));
    }
    if now_committed && newly_committed {
        enqueue_eager_rf_only(state, rf_bridge_copy);
        if let Some(raw) = raw_relay {
            for peer_addr in peer_table.active_addrs(now) {
                if peer_addr != src {
                    outbound.push((peer_addr, raw.clone()));
                }
            }
        }
    }
    Ok(())
}

/// Transport trait over a USB-CDC MeshCore Companion serial port so the Hub's hot-unplug /
/// battery-swap reconnect loop can be driven deterministically in DST as well as on real TTYs.
pub trait MeshSerialIo {
    fn read_chunk(&mut self, buf: &mut [u8]) -> std::io::Result<usize>;
    fn write_all(&mut self, data: &[u8]) -> std::io::Result<()>;
    fn is_healthy(&self) -> bool;
}

impl MeshSerialIo for SerialPort {
    fn read_chunk(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        SerialPort::read_chunk(self, buf)
    }

    fn write_all(&mut self, data: &[u8]) -> std::io::Result<()> {
        SerialPort::write_all(self, data)
    }

    fn is_healthy(&self) -> bool {
        SerialPort::is_healthy(self)
    }
}

/// Prefix of the stable radio names created by `deploy/appliance/99-lantern-radio.rules`.
const APPLIANCE_RADIO_PREFIX: &str = "ttyLANTERN_";

/// Resolve the appliance's own `/dev/ttyLANTERN_*` udev symlink to its device node.
///
/// Every other path is returned unchanged, and the serial drivers still open the result with
/// `O_NOFOLLOW`, so arbitrary symlinks stay rejected. Call before each (re)connect: a replugged
/// radio can come back as a different `ttyACM*` / `ttyUSB*`.
fn resolve_radio_port(path: &Path) -> io::Result<PathBuf> {
    resolve_radio_port_in(Path::new("/dev"), path)
}

fn resolve_radio_port_in(dev_dir: &Path, path: &Path) -> io::Result<PathBuf> {
    let is_appliance_name = path.parent() == Some(dev_dir)
        && path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with(APPLIANCE_RADIO_PREFIX));
    if !is_appliance_name {
        return Ok(path.to_path_buf());
    }
    let target = fs::read_link(path)?;
    // udev writes a bare sibling name (`ttyACM0`); refuse anything that could leave `/dev`.
    let is_usb_tty = target.to_str().is_some_and(|t| {
        ["ttyACM", "ttyUSB"].iter().any(|prefix| {
            t.strip_prefix(prefix)
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        })
    });
    if !is_usb_tty {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "{} points to {}, not a USB serial device",
                path.display(),
                target.display()
            ),
        ));
    }
    Ok(dev_dir.join(target))
}

/// Outcome of a single [`MeshCoreSerialSession::poll_once`] step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SerialPollOutcome {
    /// Bytes were read and decoded; call again without sleeping.
    ReadActive,
    /// Idle `VTIME` timeout or `WouldBlock` on a healthy TTY; caller may sleep briefly.
    IdleHealthy,
    /// Underlying USB radio disconnected or errored (`ENXIO`/`EIO` or `!is_healthy()`); caller
    /// must drop the port handle immediately, set `RadioLink::Down`, and reopen after backoff.
    Disconnected,
}

/// Explicit state machine for a single connected MeshCore USB-CDC serial session.
///
/// Constructing a fresh `MeshCoreSerialSession` on each reconnect guarantees:
/// 1. `MeshCoreStreamDecoder` starts clean (partial bytes from a mid-frame battery brownout never
///    swallow the first valid packet after battery replacement).
/// 2. `AppStart` is sent immediately to re-arm MeshCore Companion host notifications.
/// 3. An immediate catch-up `SyncDigestV1` fires within `250ms` of reconnecting so ops missed
///    while the radio battery was swapped are pulled right away.
pub struct MeshCoreSerialSession {
    decoder: MeshCoreStreamDecoder,
    buf: [u8; 512],
    radio: RadioLink,
    self_id: PeerId,
    ch_idx: u8,
    beacon_ch_idx: u8,
    mode: MeshCoreBridgeMode,
    ssid: String,
    beacon_secs: u64,
    sync_secs: u64,
    salt: u32,
    next_sync_due: Instant,
    next_hub_beacon_due: Instant,
    last_beacon: Instant,
}

/// Static bridge parameters passed into [`MeshCoreSerialSession::connect_and_init`].
#[derive(Debug, Clone)]
pub struct MeshCoreSerialParams {
    pub self_id: PeerId,
    /// MeshCore channel slot monitored for structured radio ops (default `1` = `#lantern`).
    pub ch_idx: u8,
    /// MeshCore channel slot used for optional discovery beacons (default `0` = `Public`).
    pub beacon_ch_idx: u8,
    pub mode: MeshCoreBridgeMode,
    pub ssid: String,
    pub beacon_secs: u64,
    pub sync_secs: u64,
}

impl MeshCoreSerialSession {
    pub fn connect_and_init<P: MeshSerialIo>(
        serial: &mut P,
        st_mc: &Arc<Mutex<HubServerState>>,
        params: MeshCoreSerialParams,
        initial_salt: u32,
        now: Instant,
    ) -> Result<Self, std::io::Error> {
        set_hub_radio_link(st_mc, RadioLink::Starting);
        if let Ok(init_frame) = (MeshCoreCommand::AppStart {
            app_name: "lantern".to_string(),
        })
        .to_serial_frame()
        {
            serial.write_all(&init_frame)?;
        }
        // Auto-provision the `#lantern` hashtag channel on non-Public slots (`ch_idx != 0`)
        // so operators never need to pre-configure the hub's USB companion radio manually.
        if params.mode == MeshCoreBridgeMode::Bridge
            && params.ch_idx != 0
            && let Ok(ch_frame) = (MeshCoreCommand::SetChannel {
                channel_idx: params.ch_idx,
                name: LANTERN_HASHTAG_CHANNEL.to_string(),
                secret: LANTERN_HASHTAG_SECRET,
            })
            .to_serial_frame()
        {
            serial.write_all(&ch_frame)?;
        }
        Ok(Self {
            decoder: MeshCoreStreamDecoder::new(),
            buf: [0u8; 512],
            radio: RadioLink::Starting,
            self_id: params.self_id,
            ch_idx: params.ch_idx,
            beacon_ch_idx: params.beacon_ch_idx,
            mode: params.mode,
            ssid: params.ssid,
            beacon_secs: params.beacon_secs,
            sync_secs: params.sync_secs.max(15),
            salt: initial_salt,
            // Catch up missed mesh ops promptly after a radio battery swap / hot-replug!
            next_sync_due: now + Duration::from_millis(250),
            next_hub_beacon_due: now
                + trickle_jittered_interval(HUB_BEACON_INTERVAL_SECS, params.self_id, initial_salt),
            last_beacon: now,
        })
    }

    pub fn current_salt(&self) -> u32 {
        self.salt
    }

    pub fn poll_once<P: MeshSerialIo>(
        &mut self,
        serial: &mut P,
        st_mc: &Arc<Mutex<HubServerState>>,
        pace_sleep: impl Fn(Duration),
        now: Instant,
    ) -> SerialPollOutcome {
        let read = serial.read_chunk(&mut self.buf);
        let outcome = match read {
            Ok(n) if n > 0 => {
                if self.radio != RadioLink::Up {
                    self.radio = RadioLink::Up;
                    set_hub_radio_link(st_mc, RadioLink::Up);
                }
                for ev in self
                    .decoder
                    .push_bytes(&self.buf[..n])
                    .into_iter()
                    .flatten()
                {
                    if matches!(ev, MeshCoreEvent::MsgWaiting)
                        && let Ok(f) = MeshCoreCommand::SyncNextMessage.to_serial_frame()
                        && serial.write_all(&f).is_err()
                    {
                        self.radio = RadioLink::Down;
                        set_hub_radio_link(st_mc, RadioLink::Down);
                        return SerialPollOutcome::Disconnected;
                    }
                    let mut guard = match st_mc.lock() {
                        Ok(g) => g,
                        Err(p) => p.into_inner(),
                    };
                    let _ = ingest_meshcore_event_with_mode(
                        &mut guard,
                        &ev,
                        Some(self.ch_idx),
                        self.mode,
                        true,
                        now,
                    );
                }
                SerialPollOutcome::ReadActive
            }
            Ok(_) => {
                if !serial.is_healthy() {
                    self.radio = RadioLink::Down;
                    set_hub_radio_link(st_mc, RadioLink::Down);
                    return SerialPollOutcome::Disconnected;
                }
                SerialPollOutcome::IdleHealthy
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                ) =>
            {
                if !serial.is_healthy() {
                    self.radio = RadioLink::Down;
                    set_hub_radio_link(st_mc, RadioLink::Down);
                    return SerialPollOutcome::Disconnected;
                }
                SerialPollOutcome::IdleHealthy
            }
            Err(_) => {
                self.radio = RadioLink::Down;
                set_hub_radio_link(st_mc, RadioLink::Down);
                return SerialPollOutcome::Disconnected;
            }
        };

        // Eager RF push + due Trickle repairs, paced at 65ms per frame so UART buffers never overflow!
        let rf_frames = {
            let mut guard = match st_mc.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            let mut frames = guard.drain_rf_control_frames();
            frames.extend(guard.drain_eager_rf_frames(MAX_RAW_PAYLOAD_LEN));
            frames.extend(guard.flush_due_rf_repairs(
                now,
                MAX_RAW_PAYLOAD_LEN,
                MAX_RF_REPAIR_TXS_PER_STEP,
            ));
            frames
        };
        for (idx, raw) in rf_frames.iter().enumerate() {
            if idx > 0 {
                pace_sleep(MESHCORE_UART_PACE);
            }
            let cmd = MeshCoreCommand::SendRawData {
                path: Vec::new(),
                payload: raw.clone(),
            };
            if let Ok(f) = cmd.to_serial_frame()
                && serial.write_all(&f).is_err()
            {
                {
                    let mut guard = match st_mc.lock() {
                        Ok(g) => g,
                        Err(p) => p.into_inner(),
                    };
                    guard.requeue_unsent_rf_frames(&rf_frames[idx..]);
                }
                self.radio = RadioLink::Down;
                set_hub_radio_link(st_mc, RadioLink::Down);
                return SerialPollOutcome::Disconnected;
            }
        }

        if now >= self.next_sync_due {
            self.salt = self.salt.wrapping_add(1);
            self.next_sync_due =
                now + trickle_jittered_interval(self.sync_secs, self.self_id, self.salt);
            let digest_raw = {
                let guard = match st_mc.lock() {
                    Ok(g) => g,
                    Err(p) => p.into_inner(),
                };
                guard.encode_sync_digest(self.salt)
            };
            let cmd = MeshCoreCommand::SendRawData {
                path: Vec::new(),
                payload: digest_raw,
            };
            if let Ok(f) = cmd.to_serial_frame()
                && serial.write_all(&f).is_err()
            {
                self.radio = RadioLink::Down;
                set_hub_radio_link(st_mc, RadioLink::Down);
                return SerialPollOutcome::Disconnected;
            }
        }

        if now >= self.next_hub_beacon_due {
            self.salt = self.salt.wrapping_add(1);
            self.next_hub_beacon_due =
                now + trickle_jittered_interval(HUB_BEACON_INTERVAL_SECS, self.self_id, self.salt);
            let beacon_raw = {
                let mut guard = match st_mc.lock() {
                    Ok(g) => g,
                    Err(p) => p.into_inner(),
                };
                guard.build_hub_beacon().ok().and_then(|b| b.encode().ok())
            };
            if let Some(payload) = beacon_raw {
                let cmd = MeshCoreCommand::SendRawData {
                    path: Vec::new(),
                    payload,
                };
                if let Ok(f) = cmd.to_serial_frame()
                    && serial.write_all(&f).is_err()
                {
                    self.radio = RadioLink::Down;
                    set_hub_radio_link(st_mc, RadioLink::Down);
                    return SerialPollOutcome::Disconnected;
                }
            }
        }

        if self.mode == MeshCoreBridgeMode::Bridge
            && self.beacon_secs > 0
            && now.saturating_duration_since(self.last_beacon)
                >= Duration::from_secs(self.beacon_secs)
        {
            self.last_beacon = now;
            let msg = {
                let guard = match st_mc.lock() {
                    Ok(g) => g,
                    Err(p) => p.into_inner(),
                };
                format_civic_beacon(&guard, &self.ssid)
            };
            let cmd = MeshCoreCommand::SendChannelTxtMsg {
                txt_type: 0,
                channel_idx: self.beacon_ch_idx,
                timestamp: 0,
                text: msg,
            };
            if let Ok(f) = cmd.to_serial_frame()
                && serial.write_all(&f).is_err()
            {
                self.radio = RadioLink::Down;
                set_hub_radio_link(st_mc, RadioLink::Down);
                return SerialPollOutcome::Disconnected;
            }
        }

        outcome
    }
}

/// Async UDP datagram abstraction so deterministic concurrency tests drive the exact production
/// `tokio::select!` sync loop over simulated slow/lossy sockets inside the offline sandbox.
pub trait UdpDatagramIo: Send + 'static {
    fn recv_from(
        &mut self,
        buf: &mut [u8],
    ) -> impl std::future::Future<Output = std::io::Result<(usize, SocketAddr)>> + Send;

    fn send_to(
        &mut self,
        buf: &[u8],
        target: SocketAddr,
    ) -> impl std::future::Future<Output = std::io::Result<usize>> + Send;
}

impl UdpDatagramIo for UdpSocket {
    async fn recv_from(&mut self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        UdpSocket::recv_from(self, buf).await
    }

    async fn send_to(&mut self, buf: &[u8], target: SocketAddr) -> std::io::Result<usize> {
        UdpSocket::send_to(self, buf, target).await
    }
}

/// Run the Hub's async bidirectional UDP sync `tokio::select!` loop forever (or until cancelled).
pub async fn run_udp_sync_loop<U: UdpDatagramIo>(
    mut sock: U,
    st_udp: Arc<Mutex<HubServerState>>,
    udp_notify: Arc<Notify>,
    initial_peers: UdpPeerTable,
    self_id: PeerId,
    sync_secs: u64,
) {
    let mut peer_table = initial_peers;
    let mut rx_buf = [0u8; 512];
    let mut salt: u32 = 100;
    let mut next_tick =
        tokio::time::Instant::now() + trickle_jittered_interval(sync_secs, self_id, salt);
    let mut next_hub_beacon = tokio::time::Instant::now()
        + trickle_jittered_interval(HUB_BEACON_INTERVAL_SECS, self_id, salt.wrapping_add(7));
    loop {
        tokio::select! {
            res = sock.recv_from(&mut rx_buf) => {
                if let Ok((n, src)) = res {
                    salt = salt.wrapping_add(1);
                    let now = Instant::now();
                    let outbound = {
                        let mut guard = match st_udp.lock() {
                            Ok(g) => g,
                            Err(p) => p.into_inner(),
                        };
                        ingest_udp_datagram(
                            &mut guard,
                            &mut peer_table,
                            src,
                            &rx_buf[..n],
                            salt,
                            now,
                        )
                        .unwrap_or_default()
                    };
                    for (dst, raw) in outbound {
                        let _ = sock.send_to(&raw, dst).await;
                    }
                }
            }
            _ = udp_notify.notified() => {
                let now = Instant::now();
                let (ctrl_frames, txs, mac_key, targets) = {
                    let mut guard = match st_udp.lock() {
                        Ok(g) => g,
                        Err(p) => p.into_inner(),
                    };
                    (
                        guard.drain_udp_control_frames(),
                        guard.drain_eager_udp_txs(),
                        guard.pq_channel_mac_key(),
                        peer_table.active_addrs(now),
                    )
                };
                for (maybe_dst, raw) in ctrl_frames {
                    if let Some(dst) = maybe_dst {
                        let _ = sock.send_to(&raw, dst).await;
                    } else {
                        for dst in &targets {
                            let _ = sock.send_to(&raw, *dst).await;
                        }
                    }
                }
                for tx in txs {
                    if let Ok(raw_inner) = tx.encode() {
                        let raw = if let Some(ref k) = mac_key {
                            seal_pq_auth_frame(k, &raw_inner).unwrap_or(raw_inner)
                        } else {
                            raw_inner
                        };
                        for dst in &targets {
                            let _ = sock.send_to(&raw, *dst).await;
                        }
                    }
                }
            }
            _ = tokio::time::sleep_until(next_tick) => {
                salt = salt.wrapping_add(1);
                next_tick = tokio::time::Instant::now()
                    + trickle_jittered_interval(sync_secs, self_id, salt);
                let now = Instant::now();
                let (digest_bytes, targets) = {
                    let guard = match st_udp.lock() {
                        Ok(g) => g,
                        Err(p) => p.into_inner(),
                    };
                    (
                        guard.encode_sync_digest(salt),
                        peer_table.active_addrs(now),
                    )
                };
                for dst in targets {
                    let _ = sock.send_to(&digest_bytes, dst).await;
                }
            }
            _ = tokio::time::sleep_until(next_hub_beacon) => {
                salt = salt.wrapping_add(1);
                next_hub_beacon = tokio::time::Instant::now()
                    + trickle_jittered_interval(HUB_BEACON_INTERVAL_SECS, self_id, salt);
                let now = Instant::now();
                let (beacon_opt, targets) = {
                    let mut guard = match st_udp.lock() {
                        Ok(g) => g,
                        Err(p) => p.into_inner(),
                    };
                    (
                        guard.build_hub_beacon().ok().and_then(|b| b.encode().ok()),
                        peer_table.active_addrs(now),
                    )
                };
                if let Some(raw) = beacon_opt {
                    for dst in targets {
                        let _ = sock.send_to(&raw, dst).await;
                    }
                }
            }
        }
    }
}

fn set_hub_radio_link(st: &Arc<Mutex<HubServerState>>, radio: RadioLink) {
    let mut guard = match st.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    guard.link.set_radio(radio);
}

/// Alias for [`run_meshcore_civic_hub`] reflecting multi-radio (`RadioTransport`) support (`D10`/`D12`).
pub use run_meshcore_civic_hub as run_civic_hub;

/// Run the `<4 KB` Shelter Hub HTTP server with shared-state UDP (`Wi-Fi`/`HaLow`) and
/// optional MeshCore / Meshtastic USB serial bridges (`lantern` v1).
#[allow(clippy::too_many_arguments)]
pub fn run_meshcore_civic_hub<R: RngCore + rand::CryptoRng>(
    channel: &str,
    listen: &str,
    blob_dir: Option<PathBuf>,
    civic: MeshCoreCivicConfig,
    vault: LanternVault,
    vault_path: &Path,
    session_key: VaultSessionKey,
    rng: &mut R,
) -> Result<(), OpsRuntimeError> {
    let _vault_lock = VaultFileLock::try_acquire(vault_path)?;
    let observed_epoch = current_utc_day_epoch();
    let mut rt = vault.load_ops_runtime(channel, observed_epoch)?;
    if civic.max_guests_per_hub > 0 {
        rt.state.config.max_guests_per_hub = civic
            .max_guests_per_hub
            .min(lantern_ops::MAX_WIRE_GUEST_SLOT.saturating_add(1));
    }
    let self_id = rt.state.config.self_id;
    let petnames = vault.build_petname_map();
    let mut config = HubConfig::new(listen.to_string(), blob_dir.clone(), rng);
    config.set_csrf_secret(vault.derive_hub_csrf_secret(channel)?);
    config.desk_pin = civic.desk_pin.clone();
    config.map_tiles_dir = civic.map_tiles_dir.clone();
    let ferry_secret = vault.channel_ferry_secret(channel)?;
    let persistence: Option<Box<dyn OpsPersistence>> = Some(Box::new(LanternVaultPersistence {
        vault,
        vault_path: vault_path.to_path_buf(),
        session_key,
    }));
    let mut hub_state = HubServerState::new(rt, petnames, config, observed_epoch, persistence);
    hub_state.set_ferry_secret(ferry_secret);
    hub_state.persist_ownership_next_to(vault_path)?;
    if let Some(ref dir) = blob_dir {
        match sync_blob_dir_pins(&mut hub_state, dir) {
            Ok(pinned) if pinned > 0 => {
                eprintln!(
                    "lantern: verified & pinned {pinned} file(s) from {}",
                    dir.display()
                );
            }
            Ok(_) => {}
            Err(e) => {
                eprintln!(
                    "lantern: warning: could not scan --blob-dir {}: {e}",
                    dir.display()
                );
            }
        }
    }
    let udp_notify = Arc::clone(&hub_state.udp_notify);
    let hub_state = Arc::new(Mutex::new(hub_state));

    let peers_disp = if civic.udp_peers.is_empty() {
        "auto".to_string()
    } else {
        civic.udp_peers.join(",")
    };
    println!(
        "lantern listening on http://{listen} (channel='{channel}', pk={}, blob_dir={}, meshcore={}, meshtastic={}, mode={:?}, udp={}, udp_peers={peers_disp})",
        self_id.to_hex(),
        blob_dir
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "none".into()),
        civic
            .meshcore_port
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "none".into()),
        civic
            .meshtastic_port
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "none".into()),
        civic.meshcore_mode,
        civic.udp_bind.as_deref().unwrap_or("none"),
    );

    // Optional MeshCore Companion USB serial bridge (`RadioTransport`) with hot-unplug recovery.
    if let Some(mc_path) = civic.meshcore_port.clone() {
        let transport_id = {
            let mut guard = match hub_state.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            guard.register_radio_transport(RadioLink::Starting)
        };
        let st_mc = Arc::clone(&hub_state);
        let ch_idx = civic.channel_idx;
        let beacon_ch_idx = civic.beacon_channel_idx;
        let mode = civic.meshcore_mode;
        let ssid = civic.wifi_ssid.clone();
        let beacon_secs = civic.beacon_interval_secs;
        let sync_secs = civic.sync_interval_secs.max(15);
        std::thread::spawn(move || {
            use crate::radio_transport::{
                MeshCoreTransport, RadioBridgeParams, RadioBridgeSession,
            };
            let mut salt: u32 = 1;
            let mut logged_down = false;
            loop {
                let serial = match resolve_radio_port(&mc_path)
                    .and_then(|port| SerialPort::open_115200(&port, 1))
                {
                    Ok(s) => {
                        if logged_down {
                            eprintln!("lantern: reconnected MeshCore radio {}", mc_path.display());
                            logged_down = false;
                        }
                        s
                    }
                    Err(e) => {
                        if !logged_down {
                            eprintln!(
                                "lantern: MeshCore serial {} unavailable ({e}); waiting for reconnect",
                                mc_path.display()
                            );
                            logged_down = true;
                        }
                        if let Ok(mut guard) = st_mc.lock() {
                            guard.set_transport_link(transport_id, RadioLink::Down);
                        }
                        std::thread::sleep(Duration::from_secs(1));
                        continue;
                    }
                };
                let Ok(mut transport) =
                    MeshCoreTransport::connect_and_init(serial, ch_idx, beacon_ch_idx, mode)
                else {
                    if let Ok(mut guard) = st_mc.lock() {
                        guard.set_transport_link(transport_id, RadioLink::Down);
                    }
                    std::thread::sleep(Duration::from_secs(1));
                    continue;
                };
                let mut session = RadioBridgeSession::new(
                    RadioBridgeParams::meshcore_default(
                        transport_id,
                        self_id,
                        mode,
                        ssid.clone(),
                        beacon_secs,
                        sync_secs,
                    ),
                    salt,
                    Instant::now(),
                );
                loop {
                    match session.poll_once(
                        &mut transport,
                        &st_mc,
                        std::thread::sleep,
                        Instant::now(),
                    ) {
                        SerialPollOutcome::ReadActive => {}
                        SerialPollOutcome::IdleHealthy => {
                            std::thread::sleep(Duration::from_millis(25));
                        }
                        SerialPollOutcome::Disconnected => {
                            salt = session.current_salt().wrapping_add(1);
                            eprintln!(
                                "lantern: MeshCore serial {} disconnected; releasing port for reconnect",
                                mc_path.display()
                            );
                            logged_down = true;
                            drop(transport);
                            std::thread::sleep(Duration::from_millis(500));
                            break;
                        }
                    }
                }
            }
        });
    }

    // Optional stock Meshtastic USB serial bridge (`RadioTransport`, `D12`) with hot-unplug recovery.
    if let Some(mt_path) = civic.meshtastic_port.clone() {
        let transport_id = {
            let mut guard = match hub_state.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            guard.register_radio_transport(RadioLink::Starting)
        };
        let st_mt = Arc::clone(&hub_state);
        let ch_idx = civic.meshtastic_channel_idx;
        let mode = civic.meshtastic_mode;
        let provision = civic.meshtastic_provision_channel;
        let hop_limit = civic.meshtastic_hop_limit.clamp(1, 7);
        let ssid = civic.wifi_ssid.clone();
        let beacon_secs = civic.beacon_interval_secs;
        let sync_secs = civic
            .sync_interval_secs
            .max(crate::radio_transport::MESHTASTIC_DEFAULT_SYNC_SECS);
        std::thread::spawn(move || {
            use crate::radio_transport::{
                MeshtasticTransport, RadioBridgeParams, RadioBridgeSession,
            };
            let mut salt: u32 = 1001;
            let mut logged_down = false;
            loop {
                let serial = match resolve_radio_port(&mt_path)
                    .and_then(|port| lantern_meshtastic::SerialPort::open_115200(&port, 1))
                {
                    Ok(s) => {
                        if logged_down {
                            eprintln!(
                                "lantern: reconnected Meshtastic radio {}",
                                mt_path.display()
                            );
                            logged_down = false;
                        }
                        s
                    }
                    Err(e) => {
                        if !logged_down {
                            eprintln!(
                                "lantern: Meshtastic serial {} unavailable ({e}); waiting for reconnect",
                                mt_path.display()
                            );
                            logged_down = true;
                        }
                        if let Ok(mut guard) = st_mt.lock() {
                            guard.set_transport_link(transport_id, RadioLink::Down);
                        }
                        std::thread::sleep(Duration::from_secs(1));
                        continue;
                    }
                };
                let Ok(mut transport) =
                    MeshtasticTransport::connect_and_init(serial, ch_idx, mode, provision)
                        .and_then(|t| t.with_hop_limit(hop_limit))
                else {
                    if let Ok(mut guard) = st_mt.lock() {
                        guard.set_transport_link(transport_id, RadioLink::Down);
                    }
                    std::thread::sleep(Duration::from_secs(1));
                    continue;
                };
                let mut session = RadioBridgeSession::new(
                    RadioBridgeParams::meshtastic_default(
                        transport_id,
                        self_id,
                        mode,
                        ssid.clone(),
                        beacon_secs,
                        sync_secs,
                    ),
                    salt,
                    Instant::now(),
                );
                loop {
                    match session.poll_once(
                        &mut transport,
                        &st_mt,
                        std::thread::sleep,
                        Instant::now(),
                    ) {
                        SerialPollOutcome::ReadActive => {}
                        SerialPollOutcome::IdleHealthy => {
                            std::thread::sleep(Duration::from_millis(25));
                        }
                        SerialPollOutcome::Disconnected => {
                            salt = session.current_salt().wrapping_add(1);
                            eprintln!(
                                "lantern: Meshtastic serial {} disconnected; releasing port for reconnect",
                                mt_path.display()
                            );
                            logged_down = true;
                            drop(transport);
                            std::thread::sleep(Duration::from_millis(500));
                            break;
                        }
                    }
                }
            }
        });
    }

    let tokio_rt = tokio::runtime::Runtime::new()?;
    tokio_rt.block_on(async move {
        // Periodic coarse UTC-day refresh so multi-day battery runs advance across midnight AND
        // dead-RTC Pis heal out of `ClockBadge::Unverified` once NTP/wall-clock is restored.
        {
            let st_clock = Arc::clone(&hub_state);
            tokio::spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_secs(60));
                loop {
                    interval.tick().await;
                    let today = current_utc_day_epoch();
                    let mut guard = match st_clock.lock() {
                        Ok(g) => g,
                        Err(p) => p.into_inner(),
                    };
                    let _ = guard.observe_wall_epoch(today);
                }
            });
        }

        // Optional shared-state Wi-Fi / Wi-Fi HaLow multi-peer bidirectional UDP sync task.
        if let Some(udp_bind) = civic.udp_bind.clone() {
            let st_udp = Arc::clone(&hub_state);
            let sync_secs = civic.sync_interval_secs.max(5);
            let mut initial_peers = UdpPeerTable::new();
            for raw_p in &civic.udp_peers {
                if let Ok(resolved) = tokio::net::lookup_host(raw_p.as_str()).await {
                    for sa in resolved {
                        initial_peers.add_static(sa);
                    }
                }
            }
            if let Ok(sock) = UdpSocket::bind(&udp_bind).await {
                tokio::spawn(run_udp_sync_loop(
                    sock,
                    st_udp,
                    udp_notify,
                    initial_peers,
                    self_id,
                    sync_secs,
                ));
            }
        }

        let listener = TcpListener::bind(listen).await?;
        serve_hub(listener, hub_state).await
    })?;
    Ok(())
}

#[cfg(test)]
mod radio_port_tests {
    use super::{resolve_radio_port, resolve_radio_port_in};
    use std::fs;
    use std::io;
    use std::os::unix::fs::symlink;
    use std::path::{Path, PathBuf};

    fn fake_dev(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("lantern-radio-port-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn appliance_name_follows_the_radio_across_replugs() {
        let dev = fake_dev("replug");
        let link = dev.join("ttyLANTERN_RADIO");
        for node in ["ttyACM0", "ttyACM1", "ttyUSB12"] {
            let _ = fs::remove_file(&link);
            symlink(node, &link).unwrap();
            assert_eq!(resolve_radio_port_in(&dev, &link).unwrap(), dev.join(node));
        }
        fs::remove_dir_all(&dev).unwrap();
    }

    #[test]
    fn appliance_name_refuses_targets_that_are_not_usb_serial_nodes() {
        let dev = fake_dev("hostile");
        let link = dev.join("ttyLANTERN_RADIO");
        for target in [
            "mem",
            "ttyS0",
            "ttyACM",
            "ttyACM0x",
            "../ttyACM0",
            "ttyACM0/../mem",
            "/etc/passwd",
        ] {
            let _ = fs::remove_file(&link);
            symlink(target, &link).unwrap();
            let err = resolve_radio_port_in(&dev, &link).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{target}");
        }
        fs::remove_dir_all(&dev).unwrap();
    }

    #[test]
    fn unplugged_appliance_name_is_an_error() {
        let dev = fake_dev("unplugged");
        let err = resolve_radio_port_in(&dev, &dev.join("ttyLANTERN_RADIO")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        fs::remove_dir_all(&dev).unwrap();
    }

    #[test]
    fn other_paths_are_left_for_the_driver_to_reject() {
        for path in ["/dev/ttyACM0", "/dev/my-radio", "/tmp/ttyLANTERN_RADIO"] {
            assert_eq!(
                resolve_radio_port(Path::new(path)).unwrap(),
                Path::new(path)
            );
        }
    }
}
