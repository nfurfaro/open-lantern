//! Who may do what from a browser on the Lantern Hub (zero-JS, cookie-based).
//!
//! Every web action is signed with the Hub's own key, and `lantern --init` makes the Hub a
//! coordinator, so the engine alone cannot tell guests apart. This module is the shell-side
//! gate that runs *before* the Hub signs anything. Three rules decide who may close a post:
//!
//! 1. Posts authored by anyone other than this Hub (mesh radios, member apps) never get a guest
//!    Close button: only their author's own device or the Hub desk may close them.
//! 2. A guest may close a post they made from the same browser. The Hub remembers the BLAKE3
//!    fingerprint of the browser's random `bf_id` cookie per post slot version (saved next to
//!    the vault, so this survives a Hub restart).
//! 3. Desk mode, a shift-long `bf_desk` session unlocked with the Hub's desk PIN, may close any
//!    live post the Hub is authorized to close.
//!
//! The clock and RNG are injected so every rule is deterministic under test.

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use lantern_ops::{PeerId, PostLifecycleView, PostView, TrustBadge};
use rand::RngCore;

/// Cookie holding a guest browser's random identity.
pub const BROWSER_COOKIE: &str = "bf_id";
/// Cookie holding a desk session token.
pub const DESK_COOKIE: &str = "bf_desk";
/// Cookie holding the browser's theme choice (see [`HubTheme`]).
pub const THEME_COOKIE: &str = "bf_theme";
/// Maximum UTF-8 byte length for a Coordinator's display name stored on a desk session.
pub const MAX_COORDINATOR_NAME_LEN: usize = 24;
/// How long a browser keeps its identity cookie (30 days: longer than any shelter stay).
pub const BROWSER_COOKIE_MAX_AGE_SECS: u64 = 30 * 24 * 60 * 60;
/// How long a desk session lasts (one long shift).
pub const DESK_SESSION_TTL: Duration = Duration::from_secs(12 * 60 * 60);
/// Concurrent desk sessions kept; the soonest-expiring is dropped beyond this.
pub const MAX_DESK_SESSIONS: usize = 32;
/// Wrong PINs allowed per IP before a lockout.
pub const DESK_MAX_FAILURES: u32 = 5;
/// Lockout after [`DESK_MAX_FAILURES`] wrong PINs; also how long a failure is remembered.
pub const DESK_LOCKOUT: Duration = Duration::from_secs(10 * 60);
/// Symbols in a desk PIN.
pub const DESK_PIN_LEN: usize = 8;
/// Unambiguous PIN alphabet (no 0/O, 1/I/L): 31 symbols, so 8 symbols ≈ 39.6 bits.
const PIN_ALPHABET: &[u8] = b"23456789ABCDEFGHJKMNPQRSTUVWXYZ";
/// Bound on IPs with remembered PIN failures (memory stays bounded under spoofed floods).
const MAX_TRACKED_FAILURE_IPS: usize = 1024;

// ============================================================================
// Cookie secrets
// ============================================================================

/// 128-bit random secret carried in a cookie. The Hub stores only its [`Fingerprint`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CookieSecret([u8; 16]);

/// BLAKE3 fingerprint of a [`CookieSecret`] (what the Hub keeps; the cookie itself is never stored).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Fingerprint([u8; 32]);

impl Fingerprint {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl CookieSecret {
    pub fn generate(rng: &mut impl RngCore) -> Self {
        let mut b = [0u8; 16];
        rng.fill_bytes(&mut b);
        Self(b)
    }

    /// Parse exactly 32 hex characters; anything else is not one of ours.
    pub fn parse_hex(s: &str) -> Option<Self> {
        if s.len() != 32 {
            return None;
        }
        let bytes = hex::decode(s).ok()?;
        Some(Self(bytes.try_into().ok()?))
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint(*blake3::keyed_hash(&[0x4c; 32], &self.0).as_bytes())
    }
}

impl fmt::Debug for CookieSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CookieSecret(..)")
    }
}

/// Colour family of the Hub pages. The layout is the same in every palette.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Palette {
    /// Warm cream and brick red (the default).
    #[default]
    Cabin,
    /// The original warm amber look.
    Lantern,
    /// Clean white and flag red.
    Maple,
}

impl Palette {
    pub const ALL: [Self; 3] = [Self::Cabin, Self::Lantern, Self::Maple];

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "cabin" => Some(Self::Cabin),
            "lantern" => Some(Self::Lantern),
            "maple" => Some(Self::Maple),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cabin => "cabin",
            Self::Lantern => "lantern",
            Self::Maple => "maple",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Cabin => "Cabin",
            Self::Lantern => "Lantern",
            Self::Maple => "Maple",
        }
    }
}

/// Light or dark variant of a [`Palette`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Brightness {
    #[default]
    Light,
    Dark,
}

impl Brightness {
    pub const ALL: [Self; 2] = [Self::Light, Self::Dark];

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "light" | "day" | "daylight" => Some(Self::Light),
            "dark" | "night" => Some(Self::Dark),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Light => "Light",
            Self::Dark => "Dark",
        }
    }
}

/// A browser's theme choice: any palette in either brightness. Defaults to Cabin light.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HubTheme {
    pub palette: Palette,
    pub brightness: Brightness,
}

impl HubTheme {
    pub const fn new(palette: Palette, brightness: Brightness) -> Self {
        Self {
            palette,
            brightness,
        }
    }

    /// Parse a cookie value: `<palette>-<brightness>` (e.g. `maple-dark`). The bare `dark` and
    /// `light` values written before palettes existed mean the original Lantern look.
    pub fn parse(raw: &str) -> Option<Self> {
        let raw = raw.trim();
        if let Some((p, b)) = raw.split_once('-') {
            return Some(Self::new(Palette::parse(p)?, Brightness::parse(b)?));
        }
        Brightness::parse(raw).map(|b| Self::new(Palette::Lantern, b))
    }

    /// Cookie value, the inverse of [`HubTheme::parse`].
    pub fn as_cookie_value(self) -> String {
        format!("{}-{}", self.palette.as_str(), self.brightness.as_str())
    }
}

/// `Set-Cookie` value for the theme preference.
pub fn set_theme_cookie(theme: HubTheme) -> String {
    format!(
        "{THEME_COOKIE}={}; Path=/; Max-Age={BROWSER_COOKIE_MAX_AGE_SECS}; HttpOnly; SameSite=Lax",
        theme.as_cookie_value()
    )
}

/// Hub cookies parsed from `Cookie:` headers. Malformed or foreign cookies are ignored: a
/// captive-portal browser may carry anything, and a bad cookie must never lock a guest out.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HubCookies {
    pub browser: Option<CookieSecret>,
    pub desk: Option<CookieSecret>,
    pub theme: HubTheme,
}

impl HubCookies {
    /// Fold one `Cookie:` header value (`a=1; bf_id=...`) into `self`.
    pub fn absorb_header(&mut self, value: &str) {
        for pair in value.split(';') {
            let Some((name, val)) = pair.trim().split_once('=') else {
                continue;
            };
            match name.trim() {
                BROWSER_COOKIE => {
                    if let Some(secret) = CookieSecret::parse_hex(val.trim()) {
                        self.browser = Some(secret);
                    }
                }
                DESK_COOKIE => {
                    if let Some(secret) = CookieSecret::parse_hex(val.trim()) {
                        self.desk = Some(secret);
                    }
                }
                THEME_COOKIE => {
                    if let Some(theme) = HubTheme::parse(val) {
                        self.theme = theme;
                    }
                }
                _ => {}
            }
        }
    }
}

/// `SameSite` policy for a Hub cookie.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SameSite {
    /// Sent on top-level navigations from elsewhere (guests arriving from a captive portal).
    Lax,
    /// Never sent cross-site (desk sessions).
    Strict,
}

/// `Set-Cookie` value for a Hub secret (`HttpOnly`; plain HTTP, so no `Secure`).
pub fn set_cookie(
    name: &str,
    secret: &CookieSecret,
    max_age_secs: u64,
    same_site: SameSite,
) -> String {
    let ss = match same_site {
        SameSite::Lax => "Lax",
        SameSite::Strict => "Strict",
    };
    format!(
        "{name}={}; Path=/; Max-Age={max_age_secs}; HttpOnly; SameSite={ss}",
        secret.to_hex()
    )
}

/// `Set-Cookie` value that deletes a Hub cookie.
pub fn expire_cookie(name: &str) -> String {
    format!("{name}=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict")
}

// ============================================================================
// Desk PIN & sessions
// ============================================================================

/// Rejected desk PIN file contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeskPinError {
    WrongLength(usize),
    BadSymbol(char),
}

impl fmt::Display for DeskPinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongLength(n) => {
                write!(f, "desk PIN must have {DESK_PIN_LEN} symbols, found {n}")
            }
            Self::BadSymbol(c) => write!(
                f,
                "desk PIN symbol '{c}' is not in the alphabet {}",
                std::str::from_utf8(PIN_ALPHABET).unwrap_or("")
            ),
        }
    }
}

impl std::error::Error for DeskPinError {}

/// The Hub desk PIN, normalized to [`DESK_PIN_LEN`] upper-case alphabet symbols.
#[derive(Clone, PartialEq, Eq)]
pub struct DeskPin(String);

/// Upper-case and drop spaces/dashes so `abcd-efgh`, `ABCD EFGH` and `abcdefgh` agree.
fn normalize_pin(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .flat_map(char::to_uppercase)
        .collect()
}

impl DeskPin {
    pub fn generate(rng: &mut impl RngCore) -> Self {
        // Rejection sampling keeps every symbol uniform (256 is not a multiple of 31).
        let limit = 256 - (256 % PIN_ALPHABET.len());
        let mut pin = String::with_capacity(DESK_PIN_LEN);
        while pin.len() < DESK_PIN_LEN {
            let mut b = [0u8; 1];
            rng.fill_bytes(&mut b);
            if (b[0] as usize) < limit {
                pin.push(PIN_ALPHABET[b[0] as usize % PIN_ALPHABET.len()] as char);
            }
        }
        Self(pin)
    }

    /// Parse a PIN file's contents (separators and case are forgiven, symbols are not).
    pub fn parse(raw: &str) -> Result<Self, DeskPinError> {
        let pin = normalize_pin(raw);
        if let Some(bad) = pin
            .chars()
            .find(|c| !c.is_ascii() || !PIN_ALPHABET.contains(&(*c as u8)))
        {
            return Err(DeskPinError::BadSymbol(bad));
        }
        if pin.len() != DESK_PIN_LEN {
            return Err(DeskPinError::WrongLength(pin.chars().count()));
        }
        Ok(Self(pin))
    }

    /// Human form, `ABCD-EFGH`.
    pub fn display(&self) -> String {
        format!("{}-{}", &self.0[..4], &self.0[4..])
    }

    /// Constant-time comparison against a typed attempt.
    fn matches(&self, attempt: &str) -> bool {
        let a = normalize_pin(attempt);
        let (x, y) = (a.as_bytes(), self.0.as_bytes());
        x.len() == y.len() && x.iter().zip(y).fold(0u8, |d, (p, q)| d | (p ^ q)) == 0
    }
}

impl fmt::Debug for DeskPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DeskPin(..)")
    }
}

/// Outcome of a desk login attempt.
#[derive(Debug, PartialEq, Eq)]
pub enum DeskLogin {
    /// Correct PIN: hand this session secret to the browser.
    Granted(CookieSecret),
    WrongPin,
    /// Too many wrong PINs from this IP; try again after [`DESK_LOCKOUT`].
    LockedOut,
    /// This Hub has no desk PIN configured.
    NotConfigured,
}

#[derive(Debug, Clone, Copy)]
struct Failures {
    count: u32,
    last: Instant,
}

#[derive(Debug, Clone)]
struct DeskSession {
    expiry: Instant,
    coordinator_name: Option<String>,
}

fn sanitize_coordinator_name(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut out = String::new();
    for ch in trimmed.chars() {
        if ch.is_control() {
            continue;
        }
        if out.len() + ch.len_utf8() > MAX_COORDINATOR_NAME_LEN {
            break;
        }
        out.push(ch);
    }
    let final_s = out.trim();
    if final_s.is_empty() {
        None
    } else {
        Some(final_s.to_owned())
    }
}

/// Desk PIN plus live desk sessions and per-IP failure counters.
#[derive(Debug)]
pub struct DeskAccess {
    pin: Option<DeskPin>,
    /// Session fingerprint -> expiry + optional coordinator display name.
    sessions: BTreeMap<Fingerprint, DeskSession>,
    failures: BTreeMap<IpAddr, Failures>,
}

impl DeskAccess {
    pub fn new(pin: Option<DeskPin>) -> Self {
        Self {
            pin,
            sessions: BTreeMap::new(),
            failures: BTreeMap::new(),
        }
    }

    pub fn enabled(&self) -> bool {
        self.pin.is_some()
    }

    /// Whether `token` is a live desk session at `now`.
    pub fn is_desk(&self, token: Option<CookieSecret>, now: Instant) -> bool {
        token
            .and_then(|t| self.sessions.get(&t.fingerprint()))
            .is_some_and(|s| now < s.expiry)
    }

    /// Optional coordinator display name for a live desk session at `now`.
    pub fn coordinator_name(&self, token: Option<CookieSecret>, now: Instant) -> Option<&str> {
        token
            .and_then(|t| self.sessions.get(&t.fingerprint()))
            .filter(|s| now < s.expiry)
            .and_then(|s| s.coordinator_name.as_deref())
    }

    pub fn locked_out(&self, ip: IpAddr, now: Instant) -> bool {
        self.failures.get(&ip).is_some_and(|f| {
            f.count >= DESK_MAX_FAILURES && now.saturating_duration_since(f.last) < DESK_LOCKOUT
        })
    }

    pub fn login(
        &mut self,
        ip: IpAddr,
        attempt: &str,
        now: Instant,
        rng: &mut impl RngCore,
    ) -> DeskLogin {
        self.login_with_name(ip, attempt, None, now, rng)
    }

    pub fn login_with_name(
        &mut self,
        ip: IpAddr,
        attempt: &str,
        coordinator_name: Option<&str>,
        now: Instant,
        rng: &mut impl RngCore,
    ) -> DeskLogin {
        let Some(pin) = &self.pin else {
            return DeskLogin::NotConfigured;
        };
        self.failures
            .retain(|_, f| now.saturating_duration_since(f.last) < DESK_LOCKOUT);
        if self.locked_out(ip, now) {
            return DeskLogin::LockedOut;
        }
        if pin.matches(attempt) {
            self.failures.remove(&ip);
            self.sessions.retain(|_, s| now < s.expiry);
            if self.sessions.len() >= MAX_DESK_SESSIONS
                && let Some((&soonest, _)) = self.sessions.iter().min_by_key(|(_, s)| s.expiry)
            {
                self.sessions.remove(&soonest);
            }
            let secret = CookieSecret::generate(rng);
            self.sessions.insert(
                secret.fingerprint(),
                DeskSession {
                    expiry: now + DESK_SESSION_TTL,
                    coordinator_name: sanitize_coordinator_name(coordinator_name),
                },
            );
            return DeskLogin::Granted(secret);
        }
        if self.failures.len() >= MAX_TRACKED_FAILURE_IPS
            && !self.failures.contains_key(&ip)
            && let Some((&evict_ip, _)) = self
                .failures
                .iter()
                .min_by_key(|(_, f)| (f.count >= DESK_MAX_FAILURES, f.count, f.last))
        {
            self.failures.remove(&evict_ip);
        }
        let f = self.failures.entry(ip).or_insert(Failures {
            count: 0,
            last: now,
        });
        f.count += 1;
        f.last = now;
        if f.count >= DESK_MAX_FAILURES {
            DeskLogin::LockedOut
        } else {
            DeskLogin::WrongPin
        }
    }

    pub fn logout(&mut self, token: Option<CookieSecret>) {
        if let Some(t) = token {
            self.sessions.remove(&t.fingerprint());
        }
    }
}

// ============================================================================
// Post ownership & close rights
// ============================================================================

/// Which browser made each Hub-authored post, keyed by slot and pinned to the slot version so a
/// reused slot never inherits the previous owner. Saved next to the vault
/// ([`PostOwners::to_text`] / [`PostOwners::parse`]) so guests can still close their posts after
/// a Hub restart.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PostOwners {
    by_slot: BTreeMap<u8, (u32, u32, Fingerprint)>,
}

impl PostOwners {
    pub fn record(&mut self, slot: u8, slot_inc: u32, slot_seq: u32, owner: Fingerprint) {
        self.by_slot.insert(slot, (slot_inc, slot_seq, owner));
    }

    pub fn owns(&self, slot: u8, slot_inc: u32, slot_seq: u32, who: Fingerprint) -> bool {
        self.by_slot
            .get(&slot)
            .is_some_and(|&(i, s, o)| i == slot_inc && s == slot_seq && o == who)
    }

    pub fn has_owner(&self, slot: u8, slot_inc: u32, slot_seq: u32) -> bool {
        self.by_slot
            .get(&slot)
            .is_some_and(|&(i, s, _)| i == slot_inc && s == slot_seq)
    }

    /// Return the browser fingerprint that authored `(slot, slot_inc, slot_seq)`, if any.
    pub fn owner_of(&self, slot: u8, slot_inc: u32, slot_seq: u32) -> Option<Fingerprint> {
        self.by_slot
            .get(&slot)
            .and_then(|&(i, s, o)| (i == slot_inc && s == slot_seq).then_some(o))
    }
}

/// Who is looking at the page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Viewer {
    /// A guest, identified by their browser cookie if they have one yet.
    Guest { browser: Option<Fingerprint> },
    /// A logged-in desk session.
    Desk,
}

/// Close permission, shared by the renderer (whether to show Close) and `POST /close`
/// (whether to sign the close). Keeping one function for both means the button and the
/// enforcement can never disagree.
#[derive(Clone, Copy)]
pub struct CloseRights<'a> {
    pub viewer: Viewer,
    pub hub_id: PeerId,
    pub hub_is_coordinator: bool,
    pub owners: &'a PostOwners,
}

impl CloseRights<'_> {
    pub fn may_close(&self, post: &PostView) -> bool {
        let live = post.trust != TrustBadge::Quarantined
            && !matches!(post.lifecycle, PostLifecycleView::Closed);
        let hub_authored = post.key.author == self.hub_id;
        live && match self.viewer {
            Viewer::Desk => hub_authored || self.hub_is_coordinator,
            Viewer::Guest { browser: Some(b) } => {
                hub_authored
                    && self
                        .owners
                        .owns(post.key.slot, post.slot_inc, post.slot_seq, b)
            }
            Viewer::Guest { browser: None } => false,
        }
    }
}

// ============================================================================
// Guest check-in rows: one row per person
// ============================================================================

/// Normalized name used to recognise the same person typing it again: trimmed, inner
/// whitespace collapsed, lower-cased. `None` for a blank name (never matches anything).
pub fn handle_key(handle: &str) -> Option<String> {
    let key = handle
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase();
    (!key.is_empty()).then_some(key)
}

/// Where a guest check-in came from, i.e. what makes a later check-in "the same person".
///
/// A typed name alone is never enough: on an open Wi-Fi portal anyone can type "golden", and
/// silently replacing golden's NEED HELP with SAFE would hide a real call for help.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GuestOrigin {
    /// Web check-in from this browser under this [`handle_key`]. One phone checking in a
    /// relative under another name keeps both rows.
    Browser { browser: Fingerprint, name: String },
    /// Legacy stock-radio sender identity (retained for `.guests` backward compatibility).
    Radio { sender: String },
    /// Unauthenticated public/hashtag channel radio text (`ChannelMsgRecv`): subject to `D9`
    /// monotonic `HELP` protection so spoofers cannot overwrite an active `HELP` with `SAFE`.
    RadioChannel { channel_idx: u8, sender: String },
    /// Pubkey-authenticated direct radio message (`ContactMsgRecv`): retains full `HELP -> SAFE`
    /// authority for its own sender key.
    RadioContact { pubkey_prefix: String },
}

/// Which origin wrote each of this Hub's guest rows, pinned to the row version it wrote, so a
/// row since overwritten by someone else (eviction) is never mistaken for theirs. One entry per
/// guest slot, so memory is bounded by `max_guests_per_hub`. Without persistence, after a restart a
/// returning guest's first check-in would take a fresh row, so the Hub saves this table next
/// to its vault ([`GuestRows::to_text`] / [`GuestRows::parse`]).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct GuestRows {
    by_slot: BTreeMap<u16, (u32, u64, GuestOrigin)>,
}

impl GuestRows {
    pub fn record(&mut self, slot: u16, inc: u32, seq: u64, origin: GuestOrigin) {
        self.by_slot.insert(slot, (inc, seq, origin));
    }

    /// Return live `(slot, origin)` entries whose `GuestOrigin::RadioChannel.sender` matches
    /// `sender_key` exactly (excluding `/proxy` sub-keys so neighbor walk-up names stay intact).
    pub fn live_slots_for_radio_channel_sender(
        &self,
        sender_key: &str,
        current_version: impl Fn(u16) -> Option<(u32, u64)>,
    ) -> Vec<(u16, GuestOrigin)> {
        self.by_slot
            .iter()
            .filter_map(|(&slot, (inc, seq, origin))| {
                let matches = match origin {
                    GuestOrigin::RadioChannel { sender, .. } => sender == sender_key,
                    GuestOrigin::RadioContact { pubkey_prefix } => pubkey_prefix == sender_key,
                    _ => false,
                };
                if matches && current_version(slot) == Some((*inc, *seq)) {
                    Some((slot, origin.clone()))
                } else {
                    None
                }
            })
            .collect()
    }

    /// The slot `origin` last wrote, if its row there is still exactly the one it wrote.
    /// `current_version(slot)` returns the committed row's `(inc, seq)` for that slot.
    pub fn reusable_slot(
        &self,
        origin: &GuestOrigin,
        current_version: impl Fn(u16) -> Option<(u32, u64)>,
    ) -> Option<u16> {
        self.by_slot
            .iter()
            .find(|(slot, (inc, seq, o))| {
                o == origin && current_version(**slot) == Some((*inc, *seq))
            })
            .map(|(slot, _)| *slot)
    }

    /// Return the recorded origin for `(slot, inc, seq)` if the row has not been overwritten.
    pub fn origin_of(&self, slot: u16, inc: u32, seq: u64) -> Option<GuestOrigin> {
        self.by_slot
            .get(&slot)
            .and_then(|(i, s, o)| (*i == inc && *s == seq).then(|| o.clone()))
    }

    /// True if `(slot, inc, seq)` was recorded from a local Wi-Fi browser (`GuestOrigin::Browser`).
    pub fn is_browser_origin(&self, slot: u16, inc: u32, seq: u64) -> bool {
        matches!(
            self.by_slot.get(&slot),
            Some((i, s, GuestOrigin::Browser { .. })) if *i == inc && *s == seq
        )
    }
}

/// First line of the saved guest-row table.
pub const GUEST_ROWS_HEADER: &str = "lantern-guest-rows v1";

/// First line of the saved post-owner table.
pub const POST_OWNERS_HEADER: &str = "lantern-post-owners v1";

/// Why a saved guest-row or post-owner table was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnerFileError {
    /// The first line is not the expected header.
    BadHeader { expected: &'static str },
    /// Line `line` (1-based) is malformed: `why`.
    BadLine { line: usize, why: &'static str },
    /// Two entries for the same slot.
    DuplicateSlot { line: usize, slot: u16 },
}

impl fmt::Display for OwnerFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadHeader { expected } => {
                write!(f, "wrong file type (expected first line '{expected}')")
            }
            Self::BadLine { line, why } => write!(f, "line {line}: {why}"),
            Self::DuplicateSlot { line, slot } => {
                write!(f, "line {line}: slot {slot} listed twice")
            }
        }
    }
}

impl std::error::Error for OwnerFileError {}

/// Free text (names, radio senders) is hex-encoded so no name can break the line format.
fn text_hex(s: &str) -> String {
    hex::encode(s.as_bytes())
}

/// Lines after `header`, numbered from 2; fails if the header is missing.
fn body_lines<'a>(
    text: &'a str,
    header: &'static str,
) -> Result<impl Iterator<Item = (usize, &'a str)>, OwnerFileError> {
    let mut lines = text.lines();
    if lines.next() != Some(header) {
        return Err(OwnerFileError::BadHeader { expected: header });
    }
    Ok(lines.enumerate().map(|(i, l)| (i + 2, l)))
}

/// The `<slot> <inc> <seq>` prefix shared by both tables.
fn slot_version_u16(f: &[&str], line: usize) -> Result<(u16, u32, u64), OwnerFileError> {
    let bad = |why| OwnerFileError::BadLine { line, why };
    let num = |s: &str, why| s.parse::<u64>().map_err(|_| bad(why));
    let slot =
        u16::try_from(num(f[0], "slot is not a number")?).map_err(|_| bad("slot out of range"))?;
    let inc =
        u32::try_from(num(f[1], "inc is not a number")?).map_err(|_| bad("inc out of range"))?;
    Ok((slot, inc, num(f[2], "seq is not a number")?))
}

fn slot_version_u8(f: &[&str], line: usize) -> Result<(u8, u32, u64), OwnerFileError> {
    let (slot, inc, seq) = slot_version_u16(f, line)?;
    let slot = u8::try_from(slot).map_err(|_| OwnerFileError::BadLine {
        line,
        why: "slot out of range",
    })?;
    Ok((slot, inc, seq))
}

fn parse_fingerprint(h: &str, line: usize) -> Result<Fingerprint, OwnerFileError> {
    hex::decode(h)
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .map(Fingerprint)
        .ok_or(OwnerFileError::BadLine {
            line,
            why: "fingerprint is not 64 hex characters",
        })
}

fn parse_key_hex(h: &str, line: usize) -> Result<String, OwnerFileError> {
    let bad = |why| OwnerFileError::BadLine { line, why };
    let bytes = hex::decode(h).map_err(|_| bad("text is not hex"))?;
    let s = String::from_utf8(bytes).map_err(|_| bad("text is not UTF-8"))?;
    // Only normalized keys are ever recorded; anything else was not written by the Hub.
    if handle_key(&s).as_deref() != Some(s.as_str()) {
        return Err(bad("name or sender is not normalized"));
    }
    Ok(s)
}

impl GuestRows {
    /// Line-based, versioned text: `<slot> <inc> <seq> b <fingerprint> <name>` or
    /// `<slot> <inc> <seq> r <sender>`, with name and sender hex-encoded. Fingerprints are
    /// one-way hashes of the cookie, so the file cannot be used to impersonate a browser.
    pub fn to_text(&self) -> String {
        let mut out = String::from(GUEST_ROWS_HEADER);
        out.push('\n');
        for (slot, (inc, seq, origin)) in &self.by_slot {
            let tail = match origin {
                GuestOrigin::Browser { browser, name } => {
                    format!("b {} {}", hex::encode(browser.0), text_hex(name))
                }
                GuestOrigin::Radio { sender } => format!("r {}", text_hex(sender)),
                GuestOrigin::RadioChannel {
                    channel_idx,
                    sender,
                } => format!("c {channel_idx} {}", text_hex(sender)),
                GuestOrigin::RadioContact { pubkey_prefix } => {
                    format!("k {}", text_hex(pubkey_prefix))
                }
            };
            out.push_str(&format!("{slot} {inc} {seq} {tail}\n"));
        }
        out
    }

    /// Strict inverse of [`GuestRows::to_text`]: any deviation is an error, never skipped.
    pub fn parse(text: &str) -> Result<Self, OwnerFileError> {
        let mut rows = GuestRows::default();
        for (line, raw) in body_lines(text, GUEST_ROWS_HEADER)? {
            let bad = |why| OwnerFileError::BadLine { line, why };
            let f: Vec<&str> = raw.split(' ').collect();
            if f.len() < 5 {
                return Err(bad("too few fields"));
            }
            let (slot, inc, seq) = slot_version_u16(&f, line)?;
            let origin = match (f[3], f.len()) {
                ("b", 6) => GuestOrigin::Browser {
                    browser: parse_fingerprint(f[4], line)?,
                    name: parse_key_hex(f[5], line)?,
                },
                ("r", 5) => GuestOrigin::Radio {
                    sender: parse_key_hex(f[4], line)?,
                },
                ("c", 6) => GuestOrigin::RadioChannel {
                    channel_idx: f[4]
                        .parse::<u8>()
                        .map_err(|_| bad("channel_idx is not a u8"))?,
                    sender: parse_key_hex(f[5], line)?,
                },
                ("k", 5) => GuestOrigin::RadioContact {
                    pubkey_prefix: parse_key_hex(f[4], line)?,
                },
                ("b" | "r" | "c" | "k", _) => return Err(bad("wrong number of fields")),
                _ => return Err(bad("origin is neither 'b', 'r', 'c', nor 'k'")),
            };
            if rows.by_slot.insert(slot, (inc, seq, origin)).is_some() {
                return Err(OwnerFileError::DuplicateSlot { line, slot });
            }
        }
        Ok(rows)
    }
}

impl PostOwners {
    /// Line-based, versioned text: `<slot> <slot_inc> <slot_seq> <fingerprint>`.
    pub fn to_text(&self) -> String {
        let mut out = String::from(POST_OWNERS_HEADER);
        out.push('\n');
        for (slot, (inc, seq, owner)) in &self.by_slot {
            out.push_str(&format!("{slot} {inc} {seq} {}\n", hex::encode(owner.0)));
        }
        out
    }

    /// Strict inverse of [`PostOwners::to_text`]: any deviation is an error, never skipped.
    pub fn parse(text: &str) -> Result<Self, OwnerFileError> {
        let mut owners = PostOwners::default();
        for (line, raw) in body_lines(text, POST_OWNERS_HEADER)? {
            let bad = |why| OwnerFileError::BadLine { line, why };
            let f: Vec<&str> = raw.split(' ').collect();
            if f.len() != 4 {
                return Err(bad("expected 4 fields"));
            }
            let (slot, inc, seq) = slot_version_u8(&f, line)?;
            let seq = u32::try_from(seq).map_err(|_| bad("seq out of range"))?;
            let owner = parse_fingerprint(f[3], line)?;
            if owners.by_slot.insert(slot, (inc, seq, owner)).is_some() {
                return Err(OwnerFileError::DuplicateSlot {
                    line,
                    slot: u16::from(slot),
                });
            }
        }
        Ok(owners)
    }
}
