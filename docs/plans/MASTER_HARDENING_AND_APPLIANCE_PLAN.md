# Open Lantern — Master 3-Stage Implementation Plan (Linux Agent Handoff)

**Purpose:** Self-contained, architecture-locked implementation specification for executing Stages 1, 2, and 3 on a Linux workstation (e.g., System76). Every design choice below is anchored in [docs/spec/ledger.md](../spec/ledger.md) (`D7`–`D13`) and [docs/spec/ops_ledger.md](../spec/ops_ledger.md) (`D1`–`D6`, `P1`–`P7`, `C1`–`C11`).

---

## 0. Handoff Context & Non-Negotiable Invariants

Before writing code, read:
1. `AGENTS.md` (Engineering & workspace invariants)
2. `SECURITY.md` (Threat boundaries)
3. `docs/spec/ops_ledger.md` (Spine 5 CRDT properties `P1`–`P7` and constraints `C1`–`C11`)
4. `docs/spec/ledger.md` (Project architectural decisions `D7`–`D13`)

### Hard Invariants (Must Hold at the End of Every Stage)
- **Pure Deterministic Core (`crates/lantern-crypto`, `crates/lantern-ops`):**
  - **Zero** `HashMap` / `HashSet` (use `BTreeMap` / `BTreeSet` exclusively).
  - **Zero** wall-clock calls (`SystemTime`, `Instant`) and **zero** ambient RNG (`OsRng`, `thread_rng`) inside core crates; inject explicit `R: RngCore + CryptoRng` from the shell.
  - All state transitions in `lantern-ops` follow pure `step(state, event) -> (state', effects)` with WAL durability gating (`PersistOpsDelta` committed to disk *before* any RF or UDP frame is transmitted, `P4`).
- **Lean Dependency & Wire Boundaries:**
  - `lantern-meshcore` and (in Stage 3) `lantern-meshtastic` MUST have **zero** workspace crate dependencies and **zero** `prost`/`protoc`/BLE/GUI dependencies.
  - `lantern-ops` depends only on `lantern-crypto` within the workspace.
  - **Universal RF Frame Ceiling:** Single over-the-air frames MUST stay `<= 172` bytes (the Greatest Common Divisor of MeshCore `172B` raw frames and Meshtastic `~220–233B` `DATA_PAYLOAD_LEN`); `SignedOpsTxV1` MUST stay `<= 240` bytes (`<= 130B` per `0x22` half, preserving Blackfeather `240B` 8-chunk compatibility).
  - **Zero-JS `<4 KiB` Web Portal:** Zero `<script>` tags in `ops_hub.rs`, zero external font/asset requests, and `FIRST_LOAD_BUDGET_BYTES = 16_384` (`ops_hub_ui_test.rs`) passing.
- **Persistence & Security Discipline:**
  - All vault and secret sidecar writes MUST use atomic `0600` temp-file + `sync_all` + `rename` + parent-directory `fsync` (`write_atomic_0600`).
  - USB serial opens MUST enforce `O_NOFOLLOW | O_CLOEXEC`, character-device `fstat` (`S_IFCHR`), and `isatty(fd) == 1`.
  - Use neutral fictional place names (`pine-ridge` / `Pine Ridge`, `oak-school` / `Oak School`) in tests, docs, and templates.
  - Never commit `/target/`, `*.enc`, `*.pass`, `*.key`, `*.desk`, `*.guests`, `*.posts`, `*.lock`, or `*.tmp`.

### Sibling `../blackfeather` Repository Protocol
`blackfeather` (if cloned side-by-side at `../blackfeather`) depends one-way on all four `open-lantern` crates (`lantern-crypto` aliased as `blackfeather-crypto`, `lantern-ops` aliased as `blackfeather-ops`, `lantern-meshcore`, and `lantern`).
- Before executing **WP-1.5** (splitting ~1,800 LoC out of `lantern-crypto`) or **WP-3.2** (extracting `meshtastic.rs`), check `[ -d ../blackfeather ]`.
- If `../blackfeather` is present, apply the companion crate update in `../blackfeather` and verify `cargo test --workspace` passes in **both** repositories.
- If `../blackfeather` is **not** cloned on the Linux box, first preserve the 6 covert modules on a git branch/tag `pre-crypto-split` (so git history holds an exact tagged copy for `blackfeather`) before slimming `crates/lantern-crypto` on the working branch.

### Stage-Gate Verification Suite
Run after every work package (add `--offline` if running in an air-gapped/sandboxed environment):
```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release -p lantern
# If quint is installed on the host:
quint typecheck docs/spec/ops_spine.qnt
quint run --backend=typescript docs/spec/ops_spine.qnt --invariant=inv --max-samples=1000 --max-steps=45 --seed=0x42
```

---

## Stage 1 — Seal Live Security Bugs, Reconnect Severed Core Features & Slim `lantern-crypto` (`D7`, `D9`, `D10`)

**Goal:** Eliminate all Critical/High vulnerabilities found in the security audit, wire up the already-built `lantern-ops` / `pack.rs` features (`PinBlob`, `SetBulletin`, `BlockPeer`, `ClearQuarantine`), replace `.pass`/`.guests`/`.posts` security theatre with an honest unified vault, and trim `lantern-crypto` down to its ~300-LoC civic core. **Zero `lantern-ops` wire-format changes in Stage 1.**

### WP-1.1 — HTTP Auth, Session-Bound CSRF & DoS Hardening
**Files:** `crates/lantern/src/ops_hub.rs`, `crates/lantern/src/hub_access.rs`, `crates/lantern/src/lantern_vault.rs`, `crates/lantern/tests/ops_hub_test.rs`, `crates/lantern/tests/hub_access_test.rs`

1. **Fix `C-1` (Missing `Viewer::Desk` check on `POST /team`):**
   - In `crates/lantern/src/ops_hub.rs` at `("POST", "/team")` (~line `4376`), enforce `if viewer != Viewer::Desk { return HttpResponse::html_error("403 Forbidden", ...); }` immediately after `require_csrf`, matching `("POST", "/assign")`.
   - Add regression test verifying an unauthenticated guest `POST /team` with a valid guest CSRF token is rejected with `403` and leaves `state.runtime.state.committed.teams` untouched.
2. **Fix `H-3` (Session-bound CSRF tokens + `Origin` check):**
   - Replace the static global `config.csrf_nonce` check with per-session derived tokens:
     - Store a 32-byte private `csrf_secret` in `MeshCoreCivicConfig` (derived via `derive_key("lantern-v2-hub-csrf-secret", &[&ops_wal_secret, flock_id_hex.as_bytes()])` so it remains deterministic across Hub battery swaps!).
     - For `Viewer::Desk` (authenticated `bf_desk` session), derive `csrf = hex::encode(&derive_key("lantern-v2-csrf-desk", &[&csrf_secret, desk_cookie_fingerprint.as_bytes()])[..16])`. **Desk-only `POST` routes (`/desk/logout`, `/desk/pair`, `/desk/ferry`, `/desk/bulletin`, `/desk/rescan-blobs`, `/desk/resolve-guest`, `/desk/block-peer`, `/assign`, `/team`) MUST only accept a Desk-bound CSRF token.**
     - For `Viewer::Guest` with a `bf_id` cookie, accept either `derive_key("lantern-v2-csrf-guest", &[&csrf_secret, bf_id_fingerprint.as_bytes()])` or (for first-load cookieless `POST /checkin` and `POST /post` before the browser has stored `Set-Cookie: bf_id`) the cookieless bootstrap token `derive_key("lantern-v2-csrf-anon", &[&csrf_secret])`. `POST /close` by a guest already requires a matching `bf_id` cookie, so require the `bf_id`-bound CSRF token on guest `POST /close`.
   - On every `POST` route, if the HTTP request includes an `Origin` header, parse its host(:port) and reject (`403`) if it does not match the `Host` header.
3. **Fix `H-6` (Slowloris pre-rate-limit starvation, dummy-cookie `256 KiB` bypass & lockout eviction):**
   - **Permit & timeout ordering (`ops_hub.rs:4697-4755`):** Call `listener.accept().await` *first*, track a lightweight per-IP active-connection counter (rejecting >`12` concurrent sockets from a single IP, except `127.0.0.1` only if `--trust-local-proxy` is explicitly not used; keep direct socket IP default), acquire the `128`-connection semaphore via `try_acquire_owned()` (returning fast `503` if full instead of blocking `accept()`), and enforce a `1500ms` header deadline in `read_bounded_request`.
   - **Dummy `bf_desk` `256 KiB` bypass (`ops_hub.rs:2887`):** Pass a lock-free or read-checked Desk session validator into `read_bounded_request` so `MAX_DESK_FERRY_REQUEST_BYTES` (`256 KiB`) is granted **only** when the `bf_desk` cookie matches an active, non-expired Desk session—not merely `cookies.desk.is_some()`. Fix `413 Payload Too Large` messages to report the actual byte limit hit (`8 KiB` vs `256 KiB`).
   - **PIN lockout eviction (`hub_access.rs:418-423`):** When `failures.len() >= MAX_TRACKED_IPS` (`1024`), evict the oldest **unlocked / lowest-count (`count < MAX_PIN_ATTEMPTS`)** entry first; never allow single-attempt IP rotation to evict an actively locked-out IP whose 10-minute window has not expired.
4. **CSP tightening (`L-3`):**
   - Update `CSP_VALUE` (`ops_hub.rs:2616`) to `"default-src 'none'; style-src 'self' 'unsafe-inline'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"` and include it on `GET /radar.svg`.

### WP-1.2 — Radio & Wire Protocol Attack Hardening (`D9`, `C-3`, `H-4`, `H-5`)
**Files:** `crates/lantern-ops/src/wire.rs`, `crates/lantern-ops/src/engine.rs`, `crates/lantern/src/ops_hub.rs`, `crates/lantern/src/hub_access.rs`, `SECURITY.md`

1. **Fix `C-3` / `D9` (Monotonic `HELP` protection on unauthenticated `#lantern` & mismatched cookies):**
   - In `ops_hub.rs` (`ingest_stock_radio_ops_text_at` / `GuestRows` lookup), distinguish **unauthenticated channel text** (`GuestOrigin::RadioChannel { channel_idx, sender }`, from `MeshCoreEvent::ChannelMsgRecv`) from **pubkey-identified direct contact text** (`GuestOrigin::RadioContact { pubkey_prefix }`, from `MeshCoreEvent::ContactMsgRecv`).
   - If a `GuestOrigin::RadioChannel` slot currently holds `WelfareStatus::Help` in committed `OpsState`, an incoming `Safe` or `Away` message on `ChannelMsgRecv` with the same plaintext `"Name: "` prefix **MUST NOT overwrite the `Help` slot**. Instead, allocate a separate guest slot (e.g., appending `" (radio)"` or distinct non-`Help` slot) so a spoofer 10 km away can never erase a real victim's `NEED HELP` emergency. Same-`bf_id` browsers, `RadioContact` (`pk:*`), and `Viewer::Desk` (`POST /desk/resolve-guest` in WP-1.3) retain full authority to transition `Help -> Safe`.
   - Add a bounded rate limiter on `ChannelMsgRecv` ingestion: cap proxy `@Name` / `FOR Name:` check-ins from `#lantern` to at most `4` guest slot allocations per `30` seconds so a single radio burst cannot sweep the guest table.
2. **Fix `H-4` (`OpsHalfReassembler` `half_1` single-packet sabotage in `crates/lantern-ops/src/wire.rs:1615-1657`):**
   - When `slot.h0.is_some()` (meaning `half_0` already passed `peek_half0_signer` authorization):
     - If an incoming `half.half_idx == 1` has `half.total_len != slot.total_len`, return `Err(WireError::HalfHeaderInvalid)` immediately **without** resetting `*slot`.
     - When assembling `h0 + h1`, compute `full`, check `OpHash::compute(&full).0[..6] == half.op_tag6`, decode `SignedOpsTxV1::decode(&full)`, and check `is_authorized_signer(&tx.signer)` **before** removing `half.op_tag6` from `self.slots`. If any check fails while `slot.signer.is_some()`, clear only `slot.h1 = None` (keeping `slot.h0` intact for the real `half_1`!) and return the error; only remove the slot once full verification succeeds (or via normal LRU eviction).
   - Add a unit test in `crates/lantern-ops/tests/ops_unit.rs` where an attacker injects both wrong-`total_len` and right-`total_len` garbage `half_1` frames between legitimate `half_0` and `half_1`, proving the bulletin/post still reassembles cleanly when the real `half_1` arrives.
3. **Fix `H-5` (No-op pruned-tx replay `fsync` storm, UDP reflection & RF cleartext disclosure):**
   - In `crates/lantern-ops/src/engine.rs` (`OpsEvent::ReceiveOpsBatch`, ~line `1730`), compare the resulting `next_store` against `state.committed` after applying valid ops and compaction. If `next_store == state.committed`, return `(state.clone(), Vec::new())` **without** setting `staged = Some(...)` or emitting `OpsEffect::PersistOpsDelta`.
   - In `crates/lantern/src/ops_hub.rs` UDP receive handler (~lines `6859-6911`):
     - Do **not** call `peer_table.touch(src, now)` on an unauthenticated `OpsWireFrame::SyncDigest` (`0x20`). Only insert/refresh dynamic `UdpPeerTable` entries when `src` delivers a cryptographically verified frame (`SignedOpsTxV1` from an authorized roster member, reassembled `OpsTxHalfV1`, or verified `HubBeaconV1` in Stage 2).
     - Only respond to `SyncDigestV1` over UDP if `src` is either a configured `--udp-peer` or an already-verified peer in `UdpPeerTable`, and always enforce `udp_repair_cooldown` (remove the `if !newly_learned` cooldown bypass!).
   - Add an explicit section to `SECURITY.md` disclosing that over-the-air MeshCore/Meshtastic raw sync frames and local Wi-Fi/HaLow UDP sync frames are signed for provenance (`Ed25519`) but **not encrypted for confidentiality** (guest names, notes, and field-team coordinates are readable to local RF/LAN listeners, whereas `.lantern-sync` bundles and vaults are encrypted).

### WP-1.3 — Reconnect Severed Core Features (`C-2`) & Align Public Claims (`D7`)
**Files:** `crates/lantern-ops/src/engine.rs`, `crates/lantern/src/ops_runtime.rs`, `crates/lantern/src/ops_hub.rs`, `crates/lantern/src/main.rs`, `crates/lantern/src/lantern_vault.rs`, `lantern-site/index.html`, `docs/reports/LANTERN_HARDWARE_REPORT.html`, `README.md`

1. **Fix `BlockPeer` durable persistence (`P6`):**
   - In `crates/lantern-ops/src/engine.rs:1609-1620`, `OpsEvent::BlockPeer { peer }` mutates `next.blocked_latch` and `next.committed.op_log`. Emit `OpsEffect::PersistOpsDelta` (and in `OpsRuntime::drive_event_with_persist` at `ops_runtime.rs:115`, handle `PersistOpsDelta` when `state.staged.is_none()` by sealing `seal_pending_snapshot(&self.state)` directly without feeding a spurious `DiskCommitOk` if nothing is staged—or stage the `blocked_latch` commit cleanly) so revoking a key flushes `blocked_latch` to `LNVT1` immediately and survives an instant power pull!
   - Guard `next_bulletin_lamport()` (`engine.rs:267`) and `AssignPost` Lamport calculation (`ops_hub.rs:4338`) against `u32::MAX` pinning, and reject `PeerId::prefix8()` collisions in `allow_peer` / `join_with_peer_invite` / `pair_peer_or_invite` (plus validate `MaskPublicKey::from_bytes` in `allow_peer`).
2. **Wire Verified Offline File Shelf (`--blob-dir` -> `PinBlob`):**
   - Create helper `sync_blob_dir_pins(state: &mut HubServerState, dir: &Path) -> Result<usize, OpsRuntimeError>`:
     - Calls `pack::build_pack_manifest_from_dir(dir, &hall_title)` (writing/updating canonical `lantern-pack.json` atomically if changed).
     - Compares discovered items + `lantern-pack.json` against active `BlobPin` records already signed by `self_id`; emits `OpsAtom::PinBlob` batches (`<= MAX_TX_ATOMS = 4` atoms per `SignedOpsTxV1`, respecting `172B`/`240B` wire bounds—emit 1–2 `PinBlob` atoms per tx so every tx stays `<= 240B`!) for any unpinned hashes up to `max_blobs_per_member`.
   - Run `sync_blob_dir_pins` automatically on Hub startup whenever `--blob-dir` is provided, and add a `"Rescan Info & Files"` button on `/desk` (`POST /desk/rescan-blobs`, `Viewer::Desk` + Desk CSRF required).
3. **Wire Official Coordinator Notices (`SetBulletin`):**
   - Add an `"Official Notice"` form at the top of `/desk` (`<textarea/input name=body maxlength=112>` + `"Pin Notice"` and `"Clear Notice"` buttons posting to `POST /desk/bulletin`, `Viewer::Desk` + Desk CSRF required), calling `state.runtime.state.build_local_bulletin_tx(...)` and `commit_hub_local_tx(...)`.
   - Add CLI flags `--set-bulletin <text>` and `--clear-bulletin` in `crates/lantern/src/main.rs`.
4. **Wire Desk Guest Resolution & Compromised-Hub Revocation (`ClearQuarantine` + `BlockPeer`):**
   - When `ctx.is_desk()` is true on `/` and `/roll`, render a compact `Dismiss` (and `Mark Safe` for local-Hub `HELP` rows) form on guest Roll Call tiles posting to `POST /desk/resolve-guest` (`Viewer::Desk` + Desk CSRF required):
     - `"Mark Safe"` (for `hub == self_id`): emits a local `OpsAtom::GuestCheckIn { slot, status: WelfareStatus::Safe, handle, note }` updating that slot cleanly.
     - `"Dismiss"` (for any Hub's spam/orphaned guest row): emits `OpsAtom::ClearQuarantine { action: ClearQuarantineAction::Dismiss, hub, slot }`.
   - On `/desk` Team Hubs list, render a `"Revoke Hub"` button next to each remote `PeerId` (`POST /desk/block-peer`) and add `--block-peer <64-hex>` to `main.rs`, driving `OpsEvent::BlockPeer { peer }` and persisting durably.
5. **Wire `coordinator_name`, print `.desk` PIN on `--init`, and align public docs:**
   - Use `state.desk.coordinator_name(&cookies)` when logging/rendering local Desk attributions where supported (e.g., on `/desk` session banner `"Signed in as Dana"` and default `unit` suggestion in `/assign`).
   - On `lantern --init` when creating a new `.desk` file, print the generated `XXXX-XXXX` Desk PIN **once** to stderr inside a clear ASCII box instructing the kit builder to write it on a card inside the kit lid.
   - Remove the unimplemented *"3-Second USB Radio Flash Port"* feature card from `lantern-site/index.html` (lines `777–781`) and `docs/reports/LANTERN_HARDWARE_REPORT.html` (lines `175, 447–450`).
   - Fix `README.md:73` to remove `--channel-idx 0` so default `--channel-idx 1` auto-provisions `#lantern`.

### WP-1.4 — Honest Vault Mode, Encrypted Guest/Post State & Argon2id Header Cap (`D10`, `H-1`)
**Files:** `crates/lantern/src/vault_container.rs`, `crates/lantern/src/lantern_vault.rs`, `crates/lantern/src/hub_access.rs`, `crates/lantern/src/main.rs`, `crates/lantern/src/ops_hub.rs`, `SECURITY.md`, `.gitignore`

1. **Pre-Argon2id OOM guard (`vault_container.rs:299-313`):**
   - Validate `params.m_kib <= 262_144` (`256 MiB`), `params.t_cost <= 16`, and `params.p_cost <= 8` **before** calling `argon2id_256` (returning `VaultContainerError::Kdf` immediately if exceeded). Add unit test crafting a `1 GiB` header and proving fast rejection with zero large allocation.
2. **Fold `.guests` and `.posts` inside `LanternChannel` (`lantern_vault.rs` & `ops_hub.rs`):**
   - Add `#[serde(default)] pub guest_rows_text: String` and `#[serde(default)] pub post_closers_text: String` to `LanternChannel` so guest cookie/origin mappings and post-closer fingerprints are encrypted and SIV-authenticated inside `LNVT1` in a single atomic `fsync` (also cutting per-request SD `fsync` count in half!).
   - On startup, if legacy `<vault>.guests` or `<vault>.posts` files exist on disk and the in-vault fields are empty, import them into `LanternChannel`, save the vault, and `fs::remove_file` the plaintext sidecars.
3. **Honest Dual-Mode Vault (`KDF_ID_RAW_KEYFILE_V1 = 0x02` vs `KDF_ID_ARGON2ID_V13 = 0x01`):**
   - Add `KDF_ID_RAW_KEYFILE_V1: u8 = 0x02` in `vault_container.rs`: takes a raw 32-byte random secret from `<vault>.key` (derived via `derive_key(kdf_domain, &[&raw_key_32b, &salt])`, zero Argon2id delay/RAM spike).
   - Default `lantern --init` (when neither `LANTERN_PASSPHRASE` nor `--passphrase-file` is set) creates `<vault>.key` (appended extension: `lantern.enc.key` and `lantern.enc.desk`, falling back on read to legacy `lantern.pass` / `lantern.desk` if present) using **`write_atomic_0600`**.
   - When `LANTERN_PASSPHRASE` (or `--passphrase-file`) is explicitly supplied, use `KDF_ID_ARGON2ID_V13` (`0x01`) and **never** write a `.pass`/`.key` file next to the vault.
   - Update `SECURITY.md` to explain honestly what `--init` appliance keyfile mode protects (cryptographic identity, WAL integrity, `.lantern-sync` encryption) vs passphrase mode (stolen-disk confidentiality).
   - Zeroize `local_mask_seed_hex` / secret buffers (`Zeroizing<String>`) on drop, and add `*.key` and `*.lock` to `.gitignore`.

### WP-1.5 — Split ~1,800 LoC of Covert Crypto Into `../blackfeather/crates/blackfeather-crypto` (`D10`)
**Files:** `crates/lantern-crypto/Cargo.toml`, `crates/lantern-crypto/src/*`, `Cargo.toml` (and `../blackfeather/*` if present)

1. **Exact Civic Surface to Retain in `open-lantern/crates/lantern-crypto` (~300 LoC):**
   - `CryptoError` (`InvalidSignature`, `AeadFailure`, `InvalidPublicKey`, `InvalidCiphertext`)
   - `AEAD_TAG_LEN` (`16`)
   - `MaskId([u8; 16])`, `MaskPublicKey` (`from_bytes`, `as_bytes`, `mask_id` — keep `verify_strict`-backed `verify_domain_v2`), `MaskKeypair` (`generate`, `from_seed`, `public_key`, `mask_id`, `sign_domain`)
   - `derive_key(context: &str, parts: &[&[u8]]) -> [u8; 32]` (asserting `u32::try_from(part.len()).expect("KDF input part >= 4 GiB")`)
   - `seal_siv_v2_in_place`, `open_siv_v2_in_place`, `sign_domain_v2`, `verify_domain_v2`
   -*(Note for Stage 2 WP-2.2)*: Include a minimal 15-line helper `seal_box_to_mask_pk` / `open_box_from_mask_pk` **only if needed in Stage 2**, or keep `ed25519-dalek` pure in Stage 1 and drop `chacha20poly1305`, `curve25519-dalek`, and `x25519-dalek` from `open-lantern/Cargo.toml` and `crates/lantern-crypto/Cargo.toml`.
2. **Migrate Covert Modules to `../blackfeather/crates/blackfeather-crypto`:**
   - If `[ -d ../blackfeather ]`:
     - Create `../blackfeather/crates/blackfeather-crypto/` with `elligator2.rs`, `shamir.rs`, v1 `aead.rs`, X25519/RootSeed/KERI/PQ-burn identity methods, ratchet/tag8/WireGuard KDFs, and `GuardianShardV2` / `v2` KDFs.
     - Have `blackfeather-crypto` depend on `lantern-crypto = { path = "../../open-lantern/crates/lantern-crypto" }` and `pub use lantern_crypto::*;` (wrapping/converting `CryptoError` seamlessly so all 12 `blackfeather` crates compile with zero call-site edits).
     - Update `../blackfeather/Cargo.toml` `members` and `[workspace.dependencies]` (`blackfeather-crypto = { path = "crates/blackfeather-crypto" }`) and run `cargo test --workspace` in `../blackfeather`.

---

## Stage 2 — Real-Shelter Capacity (`1,024`/`128`), Poster Contact, Zero-Code Multi-Hall Discovery (`D8`, `D13`) & Plain-Language Sweep

**Goal:** Make a single Lantern Hub handle a 1,000-household arena or high-school shelter (`1,024` guest slots per Hub, `N × 1,024` across `N` synced Hubs) without evicting evacuees, make `Need ⇄ Offer` matches actionable in person, replace 311-char manual token pairing with `--init-fleet` + automatic LoRa/HaLow 1-tap `/desk` linking (`Adopt & Merge`), and eliminate every tactical/cryptographic jargon leak across the UI and guides.

### WP-2.1 — Per-Hub Capacity (`1,024` Guests via `u16` Slot / `128` Posts), `<=18B` Poster Contact & Urgency-Tiered Eviction (`D8`)
**Files:** `crates/lantern-ops/src/types.rs`, `crates/lantern-ops/src/wire.rs`, `crates/lantern-ops/src/engine.rs`, `crates/lantern/src/main.rs`, `crates/lantern/src/hub_access.rs`, `crates/lantern-ops/tests/*`

1. **Widen guest `slot` from `u8` to `u16` LE (`1,024` guests/Hub default, `--max-guests` configurable) & raise posts to `128`/Hub:**
   - Remember: slots are namespaced per `PeerId` (`SubjectKey::Guest { hub: PeerId, slot: u16 }` and `BoardKey { author: PeerId, slot: u8 }`), so `N` synced Hubs hold **`N × 1,024` check-ins** and **`N × 128` posts**!
   - In `types.rs`:
     - Change `DEFAULT_MAX_GUESTS_PER_HUB` from `u8 = 32` to `pub const DEFAULT_MAX_GUESTS_PER_HUB: u16 = 1024;` (and `pub const MAX_WIRE_GUEST_SLOT: u16 = 4095;` hard wire sanity ceiling).
     - Change `SubjectKey::Guest { hub: PeerId, slot: u16 }`, `OpsAtom::GuestCheckIn { slot: u16, .. }`, `OpsAtom::ClearQuarantine { action, hub, slot: u16 }`, `OpsEvent::LocalGuestSubmit { hub, guest_slot: u16, .. }`, `OpsConfig.max_guests_per_hub: u16`, and `GuestRows` (`hub_access.rs`) slot indices from `u8` to `u16` (using `#[serde(default)]` / integer JSON compatibility; note `u16` serializes identically as a JSON number in `BFOPS1` snapshots, so old `0..32` snapshots load cleanly!).
     - Raise `DEFAULT_MAX_POST_SLOTS: u8 = 128` (`MAX_WIRE_POST_SLOT = 127`, using the full existing 7-bit `(*slot & 0x7F)` field in `OpenPost` and `OpenPostV2`).
   - In `wire.rs`:
     - Encode/decode `slot: u16` as 2-byte little-endian (`slot.to_le_bytes()`) in `GuestCheckIn` (`0x02`) and `ClearQuarantine` (`0x07`), rejecting `*slot > MAX_WIRE_GUEST_SLOT`.
     - **Compile-time single-frame MTU proof:** Max-length `GuestCheckIn` = `50B (header) + (1B tag + 2B slot_u16 + 1B status + 1B + 20B handle + 1B + 32B note = 58B) + 64B (sig)` = **`172` bytes** (`<= 172B` MeshCore `MAX_RAW_PAYLOAD_LEN` and `<= ~220B` Meshtastic `DATA_PAYLOAD_LEN` — **still fits in 1 single LoRa frame without half-splitting!** Add `const _: () = assert!(SIGNED_TX_HEADER_LEN + (1 + 2 + 1 + 1 + MAX_GUEST_HANDLE_LEN + 1 + MAX_GUEST_NOTE_LEN) + SIGNED_TX_SIG_LEN <= 172);`).
     - Raise `MAX_FERRY_TX_COUNT` (`wire.rs:121`) from `4096` to **`16_384`** and `MAX_FERRY_DECOMPRESSED_LEN` from `1 MiB` to **`4 * 1024 * 1024` (`4 MiB`)** (matching `MAX_SNAPSHOT_PAYLOAD_LEN = 4 MiB` in `snapshot.rs:27`) so a `.lantern-sync` bundle easily carries 10+ synced `1,024`-guest Hubs.
   - Add `--max-guests <u16>` (`1..=4096`, default `1024`) to `Cli` in `crates/lantern/src/main.rs` (and if `[ -d ../blackfeather ]`, update any `u8` `guest_slot` call sites in `../blackfeather/crates/blackfeather-cli/src/ops.rs` and `../blackfeather/crates/blackfeather-conformance` to `u16`).
2. **Add optional `contact` (`<= 18` UTF-8 bytes) to `OpenPostV2` (`0x09`):**
   - Define `pub const MAX_POST_CONTACT_LEN: usize = 18;` in `types.rs`.
   - In `OpsAtom::OpenPostV2` / `OpsAtomWire::OpenPostV2` / `PostRecord` / `BoardItemView`: add `contact: String` (`#[serde(default)]` on `PostRecord` so existing `BFOPS1` snapshots deserialize seamlessly!).
   - Wire encoding in `OpenPostV2` (`wire.rs:704-728`): use reserved bit `0x10` in `flags` (`HAS_CONTACT = 0x10`). When `contact` is empty, `HAS_CONTACT` is `0` (**zero extra wire bytes**, 100% byte-identical to existing `OpenPostV2` frames!). When non-empty (`1..=18` bytes), set `flags |= 0x10` and append `[contact_len u8][contact_bytes]` right after `body`.
   - **Compile-time MTU proof (`wire.rs:96`):**
     `1 (tag) + 1 (kind_slot) + 4 (inc) + 4 (seq) + 1 (qcode) + 1 (flags) + 8 (geo) + 1 + 20 (place) + 1 + 64 (body) + 1 + 18 (contact) = 125B <= SIGNED_TX_MAX_ATOMS_BYTES (126B)` -> total `SignedOpsTxV1 = 50 + 125 + 64 = 239B <= 240B` (`<= 125B` per `0x22` half, fitting `172B` MeshCore and `~220B` Meshtastic!).
3. **Urgency & Confirmation-Tiered Post Slot Reuse (`engine.rs:368-383`):**
   - Update `slot_reuse_priority(rec: &PostRecord, blocked: &BTreeSet<PeerId>) -> u8`:
     - `0`: `Closed`
     - `1`: `Answered` (with at least 1 unblocked responder)
     - `2`: `Open` + `PostKind::Offer`
     - `3`: `Open` + `PostKind::Need` + unconfirmed + `Urgency::Standard`
     - `4`: `Open` + `PostKind::Need` + unconfirmed + `Urgency::Urgent`
     - `5`: `Open` + `PostKind::Need` + unconfirmed + `Urgency::Emergency`
     - `6`: `Open` + `PostKind::Need` + coordinator-confirmed (`rec.is_confirmed_live(blocked)`)
   - Add unit + DST tests proving 200 unconfirmed `Standard` Needs never evict an `Urgent`, `Emergency`, or Desk-confirmed `Need`.

### WP-2.2 — Zero-Code Multi-Hall Trust & Discovery (`D13`: `--init-fleet` + Live `HubBeacon` 1-Tap `/desk` Link)
**Files:** `crates/lantern-ops/src/wire.rs`, `crates/lantern/src/lantern_vault.rs`, `crates/lantern/src/ops_hub.rs`, `crates/lantern/src/main.rs`, `crates/lantern/tests/dst_multi_lantern_sync.rs`

1. **Human-Readable Hall Petnames Everywhere:**
   - Add `--hall-name <name>` (`<= 20` UTF-8 bytes) to `Cli` in `main.rs`. On `--init`, if `--hall-name` is omitted, humanize `--channel` (e.g., `"pine-ridge"` -> `"Pine Ridge"`, `"emergency"` -> `"Community Hall"` instead of `"lantern-hub"`).
   - Add `#[serde(default)] pub peer_petnames: BTreeMap<String, String>` (`pubkey_hex -> petname`) to `LanternChannel` and carry `inviter_petname: String` inside `LanternPeerInvite` (`lantern1:`). Populate `build_petname_map()` with all `peer_petnames` so UI cards show `"Oak School"` instead of `a3f91c02..`.
2. **Path A — Pre-Storm Fleet Generator (`lantern --init-fleet <out-dir> --channel <slug> --halls "Pine Ridge Arena,Oak School,Firehall 2"`):**
   - Generates one subdirectory per hall (`01-pine-ridge-arena/`, `02-oak-school/`, ...) each containing `lantern.enc`, `lantern.enc.key` (`0600`), `lantern.enc.desk` (`0600`, distinct per-hall Desk PIN), and `KIT-CARD.txt` (hall name, Wi-Fi instructions, Desk PIN).
   - All vaults in the fleet share the same random `channel_id` and `ferry_secret`, pre-authorize every hall's `PeerId` in `members`/`coordinators`/`hub_relays`, and pre-populate `peer_petnames`. When plugged into power + MeshCore/Meshtastic/HaLow during a storm, **sync begins automatically with zero user actions**.
3. **Path B — Live Automatic LoRa/HaLow Discovery + 1-Tap `/desk` `[Link & Sync]` (`Adopt & Merge`):**
   - **Wire discovery frame (`0x23` `HubBeaconV1`, `<= 126B <= 172B`):**
     `[0x23 | flock_tag (4B) | pubkey (32B) | flags (1B: has_ops) | petname_len (1B) | petname (<=20B) | timestamp_or_nonce (4B) | ed25519_sig (64B)]` (`63 + petname <= 127B`).
   - Broadcast `HubBeaconV1` over active radio/UDP transports every `90s` (`±25%` jitter) and immediately when a Desk operator clicks `"Scan Nearby Hubs"` on `/desk`.
   - When a Hub hears a valid signed `HubBeaconV1` from a `PeerId` not yet in `members` (and not in `blocked_latch`), record it in a bounded `discovered_hubs` table (`<= 16` entries) and display on `/desk`:
     `Nearby Hub heard over radio: "Oak School" · Match words: AMBER SPRUCE · [ Link & Sync ]`
     (where the 2 match words come from a built-in 256-word clear civic wordlist indexed by `BLAKE3("lantern-v2-sas", sorted(pk_a, pk_b))[0..2]`).
   - **1-Tap Mutual Link & Encrypted Channel Grant (`0x24` `HubLinkGrantV1`, `<= 168B <= 172B`):**
     - When Desk A taps `[ Link & Sync ]` for `pk_B` (marking `pk_B` approved for 15 minutes) and Desk B taps `[ Link & Sync ]` for `pk_A`:
     - Deterministically pick the winning channel (`(has_committed_ops, PeerId)` greatest wins) so both sides agree on which `channel_id` survives!
     - Using ephemeral/static X25519 ECDH derived from the two Hubs' Ed25519 keys (`ed25519_dalek::SigningKey::to_scalar_bytes` / `VerifyingKey::to_montgomery` inside a small helper in `lantern-crypto`, keeping `curve25519-dalek` already transitively compiled by `ed25519-dalek`—zero extra crates!), the winning Hub SIV-encrypts `(channel_id_16B, ferry_secret_32B)` to the adopting Hub in a single `<= 168B` Ed25519-signed `HubLinkGrantV1` frame over LoRa/UDP!
     - **Automatic `Adopt & Merge`:** When the adopting Hub receives `HubLinkGrantV1` (or joins via `POST /desk/pair` with a `lantern1:` token from a different `channel_id`), it creates/switches to the winning `channel_id`, **re-signs its live local guest check-ins, open/answered board posts, blob pins, and field teams into the adopted `channel_id`**, removes the superseded local channel from `LanternVault.channels` (preventing duplicate-name `resolve_channel` ambiguity!), and emits an immediate `SyncDigestV1` so both halls converge within seconds.
   - **Guard manual 64-hex pairing:** In `POST /desk/pair`, reject raw 64-hex Hub IDs unless preceded/verified by a same-`flock_tag` `HubBeaconV1` (otherwise tell the user cleanly to tap `[ Link & Sync ]` under Nearby Hubs or paste the `lantern1:...` invite so mismatched `channel_id`s can never fake a green success banner!).

### WP-2.3 — Human Workflow Fixes & Plain-Language Copy Sweep
**Files:** `crates/lantern/src/ops_hub.rs`, `crates/lantern/assets/info/*.txt`, `docs/guides/HUB_DESK_SIGN_IN.md`, `crates/lantern/tests/ops_hub_ui_test.rs`

1. **Workflow & Navigation Fixes:**
   - Add `<option value=away>Away / Evacuated</option>` to `GET /` Check-In form.
   - In `Post Need or Offer`: add `<input name=contact maxlength=18 placeholder="Name or spot (e.g. Maria, gym)">`, make `Category` default to `<option value="" disabled selected>Choose category…</option>` (`required`), and include `QCode::NONE` (`Other`) posts in `/matches` under `"Other"` instead of dropping them.
   - Add **`Matches`** (`/matches`) to the top nav bar (`Overview · Roll Call · Needs & Offers · Matches · Map · Info & Files · Shift Sheet · Quickstart`), turn `⇄ MATCH` badges into `<a href="/matches">`, make `/rose` category rows link to `/board?c=<code>`, and render `contact`, `place`, hall `petname`, and `age_word` on `/matches` cards.
   - Redirect successful `POST /checkin`, `POST /post`, `POST /close`, `POST /assign`, `POST /team`, and `POST /desk/*` with a query code (`/?notice=checked_in`, etc.) rendering a high-contrast `"✓ Check-in saved"` confirmation banner at the top of the page.
   - Validate UTF-8 byte lengths gracefully: if multi-byte characters push an input past `MAX_*_LEN` bytes, return a styled HTML `400` page preserving their typed text with a clear message (`"Please shorten Details by N characters"`) rather than silently truncating mid-word!
   - On `GET /summary` (**Shift Sheet**), add an **`Urgent Help Check-Ins (Roll Call)`** table right at the top listing every `WelfareStatus::Help` person, their note/location, origin hall, and age so printed shift handovers never omit stranded residents!
   - On `POST /assign`, when `state == TaskState::Done`, automatically transition `Open` posts to `Closed` (unless an explicit `"Keep post open"` checkbox is ticked) so completed needs stop inflating shortage counts.
   - Refine `dedup_multi_hub_echoes` (`ops_hub.rs:6455`) so two distinct Wi-Fi guests who happen to share a first name (`"Maria"`, empty note) at Hall A and Hall B are **not** collapsed into 1 person; only collapse cross-Hub `#lantern` radio-bridge duplicates (`mc-*` / radio-ingested rows).
2. **Plain-Language Copy Table (Enforce Consistently Across All Routes & Docs):**

   | Replace Jargon / Drift | With Consistent Plain English |
   |---|---|
   | `EOC NOTICE` | **`OFFICIAL NOTICE`** |
   | `Field Teams · Active Transponders` / `4 PAX` / `30M INT` | **`Field Teams`** / **`4 people`** / **`Every 30 min`** |
   | `Household welfare status` | **`Let neighbours know you're safe or need help`** |
   | `Triage Rose` (on `GET /`) / `04 DEFICITS` / `CRIT` / `No active triage items yet.` | **`Needs vs. Offers`** / **`4 SHORT`** (drop `00`/`02` zero-padding everywhere) / **`URGENT`** / **`No needs or offers posted yet.`** |
   | `Board` (page heading) / `Severity` (table column) | **`Needs & Offers`** / **`Urgency`** |
   | `Files` (nav) / `Verified Pack` / `blob shelf` | **`Info & Files`** |
   | `Quarantined` / `[Guest via Hub]` / `Clock Unverified` / `0d old` | **`Unverified`** / **`at <Hall Name>`** / **`Date unknown`** / **`Today`** |
   | `LOCAL · 0 HOPS` / `RX 4m ago` / `No remote hubs heard` | **`This Hall`** / **`Heard 4 min ago`** / **`No other halls linked yet`** |
   | `.bfferry` (`Sync Bundle (.bfferry)`) | **`.lantern-sync`** (**`Sync File`**; still accept `.bfferry` uploads) |
   | Plain-text `400`/`403`/`404`/`413`/`429` developer bodies | Styled `<4 KiB` HTML banner page with plain-English explanation + `"← Back to Board"` button |
   | `/info` `blake3:a1b2c3d4e5f6` & auto-open `.uf2` radio flash instructions | Show **`✓ Verified file`** (move hash inside collapsed `<details>Technical details</details>`) and render `.uf2` radio flashing collapsed by default |

3. **Rewrite `docs/guides/HUB_DESK_SIGN_IN.md`:** Match the live `Desk PIN` / `Desk` top-right header chip (remove false signed-out footer reference) and document Official Notices, Resolve/Dismiss, Assign, Field Teams, 1-Tap Nearby Hub Linking, and `.lantern-sync` transfers.

---

## Stage 3 — Multi-Radio `RadioTransport`, Stock Meshtastic (`D12`) & Turnkey Linux/Pi Appliance (`D7`)

**Goal:** Multiply Lantern's compatible LoRa hardware footprint ~15× by supporting stock Meshtastic USB radios alongside stock MeshCore (including dual-dongle Meshtastic ↔ MeshCore hall bridging), and ship a real `hostapd` + `dnsmasq` + `systemd` Linux/Pi appliance stack so ordinary phones auto-open the captive portal in 60 seconds.

### WP-3.1 — Extract `RadioTransport` Port in `crates/lantern` (`D10`, `D12`)
**Files:** `crates/lantern/src/radio_transport.rs` (new), `crates/lantern/src/ops_hub.rs`, `crates/lantern/src/lib.rs`

1. Define a clean, synchronous/channel-driven shell trait `RadioTransport`:
   - Inbound events:
     - `RadioInbound::HumanText { handle: String, origin_key: Option<String>, text: String, monotonic_Only_on_help: bool }`
     - `RadioInbound::RawSyncFrame { payload: Vec<u8> }`
   - Outbound operations:
     - `send_raw_sync(&mut self, payload: &[u8]) -> Result<(), RadioError>` (enforcing `payload.len() <= 172`)
     - `send_public_beacon(&mut self, text: &str) -> Result<(), RadioError>`
     - `transport_status(&self) -> RadioLinkStatus`
2. Refactor the existing MeshCore serial loop into `MeshCoreTransport: RadioTransport` with zero behavioral regressions on `dst_field_resilience.rs` and `dst_multi_lantern_sync.rs`.
3. Allow `run_civic_hub` to run **0, 1, or N** `RadioTransport` instances simultaneously—and forward newly ingested ops across *all* attached transports + UDP so a Hub with both `--meshcore-port` and `--meshtastic-port` automatically bridges check-ins and CRDT sync between MeshCore and Meshtastic halls/handhelds!

### WP-3.2 — Zero-Dep `crates/lantern-meshtastic` Crate (`D12`)
**Files:** `crates/lantern-meshtastic/Cargo.toml` (new), `crates/lantern-meshtastic/src/{lib.rs,meshtastic.rs,serial.rs}` (new), `crates/lantern/src/main.rs`, `crates/lantern/tests/dst_meshtastic_bridge.rs` (new)

1. **Port & decouple `meshtastic.rs`:**
   - Start from `../blackfeather/crates/blackfeather-mesh/src/meshtastic.rs` (pure-Rust `0x94 0xC3` framing + zero-`prost` varint/`fixed32`/bytes codec for `ToRadio`, `FromRadio`, `MeshPacket`, `MeshtasticData`, `PORTNUM_TEXT_MESSAGE_APP = 1`, `PORTNUM_PRIVATE_APP = 256`).
   - Strip `blackfeather_envelope` and `OpsecBadge` dependencies so `crates/lantern-meshtastic` depends **only** on `libc` (for `O_NOFOLLOW` + TTY `115200 8N1` POSIX serial, identical to `lantern-meshcore/src/serial.rs`). If `[ -d ../blackfeather ]`, re-export `lantern_meshtastic` inside `blackfeather-mesh` to eliminate duplication.
2. **Secondary `#lantern` Channel Provisioning & Handshake:**
   - Extend the minimal proto3 encoder/decoder with:
     - `ToRadio.want_config_id` (field `3`, varint) to wake the Meshtastic USB serial API and learn `MyNodeInfo.my_node_num` + existing `Channel` settings (`FromRadio` fields `3` and `10`).
     - Optional `PORTNUM_ADMIN_APP = 6` `AdminMessage.set_channel` (on `--meshtastic-provision-channel`, default on for index `1` if no `"lantern"` channel exists): configures secondary channel index `1` (`role = SECONDARY`, `name = "lantern"`, `psk = SHA256("#lantern")[0..16]`) so **primary `ch0` (`LongFast`) is never spammed with raw sync packets** (while stock Meshtastic repeaters still rebroadcast `ch1` packets transparently!).
3. **Human Text + Raw `172B` Sync Mapping:**
   - On `PORTNUM_TEXT_MESSAGE_APP` (`1`) on the configured `lantern` channel index: extract `MeshPacket.from` (`u32` `NodeNum`) as `origin_key = Some(format!("mt:{from:08x}"))` (and node short/long name from cached `PORTNUM_NODEINFO_APP = 4` if heard, else `mt-XXXX`), feeding `parse_stock_radio_ops_proxy` (`SAFE`/`HELP`/`AWAY`/`NEED`/`OFFER`/`FOR Name:`). Because `MeshPacket.from` is distinct per node, a random radio changing its display name still gets a different `mt:<nodenum>` (keep `D9` monotonic `HELP` protection active as defense-in-depth, since `NodeNum` is unauthenticated against custom-firmware SDR spoofers).
   - On `PORTNUM_PRIVATE_APP` (`256`) on the `lantern` channel index: pass `payload` (`<= 172B`) into `RadioInbound::RawSyncFrame`.
   - Default Meshtastic sync cadence to `90s` (`±25%` Trickle jitter) with `100ms` inter-frame TX pacing to respect Meshtastic airtime throttling.
   - Add CLI flags `--meshtastic-port <tty>`, `--meshtastic-mode <bridge|sync-only>`, and `--meshtastic-channel-idx <u8>` (default `1`) in `crates/lantern/src/main.rs`.
4. **DST Verification (`crates/lantern/tests/dst_meshtastic_bridge.rs`):**
   - Test boot-log ASCII garbage + chunked `0x94 0xC3` framing recovery.
   - Test a 3-Hub heterogeneous topology (`Hub A [MeshCore]` ↔ `Hub B [MeshCore + Meshtastic]` ↔ `Hub C [Meshtastic]`) under 30% packet drop and out-of-order delivery, proving `P1` convergence of Roll Call, `239B` `OpenPostV2` 2-half posts, `Official Notice` bulletins, and 1-tap `HubBeacon` linking.

### WP-3.3 — Turnkey Linux / Raspberry Pi Captive-Portal Appliance (`D7`)
**Files:** `deploy/appliance/*` (new), `.github/workflows/release.yml`, `README.md`, `lantern-site/index.html`

1. **Create `deploy/appliance/`:**
   - `lantern.service`: Hardened `systemd` service running as unprivileged user `lantern`, `Group=lantern`, `SupplementaryGroups=dialout`, `AmbientCapabilities=CAP_NET_BIND_SERVICE`, `CapabilityBoundingSet=CAP_NET_BIND_SERVICE`, `NoNewPrivileges=true`, `ProtectSystem=strict`, `ProtectHome=true`, `ReadWritePaths=/var/lib/lantern`, `WorkingDirectory=/var/lib/lantern`, binding `--listen 0.0.0.0:80 --blob-dir /var/lib/lantern/files`, `Restart=always`, `RestartSec=2`.
   - `hostapd-lantern.conf`: Clean 2.4 GHz open offline AP (`ssid=Lantern`, `channel=6`, `hw_mode=g`, `ieee80211n=1`, `ap_isolate=1` — **note `ap_isolate=1` blocks client-to-client L2 attacks among strangers on open shelter Wi-Fi while allowing full client-to-Hub HTTP!**).
   - `dnsmasq-lantern.conf`: Binds AP interface (`10.0.0.1/24`), serves DHCP (`10.0.0.10,10.0.0.250,12h`) with router/DNS `10.0.0.1`, sets `address=/#/10.0.0.1` (wildcard captive DNS so iOS, Android, Windows, macOS auto-pop the Lantern board immediately upon joining Wi-Fi and `http://lantern.local` works without mDNS!), and sets `bogus-priv` / `no-resolv`.
   - `99-lantern-radio.rules`: `udev` rules creating stable symlinks `/dev/ttyLANTERN_RADIO` / auto-detect notes for common nRF52840 / ESP32-S3 USB-CDC VID:PIDs (Seeed Wio Tracker L1 Pro, LilyGO T-Echo, RAK4631, Heltec V3) so USB port re-enumeration across power glitches doesn't strand `/dev/ttyACM0` -> `/dev/ttyACM1`.
   - `install-appliance.sh`: Idempotent root setup script for Raspberry Pi OS (Bookworm Lite) / Debian / Ubuntu that creates the `lantern` user, installs `hostapd` + `dnsmasq` + `lantern`, configures static `10.0.0.1/24` on the chosen Wi-Fi interface (including optional Pi `brcmfmac` minimal-firmware toggle for ~20 concurrent clients), runs `lantern --init --hall-name "<Name>"`, enables `lantern.service`, and writes `/var/lib/lantern/KIT-CARD.txt` (with the Desk PIN and volunteer quickstart) for printing.
2. **Release Packaging & Landing Page Fix:**
   - Bundle `deploy/appliance/` into the Linux `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` archives in `.github/workflows/release.yml`.
   - Update `README.md` Quickstart and `lantern-site/index.html` `#setup` generator so non-Rust users get a 1-command prebuilt appliance install (`sudo ./install-appliance.sh --hall-name "Pine Ridge"`) alongside the developer `cargo build` path, with working non-root port `:8080` for local dev and `install-appliance.sh` (`CAP_NET_BIND_SERVICE` on `:80`) for real halls.

---

## Acceptance Checklist Across All 3 Stages

- [ ] **Stage 1 complete:** `POST /team` requires `Viewer::Desk`; CSRF is session-bound + `Origin`-checked; Slowloris/dummy-`bf_desk` `256 KiB` bypass/PIN-lockout eviction fixed; `#lantern` `ChannelMsgRecv` cannot overwrite `HELP` with `SAFE`; `OpsHalfReassembler` survives forged `half_1` sabotage; pruned-tx replays trigger zero `fsync`s; unauthenticated UDP `SyncDigestV1` cannot poison `UdpPeerTable` or reflect `op_log`; `BlockPeer` persists durably across instant restart; `--blob-dir` auto-pins and serves files; `/desk` can post/clear Official Notices, resolve/dismiss Roll Call rows, and revoke Hubs; `.guests`/`.posts` live encrypted inside `LNVT1`; `LNVT1` caps Argon2id header params before allocation; and `lantern-crypto` is trimmed to ~300 LoC (with covert primitives moved to `../blackfeather/crates/blackfeather-crypto` if present).
- [ ] **Stage 2 complete:** Per-Hub bounds raised to `1,024` guests (`u16` LE slot, `--max-guests`, `172B` single-frame fit, `16,384`-tx `.lantern-sync` cap, `N × 1,024` across `N` synced Hubs) and `128` posts; `OpenPostV2` carries optional `<=18B` `contact` within `<=239B` (`<=125B` halves); `slot_reuse_priority` protects `Confirmed > Emergency > Urgent > Standard > Offer`; `--init-fleet` produces zero-touch pre-paired town kits; live `HubBeaconV1` + `HubLinkGrantV1` enables 1-tap `/desk` `[Link & Sync]` with `Adopt & Merge` local record re-signing and human hall names; `/matches` is in top nav and displays `contact` + `place`; `GET /summary` prints `NEED HELP` Roll Call people/notes; and zero tactical/crypto jargon (`EOC NOTICE`, `PAX`, `Transponders`, `Quarantined`, `.bfferry`, raw hex pubkeys, plain-text HTTP errors) remains in the UI.
- [ ] **Stage 3 complete:** `RadioTransport` trait extracted; zero-dep `crates/lantern-meshtastic` supports stock Meshtastic USB radios on secondary `ch1 = "lantern"` (`TEXT_MESSAGE_APP` + `PRIVATE_APP` `256`) and dual-radio MeshCore ↔ Meshtastic bridging passes DST convergence tests; `deploy/appliance/` (`lantern.service`, `hostapd-lantern.conf` with `ap_isolate=1`, `dnsmasq-lantern.conf` wildcard captive DNS, `udev` rules, `install-appliance.sh`) packaged in release archives and documented in `README.md` + `lantern-site/index.html`.
