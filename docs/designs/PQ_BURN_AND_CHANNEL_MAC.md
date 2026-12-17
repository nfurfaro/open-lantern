# Design: 32-Byte PQ Burn Commitment & 16-Byte PQ-PSK Channel MAC (`D14`)

**Status:** Implemented & Verified (Round 7 DST `R7-S1`–`R7-S4` + Quint Spine 5 `OM22`–`OM25`, `25/25` mutants killed)
**Applies to:** `lantern-crypto`, `lantern-ops`, `lantern`, `docs/spec/ops_spine.qnt` (and compatible with `blackfeather-crypto` / `blackfeather-ops`)
**Constraints preserved:** `AGENTS.md` pure deterministic core (zero `HashMap`/`HashSet`, zero wall clock, zero ambient RNG), single-frame LoRa MTU `<= 172 B`, Spine 5 properties `P1`–`P7`, constraints `C1`–`C11`.

---

## 1. Problem Statement & LoRa MTU Physics

Open Lantern currently signs every `SignedOpsTxV1` (`0x21`) with a `64 B` Ed25519 signature and encrypts local vaults (`LNVT1`) and `.lantern-sync` sneaker-net bundles with 256-bit `BLAKE3-SIV-ChaCha20`.

- **Confidentiality is already quantum-resistant:** 256-bit symmetric encryption and 256-bit BLAKE3 hashes retain 128-bit security against Grover's algorithm. "Harvest-now, decrypt-later" does not break `LNVT1` vaults or `.lantern-sync` bundles.
- **Asymmetric per-op authentication is classical (Ed25519):** Standard NIST post-quantum signature schemes do not fit inside narrow LoRa frames:

| Signature Scheme | Signature Size | Single-Op LoRa Frames (`172 B` MTU) | Practical for Live Emergency LoRa? |
| --- | ---: | ---: | --- |
| Ed25519 (current) | `64 B` | `1`–`2` frames | Yes |
| Falcon-512 | `~666 B` | `5`–`6` frames | No (complex FP signing + 5× airtime) |
| ML-DSA-44 (Dilithium2) | `2,420 B` | `15`–`17` frames | No (airtime collapse under loss) |
| SLH-DSA-128s (SPHINCS+) | `7,856 B` | `46`–`50` frames | No |

However, **two symmetric/hash-based post-quantum defenses**—proven in Blackfeather (`DOMAIN_V2_PQ_BURN` and `derive_wireguard_pq_psk` / `combine_mutual_psks`)—fit cleanly inside Lantern's `172 B` single-frame LoRa MTU with **zero new cryptographic crate dependencies**:

1. **32-Byte Hash-Preimage PQ Burn Commitment (`0x25 PqBurnRevocationV1`):** Emergency key revocation authenticated purely by revealing a `32 B` BLAKE3 preimage (`74 B` raw / `90 B` MAC'd `<= 172 B`). Works even if Ed25519 is completely broken.
2. **16-Byte Symmetric PQ-PSK Channel MAC (`0x26 PqChannelAuthV1`):** A 128-bit BLAKE3 keyed MAC derived from the channel's 256-bit symmetric `(channel_id, ferry_secret)` wrapping wire frames (`0x20`, `0x21`, `0x22`, `0x25`). Prevents any external quantum attacker (even one capable of forging arbitrary Ed25519 signatures in real time) from injecting ops, spoofing `SyncDigestV1` over UDP/LoRa, or poisoning half-reassembly buffers.

---

## 2. Security Properties & Threat Model

### Target Properties
- **`PQ-1` (Quantum-Proof Emergency Revocation):** Any node holding `pq_burn_commits[target_pk]` permanently latches `BlockPeer(target_pk)` upon receiving a valid `32 B` preimage `s` satisfying `BLAKE3_derive("lantern-v1-pq-burn", target_pk || s) == pq_burn_commits[target_pk]`. Zero asymmetric operations are consulted.
- **`PQ-2` (Quantum-Resistant Channel Gate):** On channels configured with `ChannelAuthMode::StrictPqMac` (default for `--init-fleet` pre-paired town kits), every `0x20`, `0x21`, `0x22`, and `0x25` wire frame MUST arrive inside a verified `0x26 PqChannelAuthV1` envelope before touching `OpsHalfReassembler`, `UdpPeerTable`, or `step(state, event)`.
- **`PQ-3` (Strict `<= 172 B` LoRa Airtime Budget):** Every on-air frame—including `0x26`-wrapped `SyncDigestV1`, `0x22` halves of max-size `239 B` `OpenPostV2`, and `0x25 PqBurnRevocationV1`—MUST remain `<= 172 B`.
- **`PQ-4` (Preservation of `P1`–`P7`):** Both mechanisms are strictly deterministic, clockless, commutative, idempotent, and obey `P4` (`PersistOpsDelta` WAL durability before RF/UDP emission).
- **`PQ-5` (Honest Insider Boundary):** `PQ-2` defeats *external* quantum adversaries who do not possess `ferry_secret`. An *insider* who physically steals a Hub's unlocked vault (`ferry_secret` + Ed25519 key) is contained by `PQ-1` (`PqBurnRevocationV1` permanently latches `BlockPeer(stolen_hub)` across every peer hub in 1 LoRa frame) and by Ed25519 per-author provenance (`C3`) against classical attackers.

---

## 3. Component A — 32-Byte PQ Burn Commitment (`0x25 PqBurnRevocationV1`)

### 3.1 Commitment Derivation (Blackfeather-Aligned)

Aligns directly with Blackfeather's `derive_pq_burn_v2` / `verify_pq_burn_v2` pattern in `crates/blackfeather-crypto/src/v2.rs`, using `lantern_crypto::derive_key` (BLAKE3 `derive_key` mode) and constant-time equality (`subtle::ConstantTimeEq`):

```rust
pub const DOMAIN_V1_LANTERN_PQ_BURN: &str = "lantern-v1-pq-burn";

/// Compute the public 32-byte PQ burn commitment bound to `target_pk`.
/// Binding `target_pk` prevents cross-key preimage reuse.
pub fn derive_pq_burn_commit(target_pk: &[u8; 32], preimage: &[u8; 32]) -> [u8; 32] {
    lantern_crypto::derive_key(DOMAIN_V1_LANTERN_PQ_BURN, &[target_pk, preimage])
}

/// Constant-time verification of a revealed 32-byte burn preimage.
pub fn verify_pq_burn_preimage(
    target_pk: &[u8; 32],
    preimage: &[u8; 32],
    expected_commit: &[u8; 32],
) -> bool {
    let derived = derive_pq_burn_commit(target_pk, preimage);
    bool::from(derived.ct_eq(expected_commit))
}
```

### 3.2 Cold-Storage Lifecycle (Critical Operational Security)

A burn preimage **MUST NOT** be stored inside a field Hub's online `lantern.enc` vault; if a Hub Pi is physically stolen, the thief must not obtain another Hub's burn preimage (and ideally cannot self-suppress burn dissemination).

1. **Generation (`--init` / `--init-fleet`):**
   - For each Hub `i`, the shell injects `R: RngCore + CryptoRng` to sample `burn_preimage_i: [u8; 32]` (`Zeroizing<[u8; 32]>`).
   - Computes `burn_commit_i = derive_pq_burn_commit(&hub_pk_i, &burn_preimage_i)`.
   - Stores **only** the public `burn_commit_i` in every peer Hub's `OpsConfig.pq_burn_commits: BTreeMap<PeerId, [u8; 32]>` and `LanternChannel.peer_pq_burns`.
   - Writes `burn_preimage_i` (formatted as 64-hex or 4-group printable recovery code) **only** to an offline, `0600`-mode `BURN-CODES.txt` tear-off sheet held by the emergency director (never copied to the field Pi's `/var/lib/lantern/`).
2. **Invite & Live Linking Propagation:**
   - Extend `LanternPeerInvite` (`LNTI\x03`) with optional `inviter_pq_burn_commit: Option<[u8; 32]>`.
   - Extend `HubLinkGrantV1` (or follow-up control frame) optionally when mutual linking occurs so 1-tap linked hubs can exchange public commitments out-of-band or on-link.
   - Commitments are **write-once / monotonic** per `PeerId` (`pq_burn_commits.entry(pk).or_insert(commit)`): a compromised key cannot overwrite its own registered burn commitment later.
   - **Provenance (`C16`):** over the air, a commitment for a peer is accepted only from a `0x28 RosterVouchV1` that peer signed for itself. These are kept with their signature in `CommittedOpsStore.self_burn_commits` (at most 4 per peer; held ones are never evicted) and relayed unchanged. One carried in another peer's vouch is ignored, so a stolen Hub can neither disable nor forge another Hub's burn code. `0x25` is honored if its preimage opens the Desk commitment or any self-signed one.

### 3.3 Wire Layout — `0x25 PqBurnRevocationV1`

Fixed **`70 B`** bare payload (`87 B` inside `0x26 PqChannelAuthV1` — using the existing 4-byte `FlockTag`, matching `SyncDigestV1`, and fitting easily inside a single `172 B` MeshCore or Meshtastic frame):

| Offset | Length | Field | Description |
| ---: | ---: | --- | --- |
| `0` | `1 B` | `ver_kind` | `OPS_TAG_PQ_BURN_V1 = 0x25` |
| `1` | `1 B` | `version` | `0x01` |
| `2` | `4 B` | `flock_tag` | `FlockTag::derive(&channel_id)` (fast O(1) drop for other channels) |
| `6` | `32 B` | `target_pk` | Ed25519 `PeerId` being permanently revoked |
| `38` | `32 B` | `burn_preimage` | Cold 32-byte secret preimage `s` |
| **Total** | **`70 B`** | | **Single-frame LoRa (`70 B` bare / `87 B` wrapped `<= 172 B`)** |

### 3.4 Pure Core State Transition (`lantern-ops`)

Add to `OpsConfig` and `OpsEvent`:

```rust
// In OpsConfig:
/// Public 32-byte PQ burn commitments per authorized principal (write-once per PeerId).
pub pq_burn_commits: BTreeMap<PeerId, [u8; 32]>,

// In OpsEvent:
/// Inbound hash-preimage PQ revocation (`0x25 PqBurnRevocationV1`).
ReceivePqBurn {
    target: PeerId,
    preimage: [u8; 32],
}
```

Transition semantics inside `step(state, OpsEvent::ReceivePqBurn { target, preimage })`:
1. Collect the commitments held for `target`: `state.config.pq_burn_commits` (Desk) and `state.committed.self_burn_commits` (signed by `target` itself, `C16`). If none, return `(state, vec![])` silently.
2. If `state.blocked_latch.contains(&target)`, return `(state, vec![])` (idempotent no-op, zero `fsync`s).
3. Verify `verify_pq_burn_preimage(&target.0, &preimage, commit)` in constant time against each held commitment. If none matches, drop silently (zero state mutation, zero `PersistOpsDelta`).
4. If `true`:
   - Insert `target` into `state.blocked_latch` **immediately** (survives `DiskCommitFail`, identical to `OpsEvent::BlockPeer` / `P6` / `C2` / `C6` / `C9`).
   - Record `(target, preimage)` in `state.committed.pq_burn_proofs: BTreeMap<PeerId, [u8; 32]>` (bounded by roster size `<= MAX_ROSTER_PEERS`) so late-joining or partitioned islands receive the valid `74 B` `PqBurnRevocationV1` during anti-entropy / `.lantern-sync` ferry merge!
   - Emit `[OpsEffect::PersistOpsDelta, OpsEffect::EmitOpsView, OpsEffect::EmitOpsAlarm(OpsAlarm::PeerRevokedPq(target))]`.
   - Shell fans out the verified `0x25` frame across all attached `RadioTransport`s + UDP *after* `PersistOpsDelta` succeeds (`P4`), deduped via `relayed_control_dedup`.

**Why storing `pq_burn_proofs` matters for `P1` & `P7`:** Once revealed, a burn preimage is public revocation evidence. Including `pq_burn_proofs` in `.lantern-sync` bundles and anti-entropy repair guarantees that an offline Hub returning 3 days after a theft converges to the exact same `blocked_latch` without human intervention!

---

## 4. Component B — 16-Byte PQ-PSK Channel MAC (`0x26 PqChannelAuthV1`)

### 4.1 Why an Outer Envelope (`0x26`) Beats Per-Tag Duplication

Instead of defining V2 copies of `0x20`, `0x21`, `0x22`, and `0x25`, we introduce a single **17-byte outer authentication wrapper** (`1 B` tag + `16 B` BLAKE3 keyed MAC):

```text
+---------------+------------------------------------+--------------------+
| tag = 0x26    | inner_frame (0x20|0x21|0x22|0x25)  | tag16 (16 bytes)   |
| (1 byte)      | (N bytes, 1 <= N <= 240)           | BLAKE3 keyed MAC   |
+---------------+------------------------------------+--------------------+
```

Wait—notice how cleanly this interacts with **`0x22` 2-half splitting**:
- **Over UDP (`MTU >= 512 B`):** Wrap the full `0x21 SignedOpsTxV1` (`<= 240 B`) directly: `1 + 240 + 16 = 257 B` in a single UDP datagram.
- **Over LoRa (`MTU = 172 B`):**
  - If `inner_frame.len() <= 155 B`: wrap directly -> `1 + N + 16 <= 172 B` (**1 LoRa frame**).
  - If `inner_frame` is a `SignedOpsTxV1` of `156..=240 B`: split into two `0x22 OpsTxHalfV1` frames first (`<= 10 + 120 = 130 B` each), and wrap **each half** in `0x26`:
    `1 + 130 + 16 = 147 B <= 172 B`!
  - **HUGE security bonus:** Because each `0x22` half is individually MAC-verified *before* entering `OpsHalfReassembler`, an unauthenticated quantum or classical attacker can no longer inject forged `half_1` orphans or waste a single byte of reassembler memory!

### 4.2 Exact Wire Size Budget Proof (`<= 172 B` Everywhere)

| Inner Frame | Bare Size | Wrapped `0x26` Size | LoRa Frames (`<= 172 B`) | Notes |
| --- | ---: | ---: | ---: | --- |
| `0x20 SyncDigestV1` | `32 B` | **`49 B`** | `1` frame | Also closes unauth UDP digest spoofing! |
| `0x25 PqBurnRevocationV1` | `70 B` | **`87 B`** | `1` frame | Quantum-proof revocation in 1 LoRa hop |
| Typical `GuestCheckIn` (`<= 35 B` name+note) | `<= 155 B` | **`<= 172 B`** | `1` frame | Zero extra hops for 95%+ of Roll Call |
| Max `GuestCheckIn` (`20 B` name + `32 B` note) | `172 B` | `2 × 113 B` | `2` halves (`<= 172 B`) | Auto-split via `0x22`, each half MAC'd |
| Max `OpenPostV2` (`239 B`: geo+place+contact+body) | `239 B` | `2 × 147 B` | `2` halves (`<= 172 B`) | Well under `172 B` (`25 B` headroom!) |
| `0x24 HubLinkGrantV1` (optional MAC when pre-shared) | `153 B` | **`170 B`** | `1` frame | Still single-frame if PSK already shared |

Compile-time assertions in `crates/lantern-ops/src/wire.rs`:
```rust
pub const OPS_TAG_PQ_BURN_V1: u8 = 0x25;
pub const OPS_TAG_PQ_AUTH_V1: u8 = 0x26;
pub const PQ_BURN_V1_LEN: usize = 1 + 1 + 4 + 32 + 32; // 70B
pub const PQ_AUTH_OVERHEAD_LEN: usize = 1 + 16;        // 17B

const _: () = assert!(PQ_BURN_V1_LEN + PQ_AUTH_OVERHEAD_LEN <= 172);
const _: () = assert!(SYNC_DIGEST_V1_LEN + PQ_AUTH_OVERHEAD_LEN <= 172);
const _: () = assert!(
    RAW_HALF_HEADER_LEN + SIGNED_TX_MAX_LEN.div_ceil(2) + PQ_AUTH_OVERHEAD_LEN <= 172
);
```

### 4.3 Key Schedule & Constant-Time Verification

No randomness or nonces are required for a stateless MAC over already-unique/salted frames (`SyncDigestV1` has `salt_nonce`, `SignedOpsTxV1` has `(signer, inc, seq)`, `OpsTxHalfV1` binds `op_tag6`, `PqBurnRevocationV1` binds `(flock_tag, target_pk, preimage)`).

```rust
pub const DOMAIN_V1_PQ_CHANNEL_MAC_KEY: &str = "lantern-v1-pq-channel-mac-key";
pub const DOMAIN_V1_PQ_CHANNEL_MAC_MSG: &[u8] = b"lantern-v1-pq-channel-mac-v1";

/// Derive the 256-bit symmetric channel MAC key from `(channel_id, ferry_secret)`.
/// Pure symmetric BLAKE3 KDF — 128-bit post-quantum security against Grover's algorithm.
pub fn derive_pq_channel_mac_key(channel_id: &[u8; 16], ferry_secret: &[u8; 32]) -> [u8; 32] {
    lantern_crypto::derive_key(DOMAIN_V1_PQ_CHANNEL_MAC_KEY, &[channel_id, ferry_secret])
}

/// Compute truncated 128-bit BLAKE3 keyed MAC over `inner_frame`.
pub fn compute_pq_channel_tag16(mac_key: &[u8; 32], inner_frame: &[u8]) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new_keyed(mac_key);
    hasher.update(DOMAIN_V1_PQ_CHANNEL_MAC_MSG);
    hasher.update(&(inner_frame.len() as u16).to_le_bytes());
    hasher.update(inner_frame);
    let full = hasher.finalize();
    full.as_bytes()[..16].try_into().unwrap()
}
```

Verification:
1. Check `wire.len() >= 1 + 1 + 16` and `wire[0] == OPS_TAG_PQ_AUTH_V1`.
2. Split `inner = &wire[1..wire.len() - 16]` and `rx_tag = &wire[wire.len() - 16..]`.
3. Compute `expected = compute_pq_channel_tag16(mac_key, inner)` and verify `bool::from(expected.ct_eq(rx_tag))`.
4. Reject immediately on mismatch (zero inner decoding, zero `OpsHalfReassembler` allocation, zero `UdpPeerTable` mutation).
5. On success, pass `inner` to `OpsWireFrame::decode(inner)` (refusing nested `0x26` inside `0x26`!).

### 4.4 Authentication Modes & Anti-Downgrade Policy

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChannelAuthMode {
    /// Reject any unauthenticated `0x20`/`0x21`/`0x22`/`0x25` frame (only `0x23`/`0x24`
    /// stranger-hub discovery remains un-MAC'd). Default for `--init-fleet` kits!
    StrictPqMac,
    /// Transmit `0x26` when `ferry_secret` is present, accept both `0x26` and legacy bare
    /// frames during rolling upgrades of existing single-hub vaults.
    HybridOptional,
}
```

- **`--init-fleet` town kits** default to `ChannelAuthMode::StrictPqMac`—every shelter starts with the same 256-bit `ferry_secret` and zero X25519 handshakes over the air, achieving **end-to-end symmetric PQ authentication from boot**.
- **Unpaired single Hubs** (`--init`) start in `HybridOptional` (or upgrade automatically to `StrictPqMac` after 1-tap `Adopt & Merge` linking, or via `--strict-pq-mac`), keeping live `0x23 HubBeaconV1` discovery working across stranger halls.
- **No silent downgrade:** Once a channel is set to `StrictPqMac` in `LNVT1`, incoming bare `0x20`/`0x21`/`0x22`/`0x25` frames are dropped unconditionally—an attacker cannot strip the `0x26` wrapper to bypass the PQ-PSK MAC.

### 4.5 Bonus Security Win on UDP & LoRa Sync

Today (`Stage 1 H-5`), unauthenticated UDP `0x20 SyncDigestV1` frames from an unknown source IP are dropped to prevent reflection/peer-table poisoning, meaning a spoke hub with a changed DHCP IP must wait until it sends a signed `0x21` op before the hub replies to its digest.

With `0x26`-wrapped `SyncDigestV1` (`49 B`):
- Any Hub that possesses `ferry_secret` authenticates its `SyncDigestV1` immediately in `49 B`!
- A DHCP IP change or newly powered-on spoke Hub gets an immediate, authenticated anti-entropy reply without exposing UDP reflection to unauthenticated Internet/LAN scanners.

---

## 5. Formal Verification Plan (Quint Spine 5 Extension)

To preserve Lantern's formal assurance guarantees (`AGENTS.md`), `docs/spec/ops_spine.qnt` and `docs/spec/mutate_ops.sh` should be extended alongside implementation:

### 5.1 Quint Model Additions (`docs/spec/ops_spine.qnt`)
- Add `pq_burn_commits: PeerId -> str` and `strict_pq_mac: bool` to `OpsConfig`, and `pq_burn_proofs: PeerId -> str` to `CommittedOpsStore`.
- Model a **Quantum Ed25519 Forger** event (`forged_ed25519_without_pq_mac`) that produces `author_sig_valid = true` (simulating a broken Ed25519 key) but `pq_mac_valid = false`.
- Add `node_receive_pq_burn(n, target, preimage)` action that latches `blocked_latch.union(Set(target))`, records `pq_burn_proofs`, and emits `Set(PersistOpsDelta)` without checking any Ed25519 signature.
- Add invariants:
  - `inv_pq_burn_effective`: any valid `ReceivePqBurn` permanently contains `target` identically to `BlockPeer(target)` (`P6`, `C2`, `C6`, `C9`) and converges across islands via `pq_burn_proofs` (`P1`).
  - `inv_strict_pq_mac_blocks_quantum_forger`: when `strict_pq_mac == true`, a frame with `pq_mac_valid == false` NEVER mutates `committed` state or emits `PersistOpsDelta`, even when `author_sig_valid == true`.

### 5.2 Planned Mutation Checks (`docs/spec/mutate_ops.sh`)
- **`OM22_pq_burn_wrong_preimage_blocks`:** Accepting an invalid burn preimage (DoS revocation bug) — must be killed by `inv_pq_burn_effective`.
- **`OM23_pq_burn_skips_wal_persist`:** Emitting RF relay of `0x25` before `PersistOpsDelta` (`P4` violation) — must be killed by `inv_wal_gate`.
- **`OM24_strict_pq_mac_downgrades_to_bare`:** Allowing bare `0x21` frames under `StrictPqMac` when `author_sig_valid == true` — must be killed by `inv_strict_pq_mac_blocks_quantum_forger`.
- **`OM25_pq_burn_not_replicated_to_island`:** Failing to carry `pq_burn_proofs` across island sync — must be killed by `inv_convergence`.

---

## 6. Crate Touchpoints & Implementation Sequence

| Step | Crate / File | Change |
| --- | --- | --- |
| 1 | `crates/lantern-crypto/src/lib.rs` | Add `derive_pq_burn_commit`, `verify_pq_burn_preimage`, `derive_pq_channel_mac_key`, `compute_pq_channel_tag16`, `verify_pq_channel_tag16` (~45 LoC, zero new deps). |
| 2 | `crates/lantern-ops/src/{wire.rs, types.rs, engine.rs}` | Add `0x25 PqBurnRevocationV1`, `0x26 PqChannelAuthV1`, `ChannelAuthMode`, `OpsEvent::ReceivePqBurn`, `pq_burn_commits`, `pq_burn_proofs`, compile-time `<= 172 B` assertions, and `.lantern-sync` serialization of `pq_burn_proofs`. |
| 3 | `docs/spec/{ops_spine.qnt, mutate_ops.sh}` | Add PQ burn + strict MAC model rules, invariants, and mutants `OM22`–`OM25`; verify `25/25` killed. |
| 4 | `crates/lantern/src/{lantern_vault.rs, ops_hub.rs, main.rs}` | Emit `BURN-CODES.txt` (`0600`) in `--init-fleet`, add `--strict-pq-mac` & `--pq-burn <pk>:<preimage>` CLI + `/desk` emergency burn form, wrap/unwrap `0x26` in `RadioBridgeSession` + `run_udp_sync_loop`. |
| 5 | `crates/lantern/tests/` | Add DST verifying live PQ-MAC rejection of forged-Ed25519 frames, single-frame `0x25` PQ burn containment across MeshCore + Meshtastic + UDP + `.lantern-sync`, and zero downgrade under `StrictPqMac`. |
