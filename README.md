# Lantern

**Leave a light on when the grid goes dark.**

Lantern is an offline, zero-JavaScript community check-in board, mutual-aid triage hub, verified file/app shelf, and multi-hall radio sync bridge. Run it on a Raspberry Pi, spare Linux laptop, or Mac at a community hall, school gym, or warming centre so neighbours can check in from any ordinary phone browser—no internet, no accounts, and no app install required.

- **Website:** [openlantern.ca](https://openlantern.ca/)
- **Source:** [github.com/nfurfaro/open-lantern](https://github.com/nfurfaro/open-lantern)
- **License:** Dual-licensed under `MIT OR Apache-2.0`

![Lantern community check-in board, Triage Rose, and Needs & Offers](lantern-site/img/lantern-board.jpg)

## What Lantern Does

- **Zero-JS `<4 KB` Web Portal:** Serves HELP-first Roll Call, Needs & Offers mutual-aid matching, pinned coordinator bulletins, and a colorblind-safe Triage Rose SVG chart that loads instantly on any phone over local Wi-Fi.
- **Verified Offline Shelf (`/blob/<blake3>`):** Distributes local emergency maps, guides, Android `.apk` installers, and radio `.uf2` firmware over Wi-Fi—each checked live against its 32-byte BLAKE3 hash.
- **Stock MeshCore LoRa Bridge & Sync:** Connects over USB serial to a stock MeshCore Companion radio and auto-provisions the `#lantern` hashtag channel so field radios can text `HELP`, `SAFE`, `NEED`, or `OFFER` without cluttering `Public`, while separate Lantern Hubs reconcile boards through stock repeaters using 32-byte XOR sync digests and stateless 2-half `<=172B` frames.
- **Wi-Fi / HaLow UDP Sync:** Reconciles multiple Lantern Hubs over local Wi-Fi, Ethernet, or Wi-Fi HaLow links with eager push, RFC 6206 Trickle suppression, and order-independent CRDT convergence.
- **Encrypted Local Vault (`LNVT1`):** Persists hub keys and ops WAL in an atomic `0600` encrypted vault (Argon2id + BLAKE3-SIV-ChaCha20) with `0600` passphrase and desk-PIN sidecars.

### Triage Rose & Mutual-Aid Matching

| Triage Rose (`/rose`) | Possible Matches (`/matches`) |
| --- | --- |
| ![Triage Rose sector balance](lantern-site/img/lantern-rose.jpg) | ![Instant Need and Offer matches](lantern-site/img/lantern-matches.jpg) |

## Quickstart

Build the `lantern` binary (Rust 2024 edition):

```sh
cargo build --release -p lantern
```

Start your first Hub for a hall named `pine-ridge` (`--init` creates `lantern.enc`, a `0600` `lantern.pass` passphrase file, and a `0600` `lantern.desk` staff PIN file on first run):

```sh
target/release/lantern --init --channel pine-ridge --listen 0.0.0.0:8080 --blob-dir ./pack
```

Open `http://127.0.0.1:8080/` in a browser for the community board, and `http://127.0.0.1:8080/desk` for shelter staff sign-in (see [docs/guides/HUB_DESK_SIGN_IN.md](docs/guides/HUB_DESK_SIGN_IN.md)).

## Multi-Lantern Pairing & Sync

Lantern uses a bounded commutative CRDT (no leaders, no voting quorums, no wall-clock dependency). Two or more Hubs in separate halls pair with signed `lantern1:` invite tokens and synchronize over MeshCore LoRa, UDP (Wi-Fi / HaLow), or both.

### 1. Pair Two Hubs

On **Hub A** (already initialized):

```sh
lantern --vault hub-a.enc --channel pine-ridge --export-peer-invite
```

This prints Hub A's 64-hex Ed25519 public key and a signed `lantern1:...` invite token.

On **Hub B**, join Hub A's channel (prints Hub B's 64-hex public key):

```sh
lantern --vault hub-b.enc --init --join "lantern1:<token-from-hub-a>"
```

Back on **Hub A**, authorize Hub B's public key into the roster:

```sh
lantern --vault hub-a.enc --channel pine-ridge --allow-peer <hub-b-pubkey-hex>
```

### 2. Run Over Stock MeshCore LoRa

Plug in a stock MeshCore Companion radio via USB serial (`/dev/ttyACM0` on Linux, `/dev/cu.usbmodem*` on macOS):

```sh
lantern --vault hub-a.enc --channel pine-ridge --listen 0.0.0.0:8080 --meshcore-port /dev/ttyACM0 --meshcore-mode bridge --channel-idx 0
```

Use `--meshcore-mode sync-only` on a second Hub within the same RF footprint to avoid duplicate `ch0` text ingestion while keeping full raw repeater sync active.

### 3. Run Over Camp Wi-Fi / HaLow UDP

```sh
lantern --vault hub-a.enc --channel pine-ridge --listen 0.0.0.0:8080 --udp 0.0.0.0:4242 --udp-peer 192.168.4.2:4242 --sync-interval-secs 60
```

You can combine `--meshcore-port` and `--udp` / `--udp-peer` on the same Hub for simultaneous LoRa + Wi-Fi/HaLow sync.

## Workspace Crate Map

| Crate | Role | Purity / Boundary |
|---|---|---|
| [`crates/lantern-crypto`](crates/lantern-crypto) | Ed25519/X25519 keypairs, BLAKE3 KDF & SIV-ChaCha20 AEAD, domain-separated signatures | Pure deterministic core |
| [`crates/lantern-ops`](crates/lantern-ops) | Spine 5 CRDT engine (`step(state, event) -> (state', effects)`), 32B salted sync digests, self-signed wire codecs, WAL snapshot MAC | Pure deterministic core (zero `HashMap`, zero wall clock, zero ambient RNG) |
| [`crates/lantern-meshcore`](crates/lantern-meshcore) | Stock MeshCore Companion serial framing/codec (`0x02`/`0x03`/`0x07`/`0x08`/`0x19`/`0x84`) and `O_NOFOLLOW` USB serial driver | Zero workspace dependencies |
| [`crates/lantern`](crates/lantern) | Standalone `lantern` binary, zero-JS HTTP Hub, `LNVT1` encrypted vault, desk access control, verified pack loader, MeshCore & UDP sync shell | Imperative shell |

## Formal Specification & Verification (Spine 5)

Lantern's core state machine (`lantern-ops`) is specified and checked against an executable [Quint](https://github.com/informalsystems/quint) formal model (`docs/spec/ops_spine.qnt`) and deterministic simulation tests:

- **Spec ledger & invariants (`P1`–`P7`, `C1`–`C11`):** [docs/spec/ops_ledger.md](docs/spec/ops_ledger.md)
- **Executable Quint model:** [docs/spec/ops_spine.qnt](docs/spec/ops_spine.qnt)
- **21-mutant spec verification suite:** [docs/spec/mutate_ops.sh](docs/spec/mutate_ops.sh)
- **ITF conformance traces:** `docs/spec/traces/sample_spine5_ops.itf.json`, `docs/spec/traces/sample_spine5_ops_bulletin.itf.json`

Run tests and checks locally:

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
quint typecheck docs/spec/ops_spine.qnt
```

## Guides & Reports

- [Hub Desk Sign-In Guide](docs/guides/HUB_DESK_SIGN_IN.md) — Volunteer desk PIN workflow, lockouts, and HTTP deployment notes
- [Hardware & Power Guide](docs/reports/LANTERN_HARDWARE_REPORT.html) — Raspberry Pi / laptop builds, cold-weather power budgets, and LoRa/HaLow options
- [Visual Sync Reference](docs/reports/LANTERN_SYNC_VISUAL_GUIDE.html) — Interactive walkthrough of Lantern's CRDT convergence vs. consensus over LoRa and UDP
- [Security Policy](SECURITY.md) — Cryptographic design, known plain-HTTP limitation, and vulnerability reporting

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT) at your option.
