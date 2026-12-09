# Lantern

**Leave a light on when the grid goes dark.**

Lantern is an offline, zero-JavaScript community check-in board, mutual-aid triage hub, verified file/app shelf, and multi-hall radio sync bridge. Run it on a Raspberry Pi, spare Linux laptop, or Mac at a community hall, school gym, or warming centre so neighbours can check in from any ordinary phone browser—no internet, no accounts, and no app install required.

- **Source:** [github.com/nfurfaro/open-lantern](https://github.com/nfurfaro/open-lantern)
- **License:** Dual-licensed under `MIT OR Apache-2.0`

![Lantern community check-in board, Triage Rose, and Needs & Offers](lantern-site/img/lantern-board.jpg)

## What Lantern Does

- **Zero-JS `<4 KB` Web Portal:** Serves HELP-first Roll Call (up to `1,024` guests per hall, `N × 1,024` across synced halls), Needs & Offers mutual-aid matching with poster contact info, pinned Official Notices, and a colorblind-safe Needs vs. Offers SVG chart that loads instantly on any phone over local Wi-Fi.
- **Verified Offline Shelf (`/blob/<blake3>`):** Distributes local emergency maps, guides, Android `.apk` installers, and radio `.uf2` firmware over Wi-Fi—each checked live against its 32-byte BLAKE3 hash.
- **Stock MeshCore & Meshtastic LoRa Bridge & Sync:** Connects over USB serial to stock MeshCore Companion radios (`#lantern`), stock Meshtastic radios (secondary `ch1 = "lantern"` via `TEXT_MESSAGE_APP` + `PRIVATE_APP 256`), or **both simultaneously** on one Hub to bridge Roll Call, Mutual-Aid posts, and Official Notices between MeshCore and Meshtastic halls and handhelds.
- **Zero-Code Multi-Hall Linking & Wi-Fi / HaLow UDP Sync:** Pre-pair a whole town's shelters before a storm (`--init-fleet`), or tap `[ Link & Sync ]` in `/desk` on live `HubBeaconV1` discovery frames—with automatic `Adopt & Merge`, eager push, RFC 6206 Trickle suppression, and order-independent CRDT convergence.
- **Encrypted Local Vault (`LNVT1`):** Persists hub keys, encrypted ownership tables, and ops WAL in an atomic `0600` encrypted vault (raw 32-byte keyfile or Argon2id + BLAKE3-SIV-ChaCha20) with `0600` sidecars.

### Triage Rose & Mutual-Aid Matching

| Triage Rose (`/rose`) | Possible Matches (`/matches`) |
| --- | --- |
| ![Triage Rose sector balance](lantern-site/img/lantern-rose.jpg) | ![Instant Need and Offer matches](lantern-site/img/lantern-matches.jpg) |

## Quickstart

### Option A — Turnkey Raspberry Pi / Linux Shelter Appliance (Port 80 Captive Portal)

Download the prebuilt static archive (`lantern-*-aarch64-unknown-linux-musl.tar.gz` for Raspberry Pi, or `x86_64-unknown-linux-musl` for laptops) from GitHub Releases, extract it, and run the turnkey installer:

```sh
tar -xzf lantern-*-aarch64-unknown-linux-musl.tar.gz
cd lantern-*/appliance
sudo ./install-appliance.sh --hall-name "Pine Ridge" --meshcore-port /dev/ttyLANTERN_RADIO
```

This configures `hostapd` (`SSID: Lantern`, `ap_isolate=1`), `dnsmasq` (DHCP + wildcard captive DNS so phones auto-pop the board immediately), stable USB radio `udev` rules, an unprivileged `lantern` `systemd` service (`CAP_NET_BIND_SERVICE` on port `80`), and prints a ready-to-laminate `/var/lib/lantern/KIT-CARD.txt` containing the staff Desk PIN.

### Option B — Local Dev / Non-Root Run (Port 8080, Build from Source)

Build the `lantern` binary (Rust 2024 edition):

```sh
cargo build --release -p lantern
```

Start a local Hub on non-root port `:8080` (`--init` creates `lantern.enc`, a `0600` `lantern.enc.key` raw keyfile, and a `0600` `lantern.enc.desk` staff PIN file on first run):

```sh
target/release/lantern --init --channel pine-ridge --hall-name "Pine Ridge" --listen 0.0.0.0:8080 --blob-dir ./pack
```

Open `http://127.0.0.1:8080/` in a browser for the community board, and `http://127.0.0.1:8080/desk` for shelter staff sign-in (see [docs/guides/HUB_DESK_SIGN_IN.md](docs/guides/HUB_DESK_SIGN_IN.md)).

## Multi-Lantern Pairing & Sync

Lantern uses a bounded commutative CRDT (no leaders, no voting quorums, no wall-clock dependency).

### 1. Pre-Storm Fleet Kits (Zero Codes During an Emergency)

Generate pre-paired, ready-to-copy shelter kits for every hall in your town before a storm:

```sh
lantern --init-fleet ./town-kits --halls "Pine Ridge Arena,Oak School,Firehall 2"
```

Each folder (`01-pine-ridge-arena/`, `02-oak-school/`, `03-firehall-2/`) contains a pre-paired `lantern.enc`, `lantern.enc.key`, `lantern.enc.desk`, and printable `KIT-CARD.txt`. Turn any two halls on and they sync automatically with zero manual pairing.

### 2. Live 1-Tap Linking or Signed Invite Tokens

Unpaired Hubs that hear each other over MeshCore, Meshtastic, or UDP appear automatically under **Nearby Hubs** in `/desk` with a 2-word radio check code. Both desks tap **Link & Sync** to merge boards automatically. You can also pair offline with signed `lantern1:` tokens (`--export-peer-invite` / `--join` / `--allow-peer`).

### 3. Run Over Stock MeshCore, Stock Meshtastic, or Both (Dual-Radio Bridge)

Plug in a stock MeshCore radio, a stock Meshtastic radio, or **both at once** to bridge communities across both LoRa ecosystems:

```sh
lantern --vault lantern.enc --channel pine-ridge --listen 0.0.0.0:8080 \
  --meshcore-port /dev/ttyACM0 --meshcore-mode bridge \
  --meshtastic-port /dev/ttyUSB0 --meshtastic-mode bridge
```

- MeshCore auto-provisions `#lantern` on `ch1` (`--channel-idx 1`).
- Meshtastic auto-provisions secondary channel `ch1 = "lantern"` (`PSK = SHA256("#lantern")[0..16]`) so primary `ch0` (`LongFast`) is never spammed with raw sync frames.
- Use `--meshcore-mode sync-only` or `--meshtastic-mode sync-only` on a second Hub within the same RF footprint to avoid duplicate text ingestion while keeping full raw sync active.

### 4. Run Over Camp Wi-Fi / HaLow UDP

```sh
lantern --vault lantern.enc --channel pine-ridge --listen 0.0.0.0:8080 --udp 0.0.0.0:4242 --udp-peer 192.168.4.2:4242 --sync-interval-secs 60
```

You can combine `--meshcore-port`, `--meshtastic-port`, and `--udp` / `--udp-peer` on the same Hub for simultaneous LoRa + Wi-Fi/HaLow sync.

## Workspace Crate Map

| Crate | Role | Purity / Boundary |
|---|---|---|
| [`crates/lantern-crypto`](crates/lantern-crypto) | Ed25519/X25519 keypairs, BLAKE3 KDF & SIV-ChaCha20 AEAD, domain-separated signatures | Pure deterministic core |
| [`crates/lantern-ops`](crates/lantern-ops) | Spine 5 CRDT engine (`step(state, event) -> (state', effects)`), 32B salted sync digests, self-signed wire codecs, `HubBeaconV1`/`HubLinkGrantV1`, WAL snapshot MAC | Pure deterministic core (zero `HashMap`, zero wall clock, zero ambient RNG) |
| [`crates/lantern-meshcore`](crates/lantern-meshcore) | Stock MeshCore Companion serial framing/codec (`0x02`/`0x03`/`0x07`/`0x08`/`0x19`/`0x84`) and `O_NOFOLLOW` USB serial driver | Zero workspace dependencies |
| [`crates/lantern-meshtastic`](crates/lantern-meshtastic) | Stock Meshtastic USB serial (`0x94 0xC3`) minimal proto3 codec (`TEXT_MESSAGE_APP`, `NODEINFO_APP`, `ADMIN_APP`, `PRIVATE_APP 256`) and `O_NOFOLLOW` USB serial driver | Zero workspace dependencies |
| [`crates/lantern`](crates/lantern) | Standalone `lantern` binary, zero-JS HTTP Hub, `LNVT1` encrypted vault, desk access control, verified pack loader, multi-radio `RadioTransport` & UDP sync shell | Imperative shell |
| [`deploy/appliance`](deploy/appliance) | Turnkey Raspberry Pi / Linux captive-portal appliance (`lantern.service`, `hostapd` with `ap_isolate=1`, `dnsmasq` wildcard captive DNS, USB radio `udev` rules, `install-appliance.sh`) | Linux/Pi deployment |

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
