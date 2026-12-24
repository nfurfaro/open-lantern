# Lantern

**Leave a light on when the grid goes dark.**

Lantern is an offline, zero-JavaScript community check-in board, mutual-aid triage hub, verified file/app shelf, and multi-hall radio sync bridge. Run it on a Raspberry Pi, spare Linux laptop, or Mac at a community hall, school gym, or warming centre so neighbours can check in from any ordinary phone browser—no internet, no accounts, and no app install required.

- **Website:** [openlantern.ca](https://openlantern.ca/)
- **Source:** [github.com/nfurfaro/open-lantern](https://github.com/nfurfaro/open-lantern)
- **Hardware:** a spare laptop you already own, or a dedicated Raspberry Pi + prebuilt LoRa radio kit (~$250–$300 CAD all-in). See the [Hardware & Power Guide](docs/reports/LANTERN_HARDWARE_REPORT.html).
- **License:** Dual-licensed under `MIT OR Apache-2.0`

![Lantern phone-first community check-in board](lantern-site/img/lantern-board.jpg)

## What Lantern Does

- **Phone-First Zero-JS Web Portal (`<16 KB` first load):** Serves HELP-first Roll Call (`1,024` guests per hall by default, configurable up to `4,096` with `--max-guests`; `N ×` that across synced halls), Needs & Offers mutual-aid matching with poster contact info, pinned Official Notices, Cabin/Lantern/Maple light & dark themes, and a colorblind-safe Needs vs. Offers Triage Rose SVG chart (`/rose`) that loads instantly on any phone over local Wi-Fi.
- **Verified Offline Shelf (`/blob/<blake3>`):** Distributes local emergency maps, guides, Android `.apk` installers, and radio `.uf2` firmware over Wi-Fi—each checked live against its 32-byte BLAKE3 hash.
- **DM the Hub from Any Stock Radio:** Field users privately DM the Hub `HELP`, `SAFE`, `EVAC`, `NEED …`, `OFFER …` (or `FOR Name: …` to check someone else in; `URGENT` / `SOS` flag priority) from an unmodified MeshCore or Meshtastic handheld. On Meshtastic, the Hub auto-names its radio `Lantern <hall>` and sends a periodic discovery beacon on the default channel so stock users can DM it without extra setup. The entry lands on the board and the sender gets a private `OK: logged on <hall>` reply. When a Desk volunteer locks a Need ↔ Offer match, both radio users get a private DM.
- **Stock MeshCore & Meshtastic LoRa Bridge & Sync:** Connects over USB serial to stock MeshCore Companion radios (DMs + `#lantern`), stock Meshtastic radios (DMs + secondary `ch1 = "lantern"` via `TEXT_MESSAGE_APP` + `PRIVATE_APP 256`), or **both simultaneously** on one Hub to bridge Roll Call, Mutual-Aid posts, and Official Notices between MeshCore and Meshtastic halls and handhelds.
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

### Option B — macOS (Homebrew)

Install via the Homebrew tap (Apple Silicon and Intel):

```sh
brew install nfurfaro/lantern/lantern
```

Start a local Hub in the foreground or as a `launchd` background service:

```sh
# Foreground (creates 0600 vault, keyfile, and Desk PIN on first run)
lantern --init --channel pine-ridge --hall-name "Pine Ridge" --listen 127.0.0.1:8080

# Or run in the background (vault stored under $(brew --prefix)/var/lantern/)
brew services start lantern
```

Open `http://127.0.0.1:8080/` for the board and `http://127.0.0.1:8080/desk` for staff sign-in. USB LoRa radios appear on macOS as `/dev/cu.usbmodem*` or `/dev/cu.usbserial*`. To serve nearby phones offline from a Mac, bind `--listen 0.0.0.0:8080` behind a small travel router (macOS does not host an offline captive-portal AP natively).

*(Formula source lives in [`deploy/homebrew/lantern.rb`](deploy/homebrew/lantern.rb); prebuilt macOS tarballs are also published on GitHub Releases.)*

### Option C — Local Dev / Non-Root Run (Port 8080, Build from Source)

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

- Field radios DM the Hub directly (both MeshCore and Meshtastic); the Hub sends a startup advert on MeshCore, and on Meshtastic auto-names its radio `Lantern <hall>` and sends a periodic discovery beacon on the primary channel (`--meshtastic-name-radio`, `--meshtastic-beacon-interval-secs`).
- MeshCore auto-provisions `#lantern` on `ch1` (`--channel-idx 1`).
- Meshtastic auto-provisions secondary channel `ch1 = "lantern"` (`PSK = SHA256("#lantern")[0..16]`) so primary `ch0` (`LongFast`) is never spammed with raw sync frames.
- Radio modes (`--meshcore-mode` / `--meshtastic-mode`): `bridge` (default: DMs + channel text + sync), `dm-only` (private DMs + sync; channel text ignored), or `sync-only` (for a second Hub within the same RF footprint, to avoid duplicate text ingestion while keeping full raw sync active).
- Unauthenticated channel text can add check-ins but can never clear a confirmed `HELP`.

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

Lantern's core state machine (`lantern-ops`) is specified and checked against an executable [Quint](https://github.com/informalsystems/quint) formal model (`docs/spec/ops_spine.qnt`) and deterministic simulation tests (DST: 500 seeds of partitions, WAL write failures, forgery injection, and key revocation in `dst_ops_islands`, plus multi-radio suites under 30% packet drop):

- **Spec ledger & invariants (`P1`–`P7`, `C1`–`C11`):** [docs/spec/ops_ledger.md](docs/spec/ops_ledger.md)
- **Executable Quint model:** [docs/spec/ops_spine.qnt](docs/spec/ops_spine.qnt)
- **61-mutant spec verification suite (61/61 killed):** [docs/spec/mutate_ops.sh](docs/spec/mutate_ops.sh)
- **ITF conformance corpus:** one Quint counterexample trace per `wit_*` witness in [docs/spec/traces/](docs/spec/traces) (manifest `witnesses.tsv`, regenerated/checked by [scripts/harvest-quint-traces.sh](scripts/harvest-quint-traces.sh)), replayed step-by-step against real Ed25519-signed `lantern_ops::step` by `crates/lantern-ops/tests/ops_spine_itf.rs`; CI also replays 25 fresh random-seed traces ([scripts/quint-random-itf.sh](scripts/quint-random-itf.sh))

Run tests and checks locally:

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
quint typecheck docs/spec/ops_spine.qnt
```

## Guides & Reports

- [Hub Desk Sign-In Guide](docs/guides/HUB_DESK_SIGN_IN.md) — Volunteer desk PIN workflow, lockouts, and HTTP deployment notes
- [Hardware & Power Guide](docs/reports/LANTERN_HARDWARE_REPORT.html) — Raspberry Pi / laptop builds, cold-weather power budgets, and LoRa/HaLow options
- [Security Policy](SECURITY.md) — Cryptographic design, known plain-HTTP limitation, and vulnerability reporting

## Contributing & Design Principles

PRs, hardware field reports, and bug fixes are welcome. Lantern is built for grid-down community shelters, so contributions are held to a few deliberate constraints:

- **Deliberate minimalism:** One self-contained static binary, zero external database, and a strict dependency boundary—`lantern-meshcore` and `lantern-meshtastic` stay free of workspace, BLE, and GUI dependencies.
- **Zero JavaScript & `<16 KB` first-load budget:** The Hub web portal stays pure HTML/CSS/SVG under `16 KB` per page so it renders instantly over congested shelter Wi-Fi on 10-year-old phones, low-battery devices, and stripped-down captive-portal webviews—with zero client-side supply-chain or XSS bloat.
- **Pure deterministic core, imperative shell:** `lantern-ops` and `lantern-crypto` use zero `HashMap`/`HashSet` (only `BTreeMap`/`BTreeSet`), zero wall-clock calls, and zero ambient RNG. Keeping the state machine pure lets us formally model-check it in [Quint](docs/spec/ops_spine.qnt) and hammer it with deterministic simulation testing (DST).

Before opening a PR, run the local checks and read [AGENTS.md](AGENTS.md) and [docs/spec/ops_ledger.md](docs/spec/ops_ledger.md) for the full set of invariants:

```sh
cargo fmt --all --check
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT) at your option.
