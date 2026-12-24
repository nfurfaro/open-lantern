# Open Lantern — Agent Working Rules

Read [README.md](README.md), [SECURITY.md](SECURITY.md), and [docs/spec/ops_ledger.md](docs/spec/ops_ledger.md) before making architectural or protocol changes.

## Core Architecture Invariants

- **Pure Deterministic Core (`lantern-crypto`, `lantern-ops`):**
  - **Zero** `HashMap` / `HashSet` (always use `BTreeMap` / `BTreeSet` for deterministic iteration and hashing).
  - **Zero** wall-clock calls (`SystemTime`, `Instant`). Ordering uses logical `(incarnation, tx_seq)` and Lamport counters; `epoch_day` is advisory only (`C4`, `C7`, `C8`).
  - **Zero** ambient RNG (`OsRng`, `thread_rng`). Inject explicit `R: RngCore + CryptoRng` from the shell boundary.
  - All state transitions in `lantern-ops` follow `step(state, event) -> (state', effects)` with explicit WAL durability gating (`PersistOpsDelta` before RF/UDP emission, `P4`).
- **Lean Dependency Boundary:**
  - `lantern-meshcore` and `lantern-meshtastic` MUST have zero workspace crate dependencies and zero BLE/GUI dependencies (today: only `libc` and `thiserror`).
  - `lantern-ops` depends only on `lantern-crypto` within the workspace.
  - The Lantern Hub web portal MUST remain **zero JavaScript** and lightweight (`<16 KB` first-load budget per page, enforced as `FIRST_LOAD_BUDGET_BYTES` in `ops_hub.rs`) so any phone browser renders it immediately offline.
- **Security & Persistence Discipline:**
  - Never commit `/target/`, `*.enc`, `*.pass`, `*.key`, `*.desk`, `*.guests`, `*.posts`, `*.tmp`, `.DS_Store`, `KIT-CARD.txt` (plaintext Desk PIN), or `BURN-CODES.txt` (PQ burn tokens).
  - Vault (`LNVT1`), secret sidecar, and printed-secret (`KIT-CARD.txt`, `BURN-CODES.txt`) writes MUST use atomic `0600` temp-file + `sync_all` + rename (`write_atomic_0600`).
  - USB serial opens in `lantern-meshcore` and `lantern-meshtastic` MUST preserve `O_NOFOLLOW` symlink rejection and TTY verification.
  - Use neutral fictional placeholders (such as `pine-ridge` / `Pine Ridge`) in tests, docs, and examples.

## Git & PR Workflow

- `main` is protected: work on a branch and open a PR. The `Test & Clippy (Linux x86_64)` and `Commit email scan` CI checks must pass; force-pushes to `main` are rejected.
- Every commit must use a GitHub noreply address (`<id>+<user>@users.noreply.github.com`) as author **and** committer, and its message must contain no other email, including `Co-authored-by:` trailers. The only other allowed addresses are `noreply@github.com` and `noreply@anthropic.com`. `scripts/check-commit-emails.sh <base>..HEAD` checks a range locally; the `Commit email scan` CI job enforces it.

## Verification Commands

Use `--offline` when running inside sandboxed/offline environments where `~/.cargo/registry/src` is pre-populated:

```sh
cargo fmt --all --check
cargo test --offline --workspace
cargo clippy --offline --workspace --all-targets -- -D warnings
cargo build --offline -p lantern
```

### Formal Specification (Quint Spine 5 & Spine 6)

Verify `docs/spec/ops_spine.qnt` (Spine 5) and `docs/spec/transport_spine.qnt` (Spine 6) with `quint`:

```sh
quint typecheck docs/spec/ops_spine.qnt
quint run --backend=typescript docs/spec/ops_spine.qnt --invariant=inv --max-samples=2000 --max-steps=45 --seed=0x42
bash scripts/harvest-quint-traces.sh --check   # committed wit_* ITF corpus is reproducible
bash docs/spec/mutate_ops.sh
bash scripts/negative-controls.sh

quint typecheck docs/spec/transport_spine.qnt
quint run --backend=typescript docs/spec/transport_spine.qnt --invariant=inv --max-samples=2000 --max-steps=40 --seed=0x42
bash scripts/harvest-transport-traces.sh --check
bash docs/spec/mutate_transport.sh
```

Any change to `ops_spine.qnt` that alters `step` or the state shape changes the seeded traces: rerun `bash scripts/harvest-quint-traces.sh` (raise a witness's seed/budget in `docs/spec/traces/witnesses.tsv` if it reports `[UNREACHED]`) and commit the regenerated `docs/spec/traces/*.itf.json`. For extra Rust conformance, replay fresh seeds with `bash scripts/quint-random-itf.sh /tmp/itf 0x100 25 && BF_SPINE5_ITF_DIR=/tmp/itf cargo test -p lantern-ops --test ops_spine_itf`. The scripts run the pinned Quint `0.35.0` through `npx` (set `QUINT_BIN` to use an installed binary).

## Key Docs

- [docs/spec/ops_ledger.md](docs/spec/ops_ledger.md) — Spine 5 (`e6`) properties (`P1`–`P7`), constraints (`C1`–`C23`), freedoms (`F1`–`F5`), host contracts (`H1`–`H5`), and decisions (`D1`–`D6`)
- [docs/spec/ledger.md](docs/spec/ledger.md) — Project-wide decisions `D7`–`D16` (deployment, security, wire evolution, radio transport, PQ hardening, lineage-bound roster)
- [docs/designs/PQ_BURN_AND_CHANNEL_MAC.md](docs/designs/PQ_BURN_AND_CHANNEL_MAC.md) — `D14` design: PQ burn commitment and `StrictPqMac` channel MAC
- [docs/spec/ops_spine.qnt](docs/spec/ops_spine.qnt) — Executable Quint model for `lantern-ops` (12/12 `OpsAtomWire` tags)
- [docs/spec/transport_spine.qnt](docs/spec/transport_spine.qnt) — Executable Quint model for Spine 6 stateful transport (`0x26`, `0x22`, `0x27`, `0x29`)
- [docs/guides/HUB_DESK_SIGN_IN.md](docs/guides/HUB_DESK_SIGN_IN.md) — Shelter staff desk mode and PIN handling
- [SECURITY.md](SECURITY.md) — Security model, threat boundaries, and known plain-HTTP deployment notes
