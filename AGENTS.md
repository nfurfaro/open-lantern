# Open Lantern — Agent Working Rules

Read [README.md](README.md), [SECURITY.md](SECURITY.md), and [docs/spec/ops_ledger.md](docs/spec/ops_ledger.md) before making architectural or protocol changes.

## Core Architecture Invariants

- **Pure Deterministic Core (`lantern-crypto`, `lantern-ops`):**
  - **Zero** `HashMap` / `HashSet` (always use `BTreeMap` / `BTreeSet` for deterministic iteration and hashing).
  - **Zero** wall-clock calls (`SystemTime`, `Instant`). Ordering uses logical `(incarnation, tx_seq)` and Lamport counters; `epoch_day` is advisory only (`C4`, `C7`, `C8`).
  - **Zero** ambient RNG (`OsRng`, `thread_rng`). Inject explicit `R: RngCore + CryptoRng` from the shell boundary.
  - All state transitions in `lantern-ops` follow `step(state, event) -> (state', effects)` with explicit WAL durability gating (`PersistOpsDelta` before RF/UDP emission, `P4`).
- **Lean Dependency Boundary:**
  - `lantern-meshcore` MUST have zero workspace crate dependencies and zero BLE/GUI dependencies.
  - `lantern-ops` depends only on `lantern-crypto` within the workspace.
  - The Lantern Hub web portal MUST remain **zero JavaScript** and lightweight (`<16 KB` first-load budget per page, enforced as `FIRST_LOAD_BUDGET_BYTES` in `ops_hub.rs`) so any phone browser renders it immediately offline.
- **Security & Persistence Discipline:**
  - Never commit `/target/`, `*.enc`, `*.pass`, `*.desk`, `*.guests`, `*.posts`, or `*.tmp` files.
  - Vault (`LNVT1`) and secret sidecar writes MUST use atomic `0600` temp-file + `sync_all` + rename.
  - USB serial opens in `lantern-meshcore` MUST preserve `O_NOFOLLOW` symlink rejection and TTY verification.
  - Use neutral fictional placeholders (such as `pine-ridge` / `Pine Ridge`) in tests, docs, and examples.

## Verification Commands

Use `--offline` when running inside sandboxed/offline environments where `~/.cargo/registry/src` is pre-populated:

```sh
cargo test --offline --workspace
cargo clippy --offline --workspace --all-targets -- -D warnings
cargo build --offline -p lantern
```

### Formal Specification (Quint Spine 5)

Verify `docs/spec/ops_spine.qnt` with `quint`:

```sh
quint typecheck docs/spec/ops_spine.qnt
quint run --backend=typescript docs/spec/ops_spine.qnt --invariant=inv --max-samples=1000 --max-steps=45 --seed=0x42
bash docs/spec/mutate_ops.sh
```

## Key Docs

- [docs/spec/ops_ledger.md](docs/spec/ops_ledger.md) — Spine 5 properties (`P1`–`P7`), constraints (`C1`–`C11`), and decisions (`D1`–`D6`)
- [docs/spec/ops_spine.qnt](docs/spec/ops_spine.qnt) — Executable Quint model for `lantern-ops`
- [docs/guides/HUB_DESK_SIGN_IN.md](docs/guides/HUB_DESK_SIGN_IN.md) — Shelter staff desk mode and PIN handling
- [SECURITY.md](SECURITY.md) — Security model, threat boundaries, and known plain-HTTP deployment notes
