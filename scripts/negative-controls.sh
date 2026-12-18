#!/usr/bin/env bash
# Open Lantern — Bridge, Shell Boundary & Spec Negative Controls (`scripts/negative-controls.sh`)
#
# Verifies that each of the 5 negative controls (`NC1`..`NC5`) is genuinely load-bearing:
# 1. Copies workspace sources into an ephemeral `$TMPDIR` directory cleaned up via `trap` so the
#    repository working tree is NEVER dirtied.
# 2. For Rust controls (`NC1`..`NC4`), proves the mutated code COMPILES (`cargo test --offline ... --no-run`
#    exits 0) and FAILS at test execution (non-zero exit), ensuring syntax or type errors never
#    masquerade as killed controls.
# 3. For Quint (`NC5`), proves the mutated spec passes `quint typecheck` (exits 0) and fails
#    `quint run --invariant=inv` non-zero with `^[violation]`.

set -euo pipefail

QUINT_VERSION="${QUINT_VERSION:-0.35.0}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/lantern_neg_controls.XXXXXX")"
WORK="$TMP_DIR/work"

cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT INT TERM

resolve_quint_bin() {
  if [[ -n "${QUINT_BIN:-}" ]]; then
    echo "$QUINT_BIN"
    return 0
  fi
  if command -v quint >/dev/null 2>&1; then
    local path_bin
    path_bin="$(command -v quint)"
    local path_ver
    path_ver="$("$path_bin" --version 2>/dev/null | tail -n 1 || true)"
    if [[ "$path_ver" == "$QUINT_VERSION" ]]; then
      echo "$path_bin"
      return 0
    fi
  fi
  local cand
  for cand in "${HOME:-/nonexistent}"/.npm/_npx/*/node_modules/.bin/quint; do
    if [[ -x "$cand" ]]; then
      local ver
      ver="$("$cand" --version 2>/dev/null | tail -n 1 || true)"
      if [[ "$ver" == "$QUINT_VERSION" ]]; then
        echo "$cand"
        return 0
      fi
    fi
  done
  if command -v quint >/dev/null 2>&1; then
    command -v quint
    return 0
  fi
  for cand in "${HOME:-/nonexistent}"/.npm/_npx/*/node_modules/.bin/quint; do
    if [[ -x "$cand" ]]; then
      echo "$cand"
      return 0
    fi
  done
  return 1
}

RESOLVED_QUINT="$(resolve_quint_bin || true)"

run_quint() {
  if [[ -n "$RESOLVED_QUINT" ]]; then
    NO_COLOR=1 "$RESOLVED_QUINT" "$@"
  else
    NO_COLOR=1 npx --yes "@informalsystems/quint@${QUINT_VERSION}" "$@"
  fi
}

actual_quint_version="$(run_quint --version 2>/dev/null | tail -n 1 || true)"
if [[ "$actual_quint_version" != "$QUINT_VERSION" ]]; then
  echo "quint version '$actual_quint_version' != pinned '$QUINT_VERSION' (set QUINT_BIN)" >&2
  exit 2
fi

# Stage an isolated ephemeral copy of the workspace sources (never copying `target/` or `.git/`).
mkdir -p "$WORK/docs"
cp "$ROOT/Cargo.toml" "$ROOT/Cargo.lock" "$WORK/"
cp -R "$ROOT/crates" "$WORK/"
cp -R "$ROOT/docs/spec" "$WORK/docs/"

# Reuse pre-built dependency artifacts without touching tracked files in `$ROOT`.
export CARGO_TARGET_DIR="${NC_CARGO_TARGET_DIR:-${CARGO_TARGET_DIR:-$ROOT/target}}"

apply_unique_patch() {
  local id="$1"
  local target_file="$2"
  local old_str="$3"
  local new_str="$4"

  NC_ID="$id" NC_OLD="$old_str" NC_NEW="$new_str" python3 -I - "$target_file" <<'PY'
import os
import sys

path = sys.argv[1]
nc_id = os.environ["NC_ID"]
old = os.environ["NC_OLD"]
new = os.environ["NC_NEW"]

with open(path, "r", encoding="utf-8") as f:
    src = f.read()

if old not in src:
    sys.exit(f"BROKEN NEGATIVE CONTROL ({nc_id}): target snippet not found in {path}")
count = src.count(old)
if count != 1:
    sys.exit(f"BROKEN NEGATIVE CONTROL ({nc_id}): target snippet matched {count} times in {path} (expected 1)")

with open(path, "w", encoding="utf-8") as f:
    f.write(src.replace(old, new, 1))
PY
}

restore_clean_file() {
  local rel_path="$1"
  cp "$ROOT/$rel_path" "$WORK/$rel_path"
}

killed=0
total=0

run_rust_control() {
  local id="$1"
  local desc="$2"
  local rel_path="$3"
  local old_str="$4"
  local new_str="$5"
  local extra_compile_cmd="$6"
  shift 6
  # Remaining args: `<cargo_target_args...> -- <test_filter_args...>`
  local target_args=()
  while [[ $# -gt 0 && "$1" != "--" ]]; do
    target_args+=("$1")
    shift
  done
  if [[ "${1:-}" == "--" ]]; then
    shift
  fi
  local filter_args=("$@")

  total=$((total + 1))
  local out_file="$TMP_DIR/${id}.out"
  restore_clean_file "$rel_path"

  if ! apply_unique_patch "$id" "$WORK/$rel_path" "$old_str" "$new_str" >"$out_file" 2>&1; then
    cat "$out_file" >&2
    restore_clean_file "$rel_path"
    exit 2
  fi

  if [[ -n "$extra_compile_cmd" ]]; then
    # shellcheck disable=SC2086
    if ! cargo test --offline --manifest-path "$WORK/Cargo.toml" $extra_compile_cmd --no-run >"$out_file" 2>&1; then
      echo "BROKEN NEGATIVE CONTROL (compile failed on '$extra_compile_cmd'): $id — $desc" >&2
      cat "$out_file" >&2
      restore_clean_file "$rel_path"
      exit 2
    fi
  fi

  if ! cargo test --offline --manifest-path "$WORK/Cargo.toml" "${target_args[@]}" --no-run >"$out_file" 2>&1; then
    echo "BROKEN NEGATIVE CONTROL (compile failed!): $id — $desc" >&2
    cat "$out_file" >&2
    restore_clean_file "$rel_path"
    exit 2
  fi

  if cargo test --offline --manifest-path "$WORK/Cargo.toml" "${target_args[@]}" ${filter_args[@]+"${filter_args[@]}"} >"$out_file" 2>&1; then
    echo "[SURVIVED] $id — $desc" >&2
    cat "$out_file" >&2
    restore_clean_file "$rel_path"
    exit 1
  fi

  restore_clean_file "$rel_path"
  echo "[KILLED]   $id — $desc"
  killed=$((killed + 1))
}

# -----------------------------------------------------------------------------
# NC1: Emit `BroadcastOpsFrame` before `persist_fn` in `OpsRuntime::drive_event_with_persist`
# -----------------------------------------------------------------------------
NC1_OLD='        if need_persist {
            let persist_err = if self.inject_disk_fail_next {
                self.inject_disk_fail_next = false;
                Some(OpsRuntimeError::Persistence(
                    "WAL persistence failed (disk full or voltage brownout)".into(),
                ))
            } else {
                persist_fn(&self.state).err()
            };
            if let Some(cut) = cut {
                self.record_block_write(cut, persist_err.is_none());
            }'

NC1_NEW='        if need_persist {
            // NC1 mutation: release commit effects BEFORE the durable write (P4 violation).
            if self.state.staged.is_some() {
                let (committed, post_effects) = step(&self.state, OpsEvent::DiskCommitOk);
                self.state = committed;
                for eff in post_effects {
                    match eff {
                        OpsEffect::BroadcastOpsFrame(tx) => tx_to_broadcast.push(tx),
                        OpsEffect::BroadcastPqBurn(burn) => self.outbound_pq_burns.push(burn),
                        OpsEffect::SendRepairBatch { missing_ops, .. } => {
                            tx_to_broadcast.extend(missing_ops);
                        }
                        OpsEffect::EmitOpsAlarm(reason) => self.alarms.push(reason),
                        OpsEffect::PersistOpsDelta => {}
                    }
                }
            }
            let persist_err = if self.inject_disk_fail_next {
                self.inject_disk_fail_next = false;
                Some(OpsRuntimeError::Persistence(
                    "WAL persistence failed (disk full or voltage brownout)".into(),
                ))
            } else {
                persist_fn(&self.state).err()
            };
            if let Some(cut) = cut {
                self.record_block_write(cut, persist_err.is_none());
            }'

run_rust_control \
  "NC1" \
  "Emit BroadcastOpsFrame before persist_fn in OpsRuntime::drive_event_with_persist (P4 WAL gate)" \
  "crates/lantern/src/ops_runtime.rs" \
  "$NC1_OLD" \
  "$NC1_NEW" \
  "" \
  -p lantern --

# -----------------------------------------------------------------------------
# NC2: Skip `0x26` `StrictPqMac` verification in `decode_wire_frame_with_auth`
# -----------------------------------------------------------------------------
NC2_OLD='    if tag == OPS_TAG_PQ_AUTH_V1 {
        let key = mac_key.ok_or(WireError::PqChannelAuthFailed)?;
        let inner = open_pq_auth_frame(key, bytes)?;
        let frame = OpsWireFrame::decode(inner)?;
        return Ok((frame, true));
    }
    let is_discovery = matches!(tag, OPS_TAG_HUB_BEACON_V1 | OPS_TAG_HUB_LINK_GRANT_V1);
    if auth_mode == ChannelAuthMode::StrictPqMac && !is_discovery {
        return Err(WireError::PqChannelAuthRequired);
    }'

NC2_NEW='    if tag == OPS_TAG_PQ_AUTH_V1 {
        let _ = mac_key.ok_or(WireError::PqChannelAuthFailed)?;
        if bytes.len() < 18 {
            return Err(WireError::PqChannelAuthFailed);
        }
        let inner = &bytes[1..bytes.len() - 16];
        let frame = OpsWireFrame::decode(inner)?;
        return Ok((frame, true));
    }
    let is_discovery = matches!(tag, OPS_TAG_HUB_BEACON_V1 | OPS_TAG_HUB_LINK_GRANT_V1);
    let _ = (auth_mode, is_discovery);'

run_rust_control \
  "NC2" \
  "Skip 0x26 StrictPqMac verification in decode_wire_frame_with_auth (D14 PQ-2)" \
  "crates/lantern-ops/src/wire.rs" \
  "$NC2_OLD" \
  "$NC2_NEW" \
  "" \
  -p lantern-ops --test ops_spine_itf --

# -----------------------------------------------------------------------------
# NC3: Drop blocked/sidelined-coordinator exclusion on `ver_dismissed_by`
# -----------------------------------------------------------------------------
NC3_OLD='        let version_dismissed = self
            .ver_dismissed_by
            .iter()
            .any(|(c, v)| *v == version && !sidelined.contains(c));'

NC3_NEW='        let version_dismissed = self
            .ver_dismissed_by
            .iter()
            .any(|(_c, v)| *v == version);'

run_rust_control \
  "NC3" \
  "Drop blocked-coordinator exclusion on ver_dismissed_by in project_view (F-05 / C6)" \
  "crates/lantern-ops/src/types.rs" \
  "$NC3_OLD" \
  "$NC3_NEW" \
  "" \
  -p lantern-ops --test ops_spine_itf --

# -----------------------------------------------------------------------------
# NC4: Bypass `drive_event_with_persist` with a direct `lantern_ops::step(` call in `ops_hub.rs`
# -----------------------------------------------------------------------------
NC4_OLD='    /// Whether this Hub was restored from a backup and still holds new local entries (`C4`, `H5`).
    pub fn is_catching_up(&self) -> bool {
        self.catching_up
    }'

NC4_NEW='    /// Whether this Hub was restored from a backup and still holds new local entries (`C4`, `H5`).
    pub fn is_catching_up(&self) -> bool {
        let _ = lantern_ops::step(&self.runtime.state, OpsEvent::RecoverIncarnation);
        self.catching_up
    }'

run_rust_control \
  "NC4" \
  "Bypass drive_event_with_persist with direct lantern_ops::step( call in ops_hub.rs" \
  "crates/lantern/src/ops_hub.rs" \
  "$NC4_OLD" \
  "$NC4_NEW" \
  "-p lantern --lib" \
  -p lantern-ops --test fuzz_crdt_hardening -- audit_shell_wal_and_send_boundary_contracts

# -----------------------------------------------------------------------------
# NC5: Inject a false invariant in `docs/spec/ops_spine.qnt` (`quint run`)
# -----------------------------------------------------------------------------
total=$((total + 1))
NC5_OUT="$TMP_DIR/NC5.out"
NC5_REL="docs/spec/ops_spine.qnt"
restore_clean_file "$NC5_REL"

NC5_OLD='  val inv: bool =
    inv_c16_burn_commit_provenance and'

NC5_NEW='  val inv: bool =
    (east.committed.epoch_floor < 0) and
    inv_c16_burn_commit_provenance and'

if ! apply_unique_patch "NC5" "$WORK/$NC5_REL" "$NC5_OLD" "$NC5_NEW" >"$NC5_OUT" 2>&1; then
  cat "$NC5_OUT" >&2
  exit 2
fi

if ! run_quint typecheck "$WORK/$NC5_REL" >"$NC5_OUT" 2>&1; then
  echo "BROKEN NEGATIVE CONTROL (quint typecheck failed!): NC5 — False invariant in ops_spine.qnt" >&2
  cat "$NC5_OUT" >&2
  exit 2
fi

if run_quint run --backend=typescript "$WORK/$NC5_REL" --invariant=inv --max-samples=20 --max-steps=10 --seed=0x42 >"$NC5_OUT" 2>&1; then
  echo "[SURVIVED] NC5 — False invariant in ops_spine.qnt exited 0!" >&2
  cat "$NC5_OUT" >&2
  exit 1
fi

if ! grep -q '^\[violation\]' "$NC5_OUT"; then
  echo "BROKEN NEGATIVE CONTROL (quint run failed without ^[violation]): NC5" >&2
  cat "$NC5_OUT" >&2
  exit 2
fi

restore_clean_file "$NC5_REL"
echo "[KILLED]   NC5 — Inject false invariant in docs/spec/ops_spine.qnt (Quint gate)"
killed=$((killed + 1))

echo "Negative controls passed: ${killed}/${total} controls killed."
