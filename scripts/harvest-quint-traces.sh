#!/usr/bin/env bash
# Open Lantern — Spine 5 witness ITF corpus harvester (`scripts/harvest-quint-traces.sh`).
#
# For every `wit_*` non-vacuity witness listed in `docs/spec/traces/witnesses.tsv`, runs the
# pinned Quint simulator with `--invariant="not(<wit>)"` at the recorded seed/budget and stores
# the resulting counterexample (a trace that REACHES the witness) as
# `docs/spec/traces/<wit>.itf.json`. `crates/lantern-ops/tests/ops_spine_itf.rs` replays every
# one of them offline against real Ed25519-signed `lantern_ops::step`.
#
# Usage:
#   scripts/harvest-quint-traces.sh            # regenerate the committed corpus in place
#   scripts/harvest-quint-traces.sh --check    # regenerate into a temp dir; fail on any drift
#   scripts/harvest-quint-traces.sh --only wit_c4_restore_inc_wins [--check]
#
# Quint is pinned to QUINT_VERSION (run via `npx`); set QUINT_BIN to use a preinstalled binary
# of exactly that version. Traces are normalized (volatile `#meta` timestamp/description
# dropped, compact JSON) so the simulator's seeded output is byte-reproducible.

set -euo pipefail

QUINT_VERSION="0.35.0"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SPEC="docs/spec/ops_spine.qnt"
TRACE_DIR="docs/spec/traces"
MANIFEST="$TRACE_DIR/witnesses.tsv"

mode="write"
only=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --check) mode="check" ;;
    --only)
      only="${2:?--only needs a witness name}"
      shift
      ;;
    -h | --help)
      sed -n '2,20p' "${BASH_SOURCE[0]}"
      exit 0
      ;;
    *)
      echo "unknown argument: $1" >&2
      exit 2
      ;;
  esac
  shift
done

cd "$ROOT"

quint() {
  if [[ -n "${QUINT_BIN:-}" ]]; then
    "$QUINT_BIN" "$@"
  else
    npx --yes "@informalsystems/quint@${QUINT_VERSION}" "$@"
  fi
}

actual_version="$(quint --version 2>/dev/null | tail -n 1)"
if [[ "$actual_version" != "$QUINT_VERSION" ]]; then
  echo "quint version '$actual_version' != pinned '$QUINT_VERSION'" >&2
  exit 2
fi

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/lantern_quint_harvest.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

normalize_itf() {
  python3 -I - "$1" "$2" <<'PY'
import json, sys
src, dst = sys.argv[1], sys.argv[2]
with open(src) as f:
    trace = json.load(f)
meta = trace.get("#meta", {})
if meta.get("status") != "violation":
    sys.exit(f"{src}: expected a violation trace, got status {meta.get('status')!r}")
for volatile in ("description", "timestamp"):
    meta.pop(volatile, None)
with open(dst, "w") as f:
    json.dump(trace, f, separators=(",", ":"), sort_keys=True)
    f.write("\n")
PY
}

HARVEST_JOBS="${HARVEST_JOBS:-$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 1)}"
if ! [[ "$HARVEST_JOBS" =~ ^[1-9][0-9]*$ ]]; then
  echo "invalid HARVEST_JOBS='$HARVEST_JOBS'" >&2
  exit 2
fi

run_one_witness() {
  local wit="$1" seed="$2" samples="$3" steps="$4"
  local raw="$TMP_DIR/$wit.raw.itf.json"
  local log="$TMP_DIR/$wit.log"
  local out="$TMP_DIR/$wit.out"
  local err="$TMP_DIR/$wit.err"
  local status="$TMP_DIR/$wit.status"

  # A witness is reached iff `not(<wit>)` is violated; exit 0 means the budget never reached it.
  if quint run --backend=typescript "$SPEC" --invariant="not($wit)" \
    --max-samples="$samples" --max-steps="$steps" --seed="$seed" \
    --out-itf="$raw" >"$log" 2>&1; then
    echo "[UNREACHED] $wit (seed=$seed samples=$samples steps=$steps): pick a new seed/budget" >"$err"
    echo "FAIL" >"$status"
    return
  fi
  if ! grep -q "\[violation\]" "$log"; then
    {
      echo "[ERROR]     $wit: quint failed without a witness violation:"
      cat "$log"
    } >"$err"
    echo "FAIL" >"$status"
    return
  fi
  local norm="$TMP_DIR/$wit.itf.json"
  if ! normalize_itf "$raw" "$norm" 2>"$err"; then
    echo "FAIL" >"$status"
    return
  fi
  local dest="$TRACE_DIR/$wit.itf.json"
  if [[ "$mode" == "check" ]]; then
    if ! cmp -s "$norm" "$dest"; then
      echo "[DRIFT]     $wit: committed $dest differs from a fresh harvest (rerun without --check)" >"$err"
      echo "FAIL" >"$status"
      return
    fi
    echo "[OK]        $wit" >"$out"
  else
    cp "$norm" "$dest"
    echo "[HARVESTED] $wit -> $dest" >"$out"
  fi
  echo "OK" >"$status"
}

WITS=()
running=0
while IFS=$'\t' read -r wit seed samples steps; do
  [[ -z "$wit" || "$wit" == \#* ]] && continue
  if [[ -n "$only" && "$wit" != "$only" ]]; then
    continue
  fi
  WITS+=("$wit")
  if [[ "$HARVEST_JOBS" -gt 1 ]]; then
    while [[ "$running" -ge "$HARVEST_JOBS" ]]; do
      wait -n || true
      running=$((running - 1))
    done
    run_one_witness "$wit" "$seed" "$samples" "$steps" &
    running=$((running + 1))
  else
    run_one_witness "$wit" "$seed" "$samples" "$steps"
  fi
done <"$MANIFEST"

if [[ "$HARVEST_JOBS" -gt 1 ]]; then
  wait || true
fi

failures=0
harvested=0
for wit in "${WITS[@]}"; do
  [[ -f "$TMP_DIR/$wit.out" ]] && cat "$TMP_DIR/$wit.out"
  [[ -f "$TMP_DIR/$wit.err" ]] && cat "$TMP_DIR/$wit.err" >&2
  if [[ "$(cat "$TMP_DIR/$wit.status" 2>/dev/null || echo FAIL)" == "OK" ]]; then
    harvested=$((harvested + 1))
  else
    failures=$((failures + 1))
  fi
done

if [[ -n "$only" && "$harvested" -eq 0 && "$failures" -eq 0 ]]; then
  echo "witness '$only' not found in $MANIFEST" >&2
  exit 2
fi
if [[ "$failures" -gt 0 ]]; then
  echo "$failures witness trace(s) failed" >&2
  exit 1
fi
verb="harvested"; [[ "$mode" == "check" ]] && verb="verified"
echo "$harvested witness trace(s) $verb against $SPEC (quint $QUINT_VERSION)"
