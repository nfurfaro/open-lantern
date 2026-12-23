#!/usr/bin/env bash
# Open Lantern — Spine 6 transport witness ITF corpus harvester (`scripts/harvest-transport-traces.sh`).
#
# For every `wit_*` non-vacuity witness listed in `docs/spec/traces/transport_witnesses.tsv`, runs
# the pinned Quint simulator with `--invariant="not(<wit>)"` at the recorded seed/budget and stores
# the resulting counterexample (a trace that REACHES the witness) as
# `docs/spec/traces/transport/<wit>.itf.json` (a separate directory, so it never collides with the
# Spine 5 corpus in `docs/spec/traces/*.itf.json`). `crates/lantern/tests/transport_spine_itf.rs`
# replays every one of them offline against the real Rust perimeter, reassembler, sync and UDP code.
#
# Usage:
#   scripts/harvest-transport-traces.sh            # regenerate the committed corpus in place
#   scripts/harvest-transport-traces.sh --check    # regenerate into a temp dir; fail on any drift
#   scripts/harvest-transport-traces.sh --only wit_b_poison_evicted [--check]
#   scripts/harvest-transport-traces.sh --random OUT_DIR [FIRST_SEED=0x600] [COUNT=15] [STEPS=40]
#       # fresh single-sample `--invariant=inv` traces with seeds spaced 2^32 apart, for
#       # `BF_TRANSPORT_ITF_DIR=OUT_DIR cargo test -p lantern --test transport_spine_itf`
#
# Quint is pinned to QUINT_VERSION (run via `npx`); set QUINT_BIN to use a preinstalled binary
# of exactly that version. Traces are normalized (volatile `#meta` timestamp/description
# dropped, compact JSON) so the simulator's seeded output is byte-reproducible.

set -euo pipefail

QUINT_VERSION="0.35.0"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SPEC="docs/spec/transport_spine.qnt"
TRACE_DIR="docs/spec/traces/transport"
MANIFEST="docs/spec/traces/transport_witnesses.tsv"

mode="write"
only=""
random_out=""
random_first="0x600"
random_count="15"
random_steps="40"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --check) mode="check" ;;
    --only)
      only="${2:?--only needs a witness name}"
      shift
      ;;
    --random)
      mode="random"
      random_out="${2:?--random needs an output directory}"
      shift
      if [[ $# -gt 1 && "${2:0:1}" != "-" ]]; then
        random_first="$2"
        shift
      fi
      if [[ $# -gt 1 && "${2:0:1}" != "-" ]]; then
        random_count="$2"
        shift
      fi
      if [[ $# -gt 1 && "${2:0:1}" != "-" ]]; then
        random_steps="$2"
        shift
      fi
      ;;
    -h | --help)
      sed -n '2,23p' "${BASH_SOURCE[0]}"
      exit 0
      ;;
    *)
      echo "unknown argument: $1" >&2
      exit 2
      ;;
  esac
  shift
done

resolve_quint_bin() {
  if [[ -n "${QUINT_BIN:-}" ]]; then
    echo "$QUINT_BIN"
    return 0
  fi
  if command -v quint >/dev/null 2>&1; then
    local path_bin
    path_bin="$(command -v quint)"
    if [[ "$("$path_bin" --version 2>/dev/null | tail -n 1 || true)" == "$QUINT_VERSION" ]]; then
      echo "$path_bin"
      return 0
    fi
  fi
  local cand
  for cand in "${HOME:-/nonexistent}"/.npm/_npx/*/node_modules/.bin/quint; do
    if [[ -x "$cand" ]] && [[ "$("$cand" --version 2>/dev/null | tail -n 1 || true)" == "$QUINT_VERSION" ]]; then
      echo "$cand"
      return 0
    fi
  done
  return 1
}

RESOLVED_QUINT="$(resolve_quint_bin || true)"

quint() {
  if [[ -n "$RESOLVED_QUINT" ]]; then
    NO_COLOR=1 "$RESOLVED_QUINT" "$@"
  else
    NO_COLOR=1 npx --yes "@informalsystems/quint@${QUINT_VERSION}" "$@"
  fi
}

if [[ "$mode" == "random" ]]; then
  # Resolve before `cd` so a relative OUT_DIR is relative to the caller's directory.
  mkdir -p "$random_out"
  random_out="$(cd "$random_out" && pwd)"
fi

cd "$ROOT"

actual_version="$(quint --version 2>/dev/null | tail -n 1)"
if [[ "$actual_version" != "$QUINT_VERSION" ]]; then
  echo "quint version '$actual_version' != pinned '$QUINT_VERSION'" >&2
  exit 2
fi

if [[ "$mode" == "random" ]]; then
  if ! [[ "$random_count" =~ ^[1-9][0-9]*$ && "$random_steps" =~ ^[1-9][0-9]*$ ]]; then
    echo "COUNT and STEPS must be positive integers (got '$random_count', '$random_steps')" >&2
    exit 2
  fi
  # Quint's generator is a counter bumped once per draw, so adjacent seeds replay overlapping
  # streams. Space them far apart to get independent traces.
  SEED_STRIDE=$((1 << 32))
  for ((i = 0; i < random_count; i++)); do
    seed="$(printf '0x%x' $((random_first + i * SEED_STRIDE)))"
    log="$random_out/seed_${seed}.log"
    if ! quint run --backend=typescript "$SPEC" --invariant=inv \
      --max-samples=1 --max-steps="$random_steps" --seed="$seed" \
      --out-itf="$random_out/seed_${seed}.itf.json" >"$log" 2>&1; then
      echo "seed $seed: quint run failed (invariant violation or error):" >&2
      cat "$log" >&2
      exit 1
    fi
    rm -f "$log"
  done
  echo "generated $random_count Spine 6 trace(s) in $random_out (first seed $random_first, stride 2^32, quint $QUINT_VERSION)"
  exit 0
fi

mkdir -p "$TRACE_DIR"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/lantern_transport_harvest.XXXXXX")"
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

failures=0
harvested=0
while IFS=$'\t' read -r wit seed samples steps; do
  [[ -z "$wit" || "$wit" == \#* ]] && continue
  if [[ -n "$only" && "$wit" != "$only" ]]; then
    continue
  fi
  raw="$TMP_DIR/$wit.raw.itf.json"
  log="$TMP_DIR/$wit.log"
  # A witness is reached iff `not(<wit>)` is violated; exit 0 means the budget never reached it.
  if quint run --backend=typescript "$SPEC" --invariant="not($wit)" \
    --max-samples="$samples" --max-steps="$steps" --seed="$seed" \
    --out-itf="$raw" >"$log" 2>&1; then
    echo "[UNREACHED] $wit (seed=$seed samples=$samples steps=$steps): pick a new seed/budget" >&2
    failures=$((failures + 1))
    continue
  fi
  if ! grep -q "\[violation\]" "$log"; then
    echo "[ERROR]     $wit: quint failed without a witness violation:" >&2
    cat "$log" >&2
    failures=$((failures + 1))
    continue
  fi
  norm="$TMP_DIR/$wit.itf.json"
  normalize_itf "$raw" "$norm"
  dest="$TRACE_DIR/$wit.itf.json"
  if [[ "$mode" == "check" ]]; then
    if ! cmp -s "$norm" "$dest"; then
      echo "[DRIFT]     $wit: committed $dest differs from a fresh harvest (rerun without --check)" >&2
      failures=$((failures + 1))
      continue
    fi
    echo "[OK]        $wit"
  else
    cp "$norm" "$dest"
    echo "[HARVESTED] $wit -> $dest"
  fi
  harvested=$((harvested + 1))
done <"$MANIFEST"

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
