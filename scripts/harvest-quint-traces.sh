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
