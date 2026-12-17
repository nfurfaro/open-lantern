#!/usr/bin/env bash
# Open Lantern — fresh random-seed Spine 5 ITF traces for Rust conformance replay.
#
# Generates COUNT single-sample `quint run --invariant=inv` traces of `docs/spec/ops_spine.qnt`
# with consecutive seeds FIRST_SEED.. into OUT_DIR, failing if any seed violates `inv`. Replay
# them against real `lantern_ops::step` with:
#
#   BF_SPINE5_ITF_DIR=OUT_DIR cargo test -p lantern-ops --test ops_spine_itf
#
# Usage: scripts/quint-random-itf.sh OUT_DIR [FIRST_SEED=0x100] [COUNT=25] [STEPS=45]
# Quint is pinned like scripts/harvest-quint-traces.sh (QUINT_BIN overrides `npx`).

set -euo pipefail

QUINT_VERSION="0.35.0"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
out_dir="${1:?usage: $0 OUT_DIR [FIRST_SEED] [COUNT] [STEPS]}"
first_seed="${2:-0x100}"
count="${3:-25}"
steps="${4:-45}"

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

mkdir -p "$out_dir"
cd "$ROOT"
# Quint's generator is a counter bumped once per draw, so adjacent seeds replay overlapping
# streams. Space them far apart to get independent traces.
SEED_STRIDE=$((1 << 32))
for ((i = 0; i < count; i++)); do
  seed="$(printf '0x%x' $((first_seed + i * SEED_STRIDE)))"
  log="$out_dir/seed_${seed}.log"
  if ! quint run --backend=typescript docs/spec/ops_spine.qnt --invariant=inv \
    --max-samples=1 --max-steps="$steps" --seed="$seed" \
    --out-itf="$out_dir/seed_${seed}.itf.json" >"$log" 2>&1; then
    echo "seed $seed: quint run failed (invariant violation or error):" >&2
    cat "$log" >&2
    exit 1
  fi
  rm -f "$log"
done
echo "generated $count trace(s) in $out_dir (first seed $first_seed, stride 2^32, quint $QUINT_VERSION)"
