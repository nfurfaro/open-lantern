#!/usr/bin/env bash
# Open Lantern — Local/Periodic Rust Core Mutation Runner (`scripts/run-rust-mutants.sh`)
# Scoped via `.cargo/mutants.toml` to the pure deterministic core (`lantern-ops`, `lantern-crypto`).
# Runs locally or periodically on `box` — intentionally NOT in GitHub Actions CI.
#
# Usage:
#   scripts/run-rust-mutants.sh --diff [base]   # Fast branch diff check (default base: origin/main)
#   scripts/run-rust-mutants.sh --full          # Full core baseline sweep across examine_globs

set -euo pipefail

REPO_ROOT="$(git rev-parse --show-toplevel)"
cd "$REPO_ROOT"

export PATH="$HOME/.cargo/bin:$PATH"

detect_default_jobs() {
  local cpus=4
  if command -v nproc >/dev/null 2>&1; then
    cpus="$(nproc)"
  elif command -v sysctl >/dev/null 2>&1; then
    cpus="$(sysctl -n hw.ncpu 2>/dev/null || echo 4)"
  fi
  local quarter=$((cpus / 4))
  if [[ "$quarter" -lt 2 ]]; then
    echo 2
  elif [[ "$quarter" -gt 8 ]]; then
    echo 8
  else
    echo "$quarter"
  fi
}

export CARGO_MUTANTS_JOBS="${CARGO_MUTANTS_JOBS:-$(detect_default_jobs)}"
export RUST_TEST_THREADS="${RUST_TEST_THREADS:-4}"

usage() {
  cat <<'EOF'
Usage:
  scripts/run-rust-mutants.sh --diff [base]   Run cargo-mutants on changes since [base] (default: origin/main)
  scripts/run-rust-mutants.sh --full          Run full cargo-mutants sweep on lantern-ops + lantern-crypto
EOF
}

MODE="${1:---diff}"
if [[ "$MODE" == "-h" || "$MODE" == "--help" ]]; then
  usage
  exit 0
fi

if ! cargo mutants --version >/dev/null 2>&1; then
  echo "[run-rust-mutants] cargo-mutants is not installed."
  echo "Install locally with: cargo install --locked cargo-mutants"
  exit 0
fi

count_lines() {
  local f="$1"
  if [[ -f "$f" && -s "$f" ]]; then
    wc -l <"$f" | tr -d ' '
  else
    echo "0"
  fi
}

print_summary() {
  local out_dir="mutants.out"
  if [[ ! -d "$out_dir" ]]; then
    return 0
  fi
  local caught missed timeout unviable prev_caught
  caught="$(count_lines "$out_dir/caught.txt")"
  missed="$(count_lines "$out_dir/missed.txt")"
  timeout="$(count_lines "$out_dir/timeout.txt")"
  unviable="$(count_lines "$out_dir/unviable.txt")"
  prev_caught="$(count_lines "$out_dir/previously_caught.txt")"
  echo ""
  echo "=== Rust Core Mutation Summary ($out_dir/) ==="
  echo "  caught:   $caught"
  if [[ "$prev_caught" -gt 0 ]]; then
    echo "  previously_caught (--iterate): $prev_caught"
  fi
  echo "  missed:   $missed"
  echo "  timeout:  $timeout"
  echo "  unviable: $unviable"
  if [[ "$MODE" == "--full" || "$missed" -gt 0 || "$timeout" -gt 0 ]]; then
    echo "  triage missed:  $REPO_ROOT/$out_dir/missed.txt"
    echo "  triage timeout: $REPO_ROOT/$out_dir/timeout.txt"
  fi
}

case "$MODE" in
  --diff)
    BASE="${2:-origin/main}"
    if ! git rev-parse --verify "$BASE" >/dev/null 2>&1; then
      if git rev-parse --verify "HEAD~1" >/dev/null 2>&1; then
        echo "[run-rust-mutants] Base '$BASE' not found; falling back to HEAD~1"
        BASE="HEAD~1"
      else
        echo "[run-rust-mutants] Base '$BASE' not found; nothing to diff."
        exit 0
      fi
    fi

    DIFF_FILE="$(mktemp /tmp/lantern_rust_mutants_diff.XXXXXX)"
    trap 'rm -f "$DIFF_FILE"' EXIT
    git diff "${BASE}...HEAD" -- crates/lantern-ops/src crates/lantern-crypto/src >"$DIFF_FILE"
    if [[ ! -s "$DIFF_FILE" ]]; then
      git diff "$BASE" -- crates/lantern-ops/src crates/lantern-crypto/src >"$DIFF_FILE"
    fi

    if [[ ! -s "$DIFF_FILE" ]]; then
      echo "[run-rust-mutants] No Rust changes in crates/lantern-ops/src or crates/lantern-crypto/src relative to $BASE."
      exit 0
    fi

    echo "=== Running cargo-mutants (--diff against $BASE) on lantern-ops + lantern-crypto ==="
    MARKER="$(mktemp /tmp/lantern_rust_mutants_marker.XXXXXX)"
    trap 'rm -f "$DIFF_FILE" "$MARKER"' EXIT
    rc=0
    cargo mutants --in-diff "$DIFF_FILE" -p lantern-ops -p lantern-crypto || rc=$?
    if [[ -f "mutants.out/outcomes.json" && "mutants.out/outcomes.json" -nt "$MARKER" ]]; then
      print_summary
    fi
    exit "$rc"
    ;;

  --full)
    shift
    echo "=== Running cargo-mutants (--full) on lantern-ops + lantern-crypto ==="
    rc=0
    cargo mutants -p lantern-ops -p lantern-crypto "$@" || rc=$?
    print_summary
    exit "$rc"
    ;;

  *)
    echo "Unknown mode: $MODE" >&2
    usage >&2
    exit 2
    ;;
esac
