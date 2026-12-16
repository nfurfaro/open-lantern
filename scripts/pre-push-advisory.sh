#!/usr/bin/env bash
# Open Lantern — Non-Blocking Pre-Push Mutation Advisory (`scripts/pre-push-advisory.sh`)
# Always exits 0 so pushes are never blocked.
#
# Optional 2-line hook snippet for `~/.config/git/hooks/pre-push` (preserves global `core.hooksPath`):
#   [ -x "$(git rev-parse --show-toplevel)/scripts/pre-push-advisory.sh" ] && \
#     "$(git rev-parse --show-toplevel)/scripts/pre-push-advisory.sh" || true

set +e

REPO_ROOT="$(git rev-parse --show-toplevel 2>/dev/null)"
if [[ -z "$REPO_ROOT" ]]; then
  exit 0
fi
cd "$REPO_ROOT" || exit 0

if git rev-parse --verify origin/main >/dev/null 2>&1; then
  RANGE="origin/main..HEAD"
elif git rev-parse --verify HEAD~1 >/dev/null 2>&1; then
  RANGE="HEAD~1..HEAD"
else
  exit 0
fi

CHANGED="$(git diff --name-only "$RANGE" 2>/dev/null)"
if [[ -z "$CHANGED" ]]; then
  exit 0
fi

YELLOW='\033[1;33m'
RESET='\033[0m'

if printf '%s\n' "$CHANGED" | grep -Eq '^crates/(lantern-ops|lantern-crypto)/src/'; then
  printf "${YELLOW}[advisory] Protocol core changed — consider running: scripts/run-rust-mutants.sh --diff${RESET}\n"
fi

if printf '%s\n' "$CHANGED" | grep -Eq '^docs/spec/ops_spine\.qnt$'; then
  printf "${YELLOW}[advisory] Quint spec changed — consider running: bash docs/spec/mutate_ops.sh${RESET}\n"
fi

exit 0
