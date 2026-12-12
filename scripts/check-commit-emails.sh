#!/usr/bin/env bash
# check-commit-emails — refuse commits that carry a non-allowlisted email address.
#
# Scans, for every selected commit:
#   - author and committer email: each must match the allowlist exactly;
#   - author/committer names and the FULL message body (%B, so trailers such as
#     Co-authored-by: are included): every email-like string must match it.
#
# Usage:
#   check-commit-emails <git rev-list args...>   e.g. origin/main..HEAD, --all
#   check-commit-emails --stdin                   commit ids on stdin, one per line
#   check-commit-emails --object <id>...          raw text of other objects (annotated tags)
#
# Exit: 0 clean, 1 offending commit(s) found, 2 usage or git error.
#
# Canonical copy: ~/.local/bin/check-commit-emails (s76, global pre-push hook).
# A vendored copy lives in open-lantern at scripts/check-commit-emails.sh (CI).
# Keep them identical. Portable to bash 3.2 (macOS) and GNU userland (CI).
set -euo pipefail

ALLOW_RE='^([][A-Za-z0-9._+-]+@users\.noreply\.github\.com|noreply@github\.com|noreply@anthropic\.com)$'
EMAIL_RE='[][A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}'

die() { echo "check-commit-emails: $*" >&2; exit 2; }

allowed() { printf '%s\n' "$1" | grep -qiE "$ALLOW_RE"; }

bad=0
report() { # <label> <field> <value>
  printf '  %s  %s: %s\n' "$1" "$2" "$3" >&2
  bad=$((bad + 1))
}

scan_text() { # <label> <field>; text on stdin
  local label="$1" field="$2" hit
  while IFS= read -r hit; do
    [ -n "$hit" ] || continue
    allowed "$hit" || report "$label" "$field" "$hit"
  done < <(grep -oiE "$EMAIL_RE" || true)
}

scan_commit() { # <sha>
  local sha="$1" short ae ce
  short="$(git rev-parse --short "$sha")" || die "cannot resolve $sha"
  ae="$(git log -1 --format=%ae "$sha")"
  ce="$(git log -1 --format=%ce "$sha")"
  allowed "$ae" || report "$short" "author email" "${ae:-<empty>}"
  allowed "$ce" || report "$short" "committer email" "${ce:-<empty>}"
  # Redirect, don't pipe: a pipeline would run scan_text in a subshell and lose $bad.
  scan_text "$short" "author/committer name" < <(git log -1 --format='%an%n%cn' "$sha")
  scan_text "$short" "message" < <(git log -1 --format=%B "$sha")
}

[ $# -gt 0 ] || die "usage: check-commit-emails <rev-list args...> | --stdin | --object <id>..."
git rev-parse --git-dir >/dev/null 2>&1 || die "not inside a git repository"

n=0
if [ "$1" = "--object" ]; then
  shift
  [ $# -gt 0 ] || die "--object needs at least one id"
  for obj in "$@"; do
    git cat-file -e "$obj" 2>/dev/null || die "unknown object $obj"
    scan_text "$(git rev-parse --short "$obj")" "$(git cat-file -t "$obj") object" < <(git cat-file -p "$obj")
    n=$((n + 1))
  done
else
  if [ "$1" = "--stdin" ]; then
    [ $# -eq 1 ] || die "--stdin takes no other arguments"
    shas="$(cat)"
  else
    shas="$(git rev-list "$@")" || die "git rev-list $* failed"
  fi
  for sha in $shas; do
    scan_commit "$sha"
    n=$((n + 1))
  done
fi

if [ "$bad" -gt 0 ]; then
  echo "check-commit-emails: $bad non-allowlisted email(s) in $n object(s) scanned (see above)." >&2
  echo "  allowed: *@users.noreply.github.com, noreply@github.com, noreply@anthropic.com" >&2
  exit 1
fi
echo "check-commit-emails: $n object(s) scanned, all emails allowlisted."
