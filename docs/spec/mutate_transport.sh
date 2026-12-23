#!/usr/bin/env bash
# Open Lantern — Spine 6 transport (`docs/spec/transport_spine.qnt`) Spec Mutation Suite.
# Strict /spine Phase 5 rules:
# 1. Every mutant is a single targeted textual patch whose anchor must match EXACTLY once.
# 2. Every mutant MUST pass `quint typecheck` (parse/type/runtime crashes NEVER count as killed).
# 3. A mutant counts as KILLED only on a real `[violation]` of `inv`.
#
# Quint resolution mirrors `scripts/harvest-transport-traces.sh`: `QUINT_BIN` if set, else `quint`
# on PATH, else `npx @informalsystems/quint@0.35.0`. `MUTATE_JOBS` bounds parallelism.

set -euo pipefail

QUINT_VERSION="0.35.0"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SPEC="$ROOT/docs/spec/transport_spine.qnt"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/lantern_quint_transport_mut.XXXXXX")"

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

detect_default_jobs() {
  if command -v nproc >/dev/null 2>&1; then
    nproc
  elif command -v sysctl >/dev/null 2>&1; then
    sysctl -n hw.ncpu 2>/dev/null || echo 4
  else
    echo 4
  fi
}

MUTATE_JOBS="${MUTATE_JOBS:-$(detect_default_jobs)}"
if ! [[ "$MUTATE_JOBS" =~ ^[1-9][0-9]*$ ]]; then
  echo "Invalid MUTATE_JOBS='$MUTATE_JOBS' (expected positive integer)" >&2
  rm -rf "$TMP_DIR"
  exit 2
fi

actual_version="$(quint --version 2>/dev/null | tail -n 1)"
if [[ "$actual_version" != "$QUINT_VERSION" ]]; then
  echo "quint version '$actual_version' != pinned '$QUINT_VERSION' (set QUINT_BIN)" >&2
  rm -rf "$TMP_DIR"
  exit 2
fi

MUTANT_IDS=()
ACTIVE_PIDS=()
ACTIVE_IDS=()

cleanup() {
  if [[ "${#ACTIVE_PIDS[@]}" -gt 0 ]]; then
    kill "${ACTIVE_PIDS[@]}" 2>/dev/null || true
    wait "${ACTIVE_PIDS[@]}" 2>/dev/null || true
  fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

eval_mutant() {
  local id="$1"
  local desc="$2"
  local old="$3"
  local new="$4"
  local budget="${5:-2000:40}"
  local samples="${budget%%:*}"
  local steps="${budget##*:}"

  local mut_file="$TMP_DIR/${id}.qnt"
  local out_file="$TMP_DIR/${id}.out"
  local res_file="$TMP_DIR/${id}.result"
  local st_file="$TMP_DIR/${id}.status"

  if ! MUT_ID="$id" MUT_OLD="$old" MUT_NEW="$new" python3 -I - "$SPEC" "$mut_file" >"$out_file" 2>&1 <<'PY'
import os
import sys

src_path, dst_path = sys.argv[1], sys.argv[2]
mid, old, new = os.environ["MUT_ID"], os.environ["MUT_OLD"], os.environ["MUT_NEW"]
with open(src_path, encoding="utf-8") as f:
    spec = f.read()
count = spec.count(old)
if count != 1:
    sys.exit(f"anchor for {mid} matched {count} times (expected exactly 1): {old!r}")
if old == new:
    sys.exit(f"mutant {mid} is a no-op patch")
with open(dst_path, "w", encoding="utf-8") as f:
    f.write(spec.replace(old, new, 1))
PY
  then
    {
      echo "BROKEN MUTANT (patch failed!): $id — $desc"
      cat "$out_file"
    } >"$res_file"
    echo "BROKEN" >"$st_file"
    return 2
  fi

  if ! quint typecheck "$mut_file" >"$out_file" 2>&1; then
    {
      echo "BROKEN MUTANT (typecheck failed!): $id — $desc"
      cat "$out_file"
    } >"$res_file"
    echo "BROKEN" >"$st_file"
    return 2
  fi

  if quint run --backend=typescript "$mut_file" --invariant=inv --max-samples="$samples" \
    --max-steps="$steps" --seed=0x42 >"$out_file" 2>&1; then
    echo "[SURVIVED] $id — $desc" >"$res_file"
    echo "SURVIVED" >"$st_file"
  elif grep -q "\[violation\]" "$out_file"; then
    echo "[KILLED]   $id — $desc" >"$res_file"
    echo "KILLED" >"$st_file"
  else
    {
      echo "BROKEN MUTANT (runtime crash, not violation!): $id — $desc"
      cat "$out_file"
    } >"$res_file"
    echo "BROKEN" >"$st_file"
    return 2
  fi
}

reap_until_below() {
  local max_running="$1"
  while [[ "${#ACTIVE_PIDS[@]}" -ge "$max_running" ]]; do
    local next_pids=()
    local next_ids=()
    local reaped_any=0
    local i
    for ((i = 0; i < ${#ACTIVE_PIDS[@]}; i++)); do
      local pid="${ACTIVE_PIDS[$i]}"
      local mid="${ACTIVE_IDS[$i]}"
      if ! kill -0 "$pid" 2>/dev/null; then
        local rc=0
        wait "$pid" || rc=$?
        reaped_any=1
        local st="BROKEN"
        if [[ -f "$TMP_DIR/${mid}.status" ]]; then
          st="$(cat "$TMP_DIR/${mid}.status")"
        fi
        if [[ "$rc" -ne 0 || "$st" == "BROKEN" ]]; then
          if [[ -f "$TMP_DIR/${mid}.result" ]]; then
            cat "$TMP_DIR/${mid}.result"
          else
            echo "BROKEN MUTANT (unexpected exit $rc): $mid"
          fi
          exit 2
        fi
      else
        next_pids+=("$pid")
        next_ids+=("$mid")
      fi
    done
    ACTIVE_PIDS=(${next_pids[@]+"${next_pids[@]}"})
    ACTIVE_IDS=(${next_ids[@]+"${next_ids[@]}"})
    if [[ "${#ACTIVE_PIDS[@]}" -ge "$max_running" && "$reaped_any" -eq 0 ]]; then
      sleep 0.05
    fi
  done
}

run_mutant() {
  local id="$1"
  MUTANT_IDS+=("$id")

  if [[ "$MUTATE_JOBS" -eq 1 ]]; then
    local rc=0
    eval_mutant "$@" || rc=$?
    if [[ -f "$TMP_DIR/${id}.result" ]]; then
      cat "$TMP_DIR/${id}.result"
    fi
    if [[ "$rc" -ne 0 ]]; then
      exit 2
    fi
  else
    reap_until_below "$MUTATE_JOBS"
    eval_mutant "$@" &
    ACTIVE_PIDS+=("$!")
    ACTIVE_IDS+=("$id")
  fi
}

echo "=== Open Lantern Spine 6 (transport) Mutation Suite (19 Mutants, jobs=$MUTATE_JOBS) ==="

# --- (a) `0x26` perimeter gate -------------------------------------------------------------
run_mutant "TM01_strict_pq_mac_downgrade" \
  "D14 / PQ-2: StrictPqMac accepts bare non-discovery frames (quantum Ed25519 forger passes)" \
  '| Bare => mode == Hybrid or discovery' \
  '| Bare => true'

run_mutant "TM02_bad_mac_accepted" \
  "D14: a 0x26 frame with a failing 16-byte channel MAC is decoded anyway" \
  '| MacBad => false' \
  '| MacBad => true'

run_mutant "TM03_bare_half_allocates_slot_under_strict" \
  "D14 / F-10: bare 0x22 halves bypass the StrictPqMac gate and allocate reassembler slots" \
  'val half_gate = frame_gate(s.mode, w, false)' \
  'val half_gate = frame_gate(s.mode, w, true)'

run_mutant "TM04_bare_digest_reflects_0x27_under_strict" \
  "D14 / F-07: an unauthenticated SyncDigestV1 still triggers 0x27 drill-down and repairs" \
  'val subdigests = if (digest_gate) mismatched_buckets(sl, dl) else Set()' \
  'val subdigests = mismatched_buckets(sl, dl)'

# --- (b) `0x22 OpsHalfReassembler` -----------------------------------------------------------
run_mutant "TM05_spoofed_half0_admitted" \
  "F-10: a half_0 naming an off-roster (or blocked) signer allocates a slot before authorization" \
  'if (is_h0 and not(is_auth(blocked, h0_signer))) {' \
  'if (false) {'

run_mutant "TM06_forged_half1_wedges_validated_half0" \
  "H-4: a garbage half_1 (HalfHashMismatch) evicts the waiting validated half_0" \
  '| HrHashMismatch => if (s2.signer != "" and s2.h0) kept_h0 else dropped' \
  '| HrHashMismatch => dropped'

run_mutant "TM07_poisoned_half0_pinned" \
  "F-10: a hash-consistent but undecodable tx stays pinned in its slot after HalfDecodeError" \
  '| HrDecodeError => dropped' \
  '| HrDecodeError => r2' \
  4000:40

run_mutant "TM08_max_half_slots_overflow" \
  "P5: global MAX_HALF_SLOTS cap off-by-one lets the slot table grow past its bound" \
  'else if (capped._1.keys().size() >= MAX_SLOTS) {' \
  'else if (capped._1.keys().size() > MAX_SLOTS) {'

run_mutant "TM09_validated_half0_evicted_before_orphan" \
  "F-10: global eviction drops the oldest validated half_0 while an unverified orphan half_1 exists" \
  'val v = if (pref.size() > 0) oldest(capped._1, pref) else oldest(capped._1, capped._1.keys())' \
  'val v = oldest(capped._1, capped._1.keys())' \
  6000:40

run_mutant "TM10_blocked_signer_completes_reassembly" \
  "P6: a signer blocked between half_0 and half_1 still completes reassembly" \
  'else if (is_auth(blocked, TAG_SIGNER.get(tag))) HrComplete(tag)' \
  'else if (true) HrComplete(tag)' \
  6000:40

# --- MTU --------------------------------------------------------------------------------------
run_mutant "TM11_oversized_frame_emitted" \
  "D8 / D12: a 166 B tx is emitted as one 183 B 0x26 frame instead of two <= 172 B halves" \
  'if (tx_len + PQ_OVERHEAD <= LORA_MTU) [tx_len + PQ_OVERHEAD]' \
  'if (tx_len <= LORA_MTU) [tx_len + PQ_OVERHEAD]'

# --- (c) `0x20` -> `0x27` 2-stage drill-down --------------------------------------------------
run_mutant "TM12_sub_digest_repair_leaks_other_bucket" \
  "F-07: 0x27 repair returns ops from other top-level buckets sharing a differing sub index" \
  'bucket_of(sl, b).filter(o => diff.contains(OP_TABLE.get(o).sub))' \
  'sl.filter(o => diff.contains(OP_TABLE.get(o).sub))' \
  4000:40

run_mutant "TM13_sub_digest_repairs_whole_bucket" \
  "F-07: 0x27 repair dumps the whole bucket instead of only mismatched sub-buckets" \
  'bucket_of(sl, b).filter(o => diff.contains(OP_TABLE.get(o).sub))' \
  'bucket_of(sl, b)'

run_mutant "TM14_blocked_signer_ops_in_0x27_repair" \
  "P6 / P7: 0x27 repair includes ops signed by a peer the responder blocked" \
  'val sl = live_of(s.ops.get(src), s.blocked.get(src))' \
  'val sl = s.ops.get(src)' \
  6000:40

# --- (d) `0x29` stateless UDP cookie / `UdpPeerTable` -----------------------------------------
run_mutant "TM15_unverified_udp_source_enters_peer_table" \
  "F-09 / H-5: a MAC'd digest from an unknown UDP source inserts it into UdpPeerTable before any echo" \
  'else if (pq) uout(s.udp_table, s.issued.union(Set({ src: src, slot: s.udp_slot })), [RChallenge], true)' \
  'else if (pq) uout(s.udp_table.union(Set(src)), s.issued.union(Set({ src: src, slot: s.udp_slot })), [RChallenge], true)'

run_mutant "TM16_unverified_udp_source_amplified" \
  "F-09: an unknown UDP source gets challenge + digest (reflection amplification) instead of one smaller challenge" \
  'else if (pq) uout(s.udp_table, s.issued.union(Set({ src: src, slot: s.udp_slot })), [RChallenge], true)' \
  'else if (pq) uout(s.udp_table, s.issued.union(Set({ src: src, slot: s.udp_slot })), [RChallenge, RDigest], true)'

run_mutant "TM17_forged_udp_cookie_accepted" \
  "F-09: a forged 0x29 RESPONSE token is accepted and inserts the source" \
  $'| TokForged => false\n      | TokIssued(i) => i.src == src' \
  $'| TokForged => true\n      | TokIssued(i) => i.src == src'

run_mutant "TM18_stale_udp_cookie_accepted" \
  "F-09: a cookie older than the previous 60 s slot is still accepted" \
  '| TokIssued(i) => i.src == src and (i.slot == slot or i.slot + 1 == slot)' \
  '| TokIssued(i) => i.src == src and i.slot <= slot' \
  6000:40

run_mutant "TM19_cookie_not_bound_to_source" \
  "F-09: a cookie issued to one UDP source is accepted when echoed from another (spoofed) source" \
  '| TokIssued(i) => i.src == src and (i.slot == slot or i.slot + 1 == slot)' \
  '| TokIssued(i) => (i.slot == slot or i.slot + 1 == slot)' \
  4000:40

if [[ "$MUTATE_JOBS" -gt 1 ]]; then
  reap_until_below 1
fi

killed=0
survived=0
total=0

for id in "${MUTANT_IDS[@]}"; do
  if [[ "$MUTATE_JOBS" -gt 1 ]]; then
    cat "$TMP_DIR/${id}.result"
  fi
  st="$(cat "$TMP_DIR/${id}.status")"
  total=$((total + 1))
  if [[ "$st" == "KILLED" ]]; then
    killed=$((killed + 1))
  elif [[ "$st" == "SURVIVED" ]]; then
    survived=$((survived + 1))
  else
    echo "BROKEN MUTANT (invalid status '$st'): $id"
    exit 2
  fi
done

echo "=== Summary: $killed / $total killed ($survived survived) ==="
test "$survived" -eq 0
