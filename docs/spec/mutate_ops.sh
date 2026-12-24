#!/usr/bin/env bash
# Open Lantern — Spine 5 (`lantern-ops`) Spec Mutation Suite (`docs/spec/mutate_ops.sh`)
# Strict /spine Phase 5 rules:
# 1. Every mutant MUST pass `quint typecheck` (parse/type/runtime crashes NEVER count as killed).
# 2. A mutant counts as KILLED only on a real `[violation]` of `inv` (or lost `wit_*` witness).

set -euo pipefail

SPEC="docs/spec/ops_spine.qnt"
QUINT_BIN="${QUINT_BIN:-quint}"
TMP_DIR="$(mktemp -d /tmp/lantern_quint_ops_mut.XXXXXX)"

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
  local py_patch="$3"
  local check_mode="${4:-inv}"
  local budget="${5:-450:35}"
  local samples="${budget%%:*}"
  local steps="${budget##*:}"

  local mut_file="$TMP_DIR/${id}.qnt"
  local out_file="$TMP_DIR/${id}.out"
  local res_file="$TMP_DIR/${id}.result"
  local st_file="$TMP_DIR/${id}.status"

  if ! python3 -c "
import sys
s = open('$SPEC').read()
old, new = $py_patch
assert old in s, f'Target string not found for $id: {old!r}'
assert s.count(old) == 1, f'Target string ambiguous ({s.count(old)} matches) for $id'
open('$mut_file', 'w').write(s.replace(old, new, 1))
" >"$out_file" 2>&1; then
    {
      echo "BROKEN MUTANT (patch failed!): $id — $desc"
      cat "$out_file"
    } >"$res_file"
    echo "BROKEN" >"$st_file"
    return 2
  fi

  if ! "$QUINT_BIN" typecheck "$mut_file" >"$out_file" 2>&1; then
    {
      echo "BROKEN MUTANT (typecheck failed!): $id — $desc"
      cat "$out_file"
    } >"$res_file"
    echo "BROKEN" >"$st_file"
    return 2
  fi

  if [[ "$check_mode" == "inv" ]]; then
    if "$QUINT_BIN" run --backend=typescript "$mut_file" --invariant=inv --max-samples="$samples" --max-steps="$steps" --seed=0x42 >"$out_file" 2>&1; then
      echo "[SURVIVED] $id — $desc" >"$res_file"
      echo "SURVIVED" >"$st_file"
    else
      if grep -q "\[violation\]" "$out_file"; then
        echo "[KILLED]   $id — $desc" >"$res_file"
        echo "KILLED" >"$st_file"
      else
        {
          echo "BROKEN MUTANT (runtime crash, not violation!): $id"
          cat "$out_file"
        } >"$res_file"
        echo "BROKEN" >"$st_file"
        return 2
      fi
    fi
  else
    local wit="${check_mode#lost_wit:}"
    if "$QUINT_BIN" run --backend=typescript "$mut_file" --invariant="not($wit)" --max-samples=800 --max-steps=45 --seed=0x42 >"$out_file" 2>&1; then
      echo "[KILLED (lost witness $wit)] $id — $desc" >"$res_file"
      echo "KILLED" >"$st_file"
    else
      if grep -q "\[violation\]" "$out_file"; then
        echo "[SURVIVED (witness $wit still reached)] $id — $desc" >"$res_file"
        echo "SURVIVED" >"$st_file"
      else
        {
          echo "BROKEN MUTANT (runtime crash, not violation!): $id"
          cat "$out_file"
        } >"$res_file"
        echo "BROKEN" >"$st_file"
        return 2
      fi
    fi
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
    ACTIVE_PIDS=("${next_pids[@]}")
    ACTIVE_IDS=("${next_ids[@]}")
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

echo "=== Open Lantern Spine 5 (lantern-ops) Mutation Suite (87 Mutants, jobs=$MUTATE_JOBS) ==="

run_mutant "OM01_broadcast_before_wal_commit" \
  "P4: Emit BroadcastOpsFrame immediately on LocalPublishTx before DiskCommitOk" \
  '("commit_effects: Set(BroadcastOpsFrame(op)),\n        })\n        ({ ...node, staged: stg }, Set(PersistOpsDelta))", "commit_effects: Set(),\n        })\n        ({ ...node, staged: stg }, Set(PersistOpsDelta, BroadcastOpsFrame(op)))")'

run_mutant "OM02_partial_tx_on_invalid_atom" \
  "P4: Apply valid atoms of a multi-op OpsTx when another atom in the batch is unauthorized" \
  '("op.atoms.foldl(true, (acc, at) => acc and atom_authorized(r, khubs, op.signer, at))", "op.atoms.foldl(false, (acc, at) => acc or atom_authorized(r, khubs, op.signer, at))")'

run_mutant "OM03_regular_member_closes_others_post" \
  "C1: Allow any regular Flock member to Close another author's board post" \
  '("((signer == c.target_author) or r.coords.contains(signer)) and", "true and")'

run_mutant "OM04_hub_spoofs_member_checkin" \
  "P2: Allow Shelter Hub keys to publish keyed Member Roll Call rows" \
  '("| AtomMemberCheckIn(_) =>\n          // P2: Only keyed Flock members can update Member Roll Call rows; Hubs cannot!\n          r.members.contains(signer)", "| AtomMemberCheckIn(_) =>\n          r.members.union(r.hubs).contains(signer)")' \
  inv 8000:45

run_mutant "OM05_hub_evicts_help_guest_before_safe" \
  "C2 / P5: Overwrite active Help guest slot when a Safe guest slot is available on the same Hub" \
  '("} else if ((r0.status == StatusHelp) and (r1.status != StatusHelp)) {\n        1", "} else if ((r0.status == StatusHelp) and (r1.status != StatusHelp)) {\n        0")'

run_mutant "OM06_hub_block_leaves_guests_unquarantined" \
  "C2 / P6: BlockPeer(hub) fails to quarantine prior [Guest via Hub] rows" \
  '("else if (unhub.contains(g.hub)) TrustQuarantined", "else if (false) TrustQuarantined")'

run_mutant "OM07_carrier_sig_accepted_without_author_sig" \
  "C3 / P2: Trust valid outer carrier signature without verifying inner author_sig_valid" \
  '("op.author_sig_valid and", "true and")'

run_mutant "OM08_backup_restore_skips_incarnation_bump" \
  "C4 / P3: RecoverIncarnation resets local_seq to 0 without incrementing local_inc" \
  '("local_inc: node.committed.local_inc + 1,\n        local_seq: 0,", "local_inc: node.committed.local_inc,\n        local_seq: 0,")'

run_mutant "OM09_wallclock_epoch_overrides_seq" \
  "P3 / C4: Order Member Roll Call by coarse epoch_day instead of clockless (inc, seq)" \
  '("val newer = pair_gt(op.inc, op.seq, cur.inc, cur.seq)", "val newer = op.epoch_day > cur.epoch_day")'

run_mutant "OM10_slot_reuse_overwrites_open_need_over_offer" \
  "C5 / P5: Local slot allocator reuses Open Need slot ahead of Open Offer slot" \
  '("else if (rec.post_kind == PostOffer) 3", "else if (rec.post_kind == PostOffer) 8")'

run_mutant "OM11_stale_usb_open_resurrects_closed_post" \
  "C5 / P1: Incoming AtomOpenPost clears author_closed / coord_closers for its own (slot_inc, slot_seq)" \
  '("        author_closed: if (ver_lt(cur.author_closed, ver)) (0, 0) else cur.author_closed,\n        coord_closers: prune_marks(cur.coord_closers, ver),", "        author_closed: (0, 0),\n        coord_closers: Map(),")' \
  inv 1500:45

run_mutant "OM12_member_block_keeps_answered_vouch" \
  "C6 / P6: Fail to strip blocked members from active Answered responder sets" \
  '("val live_resps = post_responders(rec).exclude(blk)", "val live_resps = post_responders(rec)")' \
  inv 4000:45

run_mutant "OM13_dead_clock_sos_dropped_by_epoch_floor" \
  "C7 / P3: Reject welfare check-ins/posts with dead-RTC epoch_day = 0" \
  '("op.author_sig_valid and", "(op.epoch_day >= 99) and op.author_sig_valid and")' \
  "lost_wit:wit_c7_dead_clock_sos_and_age"

run_mutant "OM14_epoch_spike_unquarantined" \
  "C7: Auto-advance epoch_floor across >30d clock spikes without ConfirmEpochJump" \
  '("else if (observed_epoch <= node.committed.epoch_floor + MAX_EPOCH_STEP_DAYS) {", "else if (true) {")'

# C8 pinned coordinator bulletin (`inv_c8_bulletin_authority`, `P1`).
run_mutant "OM15_non_coordinator_pins_bulletin" \
  "C8 / P2: Allow any Flock member (not only Coordinators) to pin a bulletin" \
  '("r.coords.contains(signer) and (b.lamport >= 1)", "r.members.contains(signer) and (b.lamport >= 1)")'

run_mutant "OM16_blocked_coordinator_bulletin_still_pinned" \
  "C8 / P6: Keep showing a blocked Coordinator's bulletin" \
  '("val live_bulletin_authors = st.bulletins.keys().exclude(out)", "val live_bulletin_authors = st.bulletins.keys()")'

run_mutant "OM17_stale_bulletin_overwrites_register" \
  "C8 / C4: Older (inc, seq) bulletin from the same Coordinator overwrites a newer one" \
  '("pair_gt(op.inc, op.seq, store.bulletins.get(op.signer).inc, store.bulletins.get(op.signer).seq)", "true")' \
  inv 3000:45

run_mutant "OM18_oldest_bulletin_wins" \
  "C8: Project the lowest (lamport, coord_rank) bulletin instead of the newest" \
  '("(b == a) or bulletin_beats(st.bulletins.get(a).lamport, a, st.bulletins.get(b).lamport, b)", "(b == a) or bulletin_beats(st.bulletins.get(b).lamport, b, st.bulletins.get(a).lamport, a)")'

run_mutant "OM19_clear_falls_back_to_older_bulletin" \
  "C8: A winning clear falls back to an older non-empty bulletin instead of hiding it" \
  '("val live_bulletin_authors = st.bulletins.keys().exclude(out)", "val live_bulletin_authors = st.bulletins.keys().exclude(out).filter(a => st.bulletins.get(a).msg != \"\")")' \
  inv 8000:45

# C15 slot-wide guest dismissal: arrival order (`P1`) & blocked-coordinator strip (`C6`).
run_mutant "OM20_ooo_slot_dismiss_dropped" \
  "C15 / P1: Drop DismissQuarantined when arriving before GuestCheckIn instead of pre-staging" \
  '("{ ...store, roll_call: store.roll_call.put(subj, { ...cur, dismissed_by: cur.dismissed_by.union(Set(op.signer)) }) }", "if (not(store.roll_call.keys().contains(subj))) store else { ...store, roll_call: store.roll_call.put(subj, { ...cur, dismissed_by: cur.dismissed_by.union(Set(op.signer)) }) }")' \
  inv 16000:45

run_mutant "OM21_blocked_coord_slot_dismiss_keeps_counting" \
  "C15 / C6: Keep counting a blocked Coordinator's slot-wide dismissal" \
  '("val slot_dismissed = unhub.contains(r.signer) and (r.dismissed_by.exclude(out).size() > 0)", "val slot_dismissed = unhub.contains(r.signer) and (r.dismissed_by.size() > 0)")' \
  inv 1500:45

# D14 Post-Quantum Burn (`0x25`) & Strict PQ-PSK Channel MAC (`0x26`) safety mutants.
run_mutant "OM22_pq_burn_wrong_preimage_blocks" \
  "D14 / PQ-1: Accept invalid 32-byte PQ burn preimage (DoS revocation bug)" \
  '("if (not(verify_pq_burn(node.committed.self_burn_commits, target, preimage)))", "if (false)")' \
  inv 1000:45

run_mutant "OM23_pq_burn_skips_wal_persist" \
  "D14 / P4: Emit BroadcastPqBurn immediately on ReceivePqBurn before DiskCommitOk" \
  '("({ ...node, blocked_latch: next_blk, staged: next_pq_staged }, Set(PersistOpsDelta))", "({ ...node, blocked_latch: next_blk, staged: next_pq_staged }, Set(PersistOpsDelta, BroadcastPqBurn(target)))")' \
  inv 1000:45

run_mutant "OM24_strict_pq_mac_downgrades_to_bare" \
  "D14 / PQ-2: Allow bare 0x21 frame under StrictPqMac when Quantum Forger holds valid Ed25519 sig" \
  '("if (node.strict_pq_mac and not(pq_mac_valid))", "if (false)")' \
  inv 1000:45

run_mutant "OM25_pq_burn_not_replicated_to_island" \
  "D14 / P1+P7: Fail to replicate committed pq_burn_proofs across island anti-entropy sync" \
  '("sender.committed.pq_burn_proofs.keys().exclude(peer_known_burns)", "Set()")' \
  inv 1500:45

# Spine 5 Hardening (`F-01` equivocation + compaction, `F-05` version-bound guest disposition, `F-06` self-excluding Lamport recovery).
run_mutant "OM26_compact_drops_winning_equivocation_tx" \
  "F-01 / P1+P7: compact_op_log ignores winning payload match on equal (inc, seq) equivocation" \
  '("val payload_ok = atom_payload_matches_winner(store, op, atom)", "val payload_ok = true")' \
  inv 1000:45

run_mutant "OM27_dismiss_poisons_reused_guest_slot" \
  "F-05 / C2+P1: Newer (inc, seq) AtomGuestCheckIn inherits prior occupant ver_dismissed_by on slot reuse" \
  '("ver_dismissed_by: prune_marks(cur.ver_dismissed_by, (op.inc, op.seq)),", "ver_dismissed_by: cur.ver_dismissed_by.keys().mapBy(c => (op.inc, op.seq)),")' \
  inv 1000:45

run_mutant "OM28_blocked_coord_dismiss_stays_hidden" \
  "F-05 / C6+P6: project_view forgets .exclude(blk) on ver_dismissed_by after Coordinator BlockPeer" \
  '("row_has_body(r) and (row_dismissed(r).exclude(out).size() == 0)", "row_has_body(r) and (row_dismissed(r).size() == 0)")' \
  inv 1500:45

run_mutant "OM29_bulletin_equal_seq_order_dependent" \
  "F-01 / C8+P1: AtomSetBulletin overwrites equal (inc, seq) unconditionally by arrival order" \
  '("bulletin_equiv_beats(sb.lamport, sb.msg, store.bulletins.get(op.signer).lamport, store.bulletins.get(op.signer).msg)", "true")' \
  inv 1000:45

run_mutant "OM30_lamport_self_pin_blocks_honest_recovery" \
  "F-06 / C8+C9: next_bulletin_lamport_for includes self register and wedges recovery at MAX_LAMPORT after BlockPeer" \
  '("val others = store.bulletins.keys().exclude(sidelined(r)).filter(a => a != coord)", "val others = store.bulletins.keys().exclude(sidelined(r))")' \
  inv 1500:45

# Group A — WAL & Disk-Fault Rollback (`P4`, `P6`).
run_mutant "OM31_disk_fail_commits_staged_store" \
  "P4: DiskCommitFail applies staged sd.next_store to committed instead of rolling back" \
  '("({ ...node, staged: StagedOpsNone }, Set(EmitOpsAlarm(\"DiskCommitFailed\")))", "({ ...node, committed: sd.next_store, staged: StagedOpsNone }, Set(EmitOpsAlarm(\"DiskCommitFailed\")))")' \
  inv 1000:45

run_mutant "OM32_disk_fail_emits_commit_effects" \
  "P4: DiskCommitFail emits staged sd.commit_effects alongside DiskCommitFailed alarm" \
  '("({ ...node, staged: StagedOpsNone }, Set(EmitOpsAlarm(\"DiskCommitFailed\")))", "({ ...node, staged: StagedOpsNone }, sd.commit_effects.union(Set(EmitOpsAlarm(\"DiskCommitFailed\"))))")' \
  inv 1000:45

run_mutant "OM33_block_peer_unlatches_on_disk_fail" \
  "P6 / F2: BlockPeer fails to latch blocked_latch immediately across DiskCommitFail" \
  '("({ ...node, blocked_latch: next_blk, staged: next_staged }, Set(PersistOpsDelta))", "({ ...node, blocked_latch: node.blocked_latch, staged: next_staged }, Set(PersistOpsDelta))")' \
  inv 1000:45

run_mutant "OM34_block_peer_keeps_staged_ops_from_blocked" \
  "P6 / F2: BlockPeer fails to cancel an in-flight staged delta signed or carried by the newly blocked peer" \
  '("if (sd.signers_used.contains(peer)) StagedOpsNone else StagedOpsDelta(sd)", "StagedOpsDelta(sd)")' \
  inv 1500:45

# Group B — Out-of-Order Post Sentinels & Coordinator Closure (`C1`, `C6`, `P1`).
run_mutant "OM35_ooo_answer_post_dropped" \
  "C1 / P1: Drop AtomMarkAnswered when arriving before AtomOpenPost instead of letting it wait" \
  '("if (ver_lt(ver, post_ver(cur))) {\n            store\n          } else {\n            // C18: never touches the post body or its version.\n            val merged = { ...cur, responders", "if (not(ver == post_ver(cur))) {\n            store\n          } else {\n            val merged = { ...cur, responders")' \
  inv 1500:45

run_mutant "OM36_ooo_close_post_dropped" \
  "C1 / P1: Drop AtomClosePost when arriving before AtomOpenPost instead of letting it wait" \
  '("if (ver_lt(ver, post_ver(cur))) {\n            store\n          } else {\n            val merged = {\n              ...cur,\n              author_closed:", "if (not(ver == post_ver(cur))) {\n            store\n          } else {\n            val merged = {\n              ...cur,\n              author_closed:")' \
  inv 1500:45

run_mutant "OM37_blocked_coord_close_stays_closed" \
  "C6 / P6: project_view forgets .exclude(blk) on coord_closers so a blocked Coordinator's close keeps post Closed" \
  '("val live_coords = post_coord_closers(rec).exclude(out)", "val live_coords = post_coord_closers(rec)")' \
  inv 8000:45

# Group C — Blob Pins (`C6`, `P2`, `P6`).
run_mutant "OM38_blocked_pinner_blob_stays_active" \
  "C6 / P6: project_view forgets .exclude(blk) on blob_pins pinners so a blocked member's pin stays Verified" \
  '("val live_pinners = pinners.exclude(blk)", "val live_pinners = pinners")' \
  inv 1500:45

run_mutant "OM39_hub_allowed_to_pin_blob" \
  "P2: atom_authorized allows Shelter Hubs (ALL_PRINCIPALS) instead of keyed MEMBERS to pin blobs" \
  '("| AtomPinBlob(b) =>\n          r.members.contains(signer) and KNOWN_BLOBS.contains(b.blob_id)", "| AtomPinBlob(b) =>\n          r.members.union(r.hubs).contains(signer) and KNOWN_BLOBS.contains(b.blob_id)")' \
  inv 1000:45

run_mutant "OM40_compact_drops_live_blob_pin" \
  "F-01 / P1: atom_supports_fact omits FactBlobPin so compact_op_log drops live blob-pin witnesses" \
  '("Set(FactBlobPin({ blob_id: b.blob_id, pinner: op.signer }))", "Set()")' \
  inv 1000:45

# Group D — Carrier & Anti-Entropy Isolation (`C3`, `C6`, `P2`, `P6`).
run_mutant "OM41_blocked_carrier_batch_accepted" \
  "C3 / P6: ReceiveOpsBatch omits the revoked check on the outer carrier (any known carrier accepted)" \
  '("} else if (not(carrier_sig_valid) or not(live_principal(node_roster(node), carrier))) {", "} else if (not(carrier_sig_valid) or not(node_roster(node).members.union(node_roster(node).hubs).contains(carrier))) {")' \
  inv 1500:45

run_mutant "OM42_blocked_self_can_publish" \
  "P6: LocalPublishTx ignores the self revocation (both the blocked_latch check and the revoked-signer validation) so a locally blocked node still stages ops" \
  '("    if (node.staged != StagedOpsNone or node.blocked_latch.contains(node.self_id)) {\n      (node, Set())\n    } else {\n      val next_seq = node.committed.local_seq + 1\n      val op: SignedCanonicalOp = {\n        op_id: op_id,\n        signer: node.self_id,\n        inc: node.committed.local_inc,\n        seq: next_seq,\n        epoch_day: epoch_day,\n        atoms: atoms,\n        author_sig_valid: true,\n      }\n      val r = node_roster(node)", "    if (node.staged != StagedOpsNone) {\n      (node, Set())\n    } else {\n      val next_seq = node.committed.local_seq + 1\n      val op: SignedCanonicalOp = {\n        op_id: op_id,\n        signer: node.self_id,\n        inc: node.committed.local_inc,\n        seq: next_seq,\n        epoch_day: epoch_day,\n        atoms: atoms,\n        author_sig_valid: true,\n      }\n      val r = { ...node_roster(node), revoked: node_roster(node).revoked.exclude(Set(node.self_id)) }")' \
  inv 1500:45

run_mutant "OM43_anti_entropy_leaks_blocked_signer" \
  "P6 / P7: compact_op_log omits the revoked filter on op.signer and retains revoked signers' live facts" \
  '(".filter(op => not(revoked.contains(op.signer)))", "")' \
  inv 1500:45

# ---------------------------------------------------------------------------
# D15 / D16 lineage-bound roster (OM44+)
# ---------------------------------------------------------------------------

run_mutant "OM44_burned_voucher_edges_still_count" \
  "D15 / P6: effective roster keeps a blocked or PQ-burned voucher's edges, so its vouched peers stay live" \
  '("not(blocked.contains(e.voucher)) and r.coords.contains(e.voucher) and", "r.coords.contains(e.voucher) and")'

run_mutant "OM45_lineage_lost_voucher_edges_still_count" \
  "D15: edges of a voucher that is no longer an effective coordinator still grant membership (no transitive cut)" \
  '("not(blocked.contains(e.voucher)) and r.coords.contains(e.voucher) and", "not(blocked.contains(e.voucher)) and")'

run_mutant "OM46_cap_evicted_residue_not_revoked" \
  "D15 / P2 / P6: revoked set covers edge endpoints only, so a cap-evicted peer's residue stays Verified" \
  '("{ ...fix, revoked: blocked.union(VOUCH_CANDIDATES.union(endpoints).exclude(known)) }", "{ ...fix, revoked: blocked.union(endpoints.exclude(known)) }")'

run_mutant "OM47_revoked_is_blocked_latch_only" \
  "D15 / P6: revoked set ignores lineage loss entirely (blocked_latch only)" \
  '("{ ...fix, revoked: blocked.union(VOUCH_CANDIDATES.union(endpoints).exclude(known)) }", "{ ...fix, revoked: blocked }")'

run_mutant "OM48_duplicate_vouch_latest_wins" \
  "D15 / P1: duplicate (voucher, peer) join keeps the latest arrival instead of the greater encoding (order-dependent)" \
  '("if (same.exists(e => vouch_enc_rank(e) >= vouch_enc_rank(v))) edges", "if (same.contains(v)) edges")'

run_mutant "OM49_vouch_cap_keeps_first_arrivals" \
  "D15 / P1 / P5: per-voucher cap keeps the first arrivals instead of the lowest PeerIds (order-dependent)" \
  '("val kept = outs.filter(e =>\n      outs.filter(o => peer_rank(o.peer) < peer_rank(e.peer)).size() < MAX_ROSTER_VOUCHES_PER_VOUCHER\n    )", "val kept = if (outs.size() > MAX_ROSTER_VOUCHES_PER_VOUCHER) outs.exclude(Set(v)) else outs")'

run_mutant "OM50_repair_leaks_lineage_revoked_signer" \
  "D15 / P7: anti-entropy repair filters blocked_latch instead of the lineage-revoked set" \
  '("      .filter(op => not(r.revoked.contains(op.signer)) and not(op_dormant(op, sender.committed, sender.blocked_latch, r)))", "      .filter(op => not(sender.blocked_latch.contains(op.signer)))")'

run_mutant "OM51_compaction_purges_peers_without_lineage" \
  "C19 / D15: compaction purges ops of peers that only lost their lineage, so a re-vouch leaves rows no node can pass on" \
  '("{ ...store, op_log: kept_ops.union(dormant_ops) }", "{ ...store, op_log: kept_ops }")'

run_mutant "OM52_vouch_verified_against_anchors_only" \
  "D15: vouches verify only against anchored coordinators, so a vouched coordinator cannot extend lineage" \
  '("    v.sig_valid and\n    live_coordinator(node_roster(node), v.voucher)\n", "    v.sig_valid and\n    COORDINATORS.exclude(node.blocked_latch).contains(v.voucher)\n")'

run_mutant "OM53_forged_vouch_accepted" \
  "D15 / C3: ReceiveRosterVouch skips Ed25519 verification and stores a forged edge" \
  '("    v.sig_valid and\n    live_coordinator(node_roster(node), v.voucher)\n", "    live_coordinator(node_roster(node), v.voucher)\n")' \
  inv 1500:45

run_mutant "OM54_vouch_commits_without_wal" \
  "D15 / P4: ReceiveRosterVouch writes committed edges directly instead of staging behind PersistOpsDelta" \
  '("        val stg = StagedOpsDelta({\n          next_store: { ...node.committed, roster_vouches: next_edges, self_burn_commits: next_commits },\n          signers_used: Set(),\n          commit_effects: Set(),\n        })\n        ({ ...node, staged: stg }, Set(PersistOpsDelta))", "        ({ ...node, committed: { ...node.committed, roster_vouches: next_edges, self_burn_commits: next_commits } }, Set())")' \
  inv 1500:45

run_mutant "OM55_member_vouch_grants_coordinator" \
  "D15: effective roster ignores the is_coord flag, so any vouched member can vouch further" \
  '("      coords: r.coords.union(live.filter(e => e.is_coord).map(e => e.peer)),", "      coords: r.coords.union(live.map(e => e.peer)),")'

# ---------------------------------------------------------------------------
# C16 burn-commitment provenance (OM56+)
# ---------------------------------------------------------------------------

run_mutant "OM56_second_hand_burn_commit_accepted" \
  "C16: a commitment claimed by another peer's vouch is accepted as the target's own" \
  '("if (v.commit != \"\" and v.voucher == v.peer)", "if (v.commit != \"\")")'

run_mutant "OM57_first_burn_commit_wins" \
  "C16 / P1: only the first self-signed commitment is kept, so a stolen key can disable the genuine code" \
  '("if (v.commit != \"\" and v.voucher == v.peer)", "if (v.commit != \"\" and v.voucher == v.peer and not(node.committed.self_burn_commits.exists(c => c.peer == v.peer)))")'

run_mutant "OM58_burn_commit_dropped_when_edge_is_unchanged" \
  "C16: a self-signed commitment is lost when its vouch does not change the edge set" \
  '("if (next_edges == node.committed.roster_vouches and next_commits == node.committed.self_burn_commits) {", "if (next_edges == node.committed.roster_vouches) {")'

# ---------------------------------------------------------------------------
# C15 guest dispositions (OM59+)
# ---------------------------------------------------------------------------
run_mutant "OM59_keep_inherited_by_next_guest_in_slot" \
  "C15 / C2: a Keep for one guest entry also trusts the next guest in the same slot" \
  '("ver_cleared_by: prune_marks(cur.ver_cleared_by, (op.inc, op.seq)),", "ver_cleared_by: cur.ver_cleared_by.keys().mapBy(c => (op.inc, op.seq)),")' \
  inv 8000:45

run_mutant "OM60_slot_dismiss_lifts_quarantine" \
  "C15: a slot-wide disposition makes a revoked Hub's row look trusted" \
  '("else if (unhub.contains(g.hub)) TrustQuarantined", "else if (unhub.contains(g.hub) and (rec.dismissed_by.size() == 0)) TrustQuarantined")' \
  inv 8000:45

run_mutant "OM61_slot_dismiss_hides_active_hub_rows" \
  "C15 / C2: a slot-wide dismissal hides guests of a Hub that is not revoked" \
  '("val slot_dismissed = unhub.contains(r.signer) and", "val slot_dismissed = true and")' \
  inv 8000:45

# ---------------------------------------------------------------------------
# C18 marks for unseen versions, C19 dormant ops (OM62+)
# ---------------------------------------------------------------------------
run_mutant "OM62_answer_for_unseen_version_replaces_post" \
  "C18 / P1+P6: a MarkAnswered for a version nobody published moves the slot to that version and wipes the post" \
  '("val merged = { ...cur, responders: raise_mark(cur.responders, op.signer, ver) }", "val merged = if (ver_gt(ver, post_ver(cur))) { ...EMPTY_SLOT_REC, slot_inc: ver._1, slot_seq: ver._2, responders: Map(op.signer -> ver) } else { ...cur, responders: raise_mark(cur.responders, op.signer, ver) }")' \
  inv 8000:45

run_mutant "OM63_disposition_for_unseen_version_replaces_guest" \
  "C18 / P1+P6: a SetGuestDisposition for a version nobody published moves the row to that version and wipes the guest" \
  '("val updated: CheckInRecord = {\n              ...cur,", "val base: CheckInRecord = if (ver_gt(ver, row_ver(cur))) { ...empty_row(gd.hub), inc: ver._1, seq: ver._2, dismissed_by: cur.dismissed_by } else cur\n            val updated: CheckInRecord = {\n              ...base,")' \
  inv 8000:45

run_mutant "OM64_waiting_mark_counts_at_once" \
  "C18: a mark counts whatever version it names, so one for an unseen version hides or answers the current entry" \
  '("m.keys().filter(p => m.get(p) == v)", "m.keys()")' \
  inv 8000:45

run_mutant "OM65_stale_marks_kept_on_newer_entry" \
  "C18 / P5+F-05: marks for an older version are not dropped when a newer body arrives" \
  '("m.keys().filter(p => not(ver_lt(m.get(p), v))).mapBy(p => m.get(p))", "m")' \
  inv 8000:45

run_mutant "OM66_compaction_keeps_blocked_signers" \
  "C19 / P6: compaction keeps ops of blocked signers as if they only waited on a lineage" \
  '("val dormant_ops = store.op_log.filter(op => not(blocked.contains(op.signer)) and op_dormant(op, store, blocked, r))", "val dormant_ops = store.op_log.filter(op => op_dormant(op, store, Set(), r))")'

run_mutant "OM67_close_for_unseen_version_replaces_post" \
  "C18 / P1+P6: a coordinator ClosePost for a version nobody published moves the slot to that version" \
  '("val merged = {\n              ...cur,\n              author_closed: if (is_auth and ver_gt(ver, cur.author_closed)) ver else cur.author_closed,", "val base = if (ver_gt(ver, post_ver(cur))) { ...EMPTY_SLOT_REC, slot_inc: ver._1, slot_seq: ver._2 } else cur\n            val merged = {\n              ...base,\n              author_closed: if (is_auth and ver_gt(ver, cur.author_closed)) ver else cur.author_closed,")' \
  inv 8000:45

# ---------------------------------------------------------------------------
# C14 vouches for blocked peers, C20 coordinator marks follow the role (OM68+)
# ---------------------------------------------------------------------------
run_mutant "OM68_vouch_for_blocked_peer_refused" \
  "C14 / P1: a vouch for a blocked peer is refused, so the stored edges depend on whether the block or the vouch came first" \
  '("    v.sig_valid and\n    live_coordinator(node_roster(node), v.voucher)\n", "    v.sig_valid and\n    live_coordinator(node_roster(node), v.voucher) and\n    not(node.blocked_latch.contains(v.peer))\n")'

run_mutant "OM69_demoted_coordinator_close_still_counts" \
  "C20 / P1: a close signed as coordinator keeps counting after the signer is only a member" \
  '("    val out = sidelined(r_eff)", "    val out = blk")'

run_mutant "OM70_demoted_coordinator_op_still_offered" \
  "C20 / P7: an op that acts as coordinator is still offered to other nodes after its signer lost the role" \
  '("    (op_acts_as_coordinator(op) and sidelined(r).contains(op.signer))", "    false")'

run_mutant "OM71_op_atoms_wait_on_different_things" \
  "C21 / P1: an op may mix a coordinator close with a check-in, or answer two authors, so part of it shows on one node and never reaches another" \
  '("    op_one_standing(op) and\n", "")'

run_mutant "OM72_op_may_mark_two_authors" \
  "C21 / P1: an op may mark the entries of two different peers" \
  '("        (atom_marks_entry_of(op.signer, at) == atom_marks_entry_of(op.signer, first)))", "        true)")'

run_mutant "OM73_op_may_mix_roles" \
  "C21 / C20: an op may mix atoms that need the coordinator role with atoms that do not" \
  '("        (atom_needs_coordinator(op.signer, at) == atom_needs_coordinator(op.signer, first)) and\n", "")'

# ---------------------------------------------------------------------------
# H-03 V2 CRDT atoms (`OpenPostV2`, `AssignPost`, `TeamCheckIn`) & vouched Hubs (OM74+)
# ---------------------------------------------------------------------------
run_mutant "OM74_non_coordinator_spoofs_open_post_v2_confirmed" \
  "H-03 / C20: non-coordinator OpenPostV2(confirmed=true) counts as confirmed in projection and tier-7 slot protection" \
  '("    (rec.confirmed and not(out.contains(author))) or", "    rec.confirmed or")'

run_mutant "OM75_slot_reuse_evicts_emergency_before_standard_need" \
  "H-03 / C5+D8: 8-tier slot_reuse_priority evicts Emergency Need before Standard Need" \
  '("        | UrgStandard => 4\n        | UrgUrgent => 5\n        | UrgEmergency => 6", "        | UrgStandard => 6\n        | UrgUrgent => 5\n        | UrgEmergency => 4")'

run_mutant "OM76_slot_reuse_evicts_confirmed_before_emergency_need" \
  "H-03 / C5+D8: 8-tier slot_reuse_priority evicts Confirmed Need before unconfirmed Emergency Need" \
  '("      else if (post_confirmed_live(rec, author, out)) 7", "      else if (post_confirmed_live(rec, author, out)) 5")'

run_mutant "OM77_open_post_v2_equiv_order_dependent" \
  "H-03 / F-01+P1: OpenPostV2 equal-version equivocation overwrites by arrival order instead of post_body_rank" \
  '("    val equal_wins = (ver == post_ver(cur)) and post_equiv_beats(incoming, cur)", "    val equal_wins = (ver == post_ver(cur))")'

run_mutant "OM78_non_coordinator_assigns_post" \
  "H-03 / F5+C20: atom_authorized allows plain non-coordinator members to sign AssignPost" \
  '("          r.coords.contains(signer) and r.members.contains(ap.target_author) and", "          r.members.contains(signer) and r.members.contains(ap.target_author) and")'

run_mutant "OM79_sidelined_coordinator_assign_still_counts" \
  "H-03 / F5+C20+P6: blocked or demoted coordinator AssignPost continues counting in board projection" \
  '("    rec.assignments.keys().exclude(out).filter(c => rec.assignments.get(c).target_ver == post_ver(rec))", "    rec.assignments.keys().filter(c => rec.assignments.get(c).target_ver == post_ver(rec))")'

run_mutant "OM80_assign_lamport_self_pin_wedges_recovery" \
  "H-03 / F5+F-06: next_assign_lamport_for includes self register and wedges at MAX_LAMPORT after rogue coordinator block" \
  '("    val others = post_live_assign_coords(rec, out).filter(c => c != coord)", "    val others = post_live_assign_coords(rec, out)")'

run_mutant "OM81_compact_drops_winning_assign_post" \
  "H-03 / F-01+P1: compact_op_log omits FactBoardAssign and drops winning coordinator AssignPost ops" \
  '("            Set(FactBoardAssign({ author: ap.target_author, slot: ap.slot, coord: op.signer }))", "            Set()")'

run_mutant "OM82_compact_drops_winning_open_post_v2" \
  "H-03 / F-01+P1: compact_op_log omits FactBoardOpen for OpenPostV2 and drops winning V2 posts" \
  '("            Set(FactBoardOpen(bkey))", "            Set()")'

run_mutant "OM83_compact_drops_winning_team_checkin" \
  "H-03 / F-01+P1: compact_op_log omits FactTeamCheckIn and drops live field-team check-in ops" \
  '("            Set(FactTeamCheckIn({ signer: op.signer, slot: tc.slot }))", "            Set()")'

run_mutant "OM84_team_checkin_cross_signer_slot_eviction" \
  "H-03 / P2+P5: TeamCheckIn keys by slot without signer isolation, letting one principal overwrite another's team slot" \
  '("          val tkey: TeamKey = { hub: op.signer, slot: tc.slot }\n          val incoming: TeamRecord = {", "          val tkey: TeamKey = { hub: \"hub1\", slot: tc.slot }\n          val incoming: TeamRecord = {")'

run_mutant "OM85_revoked_team_checkin_stays_verified" \
  "H-03 / P6+C6: revoking a principal leaves its TeamCheckIn projecting TrustVerified instead of TrustQuarantined" \
  '("      val trust = if (blk.contains(tk.hub)) TrustQuarantined else TrustVerified", "      val trust = TrustVerified")'

run_mutant "OM86_vouched_hub_keep_rejected_after_hub_revocation" \
  "D15 / F4+C15: SetGuestDisposition checks effective r.hubs instead of known_hubs, rejecting Keep after vouched Hub revocation" \
  '("          r.coords.contains(signer) and khubs.contains(gd.hub) and GUEST_SLOTS.contains(gd.slot) and", "          r.coords.contains(signer) and r.hubs.contains(gd.hub) and GUEST_SLOTS.contains(gd.slot) and")'

run_mutant "OM87_op_may_mix_hub_and_member_roles" \
  "D15 / C20+C21: op_one_standing allows mixing GuestCheckIn (needs_hub) and MemberCheckIn in one transaction" \
  '("        (atom_needs_hub(at) == atom_needs_hub(first)) and\n", "")'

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
