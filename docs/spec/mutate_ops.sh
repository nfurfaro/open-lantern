#!/usr/bin/env bash
# Open Lantern — Spine 5 (`lantern-ops`) Spec Mutation Suite (`docs/spec/mutate_ops.sh`)
# Strict /spine Phase 5 rules:
# 1. Every mutant MUST pass `quint typecheck` (parse/type/runtime crashes NEVER count as killed).
# 2. A mutant counts as KILLED only on a real `[violation]` of `inv` (or lost `wit_*` witness).

set -euo pipefail

SPEC="docs/spec/ops_spine.qnt"
TMP_DIR="$(mktemp -d /tmp/lantern_quint_ops_mut.XXXXXX)"
trap 'rm -rf "$TMP_DIR"' EXIT

killed=0
survived=0
total=0

run_mutant() {
  local id="$1"
  local desc="$2"
  local py_patch="$3"
  local check_mode="${4:-inv}"
  local budget="${5:-450:35}"
  local samples="${budget%%:*}"
  local steps="${budget##*:}"

  total=$((total + 1))
  local mut_file="$TMP_DIR/${id}.qnt"
  python3 -c "
import sys
s = open('$SPEC').read()
old, new = $py_patch
assert old in s, f'Target string not found for $id: {old!r}'
assert s.count(old) == 1, f'Target string ambiguous ({s.count(old)} matches) for $id'
open('$mut_file', 'w').write(s.replace(old, new, 1))
"

  if ! quint typecheck "$mut_file" >/dev/null 2>&1; then
    echo "BROKEN MUTANT (typecheck failed!): $id — $desc"
    exit 2
  fi

  local out_file="$TMP_DIR/${id}.out"
  if [[ "$check_mode" == "inv" ]]; then
    if quint run --backend=typescript "$mut_file" --invariant=inv --max-samples="$samples" --max-steps="$steps" --seed=0x42 >"$out_file" 2>&1; then
      echo "[SURVIVED] $id — $desc"
      survived=$((survived + 1))
    else
      if grep -q "\[violation\]" "$out_file"; then
        echo "[KILLED]   $id — $desc"
        killed=$((killed + 1))
      else
        echo "BROKEN MUTANT (runtime crash, not violation!): $id"
        cat "$out_file"
        exit 2
      fi
    fi
  else
    local wit="${check_mode#lost_wit:}"
    if quint run --backend=typescript "$mut_file" --invariant="not($wit)" --max-samples=800 --max-steps=45 --seed=0x42 >"$out_file" 2>&1; then
      echo "[KILLED (lost witness $wit)] $id — $desc"
      killed=$((killed + 1))
    else
      echo "[SURVIVED (witness $wit still reached)] $id — $desc"
      survived=$((survived + 1))
    fi
  fi
}

echo "=== Open Lantern Spine 5 (lantern-ops) Mutation Suite (30 Mutants) ==="

run_mutant "OM01_broadcast_before_wal_commit" \
  "P4: Emit BroadcastOpsFrame immediately on LocalPublishTx before DiskCommitOk" \
  '("commit_effects: Set(BroadcastOpsFrame(op)),\n        })\n        ({ ...node, staged: stg }, Set(PersistOpsDelta))", "commit_effects: Set(),\n        })\n        ({ ...node, staged: stg }, Set(PersistOpsDelta, BroadcastOpsFrame(op)))")'

run_mutant "OM02_partial_tx_on_invalid_atom" \
  "P4: Apply valid atoms of a multi-op OpsTx when another atom in the batch is unauthorized" \
  '("op.atoms.foldl(true, (acc, at) => acc and atom_authorized(op.signer, at))", "op.atoms.foldl(false, (acc, at) => acc or atom_authorized(op.signer, at))")'

run_mutant "OM03_regular_member_closes_others_post" \
  "C1: Allow any regular Flock member to Close another author's board post" \
  '("((signer == c.target_author) or COORDINATORS.contains(signer)) and", "true and")'

run_mutant "OM04_hub_spoofs_member_checkin" \
  "P2: Allow Shelter Hub keys to publish keyed Member Roll Call rows" \
  '("| AtomMemberCheckIn(_) =>\n          // P2: Only keyed Flock members can update Member Roll Call rows; Hubs cannot!\n          MEMBERS.contains(signer)", "| AtomMemberCheckIn(_) =>\n          ALL_PRINCIPALS.contains(signer)")'

run_mutant "OM05_hub_evicts_help_guest_before_safe" \
  "C2 / P5: Overwrite active Help guest slot when a Safe guest slot is available on the same Hub" \
  '("} else if ((r0.status == StatusHelp) and (r1.status != StatusHelp)) {\n        1", "} else if ((r0.status == StatusHelp) and (r1.status != StatusHelp)) {\n        0")'

run_mutant "OM06_hub_block_leaves_guests_unquarantined" \
  "C2 / P6: BlockPeer(hub) fails to quarantine prior [Guest via Hub] rows" \
  '("if (blk.contains(g.hub) and (rec.cleared_by.exclude(blk).size() == 0)) TrustQuarantined", "if (false and blk.contains(g.hub) and (rec.cleared_by.exclude(blk).size() == 0)) TrustQuarantined")'

run_mutant "OM07_carrier_sig_accepted_without_author_sig" \
  "C3 / P2: Trust valid outer carrier signature without verifying inner author_sig_valid" \
  '("op.author_sig_valid and", "true and")'

run_mutant "OM08_backup_restore_skips_incarnation_bump" \
  "C4 / P3: RecoverIncarnation resets local_seq to 0 without incrementing local_inc" \
  '("local_inc: node.committed.local_inc + 1,\n        local_seq: 0,", "local_inc: node.committed.local_inc,\n        local_seq: 0,")'

run_mutant "OM09_wallclock_epoch_overrides_seq" \
  "P3 / C4: Order Member Roll Call by coarse epoch_day instead of clockless (inc, seq)" \
  '("// C4 + P3: Strictly lexicographic (inc, seq), NEVER wall-clock epoch_day!\n              if (pair_gt(incoming.inc, incoming.seq, cur.inc, cur.seq)) {", "if (incoming.epoch_day > cur.epoch_day) {")'

run_mutant "OM10_slot_reuse_overwrites_open_need_over_offer" \
  "C5 / P5: Local slot allocator reuses Open Need slot ahead of Open Offer slot" \
  '("else if (rec.post_kind == PostOffer) 3\n      else 4", "else if (rec.post_kind == PostOffer) 5\n      else 4")'

run_mutant "OM11_stale_usb_open_resurrects_closed_post" \
  "C5 / P1: Incoming AtomOpenPost clears author_closed / coord_closers at equal (slot_inc, slot_seq)" \
  '("val merged: PostSlotRecord = {\n              ...cur,\n              has_open_body: true,\n              post_kind: if (take_incoming) op_post.post_kind else cur.post_kind,\n              q_code: if (take_incoming) op_post.q_code else cur.q_code,\n              epoch_day: if (take_incoming) op.epoch_day else cur.epoch_day,\n            }", "val merged: PostSlotRecord = {\n              ...cur,\n              has_open_body: true,\n              post_kind: if (take_incoming) op_post.post_kind else cur.post_kind,\n              q_code: op_post.q_code,\n              epoch_day: op.epoch_day,\n              author_closed: false,\n              coord_closers: Set(),\n            }")'

run_mutant "OM12_member_block_keeps_answered_vouch" \
  "C6 / P6: Fail to strip blocked members from active Answered responder sets" \
  '("val live_resps = rec.responders.exclude(blk)", "val live_resps = rec.responders")' \
  inv 1200:45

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
  '("COORDINATORS.contains(signer) and (b.lamport >= 1)", "MEMBERS.contains(signer) and (b.lamport >= 1)")'

run_mutant "OM16_blocked_coordinator_bulletin_still_pinned" \
  "C8 / P6: Keep showing a blocked Coordinator's bulletin" \
  '("val live_bulletin_authors = st.bulletins.keys().exclude(blk)", "val live_bulletin_authors = st.bulletins.keys()")'

run_mutant "OM17_stale_bulletin_overwrites_register" \
  "C8 / C4: Older (inc, seq) bulletin from the same Coordinator overwrites a newer one" \
  '("pair_gt(op.inc, op.seq, store.bulletins.get(op.signer).inc, store.bulletins.get(op.signer).seq)", "true")' \
  inv 3000:45

run_mutant "OM18_oldest_bulletin_wins" \
  "C8: Project the lowest (lamport, coord_rank) bulletin instead of the newest" \
  '("(b == a) or bulletin_beats(st.bulletins.get(a).lamport, a, st.bulletins.get(b).lamport, b)", "(b == a) or bulletin_beats(st.bulletins.get(b).lamport, b, st.bulletins.get(a).lamport, a)")'

run_mutant "OM19_clear_falls_back_to_older_bulletin" \
  "C8: A winning clear falls back to an older non-empty bulletin instead of hiding it" \
  '("val live_bulletin_authors = st.bulletins.keys().exclude(blk)", "val live_bulletin_authors = st.bulletins.keys().exclude(blk).filter(a => st.bulletins.get(a).msg != \"\")")' \
  inv 3000:45

# C10 out-of-order ClearQuarantine commutativity (`P1`) & blocked-coordinator clear strip (`C6`).
run_mutant "OM20_ooo_clear_quarantine_dropped" \
  "C10 / P1: Drop ClearGuestQuarantine when arriving before GuestCheckIn instead of pre-staging" \
  '("{ ...store, roll_call: store.roll_call.put(subj, pre_clear) }", "store")' \
  inv 1500:45

run_mutant "OM21_blocked_coord_clear_keeps_counting" \
  "C10 / C6: Keep counting a blocked Coordinator's ClearGuestQuarantine vouch" \
  '("if (blk.contains(g.hub) and (rec.cleared_by.exclude(blk).size() == 0)) TrustQuarantined", "if (blk.contains(g.hub) and (rec.cleared_by.size() == 0)) TrustQuarantined")' \
  inv 1500:45

# D14 Post-Quantum Burn (`0x25`) & Strict PQ-PSK Channel MAC (`0x26`) safety mutants.
run_mutant "OM22_pq_burn_wrong_preimage_blocks" \
  "D14 / PQ-1: Accept invalid 32-byte PQ burn preimage (DoS revocation bug)" \
  '("if (not(verify_pq_burn(target, preimage)))", "if (false)")' \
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
  '("cleared_by: cur.cleared_by,\n                  ver_cleared_by: Set(),\n                  ver_dismissed_by: Set(),", "cleared_by: cur.cleared_by,\n                  ver_cleared_by: Set(),\n                  ver_dismissed_by: cur.ver_dismissed_by,")' \
  inv 1000:45

run_mutant "OM28_blocked_coord_dismiss_stays_hidden" \
  "F-05 / C6+P6: project_view forgets .exclude(blk) on ver_dismissed_by after Coordinator BlockPeer" \
  '("r.has_body and (r.ver_dismissed_by.exclude(blk).size() == 0)", "r.has_body and (r.ver_dismissed_by.size() == 0)")' \
  inv 1500:45

run_mutant "OM29_bulletin_equal_seq_order_dependent" \
  "F-01 / C8+P1: AtomSetBulletin overwrites equal (inc, seq) unconditionally by arrival order" \
  '("bulletin_equiv_beats(sb.lamport, sb.msg, store.bulletins.get(op.signer).lamport, store.bulletins.get(op.signer).msg)", "true")' \
  inv 1000:45

run_mutant "OM30_lamport_self_pin_blocks_honest_recovery" \
  "F-06 / C8+C9: next_bulletin_lamport_for includes self register and wedges recovery at MAX_LAMPORT after BlockPeer" \
  '("val others = store.bulletins.keys().exclude(blocked).filter(a => a != coord)", "val others = store.bulletins.keys().exclude(blocked)")' \
  inv 1500:45

echo "=== Summary: $killed / $total killed ($survived survived) ==="
test "$survived" -eq 0
