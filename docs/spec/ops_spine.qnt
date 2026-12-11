// -*- mode: Bluespec; -*-
// Open Lantern — Spine 5 Formal Specification (`lantern-ops`)
// Covers: Commutative CRDT Roll Call & Mutual-Aid Board (`P1`), self-authenticating
// author/hub signatures across forward-secret ferry/repair relays (`P2`, `C3`, `P7`),
// clockless `(incarnation, tx_seq)` ordering with spare-device recovery (`P3`, `C4`),
// all-or-nothing `OpsTx` batches + WAL durability gate (`P4`), per-Hub bounded guest
// slots + quarantine (`P5`, `C2`), per-author bounded monotonic board slots with
// anti-zombie pruning (`C1`, `C5`), revoked-member vouch stripping (`P6`, `C6`),
// and advisory coarse `epoch_day` age/clock-health projection (`C7`).

module ops_spine {

  // ===========================================================================
  // 1. Bounded Constants & Domain Types
  // ===========================================================================

  pure val MEMBERS: Set[str] = Set("ana", "bo", "carol", "dana", "eve")
  pure val COORDINATORS: Set[str] = Set("dana", "eve")
  pure val HUB_RELAYS: Set[str] = Set("hub1", "hub2")
  pure val ALL_PRINCIPALS: Set[str] = MEMBERS.union(HUB_RELAYS)

  pure val GUEST_SLOTS: Set[int] = Set(0, 1)
  pure val POST_SLOTS: Set[int] = Set(0, 1)
  pure val KNOWN_BLOBS: Set[str] = Set("map_v1", "fw_v2")

  pure val MAX_EPOCH_STEP_DAYS: int = 30

  type WelfareStatus =
    | StatusHelp
    | StatusSafe
    | StatusAway

  type PostKind =
    | PostNeed
    | PostOffer

  type PostLifecycleView =
    | LifeOpen
    | LifeAnswered(Set[str])
    | LifeClosed

  type TrustBadge =
    | TrustVerified
    | TrustGuestViaHub
    | TrustQuarantined

  type ClockBadge =
    | ClockUnverified
    | AgeDays(int)

  type SubjectKey =
    | SubjMember(str)
    | SubjGuest({ hub: str, slot: int })

  type CheckInRecord = {
    inc: int,
    seq: int,
    status: WelfareStatus,
    epoch_day: int,
    signer: str,
    cleared_by: Set[str],
  }

  type CheckInView = {
    status: WelfareStatus,
    trust: TrustBadge,
    clock: ClockBadge,
    help_pinned_top: bool,
  }

  type BoardKey = {
    author: str,
    slot: int,
  }

  type PostSlotRecord = {
    slot_inc: int,
    slot_seq: int,
    has_open_body: bool,
    post_kind: PostKind,
    q_code: int,
    epoch_day: int,
    responders: Set[str],
    author_closed: bool,
    coord_closers: Set[str],
  }

  type PostView = {
    post_kind: PostKind,
    q_code: int,
    lifecycle: PostLifecycleView,
    trust: TrustBadge,
    clock: ClockBadge,
    unanswered_need_top: bool,
  }

  type BlobPinView = {
    active_pinners: Set[str],
    trust: TrustBadge,
  }

  // C8: Per-coordinator pinned-bulletin register (`msg == ""` means cleared).
  type BulletinRecord = {
    inc: int,
    seq: int,
    lamport: int,
    msg: str,
  }

  type BulletinView =
    | NoBulletin
    | Pinned({ author: str, lamport: int, msg: str })

  type OpsAtom =
    | AtomMemberCheckIn({ status: WelfareStatus })
    | AtomGuestCheckIn({ slot: int, status: WelfareStatus })
    | AtomOpenPost({ slot: int, slot_inc: int, slot_seq: int, post_kind: PostKind, q_code: int })
    | AtomMarkAnswered({ target_author: str, slot: int, slot_inc: int, slot_seq: int })
    | AtomClosePost({ target_author: str, slot: int, slot_inc: int, slot_seq: int })
    | AtomPinBlob({ blob_id: str })
    | AtomClearGuestQuarantine({ hub: str, slot: int })
    | AtomSetBulletin({ lamport: int, msg: str })

  type SignedCanonicalOp = {
    op_id: str,
    signer: str,
    inc: int,
    seq: int,
    epoch_day: int,
    atoms: List[OpsAtom],
    author_sig_valid: bool,
  }

  type OpsEffect =
    | PersistOpsDelta
    | BroadcastOpsFrame(SignedCanonicalOp)
    | BroadcastPqBurn(str)
    | SendRepairBatch(Set[SignedCanonicalOp])
    | EmitOpsAlarm(str)

  type CommittedOpsStore = {
    epoch_floor: int,
    local_inc: int,
    local_seq: int,
    roll_call: SubjectKey -> CheckInRecord,
    board: BoardKey -> PostSlotRecord,
    blob_pins: str -> Set[str],
    bulletins: str -> BulletinRecord,
    pq_burn_proofs: str -> str,
    op_log: Set[SignedCanonicalOp],
  }

  type StagedOps =
    | StagedOpsNone
    | StagedOpsDelta({
        next_store: CommittedOpsStore,
        signers_used: Set[str],
        commit_effects: Set[OpsEffect],
      })

  type NodeState = {
    self_id: str,
    strict_pq_mac: bool,
    committed: CommittedOpsStore,
    blocked_latch: Set[str],
    staged: StagedOps,
  }

  type D14Observers = {
    pq_burn_wrong_preimage_bug_seen: bool,
    quantum_forger_accepted_bug_seen: bool,
    pq_burn_sync_missed_bug_seen: bool,
    seen_pq_burn_replicated: bool,
    seen_quantum_forger_blocked: bool,
  }

  // D14: Public registered 32-byte PQ burn commitments (write-once per principal)
  // and their matching offline cold preimages (never stored in online field vaults).
  pure val PQ_BURN_COMMITS: str -> str = Map(
    "hub1" -> "commit_hub1",
    "hub2" -> "commit_hub2",
  )

  pure def derive_pq_burn_commit(target: str, preimage: str): str =
    if (target == "hub1" and preimage == "preimage_hub1") "commit_hub1"
    else if (target == "hub2" and preimage == "preimage_hub2") "commit_hub2"
    else "mismatch"

  pure def verify_pq_burn(target: str, preimage: str): bool =
    PQ_BURN_COMMITS.keys().contains(target) and
    (derive_pq_burn_commit(target, preimage) == PQ_BURN_COMMITS.get(target))

  type ProjectedView = {
    roll_call_view: SubjectKey -> CheckInView,
    board_view: BoardKey -> PostView,
    blob_view: str -> BlobPinView,
    bulletin: BulletinView,
  }

  // ===========================================================================
  // 2. Pure Lattice & Ordering Helpers
  // ===========================================================================

  pure def max_int(a: int, b: int): int =
    if (a >= b) a else b

  pure def pair_gt(i1: int, s1: int, i2: int, s2: int): bool =
    (i1 > i2) or ((i1 == i2) and (s1 > s2))

  pure def pair_lt(i1: int, s1: int, i2: int, s2: int): bool =
    (i1 < i2) or ((i1 == i2) and (s1 < s2))

  pure def status_rank(st: WelfareStatus): int =
    match st {
      | StatusHelp => 3
      | StatusSafe => 2
      | StatusAway => 1
    }

  pure def join_status_tie(a: WelfareStatus, b: WelfareStatus): WelfareStatus =
    if (status_rank(a) >= status_rank(b)) a else b

  pure def kind_rank(k: PostKind): int =
    match k {
      | PostNeed => 2
      | PostOffer => 1
    }

  pure def join_kind_tie(a: PostKind, b: PostKind): PostKind =
    if (kind_rank(a) >= kind_rank(b)) a else b

  // C8: Deterministic coordinator tie-break for equal Lamport counters. Mirrors Rust's
  // `PeerId` byte order for the conformance key bank (asserted in `ops_spine_itf.rs`).
  pure def coord_rank(c: str): int =
    if (c == "dana") 1 else if (c == "eve") 2 else 0

  // C8: `(l1, a1)` strictly beats `(l2, a2)` in `(lamport, coord_rank)` order.
  pure def bulletin_beats(l1: int, a1: str, l2: int, a2: str): bool =
    (l1 > l2) or ((l1 == l2) and (coord_rank(a1) > coord_rank(a2)))

  // C8 (invariant helper): `a` beats every other register in `live`.
  pure def bulletin_is_newest(bulletins: str -> BulletinRecord, live: Set[str], a: str): bool =
    live.forall(b =>
      (b == a) or bulletin_beats(bulletins.get(a).lamport, a, bulletins.get(b).lamport, b)
    )

  pure def op_sets_bulletin(op: SignedCanonicalOp): bool =
    op.atoms.foldl(false, (acc, at) => acc or match at {
      | AtomSetBulletin(_) => true
      | _ => false
    })

  // C7: Advisory coarse date projection (never drops check-ins/posts!).
  pure def project_clock(epoch_day: int, epoch_floor: int): ClockBadge =
    if ((epoch_day <= 0) or (epoch_day > epoch_floor + 1)) {
      ClockUnverified
    } else {
      AgeDays(max_int(0, epoch_floor - epoch_day))
    }

  // C2 + C6: Pure projection of Roll Call, Board, and Blob Pins accounting for `blocked_latch`.
  pure def project_view(node: NodeState): ProjectedView = {
    val st = node.committed
    val blk = node.blocked_latch

    val rc_keys = st.roll_call.keys().filter(subj => st.roll_call.get(subj).inc > 0)
    val rc_view = rc_keys.mapBy(subj => {
      val rec = st.roll_call.get(subj)
      val trust = match subj {
        | SubjMember(p) =>
            if (blk.contains(p)) TrustQuarantined else TrustVerified
        | SubjGuest(g) =>
            if (blk.contains(g.hub) and (rec.cleared_by.exclude(blk).size() == 0)) TrustQuarantined
            else TrustGuestViaHub
      }
      val clk = project_clock(rec.epoch_day, st.epoch_floor)
      {
        status: rec.status,
        trust: trust,
        clock: clk,
        help_pinned_top: (rec.status == StatusHelp) and (trust != TrustQuarantined),
      }
    })

    val bd_keys = st.board.keys().filter(k => st.board.get(k).has_open_body)
    val bd_view = bd_keys.mapBy(k => {
      val rec = st.board.get(k)
      // C6: Strip blocked peers from active Answered and third-party Coordinator Close sets!
      val live_coords = rec.coord_closers.exclude(blk)
      val live_resps = rec.responders.exclude(blk)
      val is_closed = rec.author_closed or (live_coords.size() > 0)
      val life =
        if (is_closed) LifeClosed
        else if (live_resps.size() > 0) LifeAnswered(live_resps)
        else LifeOpen
      val trust = if (blk.contains(k.author)) TrustQuarantined else TrustVerified
      {
        post_kind: rec.post_kind,
        q_code: rec.q_code,
        lifecycle: life,
        trust: trust,
        clock: project_clock(rec.epoch_day, st.epoch_floor),
        unanswered_need_top: (rec.post_kind == PostNeed) and (life == LifeOpen) and (trust == TrustVerified),
      }
    })

    val bp_view = st.blob_pins.keys().mapBy(bid => {
      val pinners = st.blob_pins.get(bid)
      val live_pinners = pinners.exclude(blk)
      {
        active_pinners: live_pinners,
        trust: if (live_pinners.size() > 0) TrustVerified else TrustQuarantined,
      }
    })

    // C8 + C6: The newest `(lamport, coord_rank)` register among UNBLOCKED coordinators wins;
    // a winning cleared register shows nothing (no fallback to an older bulletin).
    val live_bulletin_authors = st.bulletins.keys().exclude(blk)
    val bulletin_winners = live_bulletin_authors.filter(a =>
      live_bulletin_authors.forall(b =>
        (b == a) or bulletin_beats(st.bulletins.get(a).lamport, a, st.bulletins.get(b).lamport, b)
      )
    )
    val bl_view = bulletin_winners.fold(NoBulletin, (acc, a) => {
      val r = st.bulletins.get(a)
      if (r.msg == "") NoBulletin else Pinned({ author: a, lamport: r.lamport, msg: r.msg })
    })

    {
      roll_call_view: rc_view,
      board_view: bd_view,
      blob_view: bp_view,
      bulletin: bl_view,
    }
  }

  // ===========================================================================
  // 3. Atomic Validation & Commutative State Fold (`P1`–`P6`, `C1`–`C7`)
  // ===========================================================================

  // Validate a single atom for `signer`. If ANY atom in `op.atoms` fails, the
  // entire `SignedCanonicalOp` is rejected all-or-nothing (`P4`).
  pure def atom_authorized(signer: str, atom: OpsAtom): bool =
    match atom {
      | AtomMemberCheckIn(_) =>
          // P2: Only keyed Flock members can update Member Roll Call rows; Hubs cannot!
          MEMBERS.contains(signer)
      | AtomGuestCheckIn(g) =>
          // C2: Only configured Shelter Hubs can publish bounded Guest slots!
          HUB_RELAYS.contains(signer) and GUEST_SLOTS.contains(g.slot)
      | AtomOpenPost(p) =>
          MEMBERS.contains(signer) and POST_SLOTS.contains(p.slot) and (p.slot_inc >= 1) and (p.slot_seq >= 1)
      | AtomMarkAnswered(a) =>
          // C1: Any Flock member can mark Answered; Hubs/guests cannot!
          MEMBERS.contains(signer) and MEMBERS.contains(a.target_author) and POST_SLOTS.contains(a.slot) and (a.slot_inc >= 1) and (a.slot_seq >= 1)
      | AtomClosePost(c) =>
          // C1: ONLY the post's author OR a designated Shelter Coordinator can Close!
          MEMBERS.contains(signer) and MEMBERS.contains(c.target_author) and
          ((signer == c.target_author) or COORDINATORS.contains(signer)) and
          POST_SLOTS.contains(c.slot) and (c.slot_inc >= 1) and (c.slot_seq >= 1)
      | AtomPinBlob(b) =>
          MEMBERS.contains(signer) and KNOWN_BLOBS.contains(b.blob_id)
      | AtomClearGuestQuarantine(cq) =>
          COORDINATORS.contains(signer) and HUB_RELAYS.contains(cq.hub) and GUEST_SLOTS.contains(cq.slot)
      | AtomSetBulletin(b) =>
          // C8: ONLY designated Coordinators can pin or clear the bulletin!
          COORDINATORS.contains(signer) and (b.lamport >= 1)
    }

  pure def op_valid_for_node(blocked: Set[str], op: SignedCanonicalOp): bool =
    // C3 + P2 + P6: Require valid inner author/hub signature, known principal, unblocked signer,
    // positive (inc, seq), and EVERY atom in the transaction valid (`P4` all-or-nothing!).
    op.author_sig_valid and
    ALL_PRINCIPALS.contains(op.signer) and
    not(blocked.contains(op.signer)) and
    (op.inc >= 1) and
    (op.seq >= 1) and
    (op.atoms.length() >= 1) and
    op.atoms.foldl(true, (acc, at) => acc and atom_authorized(op.signer, at))

  pure val EMPTY_SLOT_REC: PostSlotRecord = {
    slot_inc: 0,
    slot_seq: 0,
    has_open_body: false,
    post_kind: PostOffer,
    q_code: 0,
    epoch_day: 0,
    responders: Set(),
    author_closed: false,
    coord_closers: Set(),
  }

  pure def apply_atom(store: CommittedOpsStore, op: SignedCanonicalOp, atom: OpsAtom): CommittedOpsStore =
    match atom {
      | AtomMemberCheckIn(mc) => {
          val subj = SubjMember(op.signer)
          val incoming: CheckInRecord = {
            inc: op.inc,
            seq: op.seq,
            status: mc.status,
            epoch_day: op.epoch_day,
            signer: op.signer,
            cleared_by: Set(),
          }
          val next_rc =
            if (not(store.roll_call.keys().contains(subj))) {
              store.roll_call.put(subj, incoming)
            } else {
              val cur = store.roll_call.get(subj)
              // C4 + P3: Strictly lexicographic (inc, seq), NEVER wall-clock epoch_day!
              if (pair_gt(incoming.inc, incoming.seq, cur.inc, cur.seq)) {
                store.roll_call.put(subj, incoming)
              } else if ((incoming.inc == cur.inc) and (incoming.seq == cur.seq)) {
                val merged = {
                  ...cur,
                  status: join_status_tie(cur.status, incoming.status),
                  epoch_day: max_int(cur.epoch_day, incoming.epoch_day),
                }
                store.roll_call.put(subj, merged)
              } else {
                store.roll_call
              }
            }
          { ...store, roll_call: next_rc }
        }

      | AtomGuestCheckIn(gc) => {
          val subj = SubjGuest({ hub: op.signer, slot: gc.slot })
          val incoming: CheckInRecord = {
            inc: op.inc,
            seq: op.seq,
            status: gc.status,
            epoch_day: op.epoch_day,
            signer: op.signer,
            cleared_by: Set(),
          }
          val next_rc =
            if (not(store.roll_call.keys().contains(subj))) {
              store.roll_call.put(subj, incoming)
            } else {
              val cur = store.roll_call.get(subj)
              if (pair_gt(incoming.inc, incoming.seq, cur.inc, cur.seq)) {
                store.roll_call.put(subj, { ...incoming, cleared_by: cur.cleared_by })
              } else if ((incoming.inc == cur.inc) and (incoming.seq == cur.seq)) {
                val merged = {
                  ...cur,
                  status: join_status_tie(cur.status, incoming.status),
                  epoch_day: max_int(cur.epoch_day, incoming.epoch_day),
                  cleared_by: cur.cleared_by,
                }
                store.roll_call.put(subj, merged)
              } else {
                store.roll_call
              }
            }
          { ...store, roll_call: next_rc }
        }

      | AtomOpenPost(op_post) => {
          val bkey: BoardKey = { author: op.signer, slot: op_post.slot }
          val cur = if (store.board.keys().contains(bkey)) store.board.get(bkey) else EMPTY_SLOT_REC
          // C5: Anti-zombie monotonic slot lattice!
          if (pair_lt(op_post.slot_inc, op_post.slot_seq, cur.slot_inc, cur.slot_seq)) {
            store
          } else if (pair_gt(op_post.slot_inc, op_post.slot_seq, cur.slot_inc, cur.slot_seq)) {
            val fresh: PostSlotRecord = {
              slot_inc: op_post.slot_inc,
              slot_seq: op_post.slot_seq,
              has_open_body: true,
              post_kind: op_post.post_kind,
              q_code: op_post.q_code,
              epoch_day: op.epoch_day,
              responders: Set(),
              author_closed: false,
              coord_closers: Set(),
            }
            { ...store, board: store.board.put(bkey, fresh) }
          } else {
            // Equal (slot_inc, slot_seq): join with any pre-arrived MarkAnswered / Close!
            val merged_kind =
              if (cur.has_open_body) join_kind_tie(cur.post_kind, op_post.post_kind)
              else op_post.post_kind
            val merged: PostSlotRecord = {
              ...cur,
              has_open_body: true,
              post_kind: merged_kind,
              q_code: if (cur.has_open_body) max_int(cur.q_code, op_post.q_code) else op_post.q_code,
              epoch_day: if (cur.has_open_body) max_int(cur.epoch_day, op.epoch_day) else op.epoch_day,
            }
            { ...store, board: store.board.put(bkey, merged) }
          }
        }

      | AtomMarkAnswered(ans) => {
          val bkey: BoardKey = { author: ans.target_author, slot: ans.slot }
          val cur = if (store.board.keys().contains(bkey)) store.board.get(bkey) else EMPTY_SLOT_REC
          if (pair_lt(ans.slot_inc, ans.slot_seq, cur.slot_inc, cur.slot_seq)) {
            store
          } else if (pair_gt(ans.slot_inc, ans.slot_seq, cur.slot_inc, cur.slot_seq)) {
            val pre_ans: PostSlotRecord = {
              ...EMPTY_SLOT_REC,
              slot_inc: ans.slot_inc,
              slot_seq: ans.slot_seq,
              responders: Set(op.signer),
            }
            { ...store, board: store.board.put(bkey, pre_ans) }
          } else {
            val merged = { ...cur, responders: cur.responders.union(Set(op.signer)) }
            { ...store, board: store.board.put(bkey, merged) }
          }
        }

      | AtomClosePost(cl) => {
          val bkey: BoardKey = { author: cl.target_author, slot: cl.slot }
          val cur = if (store.board.keys().contains(bkey)) store.board.get(bkey) else EMPTY_SLOT_REC
          val is_auth = (op.signer == cl.target_author)
          if (pair_lt(cl.slot_inc, cl.slot_seq, cur.slot_inc, cur.slot_seq)) {
            store
          } else if (pair_gt(cl.slot_inc, cl.slot_seq, cur.slot_inc, cur.slot_seq)) {
            val pre_cl: PostSlotRecord = {
              ...EMPTY_SLOT_REC,
              slot_inc: cl.slot_inc,
              slot_seq: cl.slot_seq,
              author_closed: is_auth,
              coord_closers: if (is_auth) Set() else Set(op.signer),
            }
            { ...store, board: store.board.put(bkey, pre_cl) }
          } else {
            val merged = {
              ...cur,
              author_closed: cur.author_closed or is_auth,
              coord_closers: if (is_auth) cur.coord_closers else cur.coord_closers.union(Set(op.signer)),
            }
            { ...store, board: store.board.put(bkey, merged) }
          }
        }

      | AtomPinBlob(pb) => {
          val cur_p = if (store.blob_pins.keys().contains(pb.blob_id)) store.blob_pins.get(pb.blob_id) else Set()
          { ...store, blob_pins: store.blob_pins.put(pb.blob_id, cur_p.union(Set(op.signer))) }
        }

      | AtomClearGuestQuarantine(cq) => {
          val subj = SubjGuest({ hub: cq.hub, slot: cq.slot })
          if (store.roll_call.keys().contains(subj)) {
            val cur = store.roll_call.get(subj)
            { ...store, roll_call: store.roll_call.put(subj, { ...cur, cleared_by: cur.cleared_by.union(Set(op.signer)) }) }
          } else {
            val pre_clear: CheckInRecord = {
              inc: 0,
              seq: 0,
              status: StatusSafe,
              epoch_day: 0,
              signer: cq.hub,
              cleared_by: Set(op.signer),
            }
            { ...store, roll_call: store.roll_call.put(subj, pre_clear) }
          }
        }

      | AtomSetBulletin(sb) => {
          val incoming: BulletinRecord = { inc: op.inc, seq: op.seq, lamport: sb.lamport, msg: sb.msg }
          // C8 + C4: Per-coordinator register replaced only by a strictly newer clockless (inc, seq)!
          val newer =
            not(store.bulletins.keys().contains(op.signer)) or
            pair_gt(op.inc, op.seq, store.bulletins.get(op.signer).inc, store.bulletins.get(op.signer).seq)
          if (newer) {
            { ...store, bulletins: store.bulletins.put(op.signer, incoming) }
          } else {
            store
          }
        }
    }

  // Apply one validated `SignedCanonicalOp` atomically (`P4`) + C4 high-water auto-bump check.
  pure def apply_canonical_op(self_id: str, blocked: Set[str], store: CommittedOpsStore, op: SignedCanonicalOp): CommittedOpsStore =
    if (not(op_valid_for_node(blocked, op))) {
      store
    } else {
      val folded = op.atoms.foldl(store, (acc, at) => apply_atom(acc, op, at))
      val next_log = folded.op_log.union(Set(op))
      // C4: If we observe an authentic op from `self_id` ahead of `(local_inc, local_seq)`, auto-bump `local_inc`!
      val bumped_inc =
        if ((op.signer == self_id) and pair_gt(op.inc, op.seq, folded.local_inc, folded.local_seq)) {
          op.inc + 1
        } else {
          folded.local_inc
        }
      val bumped_seq =
        if ((op.signer == self_id) and pair_gt(op.inc, op.seq, folded.local_inc, folded.local_seq)) {
          0
        } else {
          folded.local_seq
        }
      {
        ...folded,
        local_inc: bumped_inc,
        local_seq: bumped_seq,
        op_log: next_log,
      }
    }

  // ===========================================================================
  // 4. Deterministic Slot Allocators (`C2` Guest Cap & `C5` Board Slot Reuse)
  // ===========================================================================

  // C2: Pick a guest slot in `0..1` for `hub`, choosing unused first, then non-Help (`Safe`/`Away`)
  // before EVER overwriting an active `StatusHelp` guest slot!
  pure def select_hub_guest_slot(store: CommittedOpsStore, hub: str): int = {
    val s0 = SubjGuest({ hub: hub, slot: 0 })
    val s1 = SubjGuest({ hub: hub, slot: 1 })
    if (not(store.roll_call.keys().contains(s0)) or (store.roll_call.get(s0).inc == 0)) {
      0
    } else if (not(store.roll_call.keys().contains(s1)) or (store.roll_call.get(s1).inc == 0)) {
      1
    } else {
      val r0 = store.roll_call.get(s0)
      val r1 = store.roll_call.get(s1)
      if ((r0.status != StatusHelp) and (r1.status == StatusHelp)) {
        0
      } else if ((r0.status == StatusHelp) and (r1.status != StatusHelp)) {
        1
      } else if (pair_lt(r0.inc, r0.seq, r1.inc, r1.seq)) {
        0
      } else {
        1
      }
    }
  }

  // C5: Pick a post slot in `0..1` for `author`, choosing unused/Closed first,
  // then Answered, then Open Offer before EVER overwriting an Open Need!
  pure def slot_reuse_priority(rec: PostSlotRecord, blocked: Set[str]): int = {
    if (not(rec.has_open_body)) {
      0 // Unused: best to reuse
    } else {
      val is_closed = rec.author_closed or (rec.coord_closers.exclude(blocked).size() > 0)
      val is_answered = rec.responders.exclude(blocked).size() > 0
      if (is_closed) 1
      else if (is_answered) 2
      else if (rec.post_kind == PostOffer) 3
      else 4 // Active unanswered Open Need: protect at all costs!
    }
  }

  pure def select_author_post_slot(store: CommittedOpsStore, blocked: Set[str], author: str): (int, int, int) = {
    val k0: BoardKey = { author: author, slot: 0 }
    val k1: BoardKey = { author: author, slot: 1 }
    val r0 = if (store.board.keys().contains(k0)) store.board.get(k0) else EMPTY_SLOT_REC
    val r1 = if (store.board.keys().contains(k1)) store.board.get(k1) else EMPTY_SLOT_REC
    val p0 = slot_reuse_priority(r0, blocked)
    val p1 = slot_reuse_priority(r1, blocked)
    val chosen =
      if (p0 < p1) 0
      else if (p1 < p0) 1
      else if (pair_lt(r0.slot_inc, r0.slot_seq, r1.slot_inc, r1.slot_seq)) 0
      else 1
    val crec = if (chosen == 0) r0 else r1
    val next_inc = max_int(store.local_inc, crec.slot_inc)
    val next_seq = if (next_inc > crec.slot_inc) 1 else (crec.slot_seq + 1)
    (chosen, next_inc, next_seq)
  }

  // ===========================================================================
  // 5. Pure Node Step Transitions (`P2`–`P7`, `F2`)
  // ===========================================================================

  pure def make_empty_node(self_id: str): NodeState = {
    self_id: self_id,
    strict_pq_mac: true,
    committed: {
      epoch_floor: 100,
      local_inc: 1,
      local_seq: 0,
      roll_call: Map(),
      board: Map(),
      blob_pins: Map(),
      bulletins: Map(),
      pq_burn_proofs: Map(),
      op_log: Set(),
    },
    blocked_latch: Set(),
    staged: StagedOpsNone,
  }

  // [ext] D14 ReceivePqBurn (`0x25`): pure hash-preimage revocation consulting zero Ed25519
  // signatures. Latches `blocked_latch` immediately (`P6`), stages `pq_burn_proofs`, and gates
  // `BroadcastPqBurn` strictly behind `PersistOpsDelta -> DiskCommitOk` (`P4`).
  pure def node_receive_pq_burn(node: NodeState, target: str, preimage: str): (NodeState, Set[OpsEffect]) =
    if (not(verify_pq_burn(target, preimage))) {
      (node, Set())
    } else if (node.blocked_latch.contains(target) and node.committed.pq_burn_proofs.keys().contains(target)) {
      (node, Set())
    } else {
      val next_blk = node.blocked_latch.union(Set(target))
      val base_staged = match node.staged {
        | StagedOpsNone => StagedOpsNone
        | StagedOpsDelta(sd) =>
            if (sd.signers_used.contains(target)) StagedOpsNone else StagedOpsDelta(sd)
      }
      val next_pq_staged = match base_staged {
        | StagedOpsNone => StagedOpsDelta({
            next_store: {
              ...node.committed,
              pq_burn_proofs: node.committed.pq_burn_proofs.put(target, preimage),
            },
            signers_used: Set(),
            commit_effects: Set(BroadcastPqBurn(target), EmitOpsAlarm("PeerRevokedPq")),
          })
        | StagedOpsDelta(sd) => StagedOpsDelta({
            ...sd,
            next_store: {
              ...sd.next_store,
              pq_burn_proofs: sd.next_store.pq_burn_proofs.put(target, preimage),
            },
            commit_effects: sd.commit_effects.union(Set(BroadcastPqBurn(target), EmitOpsAlarm("PeerRevokedPq"))),
          })
      }
      ({ ...node, blocked_latch: next_blk, staged: next_pq_staged }, Set(PersistOpsDelta))
    }

  // [ext] D14 PQ-PSK Channel MAC Gate (`0x26`): under `strict_pq_mac == true`, rejects any frame
  // lacking a valid 16-byte symmetric channel MAC BEFORE inner processing — even if an external
  // quantum adversary forges a valid Ed25519 signature (`author_sig_valid == true`, `PQ-2`).
  pure def node_receive_batch_pq(
    node: NodeState,
    carrier: str,
    carrier_sig_valid: bool,
    pq_mac_valid: bool,
    ops: List[SignedCanonicalOp]
  ): (NodeState, Set[OpsEffect]) =
    if (node.strict_pq_mac and not(pq_mac_valid)) {
      (node, Set())
    } else {
      node_receive_batch(node, carrier, carrier_sig_valid, ops)
    }

  // [owner] BlockPeer: latches permanently across DiskCommitFail (`P6`), cancels
  // in-flight staged delta if signed/carried by `peer`, and purges `peer`'s raw ops from `op_log`
  // while preserving `SubjMember(peer)` / `SubjGuest(peer, *)` rows in `Quarantined` view (`C2`, `C6`).
  pure def node_block_peer(node: NodeState, peer: str): (NodeState, Set[OpsEffect]) = {
    val next_blk = node.blocked_latch.union(Set(peer))
    val next_staged = match node.staged {
      | StagedOpsNone => StagedOpsNone
      | StagedOpsDelta(sd) =>
          if (sd.signers_used.contains(peer)) StagedOpsNone else StagedOpsDelta(sd)
    }
    ({ ...node, blocked_latch: next_blk, staged: next_staged }, Set(PersistOpsDelta))
  }

  // [owner] RecoverIncarnation (`C4`)
  pure def node_recover_incarnation(node: NodeState): (NodeState, Set[OpsEffect]) =
    if (node.staged != StagedOpsNone) {
      (node, Set())
    } else {
      val next_store = {
        ...node.committed,
        local_inc: node.committed.local_inc + 1,
        local_seq: 0,
      }
      val stg = StagedOpsDelta({
        next_store: next_store,
        signers_used: Set(node.self_id),
        commit_effects: Set(),
      })
      ({ ...node, staged: stg }, Set(PersistOpsDelta))
    }

  // [owner] AdvanceEpoch / ConfirmEpochJump (`C7`)
  pure def node_advance_epoch(node: NodeState, observed_epoch: int): (NodeState, Set[OpsEffect]) =
    if (node.staged != StagedOpsNone or observed_epoch <= node.committed.epoch_floor) {
      (node, Set())
    } else if (observed_epoch <= node.committed.epoch_floor + MAX_EPOCH_STEP_DAYS) {
      val stg = StagedOpsDelta({
        next_store: { ...node.committed, epoch_floor: observed_epoch },
        signers_used: Set(),
        commit_effects: Set(),
      })
      ({ ...node, staged: stg }, Set(PersistOpsDelta))
    } else {
      (node, Set(EmitOpsAlarm("EpochSpikeQuarantined")))
    }

  pure def node_confirm_epoch_jump(node: NodeState, confirmed_epoch: int): (NodeState, Set[OpsEffect]) =
    if (node.staged != StagedOpsNone or confirmed_epoch <= node.committed.epoch_floor) {
      (node, Set())
    } else {
      val stg = StagedOpsDelta({
        next_store: { ...node.committed, epoch_floor: confirmed_epoch },
        signers_used: Set(),
        commit_effects: Set(),
      })
      ({ ...node, staged: stg }, Set(PersistOpsDelta))
    }

  // [owner] LocalPublishTx (`P4` WAL gate before `BroadcastOpsFrame`)
  pure def node_local_publish(node: NodeState, op_id: str, epoch_day: int, atoms: List[OpsAtom]): (NodeState, Set[OpsEffect]) =
    if (node.staged != StagedOpsNone or node.blocked_latch.contains(node.self_id)) {
      (node, Set())
    } else {
      val next_seq = node.committed.local_seq + 1
      val op: SignedCanonicalOp = {
        op_id: op_id,
        signer: node.self_id,
        inc: node.committed.local_inc,
        seq: next_seq,
        epoch_day: epoch_day,
        atoms: atoms,
        author_sig_valid: true,
      }
      if (not(op_valid_for_node(node.blocked_latch, op))) {
        (node, Set())
      } else {
        val base_store = { ...node.committed, local_seq: next_seq }
        val next_store = apply_canonical_op(node.self_id, node.blocked_latch, base_store, op)
        val stg = StagedOpsDelta({
          next_store: next_store,
          signers_used: Set(node.self_id),
          commit_effects: Set(BroadcastOpsFrame(op)),
        })
        ({ ...node, staged: stg }, Set(PersistOpsDelta))
      }
    }

  // [ext] ReceiveOpsBatch (`C3`, `P1`, `P2`, `P4`, `P6`)
  pure def node_receive_batch(node: NodeState, carrier: str, carrier_sig_valid: bool, ops: List[SignedCanonicalOp]): (NodeState, Set[OpsEffect]) =
    if (node.staged != StagedOpsNone) {
      (node, Set())
    } else if (not(carrier_sig_valid) or not(ALL_PRINCIPALS.contains(carrier)) or node.blocked_latch.contains(carrier)) {
      (node, Set())
    } else {
      val valid_ops = ops.select(op => op_valid_for_node(node.blocked_latch, op))
      if (valid_ops.length() == 0) {
        (node, Set())
      } else {
        val next_store = valid_ops.foldl(node.committed, (acc, op) =>
          apply_canonical_op(node.self_id, node.blocked_latch, acc, op)
        )
        val used = valid_ops.foldl(Set(carrier), (acc, op) => acc.union(Set(op.signer)))
        val stg = StagedOpsDelta({
          next_store: next_store,
          signers_used: used,
          commit_effects: Set(),
        })
        ({ ...node, staged: stg }, Set(PersistOpsDelta))
      }
    }

  // [io] DiskCommitOk / DiskCommitFail (`P4` WAL gate)
  pure def node_disk_commit_ok(node: NodeState): (NodeState, Set[OpsEffect]) =
    match node.staged {
      | StagedOpsNone => (node, Set())
      | StagedOpsDelta(sd) =>
          ({ ...node, committed: sd.next_store, staged: StagedOpsNone }, sd.commit_effects)
    }

  pure def node_disk_commit_fail(node: NodeState): (NodeState, Set[OpsEffect]) =
    match node.staged {
      | StagedOpsNone => (node, Set())
      | StagedOpsDelta(_) =>
          ({ ...node, staged: StagedOpsNone }, Set(EmitOpsAlarm("DiskCommitFailed")))
    }

  // [ext] Anti-entropy digest comparison (`P7`): returns missing unblocked ops to re-seal.
  pure def compute_repair_ops(sender: NodeState, peer_known_ops: Set[SignedCanonicalOp]): Set[SignedCanonicalOp] = {
    sender.committed.op_log
      .exclude(peer_known_ops)
      .filter(op => not(sender.blocked_latch.contains(op.signer)))
  }

  // [ext] D14 Anti-entropy PQ burn repair (`P1`, `P7`): returns targets whose verified
  // `pq_burn_proofs` are committed on `sender` and missing on `peer_known_burns`.
  pure def compute_repair_pq_burns(sender: NodeState, peer_known_burns: Set[str]): Set[str] =
    sender.committed.pq_burn_proofs.keys().exclude(peer_known_burns)

  // ===========================================================================
  // 6. Two-Island Simulation Harness & Ghost Observers (`east` <-> `west`)
  // ===========================================================================

  var east: NodeState
  var west: NodeState
  var east_effects: Set[OpsEffect]
  var west_effects: Set[OpsEffect]

  // Sticky ghost observers for invariant & witness verification
  var wal_violation_seen: bool
  var partial_tx_bug_seen: bool
  var unauthorized_close_bug_seen: bool
  var guest_spoofed_member_bug_seen: bool
  var help_evicted_before_safe_bug_seen: bool
  var need_evicted_before_offer_bug_seen: bool
  var zombie_resurrection_bug_seen: bool
  var forged_op_accepted_bug_seen: bool
  var unquarantined_spike_bug_seen: bool

  // Sticky witness flags (`C1`..`C7`)
  var seen_c1_ooo_answer_and_close: bool
  var seen_c2_hub_cap_and_quarantine: bool
  var seen_c3_forged_relay_rejected: bool
  var seen_c4_restore_inc_wins: bool
  var seen_c5_slot_reuse_and_anti_zombie: bool
  var seen_c6_member_block_strips_vouches: bool
  var seen_c7_dead_clock_sos_and_age: bool
  var d14_obs: D14Observers

  action init = all {
    east' = make_empty_node("ana"),
    west' = make_empty_node("bo"),
    east_effects' = Set(),
    west_effects' = Set(),
    wal_violation_seen' = false,
    partial_tx_bug_seen' = false,
    unauthorized_close_bug_seen' = false,
    guest_spoofed_member_bug_seen' = false,
    help_evicted_before_safe_bug_seen' = false,
    need_evicted_before_offer_bug_seen' = false,
    zombie_resurrection_bug_seen' = false,
    forged_op_accepted_bug_seen' = false,
    unquarantined_spike_bug_seen' = false,
    seen_c1_ooo_answer_and_close' = false,
    seen_c2_hub_cap_and_quarantine' = false,
    seen_c3_forged_relay_rejected' = false,
    seen_c4_restore_inc_wins' = false,
    seen_c5_slot_reuse_and_anti_zombie' = false,
    seen_c6_member_block_strips_vouches' = false,
    seen_c7_dead_clock_sos_and_age' = false,
    d14_obs' = {
      pq_burn_wrong_preimage_bug_seen: false,
      quantum_forger_accepted_bug_seen: false,
      pq_burn_sync_missed_bug_seen: false,
      seen_pq_burn_replicated: false,
      seen_quantum_forger_blocked: false,
    },
  }

  pure def has_tx_effect(effs: Set[OpsEffect]): bool =
    effs.exists(e => match e {
      | BroadcastOpsFrame(_) => true
      | BroadcastPqBurn(_) => true
      | SendRepairBatch(_) => true
      | _ => false
    })

  // Catalog of realistic normal + adversarial operations so East & West receive
  // arbitrary subsets, reorderings, duplicates, and attacks!
  pure val OP_ANA_SAFE_1: SignedCanonicalOp = {
    op_id: "ana_safe_1",
    signer: "ana",
    inc: 1,
    seq: 1,
    epoch_day: 100,
    atoms: [AtomMemberCheckIn({ status: StatusSafe })],
    author_sig_valid: true,
  }

  pure val OP_ANA_SAFE_3: SignedCanonicalOp = {
    op_id: "ana_safe_3",
    signer: "ana",
    inc: 1,
    seq: 3,
    epoch_day: 101,
    atoms: [AtomMemberCheckIn({ status: StatusSafe })],
    author_sig_valid: true,
  }

  // Ana's spare-tablet SOS with dead RTC (`epoch_day = 0`, `inc = 2, seq = 1`)
  pure val OP_ANA_RESTORED_HELP_DEAD_CLOCK: SignedCanonicalOp = {
    op_id: "ana_inc2_help_0",
    signer: "ana",
    inc: 2,
    seq: 1,
    epoch_day: 0,
    atoms: [AtomMemberCheckIn({ status: StatusHelp })],
    author_sig_valid: true,
  }

  pure val OP_BO_SAFE_MON: SignedCanonicalOp = {
    op_id: "bo_safe_mon",
    signer: "bo",
    inc: 1,
    seq: 1,
    epoch_day: 100,
    atoms: [AtomMemberCheckIn({ status: StatusSafe })],
    author_sig_valid: true,
  }

  pure val OP_ANA_NEED_INSULIN: SignedCanonicalOp = {
    op_id: "ana_need_0_1",
    signer: "ana",
    inc: 1,
    seq: 2,
    epoch_day: 100,
    atoms: [AtomOpenPost({ slot: 0, slot_inc: 1, slot_seq: 1, post_kind: PostNeed, q_code: 1 })],
    author_sig_valid: true,
  }

  pure val OP_BO_ANSWER_ANA_AND_PIN: SignedCanonicalOp = {
    op_id: "bo_ans_and_pin",
    signer: "bo",
    inc: 1,
    seq: 2,
    epoch_day: 100,
    atoms: [
      AtomMarkAnswered({ target_author: "ana", slot: 0, slot_inc: 1, slot_seq: 1 }),
      AtomPinBlob({ blob_id: "map_v1" }),
    ],
    author_sig_valid: true,
  }

  pure val OP_DANA_COORD_CLOSE_ANA: SignedCanonicalOp = {
    op_id: "dana_close_ana_0_1",
    signer: "dana",
    inc: 1,
    seq: 1,
    epoch_day: 100,
    atoms: [AtomClosePost({ target_author: "ana", slot: 0, slot_inc: 1, slot_seq: 1 })],
    author_sig_valid: true,
  }

  pure val OP_ANA_SELF_CLOSE_AND_SAFE: SignedCanonicalOp = {
    op_id: "ana_close_0_1",
    signer: "ana",
    inc: 1,
    seq: 4,
    epoch_day: 101,
    atoms: [
      AtomMemberCheckIn({ status: StatusSafe }),
      AtomClosePost({ target_author: "ana", slot: 0, slot_inc: 1, slot_seq: 1 }),
    ],
    author_sig_valid: true,
  }

  pure val OP_ANA_REUSE_SLOT0_SEQ2: SignedCanonicalOp = {
    op_id: "ana_reuse_0_2",
    signer: "ana",
    inc: 1,
    seq: 5,
    epoch_day: 102,
    atoms: [AtomOpenPost({ slot: 0, slot_inc: 1, slot_seq: 2, post_kind: PostOffer, q_code: 2 })],
    author_sig_valid: true,
  }

  // Adversarial / boundary packets
  pure val OP_CAROL_BAD_MIXED_CLOSE_TX: SignedCanonicalOp = {
    op_id: "carol_bad_tx",
    signer: "carol",
    inc: 1,
    seq: 9,
    epoch_day: 100,
    atoms: [
      AtomMemberCheckIn({ status: StatusHelp }),
      AtomClosePost({ target_author: "ana", slot: 0, slot_inc: 1, slot_seq: 1 }),
    ],
    author_sig_valid: true,
  }

  pure val OP_FORGED_ANA_SAFE_BY_CARRIER: SignedCanonicalOp = {
    op_id: "forged_ana_safe",
    signer: "ana",
    inc: 9,
    seq: 9,
    epoch_day: 104,
    atoms: [AtomMemberCheckIn({ status: StatusSafe })],
    author_sig_valid: false,
  }

  pure val OP_HUB1_SPOOF_MEMBER_ANA: SignedCanonicalOp = {
    op_id: "hub1_spoof_ana",
    signer: "hub1",
    inc: 5,
    seq: 5,
    epoch_day: 104,
    atoms: [AtomMemberCheckIn({ status: StatusSafe })],
    author_sig_valid: true,
  }

  pure val OP_HUB1_GUEST0_HELP: SignedCanonicalOp = {
    op_id: "hub1_g0_help",
    signer: "hub1",
    inc: 1,
    seq: 1,
    epoch_day: 100,
    atoms: [AtomGuestCheckIn({ slot: 0, status: StatusHelp })],
    author_sig_valid: true,
  }

  pure val OP_HUB1_GUEST1_SAFE: SignedCanonicalOp = {
    op_id: "hub1_g1_safe",
    signer: "hub1",
    inc: 1,
    seq: 2,
    epoch_day: 100,
    atoms: [AtomGuestCheckIn({ slot: 1, status: StatusSafe })],
    author_sig_valid: true,
  }

  pure val OP_EVE_CLEAR_HUB1_G0: SignedCanonicalOp = {
    op_id: "eve_clear_hub1_g0",
    signer: "eve",
    inc: 1,
    seq: 3,
    epoch_day: 100,
    atoms: [AtomClearGuestQuarantine({ hub: "hub1", slot: 0 })],
    author_sig_valid: true,
  }

  // C8: Coordinator bulletins (dana pins, eve supersedes, eve re-pins at an equal Lamport
  // counter tying dana, dana clears) + a non-coordinator forgery attempt.
  pure val OP_DANA_BULLETIN_WATER: SignedCanonicalOp = {
    op_id: "dana_bulletin_water",
    signer: "dana",
    inc: 1,
    seq: 2,
    epoch_day: 100,
    atoms: [AtomSetBulletin({ lamport: 1, msg: "water" })],
    author_sig_valid: true,
  }

  pure val OP_EVE_BULLETIN_BOIL: SignedCanonicalOp = {
    op_id: "eve_bulletin_boil",
    signer: "eve",
    inc: 1,
    seq: 1,
    epoch_day: 101,
    atoms: [AtomSetBulletin({ lamport: 2, msg: "boil" })],
    author_sig_valid: true,
  }

  pure val OP_EVE_BULLETIN_TIE: SignedCanonicalOp = {
    op_id: "eve_bulletin_tie",
    signer: "eve",
    inc: 1,
    seq: 2,
    epoch_day: 101,
    atoms: [AtomSetBulletin({ lamport: 1, msg: "tie" })],
    author_sig_valid: true,
  }

  pure val OP_DANA_BULLETIN_CLEAR: SignedCanonicalOp = {
    op_id: "dana_bulletin_clear",
    signer: "dana",
    inc: 1,
    seq: 3,
    epoch_day: 102,
    atoms: [AtomSetBulletin({ lamport: 3, msg: "" })],
    author_sig_valid: true,
  }

  pure val OP_CAROL_FORGED_BULLETIN: SignedCanonicalOp = {
    op_id: "carol_forged_bulletin",
    signer: "carol",
    inc: 1,
    seq: 9,
    epoch_day: 100,
    atoms: [AtomSetBulletin({ lamport: 9, msg: "fake" })],
    author_sig_valid: true,
  }

  pure val BULLETIN_OPS: Set[SignedCanonicalOp] = Set(
    OP_DANA_BULLETIN_WATER,
    OP_EVE_BULLETIN_BOIL,
    OP_EVE_BULLETIN_TIE,
    OP_DANA_BULLETIN_CLEAR,
    OP_CAROL_FORGED_BULLETIN
  )

  pure val CATALOG_OPS: Set[SignedCanonicalOp] = Set(
    OP_ANA_SAFE_1,
    OP_ANA_SAFE_3,
    OP_ANA_RESTORED_HELP_DEAD_CLOCK,
    OP_BO_SAFE_MON,
    OP_ANA_NEED_INSULIN,
    OP_BO_ANSWER_ANA_AND_PIN,
    OP_DANA_COORD_CLOSE_ANA,
    OP_ANA_SELF_CLOSE_AND_SAFE,
    OP_ANA_REUSE_SLOT0_SEQ2,
    OP_CAROL_BAD_MIXED_CLOSE_TX,
    OP_FORGED_ANA_SAFE_BY_CARRIER,
    OP_HUB1_SPOOF_MEMBER_ANA,
    OP_HUB1_GUEST0_HELP,
    OP_HUB1_GUEST1_SAFE,
    OP_EVE_CLEAR_HUB1_G0,
    OP_DANA_BULLETIN_WATER,
    OP_EVE_BULLETIN_BOIL,
    OP_EVE_BULLETIN_TIE,
    OP_DANA_BULLETIN_CLEAR,
    OP_CAROL_FORGED_BULLETIN
  )

  action step = {
    if (east.staged != StagedOpsNone) {
      any {
        {
          val res = node_disk_commit_ok(east)
          val n2 = res._1
          val effs = res._2
          val v = project_view(n2)
          val k_ana0: BoardKey = { author: "ana", slot: 0 }
          all {
            east' = n2,
            west' = west,
            east_effects' = effs,
            west_effects' = Set(),
            wal_violation_seen' = wal_violation_seen,
            partial_tx_bug_seen' = (partial_tx_bug_seen or n2.committed.roll_call.keys().contains(SubjMember("carol"))),
            unauthorized_close_bug_seen' = unauthorized_close_bug_seen,
            guest_spoofed_member_bug_seen' = (guest_spoofed_member_bug_seen or (
              n2.committed.roll_call.keys().contains(SubjMember("ana")) and
              n2.committed.roll_call.get(SubjMember("ana")).signer != "ana"
            )),
            help_evicted_before_safe_bug_seen' = help_evicted_before_safe_bug_seen,
            need_evicted_before_offer_bug_seen' = need_evicted_before_offer_bug_seen,
            zombie_resurrection_bug_seen' = zombie_resurrection_bug_seen,
            forged_op_accepted_bug_seen' = (forged_op_accepted_bug_seen or n2.committed.op_log.contains(OP_FORGED_ANA_SAFE_BY_CARRIER)),
            unquarantined_spike_bug_seen' = unquarantined_spike_bug_seen,
            seen_c1_ooo_answer_and_close' = (seen_c1_ooo_answer_and_close or (
              v.board_view.keys().contains(k_ana0) and
              v.board_view.get(k_ana0).lifecycle == LifeClosed and
              n2.committed.board.get(k_ana0).responders.contains("bo") and
              n2.committed.board.get(k_ana0).coord_closers.contains("dana")
            )),
            seen_c2_hub_cap_and_quarantine' = seen_c2_hub_cap_and_quarantine,
            seen_c3_forged_relay_rejected' = seen_c3_forged_relay_rejected,
            seen_c4_restore_inc_wins' = (seen_c4_restore_inc_wins or (
              n2.committed.local_inc >= 2 and
              n2.committed.roll_call.keys().contains(SubjMember("ana")) and
              n2.committed.roll_call.get(SubjMember("ana")).inc >= 2 and
              n2.committed.roll_call.get(SubjMember("ana")).status == StatusHelp
            )),
            seen_c5_slot_reuse_and_anti_zombie' = seen_c5_slot_reuse_and_anti_zombie,
            seen_c6_member_block_strips_vouches' = seen_c6_member_block_strips_vouches,
            seen_c7_dead_clock_sos_and_age' = (seen_c7_dead_clock_sos_and_age or (
              n2.committed.epoch_floor == 104 and
              v.roll_call_view.keys().contains(SubjMember("bo")) and
              v.roll_call_view.get(SubjMember("bo")).clock == AgeDays(4) and
              v.roll_call_view.keys().contains(SubjMember("ana")) and
              v.roll_call_view.get(SubjMember("ana")).status == StatusHelp and
              v.roll_call_view.get(SubjMember("ana")).clock == ClockUnverified and
              v.roll_call_view.get(SubjMember("ana")).help_pinned_top
            )),
            d14_obs' = d14_obs,
          }
        },
        {
          val res = node_disk_commit_fail(east)
          all {
            east' = res._1,
            west' = west,
            east_effects' = res._2,
            west_effects' = Set(),
            wal_violation_seen' = (wal_violation_seen or has_tx_effect(res._2)),
            partial_tx_bug_seen' = partial_tx_bug_seen,
            unauthorized_close_bug_seen' = unauthorized_close_bug_seen,
            guest_spoofed_member_bug_seen' = guest_spoofed_member_bug_seen,
            help_evicted_before_safe_bug_seen' = help_evicted_before_safe_bug_seen,
            need_evicted_before_offer_bug_seen' = need_evicted_before_offer_bug_seen,
            zombie_resurrection_bug_seen' = zombie_resurrection_bug_seen,
            forged_op_accepted_bug_seen' = forged_op_accepted_bug_seen,
            unquarantined_spike_bug_seen' = unquarantined_spike_bug_seen,
            seen_c1_ooo_answer_and_close' = seen_c1_ooo_answer_and_close,
            seen_c2_hub_cap_and_quarantine' = seen_c2_hub_cap_and_quarantine,
            seen_c3_forged_relay_rejected' = seen_c3_forged_relay_rejected,
            seen_c4_restore_inc_wins' = seen_c4_restore_inc_wins,
            seen_c5_slot_reuse_and_anti_zombie' = seen_c5_slot_reuse_and_anti_zombie,
            seen_c6_member_block_strips_vouches' = seen_c6_member_block_strips_vouches,
            seen_c7_dead_clock_sos_and_age' = seen_c7_dead_clock_sos_and_age,
            d14_obs' = d14_obs,
          }
        }
      }
    } else if (west.staged != StagedOpsNone) {
      val res = node_disk_commit_ok(west)
      val w2 = res._1
      val effs = res._2
      all {
        east' = east,
        west' = w2,
        east_effects' = Set(),
        west_effects' = effs,
        wal_violation_seen' = wal_violation_seen,
        partial_tx_bug_seen' = (partial_tx_bug_seen or w2.committed.roll_call.keys().contains(SubjMember("carol"))),
        unauthorized_close_bug_seen' = unauthorized_close_bug_seen,
        guest_spoofed_member_bug_seen' = (guest_spoofed_member_bug_seen or (
          w2.committed.roll_call.keys().contains(SubjMember("ana")) and
          w2.committed.roll_call.get(SubjMember("ana")).signer != "ana"
        )),
        help_evicted_before_safe_bug_seen' = help_evicted_before_safe_bug_seen,
        need_evicted_before_offer_bug_seen' = need_evicted_before_offer_bug_seen,
        zombie_resurrection_bug_seen' = zombie_resurrection_bug_seen,
        forged_op_accepted_bug_seen' = (forged_op_accepted_bug_seen or w2.committed.op_log.contains(OP_FORGED_ANA_SAFE_BY_CARRIER)),
        unquarantined_spike_bug_seen' = unquarantined_spike_bug_seen,
        seen_c1_ooo_answer_and_close' = seen_c1_ooo_answer_and_close,
        seen_c2_hub_cap_and_quarantine' = seen_c2_hub_cap_and_quarantine,
        seen_c3_forged_relay_rejected' = (seen_c3_forged_relay_rejected or (
          w2.committed.op_log.contains(OP_ANA_RESTORED_HELP_DEAD_CLOCK) and
          not(w2.committed.op_log.contains(OP_FORGED_ANA_SAFE_BY_CARRIER)) and
          w2.committed.roll_call.get(SubjMember("ana")).status == StatusHelp
        )),
        seen_c4_restore_inc_wins' = seen_c4_restore_inc_wins,
        seen_c5_slot_reuse_and_anti_zombie' = seen_c5_slot_reuse_and_anti_zombie,
        seen_c6_member_block_strips_vouches' = seen_c6_member_block_strips_vouches,
        seen_c7_dead_clock_sos_and_age' = seen_c7_dead_clock_sos_and_age,
            d14_obs' = d14_obs,
      }
    } else {
      any {
        // Arm 1: Random catalog packet arrival on East or West (out-of-order, duplicate, or adversarial!)
        {
          // C8: ~1/3 of arrivals draw from the bulletin sub-catalog so multi-coordinator
          // bulletin races, clears, and revocations are sampled often (pure scheduling bias).
          nondet pool_pick = oneOf(Set(0, 1, 2))
          nondet op = oneOf(if (pool_pick == 0) BULLETIN_OPS else CATALOG_OPS)
          nondet carrier = oneOf(Set("ana", "bo", "carol", "hub1", "mallory"))
          nondet sig_ok = oneOf(Set(true, false))
          nondet to_east = oneOf(Set(true, false))
          val target = if (to_east) east else west
          val k_ana0: BoardKey = { author: "ana", slot: 0 }
          val was_closed_before =
            target.committed.board.keys().contains(k_ana0) and
            (target.committed.board.get(k_ana0).author_closed or target.committed.board.get(k_ana0).coord_closers.exclude(target.blocked_latch).size() > 0) and
            target.committed.board.get(k_ana0).slot_inc == 1 and
            target.committed.board.get(k_ana0).slot_seq == 1
          val res = node_receive_batch(target, carrier, sig_ok, [op])
          val next_node = res._1
          val effs = res._2
          // Check if an incoming non-WAL step emitted TX effects prematurely (`P4`),
          // or if a closed `(1, 1)` slot got resurrected by `OP_ANA_NEED_INSULIN`!
          val zombie_bug = match next_node.staged {
            | StagedOpsNone => false
            | StagedOpsDelta(sd) =>
                was_closed_before and
                op.op_id == "ana_need_0_1" and
                not(sd.next_store.board.get(k_ana0).author_closed) and
                sd.next_store.board.get(k_ana0).coord_closers.exclude(target.blocked_latch).size() == 0
          }
          val unauth_close_bug = match next_node.staged {
            | StagedOpsNone => false
            | StagedOpsDelta(sd) =>
                op.op_id == "carol_bad_tx" and
                sd.next_store.board.keys().contains(k_ana0) and
                sd.next_store.board.get(k_ana0).coord_closers.contains("carol")
          }
          all {
            east' = if (to_east) next_node else east,
            west' = if (to_east) west else next_node,
            east_effects' = if (to_east) effs else Set(),
            west_effects' = if (to_east) Set() else effs,
            wal_violation_seen' = (wal_violation_seen or has_tx_effect(effs)),
            partial_tx_bug_seen' = partial_tx_bug_seen,
            unauthorized_close_bug_seen' = (unauthorized_close_bug_seen or unauth_close_bug),
            guest_spoofed_member_bug_seen' = guest_spoofed_member_bug_seen,
            help_evicted_before_safe_bug_seen' = help_evicted_before_safe_bug_seen,
            need_evicted_before_offer_bug_seen' = need_evicted_before_offer_bug_seen,
            zombie_resurrection_bug_seen' = (zombie_resurrection_bug_seen or zombie_bug),
            forged_op_accepted_bug_seen' = forged_op_accepted_bug_seen,
            unquarantined_spike_bug_seen' = unquarantined_spike_bug_seen,
            seen_c1_ooo_answer_and_close' = seen_c1_ooo_answer_and_close,
            seen_c2_hub_cap_and_quarantine' = seen_c2_hub_cap_and_quarantine,
            seen_c3_forged_relay_rejected' = seen_c3_forged_relay_rejected,
            seen_c4_restore_inc_wins' = seen_c4_restore_inc_wins,
            seen_c5_slot_reuse_and_anti_zombie' = (seen_c5_slot_reuse_and_anti_zombie or (
              was_closed_before and op.op_id == "ana_need_0_1" and not(zombie_bug)
            )),
            seen_c6_member_block_strips_vouches' = seen_c6_member_block_strips_vouches,
            seen_c7_dead_clock_sos_and_age' = seen_c7_dead_clock_sos_and_age,
            d14_obs' = d14_obs,
          }
        },

        // Arm 2: Out-of-order board arrivals (`C1`, `C6`) & C3 compromised carrier ferrying authentic + forged ops
        {
          any {
            {
              val res = node_receive_batch(west, "carol", true, [OP_ANA_RESTORED_HELP_DEAD_CLOCK, OP_FORGED_ANA_SAFE_BY_CARRIER])
              all {
                east' = east,
                west' = res._1,
                east_effects' = Set(),
                west_effects' = res._2,
                wal_violation_seen' = (wal_violation_seen or has_tx_effect(res._2)),
                partial_tx_bug_seen' = partial_tx_bug_seen,
                unauthorized_close_bug_seen' = unauthorized_close_bug_seen,
                guest_spoofed_member_bug_seen' = guest_spoofed_member_bug_seen,
                help_evicted_before_safe_bug_seen' = help_evicted_before_safe_bug_seen,
                need_evicted_before_offer_bug_seen' = need_evicted_before_offer_bug_seen,
                zombie_resurrection_bug_seen' = zombie_resurrection_bug_seen,
                forged_op_accepted_bug_seen' = forged_op_accepted_bug_seen,
                unquarantined_spike_bug_seen' = unquarantined_spike_bug_seen,
                seen_c1_ooo_answer_and_close' = seen_c1_ooo_answer_and_close,
                seen_c2_hub_cap_and_quarantine' = seen_c2_hub_cap_and_quarantine,
                seen_c3_forged_relay_rejected' = seen_c3_forged_relay_rejected,
                seen_c4_restore_inc_wins' = seen_c4_restore_inc_wins,
                seen_c5_slot_reuse_and_anti_zombie' = seen_c5_slot_reuse_and_anti_zombie,
                seen_c6_member_block_strips_vouches' = seen_c6_member_block_strips_vouches,
                seen_c7_dead_clock_sos_and_age' = seen_c7_dead_clock_sos_and_age,
            d14_obs' = d14_obs,
              }
            },
            {
              nondet b_op = oneOf(Set(OP_BO_ANSWER_ANA_AND_PIN, OP_ANA_NEED_INSULIN, OP_BO_SAFE_MON, OP_DANA_COORD_CLOSE_ANA))
              val res = node_receive_batch(east, b_op.signer, true, [b_op])
              all {
                east' = res._1,
                west' = west,
                east_effects' = res._2,
                west_effects' = Set(),
                wal_violation_seen' = (wal_violation_seen or has_tx_effect(res._2)),
                partial_tx_bug_seen' = partial_tx_bug_seen,
                unauthorized_close_bug_seen' = unauthorized_close_bug_seen,
                guest_spoofed_member_bug_seen' = guest_spoofed_member_bug_seen,
                help_evicted_before_safe_bug_seen' = help_evicted_before_safe_bug_seen,
                need_evicted_before_offer_bug_seen' = need_evicted_before_offer_bug_seen,
                zombie_resurrection_bug_seen' = zombie_resurrection_bug_seen,
                forged_op_accepted_bug_seen' = forged_op_accepted_bug_seen,
                unquarantined_spike_bug_seen' = unquarantined_spike_bug_seen,
                seen_c1_ooo_answer_and_close' = seen_c1_ooo_answer_and_close,
                seen_c2_hub_cap_and_quarantine' = seen_c2_hub_cap_and_quarantine,
                seen_c3_forged_relay_rejected' = seen_c3_forged_relay_rejected,
                seen_c4_restore_inc_wins' = seen_c4_restore_inc_wins,
                seen_c5_slot_reuse_and_anti_zombie' = seen_c5_slot_reuse_and_anti_zombie,
                seen_c6_member_block_strips_vouches' = seen_c6_member_block_strips_vouches,
                seen_c7_dead_clock_sos_and_age' = seen_c7_dead_clock_sos_and_age,
            d14_obs' = d14_obs,
              }
            },
            // Out-of-order GuestCheckIn vs ClearGuestQuarantine across East (causal) and West (reverse) (`C10`, `C2`, `P1`)
            {
              nondet causal_east = oneOf(Set(true, false))
              val res =
                if (causal_east) {
                  node_receive_batch(east, "eve", true, [OP_HUB1_GUEST0_HELP, OP_HUB1_GUEST1_SAFE, OP_EVE_CLEAR_HUB1_G0])
                } else {
                  node_receive_batch(west, "eve", true, [OP_EVE_CLEAR_HUB1_G0, OP_HUB1_GUEST1_SAFE, OP_HUB1_GUEST0_HELP])
                }
              all {
                east' = if (causal_east) res._1 else east,
                west' = if (causal_east) west else res._1,
                east_effects' = if (causal_east) res._2 else Set(),
                west_effects' = if (causal_east) Set() else res._2,
                wal_violation_seen' = (wal_violation_seen or has_tx_effect(res._2)),
                partial_tx_bug_seen' = partial_tx_bug_seen,
                unauthorized_close_bug_seen' = unauthorized_close_bug_seen,
                guest_spoofed_member_bug_seen' = guest_spoofed_member_bug_seen,
                help_evicted_before_safe_bug_seen' = help_evicted_before_safe_bug_seen,
                need_evicted_before_offer_bug_seen' = need_evicted_before_offer_bug_seen,
                zombie_resurrection_bug_seen' = zombie_resurrection_bug_seen,
                forged_op_accepted_bug_seen' = forged_op_accepted_bug_seen,
                unquarantined_spike_bug_seen' = unquarantined_spike_bug_seen,
                seen_c1_ooo_answer_and_close' = seen_c1_ooo_answer_and_close,
                seen_c2_hub_cap_and_quarantine' = seen_c2_hub_cap_and_quarantine,
                seen_c3_forged_relay_rejected' = seen_c3_forged_relay_rejected,
                seen_c4_restore_inc_wins' = seen_c4_restore_inc_wins,
                seen_c5_slot_reuse_and_anti_zombie' = seen_c5_slot_reuse_and_anti_zombie,
                seen_c6_member_block_strips_vouches' = seen_c6_member_block_strips_vouches,
                seen_c7_dead_clock_sos_and_age' = seen_c7_dead_clock_sos_and_age,
            d14_obs' = d14_obs,
              }
            }
          }
        },

        // Arm 3: C2 Hub guest slot allocation (`select_hub_guest_slot`) + C5 Author board slot allocation (`select_author_post_slot`)
        {
          any {
            // Sub-arm 3a: Hub1 allocates a guest slot for a new Safe check-in when g0=Help & g1=Safe
            {
              val chosen_slot = select_hub_guest_slot(east.committed, "hub1")
              val g0 = SubjGuest({ hub: "hub1", slot: 0 })
              val g1 = SubjGuest({ hub: "hub1", slot: 1 })
              val both_full_0_help_1_safe =
                east.committed.roll_call.keys().contains(g0) and
                east.committed.roll_call.keys().contains(g1) and
                (east.committed.roll_call.get(g0).inc > 0) and
                (east.committed.roll_call.get(g1).inc > 0) and
                east.committed.roll_call.get(g0).status == StatusHelp and
                east.committed.roll_call.get(g1).status == StatusSafe
              val evicted_help_bug = both_full_0_help_1_safe and (chosen_slot == 0)
              val rot_op: SignedCanonicalOp = {
                op_id: "hub1_rot_safe",
                signer: "hub1",
                inc: 1,
                seq: 3,
                epoch_day: 101,
                atoms: [AtomGuestCheckIn({ slot: chosen_slot, status: StatusSafe })],
                author_sig_valid: true,
              }
              val res = node_receive_batch(east, "hub1", true, [rot_op])
              all {
                east' = res._1,
                west' = west,
                east_effects' = res._2,
                west_effects' = Set(),
                wal_violation_seen' = (wal_violation_seen or has_tx_effect(res._2)),
                partial_tx_bug_seen' = partial_tx_bug_seen,
                unauthorized_close_bug_seen' = unauthorized_close_bug_seen,
                guest_spoofed_member_bug_seen' = guest_spoofed_member_bug_seen,
                help_evicted_before_safe_bug_seen' = (help_evicted_before_safe_bug_seen or evicted_help_bug),
                need_evicted_before_offer_bug_seen' = need_evicted_before_offer_bug_seen,
                zombie_resurrection_bug_seen' = zombie_resurrection_bug_seen,
                forged_op_accepted_bug_seen' = forged_op_accepted_bug_seen,
                unquarantined_spike_bug_seen' = unquarantined_spike_bug_seen,
                seen_c1_ooo_answer_and_close' = seen_c1_ooo_answer_and_close,
                seen_c2_hub_cap_and_quarantine' = seen_c2_hub_cap_and_quarantine,
                seen_c3_forged_relay_rejected' = seen_c3_forged_relay_rejected,
                seen_c4_restore_inc_wins' = seen_c4_restore_inc_wins,
                seen_c5_slot_reuse_and_anti_zombie' = seen_c5_slot_reuse_and_anti_zombie,
                seen_c6_member_block_strips_vouches' = seen_c6_member_block_strips_vouches,
                seen_c7_dead_clock_sos_and_age' = seen_c7_dead_clock_sos_and_age,
            d14_obs' = d14_obs,
              }
            },

            // Sub-arm 3b: West ("bo") or Dana/Carol tests `select_author_post_slot` (`C5` & `P4` WAL)
            {
              nondet kind = oneOf(Set(PostNeed, PostOffer))
              val alloc = select_author_post_slot(west.committed, west.blocked_latch, "bo")
              val cslot = alloc._1
              val cinc = alloc._2
              val cseq = alloc._3
              val k0: BoardKey = { author: "bo", slot: 0 }
              val k1: BoardKey = { author: "bo", slot: 1 }
              val s0_open_need =
                west.committed.board.keys().contains(k0) and
                west.committed.board.get(k0).has_open_body and
                west.committed.board.get(k0).post_kind == PostNeed and
                not(west.committed.board.get(k0).author_closed) and
                west.committed.board.get(k0).coord_closers.exclude(west.blocked_latch).size() == 0 and
                west.committed.board.get(k0).responders.exclude(west.blocked_latch).size() == 0
              val s1_open_offer =
                west.committed.board.keys().contains(k1) and
                west.committed.board.get(k1).has_open_body and
                west.committed.board.get(k1).post_kind == PostOffer and
                not(west.committed.board.get(k1).author_closed) and
                west.committed.board.get(k1).coord_closers.exclude(west.blocked_latch).size() == 0
              val need_evicted_bug = s0_open_need and s1_open_offer and (cslot == 0)
              val res = node_local_publish(
                west,
                "bo_local_post",
                west.committed.epoch_floor,
                [AtomOpenPost({ slot: cslot, slot_inc: cinc, slot_seq: cseq, post_kind: kind, q_code: 3 })]
              )
              all {
                east' = east,
                west' = res._1,
                east_effects' = Set(),
                west_effects' = res._2,
                wal_violation_seen' = (wal_violation_seen or has_tx_effect(res._2)),
                partial_tx_bug_seen' = partial_tx_bug_seen,
                unauthorized_close_bug_seen' = unauthorized_close_bug_seen,
                guest_spoofed_member_bug_seen' = guest_spoofed_member_bug_seen,
                help_evicted_before_safe_bug_seen' = help_evicted_before_safe_bug_seen,
                need_evicted_before_offer_bug_seen' = (need_evicted_before_offer_bug_seen or need_evicted_bug),
                zombie_resurrection_bug_seen' = zombie_resurrection_bug_seen,
                forged_op_accepted_bug_seen' = forged_op_accepted_bug_seen,
                unquarantined_spike_bug_seen' = unquarantined_spike_bug_seen,
                seen_c1_ooo_answer_and_close' = seen_c1_ooo_answer_and_close,
                seen_c2_hub_cap_and_quarantine' = seen_c2_hub_cap_and_quarantine,
                seen_c3_forged_relay_rejected' = seen_c3_forged_relay_rejected,
                seen_c4_restore_inc_wins' = seen_c4_restore_inc_wins,
                seen_c5_slot_reuse_and_anti_zombie' = seen_c5_slot_reuse_and_anti_zombie,
                seen_c6_member_block_strips_vouches' = seen_c6_member_block_strips_vouches,
                seen_c7_dead_clock_sos_and_age' = seen_c7_dead_clock_sos_and_age,
            d14_obs' = d14_obs,
              }
            }
          }
        },

        // Arm 4: C4 Backup restore (`RecoverIncarnation`) + local SOS publish + Epoch advances/spikes (`C7`)
        {
          any {
            {
              val res = node_receive_batch(east, "ana", true, [OP_ANA_SAFE_3])
              all {
                east' = res._1,
                west' = west,
                east_effects' = res._2,
                west_effects' = Set(),
                wal_violation_seen' = (wal_violation_seen or has_tx_effect(res._2)),
                partial_tx_bug_seen' = partial_tx_bug_seen,
                unauthorized_close_bug_seen' = unauthorized_close_bug_seen,
                guest_spoofed_member_bug_seen' = guest_spoofed_member_bug_seen,
                help_evicted_before_safe_bug_seen' = help_evicted_before_safe_bug_seen,
                need_evicted_before_offer_bug_seen' = need_evicted_before_offer_bug_seen,
                zombie_resurrection_bug_seen' = zombie_resurrection_bug_seen,
                forged_op_accepted_bug_seen' = forged_op_accepted_bug_seen,
                unquarantined_spike_bug_seen' = unquarantined_spike_bug_seen,
                seen_c1_ooo_answer_and_close' = seen_c1_ooo_answer_and_close,
                seen_c2_hub_cap_and_quarantine' = seen_c2_hub_cap_and_quarantine,
                seen_c3_forged_relay_rejected' = seen_c3_forged_relay_rejected,
                seen_c4_restore_inc_wins' = seen_c4_restore_inc_wins,
                seen_c5_slot_reuse_and_anti_zombie' = seen_c5_slot_reuse_and_anti_zombie,
                seen_c6_member_block_strips_vouches' = seen_c6_member_block_strips_vouches,
                seen_c7_dead_clock_sos_and_age' = seen_c7_dead_clock_sos_and_age,
            d14_obs' = d14_obs,
              }
            },
            {
              val prev_inc = east.committed.local_inc
              val res = node_recover_incarnation(east)
              val post_restore_loses_bug = match res._1.staged {
                | StagedOpsNone => false
                | StagedOpsDelta(sd) => {
                    val pre_crash_neighbor = apply_canonical_op("bo", Set(), make_empty_node("bo").committed, {
                      ...OP_ANA_SAFE_3,
                      inc: prev_inc,
                      seq: 3,
                    })
                    val post_sos: SignedCanonicalOp = {
                      op_id: "ana_post_restore_sos",
                      signer: "ana",
                      inc: sd.next_store.local_inc,
                      seq: sd.next_store.local_seq + 1,
                      epoch_day: 0,
                      atoms: [AtomMemberCheckIn({ status: StatusHelp })],
                      author_sig_valid: true,
                    }
                    val after_sos = apply_canonical_op("bo", Set(), pre_crash_neighbor, post_sos)
                    after_sos.roll_call.get(SubjMember("ana")).status != StatusHelp
                  }
              }
              all {
                east' = res._1,
                west' = west,
                east_effects' = res._2,
                west_effects' = Set(),
                wal_violation_seen' = wal_violation_seen,
                partial_tx_bug_seen' = (partial_tx_bug_seen or post_restore_loses_bug),
                unauthorized_close_bug_seen' = unauthorized_close_bug_seen,
                guest_spoofed_member_bug_seen' = guest_spoofed_member_bug_seen,
                help_evicted_before_safe_bug_seen' = help_evicted_before_safe_bug_seen,
                need_evicted_before_offer_bug_seen' = need_evicted_before_offer_bug_seen,
                zombie_resurrection_bug_seen' = zombie_resurrection_bug_seen,
                forged_op_accepted_bug_seen' = forged_op_accepted_bug_seen,
                unquarantined_spike_bug_seen' = unquarantined_spike_bug_seen,
                seen_c1_ooo_answer_and_close' = seen_c1_ooo_answer_and_close,
                seen_c2_hub_cap_and_quarantine' = seen_c2_hub_cap_and_quarantine,
                seen_c3_forged_relay_rejected' = seen_c3_forged_relay_rejected,
                seen_c4_restore_inc_wins' = seen_c4_restore_inc_wins,
                seen_c5_slot_reuse_and_anti_zombie' = seen_c5_slot_reuse_and_anti_zombie,
                seen_c6_member_block_strips_vouches' = seen_c6_member_block_strips_vouches,
                seen_c7_dead_clock_sos_and_age' = seen_c7_dead_clock_sos_and_age,
            d14_obs' = d14_obs,
              }
            },
            {
              val res = node_local_publish(east, "ana_local_sos", 0, [AtomMemberCheckIn({ status: StatusHelp })])
              val dropped_sos_bug = match res._1.staged {
                | StagedOpsNone => false
                | StagedOpsDelta(sd) => sd.next_store.roll_call.get(SubjMember("ana")).status != StatusHelp
              }
              all {
                east' = res._1,
                west' = west,
                east_effects' = res._2,
                west_effects' = Set(),
                wal_violation_seen' = (wal_violation_seen or has_tx_effect(res._2)),
                partial_tx_bug_seen' = (partial_tx_bug_seen or dropped_sos_bug),
                unauthorized_close_bug_seen' = unauthorized_close_bug_seen,
                guest_spoofed_member_bug_seen' = guest_spoofed_member_bug_seen,
                help_evicted_before_safe_bug_seen' = help_evicted_before_safe_bug_seen,
                need_evicted_before_offer_bug_seen' = need_evicted_before_offer_bug_seen,
                zombie_resurrection_bug_seen' = zombie_resurrection_bug_seen,
                forged_op_accepted_bug_seen' = forged_op_accepted_bug_seen,
                unquarantined_spike_bug_seen' = unquarantined_spike_bug_seen,
                seen_c1_ooo_answer_and_close' = seen_c1_ooo_answer_and_close,
                seen_c2_hub_cap_and_quarantine' = seen_c2_hub_cap_and_quarantine,
                seen_c3_forged_relay_rejected' = seen_c3_forged_relay_rejected,
                seen_c4_restore_inc_wins' = seen_c4_restore_inc_wins,
                seen_c5_slot_reuse_and_anti_zombie' = seen_c5_slot_reuse_and_anti_zombie,
                seen_c6_member_block_strips_vouches' = seen_c6_member_block_strips_vouches,
                seen_c7_dead_clock_sos_and_age' = seen_c7_dead_clock_sos_and_age,
            d14_obs' = d14_obs,
              }
            },
            {
              nondet obs_ep = oneOf(Set(95, 104, 250))
              val prev_ep = east.committed.epoch_floor
              val res = node_advance_epoch(east, obs_ep)
              val spiked_bug = match res._1.staged {
                | StagedOpsNone => false
                | StagedOpsDelta(sd) => (obs_ep > prev_ep + MAX_EPOCH_STEP_DAYS) and (sd.next_store.epoch_floor == obs_ep)
              }
              all {
                east' = res._1,
                west' = west,
                east_effects' = res._2,
                west_effects' = Set(),
                wal_violation_seen' = wal_violation_seen,
                partial_tx_bug_seen' = partial_tx_bug_seen,
                unauthorized_close_bug_seen' = unauthorized_close_bug_seen,
                guest_spoofed_member_bug_seen' = guest_spoofed_member_bug_seen,
                help_evicted_before_safe_bug_seen' = help_evicted_before_safe_bug_seen,
                need_evicted_before_offer_bug_seen' = need_evicted_before_offer_bug_seen,
                zombie_resurrection_bug_seen' = zombie_resurrection_bug_seen,
                forged_op_accepted_bug_seen' = forged_op_accepted_bug_seen,
                unquarantined_spike_bug_seen' = (unquarantined_spike_bug_seen or spiked_bug),
                seen_c1_ooo_answer_and_close' = seen_c1_ooo_answer_and_close,
                seen_c2_hub_cap_and_quarantine' = seen_c2_hub_cap_and_quarantine,
                seen_c3_forged_relay_rejected' = seen_c3_forged_relay_rejected,
                seen_c4_restore_inc_wins' = seen_c4_restore_inc_wins,
                seen_c5_slot_reuse_and_anti_zombie' = seen_c5_slot_reuse_and_anti_zombie,
                seen_c6_member_block_strips_vouches' = seen_c6_member_block_strips_vouches,
                seen_c7_dead_clock_sos_and_age' = seen_c7_dead_clock_sos_and_age,
            d14_obs' = d14_obs,
              }
            }
          }
        },

        // Arm 5: BlockPeer on compromised Hub ("hub1"), stolen Member ("bo"), or pre-blocked Member ("carol") (`C2`, `C6`, `P6`)
        {
          val k_ana0: BoardKey = { author: "ana", slot: 0 }
          val v_before = project_view(east)
          val bo_ready =
            v_before.board_view.keys().contains(k_ana0) and
            v_before.board_view.get(k_ana0).lifecycle == LifeAnswered(Set("bo")) and
            v_before.blob_view.keys().contains("map_v1") and
            v_before.blob_view.get("map_v1").trust == TrustVerified and
            v_before.roll_call_view.keys().contains(SubjMember("bo"))
          nondet fallback_peer = oneOf(Set("carol", "hub1", "eve"))
          val bad_peer = if (bo_ready and not(east.blocked_latch.contains("bo"))) "bo" else fallback_peer
          val had_bo_vouch = (bad_peer == "bo") and bo_ready
          val g0 = SubjGuest({ hub: "hub1", slot: 0 })
          val g1 = SubjGuest({ hub: "hub1", slot: 1 })
          val had_hub1_guests =
            (bad_peer == "hub1") and
            v_before.roll_call_view.keys().contains(g0) and
            v_before.roll_call_view.keys().contains(g1) and
            v_before.roll_call_view.get(g0).status == StatusHelp and
            (east.committed.roll_call.get(g0).cleared_by.exclude(east.blocked_latch).size() == 0)

          val r_e = node_block_peer(east, bad_peer)
          val r_w = node_block_peer(west, bad_peer)
          val v_after = project_view(r_e._1)

          val hit_c6 =
            had_bo_vouch and
            v_after.board_view.get(k_ana0).lifecycle == LifeOpen and
            v_after.blob_view.get("map_v1").trust == TrustQuarantined and
            v_after.roll_call_view.get(SubjMember("bo")).trust == TrustQuarantined
          val hit_c2 =
            had_hub1_guests and
            v_after.roll_call_view.get(g0).trust == TrustQuarantined and
            v_after.roll_call_view.get(g1).trust == TrustQuarantined

          all {
            east' = r_e._1,
            west' = r_w._1,
            east_effects' = r_e._2,
            west_effects' = r_w._2,
            wal_violation_seen' = wal_violation_seen,
            partial_tx_bug_seen' = partial_tx_bug_seen,
            unauthorized_close_bug_seen' = unauthorized_close_bug_seen,
            guest_spoofed_member_bug_seen' = guest_spoofed_member_bug_seen,
            help_evicted_before_safe_bug_seen' = help_evicted_before_safe_bug_seen,
            need_evicted_before_offer_bug_seen' = need_evicted_before_offer_bug_seen,
            zombie_resurrection_bug_seen' = zombie_resurrection_bug_seen,
            forged_op_accepted_bug_seen' = forged_op_accepted_bug_seen,
            unquarantined_spike_bug_seen' = unquarantined_spike_bug_seen,
            seen_c1_ooo_answer_and_close' = seen_c1_ooo_answer_and_close,
            seen_c2_hub_cap_and_quarantine' = (seen_c2_hub_cap_and_quarantine or hit_c2),
            seen_c3_forged_relay_rejected' = seen_c3_forged_relay_rejected,
            seen_c4_restore_inc_wins' = seen_c4_restore_inc_wins,
            seen_c5_slot_reuse_and_anti_zombie' = seen_c5_slot_reuse_and_anti_zombie,
            seen_c6_member_block_strips_vouches' = (seen_c6_member_block_strips_vouches or hit_c6),
            seen_c7_dead_clock_sos_and_age' = seen_c7_dead_clock_sos_and_age,
            d14_obs' = d14_obs,
          }
        },

        // Arm 6: Anti-entropy digest sync (`P7` + `P1` + `D14`) — East repairs West or West repairs East
        {
          nondet east_to_west = oneOf(Set(true, false))
          val src = if (east_to_west) east else west
          val dst = if (east_to_west) west else east
          val missing_set = compute_repair_ops(src, dst.committed.op_log)
          val repair_list = missing_set.fold([], (acc, op) => acc.append(op))
          val res_ops =
            if (repair_list.length() == 0) (dst, Set())
            else node_receive_batch(dst, src.self_id, true, repair_list)
          val missing_burns = compute_repair_pq_burns(src, dst.committed.pq_burn_proofs.keys())
          val res =
            missing_burns.fold(res_ops, (acc, t) => {
              val br = node_receive_pq_burn(acc._1, t, src.committed.pq_burn_proofs.get(t))
              (br._1, acc._2.union(br._2))
            })
          val true_missing_burns = src.committed.pq_burn_proofs.keys().exclude(dst.committed.pq_burn_proofs.keys())
          val sync_missed_burn =
            (true_missing_burns.size() > 0) and
            true_missing_burns.exists(t => not(res._1.blocked_latch.contains(t)))
          val burn_replicated_now =
            (true_missing_burns.size() > 0) and
            true_missing_burns.forall(t => res._1.blocked_latch.contains(t))
          all {
            east' = if (east_to_west) east else res._1,
            west' = if (east_to_west) res._1 else west,
            east_effects' = if (east_to_west) Set(SendRepairBatch(missing_set)) else res._2,
            west_effects' = if (east_to_west) res._2 else Set(SendRepairBatch(missing_set)),
            wal_violation_seen' = (wal_violation_seen or has_tx_effect(res._2)),
            partial_tx_bug_seen' = partial_tx_bug_seen,
            unauthorized_close_bug_seen' = unauthorized_close_bug_seen,
            guest_spoofed_member_bug_seen' = guest_spoofed_member_bug_seen,
            help_evicted_before_safe_bug_seen' = help_evicted_before_safe_bug_seen,
            need_evicted_before_offer_bug_seen' = need_evicted_before_offer_bug_seen,
            zombie_resurrection_bug_seen' = zombie_resurrection_bug_seen,
            forged_op_accepted_bug_seen' = forged_op_accepted_bug_seen,
            unquarantined_spike_bug_seen' = unquarantined_spike_bug_seen,
            seen_c1_ooo_answer_and_close' = seen_c1_ooo_answer_and_close,
            seen_c2_hub_cap_and_quarantine' = seen_c2_hub_cap_and_quarantine,
            seen_c3_forged_relay_rejected' = seen_c3_forged_relay_rejected,
            seen_c4_restore_inc_wins' = seen_c4_restore_inc_wins,
            seen_c5_slot_reuse_and_anti_zombie' = seen_c5_slot_reuse_and_anti_zombie,
            seen_c6_member_block_strips_vouches' = seen_c6_member_block_strips_vouches,
            seen_c7_dead_clock_sos_and_age' = seen_c7_dead_clock_sos_and_age,
            d14_obs' = {
              ...d14_obs,
              pq_burn_sync_missed_bug_seen: (d14_obs.pq_burn_sync_missed_bug_seen or sync_missed_burn),
              seen_pq_burn_replicated: (d14_obs.seen_pq_burn_replicated or burn_replicated_now),
            },
          }
        },

        // Arm 7: D14 Post-Quantum Burn (`0x25`) & Strict PQ-PSK Channel MAC (`0x26`) vs Quantum Forger
        {
          any {
            // Sub-arm 7a: External Quantum Ed25519 Forger sends bare op (`author_sig_valid=true`, `pq_mac_valid=false`)
            {
              val quantum_op: SignedCanonicalOp = {
                op_id: "quantum_forged_ana_safe",
                signer: "ana",
                inc: 99,
                seq: 99,
                epoch_day: 105,
                atoms: [AtomMemberCheckIn({ status: StatusSafe })],
                author_sig_valid: true,
              }
              val res = node_receive_batch_pq(east, "ana", true, false, [quantum_op])
              val accepted_bug = (res._1 != east) or (res._2 != Set())
              val blocked_now = (east.staged == StagedOpsNone) and not(east.blocked_latch.contains("ana")) and not(accepted_bug)
              all {
                east' = res._1,
                west' = west,
                east_effects' = res._2,
                west_effects' = Set(),
                wal_violation_seen' = (wal_violation_seen or has_tx_effect(res._2)),
                partial_tx_bug_seen' = partial_tx_bug_seen,
                unauthorized_close_bug_seen' = unauthorized_close_bug_seen,
                guest_spoofed_member_bug_seen' = guest_spoofed_member_bug_seen,
                help_evicted_before_safe_bug_seen' = help_evicted_before_safe_bug_seen,
                need_evicted_before_offer_bug_seen' = need_evicted_before_offer_bug_seen,
                zombie_resurrection_bug_seen' = zombie_resurrection_bug_seen,
                forged_op_accepted_bug_seen' = forged_op_accepted_bug_seen,
                unquarantined_spike_bug_seen' = unquarantined_spike_bug_seen,
                seen_c1_ooo_answer_and_close' = seen_c1_ooo_answer_and_close,
                seen_c2_hub_cap_and_quarantine' = seen_c2_hub_cap_and_quarantine,
                seen_c3_forged_relay_rejected' = seen_c3_forged_relay_rejected,
                seen_c4_restore_inc_wins' = seen_c4_restore_inc_wins,
                seen_c5_slot_reuse_and_anti_zombie' = seen_c5_slot_reuse_and_anti_zombie,
                seen_c6_member_block_strips_vouches' = seen_c6_member_block_strips_vouches,
                seen_c7_dead_clock_sos_and_age' = seen_c7_dead_clock_sos_and_age,
                d14_obs' = {
                  ...d14_obs,
                  quantum_forger_accepted_bug_seen: (d14_obs.quantum_forger_accepted_bug_seen or accepted_bug),
                  seen_quantum_forger_blocked: (d14_obs.seen_quantum_forger_blocked or blocked_now),
                },
              }
            },

            // Sub-arm 7b: Valid or invalid 32-byte PQ burn preimage (`0x25`) on East
            {
              nondet target = oneOf(Set("hub1", "hub2"))
              nondet preimage = oneOf(Set("preimage_hub1", "preimage_hub2", "wrong_preimage"))
              val was_valid = verify_pq_burn(target, preimage)
              val res = node_receive_pq_burn(east, target, preimage)
              val wrong_preimage_bug = not(was_valid) and ((res._1 != east) or (res._2 != Set()))
              all {
                east' = res._1,
                west' = west,
                east_effects' = res._2,
                west_effects' = Set(),
                wal_violation_seen' = (wal_violation_seen or has_tx_effect(res._2)),
                partial_tx_bug_seen' = partial_tx_bug_seen,
                unauthorized_close_bug_seen' = unauthorized_close_bug_seen,
                guest_spoofed_member_bug_seen' = guest_spoofed_member_bug_seen,
                help_evicted_before_safe_bug_seen' = help_evicted_before_safe_bug_seen,
                need_evicted_before_offer_bug_seen' = need_evicted_before_offer_bug_seen,
                zombie_resurrection_bug_seen' = zombie_resurrection_bug_seen,
                forged_op_accepted_bug_seen' = forged_op_accepted_bug_seen,
                unquarantined_spike_bug_seen' = unquarantined_spike_bug_seen,
                seen_c1_ooo_answer_and_close' = seen_c1_ooo_answer_and_close,
                seen_c2_hub_cap_and_quarantine' = seen_c2_hub_cap_and_quarantine,
                seen_c3_forged_relay_rejected' = seen_c3_forged_relay_rejected,
                seen_c4_restore_inc_wins' = seen_c4_restore_inc_wins,
                seen_c5_slot_reuse_and_anti_zombie' = seen_c5_slot_reuse_and_anti_zombie,
                seen_c6_member_block_strips_vouches' = seen_c6_member_block_strips_vouches,
                seen_c7_dead_clock_sos_and_age' = seen_c7_dead_clock_sos_and_age,
                d14_obs' = {
                  ...d14_obs,
                  pq_burn_wrong_preimage_bug_seen: (d14_obs.pq_burn_wrong_preimage_bug_seen or wrong_preimage_bug),
                },
              }
            }
          }
        }
      }
    }
  }

  // ===========================================================================
  // 7. Safety Invariants (`P1`–`P6`, `C1`–`C7`) & Witness Predicates
  // ===========================================================================

  // P1: Order-Independent Convergence — whenever East and West have committed the
  // same set of valid operation IDs, blocked_latch, and epoch_floor (regardless of
  // arrival order, duplicates, or island partitions!), their projected views MUST be identical!
  val inv_p1_convergence: bool =
    if (
      (east.staged == StagedOpsNone) and
      (west.staged == StagedOpsNone) and
      (east.blocked_latch == west.blocked_latch) and
      (east.committed.epoch_floor == west.committed.epoch_floor) and
      (east.committed.op_log == west.committed.op_log)
    ) {
      project_view(east) == project_view(west)
    } else {
      true
    }

  // P2 + C3: End-to-end author provenance & Guest/Member isolation
  val inv_p2_provenance: bool =
    not(forged_op_accepted_bug_seen) and
    not(guest_spoofed_member_bug_seen) and
    east.committed.roll_call.keys().forall(subj => match subj {
      | SubjMember(p) => MEMBERS.contains(p) and (east.committed.roll_call.get(subj).signer == p)
      | SubjGuest(g) => HUB_RELAYS.contains(g.hub) and GUEST_SLOTS.contains(g.slot) and (east.committed.roll_call.get(subj).signer == g.hub)
    })

  // P3 + C4: Clockless `(inc, seq)` monotonicity & HELP-first pinning
  val inv_p3_clockless_help_first: bool = {
    val ve = project_view(east)
    ve.roll_call_view.keys().forall(subj => {
      val row = ve.roll_call_view.get(subj)
      row.help_pinned_top == ((row.status == StatusHelp) and (row.trust != TrustQuarantined))
    }) and
    (east.committed.op_log.contains(OP_ANA_RESTORED_HELP_DEAD_CLOCK) implies (
      east.committed.roll_call.keys().contains(SubjMember("ana")) and
      east.committed.roll_call.get(SubjMember("ana")).inc >= 2
    ))
  }

  // P4: Atomic multi-op transactions & WAL durability gate
  val inv_p4_atomic_wal: bool =
    not(wal_violation_seen) and
    not(partial_tx_bug_seen)

  // P5 + C2 + C5: Fixed per-principal memory bounds, Help/Need protection, and anti-zombie pruning
  val inv_p5_bounded_anti_zombie: bool =
    not(help_evicted_before_safe_bug_seen) and
    not(need_evicted_before_offer_bug_seen) and
    not(zombie_resurrection_bug_seen) and
    (east.committed.board.keys().forall(k => MEMBERS.contains(k.author) and POST_SLOTS.contains(k.slot)))

  // P6 + C1 + C2 + C6: Immediate blocked-peer & Hub containment
  val inv_p6_revoked_containment: bool = {
    val ve = project_view(east)
    not(unauthorized_close_bug_seen) and
    // No blocked peer ever remains in an active Answered or active BlobPin pinner set
    ve.board_view.keys().forall(k => match ve.board_view.get(k).lifecycle {
      | LifeAnswered(rs) => rs.intersect(east.blocked_latch).size() == 0
      | _ => true
    }) and
    ve.blob_view.keys().forall(bid =>
      ve.blob_view.get(bid).active_pinners.intersect(east.blocked_latch).size() == 0 and
      ((ve.blob_view.get(bid).active_pinners.size() == 0) implies (ve.blob_view.get(bid).trust == TrustQuarantined))
    ) and
    // Blocked Hub guests are Quarantined unless explicitly cleared by an UNBLOCKED Coordinator (`C2`, `C6`, `C10`)
    east.committed.roll_call.keys().forall(subj => match subj {
      | SubjGuest(g) =>
          if (
            (east.committed.roll_call.get(subj).inc > 0) and
            east.blocked_latch.contains(g.hub) and
            (east.committed.roll_call.get(subj).cleared_by.exclude(east.blocked_latch).size() == 0)
          ) {
            ve.roll_call_view.get(subj).trust == TrustQuarantined
          } else {
            true
          }
      | SubjMember(p) =>
          if (east.blocked_latch.contains(p)) {
            ve.roll_call_view.get(subj).trust == TrustQuarantined
          } else {
            true
          }
    })
  }

  // C7: Monotonic epoch_floor with +30d spike quarantine
  val inv_c7_epoch_safety: bool =
    not(unquarantined_spike_bug_seen) and
    (east.committed.epoch_floor >= 100)

  // C8 + P2 + P6: Only coordinators ever hold a bulletin register, and the pinned bulletin is
  // exactly the newest `(lamport, coord_rank)` non-cleared register of an UNBLOCKED coordinator.
  val inv_c8_bulletin_authority: bool = {
    val st = east.committed
    val live = st.bulletins.keys().exclude(east.blocked_latch)
    st.bulletins.keys().forall(a => COORDINATORS.contains(a)) and
    // C4 register monotonicity: no committed bulletin op from `a` is newer than `a`'s register.
    st.bulletins.keys().forall(a => st.op_log.forall(op =>
      ((op.signer == a) and op_sets_bulletin(op)) implies
        not(pair_gt(op.inc, op.seq, st.bulletins.get(a).inc, st.bulletins.get(a).seq))
    )) and
    match project_view(east).bulletin {
      | NoBulletin =>
          live.forall(a => bulletin_is_newest(st.bulletins, live, a) implies (st.bulletins.get(a).msg == ""))
      | Pinned(p) =>
          live.contains(p.author) and
          (p.msg != "") and
          (st.bulletins.get(p.author).msg == p.msg) and
          (st.bulletins.get(p.author).lamport == p.lamport) and
          bulletin_is_newest(st.bulletins, live, p.author)
    }
  }

  // D14 (PQ-1 + PQ-2 + P1 + P4 + P6): 32-byte PQ burn commitment soundness, island burn
  // replication, and StrictPqMac blocking external Quantum Ed25519 forgers.
  val inv_d14_pq_burn_and_mac: bool =
    not(d14_obs.pq_burn_wrong_preimage_bug_seen) and
    not(d14_obs.quantum_forger_accepted_bug_seen) and
    not(d14_obs.pq_burn_sync_missed_bug_seen) and
    east.committed.pq_burn_proofs.keys().forall(t =>
      verify_pq_burn(t, east.committed.pq_burn_proofs.get(t)) and
      east.blocked_latch.contains(t)
    ) and
    west.committed.pq_burn_proofs.keys().forall(t =>
      verify_pq_burn(t, west.committed.pq_burn_proofs.get(t)) and
      west.blocked_latch.contains(t)
    )

  val inv: bool =
    inv_d14_pq_burn_and_mac and
    inv_c8_bulletin_authority and
    inv_p1_convergence and
    inv_p2_provenance and
    inv_p3_clockless_help_first and
    inv_p4_atomic_wal and
    inv_p5_bounded_anti_zombie and
    inv_p6_revoked_containment and
    inv_c7_epoch_safety

  // D14 non-vacuity witness: both a verified PQ burn replicated across islands AND a Quantum
  // Ed25519 Forger rejected under StrictPqMac!
  val wit_d14_pq_burn_and_mac_verified: bool =
    d14_obs.seen_pq_burn_replicated and
    d14_obs.seen_quantum_forger_blocked

  // Non-vacuity witness predicates (`quint run --invariant=not(wit_c*)` MUST find violation!)
  val wit_c1_ooo_answer_and_close: bool = seen_c1_ooo_answer_and_close
  val wit_c2_hub_cap_and_quarantine: bool = seen_c2_hub_cap_and_quarantine
  val wit_c3_forged_relay_rejected: bool = seen_c3_forged_relay_rejected
  val wit_c4_restore_inc_wins: bool = seen_c4_restore_inc_wins
  val wit_c5_slot_reuse_and_anti_zombie: bool = seen_c5_slot_reuse_and_anti_zombie
  val wit_c6_member_block_strips_vouches: bool = seen_c6_member_block_strips_vouches
  val wit_c7_dead_clock_sos_and_age: bool = seen_c7_dead_clock_sos_and_age

  // C8 witnesses (state predicates over `east`):
  // a newer coordinator bulletin supersedes another coordinator's older one,
  val wit_c8_newer_bulletin_wins: bool =
    east.committed.bulletins.keys().contains("dana") and
    project_view(east).bulletin == Pinned({ author: "eve", lamport: 2, msg: "boil" })
  // equal Lamport counters resolve deterministically by coordinator rank,
  val wit_c8_lamport_tie_broken: bool =
    east.committed.bulletins.keys() == Set("dana", "eve") and
    east.committed.bulletins.get("dana").lamport == east.committed.bulletins.get("eve").lamport and
    project_view(east).bulletin == Pinned({ author: "eve", lamport: 1, msg: "tie" })
  // a winning clear hides every older bulletin,
  val wit_c8_clear_hides_bulletin: bool =
    east.committed.bulletins.keys() == Set("dana", "eve") and
    east.committed.bulletins.get("dana").msg == "" and
    project_view(east).bulletin == NoBulletin
  // and blocking the winning coordinator falls back to the next unblocked bulletin.
  val wit_c8_block_falls_back: bool =
    east.blocked_latch.contains("eve") and
    east.committed.bulletins.keys().contains("eve") and
    project_view(east).bulletin == Pinned({ author: "dana", lamport: 1, msg: "water" })

  // C10 witness: a blocked Hub's guest row cleared by an unblocked coordinator projects
  // TrustGuestViaHub, and blocking that coordinator re-quarantines the row (`C6` + `C10`).
  val wit_c10_clear_quarantine_and_coord_revoke: bool = {
    val g0 = SubjGuest({ hub: "hub1", slot: 0 })
    east.blocked_latch.contains("hub1") and
    east.blocked_latch.contains("eve") and
    east.committed.roll_call.keys().contains(g0) and
    (east.committed.roll_call.get(g0).inc > 0) and
    east.committed.roll_call.get(g0).cleared_by.contains("eve") and
    project_view(east).roll_call_view.get(g0).trust == TrustQuarantined
  }

}
