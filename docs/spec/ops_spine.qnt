// -*- mode: Bluespec; -*-
// Open Lantern — Spine 5 Formal Specification (`lantern-ops`)
// Covers: Commutative CRDT Roll Call & Mutual-Aid Board (`P1`), self-authenticating
// author/hub signatures across forward-secret ferry/repair relays (`P2`, `C3`, `P7`),
// clockless `(incarnation, tx_seq)` ordering with spare-device recovery (`P3`, `C4`),
// all-or-nothing `OpsTx` batches + WAL durability gate (`P4`), per-Hub bounded guest
// slots + quarantine (`P5`, `C2`), per-author bounded monotonic board slots with
// anti-zombie pruning (`C1`, `C5`), revoked-member vouch stripping (`P6`, `C6`),
// advisory coarse `epoch_day` age/clock-health projection (`C7`), and the `D15`/`D16`
// lineage-bound roster: grow-only signed `RosterVouch` edges from anchored coordinators, with
// the lineage-derived revoked set replacing `blocked_latch` as the trust filter.

module ops_spine {

  // ===========================================================================
  // 1. Bounded Constants & Domain Types
  // ===========================================================================

  pure val MEMBERS: Set[str] = Set("ana", "bo", "carol", "dana", "eve")
  pure val COORDINATORS: Set[str] = Set("dana", "eve")
  pure val HUB_RELAYS: Set[str] = Set("hub1", "hub2")
  pure val ALL_PRINCIPALS: Set[str] = MEMBERS.union(HUB_RELAYS)
  // D15/D16: `MEMBERS`/`COORDINATORS`/`HUB_RELAYS` are every island's configured ANCHORS. The
  // candidates below are anchored nowhere: they become effective only through a live lineage of
  // signed `RosterVouch` edges from an effective coordinator.
  pure val VOUCH_CANDIDATES: Set[str] = Set("mia", "nik")
  pure val KNOWN_IDS: Set[str] = ALL_PRINCIPALS.union(VOUCH_CANDIDATES)
  // P5: per-voucher edge cap (Rust `OpsConfig::max_roster_vouches_per_voucher`, `1` in `quint_spine5`).
  pure val MAX_ROSTER_VOUCHES_PER_VOUCHER: int = 1

  pure val GUEST_SLOTS: Set[int] = Set(0, 1)
  pure val POST_SLOTS: Set[int] = Set(0, 1)
  pure val KNOWN_BLOBS: Set[str] = Set("map_v1", "fw_v2")

  pure val MAX_EPOCH_STEP_DAYS: int = 30
  pure val MAX_LAMPORT: int = 10

  type GuestDispositionAction =
    | DispKeep
    | DispDismiss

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

  // C18: a mark register holds, per signer, the newest entry version that signer marked. A mark
  // counts only while it equals the entry's own version; a newer one waits for that version.
  type MarkRegister = str -> (int, int)

  // `(inc, seq)` is the version of the newest check-in body; only a check-in sets it (`C18`).
  // `inc == 0` is a placeholder holding coordinator marks that arrived first.
  type CheckInRecord = {
    inc: int,
    seq: int,
    status: WelfareStatus,
    epoch_day: int,
    signer: str,
    dismissed_by: Set[str],
    ver_cleared_by: MarkRegister,
    ver_dismissed_by: MarkRegister,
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

  // `(slot_inc, slot_seq)` is the version of the newest post body; only the author's
  // `AtomOpenPost` sets it (`C18`). `slot_inc == 0` is a placeholder holding marks that arrived
  // first. `author_closed` is the newest version the author closed, `(0, 0)` if none.
  type PostSlotRecord = {
    slot_inc: int,
    slot_seq: int,
    post_kind: PostKind,
    q_code: int,
    epoch_day: int,
    responders: MarkRegister,
    author_closed: (int, int),
    coord_closers: MarkRegister,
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
    | AtomDismissQuarantined({ hub: str, slot: int })
    | AtomSetGuestDisposition({
        disp_action: GuestDispositionAction,
        hub: str,
        slot: int,
        target_inc: int,
        target_seq: int,
      })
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

  // D15: `0x28 RosterVouchV1` — `voucher` endorses `peer` (optionally as Coordinator / Hub relay).
  // `sig_valid == false` models a forged or corrupted signature. `commit` is the optional PQ burn
  // commitment claimed for `peer` (`""` = none); only `peer`'s own claim counts (`C16`).
  type RosterVouch = {
    voucher: str,
    peer: str,
    is_coord: bool,
    is_hub: bool,
    commit: str,
    sig_valid: bool,
  }

  type BurnCommit = { peer: str, commit: str }

  // D15: effective roster = anchors + live lineage; `revoked` replaces `blocked_latch` as the
  // trust filter for validation, projection, digests, repair and compaction.
  type Roster = {
    members: Set[str],
    coords: Set[str],
    hubs: Set[str],
    revoked: Set[str],
  }

  type CommittedOpsStore = {
    epoch_floor: int,
    local_inc: int,
    local_seq: int,
    roll_call: SubjectKey -> CheckInRecord,
    board: BoardKey -> PostSlotRecord,
    blob_pins: str -> Set[str],
    bulletins: str -> BulletinRecord,
    pq_burn_proofs: str -> str,
    // D15/D16: verified signed lineage edges (Rust `roster_vouches`), at most one per `(voucher, peer)`.
    roster_vouches: Set[RosterVouch],
    // C16: PQ burn commitments signed by the peer they belong to (Rust `self_burn_commits`).
    self_burn_commits: Set[BurnCommit],
    op_log: Set[SignedCanonicalOp],
    // Ghost (spec-only, not in Rust): every op ever applied to this store. Unlike `op_log` it is
    // never compacted, so P1 can compare islands with identical applied HISTORY (`inv_p1_convergence`).
    applied_log: Set[SignedCanonicalOp],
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

  type HardeningObservers = {
    lamport_self_pin_bug_seen: bool,
    seen_f01_equiv_compacted_sync: bool,
    seen_f05_dismiss_revoke_and_reuse: bool,
    seen_f06_lamport_self_healed: bool,
    ever_blocked_east: Set[str],
    ever_blocked_west: Set[str],
  }

  type SupportFactKey =
    | FactMemberCheckIn(str)
    | FactGuestCheckIn({ hub: str, slot: int })
    | FactQuarantineDismiss({ hub: str, slot: int, coord: str })
    | FactGuestVerClear({ hub: str, slot: int, coord: str })
    | FactGuestVerDismiss({ hub: str, slot: int, coord: str })
    | FactBoardOpen(BoardKey)
    | FactBoardAnswered({ author: str, slot: int, responder: str })
    | FactBoardClosed({ author: str, slot: int, closer: str })
    | FactBlobPin({ blob_id: str, pinner: str })
    | FactBulletin(str)

  // D14: Public registered 32-byte PQ burn commitments (write-once per principal)
  // and their matching offline cold preimages (never stored in online field vaults).
  pure val PQ_BURN_COMMITS: str -> str = Map(
    "hub1" -> "commit_hub1",
    "hub2" -> "commit_hub2",
    "eve" -> "commit_eve",
  )

  pure def derive_pq_burn_commit(target: str, preimage: str): str =
    if (target == "hub1" and preimage == "preimage_hub1") "commit_hub1"
    else if (target == "hub2" and preimage == "preimage_hub2") "commit_hub2"
    else if (target == "eve" and preimage == "preimage_eve") "commit_eve"
    // `mia` is no anchor: her commitments are only ever heard over the air (`C16`). `eve` invents
    // the forged one; whoever steals `mia`'s key signs the stolen one.
    else if (target == "mia" and preimage == "preimage_mia") "commit_mia"
    else if (target == "mia" and preimage == "preimage_mia_stolen") "commit_mia_stolen"
    else if (target == "mia" and preimage == "preimage_mia_forged") "commit_mia_forged"
    else "mismatch"

  // C16: a preimage counts if it opens a Desk commitment (`PQ_BURN_COMMITS`) or any commitment
  // the target signed for itself.
  pure def verify_pq_burn(held: Set[BurnCommit], target: str, preimage: str): bool = {
    val opened = derive_pq_burn_commit(target, preimage)
    (PQ_BURN_COMMITS.keys().contains(target) and (opened == PQ_BURN_COMMITS.get(target))) or
    held.contains({ peer: target, commit: opened })
  }

  // ---------------------------------------------------------------------------
  // D15 / D16 lineage-bound roster
  // ---------------------------------------------------------------------------

  // Rust `PeerId` byte order of the conformance key bank (asserted in `ops_spine_itf.rs`):
  // the per-voucher cap keeps the LOWEST-ranked peers.
  pure def peer_rank(p: str): int =
    if (p == "dana") 1 else if (p == "carol") 2 else if (p == "eve") 3 else if (p == "hub2") 4
    else if (p == "nik") 5 else if (p == "mia") 6 else if (p == "ana") 7 else if (p == "bo") 8
    else if (p == "mallory") 9 else if (p == "hub1") 10 else 0

  // Canonical-encoding order of two vouches for the same `(voucher, peer)`: their bytes first
  // differ in the flags byte (`bit0 = has commit`, `bit1 = is_coord`, `bit2 = is_hub`; Ed25519 is
  // deterministic), then in the commitment bytes (order asserted in `ops_spine_itf.rs`).
  pure def vouch_enc_rank(v: RosterVouch): int =
    10 * ((if (v.commit != "") 1 else 0) + (if (v.is_coord) 2 else 0) + (if (v.is_hub) 4 else 0)) +
    (if (v.commit == "commit_mia_stolen") 1 else 0)

  // One fixpoint pass: edges of unblocked effective coordinators grant membership/roles to
  // unblocked peers (Rust `compute_effective_roster`).
  pure def roster_pass(edges: Set[RosterVouch], blocked: Set[str], r: Roster): Roster = {
    val live = edges.filter(e =>
      not(blocked.contains(e.voucher)) and r.coords.contains(e.voucher) and not(blocked.contains(e.peer))
    )
    {
      ...r,
      members: r.members.union(live.map(e => e.peer)),
      coords: r.coords.union(live.filter(e => e.is_coord).map(e => e.peer)),
      hubs: r.hubs.union(live.filter(e => e.is_hub).map(e => e.peer)),
    }
  }

  // D15: anchors ∪ live lineage (fixpoint: every lineage path has at most |VOUCH_CANDIDATES|
  // hops), and `revoked` = `blocked_latch` ∪ every non-anchored principal that is not effective
  // (edge endpoints and store residue, incl. peers whose edge the cap evicted).
  pure def effective_roster(edges: Set[RosterVouch], blocked: Set[str]): Roster = {
    val anchors: Roster = { members: MEMBERS, coords: COORDINATORS, hubs: HUB_RELAYS, revoked: blocked }
    if (edges == Set()) {
      // No lineage edges: anchors + `blocked_latch` (Rust `OpsState::lineage` fast path).
      anchors
    } else {
      val fix = range(0, VOUCH_CANDIDATES.size() + 1).foldl(anchors, (acc, _i) => roster_pass(edges, blocked, acc))
      val known = fix.members.union(fix.hubs).union(fix.coords)
      val endpoints = edges.map(e => e.voucher).union(edges.map(e => e.peer))
      { ...fix, revoked: blocked.union(VOUCH_CANDIDATES.union(endpoints).exclude(known)) }
    }
  }

  // Anchors only (no lineage edges, nothing blocked).
  pure val ANCHOR_ROSTER: Roster = effective_roster(Set(), Set())

  pure def node_roster(node: NodeState): Roster =
    effective_roster(node.committed.roster_vouches, node.blocked_latch)

  pure def live_principal(r: Roster, p: str): bool =
    (r.members.contains(p) or r.hubs.contains(p)) and not(r.revoked.contains(p))

  pure def live_coordinator(r: Roster, p: str): bool =
    r.coords.contains(p) and not(r.revoked.contains(p))

  // C20: everyone whose coordinator marks do not count right now: the revoked, and known peers
  // without the coordinator role (Rust `sidelined_peers`).
  pure def sidelined(r: Roster): Set[str] =
    r.revoked.union(r.members.union(r.hubs).exclude(r.coords))

  // D15 + P1 + P5: order-independent join of an already-verified vouch. A duplicate
  // `(voucher, peer)` keeps the greater canonical encoding; then each voucher keeps its
  // `MAX_ROSTER_VOUCHES_PER_VOUCHER` lowest-`peer_rank` edges (deterministic top-K).
  pure def edge_join(edges: Set[RosterVouch], v: RosterVouch): Set[RosterVouch] = {
    val same = edges.filter(e => (e.voucher == v.voucher) and (e.peer == v.peer))
    val merged =
      if (same.exists(e => vouch_enc_rank(e) >= vouch_enc_rank(v))) edges
      else edges.exclude(same).union(Set(v))
    val outs = merged.filter(e => e.voucher == v.voucher)
    val kept = outs.filter(e =>
      outs.filter(o => peer_rank(o.peer) < peer_rank(e.peer)).size() < MAX_ROSTER_VOUCHES_PER_VOUCHER
    )
    merged.exclude(outs).union(kept)
  }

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

  // --- C18 mark registers ---------------------------------------------------

  pure def ver_gt(a: (int, int), b: (int, int)): bool = pair_gt(a._1, a._2, b._1, b._2)
  pure def ver_lt(a: (int, int), b: (int, int)): bool = pair_lt(a._1, a._2, b._1, b._2)

  // Signers whose mark is for exactly version `v`.
  pure def marks_at(m: MarkRegister, v: (int, int)): Set[str] =
    m.keys().filter(p => m.get(p) == v)

  // Raise `who`'s register to `v` if that is newer.
  pure def raise_mark(m: MarkRegister, who: str, v: (int, int)): MarkRegister =
    if (m.keys().contains(who) and not(ver_gt(v, m.get(who)))) m else m.put(who, v)

  // Drop marks for versions older than `v` (`P5`).
  pure def prune_marks(m: MarkRegister, v: (int, int)): MarkRegister =
    m.keys().filter(p => not(ver_lt(m.get(p), v))).mapBy(p => m.get(p))

  pure def row_ver(r: CheckInRecord): (int, int) = (r.inc, r.seq)
  pure def row_has_body(r: CheckInRecord): bool = r.inc > 0
  pure def row_cleared(r: CheckInRecord): Set[str] = marks_at(r.ver_cleared_by, row_ver(r))
  pure def row_dismissed(r: CheckInRecord): Set[str] = marks_at(r.ver_dismissed_by, row_ver(r))

  pure def post_ver(r: PostSlotRecord): (int, int) = (r.slot_inc, r.slot_seq)
  pure def post_has_body(r: PostSlotRecord): bool = r.slot_inc > 0
  pure def post_responders(r: PostSlotRecord): Set[str] = marks_at(r.responders, post_ver(r))
  pure def post_coord_closers(r: PostSlotRecord): Set[str] = marks_at(r.coord_closers, post_ver(r))
  pure def post_author_closed(r: PostSlotRecord): bool = post_has_body(r) and (r.author_closed == post_ver(r))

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

  // F-01: Whole-record deterministic equivocation tie-breakers at equal `(inc, seq)` / `(slot_inc, slot_seq)`.
  pure def checkin_equiv_beats(st1: WelfareStatus, ep1: int, st2: WelfareStatus, ep2: int): bool =
    (status_rank(st1) > status_rank(st2)) or
    ((status_rank(st1) == status_rank(st2)) and (ep1 > ep2))

  pure def post_equiv_beats(
    k1: PostKind, q1: int, e1: int,
    k2: PostKind, q2: int, e2: int
  ): bool =
    (kind_rank(k1) > kind_rank(k2)) or
    ((kind_rank(k1) == kind_rank(k2)) and (
      (q1 > q2) or ((q1 == q2) and (e1 > e2))
    ))

  // Lexicographic rank over bounded bulletin messages for equal-`(inc, seq)` whole-record join (`F-01`, `C8`).
  pure def bulletin_msg_rank(m: str): int =
    if (m == "") 0
    else if (m == "all_clear") 1
    else if (m == "boil") 2
    else if (m == "calm") 3
    else if (m == "evac") 4
    else if (m == "fake") 5
    else if (m == "rogue") 6
    else if (m == "tie") 7
    else if (m == "water") 8
    else 9

  pure def bulletin_equiv_beats(l1: int, m1: str, l2: int, m2: str): bool =
    (l1 > l2) or ((l1 == l2) and (bulletin_msg_rank(m1) > bulletin_msg_rank(m2)))

  // Deterministic content-addressed `OpHash` rank for `compact_op_log` tie-breaking (`F-01`, `C11`).
  pure def op_id_rank(id: str): int =
    if (id == "ana_safe_1") 1
    else if (id == "ana_safe_3") 2
    else if (id == "ana_inc2_help_0") 3
    else if (id == "bo_safe_mon") 4
    else if (id == "ana_need_0_1") 5
    else if (id == "bo_ans_ana") 6
    else if (id == "bo_pin_map") 121
    else if (id == "dana_close_ana_0_1") 7
    else if (id == "ana_close_0_1") 8
    else if (id == "ana_reuse_0_2") 9
    else if (id == "carol_bad_tx") 10
    else if (id == "carol_bad_close") 120
    else if (id == "forged_ana_safe") 11
    else if (id == "hub1_spoof_ana") 12
    else if (id == "hub1_g0_help") 13
    else if (id == "hub1_g1_safe") 14
    else if (id == "eve_dismiss_hub1_g0") 15
    else if (id == "dana_bulletin_water") 16
    else if (id == "eve_bulletin_boil") 17
    else if (id == "eve_bulletin_tie") 18
    else if (id == "dana_bulletin_clear") 19
    else if (id == "carol_forged_bulletin") 20
    else if (id == "hub1_rot_safe") 21
    else if (id == "bo_local_post") 22
    else if (id == "ana_post_restore_sos") 23
    else if (id == "ana_local_sos") 24
    else if (id == "quantum_forged_ana_safe") 25
    else if (id == "ana_eq_help_low") 101
    else if (id == "ana_eq_safe_high") 102
    else if (id == "dana_eq_bul_hi_low") 103
    else if (id == "dana_eq_bul_lo_high") 104
    else if (id == "hub2_g0_s1") 105
    else if (id == "eve_dis_h2_g0_s1") 106
    else if (id == "hub2_g1_s1") 107
    else if (id == "dana_dis_h2_g1_s1") 108
    else if (id == "hub2_g1_s3_reuse") 109
    else if (id == "dana_keep_h2_g0_s1") 110
    else if (id == "eve_bul_rogue_9") 111
    else if (id == "dana_bul_counter_10") 112
    else if (id == "dana_bul_heal") 113
    else if (id == "eve_close_ana_0_1") 114
    else if (id == "hub1_bad_pin_fw") 115
    else if (id == "ana_pin_fw_v2") 116
    else if (id == "hub2_g0_s4_help") 117
    else if (id == "carol_ans_ana_unseen") 118
    else if (id == "eve_dis_h1_g0_unseen") 119
    else 0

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
    // D15: the lineage-derived revoked set replaces `blocked_latch` as the projection filter.
    val blk = node_roster(node).revoked
    // C20: coordinator marks count only while their signer is a live coordinator.
    val out = sidelined(node_roster(node))

    val rc_keys = st.roll_call.keys().filter(subj => {
      val r = st.roll_call.get(subj)
      // C15: a slot-wide dismissal hides the row only while its Hub is revoked.
      val slot_dismissed = blk.contains(r.signer) and (r.dismissed_by.exclude(out).size() > 0)
      row_has_body(r) and (row_dismissed(r).exclude(out).size() == 0) and not(slot_dismissed)
    })
    val rc_view = rc_keys.mapBy(subj => {
      val rec = st.roll_call.get(subj)
      val trust = match subj {
        | SubjMember(p) =>
            if (blk.contains(p)) TrustQuarantined else TrustVerified
        | SubjGuest(g) =>
            if (row_cleared(rec).exclude(out).size() > 0) TrustGuestViaHub
            else if (blk.contains(g.hub)) TrustQuarantined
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

    val bd_keys = st.board.keys().filter(k => post_has_body(st.board.get(k)))
    val bd_view = bd_keys.mapBy(k => {
      val rec = st.board.get(k)
      // C6 + C18 + C20: only marks for this exact post version count, from unblocked members
      // and live coordinators.
      val live_coords = post_coord_closers(rec).exclude(out)
      val live_resps = post_responders(rec).exclude(blk)
      val is_closed = post_author_closed(rec) or (live_coords.size() > 0)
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
    val live_bulletin_authors = st.bulletins.keys().exclude(out)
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
  pure def atom_authorized(r: Roster, signer: str, atom: OpsAtom): bool =
    match atom {
      | AtomMemberCheckIn(_) =>
          // P2: Only keyed Flock members can update Member Roll Call rows; Hubs cannot!
          r.members.contains(signer)
      | AtomGuestCheckIn(g) =>
          // C2: Only configured Shelter Hubs can publish bounded Guest slots!
          r.hubs.contains(signer) and GUEST_SLOTS.contains(g.slot)
      | AtomOpenPost(p) =>
          r.members.contains(signer) and POST_SLOTS.contains(p.slot) and (p.slot_inc >= 1) and (p.slot_seq >= 1)
      | AtomMarkAnswered(a) =>
          // C1: Any Flock member can mark Answered; Hubs/guests cannot!
          r.members.contains(signer) and r.members.contains(a.target_author) and POST_SLOTS.contains(a.slot) and (a.slot_inc >= 1) and (a.slot_seq >= 1)
      | AtomClosePost(c) =>
          // C1: ONLY the post's author OR a designated Shelter Coordinator can Close!
          r.members.contains(signer) and r.members.contains(c.target_author) and
          ((signer == c.target_author) or r.coords.contains(signer)) and
          POST_SLOTS.contains(c.slot) and (c.slot_inc >= 1) and (c.slot_seq >= 1)
      | AtomPinBlob(b) =>
          r.members.contains(signer) and KNOWN_BLOBS.contains(b.blob_id)
      | AtomDismissQuarantined(cq) =>
          r.coords.contains(signer) and r.hubs.contains(cq.hub) and GUEST_SLOTS.contains(cq.slot)
      | AtomSetGuestDisposition(gd) =>
          // F-05: Version-bound guest Keep | Dismiss disposition authorized only for Coordinators.
          r.coords.contains(signer) and r.hubs.contains(gd.hub) and GUEST_SLOTS.contains(gd.slot) and
          (gd.target_inc >= 1) and (gd.target_seq >= 1)
      | AtomSetBulletin(b) =>
          // C8 + F-06: ONLY designated Coordinators can pin or clear the bulletin within bounded Lamport range!
          r.coords.contains(signer) and (b.lamport >= 1) and (b.lamport <= MAX_LAMPORT)
    }

  // C20: an atom only a coordinator may sign: every coordinator-only kind, and a close of
  // someone else's post. Decided from the op alone, so every node agrees.
  pure def atom_needs_coordinator(signer: str, atom: OpsAtom): bool =
    match atom {
      | AtomDismissQuarantined(_) => true
      | AtomSetGuestDisposition(_) => true
      | AtomSetBulletin(_) => true
      | AtomClosePost(c) => c.target_author != signer
      | _ => false
    }

  pure def op_acts_as_coordinator(op: SignedCanonicalOp): bool =
    op.atoms.foldl(false, (acc, at) => acc or atom_needs_coordinator(op.signer, at))

  // C21: the other peer whose entry an atom marks ("" if none, or the signer's own).
  pure def atom_marks_entry_of(signer: str, atom: OpsAtom): str = {
    val target = match atom {
      | AtomMarkAnswered(a) => a.target_author
      | AtomClosePost(c) => c.target_author
      | AtomDismissQuarantined(cq) => cq.hub
      | AtomSetGuestDisposition(gd) => gd.hub
      | _ => ""
    }
    if (target == signer) "" else target
  }

  // C21: one signature covers all atoms, and an op is held back whole while its signer lacks
  // the coordinator role (`C20`) or the peer whose entry it marks has no lineage (`C19`). So
  // all its atoms must wait on the same things (Rust `SignedOpsTxV1::standing`).
  pure def op_one_standing(op: SignedCanonicalOp): bool =
    (op.atoms.length() == 0) or {
      val first = op.atoms[0]
      op.atoms.foldl(true, (acc, at) => acc and
        (atom_needs_coordinator(op.signer, at) == atom_needs_coordinator(op.signer, first)) and
        (atom_marks_entry_of(op.signer, at) == atom_marks_entry_of(op.signer, first)))
    }

  pure def op_valid_for_node(r: Roster, op: SignedCanonicalOp): bool =
    // C3 + P2 + P6 + D15: Require valid inner author/hub signature, a LIVE principal of the
    // effective roster (anchored or live lineage, not revoked), positive (inc, seq), and EVERY
    // atom in the transaction valid (`P4` all-or-nothing!).
    op.author_sig_valid and
    live_principal(r, op.signer) and
    (op.inc >= 1) and
    (op.seq >= 1) and
    (op.atoms.length() >= 1) and
    op_one_standing(op) and
    op.atoms.foldl(true, (acc, at) => acc and atom_authorized(r, op.signer, at))

  pure val EMPTY_SLOT_REC: PostSlotRecord = {
    slot_inc: 0,
    slot_seq: 0,
    post_kind: PostOffer,
    q_code: 0,
    epoch_day: 0,
    responders: Map(),
    author_closed: (0, 0),
    coord_closers: Map(),
  }

  pure def empty_row(signer: str): CheckInRecord = {
    inc: 0,
    seq: 0,
    status: StatusSafe,
    epoch_day: 0,
    signer: signer,
    dismissed_by: Set(),
    ver_cleared_by: Map(),
    ver_dismissed_by: Map(),
  }

  // Join a check-in body into its row. A strictly newer `(inc, seq)` replaces the body and
  // drops marks for the older one (`F-05`); an equal one is a whole-record tie-break (`F-01`).
  pure def merge_checkin(cur: CheckInRecord, op: SignedCanonicalOp, status: WelfareStatus): CheckInRecord = {
    // C4 + P3: Strictly lexicographic (inc, seq), NEVER wall-clock epoch_day!
    val newer = pair_gt(op.inc, op.seq, cur.inc, cur.seq)
    val equal_wins =
      (op.inc == cur.inc) and (op.seq == cur.seq) and
      checkin_equiv_beats(status, op.epoch_day, cur.status, cur.epoch_day)
    if (newer or equal_wins) {
      {
        ...cur,
        inc: op.inc,
        seq: op.seq,
        status: status,
        epoch_day: op.epoch_day,
        signer: op.signer,
        ver_cleared_by: prune_marks(cur.ver_cleared_by, (op.inc, op.seq)),
        ver_dismissed_by: prune_marks(cur.ver_dismissed_by, (op.inc, op.seq)),
      }
    } else {
      cur
    }
  }

  pure def apply_atom(store: CommittedOpsStore, op: SignedCanonicalOp, atom: OpsAtom): CommittedOpsStore =
    match atom {
      | AtomMemberCheckIn(mc) => {
          val subj = SubjMember(op.signer)
          val cur = if (store.roll_call.keys().contains(subj)) store.roll_call.get(subj) else empty_row(op.signer)
          { ...store, roll_call: store.roll_call.put(subj, merge_checkin(cur, op, mc.status)) }
        }

      | AtomGuestCheckIn(gc) => {
          val subj = SubjGuest({ hub: op.signer, slot: gc.slot })
          val cur = if (store.roll_call.keys().contains(subj)) store.roll_call.get(subj) else empty_row(op.signer)
          { ...store, roll_call: store.roll_call.put(subj, merge_checkin(cur, op, gc.status)) }
        }

      | AtomOpenPost(op_post) => {
          val bkey: BoardKey = { author: op.signer, slot: op_post.slot }
          val cur = if (store.board.keys().contains(bkey)) store.board.get(bkey) else EMPTY_SLOT_REC
          val ver = (op_post.slot_inc, op_post.slot_seq)
          // C5: Anti-zombie monotonic slot lattice!
          val newer = ver_gt(ver, post_ver(cur))
          // Equal (slot_inc, slot_seq): whole-record tie-break (`F-01`).
          val equal_wins =
            (ver == post_ver(cur)) and
            post_equiv_beats(op_post.post_kind, op_post.q_code, op.epoch_day, cur.post_kind, cur.q_code, cur.epoch_day)
          if (newer or equal_wins) {
            // C18: marks waiting for this version start to count; older ones are dropped.
            val fresh: PostSlotRecord = {
              slot_inc: op_post.slot_inc,
              slot_seq: op_post.slot_seq,
              post_kind: op_post.post_kind,
              q_code: op_post.q_code,
              epoch_day: op.epoch_day,
              responders: prune_marks(cur.responders, ver),
              author_closed: if (ver_lt(cur.author_closed, ver)) (0, 0) else cur.author_closed,
              coord_closers: prune_marks(cur.coord_closers, ver),
            }
            { ...store, board: store.board.put(bkey, fresh) }
          } else {
            store
          }
        }

      | AtomMarkAnswered(ans) => {
          val bkey: BoardKey = { author: ans.target_author, slot: ans.slot }
          val cur = if (store.board.keys().contains(bkey)) store.board.get(bkey) else EMPTY_SLOT_REC
          val ver = (ans.slot_inc, ans.slot_seq)
          if (ver_lt(ver, post_ver(cur))) {
            store
          } else {
            // C18: never touches the post body or its version.
            val merged = { ...cur, responders: raise_mark(cur.responders, op.signer, ver) }
            { ...store, board: store.board.put(bkey, merged) }
          }
        }

      | AtomClosePost(cl) => {
          val bkey: BoardKey = { author: cl.target_author, slot: cl.slot }
          val cur = if (store.board.keys().contains(bkey)) store.board.get(bkey) else EMPTY_SLOT_REC
          val ver = (cl.slot_inc, cl.slot_seq)
          val is_auth = (op.signer == cl.target_author)
          if (ver_lt(ver, post_ver(cur))) {
            store
          } else {
            val merged = {
              ...cur,
              author_closed: if (is_auth and ver_gt(ver, cur.author_closed)) ver else cur.author_closed,
              coord_closers: if (is_auth) cur.coord_closers else raise_mark(cur.coord_closers, op.signer, ver),
            }
            { ...store, board: store.board.put(bkey, merged) }
          }
        }

      | AtomPinBlob(pb) => {
          val cur_p = if (store.blob_pins.keys().contains(pb.blob_id)) store.blob_pins.get(pb.blob_id) else Set()
          { ...store, blob_pins: store.blob_pins.put(pb.blob_id, cur_p.union(Set(op.signer))) }
        }

      | AtomDismissQuarantined(cq) => {
          val subj = SubjGuest({ hub: cq.hub, slot: cq.slot })
          val cur = if (store.roll_call.keys().contains(subj)) store.roll_call.get(subj) else empty_row(cq.hub)
          { ...store, roll_call: store.roll_call.put(subj, { ...cur, dismissed_by: cur.dismissed_by.union(Set(op.signer)) }) }
        }

      | AtomSetGuestDisposition(gd) => {
          val subj = SubjGuest({ hub: gd.hub, slot: gd.slot })
          val cur = if (store.roll_call.keys().contains(subj)) store.roll_call.get(subj) else empty_row(gd.hub)
          val ver = (gd.target_inc, gd.target_seq)
          if (ver_lt(ver, row_ver(cur))) {
            store
          } else {
            // C18: never touches the row body or its version.
            val updated: CheckInRecord = {
              ...cur,
              ver_cleared_by: if (gd.disp_action == DispKeep) raise_mark(cur.ver_cleared_by, op.signer, ver) else cur.ver_cleared_by,
              ver_dismissed_by: if (gd.disp_action == DispDismiss) raise_mark(cur.ver_dismissed_by, op.signer, ver) else cur.ver_dismissed_by,
            }
            { ...store, roll_call: store.roll_call.put(subj, updated) }
          }
        }

      | AtomSetBulletin(sb) => {
          val incoming: BulletinRecord = { inc: op.inc, seq: op.seq, lamport: sb.lamport, msg: sb.msg }
          // C8 + C4 + F-01: Per-coordinator register replaced by strictly newer clockless (inc, seq),
          // or joined deterministically on (lamport, msg) on equal-(inc, seq) equivocation!
          val newer =
            not(store.bulletins.keys().contains(op.signer)) or
            pair_gt(op.inc, op.seq, store.bulletins.get(op.signer).inc, store.bulletins.get(op.signer).seq)
          val equal_seq_wins =
            store.bulletins.keys().contains(op.signer) and
            (op.inc == store.bulletins.get(op.signer).inc) and
            (op.seq == store.bulletins.get(op.signer).seq) and
            bulletin_equiv_beats(sb.lamport, sb.msg, store.bulletins.get(op.signer).lamport, store.bulletins.get(op.signer).msg)
          if (newer or equal_seq_wins) {
            { ...store, bulletins: store.bulletins.put(op.signer, incoming) }
          } else {
            store
          }
        }
    }

  // Apply one validated `SignedCanonicalOp` atomically (`P4`) + C4 high-water auto-bump check.
  pure def apply_canonical_op(self_id: str, r: Roster, store: CommittedOpsStore, op: SignedCanonicalOp): CommittedOpsStore =
    if (not(op_valid_for_node(r, op))) {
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
        applied_log: folded.applied_log.union(Set(op)),
      }
    }

  // ===========================================================================
  // 4. Deterministic Slot Allocators, Lamport Recovery & Compaction (`C2`, `C5`, `F-01`, `F-06`)
  // ===========================================================================

  // F-06: Self-excluding next bulletin Lamport counter for `coord`:
  // computes `max over unblocked other != coord + 1` so an honest coordinator who countered a rogue
  // high-Lamport bulletin self-heals cleanly without overflow once the rogue coordinator is blocked.
  pure def next_bulletin_lamport_for(store: CommittedOpsStore, r: Roster, coord: str): int =
    if (not(r.coords.contains(coord))) {
      1
    } else {
      val others = store.bulletins.keys().exclude(sidelined(r)).filter(a => a != coord)
      others.fold(0, (mx, a) => max_int(mx, store.bulletins.get(a).lamport)) + 1
    }

  // F-01: Check that `atom` inside `op` matches the winning payload fields in `store` (not merely `(inc, seq)`).
  pure def atom_payload_matches_winner(store: CommittedOpsStore, op: SignedCanonicalOp, atom: OpsAtom): bool =
    match atom {
      | AtomMemberCheckIn(mc) => {
          val rec = store.roll_call.get(SubjMember(op.signer))
          (rec.status == mc.status) and (rec.epoch_day == op.epoch_day)
        }
      | AtomGuestCheckIn(gc) => {
          val rec = store.roll_call.get(SubjGuest({ hub: op.signer, slot: gc.slot }))
          (rec.status == gc.status) and (rec.epoch_day == op.epoch_day)
        }
      | AtomOpenPost(p) => {
          val rec = store.board.get({ author: op.signer, slot: p.slot })
          (rec.post_kind == p.post_kind) and (rec.q_code == p.q_code) and (rec.epoch_day == op.epoch_day)
        }
      | AtomSetBulletin(sb) => {
          val rec = store.bulletins.get(op.signer)
          (rec.lamport == sb.lamport) and (rec.msg == sb.msg)
        }
      | _ => true
    }

  pure def atom_supports_fact(store: CommittedOpsStore, op: SignedCanonicalOp, atom: OpsAtom): Set[SupportFactKey] = {
    val payload_ok = atom_payload_matches_winner(store, op, atom)
    match atom {
      | AtomMemberCheckIn(_) => {
          val subj = SubjMember(op.signer)
          if (
            store.roll_call.keys().contains(subj) and
            (store.roll_call.get(subj).inc == op.inc) and
            (store.roll_call.get(subj).seq == op.seq) and
            payload_ok
          ) {
            Set(FactMemberCheckIn(op.signer))
          } else {
            Set()
          }
        }
      | AtomGuestCheckIn(gc) => {
          val subj = SubjGuest({ hub: op.signer, slot: gc.slot })
          if (
            store.roll_call.keys().contains(subj) and
            (store.roll_call.get(subj).inc == op.inc) and
            (store.roll_call.get(subj).seq == op.seq) and
            payload_ok
          ) {
            Set(FactGuestCheckIn({ hub: op.signer, slot: gc.slot }))
          } else {
            Set()
          }
        }
      | AtomOpenPost(p) => {
          val bkey: BoardKey = { author: op.signer, slot: p.slot }
          if (
            store.board.keys().contains(bkey) and
            (store.board.get(bkey).slot_inc == p.slot_inc) and
            (store.board.get(bkey).slot_seq == p.slot_seq) and
            payload_ok
          ) {
            Set(FactBoardOpen(bkey))
          } else {
            Set()
          }
        }
      | AtomMarkAnswered(a) => {
          val bkey: BoardKey = { author: a.target_author, slot: a.slot }
          if (
            store.board.keys().contains(bkey) and
            marks_at(store.board.get(bkey).responders, (a.slot_inc, a.slot_seq)).contains(op.signer)
          ) {
            Set(FactBoardAnswered({ author: a.target_author, slot: a.slot, responder: op.signer }))
          } else {
            Set()
          }
        }
      | AtomClosePost(c) => {
          val bkey: BoardKey = { author: c.target_author, slot: c.slot }
          if (
            store.board.keys().contains(bkey) and
            (if (op.signer == c.target_author) store.board.get(bkey).author_closed == (c.slot_inc, c.slot_seq)
             else marks_at(store.board.get(bkey).coord_closers, (c.slot_inc, c.slot_seq)).contains(op.signer))
          ) {
            Set(FactBoardClosed({ author: c.target_author, slot: c.slot, closer: op.signer }))
          } else {
            Set()
          }
        }
      | AtomPinBlob(b) =>
          if (store.blob_pins.keys().contains(b.blob_id) and store.blob_pins.get(b.blob_id).contains(op.signer)) {
            Set(FactBlobPin({ blob_id: b.blob_id, pinner: op.signer }))
          } else {
            Set()
          }
      | AtomDismissQuarantined(cq) => {
          val subj = SubjGuest({ hub: cq.hub, slot: cq.slot })
          if (store.roll_call.keys().contains(subj) and store.roll_call.get(subj).dismissed_by.contains(op.signer)) {
            Set(FactQuarantineDismiss({ hub: cq.hub, slot: cq.slot, coord: op.signer }))
          } else {
            Set()
          }
        }
      | AtomSetGuestDisposition(gd) => {
          val subj = SubjGuest({ hub: gd.hub, slot: gd.slot })
          if (store.roll_call.keys().contains(subj)) {
            // C18: a mark still waiting for its version is the coordinator's winning register,
            // so its op stays in the log and syncs.
            val rec = store.roll_call.get(subj)
            val ver = (gd.target_inc, gd.target_seq)
            if ((gd.disp_action == DispKeep) and marks_at(rec.ver_cleared_by, ver).contains(op.signer)) {
              Set(FactGuestVerClear({ hub: gd.hub, slot: gd.slot, coord: op.signer }))
            } else if ((gd.disp_action == DispDismiss) and marks_at(rec.ver_dismissed_by, ver).contains(op.signer)) {
              Set(FactGuestVerDismiss({ hub: gd.hub, slot: gd.slot, coord: op.signer }))
            } else {
              Set()
            }
          } else {
            Set()
          }
        }
      | AtomSetBulletin(_) =>
          if (
            store.bulletins.keys().contains(op.signer) and
            (store.bulletins.get(op.signer).inc == op.inc) and
            (store.bulletins.get(op.signer).seq == op.seq) and
            payload_ok
          ) {
            Set(FactBulletin(op.signer))
          } else {
            Set()
          }
    }
  }

  pure def op_supporting_facts(store: CommittedOpsStore, op: SignedCanonicalOp): Set[SupportFactKey] =
    op.atoms.foldl(Set(), (acc, at) => acc.union(atom_supports_fact(store, op, at)))

  pure def op_cand_beats(a: SignedCanonicalOp, b: SignedCanonicalOp): bool =
    pair_gt(a.inc, a.seq, b.inc, b.seq) or
    ((a.inc == b.inc) and (a.seq == b.seq) and (op_id_rank(a.op_id) > op_id_rank(b.op_id)))

  // C19: principals whose entries `op` marks.
  pure def op_targets(op: SignedCanonicalOp): Set[str] =
    op.atoms.foldl(Set(), (acc, at) => match at {
      | AtomMarkAnswered(a) => acc.union(Set(a.target_author))
      | AtomClosePost(c) => acc.union(Set(c.target_author))
      | AtomDismissQuarantined(cq) => acc.union(Set(cq.hub))
      | AtomSetGuestDisposition(gd) => acc.union(Set(gd.hub))
      | _ => acc
    })

  // C19: an op is dormant while its signer, or a peer whose entry it marks, has lost every live
  // lineage without being blocked (`revoked` minus `blocked`). That peer may be vouched for
  // again, so the op is kept untouched and left out of sync until then.
  // C20: likewise while it acts as coordinator for a signer who is not a live coordinator.
  pure def op_dormant(op: SignedCanonicalOp, blocked: Set[str], r: Roster): bool = {
    val unrooted = r.revoked.exclude(blocked)
    unrooted.contains(op.signer) or (op_targets(op).intersect(unrooted).size() > 0) or
    (op_acts_as_coordinator(op) and sidelined(r).contains(op.signer))
  }

  // F-01 + C11 + P6: Prune `store.op_log` down to canonical winning transactions per live fact.
  // Ops signed by a `blocked` principal never support a fact, so compaction purges them
  // (mirrors Rust `lantern_ops::compact_op_log`). Dormant ops are kept as they are (`C19`).
  pure def compact_op_log(store: CommittedOpsStore, blocked: Set[str], r: Roster): CommittedOpsStore = {
    val revoked = r.revoked
    val dormant_ops = store.op_log.filter(op => not(blocked.contains(op.signer)) and op_dormant(op, blocked, r))
    val live_ops = store.op_log.filter(op => not(revoked.contains(op.signer))).exclude(dormant_ops)
    val all_facts = live_ops.fold(Set(), (acc, op) => acc.union(op_supporting_facts(store, op)))
    val kept_ops = all_facts.fold(Set(), (kept, fk) => {
      val cands = live_ops.filter(op => op_supporting_facts(store, op).contains(fk))
      val winners = cands.filter(a => cands.forall(b => (a == b) or op_cand_beats(a, b)))
      kept.union(winners)
    })
    { ...store, op_log: kept_ops.union(dormant_ops) }
  }

  // C2: Pick a guest slot in `0..1` for `hub`, choosing unused first, then non-Help (`Safe`/`Away`)
  // before EVER overwriting an active `StatusHelp` guest slot!
  pure def select_hub_guest_slot(store: CommittedOpsStore, hub: str): int = {
    val s0 = SubjGuest({ hub: hub, slot: 0 })
    val s1 = SubjGuest({ hub: hub, slot: 1 })
    if (not(store.roll_call.keys().contains(s0)) or not(row_has_body(store.roll_call.get(s0)))) {
      0
    } else if (not(store.roll_call.keys().contains(s1)) or not(row_has_body(store.roll_call.get(s1)))) {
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
  // `blocked` filters members' answers, `out` (the sidelined) filters coordinator closes (`C20`).
  pure def slot_reuse_priority(rec: PostSlotRecord, blocked: Set[str], out: Set[str]): int = {
    if (not(post_has_body(rec))) {
      0 // Unused: best to reuse
    } else {
      val is_closed = post_author_closed(rec) or (post_coord_closers(rec).exclude(out).size() > 0)
      val is_answered = post_responders(rec).exclude(blocked).size() > 0
      if (is_closed) 1
      else if (is_answered) 2
      else if (rec.post_kind == PostOffer) 3
      else 4 // Active unanswered Open Need: protect at all costs!
    }
  }

  pure def select_author_post_slot(store: CommittedOpsStore, blocked: Set[str], out: Set[str], author: str): (int, int, int) = {
    val k0: BoardKey = { author: author, slot: 0 }
    val k1: BoardKey = { author: author, slot: 1 }
    val r0 = if (store.board.keys().contains(k0)) store.board.get(k0) else EMPTY_SLOT_REC
    val r1 = if (store.board.keys().contains(k1)) store.board.get(k1) else EMPTY_SLOT_REC
    val p0 = slot_reuse_priority(r0, blocked, out)
    val p1 = slot_reuse_priority(r1, blocked, out)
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
      roster_vouches: Set(),
      self_burn_commits: Set(),
      op_log: Set(),
      applied_log: Set(),
    },
    blocked_latch: Set(),
    staged: StagedOpsNone,
  }

  // [ext] D14 ReceivePqBurn (`0x25`): pure hash-preimage revocation consulting zero Ed25519
  // signatures. Latches `blocked_latch` immediately (`P6`), stages `pq_burn_proofs`, and gates
  // `BroadcastPqBurn` strictly behind `PersistOpsDelta -> DiskCommitOk` (`P4`).
  pure def node_receive_pq_burn(node: NodeState, target: str, preimage: str): (NodeState, Set[OpsEffect]) =
    if (not(verify_pq_burn(node.committed.self_burn_commits, target, preimage))) {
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
      val r = node_roster(node)
      if (not(op_valid_for_node(r, op))) {
        (node, Set())
      } else {
        val base_store = { ...node.committed, local_seq: next_seq }
        val next_store = apply_canonical_op(node.self_id, r, base_store, op)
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
    } else if (not(carrier_sig_valid) or not(live_principal(node_roster(node), carrier))) {
      (node, Set())
    } else {
      val r = node_roster(node)
      val valid_ops = ops.select(op => op_valid_for_node(r, op))
      if (valid_ops.length() == 0) {
        (node, Set())
      } else {
        val next_store = valid_ops.foldl(node.committed, (acc, op) =>
          apply_canonical_op(node.self_id, r, acc, op)
        )
        if (next_store == node.committed) {
          // H-5: Replaying stale or already-applied ops never stages a WAL commit / fsync
          // (mirrors Rust `lantern_ops::step` `ReceiveOpsBatch`).
          (node, Set())
        } else {
          val used = valid_ops.foldl(Set(carrier), (acc, op) => acc.union(Set(op.signer)))
          val stg = StagedOpsDelta({
            next_store: next_store,
            signers_used: used,
            commit_effects: Set(),
          })
          ({ ...node, staged: stg }, Set(PersistOpsDelta))
        }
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
      | StagedOpsDelta(sd) =>
          ({ ...node, staged: StagedOpsNone }, Set(EmitOpsAlarm("DiskCommitFailed")))
    }

  // [ext] Anti-entropy digest comparison (`P7`): returns missing unblocked ops to re-seal.
  pure def compute_repair_ops(sender: NodeState, peer_known_ops: Set[SignedCanonicalOp]): Set[SignedCanonicalOp] = {
    val r = node_roster(sender)
    sender.committed.op_log
      .exclude(peer_known_ops)
      .filter(op => not(r.revoked.contains(op.signer)) and not(op_dormant(op, sender.blocked_latch, r)))
  }

  // [ext] D14 Anti-entropy PQ burn repair (`P1`, `P7`): returns targets whose verified
  // `pq_burn_proofs` are committed on `sender` and missing on `peer_known_burns`.
  pure def compute_repair_pq_burns(sender: NodeState, peer_known_burns: Set[str]): Set[str] =
    sender.committed.pq_burn_proofs.keys().exclude(peer_known_burns)

  // [owner] F-01 CompactOpLog: prunes superseded/losing transactions down to canonical winners.
  pure def node_compact_op_log(node: NodeState): NodeState =
    if (node.staged != StagedOpsNone) {
      node
    } else {
      { ...node, committed: compact_op_log(node.committed, node.blocked_latch, node_roster(node)) }
    }

  // Helper to replay a compacted `op_log` onto a fresh late-joining island (`F-01`, `P1`, `P7`).
  pure def replay_ops_onto_fresh(
    self_id: str,
    blocked: Set[str],
    edges: Set[RosterVouch],
    ep_floor: int,
    ops: Set[SignedCanonicalOp]
  ): NodeState = {
    val base = make_empty_node(self_id)
    val init_store = { ...base.committed, epoch_floor: ep_floor, roster_vouches: edges }
    val r = effective_roster(edges, blocked)
    val folded_store = ops.fold(init_store, (acc, op) => apply_canonical_op(self_id, r, acc, op))
    { ...base, blocked_latch: blocked, committed: folded_store }
  }

  // [ext] D15 + D16 + P4 ReceiveRosterVouch (`0x28`): verify against the LIVE effective
  // coordinators (forged signatures and non-coordinator / revoked vouchers are rejected), join
  // order-independently, and stage the grown edge set behind `PersistOpsDelta -> DiskCommitOk`.
  // A vouch for a blocked peer is stored like any other (`C14`): the edge set must not depend on
  // whether the block or the vouch came first. Anchors are never touched.
  pure def roster_vouch_verified(node: NodeState, v: RosterVouch): bool =
    v.sig_valid and
    live_coordinator(node_roster(node), v.voucher)

  pure def node_receive_roster_vouch(node: NodeState, v: RosterVouch): (NodeState, Set[OpsEffect]) =
    if (node.staged != StagedOpsNone or not(roster_vouch_verified(node, v))) {
      (node, Set())
    } else {
      val next_edges = edge_join(node.committed.roster_vouches, v)
      // C16: a commitment claimed for anyone but the voucher itself is never accepted. (Rust also
      // caps these at `MAX_SELF_BURN_COMMITS_PER_PEER`, above the two modeled here.)
      val next_commits =
        if (v.commit != "" and v.voucher == v.peer)
          node.committed.self_burn_commits.union(Set({ peer: v.peer, commit: v.commit }))
        else node.committed.self_burn_commits
      if (next_edges == node.committed.roster_vouches and next_commits == node.committed.self_burn_commits) {
        (node, Set())
      } else {
        val stg = StagedOpsDelta({
          next_store: { ...node.committed, roster_vouches: next_edges, self_burn_commits: next_commits },
          signers_used: Set(),
          commit_effects: Set(),
        })
        ({ ...node, staged: stg }, Set(PersistOpsDelta))
      }
    }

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
  var hardening_obs: HardeningObservers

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
    hardening_obs' = {
      lamport_self_pin_bug_seen: false,
      seen_f01_equiv_compacted_sync: false,
      seen_f05_dismiss_revoke_and_reuse: false,
      seen_f06_lamport_self_healed: false,
      ever_blocked_east: Set(),
      ever_blocked_west: Set(),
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

  // Two ops, not one: an answer marks `ana`'s entry and a pin marks nobody's (`C21`).
  pure val OP_BO_ANSWER_ANA: SignedCanonicalOp = {
    op_id: "bo_ans_ana",
    signer: "bo",
    inc: 1,
    seq: 2,
    epoch_day: 100,
    atoms: [AtomMarkAnswered({ target_author: "ana", slot: 0, slot_inc: 1, slot_seq: 1 })],
    author_sig_valid: true,
  }
  pure val OP_BO_PIN_MAP: SignedCanonicalOp = {
    op_id: "bo_pin_map",
    signer: "bo",
    inc: 1,
    seq: 3,
    epoch_day: 100,
    atoms: [AtomPinBlob({ blob_id: "map_v1" })],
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
  // P4: one valid atom and one `carol` may not sign (she is no Hub). All of it is dropped.
  pure val OP_CAROL_BAD_MIXED_TX: SignedCanonicalOp = {
    op_id: "carol_bad_tx",
    signer: "carol",
    inc: 1,
    seq: 9,
    epoch_day: 100,
    atoms: [
      AtomMemberCheckIn({ status: StatusHelp }),
      AtomGuestCheckIn({ slot: 0, status: StatusHelp }),
    ],
    author_sig_valid: true,
  }

  // C1: `carol` is no coordinator, so she may not close `ana`'s post. (On its own: an op that
  // mixed it with a check-in would already fall to `C20`.)
  pure val OP_CAROL_BAD_CLOSE: SignedCanonicalOp = {
    op_id: "carol_bad_close",
    signer: "carol",
    inc: 1,
    seq: 10,
    epoch_day: 100,
    atoms: [AtomClosePost({ target_author: "ana", slot: 0, slot_inc: 1, slot_seq: 1 })],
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

  pure val OP_EVE_DISMISS_HUB1_G0: SignedCanonicalOp = {
    op_id: "eve_dismiss_hub1_g0",
    signer: "eve",
    inc: 1,
    seq: 3,
    epoch_day: 100,
    atoms: [AtomDismissQuarantined({ hub: "hub1", slot: 0 })],
    author_sig_valid: true,
  }

  // C18: marks for versions nobody has published, as a stolen member or coordinator key would
  // sign them to wipe someone else's entry.
  pure val OP_CAROL_ANSWER_ANA_UNSEEN: SignedCanonicalOp = {
    op_id: "carol_ans_ana_unseen",
    signer: "carol",
    inc: 1,
    seq: 7,
    epoch_day: 100,
    atoms: [AtomMarkAnswered({ target_author: "ana", slot: 0, slot_inc: 1, slot_seq: 9 })],
    author_sig_valid: true,
  }

  pure val OP_EVE_DISMISS_HUB1_G0_UNSEEN: SignedCanonicalOp = {
    op_id: "eve_dis_h1_g0_unseen",
    signer: "eve",
    inc: 1,
    seq: 8,
    epoch_day: 100,
    atoms: [AtomSetGuestDisposition({ disp_action: DispDismiss, hub: "hub1", slot: 0, target_inc: 9, target_seq: 9 })],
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

  // F-01: Same-`(inc, seq)` equivocation pairs where the winning payload (`StatusHelp` / higher `lamport`)
  // deliberately carries a LOWER `op_id_rank` (`OpHash`) than the losing payload (`StatusSafe` / lower `lamport`),
  // testing both whole-record equivocation join and `compact_op_log` winning-payload verification!
  pure val OP_ANA_EQUIV_HELP_LOWHASH: SignedCanonicalOp = {
    op_id: "ana_eq_help_low",
    signer: "ana",
    inc: 1,
    seq: 6,
    epoch_day: 101,
    atoms: [AtomMemberCheckIn({ status: StatusHelp })],
    author_sig_valid: true,
  }

  pure val OP_ANA_EQUIV_SAFE_HIGHHASH: SignedCanonicalOp = {
    op_id: "ana_eq_safe_high",
    signer: "ana",
    inc: 1,
    seq: 6,
    epoch_day: 101,
    atoms: [AtomMemberCheckIn({ status: StatusSafe })],
    author_sig_valid: true,
  }

  pure val OP_DANA_EQUIV_BUL_HI_LOWHASH: SignedCanonicalOp = {
    op_id: "dana_eq_bul_hi_low",
    signer: "dana",
    inc: 1,
    seq: 4,
    epoch_day: 102,
    atoms: [AtomSetBulletin({ lamport: 5, msg: "evac" })],
    author_sig_valid: true,
  }

  pure val OP_DANA_EQUIV_BUL_LO_HIGHHASH: SignedCanonicalOp = {
    op_id: "dana_eq_bul_lo_high",
    signer: "dana",
    inc: 1,
    seq: 4,
    epoch_day: 102,
    atoms: [AtomSetBulletin({ lamport: 4, msg: "water" })],
    author_sig_valid: true,
  }

  // F-05: Version-bound guest dispositions (`DispDismiss` | `DispKeep`) on `hub2` across active-Hub
  // dismissal, Coordinator `BlockPeer` revocation, and guest slot reuse at strictly newer `(inc, seq)`.
  pure val OP_HUB2_G0_SEQ1_SAFE: SignedCanonicalOp = {
    op_id: "hub2_g0_s1",
    signer: "hub2",
    inc: 1,
    seq: 1,
    epoch_day: 100,
    atoms: [AtomGuestCheckIn({ slot: 0, status: StatusSafe })],
    author_sig_valid: true,
  }

  pure val OP_EVE_DISMISS_HUB2_G0_SEQ1: SignedCanonicalOp = {
    op_id: "eve_dis_h2_g0_s1",
    signer: "eve",
    inc: 1,
    seq: 4,
    epoch_day: 100,
    atoms: [AtomSetGuestDisposition({ disp_action: DispDismiss, hub: "hub2", slot: 0, target_inc: 1, target_seq: 1 })],
    author_sig_valid: true,
  }

  pure val OP_DANA_KEEP_HUB2_G0_SEQ1: SignedCanonicalOp = {
    op_id: "dana_keep_h2_g0_s1",
    signer: "dana",
    inc: 1,
    seq: 6,
    epoch_day: 100,
    atoms: [AtomSetGuestDisposition({ disp_action: DispKeep, hub: "hub2", slot: 0, target_inc: 1, target_seq: 1 })],
    author_sig_valid: true,
  }

  pure val OP_HUB2_G0_SEQ4_HELP_REUSE: SignedCanonicalOp = {
    op_id: "hub2_g0_s4_help",
    signer: "hub2",
    inc: 1,
    seq: 4,
    epoch_day: 100,
    atoms: [AtomGuestCheckIn({ slot: 0, status: StatusHelp })],
    author_sig_valid: true,
  }

  pure val OP_HUB2_G1_SEQ1_AWAY: SignedCanonicalOp = {
    op_id: "hub2_g1_s1",
    signer: "hub2",
    inc: 1,
    seq: 2,
    epoch_day: 100,
    atoms: [AtomGuestCheckIn({ slot: 1, status: StatusAway })],
    author_sig_valid: true,
  }

  pure val OP_DANA_DISMISS_HUB2_G1_SEQ1: SignedCanonicalOp = {
    op_id: "dana_dis_h2_g1_s1",
    signer: "dana",
    inc: 1,
    seq: 5,
    epoch_day: 100,
    atoms: [AtomSetGuestDisposition({ disp_action: DispDismiss, hub: "hub2", slot: 1, target_inc: 1, target_seq: 2 })],
    author_sig_valid: true,
  }

  pure val OP_HUB2_G1_SEQ3_HELP_REUSE: SignedCanonicalOp = {
    op_id: "hub2_g1_s3_reuse",
    signer: "hub2",
    inc: 1,
    seq: 3,
    epoch_day: 101,
    atoms: [AtomGuestCheckIn({ slot: 1, status: StatusHelp })],
    author_sig_valid: true,
  }

  // F-06: Rogue high-Lamport coordinator bulletin at `MAX_LAMPORT - 1` (`9`).
  pure val OP_EVE_ROGUE_MAX_MINUS_1: SignedCanonicalOp = {
    op_id: "eve_bul_rogue_9",
    signer: "eve",
    inc: 1,
    seq: 6,
    epoch_day: 102,
    atoms: [AtomSetBulletin({ lamport: 9, msg: "rogue" })],
    author_sig_valid: true,
  }

  // Additional adversarial & single-atom witnesses for expanded mutation coverage (`OM37`–`OM40`).
  pure val OP_EVE_COORD_CLOSE_ANA: SignedCanonicalOp = {
    op_id: "eve_close_ana_0_1",
    signer: "eve",
    inc: 1,
    seq: 7,
    epoch_day: 100,
    atoms: [AtomClosePost({ target_author: "ana", slot: 0, slot_inc: 1, slot_seq: 1 })],
    author_sig_valid: true,
  }

  pure val OP_HUB1_BAD_PIN_BLOB: SignedCanonicalOp = {
    op_id: "hub1_bad_pin_fw",
    signer: "hub1",
    inc: 1,
    seq: 9,
    epoch_day: 100,
    atoms: [AtomPinBlob({ blob_id: "fw_v2" })],
    author_sig_valid: true,
  }

  pure val OP_ANA_PIN_FW_V2: SignedCanonicalOp = {
    op_id: "ana_pin_fw_v2",
    signer: "ana",
    inc: 1,
    seq: 7,
    epoch_day: 100,
    atoms: [AtomPinBlob({ blob_id: "fw_v2" })],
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
    OP_BO_ANSWER_ANA,
    OP_BO_PIN_MAP,
    OP_DANA_COORD_CLOSE_ANA,
    OP_EVE_COORD_CLOSE_ANA,
    OP_ANA_SELF_CLOSE_AND_SAFE,
    OP_ANA_REUSE_SLOT0_SEQ2,
    OP_CAROL_BAD_MIXED_TX,
    OP_CAROL_BAD_CLOSE,
    OP_FORGED_ANA_SAFE_BY_CARRIER,
    OP_HUB1_SPOOF_MEMBER_ANA,
    OP_HUB1_BAD_PIN_BLOB,
    OP_ANA_PIN_FW_V2,
    OP_HUB1_GUEST0_HELP,
    OP_HUB1_GUEST1_SAFE,
    OP_EVE_DISMISS_HUB1_G0,
    OP_DANA_BULLETIN_WATER,
    OP_EVE_BULLETIN_BOIL,
    OP_EVE_BULLETIN_TIE,
    OP_DANA_BULLETIN_CLEAR,
    OP_CAROL_FORGED_BULLETIN,
    OP_CAROL_ANSWER_ANA_UNSEEN,
    OP_EVE_DISMISS_HUB1_G0_UNSEEN
  )

  // D15: check-ins by principals anchored nowhere (accepted only under a live lineage).
  pure val OP_MIA_SAFE: SignedCanonicalOp = {
    op_id: "mia_safe_1",
    signer: "mia",
    inc: 1,
    seq: 1,
    epoch_day: 100,
    atoms: [AtomMemberCheckIn({ status: StatusSafe })],
    author_sig_valid: true,
  }

  // C20: `mia` closes `ana`'s post, which she may do only as a coordinator.
  pure val OP_MIA_CLOSE_ANA: SignedCanonicalOp = {
    op_id: "mia_close_ana_0_1",
    signer: "mia",
    inc: 1,
    seq: 2,
    epoch_day: 100,
    atoms: [AtomClosePost({ target_author: "ana", slot: 0, slot_inc: 1, slot_seq: 1 })],
    author_sig_valid: true,
  }

  // C20 + C21, used by the deterministic order checks only: a post of `mia`'s own, an op that
  // mixes a coordinator close with a check-in, one that both answers and closes `ana`'s post,
  // and one that answers two authors' posts. The last three are never valid: their atoms wait
  // on different things.
  pure val OP_MIA_NEED: SignedCanonicalOp = {
    op_id: "mia_need_0_1",
    signer: "mia",
    inc: 1,
    seq: 3,
    epoch_day: 100,
    atoms: [AtomOpenPost({ slot: 0, slot_inc: 1, slot_seq: 1, post_kind: PostNeed, q_code: 1 })],
    author_sig_valid: true,
  }
  pure val OP_MIA_CLOSE_ANA_AND_SAFE: SignedCanonicalOp = {
    op_id: "mia_close_ana_and_safe",
    signer: "mia",
    inc: 1,
    seq: 4,
    epoch_day: 100,
    atoms: [AtomClosePost({ target_author: "ana", slot: 0, slot_inc: 1, slot_seq: 1 }), AtomMemberCheckIn({ status: StatusSafe })],
    author_sig_valid: true,
  }
  pure val OP_MIA_ANSWER_AND_CLOSE_ANA: SignedCanonicalOp = {
    op_id: "mia_ans_and_close_ana",
    signer: "mia",
    inc: 1,
    seq: 5,
    epoch_day: 100,
    atoms: [AtomMarkAnswered({ target_author: "ana", slot: 0, slot_inc: 1, slot_seq: 1 }), AtomClosePost({ target_author: "ana", slot: 0, slot_inc: 1, slot_seq: 1 })],
    author_sig_valid: true,
  }
  pure val OP_BO_ANSWER_ANA_AND_MIA: SignedCanonicalOp = {
    op_id: "bo_ans_ana_and_mia",
    signer: "bo",
    inc: 1,
    seq: 4,
    epoch_day: 100,
    atoms: [AtomMarkAnswered({ target_author: "ana", slot: 0, slot_inc: 1, slot_seq: 1 }), AtomMarkAnswered({ target_author: "mia", slot: 0, slot_inc: 1, slot_seq: 1 })],
    author_sig_valid: true,
  }

  pure val OP_NIK_HELP: SignedCanonicalOp = {
    op_id: "nik_help_1",
    signer: "nik",
    inc: 1,
    seq: 1,
    epoch_day: 100,
    atoms: [AtomMemberCheckIn({ status: StatusHelp })],
    author_sig_valid: true,
  }

  // D15: relayed `0x28 RosterVouchV1` frames (the shell re-relays every live edge, so any of
  // them may arrive at any island, any number of times, in any order).
  pure val V_EVE_MIA: RosterVouch = { voucher: "eve", peer: "mia", is_coord: false, is_hub: false, commit: "", sig_valid: true }
  pure val V_EVE_MIA_COORD: RosterVouch = { voucher: "eve", peer: "mia", is_coord: true, is_hub: false, commit: "", sig_valid: true }
  pure val V_EVE_NIK: RosterVouch = { voucher: "eve", peer: "nik", is_coord: false, is_hub: false, commit: "", sig_valid: true }
  pure val V_DANA_NIK: RosterVouch = { voucher: "dana", peer: "nik", is_coord: false, is_hub: false, commit: "", sig_valid: true }
  pure val V_DANA_MIA: RosterVouch = { voucher: "dana", peer: "mia", is_coord: false, is_hub: false, commit: "", sig_valid: true }
  pure val V_DANA_MIA_COORD: RosterVouch = { voucher: "dana", peer: "mia", is_coord: true, is_hub: false, commit: "", sig_valid: true }
  pure val V_MIA_NIK: RosterVouch = { voucher: "mia", peer: "nik", is_coord: false, is_hub: false, commit: "", sig_valid: true }
  // Rejected: `ana` is no coordinator; the forged frame fails Ed25519 verification.
  pure val V_ANA_NIK: RosterVouch = { voucher: "ana", peer: "nik", is_coord: false, is_hub: false, commit: "", sig_valid: true }
  pure val V_EVE_MIA_FORGED: RosterVouch = { voucher: "eve", peer: "mia", is_coord: true, is_hub: true, commit: "", sig_valid: false }
  // C16: `eve` vouches for `mia` with an invented commitment; `mia` and whoever stole her key
  // each sign one for her.
  pure val V_EVE_MIA_LIE: RosterVouch = { voucher: "eve", peer: "mia", is_coord: true, is_hub: false, commit: "commit_mia_forged", sig_valid: true }
  pure val V_MIA_SELF: RosterVouch = { voucher: "mia", peer: "mia", is_coord: true, is_hub: false, commit: "commit_mia", sig_valid: true }
  pure val V_MIA_SELF_STOLEN: RosterVouch = { voucher: "mia", peer: "mia", is_coord: true, is_hub: false, commit: "commit_mia_stolen", sig_valid: true }
  pure val VOUCH_POOL: Set[RosterVouch] =
    Set(V_EVE_MIA, V_EVE_MIA_COORD, V_EVE_NIK, V_DANA_NIK, V_DANA_MIA, V_DANA_MIA_COORD, V_MIA_NIK, V_ANA_NIK, V_EVE_MIA_FORGED,
        V_EVE_MIA_LIE, V_MIA_SELF, V_MIA_SELF_STOLEN)

  // D15: one inbound event, staged but not committed (shared by Arm 9 and `D15_ORDER_CHECKS`).
  pure def d15_stage(n: NodeState, ev: str): (NodeState, Set[OpsEffect]) =
    if (ev == "vouch") node_receive_roster_vouch(n, V_EVE_MIA)
    else if (ev == "vouch_coord") node_receive_roster_vouch(n, V_EVE_MIA_COORD)
    else if (ev == "vouch_nik") node_receive_roster_vouch(n, V_EVE_NIK)
    else if (ev == "vouch_chain") node_receive_roster_vouch(n, V_MIA_NIK)
    else if (ev == "op") node_receive_batch(n, "dana", true, [OP_MIA_SAFE])
    else if (ev == "nik_op") node_receive_batch(n, "dana", true, [OP_NIK_HELP])
    else if (ev == "burn") node_receive_pq_burn(n, "eve", "preimage_eve")
    else if (ev == "block") node_block_peer(n, "eve")
    else if (ev == "block_mia") node_block_peer(n, "mia")
    else if (ev == "vouch_dana") node_receive_roster_vouch(n, V_DANA_MIA)
    else if (ev == "vouch_dana_coord") node_receive_roster_vouch(n, V_DANA_MIA_COORD)
    else if (ev == "block_nik") node_block_peer(n, "nik")
    else if (ev == "ana_post") node_receive_batch(n, "dana", true, [OP_ANA_NEED_INSULIN])
    else if (ev == "mia_close") node_receive_batch(n, "dana", true, [OP_MIA_CLOSE_ANA])
    else if (ev == "mia_post") node_receive_batch(n, "dana", true, [OP_MIA_NEED])
    else if (ev == "mia_mixed") node_receive_batch(n, "dana", true, [OP_MIA_CLOSE_ANA_AND_SAFE])
    else if (ev == "mia_ans_close") node_receive_batch(n, "dana", true, [OP_MIA_ANSWER_AND_CLOSE_ANA])
    else if (ev == "bo_ans_both") node_receive_batch(n, "dana", true, [OP_BO_ANSWER_ANA_AND_MIA])
    else if (ev == "vouch_lie") node_receive_roster_vouch(n, V_EVE_MIA_LIE)
    else if (ev == "self") node_receive_roster_vouch(n, V_MIA_SELF)
    else if (ev == "self_stolen") node_receive_roster_vouch(n, V_MIA_SELF_STOLEN)
    else if (ev == "burn_mia") node_receive_pq_burn(n, "mia", "preimage_mia")
    else if (ev == "burn_mia_forged") node_receive_pq_burn(n, "mia", "preimage_mia_forged")
    else (n, Set())

  // D15 scheduling bias (pure, like the C8 race sub-arm): the next event `n` is missing for a
  // lineage scenario — transitive chain, cap eviction, burning the root coordinator, or burning a
  // peer whose commitment a vouching coordinator lied about (`C16`).
  pure def d15_next_event(n: NodeState, scenario: str): str = {
    val edges = n.committed.roster_vouches
    val has_mia_op = n.committed.op_log.contains(OP_MIA_SAFE)
    // Two sponsors granting `mia` different roles only arise on the way to `demote`, so that
    // path is finished whatever scenario was drawn (it is five events long).
    val on_demote_path =
      edges.exists(e => (e.voucher == "eve") and (e.peer == "mia") and e.is_coord) and
      edges.exists(e => (e.voucher == "dana") and (e.peer == "mia") and not(e.is_coord))
    if ((scenario == "demote") or on_demote_path) {
      // C20: `mia` is a coordinator through `eve` and a plain member through `dana`; she closes
      // `ana`'s post, then `eve` is burned.
      if (not(edges.exists(e => (e.voucher == "eve") and (e.peer == "mia") and e.is_coord))) "vouch_coord"
      else if (not(edges.exists(e => (e.voucher == "dana") and (e.peer == "mia")))) "vouch_dana"
      else if (not(n.committed.op_log.contains(OP_ANA_NEED_INSULIN))) "ana_post"
      else if (not(n.committed.op_log.contains(OP_MIA_CLOSE_ANA))) "mia_close"
      else "burn"
    } else if (scenario == "chain") {
      if (not(edges.exists(e => (e.voucher == "eve") and (e.peer == "mia") and e.is_coord))) "vouch_coord"
      else if (not(edges.contains(V_MIA_NIK))) "vouch_chain"
      else "nik_op"
    } else if (scenario == "evict") {
      if (not(has_mia_op) and not(edges.exists(e => e.peer == "mia"))) "vouch"
      else if (not(has_mia_op)) "op"
      else "vouch_nik"
    } else if (scenario == "regain") {
      // C19: `mia` loses her only lineage to a burn, then `dana` vouches for her.
      if (not(has_mia_op) and not(edges.exists(e => (e.voucher == "eve") and (e.peer == "mia")))) "vouch"
      else if (not(has_mia_op)) "op"
      else if (not(n.blocked_latch.contains("eve"))) "burn"
      else "vouch_dana"
    } else if (scenario == "commit") {
      if (not(edges.contains(V_EVE_MIA_LIE))) "vouch_lie"
      else if (not(n.committed.self_burn_commits.contains({ peer: "mia", commit: "commit_mia" }))) "self"
      else "burn_mia"
    } else {
      if (not(edges.exists(e => (e.voucher == "eve") and (e.peer == "mia")))) "vouch"
      else if (not(has_mia_op)) "op"
      else "burn"
    }
  }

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
              post_responders(n2.committed.board.get(k_ana0)).contains("bo") and
              post_coord_closers(n2.committed.board.get(k_ana0)).contains("dana")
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
            hardening_obs' = hardening_obs,
          }
        },
        {
          val res = node_disk_commit_fail(east)
          all {
            east' = res._1,
            west' = west,
            east_effects' = res._2,
            west_effects' = Set(),
            wal_violation_seen' = (wal_violation_seen or has_tx_effect(res._2) or (res._1.committed != east.committed)),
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
            hardening_obs' = hardening_obs,
          }
        },
        {
          // F2 + P6: In-flight BlockPeer preemption while a WAL delta is staged!
          nondet pre_peer = oneOf(Set("bo", "carol", "hub1", "eve"))
          val r_e = node_block_peer(east, pre_peer)
          val r_w = node_block_peer(west, pre_peer)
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
            seen_c2_hub_cap_and_quarantine' = seen_c2_hub_cap_and_quarantine,
            seen_c3_forged_relay_rejected' = seen_c3_forged_relay_rejected,
            seen_c4_restore_inc_wins' = seen_c4_restore_inc_wins,
            seen_c5_slot_reuse_and_anti_zombie' = seen_c5_slot_reuse_and_anti_zombie,
            seen_c6_member_block_strips_vouches' = seen_c6_member_block_strips_vouches,
            seen_c7_dead_clock_sos_and_age' = seen_c7_dead_clock_sos_and_age,
            d14_obs' = d14_obs,
            hardening_obs' = {
              ...hardening_obs,
              ever_blocked_east: hardening_obs.ever_blocked_east.union(Set(pre_peer)),
              ever_blocked_west: hardening_obs.ever_blocked_west.union(Set(pre_peer)),
            },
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
            hardening_obs' = hardening_obs,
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
          // A close for `(1, 1)` is held: counting on that version, or waiting for it (`C18`).
          val was_closed_before =
            target.committed.board.keys().contains(k_ana0) and
            ((target.committed.board.get(k_ana0).author_closed == (1, 1)) or
             marks_at(target.committed.board.get(k_ana0).coord_closers, (1, 1)).exclude(sidelined(node_roster(target))).size() > 0) and
            not(ver_gt(post_ver(target.committed.board.get(k_ana0)), (1, 1)))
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
                not(post_author_closed(sd.next_store.board.get(k_ana0))) and
                post_coord_closers(sd.next_store.board.get(k_ana0)).exclude(sidelined(node_roster(target))).size() == 0
          }
          val unauth_close_bug = match next_node.staged {
            | StagedOpsNone => false
            | StagedOpsDelta(sd) =>
                op.op_id == "carol_bad_close" and
                sd.next_store.board.keys().contains(k_ana0) and
                sd.next_store.board.get(k_ana0).coord_closers.keys().contains("carol")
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
              // The late open must really be applied, not dropped as busy or badly signed.
              was_closed_before and op.op_id == "ana_need_0_1" and not(zombie_bug) and
              (target.staged == StagedOpsNone) and (next_node.staged != StagedOpsNone)
            )),
            seen_c6_member_block_strips_vouches' = seen_c6_member_block_strips_vouches,
            seen_c7_dead_clock_sos_and_age' = seen_c7_dead_clock_sos_and_age,
            d14_obs' = d14_obs,
            hardening_obs' = hardening_obs,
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
            hardening_obs' = hardening_obs,
              }
            },
            {
              // `bo`'s answer and pin are two ops (`C21`) that travel in one batch.
              nondet b_ops = oneOf(Set([OP_BO_ANSWER_ANA, OP_BO_PIN_MAP], [OP_ANA_NEED_INSULIN], [OP_BO_SAFE_MON], [OP_DANA_COORD_CLOSE_ANA], [OP_EVE_COORD_CLOSE_ANA]))
              nondet to_east_b = oneOf(Set(true, false))
              val target_b = if (to_east_b) east else west
              val res = node_receive_batch(target_b, b_ops[0].signer, true, b_ops)
              all {
                east' = if (to_east_b) res._1 else east,
                west' = if (to_east_b) west else res._1,
                east_effects' = if (to_east_b) res._2 else Set(),
                west_effects' = if (to_east_b) Set() else res._2,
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
                hardening_obs' = hardening_obs,
              }
            },
            // Out-of-order GuestCheckIn vs DismissQuarantined across East (causal) and West (reverse) (`C15`, `C2`, `P1`)
            {
              nondet causal_east = oneOf(Set(true, false))
              val res =
                if (causal_east) {
                  node_receive_batch(east, "eve", true, [OP_HUB1_GUEST0_HELP, OP_HUB1_GUEST1_SAFE, OP_EVE_DISMISS_HUB1_G0])
                } else {
                  node_receive_batch(west, "eve", true, [OP_EVE_DISMISS_HUB1_G0, OP_HUB1_GUEST1_SAFE, OP_HUB1_GUEST0_HELP])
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
            hardening_obs' = hardening_obs,
              }
            },
            // C8 coordinator bulletin race on East: dana pins `water` (lamport 1) and eve either
            // supersedes it (`boil`, lamport 2) or ties it (`tie`, lamport 1), in either arrival
            // order. Pure scheduling bias (every op is also in BULLETIN_OPS for Arm 1) so the
            // `wit_c8_newer_bulletin_wins` / `wit_c8_lamport_tie_broken` witnesses are sampled.
            {
              nondet eve_bul = oneOf(Set(OP_EVE_BULLETIN_BOIL, OP_EVE_BULLETIN_TIE))
              nondet eve_first = oneOf(Set(true, false))
              val res =
                if (eve_first) {
                  node_receive_batch(east, "dana", true, [eve_bul, OP_DANA_BULLETIN_WATER])
                } else {
                  node_receive_batch(east, "dana", true, [OP_DANA_BULLETIN_WATER, eve_bul])
                }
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
            hardening_obs' = hardening_obs,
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
                row_has_body(east.committed.roll_call.get(g0)) and
                row_has_body(east.committed.roll_call.get(g1)) and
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
            hardening_obs' = hardening_obs,
              }
            },

            // Sub-arm 3b: West ("bo") or Dana/Carol tests `select_author_post_slot` (`C5` & `P4` WAL)
            {
              nondet kind = oneOf(Set(PostNeed, PostOffer))
              val alloc = select_author_post_slot(west.committed, node_roster(west).revoked, sidelined(node_roster(west)), "bo")
              val cslot = alloc._1
              val cinc = alloc._2
              val cseq = alloc._3
              val k0: BoardKey = { author: "bo", slot: 0 }
              val k1: BoardKey = { author: "bo", slot: 1 }
              val s0_open_need =
                west.committed.board.keys().contains(k0) and
                post_has_body(west.committed.board.get(k0)) and
                west.committed.board.get(k0).post_kind == PostNeed and
                not(post_author_closed(west.committed.board.get(k0))) and
                post_coord_closers(west.committed.board.get(k0)).exclude(sidelined(node_roster(west))).size() == 0 and
                post_responders(west.committed.board.get(k0)).exclude(node_roster(west).revoked).size() == 0
              val s1_open_offer =
                west.committed.board.keys().contains(k1) and
                post_has_body(west.committed.board.get(k1)) and
                west.committed.board.get(k1).post_kind == PostOffer and
                not(post_author_closed(west.committed.board.get(k1))) and
                post_coord_closers(west.committed.board.get(k1)).exclude(sidelined(node_roster(west))).size() == 0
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
            hardening_obs' = hardening_obs,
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
            hardening_obs' = hardening_obs,
              }
            },
            {
              val prev_inc = east.committed.local_inc
              val res = node_recover_incarnation(east)
              val post_restore_loses_bug = match res._1.staged {
                | StagedOpsNone => false
                | StagedOpsDelta(sd) => {
                    val pre_crash_neighbor = apply_canonical_op("bo", ANCHOR_ROSTER, make_empty_node("bo").committed, {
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
                    val after_sos = apply_canonical_op("bo", ANCHOR_ROSTER, pre_crash_neighbor, post_sos)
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
            hardening_obs' = hardening_obs,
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
            hardening_obs' = hardening_obs,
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
            hardening_obs' = hardening_obs,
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
            (east.committed.roll_call.get(g0).dismissed_by.exclude(sidelined(node_roster(east))).size() == 0)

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
            v_after.roll_call_view.keys().contains(g0) and
            v_after.roll_call_view.keys().contains(g1) and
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
            hardening_obs' = {
              ...hardening_obs,
              ever_blocked_east: hardening_obs.ever_blocked_east.union(Set(bad_peer)),
              ever_blocked_west: hardening_obs.ever_blocked_west.union(Set(bad_peer)),
            },
          }
        },

        // Arm 6: Anti-entropy digest sync (`P7` + `P1` + `D14`) — East repairs West or West repairs East
        {
          nondet east_to_west = oneOf(Set(true, false))
          val src = if (east_to_west) east else west
          val dst = if (east_to_west) west else east
          // P6 + P7: An island never serves anti-entropy repair to a peer it has revoked
          // (mirrors Rust `ReceiveSyncDigest`, which ignores digests from unknown or revoked peers).
          val src_serves = live_principal(node_roster(src), dst.self_id)
          val missing_set = if (src_serves) compute_repair_ops(src, dst.committed.op_log) else Set()
          val repair_list = missing_set.fold([], (acc, op) => acc.append(op))
          val res_ops =
            if (repair_list.length() == 0) (dst, Set())
            else node_receive_batch(dst, src.self_id, true, repair_list)
          val missing_burns = if (src_serves) compute_repair_pq_burns(src, dst.committed.pq_burn_proofs.keys()) else Set()
          val res =
            missing_burns.fold(res_ops, (acc, t) => {
              val br = node_receive_pq_burn(acc._1, t, src.committed.pq_burn_proofs.get(t))
              (br._1, acc._2.union(br._2))
            })
          val true_missing_burns =
            // C16: `dst` can only honor a burn whose commitment it already holds; until it hears
            // the owner's own announcement the burn is offered again on every digest.
            if (src_serves) src.committed.pq_burn_proofs.keys().exclude(dst.committed.pq_burn_proofs.keys())
              .filter(t => verify_pq_burn(dst.committed.self_burn_commits, t, src.committed.pq_burn_proofs.get(t)))
            else Set()
          val sync_missed_burn =
            (true_missing_burns.size() > 0) and
            true_missing_burns.exists(t => not(res._1.blocked_latch.contains(t)))
          val burn_replicated_now =
            (true_missing_burns.size() > 0) and
            true_missing_burns.forall(t => res._1.blocked_latch.contains(t))
          all {
            east' = if (east_to_west) east else res._1,
            west' = if (east_to_west) res._1 else west,
            east_effects' = if (east_to_west) (if (src_serves) Set(SendRepairBatch(missing_set)) else Set()) else res._2,
            west_effects' = if (east_to_west) res._2 else (if (src_serves) Set(SendRepairBatch(missing_set)) else Set()),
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
            hardening_obs' = hardening_obs,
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
                hardening_obs' = hardening_obs,
              }
            },

            // Sub-arm 7b: Valid or invalid 32-byte PQ burn preimage (`0x25`) on East
            {
              nondet target = oneOf(Set("hub1", "hub2"))
              nondet preimage = oneOf(Set("preimage_hub1", "preimage_hub2", "wrong_preimage"))
              val was_valid = verify_pq_burn(east.committed.self_burn_commits, target, preimage)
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
                hardening_obs' = hardening_obs,
              }
            }
          }
        },

        // Arm 9: D15/D16 lineage-bound roster — relayed vouches, ops by vouched principals, and
        // burning the vouching coordinator, on either island in any order (`P1`, `P4`, `P6`).
        {
          // Kinds 3, 5 and 6 all advance a lineage scenario (pure scheduling bias).
          nondet d15_kind = oneOf(Set(0, 1, 2, 3, 4, 5, 6))
          nondet d15_east = oneOf(Set(true, false))
          nondet vouch = oneOf(VOUCH_POOL)
          nondet cand_op = oneOf(Set(OP_MIA_SAFE, OP_NIK_HELP, OP_MIA_CLOSE_ANA))
          nondet scenario = oneOf(Set("chain", "evict", "burn", "commit", "regain", "demote"))
          nondet mia_preimage = oneOf(Set("preimage_mia", "preimage_mia_stolen", "preimage_mia_forged"))
          val n0 = if (d15_east) east else west
          val res =
            if (d15_kind == 0) node_receive_roster_vouch(n0, vouch)
            else if (d15_kind == 1) node_receive_batch(n0, "dana", true, [cand_op])
            else if (d15_kind == 2) node_receive_pq_burn(n0, "eve", "preimage_eve")
            else if (d15_kind == 4) node_receive_pq_burn(n0, "mia", mia_preimage)
            else d15_stage(n0, d15_next_event(n0, scenario))
          all {
            east' = if (d15_east) res._1 else east,
            west' = if (d15_east) west else res._1,
            east_effects' = if (d15_east) res._2 else Set(),
            west_effects' = if (d15_east) Set() else res._2,
            // P4: an inbound vouch / batch / burn only STAGES; nothing commits before DiskCommitOk.
            wal_violation_seen' = (wal_violation_seen or has_tx_effect(res._2) or (res._1.committed != n0.committed)),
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
            hardening_obs' = hardening_obs,
          }
        },

        // Arm 8: Spine 5 Hardening (`F-01` Equivocation + `compact_op_log`, `F-05` Version-Bound
        // Guest Disposition + Slot Reuse, `F-06` Self-Excluding Lamport Recovery After Rogue Block)
        {
          any {
            // Sub-arm 8a: F-01 same-(inc, seq) equivocation in opposite arrival orders + `compact_op_log`
            {
              nondet mode_f01 = oneOf(Set(0, 1, 2))
              if (mode_f01 == 0) {
                val res = node_receive_batch(
                  east,
                  "dana",
                  true,
                  [OP_ANA_EQUIV_HELP_LOWHASH, OP_ANA_EQUIV_SAFE_HIGHHASH, OP_DANA_EQUIV_BUL_HI_LOWHASH, OP_DANA_EQUIV_BUL_LO_HIGHHASH]
                )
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
                  hardening_obs' = hardening_obs,
                }
              } else if (mode_f01 == 1) {
                val res = node_receive_batch(
                  west,
                  "dana",
                  true,
                  [OP_ANA_EQUIV_SAFE_HIGHHASH, OP_ANA_EQUIV_HELP_LOWHASH, OP_DANA_EQUIV_BUL_LO_HIGHHASH, OP_DANA_EQUIV_BUL_HI_LOWHASH]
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
                  hardening_obs' = hardening_obs,
                }
              } else {
                val had_equiv =
                  east.committed.op_log.contains(OP_ANA_EQUIV_HELP_LOWHASH) and
                  east.committed.op_log.contains(OP_ANA_EQUIV_SAFE_HIGHHASH)
                val comp_east = node_compact_op_log(east)
                val comp_west = node_compact_op_log(west)
                val hit_f01 =
                  had_equiv and
                  comp_east.committed.op_log.contains(OP_ANA_EQUIV_HELP_LOWHASH) and
                  not(comp_east.committed.op_log.contains(OP_ANA_EQUIV_SAFE_HIGHHASH))
                all {
                  east' = comp_east,
                  west' = comp_west,
                  east_effects' = Set(),
                  west_effects' = Set(),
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
                  seen_c2_hub_cap_and_quarantine' = seen_c2_hub_cap_and_quarantine,
                  seen_c3_forged_relay_rejected' = seen_c3_forged_relay_rejected,
                  seen_c4_restore_inc_wins' = seen_c4_restore_inc_wins,
                  seen_c5_slot_reuse_and_anti_zombie' = seen_c5_slot_reuse_and_anti_zombie,
                  seen_c6_member_block_strips_vouches' = seen_c6_member_block_strips_vouches,
                  seen_c7_dead_clock_sos_and_age' = seen_c7_dead_clock_sos_and_age,
                  d14_obs' = d14_obs,
                  hardening_obs' = {
                    ...hardening_obs,
                    seen_f01_equiv_compacted_sync: (hardening_obs.seen_f01_equiv_compacted_sync or hit_f01),
                  },
                }
              }
            },

            // Sub-arm 8b: F-05 version-bound guest Dismiss | Keep across out-of-order arrivals & slot reuse
            {
              nondet mode_f05 = oneOf(Set(0, 1, 2, 3))
              val g2_0 = SubjGuest({ hub: "hub2", slot: 0 })
              val g2_1 = SubjGuest({ hub: "hub2", slot: 1 })
              val res =
                if (mode_f05 == 0) {
                  // Active-Hub Dismiss by Eve on (hub2, 0) + causal Dismiss-then-Reuse on (hub2, 1)
                  node_receive_batch(
                    east,
                    "dana",
                    true,
                    [OP_HUB2_G0_SEQ1_SAFE, OP_EVE_DISMISS_HUB2_G0_SEQ1, OP_HUB2_G1_SEQ1_AWAY, OP_DANA_DISMISS_HUB2_G1_SEQ1, OP_HUB2_G1_SEQ3_HELP_REUSE]
                  )
                } else if (mode_f05 == 1) {
                  // Out-of-order reverse arrival on West (pre-staged disposition + stale disposition after slot reuse)
                  node_receive_batch(
                    west,
                    "dana",
                    true,
                    [OP_EVE_DISMISS_HUB2_G0_SEQ1, OP_HUB2_G0_SEQ1_SAFE, OP_HUB2_G1_SEQ3_HELP_REUSE, OP_DANA_DISMISS_HUB2_G1_SEQ1, OP_HUB2_G1_SEQ1_AWAY]
                  )
                } else if (mode_f05 == 2) {
                  // Version-bound DispKeep on (hub2, 0)
                  node_receive_batch(east, "dana", true, [OP_HUB2_G0_SEQ1_SAFE, OP_DANA_KEEP_HUB2_G0_SEQ1])
                } else {
                  // C15: the kept slot is reused for another guest, who must not inherit the Keep
                  node_receive_batch(east, "dana", true, [OP_HUB2_G0_SEQ1_SAFE, OP_DANA_KEEP_HUB2_G0_SEQ1, OP_HUB2_G0_SEQ4_HELP_REUSE])
                }
              val to_east = (mode_f05 != 1)
              val ve_now = project_view(east)
              val hit_f05 =
                east.committed.roll_call.keys().contains(g2_0) and
                east.committed.roll_call.keys().contains(g2_1) and
                ve_now.roll_call_view.keys().contains(g2_1) and
                (ve_now.roll_call_view.get(g2_1).status == StatusHelp)
              all {
                east' = if (to_east) res._1 else east,
                west' = if (to_east) west else res._1,
                east_effects' = if (to_east) res._2 else Set(),
                west_effects' = if (to_east) Set() else res._2,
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
                hardening_obs' = {
                  ...hardening_obs,
                  seen_f05_dismiss_revoke_and_reuse: (hardening_obs.seen_f05_dismiss_revoke_and_reuse or hit_f05),
                },
              }
            },

            // Sub-arm 8c: F-06 Rogue high-Lamport bulletin (`MAX_LAMPORT - 1`) -> Dana honest counter
            // (`MAX_LAMPORT`) -> BlockPeer("eve") -> Dana self-excluding Lamport recovery (`lamport = 1`)
            {
              val dana_has_inc2 =
                east.committed.bulletins.keys().contains("dana") and
                (east.committed.bulletins.get("dana").inc >= 2)
              val dana_at_max =
                dana_has_inc2 and
                (east.committed.bulletins.get("dana").seq == 1) and
                (east.committed.bulletins.get("dana").lamport == MAX_LAMPORT)
              if (not(east.blocked_latch.contains("eve")) and not(dana_has_inc2)) {
                val after_rogue = apply_canonical_op(east.self_id, node_roster(east), east.committed, OP_EVE_ROGUE_MAX_MINUS_1)
                val counter_lamp = next_bulletin_lamport_for(after_rogue, node_roster(east), "dana")
                val op_dana_counter: SignedCanonicalOp = {
                  op_id: "dana_bul_counter_10",
                  signer: "dana",
                  inc: 2,
                  seq: 1,
                  epoch_day: 102,
                  atoms: [AtomSetBulletin({ lamport: counter_lamp, msg: "calm" })],
                  author_sig_valid: true,
                }
                val res = node_receive_batch(east, "dana", true, [OP_EVE_ROGUE_MAX_MINUS_1, op_dana_counter])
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
                  hardening_obs' = hardening_obs,
                }
              } else if (dana_at_max and not(east.blocked_latch.contains("eve"))) {
                val r_e = node_block_peer(east, "eve")
                val r_w = node_block_peer(west, "eve")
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
                  seen_c2_hub_cap_and_quarantine' = seen_c2_hub_cap_and_quarantine,
                  seen_c3_forged_relay_rejected' = seen_c3_forged_relay_rejected,
                  seen_c4_restore_inc_wins' = seen_c4_restore_inc_wins,
                  seen_c5_slot_reuse_and_anti_zombie' = seen_c5_slot_reuse_and_anti_zombie,
                  seen_c6_member_block_strips_vouches' = seen_c6_member_block_strips_vouches,
                  seen_c7_dead_clock_sos_and_age' = seen_c7_dead_clock_sos_and_age,
                  d14_obs' = d14_obs,
                  hardening_obs' = {
                    ...hardening_obs,
                    ever_blocked_east: hardening_obs.ever_blocked_east.union(Set("eve")),
                    ever_blocked_west: hardening_obs.ever_blocked_west.union(Set("eve")),
                  },
                }
              } else if (dana_at_max and east.blocked_latch.contains("eve") and not(east.blocked_latch.contains("dana"))) {
                val heal_lamp = next_bulletin_lamport_for(east.committed, node_roster(east), "dana")
                val op_dana_heal: SignedCanonicalOp = {
                  op_id: "dana_bul_heal",
                  signer: "dana",
                  inc: 2,
                  seq: 2,
                  epoch_day: 103,
                  atoms: [AtomSetBulletin({ lamport: heal_lamp, msg: "all_clear" })],
                  author_sig_valid: true,
                }
                val res = node_receive_batch(east, "dana", true, [op_dana_heal])
                val wedged_bug = (heal_lamp > MAX_LAMPORT) or (res._1.staged == StagedOpsNone)
                val healed_ok = not(wedged_bug) and (heal_lamp == 1)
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
                  hardening_obs' = {
                    ...hardening_obs,
                    lamport_self_pin_bug_seen: (hardening_obs.lamport_self_pin_bug_seen or wedged_bug),
                    seen_f06_lamport_self_healed: (hardening_obs.seen_f06_lamport_self_healed or healed_ok),
                  },
                }
              } else {
                all {
                  east' = east,
                  west' = west,
                  east_effects' = Set(),
                  west_effects' = Set(),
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
                  seen_c2_hub_cap_and_quarantine' = seen_c2_hub_cap_and_quarantine,
                  seen_c3_forged_relay_rejected' = seen_c3_forged_relay_rejected,
                  seen_c4_restore_inc_wins' = seen_c4_restore_inc_wins,
                  seen_c5_slot_reuse_and_anti_zombie' = seen_c5_slot_reuse_and_anti_zombie,
                  seen_c6_member_block_strips_vouches' = seen_c6_member_block_strips_vouches,
                  seen_c7_dead_clock_sos_and_age' = seen_c7_dead_clock_sos_and_age,
                  d14_obs' = d14_obs,
                  hardening_obs' = hardening_obs,
                }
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

  // P1 + F-01: Order-Independent & Post-Compaction Convergence —
  // 1) Whenever East and West have committed the same op_log, blocked_latch, and epoch_floor
  //    (regardless of arrival order, duplicates, equivocations, or island partitions!), their
  //    projected views MUST be identical;
  // 2) Compacting `op_log` via `compact_op_log` and syncing its unblocked ops onto a fresh
  //    late-joining island MUST preserve the exact projected view of all unblocked principals
  //    and bulletins (and the full `project_view` whenever `blocked_latch == Set()`).
  // P1 scope (revoked-principal residue): a row applied BEFORE its author/Hub was revoked stays
  // in the committed store (shown `TrustQuarantined`, or `TrustGuestViaHub` when a live coordinator
  // version-bound-Kept it), while an island that only receives it after revocation never applies
  // it. Once compaction purges revoked signers' ops (Rust `compact_op_log` / `BlockPeer`), two
  // islands can hold equal op_logs yet differ in that residue, permanently (no repair carries a
  // revoked signer's op). P1 therefore covers the live-principal view: rows authored by / guests
  // of unrevoked principals, live blob pins, and the bulletin (matches Rust; see D15 handoff).
  pure def live_principal_view(v: ProjectedView, blk: Set[str]): ProjectedView = {
    roll_call_view: v.roll_call_view.keys()
      .filter(k => match k {
        | SubjMember(p) => not(blk.contains(p))
        | SubjGuest(g) => not(blk.contains(g.hub))
      })
      .mapBy(k => v.roll_call_view.get(k)),
    board_view: v.board_view.keys()
      .filter(k => not(blk.contains(k.author)))
      .mapBy(k => v.board_view.get(k)),
    blob_view: v.blob_view.keys()
      .filter(k => v.blob_view.get(k).active_pinners.size() > 0)
      .mapBy(k => v.blob_view.get(k)),
    bulletin: v.bulletin,
  }

  val inv_p1_convergence: bool = {
    // (a) Same applied history => identical FULL views, whatever the arrival order.
    val history_eq =
      if (
        (east.staged == StagedOpsNone) and
        (west.staged == StagedOpsNone) and
        (east.blocked_latch == west.blocked_latch) and
        (east.committed.roster_vouches == west.committed.roster_vouches) and
        (east.committed.epoch_floor == west.committed.epoch_floor) and
        (east.committed.applied_log == west.committed.applied_log)
      ) {
        project_view(east) == project_view(west)
      } else {
        true
      }
    // (b) Same (possibly compacted) op_log => identical live-principal views.
    val two_island_eq =
      if (
        (east.staged == StagedOpsNone) and
        (west.staged == StagedOpsNone) and
        (east.blocked_latch == west.blocked_latch) and
        (east.committed.roster_vouches == west.committed.roster_vouches) and
        (east.committed.epoch_floor == west.committed.epoch_floor) and
        (east.committed.op_log == west.committed.op_log)
      ) {
        live_principal_view(project_view(east), node_roster(east).revoked) ==
          live_principal_view(project_view(west), node_roster(west).revoked)
      } else {
        true
      }
    val compacted_sync_eq =
      if (east.staged == StagedOpsNone) {
        val r = node_roster(east)
        val blk = r.revoked
        val comp_ops = compact_op_log(east.committed, east.blocked_latch, r).op_log
          .filter(op => not(blk.contains(op.signer)) and not(op_dormant(op, east.blocked_latch, r)))
        val fresh = replay_ops_onto_fresh("bo", east.blocked_latch, east.committed.roster_vouches, east.committed.epoch_floor, comp_ops)
        val ve = project_view(east)
        val vf = project_view(fresh)
        if (blk == Set()) {
          vf == ve
        } else {
          (vf.bulletin == ve.bulletin) and
          r.members.exclude(blk).forall(p => {
            val mk = SubjMember(p)
            (vf.roll_call_view.keys().contains(mk) == ve.roll_call_view.keys().contains(mk)) and
            (vf.roll_call_view.keys().contains(mk) implies (vf.roll_call_view.get(mk) == ve.roll_call_view.get(mk)))
          }) and
          r.hubs.exclude(blk).forall(h => GUEST_SLOTS.forall(s => {
            val gk = SubjGuest({ hub: h, slot: s })
            (vf.roll_call_view.keys().contains(gk) == ve.roll_call_view.keys().contains(gk)) and
            (vf.roll_call_view.keys().contains(gk) implies (vf.roll_call_view.get(gk) == ve.roll_call_view.get(gk)))
          })) and
          r.members.exclude(blk).forall(a => POST_SLOTS.forall(s => {
            val bk: BoardKey = { author: a, slot: s }
            (vf.board_view.keys().contains(bk) == ve.board_view.keys().contains(bk)) and
            (vf.board_view.keys().contains(bk) implies (vf.board_view.get(bk) == ve.board_view.get(bk)))
          })) and
          KNOWN_BLOBS.forall(bid => {
            val east_live = if (ve.blob_view.keys().contains(bid)) ve.blob_view.get(bid).active_pinners else Set()
            val fresh_live = if (vf.blob_view.keys().contains(bid)) vf.blob_view.get(bid).active_pinners else Set()
            fresh_live == east_live
          })
        }
      } else {
        true
      }
    history_eq and two_island_eq and compacted_sync_eq and
    // C1 + P1 + C18: an out-of-order MarkAnswered / ClosePost is never dropped before its OpenPost.
    // It waits in the signer's register, which only ever moves to a newer version.
    east.committed.op_log.forall(op => op.atoms.foldl(true, (ok, at) => ok and match at {
      | AtomMarkAnswered(a) => {
          val bk: BoardKey = { author: a.target_author, slot: a.slot }
          val ver = (a.slot_inc, a.slot_seq)
          east.committed.board.keys().contains(bk) and (
            ver_gt(post_ver(east.committed.board.get(bk)), ver) or
            (east.committed.board.get(bk).responders.keys().contains(op.signer) and
             not(ver_lt(east.committed.board.get(bk).responders.get(op.signer), ver)))
          )
        }
      | AtomClosePost(c) => {
          val bk: BoardKey = { author: c.target_author, slot: c.slot }
          val ver = (c.slot_inc, c.slot_seq)
          east.committed.board.keys().contains(bk) and (
            ver_gt(post_ver(east.committed.board.get(bk)), ver) or
            (if (op.signer == c.target_author) not(ver_lt(east.committed.board.get(bk).author_closed, ver))
             else (east.committed.board.get(bk).coord_closers.keys().contains(op.signer) and
                   not(ver_lt(east.committed.board.get(bk).coord_closers.get(op.signer), ver))))
          )
        }
      | _ => true
    })) and
    // C18: only an entry's own author or Hub moves its version, so a mark by anyone else can
    // never hide or replace the entry. Every stored body is backed by its owner's op unless
    // that owner is revoked, and is never older than a body this node has applied.
    Set(east, west).forall(n => {
      val rv = node_roster(n).revoked
      n.committed.applied_log.forall(op => op.atoms.foldl(true, (ok, at) => ok and match at {
        | AtomOpenPost(o) => {
            val bk: BoardKey = { author: op.signer, slot: o.slot }
            n.committed.board.keys().contains(bk) and
            not(ver_lt(post_ver(n.committed.board.get(bk)), (o.slot_inc, o.slot_seq)))
          }
        | AtomMemberCheckIn(_) =>
            n.committed.roll_call.keys().contains(SubjMember(op.signer)) and
            not(ver_lt(row_ver(n.committed.roll_call.get(SubjMember(op.signer))), (op.inc, op.seq)))
        | AtomGuestCheckIn(gc) => {
            val gk = SubjGuest({ hub: op.signer, slot: gc.slot })
            n.committed.roll_call.keys().contains(gk) and
            not(ver_lt(row_ver(n.committed.roll_call.get(gk)), (op.inc, op.seq)))
          }
        | _ => true
      })) and
      n.committed.board.keys().forall(bk => {
        val rec = n.committed.board.get(bk)
        (post_has_body(rec) and not(rv.contains(bk.author))) implies
          n.committed.applied_log.exists(op => (op.signer == bk.author) and op.atoms.foldl(false, (hit, at) => hit or match at {
            | AtomOpenPost(o) => (o.slot == bk.slot) and ((o.slot_inc, o.slot_seq) == post_ver(rec))
            | _ => false
          }))
      }) and
      n.committed.roll_call.keys().forall(subj => {
        val rec = n.committed.roll_call.get(subj)
        (row_has_body(rec) and not(rv.contains(rec.signer))) implies
          n.committed.applied_log.exists(op => (op.signer == rec.signer) and (op.inc == rec.inc) and (op.seq == rec.seq))
      }) and
      // ... and a mark changes what is shown only when it names the version on screen, and a
      // coordinator's mark only while that signer is a live coordinator (`C20`).
      {
        val v = project_view(n)
        val out = sidelined(node_roster(n))
        v.board_view.keys().forall(bk => {
          val rec = n.committed.board.get(bk)
          val ver = (rec.slot_inc, rec.slot_seq)
          match v.board_view.get(bk).lifecycle {
            | LifeAnswered(rs) => rs.forall(p => rec.responders.keys().contains(p) and (rec.responders.get(p) == ver))
            | LifeClosed =>
                (rec.author_closed == ver) or
                rec.coord_closers.keys().exists(c => not(out.contains(c)) and (rec.coord_closers.get(c) == ver))
            | LifeOpen => true
          }
        }) and
        n.committed.roll_call.keys().forall(subj => match subj {
          | SubjMember(_) => true
          | SubjGuest(g) => {
              val rec = n.committed.roll_call.get(subj)
              val ver = (rec.inc, rec.seq)
              val exact_dismiss = rec.ver_dismissed_by.keys().exists(c => not(out.contains(c)) and (rec.ver_dismissed_by.get(c) == ver))
              val exact_keep = rec.ver_cleared_by.keys().exists(c => not(out.contains(c)) and (rec.ver_cleared_by.get(c) == ver))
              val slot_dismiss = rv.contains(g.hub) and (rec.dismissed_by.exclude(out).size() > 0)
              if (not(row_has_body(rec))) true
              else if (not(v.roll_call_view.keys().contains(subj))) exact_dismiss or slot_dismiss
              else (rv.contains(g.hub) and (v.roll_call_view.get(subj).trust == TrustGuestViaHub)) implies exact_keep
            }
        })
      }
    })
  }

  // P2 + C3: End-to-end author provenance & Guest/Member isolation
  val inv_p2_provenance: bool =
    not(forged_op_accepted_bug_seen) and
    not(guest_spoofed_member_bug_seen) and
    east.committed.roll_call.keys().forall(subj => match subj {
      | SubjMember(p) => MEMBERS.union(VOUCH_CANDIDATES).contains(p) and (east.committed.roll_call.get(subj).signer == p)
      | SubjGuest(g) => HUB_RELAYS.contains(g.hub) and GUEST_SLOTS.contains(g.slot) and (east.committed.roll_call.get(subj).signer == g.hub)
    }) and
    east.committed.blob_pins.keys().forall(bid => east.committed.blob_pins.get(bid).subseteq(MEMBERS)) and
    west.committed.blob_pins.keys().forall(bid => west.committed.blob_pins.get(bid).subseteq(MEMBERS))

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
    val rv_e = node_roster(east).revoked
    val out_e = sidelined(node_roster(east))
    val rv_w = node_roster(west).revoked
    not(unauthorized_close_bug_seen) and
    // Permanent revocation latch across DiskCommitFail (`P6`, `F2`)
    hardening_obs.ever_blocked_east.subseteq(east.blocked_latch) and
    hardening_obs.ever_blocked_west.subseteq(west.blocked_latch) and
    // No in-flight staged delta may carry or be signed by a blocked peer (`P6`, `C3`)
    (match east.staged {
      | StagedOpsNone => true
      | StagedOpsDelta(sd) => sd.signers_used.intersect(east.blocked_latch).size() == 0
    }) and
    (match west.staged {
      | StagedOpsNone => true
      | StagedOpsDelta(sd) => sd.signers_used.intersect(west.blocked_latch).size() == 0
    }) and
    // Anti-entropy & broadcast effects never transmit ops signed by a revoked principal (`P6`, `P7`, `D15`)
    east_effects.forall(e => match e {
      | BroadcastOpsFrame(op) => not(rv_e.contains(op.signer))
      | SendRepairBatch(ops) => ops.forall(op => not(rv_e.contains(op.signer)))
      | _ => true
    }) and
    west_effects.forall(e => match e {
      | BroadcastOpsFrame(op) => not(rv_w.contains(op.signer))
      | SendRepairBatch(ops) => ops.forall(op => not(rv_w.contains(op.signer)))
      | _ => true
    }) and
    // No blocked peer ever remains in an active Answered, Coordinator Close, or active BlobPin pinner set
    ve.board_view.keys().forall(k => match ve.board_view.get(k).lifecycle {
      | LifeAnswered(rs) => rs.intersect(rv_e).size() == 0
      | LifeClosed =>
          post_author_closed(east.committed.board.get(k)) or
          (post_coord_closers(east.committed.board.get(k)).exclude(out_e).size() > 0)
      | _ => true
    }) and
    ve.blob_view.keys().forall(bid =>
      ve.blob_view.get(bid).active_pinners.intersect(rv_e).size() == 0 and
      ((ve.blob_view.get(bid).active_pinners.size() == 0) implies (ve.blob_view.get(bid).trust == TrustQuarantined))
    ) and
    // Blocked Hub guests are Quarantined unless explicitly kept by an UNBLOCKED Coordinator (`C2`, `C6`, `C15`, `F-05`)
    east.committed.roll_call.keys().forall(subj => match subj {
      | SubjGuest(g) => {
          val rec = east.committed.roll_call.get(subj)
          val live_dismissed =
            (row_dismissed(rec).exclude(out_e).size() > 0) or
            (rv_e.contains(g.hub) and (rec.dismissed_by.exclude(out_e).size() > 0))
          // C15: only a Keep bound to this exact version (`node_guest_disp_sound`) counts.
          val live_cleared = row_cleared(rec).exclude(out_e).size() > 0
          if (not(row_has_body(rec)) or live_dismissed) {
            not(ve.roll_call_view.keys().contains(subj))
          } else {
            ve.roll_call_view.keys().contains(subj) and
            ((rv_e.contains(g.hub) and not(live_cleared)) implies
              (ve.roll_call_view.get(subj).trust == TrustQuarantined))
          }
        }
      | SubjMember(p) =>
          if (rv_e.contains(p) and row_has_body(east.committed.roll_call.get(subj))) {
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
    val live = st.bulletins.keys().exclude(sidelined(node_roster(east)))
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
      verify_pq_burn(east.committed.self_burn_commits, t, east.committed.pq_burn_proofs.get(t)) and
      east.blocked_latch.contains(t)
    ) and
    west.committed.pq_burn_proofs.keys().forall(t =>
      verify_pq_burn(west.committed.self_burn_commits, t, west.committed.pq_burn_proofs.get(t)) and
      west.blocked_latch.contains(t)
    )

  // F-05 + C18: Version-bound guest disposition soundness — a coordinator's `ver_dismissed_by` /
  // `ver_cleared_by` mark counts only on the exact `(inc, seq)` it names (never inherited across
  // slot reuse!), is never older than the row, is backed by that coordinator's own op, and
  // blocking a dismissing coordinator immediately restores visibility.
  pure def op_has_guest_disp(
    op: SignedCanonicalOp,
    coord: str,
    act: GuestDispositionAction,
    hub: str,
    slot: int,
    t_inc: int,
    t_seq: int
  ): bool =
    (op.signer == coord) and op.atoms.foldl(false, (acc, at) => acc or match at {
      | AtomSetGuestDisposition(gd) =>
          (gd.disp_action == act) and (gd.hub == hub) and (gd.slot == slot) and
          (gd.target_inc == t_inc) and (gd.target_seq == t_seq)
      | _ => false
    })

  pure def node_guest_disp_sound(node: NodeState): bool = {
    val st = node.committed
    val blk = node_roster(node).revoked
    val out = sidelined(node_roster(node))
    val v = project_view(node)
    st.roll_call.keys().forall(subj => match subj {
      | SubjMember(_) => true
      | SubjGuest(g) => {
          val rec = st.roll_call.get(subj)
          val dis_live =
            (row_dismissed(rec).exclude(out).size() > 0) or
            (blk.contains(g.hub) and (rec.dismissed_by.exclude(out).size() > 0))
          val vis_ok =
            if (row_has_body(rec) and not(dis_live)) v.roll_call_view.keys().contains(subj)
            else not(v.roll_call_view.keys().contains(subj))
          // Provenance is required for every LIVE disposition mark; a blocked coordinator's mark
          // never affects any view, and compaction purges revoked signers' ops (`P6`).
          // This covers marks still waiting for a version this node has not seen (`C18`).
          val dis_ver_ok = rec.ver_dismissed_by.keys().exclude(blk).forall(c =>
            COORDINATORS.contains(c) and
            not(ver_lt(rec.ver_dismissed_by.get(c), row_ver(rec))) and
            st.op_log.exists(op => op_has_guest_disp(op, c, DispDismiss, g.hub, g.slot, rec.ver_dismissed_by.get(c)._1, rec.ver_dismissed_by.get(c)._2))
          )
          val clr_ver_ok = rec.ver_cleared_by.keys().exclude(blk).forall(c =>
            COORDINATORS.contains(c) and
            not(ver_lt(rec.ver_cleared_by.get(c), row_ver(rec))) and
            st.op_log.exists(op => op_has_guest_disp(op, c, DispKeep, g.hub, g.slot, rec.ver_cleared_by.get(c)._1, rec.ver_cleared_by.get(c)._2))
          )
          vis_ok and dis_ver_ok and clr_ver_ok
        }
    })
  }

  val inv_f05_guest_disposition: bool =
    node_guest_disp_sound(east) and node_guest_disp_sound(west)

  // F-06: Bounded Lamport ceiling + self-excluding `next_bulletin_lamport_for` recovery after blocking
  // a high-Lamport rogue coordinator (honest coordinators never self-pin at `MAX_LAMPORT`).
  val inv_f06_lamport_recovery: bool =
    not(hardening_obs.lamport_self_pin_bug_seen) and
    east.committed.bulletins.keys().forall(a =>
      (east.committed.bulletins.get(a).lamport >= 1) and
      (east.committed.bulletins.get(a).lamport <= MAX_LAMPORT)
    ) and
    west.committed.bulletins.keys().forall(a =>
      (west.committed.bulletins.get(a).lamport >= 1) and
      (west.committed.bulletins.get(a).lamport <= MAX_LAMPORT)
    ) and
    {
      val r = node_roster(east)
      r.coords.exclude(r.revoked).forall(c => {
        val other_live = east.committed.bulletins.keys().exclude(sidelined(r)).filter(a => a != c)
        val others_below_max = other_live.forall(a => east.committed.bulletins.get(a).lamport < MAX_LAMPORT)
        others_below_max implies (next_bulletin_lamport_for(east.committed, r, c) <= MAX_LAMPORT)
      })
    }

  // ---------------------------------------------------------------------------
  // D15 / D16: lineage-bound roster invariants
  // ---------------------------------------------------------------------------

  // Stored edges (committed and staged) are verified, unique per `(voucher, peer)`, and within
  // the per-voucher cap (`P5`).
  pure def node_edges_well_formed(n: NodeState): bool = {
    val stores = match n.staged {
      | StagedOpsNone => Set(n.committed)
      | StagedOpsDelta(sd) => Set(n.committed, sd.next_store)
    }
    stores.forall(st => {
      val es = st.roster_vouches
      es.forall(e => e.sig_valid and COORDINATORS.union(VOUCH_CANDIDATES).contains(e.voucher)) and
      es.forall(e => es.forall(f => ((e.voucher == f.voucher) and (e.peer == f.peer)) implies (e == f))) and
      es.forall(e => es.filter(f => f.voucher == e.voucher).size() <= MAX_ROSTER_VOUCHES_PER_VOUCHER)
    })
  }

  // P2 + P6: a member row or post projects `Verified` only for a LIVE principal (anchored, or
  // with a live lineage) — never for residue of a principal whose lineage is gone.
  pure def node_verified_implies_live(n: NodeState): bool = {
    val r = node_roster(n)
    val v = project_view(n)
    v.roll_call_view.keys().forall(k => match k {
      | SubjMember(p) => (v.roll_call_view.get(k).trust == TrustVerified) implies live_principal(r, p)
      | SubjGuest(_) => true
    }) and
    v.board_view.keys().forall(k => (v.board_view.get(k).trust == TrustVerified) implies live_principal(r, k.author))
  }

  // Every committed op was signed by a principal that is live or revoked (never one unknown to
  // the roster), and the sync-digest set excludes every revoked signer (`P7`).
  pure def node_op_log_rooted(n: NodeState): bool = {
    val r = node_roster(n)
    n.committed.op_log.forall(op => live_principal(r, op.signer) or r.revoked.contains(op.signer)) and
    compute_repair_ops(n, Set()).forall(op => live_principal(r, op.signer))
  }

  // Deterministic D15 scenarios on one island (each event committed before the next).
  pure def commit_now(res: (NodeState, Set[OpsEffect])): NodeState = node_disk_commit_ok(res._1)._1

  pure def d15_event(n: NodeState, ev: str): NodeState = commit_now(d15_stage(n, ev))

  pure def d15_run(evs: List[str]): NodeState =
    evs.foldl(make_empty_node("bo"), (n, ev) => d15_event(n, ev))

  // What P1 must agree on: live-principal view, live principals, sync-digest op set, and the
  // compacted op_log.
  pure def d15_observe(n: NodeState): (ProjectedView, Set[str], Set[SignedCanonicalOp], Set[SignedCanonicalOp]) = {
    val r = node_roster(n)
    (
      live_principal_view(project_view(n), r.revoked),
      KNOWN_IDS.filter(p => live_principal(r, p)),
      n.committed.op_log.filter(op => not(r.revoked.contains(op.signer)) and not(op_dormant(op, n.blocked_latch, r))),
      // Dormant ops are residue that may differ between islands (`C19`, `C20`, like `F3`).
      node_compact_op_log(n).committed.op_log.filter(op => not(op_dormant(op, n.blocked_latch, r))),
    )
  }

  pure def d15_all_agree(runs: List[List[str]]): bool = {
    val o0 = d15_observe(d15_run(runs[0]))
    runs.foldl(true, (ok, evs) => ok and (d15_observe(d15_run(evs)) == o0))
  }

  pure def d15_member_trust(n: NodeState, p: str): Set[TrustBadge] = {
    val v = project_view(n)
    if (v.roll_call_view.keys().contains(SubjMember(p))) Set(v.roll_call_view.get(SubjMember(p)).trust) else Set()
  }

  pure val D15_VALID_VOUCHES: Set[RosterVouch] = VOUCH_POOL.filter(v => v.sig_valid)

  // D15 + P1 + P5 + P6 + P7, checked deterministically (independent of simulation sampling):
  pure val D15_ORDER_CHECKS: bool = {
    // (1) all 6 orders of [vouch(eve→mia), mia's op, burn(eve)] converge (and with BlockPeer);
    val six = d15_all_agree([
      ["vouch", "op", "burn"], ["vouch", "burn", "op"], ["op", "vouch", "burn"],
      ["op", "burn", "vouch"], ["burn", "vouch", "op"], ["burn", "op", "vouch"],
    ])
    val six_block = d15_all_agree([
      ["vouch", "op", "block"], ["vouch", "block", "op"], ["op", "vouch", "block"],
      ["op", "block", "vouch"], ["block", "vouch", "op"], ["block", "op", "vouch"],
    ])
    // ... and the burned voucher's lineage is really gone: residue Quarantined, op out of digest.
    val burned = d15_run(["vouch", "op", "burn"])
    val burn_revokes =
      not(live_principal(node_roster(burned), "mia")) and
      d15_member_trust(burned, "mia") == Set(TrustQuarantined) and
      compute_repair_ops(burned, Set()) == Set() and
      // C19: her op is kept, unsent, and comes back whole when someone else vouches for her.
      node_compact_op_log(burned).committed.op_log.contains(OP_MIA_SAFE)
    val regained = d15_run(["vouch", "op", "burn", "vouch_dana"])
    val regain_ok =
      live_principal(node_roster(regained), "mia") and
      d15_member_trust(regained, "mia") == Set(TrustVerified) and
      compute_repair_ops(regained, Set()) == Set(OP_MIA_SAFE) and
      node_compact_op_log(regained).committed.op_log.contains(OP_MIA_SAFE) and
      // ... while a block of her own key removes it for good.
      not(node_compact_op_log(d15_run(["vouch", "op", "burn", "block_mia", "vouch_dana"])).committed.op_log.contains(OP_MIA_SAFE))
    // (2) an op that arrived before its lineage is accepted on repair (re-delivery) after it;
    val repaired = d15_run(["op", "vouch", "op"])
    val repair_ok =
      (project_view(repaired) == project_view(d15_run(["vouch", "op"]))) and
      d15_member_trust(repaired, "mia") == Set(TrustVerified)
    // (3) transitive lineage through a vouched coordinator, re-relayed after an early rejection,
    //     and cut when the root coordinator is burned;
    val chain = d15_run(["vouch_coord", "vouch_chain", "nik_op"])
    val chain_late = d15_run(["vouch_chain", "nik_op", "vouch_coord", "vouch_chain", "nik_op"])
    val chain_burned = d15_run(["vouch_coord", "vouch_chain", "nik_op", "burn"])
    val chain_ok =
      d15_member_trust(chain, "nik") == Set(TrustVerified) and
      // ... only through an `is_coord` edge: a member-only vouch grants no vouching authority;
      not(live_principal(node_roster(d15_run(["vouch", "vouch_chain", "nik_op"])), "nik")) and
      project_view(chain_late) == project_view(chain) and
      not(live_principal(node_roster(chain_burned), "nik")) and
      d15_member_trust(chain_burned, "nik") == Set(TrustQuarantined) and
      compute_repair_ops(chain_burned, Set()) == Set()
    // (4) cap eviction (eve→nik outranks eve→mia) revokes mia in every order;
    val evict = d15_all_agree([["vouch", "op", "vouch_nik"], ["vouch", "vouch_nik", "op"], ["vouch_nik", "vouch", "op"]])
    val evicted = d15_run(["vouch", "op", "vouch_nik"])
    val evict_revokes = d15_member_trust(evicted, "mia") == Set(TrustQuarantined)
    // (5) the edge join is commutative and idempotent (duplicates + cap; P1, P5).
    val join_ok = D15_VALID_VOUCHES.forall(a => D15_VALID_VOUCHES.forall(b => {
      val ea = edge_join(Set(), a)
      (edge_join(ea, a) == ea) and
      D15_VALID_VOUCHES.forall(c => edge_join(edge_join(ea, b), c) == edge_join(edge_join(ea, c), b))
    }))
    // (6) C14: a vouch for a blocked peer is stored like any other, so the edge set and who is
    //     trusted do not depend on whether the block or the vouch came first;
    val blocked_orders = [["vouch_nik", "block_nik", "vouch"], ["block_nik", "vouch_nik", "vouch"], ["vouch", "block_nik", "vouch_nik"]]
    val blocked_vouch_ok =
      d15_all_agree(blocked_orders) and
      blocked_orders.foldl(true, (ok, evs) => ok and (d15_run(evs).committed.roster_vouches == Set(V_EVE_NIK)))
    // (7) C20: a close signed as coordinator stops counting once the signer is only a member, in
    //     every order, is kept unsent meanwhile, and counts again when the role returns.
    val k_ana0: BoardKey = { author: "ana", slot: 0 }
    val demoted = d15_run(["vouch_coord", "vouch_dana", "ana_post", "mia_close", "burn"])
    val demote_ok =
      d15_all_agree([
        ["vouch_coord", "vouch_dana", "ana_post", "mia_close", "burn"],
        ["vouch_coord", "vouch_dana", "ana_post", "burn", "mia_close"],
        ["burn", "vouch_coord", "vouch_dana", "ana_post", "mia_close"],
        ["vouch_dana", "ana_post", "mia_close", "vouch_coord", "burn"],
      ]) and
      project_view(d15_run(["vouch_coord", "vouch_dana", "ana_post", "mia_close"])).board_view.get(k_ana0).lifecycle == LifeClosed and
      project_view(demoted).board_view.get(k_ana0).lifecycle == LifeOpen and
      live_principal(node_roster(demoted), "mia") and
      node_compact_op_log(demoted).committed.op_log.contains(OP_MIA_CLOSE_ANA) and
      not(compute_repair_ops(demoted, Set()).contains(OP_MIA_CLOSE_ANA)) and
      {
        val again = d15_event(demoted, "vouch_dana_coord")
        project_view(again).board_view.get(k_ana0).lifecycle == LifeClosed and
        compute_repair_ops(again, Set()).contains(OP_MIA_CLOSE_ANA)
      }
    // (8) C21: one signature covers a whole op, so its atoms must all wait on the same things.
    //     An op mixing a coordinator close with a check-in, or answering two authors' posts, is
    //     refused whole; otherwise part of it would show on one node and never reach another.
    val roles_ok =
      d15_all_agree([
        ["vouch_coord", "vouch_dana", "ana_post", "mia_mixed", "burn"],
        ["burn", "vouch_coord", "vouch_dana", "ana_post", "mia_mixed"],
      ]) and
      d15_all_agree([
        ["vouch_coord", "vouch_dana", "ana_post", "mia_ans_close", "burn"],
        ["burn", "vouch_coord", "vouch_dana", "ana_post", "mia_ans_close"],
      ]) and
      d15_all_agree([
        ["vouch", "ana_post", "mia_post", "bo_ans_both", "burn"],
        ["vouch", "ana_post", "mia_post", "burn", "bo_ans_both"],
      ]) and
      project_view(d15_run(["vouch", "ana_post", "mia_post", "bo_ans_both"])).board_view.get(k_ana0).lifecycle == LifeOpen
    six and six_block and burn_revokes and regain_ok and repair_ok and chain_ok and evict and evict_revokes and join_ok and
    blocked_vouch_ok and demote_ok and roles_ok
  }

  val inv_d15_roster_lineage: bool =
    D15_ORDER_CHECKS and
    node_edges_well_formed(east) and node_edges_well_formed(west) and
    node_verified_implies_live(east) and node_verified_implies_live(west) and
    node_op_log_rooted(east) and node_op_log_rooted(west) and
    east.blocked_latch.subseteq(node_roster(east).revoked) and
    west.blocked_latch.subseteq(node_roster(west).revoked)

  // C16: deterministic burn-commitment scenarios, independent of simulation sampling. The genuine
  // code works whoever spoke first and whatever else `mia`'s stolen key signs; `eve`'s invented
  // code, or a genuine one nobody but `eve` has spoken for, never does.
  pure def c16_burned(evs: List[str]): Set[str] = {
    val n = d15_run(evs)
    if (n.blocked_latch.contains("mia")) Set(n.committed.pq_burn_proofs.get("mia")) else Set()
  }
  pure val C16_ORDER_CHECKS: bool =
    Set(
      ["vouch_lie", "self", "burn_mia"],
      ["vouch_coord", "self", "vouch_lie", "burn_mia"],
      ["vouch_lie", "self_stolen", "self", "burn_mia"],
      ["vouch_lie", "self", "self_stolen", "burn_mia"],
      ["vouch_lie", "vouch_chain", "self", "burn_mia"],
    ).forall(evs => c16_burned(evs) == Set("preimage_mia")) and
    Set(
      ["vouch_lie", "burn_mia"],
      ["vouch_lie", "burn_mia_forged"],
      ["vouch_lie", "self", "burn_mia_forged"],
    ).forall(evs => c16_burned(evs) == Set())

  pure def node_burn_commits_owned(n: NodeState): bool = {
    val stores = match n.staged {
      | StagedOpsNone => Set(n.committed)
      | StagedOpsDelta(sd) => Set(n.committed, sd.next_store)
    }
    val signed = VOUCH_POOL.filter(v => v.sig_valid and v.voucher == v.peer and v.commit != "")
      .map(v => { peer: v.peer, commit: v.commit })
    stores.forall(st => st.self_burn_commits.subseteq(signed))
  }

  val inv_c16_burn_commit_provenance: bool =
    C16_ORDER_CHECKS and node_burn_commits_owned(east) and node_burn_commits_owned(west)

  val inv: bool =
    inv_c16_burn_commit_provenance and
    inv_d15_roster_lineage and
    inv_f05_guest_disposition and
    inv_f06_lamport_recovery and
    inv_d14_pq_burn_and_mac and
    inv_c8_bulletin_authority and
    inv_p1_convergence and
    inv_p2_provenance and
    inv_p3_clockless_help_first and
    inv_p4_atomic_wal and
    inv_p5_bounded_anti_zombie and
    inv_p6_revoked_containment and
    inv_c7_epoch_safety

  // Hardening non-vacuity witnesses (`F-01`, `F-05`, `F-06`)
  val wit_f01_equiv_compacted_sync: bool = hardening_obs.seen_f01_equiv_compacted_sync
  val wit_f05_dismiss_revoke_and_reuse: bool = hardening_obs.seen_f05_dismiss_revoke_and_reuse
  val wit_f06_lamport_self_healed: bool = hardening_obs.seen_f06_lamport_self_healed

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

  // C18 witnesses: a mark for a version nobody has published waits in its signer's register
  // while the real entry stays on screen untouched.
  pure def c18_post_mark_waits(n: NodeState): bool = {
    val k: BoardKey = { author: "ana", slot: 0 }
    val v = project_view(n)
    n.committed.board.keys().contains(k) and
    post_has_body(n.committed.board.get(k)) and
    n.committed.board.get(k).responders.keys().contains("carol") and
    ver_gt(n.committed.board.get(k).responders.get("carol"), post_ver(n.committed.board.get(k))) and
    v.board_view.keys().contains(k) and
    (v.board_view.get(k).lifecycle == LifeOpen) and
    v.board_view.get(k).unanswered_need_top
  }
  val wit_c18_unseen_answer_waits: bool = c18_post_mark_waits(east) or c18_post_mark_waits(west)

  pure def c18_guest_mark_waits(n: NodeState): bool = {
    val g0 = SubjGuest({ hub: "hub1", slot: 0 })
    val v = project_view(n)
    n.committed.roll_call.keys().contains(g0) and
    row_has_body(n.committed.roll_call.get(g0)) and
    n.committed.roll_call.get(g0).ver_dismissed_by.keys().contains("eve") and
    ver_gt(n.committed.roll_call.get(g0).ver_dismissed_by.get("eve"), row_ver(n.committed.roll_call.get(g0))) and
    v.roll_call_view.keys().contains(g0) and
    v.roll_call_view.get(g0).help_pinned_top
  }
  val wit_c18_unseen_dismiss_waits: bool = c18_guest_mark_waits(east) or c18_guest_mark_waits(west)

  // C19 witness: `mia` lost her lineage to a burn and was vouched for again; her earlier
  // check-in is still held and is offered to peers again.
  pure def c19_regained(n: NodeState): bool =
    n.blocked_latch.contains("eve") and
    live_principal(node_roster(n), "mia") and
    n.committed.op_log.contains(OP_MIA_SAFE) and
    compute_repair_ops(n, Set()).contains(OP_MIA_SAFE)
  val wit_c19_dormant_op_regained: bool = c19_regained(east) or c19_regained(west)

  // C20: `mia` closed `ana`'s post as a coordinator and is now only a member: the close is
  // held but does not count, and is not offered to other nodes.
  pure def c20_demoted_close_waits(n: NodeState): bool = {
    val k: BoardKey = { author: "ana", slot: 0 }
    val r = node_roster(n)
    live_principal(r, "mia") and not(live_coordinator(r, "mia")) and
    n.committed.op_log.contains(OP_MIA_CLOSE_ANA) and
    n.committed.board.keys().contains(k) and
    post_coord_closers(n.committed.board.get(k)).contains("mia") and
    project_view(n).board_view.get(k).lifecycle != LifeClosed and
    not(compute_repair_ops(n, Set()).contains(OP_MIA_CLOSE_ANA))
  }
  val wit_c20_demoted_close_waits: bool = c20_demoted_close_waits(east) or c20_demoted_close_waits(west)

  // C15 + F4 witness: a Hub is burned after a live coordinator kept one exact guest entry. That
  // entry stays trusted.
  pure def c15_kept(n: NodeState): bool = {
    val g0 = SubjGuest({ hub: "hub2", slot: 0 })
    val v = project_view(n)
    node_roster(n).revoked.contains("hub2") and
    v.roll_call_view.keys().contains(g0) and
    v.roll_call_view.get(g0).trust == TrustGuestViaHub
  }
  val wit_c15_exact_keep_outlives_hub_burn: bool = c15_kept(east) or c15_kept(west)

  // C15 witness: a blocked Hub's slot was dismissed by a coordinator who was then blocked too, so
  // the row is visible again, as Quarantined (`C6`).
  val wit_c15_slot_dismiss_and_coord_revoke: bool = {
    val g0 = SubjGuest({ hub: "hub1", slot: 0 })
    east.blocked_latch.contains("hub1") and
    east.blocked_latch.contains("eve") and
    east.committed.roll_call.keys().contains(g0) and
    row_has_body(east.committed.roll_call.get(g0)) and
    (row_dismissed(east.committed.roll_call.get(g0)).exclude(east.blocked_latch).size() == 0) and
    east.committed.roll_call.get(g0).dismissed_by.contains("eve") and
    project_view(east).roll_call_view.get(g0).trust == TrustQuarantined
  }

  // D15 witnesses: burning the vouching coordinator revokes the peer it alone vouched for (its
  // applied row stays as Quarantined residue), a vouched coordinator extends lineage
  // transitively, and a cap eviction revokes the evicted peer.
  pure def d15_burn_revokes(n: NodeState): bool =
    n.committed.pq_burn_proofs.keys().contains("eve") and
    n.committed.roster_vouches.exists(e => (e.voucher == "eve") and (e.peer == "mia")) and
    d15_member_trust(n, "mia") == Set(TrustQuarantined)
  val wit_d15_burn_revokes_lineage: bool = d15_burn_revokes(east) or d15_burn_revokes(west)

  pure def d15_transitive(n: NodeState): bool =
    n.committed.roster_vouches.exists(e => (e.voucher == "mia") and (e.peer == "nik")) and
    n.committed.roster_vouches.forall(e => (e.peer == "nik") implies (e.voucher == "mia")) and
    d15_member_trust(n, "nik") == Set(TrustVerified)
  val wit_d15_transitive_coordinator_lineage: bool = d15_transitive(east) or d15_transitive(west)

  pure def d15_cap_evicted(n: NodeState): bool =
    n.committed.roster_vouches.exists(e => (e.voucher == "eve") and (e.peer == "nik")) and
    n.committed.roster_vouches.forall(e => e.peer != "mia") and
    not(n.blocked_latch.contains("eve")) and
    d15_member_trust(n, "mia") == Set(TrustQuarantined)
  val wit_d15_cap_eviction_revokes: bool = d15_cap_evicted(east) or d15_cap_evicted(west)

  // C16 witness: `mia`'s genuine code latches her although `eve`'s invented commitment is stored.
  pure def c16_genuine_burn(n: NodeState): bool =
    n.committed.roster_vouches.contains(V_EVE_MIA_LIE) and
    n.committed.pq_burn_proofs.keys().contains("mia") and
    n.committed.pq_burn_proofs.get("mia") == "preimage_mia"
  val wit_c16_genuine_burn_despite_lie: bool = c16_genuine_burn(east) or c16_genuine_burn(west)

}
