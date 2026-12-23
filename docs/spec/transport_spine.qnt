// -*- mode: Bluespec; -*-
// Open Lantern — Spine 6 Formal Specification: Stateful Transport Perimeter (`H-04`).
//
// Models the four stateful wire mechanisms that sit OUTSIDE Spine 5 (`ops_spine.qnt`):
//   (a) the `0x26 PqChannelAuthV1` perimeter gate (`StrictPqMac` vs `HybridOptional`, `D14`),
//   (b) the bounded `0x22 OpsHalfReassembler` slot table (`F-10`, `H-4`),
//   (c) the `0x20 SyncDigestV1` -> `0x27 SyncSubDigestV1` 2-stage drill-down (`F-07`, `P7`),
//   (d) the `0x29` stateless UDP cookie handshake guarding `UdpPeerTable` (`F-09`, `H-5`).
//
// Every transition mirrors one Rust entry point 1-to-1 and is replayed by
// `crates/lantern/tests/transport_spine_itf.rs`:
//   (a) `lantern_ops::decode_wire_frame_with_auth`
//   (b) `lantern_ops::OpsHalfReassembler::new(MAX_SLOTS).push_half_authorized(.., is_live_principal)`
//   (c) `compute_sync_digest` / `compute_sync_sub_digest` / `compute_sub_bucket_repair_ops` and
//       `encode_tx_for_mtu_pq(.., LORA_MTU, Some(mac))` for the repair frames
//   (d) `lantern::ops_hub::ingest_udp_datagram`
//
// OUTSIDE (documented, not modeled): the RF shell's crowded-bucket drill-down threshold
// (`SUB_DIGEST_BUCKET_THRESHOLD`), Trickle timers / repair cooldowns, the 15-minute
// `UdpPeerTable` TTL and its 64-entry cap (no insertion => no eviction), inbound `MUTUAL` cookies,
// and fresh `SignedOpsTxV1` over UDP (accepted from any source by design).
// Known gaps pinned as witnesses (`wit_gap_*`) so the ITF replay fails if Rust changes:
//   GAP-1 an inbound `0x29 CHALLENGE` from an unverified source is answered with
//         `MUTUAL + SyncDigestV1` (reflection amplification, `ingest_udp_datagram`);
//   GAP-2 a replayed bare `0x23 HubBeaconV1` from a live roster Hub key inserts any source
//         address into `UdpPeerTable` without a cookie, even under `StrictPqMac`.

module transport_spine {

  // ===========================================================================
  // 1. Bounded constants & domain types
  // ===========================================================================

  type Mode = | Strict | Hybrid
  type Wrap = | Bare | MacGood | MacBad

  pure val MODES: Set[Mode] = Set(Strict, Hybrid)
  pure val WRAPS: Set[Wrap] = Set(Bare, MacGood, MacBad)

  // `MAX_RAW_PAYLOAD_LEN`, `PQ_AUTH_OVERHEAD_LEN`, `RAW_HALF_HEADER_LEN`.
  pure val LORA_MTU: int = 172
  pure val PQ_OVERHEAD: int = 17
  pure val RAW_HALF_HEADER_LEN: int = 10

  pure val HUB: str = "hub"
  pure val PEER: str = "peer"
  pure val REPLICAS: Set[str] = Set(HUB, PEER)
  pure val SYNC_PAIRS: Set[(str, str)] = Set((HUB, PEER), (PEER, HUB))

  pure val ROSTER: Set[str] = Set("ana", "bo", "cy", "mal")
  pure val MAL: str = "mal"
  // Valid Ed25519 key that is never on the roster (stand-in for a quantum signature forger).
  pure val STRANGER: str = "eve"

  // Op universe. `bucket = op_hash[0] & 7`, `sub = op_hash[1] & 0x3F`; the driver grinds each op's
  // `seq` until its real `OpHash` lands in exactly this cell.
  type OpInfo = { signer: str, bucket: int, sub: int, tx_len: int }
  pure val SMALL_TX_LEN: int = 128
  pure val LARGE_TX_LEN: int = 166
  pure val OP_TABLE: str -> OpInfo = Map(
    "a0" -> { signer: "ana", bucket: 0, sub: 0, tx_len: SMALL_TX_LEN },
    "a1" -> { signer: "cy", bucket: 0, sub: 1, tx_len: LARGE_TX_LEN },
    "m0" -> { signer: "mal", bucket: 0, sub: 0, tx_len: LARGE_TX_LEN },
    "b1" -> { signer: "bo", bucket: 1, sub: 0, tx_len: SMALL_TX_LEN }
  )
  pure val OPS: Set[str] = OP_TABLE.keys()
  pure val BUCKETS: Set[int] = Set(0, 1)
  pure val SUBS: Set[int] = Set(0, 1)

  // `0x22` tags: genuine split txs `a1`/`m0`, a hash-consistent but undecodable tx `px` (`F-10`),
  // an orphan tag `ox` with no tx behind it, and the stranger's header `sx`.
  pure val POISON_TAG: str = "px"
  pure val ORPHAN_TAG: str = "ox"
  pure val STRANGER_TAG: str = "sx"
  pure val TAG_SIGNER: str -> str = Map("a1" -> "cy", "m0" -> "mal", "px" -> "cy")
  pure val REAL_TAGS: Set[str] = TAG_SIGNER.keys()
  pure val FORGE_TAGS: Set[str] = REAL_TAGS.union(Set(ORPHAN_TAG))

  // `OpsHalfReassembler::new(MAX_SLOTS)`, `MAX_HALF_SLOTS_PER_SIGNER`, `MAX_ORPHAN_H1_SLOTS`.
  pure val MAX_SLOTS: int = 2
  pure val MAX_SLOTS_PER_SIGNER: int = 4
  pure val MAX_ORPHAN_H1_SLOTS: int = 32

  type H1 = | H1None | H1Real | H1Garbage
  // `PendingHalfSlot` (+ ghost `wraps`: every perimeter wrap that ever wrote the slot).
  type Slot = { seq: int, alt_len: bool, signer: str, h0: bool, h1: H1, wraps: Set[Wrap] }
  type Reasm = { slots: str -> Slot, next_seq: int }

  type HalfMsg =
    | RealH0(str)
    | RealH1(str)
    | ForgedH1({ tag: str, alt_len: bool })
    | StrangerH0

  pure val HALF_MSGS: Set[HalfMsg] =
    REAL_TAGS.map(t => RealH0(t))
      .union(REAL_TAGS.map(t => RealH1(t)))
      .union(tuples(FORGE_TAGS, Set(false, true)).map(p => ForgedH1({ tag: p._1, alt_len: p._2 })))
      .union(Set(StrangerH0))

  type HalfResult =
    | HrGateDropped
    | HrHeaderInvalid
    | HrPending
    | HrComplete(str)
    | HrHashMismatch
    | HrDecodeError

  type PushOut = { r: Reasm, res: HalfResult, evicted: Set[str] }

  // (d) UDP endpoints, 60 s cookie slots, inner wire lengths (replies are always `0x26`-wrapped).
  pure val UDP_SRCS: Set[int] = Set(1, 2)
  pure val MAX_UDP_SLOT: int = 3
  pure val DIGEST_LEN: int = 32
  pure val COOKIE_LEN: int = 25
  pure val MUTUAL_LEN: int = 41
  pure val BEACON_LEN: int = 117

  type Issued = { src: int, slot: int }
  type Token = | TokIssued(Issued) | TokForged
  type UdpMsg = | UDigest | UChallenge | UBeacon | UResp(Token)
  type Reply = | RChallenge | RDigest | RResponse | RMutual
  type UdpOut = { table: Set[int], issued: Set[Issued], replies: List[Reply], decoded: bool }

  // Observation of the event that produced the current state (ghosts, never compared to Rust
  // internals; they let invariants re-derive each rule independently of the transition code).
  type HalfObs = {
    half: HalfMsg, wrap: Wrap, gate_ok: bool, res: HalfResult,
    pre: str -> Slot, evicted: Set[str], blocked: Set[str],
  }
  type LastHalf = | NoHalf | HalfSeen(HalfObs)
  type SyncObs = {
    src: str, dst: str, wrap: Wrap, gate_ok: bool,
    src_ops: Set[str], src_blocked: Set[str], dst_ops: Set[str], dst_blocked: Set[str],
    subdigests: Set[int], repair: Set[str], frames: str -> List[int],
  }
  type LastSync = | NoSync | SyncSeen(SyncObs)
  type UdpObs = {
    src: int, msg: UdpMsg, wrap: Wrap, slot: int,
    known_before: bool, inserted: bool, decoded: bool, replies: List[Reply],
  }
  type LastUdp = | NoUdp | UdpSeen(UdpObs)
  type Obs = { forged_tags: Set[str], d_verified: Set[int] }

  type TState = {
    mode: Mode,
    ops: str -> Set[str],
    blocked: str -> Set[str],
    reasm: Reasm,
    udp_table: Set[int],
    udp_slot: int,
    issued: Set[Issued],
    last_half: LastHalf,
    last_sync: LastSync,
    last_udp: LastUdp,
    obs: Obs,
  }

  type Event =
    | EvInit
    | EvHalf({ half: HalfMsg, wrap: Wrap })
    | EvSync({ src: str, dst: str, wrap: Wrap })
    | EvAuthor({ replica: str, op: str })
    | EvBlock({ replica: str, peer: str })
    | EvUdp({ src: int, msg: UdpMsg, wrap: Wrap })
    | EvTick

  // ===========================================================================
  // 2. (a) Perimeter gate
  // ===========================================================================

  // `decode_wire_frame_with_auth` / `try_decode_udp_cookie_frame`: a `0x26` frame must verify
  // before inner decoding; a bare frame passes only under `HybridOptional` or for the
  // `0x23`/`0x24` discovery tags.
  pure def frame_gate(mode: Mode, w: Wrap, discovery: bool): bool =
    match w {
      | MacGood => true
      | MacBad => false
      | Bare => mode == Hybrid or discovery
    }

  pure def wire_len(inner: int, w: Wrap): int =
    match w {
      | Bare => inner
      | MacGood => inner + PQ_OVERHEAD
      | MacBad => inner + PQ_OVERHEAD
    }

  // ===========================================================================
  // 3. (b) `OpsHalfReassembler::push_half_authorized`
  // ===========================================================================

  pure def imin(a: int, b: int): int = if (a < b) a else b
  pure def imax(a: int, b: int): int = if (a > b) a else b
  pure val ORPHAN_CAP: int = imin(MAX_ORPHAN_H1_SLOTS, imax(MAX_SLOTS / 2, 1))

  pure def is_auth(blocked: Set[str], p: str): bool = ROSTER.contains(p) and not(blocked.contains(p))
  pure def drop_key(m: str -> Slot, k: str): str -> Slot = m.keys().exclude(Set(k)).mapBy(x => m.get(x))
  pure def orphans(m: str -> Slot): Set[str] = m.keys().filter(t => not(m.get(t).h0))
  pure def oldest(m: str -> Slot, cands: Set[str]): str =
    cands.fold("", (best, t) => if (best == "") t else if (m.get(t).seq < m.get(best).seq) t else best)

  pure def half_tag(h: HalfMsg): str =
    match h { | RealH0(t) => t | RealH1(t) => t | ForgedH1(f) => f.tag | StrangerH0 => STRANGER_TAG }
  pure def half_is_h0(h: HalfMsg): bool =
    match h { | RealH0(_) => true | RealH1(_) => false | ForgedH1(_) => false | StrangerH0 => true }
  pure def half_alt(h: HalfMsg): bool =
    match h { | RealH0(_) => false | RealH1(_) => false | ForgedH1(f) => f.alt_len | StrangerH0 => false }
  pure def half_h1(h: HalfMsg): H1 =
    match h { | RealH0(_) => H1None | RealH1(_) => H1Real | ForgedH1(_) => H1Garbage | StrangerH0 => H1None }
  // `OpsTxHalfV1::peek_half0_signer`: genuine headers name their signer, the stranger's names `eve`.
  pure def peek_signer(h: HalfMsg): str =
    match h { | RealH0(t) => TAG_SIGNER.get(t) | RealH1(_) => "" | ForgedH1(_) => "" | StrangerH0 => STRANGER }

  // Completion: 48-bit `op_tag6` check, then `SignedOpsTxV1::decode`, then the signer is
  // re-authorized at completion time.
  pure def complete(tag: str, s: Slot, blocked: Set[str]): HalfResult =
    if (s.h1 == H1Garbage) HrHashMismatch
    else if (tag == POISON_TAG) HrDecodeError
    else if (is_auth(blocked, TAG_SIGNER.get(tag))) HrComplete(tag)
    else HrHeaderInvalid

  pure def pout(r: Reasm, res: HalfResult, evicted: Set[str]): PushOut = { r: r, res: res, evicted: evicted }

  pure def push_half(r: Reasm, h: HalfMsg, w: Wrap, blocked: Set[str]): PushOut = {
    val tag = half_tag(h)
    val is_h0 = half_is_h0(h)
    val alt = half_alt(h)
    val h0_signer = if (is_h0) peek_signer(h) else ""
    if (is_h0 and not(is_auth(blocked, h0_signer))) {
      pout(r, HrHeaderInvalid, Set())
    } else {
      val present = r.slots.keys().contains(tag)
      // Per-signer cap for a new `half_0`, orphan cap for a new `half_1`.
      val capped =
        if (present) (r.slots, Set())
        else if (is_h0) {
          val mine = r.slots.keys().filter(t => r.slots.get(t).signer == h0_signer)
          if (mine.size() >= MAX_SLOTS_PER_SIGNER) {
            val v = oldest(r.slots, mine)
            (drop_key(r.slots, v), Set(v))
          } else (r.slots, Set())
        } else {
          val orph = orphans(r.slots)
          if (orph.size() >= ORPHAN_CAP) {
            val v = oldest(r.slots, orph)
            (drop_key(r.slots, v), Set(v))
          } else (r.slots, Set())
        }
      // Global cap: always prefer evicting an unverified orphan before a validated `half_0`.
      val evict =
        if (present) capped
        else if (capped._1.keys().size() >= MAX_SLOTS) {
          val pref = orphans(capped._1)
          val v = if (pref.size() > 0) oldest(capped._1, pref) else oldest(capped._1, capped._1.keys())
          (drop_key(capped._1, v), capped._2.union(Set(v)))
        } else capped
      val slots1 = evict._1
      val seq = r.next_seq
      val fresh: Slot = { seq: seq, alt_len: alt, signer: h0_signer, h0: false, h1: H1None, wraps: Set() }
      val cur = if (slots1.keys().contains(tag)) slots1.get(tag) else fresh
      if (cur.alt_len != alt and not(is_h0) and cur.h0) {
        // H-4: a wrong-`total_len` `half_1` never wipes a waiting validated `half_0`.
        pout({ slots: slots1, next_seq: seq + 1 }, HrHeaderInvalid, evict._2)
      } else {
        val base = if (cur.alt_len != alt) fresh else cur
        val s2: Slot = {
          seq: seq,
          alt_len: base.alt_len,
          signer: if (is_h0) h0_signer else base.signer,
          h0: base.h0 or is_h0,
          h1: if (is_h0) base.h1 else half_h1(h),
          wraps: base.wraps.union(Set(w)),
        }
        val r2: Reasm = { slots: slots1.put(tag, s2), next_seq: seq + 1 }
        if (s2.h0 and s2.h1 != H1None) {
          val res = complete(tag, s2, blocked)
          val dropped: Reasm = { slots: drop_key(slots1, tag), next_seq: seq + 1 }
          val kept_h0: Reasm = { slots: slots1.put(tag, { ...s2, h1: H1None }), next_seq: seq + 1 }
          val next_r = match res {
            | HrComplete(_) => dropped
            | HrHashMismatch => if (s2.signer != "" and s2.h0) kept_h0 else dropped
            | HrDecodeError => dropped
            | HrHeaderInvalid => dropped
            | HrPending => r2
            | HrGateDropped => r2
          }
          pout(next_r, res, evict._2)
        } else {
          pout(r2, HrPending, evict._2)
        }
      }
    }
  }

  // ===========================================================================
  // 4. (c) 2-stage anti-entropy + `encode_tx_for_mtu_pq` repair framing
  // ===========================================================================

  pure def live_of(ops: Set[str], blocked: Set[str]): Set[str] =
    ops.filter(o => not(blocked.contains(OP_TABLE.get(o).signer)))
  pure def bucket_of(ops: Set[str], b: int): Set[str] = ops.filter(o => OP_TABLE.get(o).bucket == b)
  pure def cell_of(ops: Set[str], b: int, sb: int): Set[str] =
    bucket_of(ops, b).filter(o => OP_TABLE.get(o).sub == sb)

  // `compute_sync_digest` comparison: bucket `b` differs iff its live op sets differ (the driver
  // asserts GF(2)-independent 16-bit salted contributions, so XOR equality is exact).
  pure def mismatched_buckets(sl: Set[str], dl: Set[str]): Set[int] =
    BUCKETS.filter(b => bucket_of(sl, b) != bucket_of(dl, b))

  // `compute_sub_bucket_repair_ops(src, compute_sync_sub_digest(dst, salt, b))`.
  pure def sub_repair(sl: Set[str], dl: Set[str], b: int): Set[str] = {
    val diff = SUBS.filter(sb => cell_of(sl, b, sb) != cell_of(dl, b, sb))
    bucket_of(sl, b).filter(o => diff.contains(OP_TABLE.get(o).sub))
  }

  // One `0x26`-wrapped `0x21` frame when it fits the LoRa MTU, else two wrapped `0x22` halves.
  pure def tx_frames(tx_len: int): List[int] =
    if (tx_len + PQ_OVERHEAD <= LORA_MTU) [tx_len + PQ_OVERHEAD]
    else [RAW_HALF_HEADER_LEN + (tx_len + 1) / 2 + PQ_OVERHEAD, RAW_HALF_HEADER_LEN + tx_len / 2 + PQ_OVERHEAD]

  // ===========================================================================
  // 5. (d) `ingest_udp_datagram` cookie handshake (`UdpPeerTable` over a Hub with an empty store)
  // ===========================================================================

  pure def reply_len(r: Reply): int =
    PQ_OVERHEAD + (match r { | RChallenge => COOKIE_LEN | RDigest => DIGEST_LEN | RResponse => COOKIE_LEN | RMutual => MUTUAL_LEN })
  pure def udp_req_len(m: UdpMsg, w: Wrap): int =
    wire_len(match m { | UDigest => DIGEST_LEN | UChallenge => COOKIE_LEN | UBeacon => BEACON_LEN | UResp(_) => COOKIE_LEN }, w)

  // `verify_udp_cookie_response`: the token is keyed to `(src, slot)` and valid for the current or
  // the previous 60 s slot; nothing is stored per source.
  pure def cookie_valid(src: int, slot: int, tok: Token): bool =
    match tok {
      | TokForged => false
      | TokIssued(i) => i.src == src and (i.slot == slot or i.slot + 1 == slot)
    }

  pure def uout(table: Set[int], issued: Set[Issued], replies: List[Reply], decoded: bool): UdpOut =
    { table: table, issued: issued, replies: replies, decoded: decoded }

  pure def udp_resp(s: TState, src: int, tok: Token, w: Wrap): UdpOut = {
    val resp_gate = frame_gate(s.mode, w, false)
    if (resp_gate and cookie_valid(src, s.udp_slot, tok)) uout(s.udp_table.union(Set(src)), s.issued, [RDigest], true)
    else uout(s.udp_table, s.issued, [], resp_gate)
  }

  // Inbound CHALLENGE (this Hub is the dynamic side): echo (+ counter-challenge) and our digest.
  pure def udp_challenge(s: TState, src: int, w: Wrap): UdpOut = {
    val chal_gate = frame_gate(s.mode, w, false)
    if (not(chal_gate)) uout(s.udp_table, s.issued, [], false)
    else if (s.udp_table.contains(src)) uout(s.udp_table, s.issued, [RResponse, RDigest], true)
    else uout(s.udp_table, s.issued.union(Set({ src: src, slot: s.udp_slot })), [RMutual, RDigest], true)
  }

  // `0x20` from a known source refreshes it (zero repairs: empty store); an unknown source with a
  // valid `0x26` MAC gets ONE stateless challenge smaller than its request; bare digests drop.
  pure def udp_digest(s: TState, src: int, w: Wrap): UdpOut = {
    val udp_frame_ok = frame_gate(s.mode, w, false)
    val pq = w == MacGood
    if (not(udp_frame_ok)) uout(s.udp_table, s.issued, [], false)
    else if (s.udp_table.contains(src)) uout(s.udp_table, s.issued, [], true)
    else if (pq) uout(s.udp_table, s.issued.union(Set({ src: src, slot: s.udp_slot })), [RChallenge], true)
    else uout(s.udp_table, s.issued, [], true)
  }

  // `ingest_hub_beacon` + `peer_table.touch(src)` for a live roster Hub key (GAP-2).
  pure def udp_beacon(s: TState, src: int, w: Wrap): UdpOut = {
    val beacon_ok = frame_gate(s.mode, w, true)
    if (beacon_ok) uout(s.udp_table.union(Set(src)), s.issued, [], true)
    else uout(s.udp_table, s.issued, [], false)
  }

  // ===========================================================================
  // 6. Transitions
  // ===========================================================================

  pure def clear_last(s: TState): TState = { ...s, last_half: NoHalf, last_sync: NoSync, last_udp: NoUdp }

  // Engine admission (`ReceiveOpsBatch`): ops signed by a peer this replica blocked never commit.
  pure def ingest(s: TState, r: str, new_ops: Set[str]): str -> Set[str] =
    s.ops.put(r, s.ops.get(r).union(new_ops.filter(o => not(s.blocked.get(r).contains(OP_TABLE.get(o).signer)))))

  pure def half_step(s: TState, h: HalfMsg, w: Wrap): TState = {
    val blocked = s.blocked.get(HUB)
    val half_gate = frame_gate(s.mode, w, false)
    val out: PushOut =
      if (half_gate) push_half(s.reasm, h, w, blocked)
      else pout(s.reasm, HrGateDropped, Set())
    val completed: Set[str] = match out.res { | HrComplete(t) => Set(t) | _ => Set() }
    val forged = if (out.res == HrHashMismatch) s.obs.forged_tags.union(Set(half_tag(h))) else s.obs.forged_tags
    {
      ...clear_last(s),
      reasm: out.r,
      ops: ingest(s, HUB, completed),
      last_half: HalfSeen({
        half: h, wrap: w, gate_ok: half_gate, res: out.res,
        pre: s.reasm.slots, evicted: out.evicted, blocked: blocked,
      }),
      obs: { ...s.obs, forged_tags: forged },
    }
  }

  // `src` sends its digest; `dst` emits a `0x27` per mismatched bucket; `src` answers each with
  // `compute_sub_bucket_repair_ops`; `dst` ingests the repairs.
  pure def sync_step(s: TState, src: str, dst: str, w: Wrap): TState = {
    val digest_gate = frame_gate(s.mode, w, false)
    val sl = live_of(s.ops.get(src), s.blocked.get(src))
    val dl = live_of(s.ops.get(dst), s.blocked.get(dst))
    val subdigests = if (digest_gate) mismatched_buckets(sl, dl) else Set()
    val repair = subdigests.fold(Set(), (acc, b) => acc.union(sub_repair(sl, dl, b)))
    {
      ...clear_last(s),
      ops: ingest(s, dst, repair),
      last_sync: SyncSeen({
        src: src, dst: dst, wrap: w, gate_ok: digest_gate,
        src_ops: s.ops.get(src), src_blocked: s.blocked.get(src),
        dst_ops: s.ops.get(dst), dst_blocked: s.blocked.get(dst),
        subdigests: subdigests, repair: repair,
        frames: repair.mapBy(o => tx_frames(OP_TABLE.get(o).tx_len)),
      }),
    }
  }

  pure def udp_step(s: TState, src: int, m: UdpMsg, w: Wrap): TState = {
    val known = s.udp_table.contains(src)
    val out: UdpOut = match m {
      | UDigest => udp_digest(s, src, w)
      | UChallenge => udp_challenge(s, src, w)
      | UBeacon => udp_beacon(s, src, w)
      | UResp(tok) => udp_resp(s, src, tok, w)
    }
    val inserted = not(known) and out.table.contains(src)
    val via_cookie = match m { | UResp(_) => inserted | UDigest => false | UChallenge => false | UBeacon => false }
    {
      ...clear_last(s),
      udp_table: out.table,
      issued: out.issued,
      last_udp: UdpSeen({
        src: src, msg: m, wrap: w, slot: s.udp_slot,
        known_before: known, inserted: inserted, decoded: out.decoded, replies: out.replies,
      }),
      obs: { ...s.obs, d_verified: if (via_cookie) s.obs.d_verified.union(Set(src)) else s.obs.d_verified },
    }
  }

  pure def apply(s: TState, e: Event): TState =
    match e {
      | EvInit => s
      | EvHalf(p) => half_step(s, p.half, p.wrap)
      | EvSync(p) => sync_step(s, p.src, p.dst, p.wrap)
      | EvAuthor(p) => { ...clear_last(s), ops: ingest(s, p.replica, Set(p.op)) }
      | EvBlock(p) => { ...clear_last(s), blocked: s.blocked.put(p.replica, s.blocked.get(p.replica).union(Set(p.peer))) }
      | EvUdp(p) => udp_step(s, p.src, p.msg, p.wrap)
      | EvTick => { ...clear_last(s), udp_slot: s.udp_slot + 1 }
    }

  pure def initial(m: Mode): TState = {
    mode: m,
    ops: REPLICAS.mapBy(r => Set()),
    blocked: REPLICAS.mapBy(r => Set()),
    reasm: { slots: Map(), next_seq: 1 },
    udp_table: Set(),
    udp_slot: 0,
    issued: Set(),
    last_half: NoHalf,
    last_sync: NoSync,
    last_udp: NoUdp,
    obs: { forged_tags: Set(), d_verified: Set() },
  }

  // ===========================================================================
  // 7. State machine (100% parametric `nondet`, no scripted arms)
  // ===========================================================================

  var st: TState
  var ev: Event

  action init = {
    nondet m = oneOf(MODES)
    all { st' = initial(m), ev' = EvInit }
  }

  action take(e: Event): bool = all { st' = apply(st, e), ev' = e }

  action step = {
    nondet w = oneOf(WRAPS)
    nondet h = oneOf(HALF_MSGS)
    nondet pair = oneOf(SYNC_PAIRS)
    nondet r = oneOf(REPLICAS)
    nondet o = oneOf(OPS)
    nondet usrc = oneOf(UDP_SRCS)
    nondet tok = oneOf(st.issued.map(i => TokIssued(i)).union(Set(TokForged)))
    nondet umsg = oneOf(Set(UDigest, UChallenge, UBeacon, UResp(tok)))
    any {
      take(EvHalf({ half: h, wrap: w })),
      take(EvSync({ src: pair._1, dst: pair._2, wrap: w })),
      take(EvAuthor({ replica: r, op: o })),
      take(EvBlock({ replica: r, peer: MAL })),
      take(EvUdp({ src: usrc, msg: umsg, wrap: w })),
      all { st.udp_slot < MAX_UDP_SLOT, take(EvTick) },
    }
  }

  // ===========================================================================
  // 8. Invariants (each rule restated independently of the transition code)
  // ===========================================================================

  pure def rule_accepts(mode: Mode, w: Wrap, discovery: bool): bool =
    w == MacGood or (w == Bare and (mode == Hybrid or discovery))

  pure def same_cell(ops: Set[str], x: str): Set[str] =
    ops.filter(y => OP_TABLE.get(y).bucket == OP_TABLE.get(x).bucket and OP_TABLE.get(y).sub == OP_TABLE.get(x).sub)

  // (a) No bare non-discovery frame under `StrictPqMac`, no bad MAC ever, reaches the reassembler,
  // the sync engine or the UDP cookie logic.
  val inv_a_perimeter: bool = and {
    match st.last_half { | NoHalf => true | HalfSeen(o) => o.gate_ok == rule_accepts(st.mode, o.wrap, false) },
    match st.last_sync { | NoSync => true | SyncSeen(o) => o.gate_ok == rule_accepts(st.mode, o.wrap, false) },
    match st.last_udp { | NoUdp => true | UdpSeen(o) => o.decoded == rule_accepts(st.mode, o.wrap, o.msg == UBeacon) },
    (st.mode == Strict) implies st.reasm.slots.keys().forall(t => st.reasm.slots.get(t).wraps.subseteq(Set(MacGood))),
  }

  // (b) Bounded slots, no stranger slot, blocked signers never complete, a forged `half_1` never
  // costs the validated `half_0`, poison is evicted (never pinned), orphan-first eviction.
  val inv_b_reassembler: bool = {
    val sl = st.reasm.slots
    and {
      sl.keys().size() <= MAX_SLOTS,
      sl.keys().filter(t => not(sl.get(t).h0)).size() <= ORPHAN_CAP,
      sl.keys().forall(t => sl.get(t).signer != STRANGER),
      match st.last_half {
        | NoHalf => true
        | HalfSeen(o) => {
            val t = half_tag(o.half)
            and {
              match o.res { | HrComplete(c) => not(o.blocked.contains(TAG_SIGNER.get(c))) | _ => true },
              (o.res == HrHashMismatch) implies (sl.keys().contains(t) and sl.get(t).h0 and sl.get(t).h1 == H1None),
              (o.res == HrDecodeError) implies not(sl.keys().contains(t)),
              o.evicted.forall(v => o.pre.get(v).h0 implies o.pre.keys().forall(u => o.pre.get(u).h0 or o.evicted.contains(u))),
              not(o.gate_ok) implies (sl == o.pre),
            }
          }
      }
    }
  }

  // (c) A `0x27` is emitted for exactly the mismatched buckets, and repairs carry exactly the
  // source's live ops in mismatched sub-bucket cells (never a blocked signer's op).
  val inv_c_sync: bool = match st.last_sync {
    | NoSync => true
    | SyncSeen(o) => {
        val sl = o.src_ops.filter(x => not(o.src_blocked.contains(OP_TABLE.get(x).signer)))
        val dl = o.dst_ops.filter(x => not(o.dst_blocked.contains(OP_TABLE.get(x).signer)))
        and {
          not(o.gate_ok) implies (o.subdigests.size() == 0 and o.repair.size() == 0),
          o.gate_ok implies BUCKETS.forall(b =>
            o.subdigests.contains(b) == (sl.filter(x => OP_TABLE.get(x).bucket == b) != dl.filter(x => OP_TABLE.get(x).bucket == b))),
          o.repair.forall(x => sl.contains(x) and o.subdigests.contains(OP_TABLE.get(x).bucket) and same_cell(sl, x) != same_cell(dl, x)),
          o.gate_ok implies sl.forall(x => (same_cell(sl, x) != same_cell(dl, x)) implies o.repair.contains(x)),
        }
      }
  }

  // Every emitted frame fits one LoRa frame.
  val inv_mtu: bool = match st.last_sync {
    | NoSync => true
    | SyncSeen(o) => o.frames.keys().forall(x => o.frames.get(x).foldl(true, (ok, n) => ok and n <= LORA_MTU))
  }

  // (d) No `UdpPeerTable` insertion (hence no eviction) before a valid cookie echo, and zero
  // amplification toward unverified endpoints (GAP-1 / GAP-2 excluded and pinned below).
  val inv_d_udp_cookie: bool = match st.last_udp {
    | NoUdp => true
    | UdpSeen(o) => {
        val echo_ok = match o.msg {
          | UResp(tok) => match tok {
              | TokIssued(i) => o.decoded and i.src == o.src and (i.slot == o.slot or i.slot == o.slot - 1)
              | TokForged => false
            }
          | UDigest => false
          | UChallenge => false
          | UBeacon => false
        }
        val out_bytes = o.replies.foldl(0, (acc, x) => acc + reply_len(x))
        and {
          o.inserted implies (echo_ok or (o.msg == UBeacon and o.decoded)),
          (not(o.known_before) and not(o.inserted) and o.msg != UChallenge) implies
            (o.replies.length() <= 1 and out_bytes < udp_req_len(o.msg, o.wrap)),
          (o.known_before or o.inserted) == st.udp_table.contains(o.src),
        }
      }
  }

  val inv: bool = inv_a_perimeter and inv_b_reassembler and inv_c_sync and inv_mtu and inv_d_udp_cookie

  // ===========================================================================
  // 9. Non-vacuity witnesses (`quint run --invariant="not(wit_X)"` must find a trace)
  // ===========================================================================

  val wit_a_strict_drops_forger: bool = st.mode == Strict and (match st.last_half {
    | HalfSeen(o) => not(o.gate_ok) and o.wrap == Bare
    | NoHalf => false
  })

  val wit_b_ooo_reassembly: bool = match st.last_half {
    | HalfSeen(o) => match o.res { | HrComplete(t) => o.pre.keys().contains(t) and not(o.pre.get(t).h0) | _ => false }
    | NoHalf => false
  }

  val wit_b_forged_then_clean: bool = match st.last_half {
    | HalfSeen(o) => match o.res { | HrComplete(t) => st.obs.forged_tags.contains(t) | _ => false }
    | NoHalf => false
  }

  val wit_b_poison_evicted: bool = match st.last_half {
    | HalfSeen(o) => o.res == HrDecodeError
    | NoHalf => false
  }

  val wit_b_blocked_signer_dropped: bool = match st.last_half {
    | HalfSeen(o) => o.gate_ok and o.res == HrHeaderInvalid and (match o.half {
        | RealH0(t) => o.blocked.contains(TAG_SIGNER.get(t))
        | RealH1(t) => o.blocked.contains(TAG_SIGNER.get(t))
        | _ => false
      })
    | NoHalf => false
  }

  val wit_b_bounded_eviction: bool = match st.last_half {
    | HalfSeen(o) => o.evicted.size() > 0
    | NoHalf => false
  }

  val wit_c_two_stage_drilldown: bool = match st.last_sync {
    | SyncSeen(o) => {
        val sl = o.src_ops.filter(x => not(o.src_blocked.contains(OP_TABLE.get(x).signer)))
        o.gate_ok and o.repair.size() > 0 and
          sl.exists(x => o.subdigests.contains(OP_TABLE.get(x).bucket) and not(o.repair.contains(x)))
      }
    | NoSync => false
  }

  val wit_c_blocked_signer_withheld: bool = match st.last_sync {
    | SyncSeen(o) => o.gate_ok and o.subdigests.size() > 0 and o.src_ops.contains("m0") and
        o.src_blocked.contains(MAL) and not(o.dst_ops.contains("m0")) and not(o.repair.contains("m0"))
    | NoSync => false
  }

  val wit_c_large_op_split: bool = match st.last_sync {
    | SyncSeen(o) => o.frames.keys().exists(x => o.frames.get(x).length() == 2)
    | NoSync => false
  }

  val wit_d_cookie_handshake_then_sync: bool = match st.last_udp {
    | UdpSeen(o) => o.msg == UDigest and o.known_before and o.decoded and st.obs.d_verified.contains(o.src)
    | NoUdp => false
  }

  val wit_d_bad_cookie_rejected: bool = match st.last_udp {
    | UdpSeen(o) => o.decoded and not(o.known_before) and o.replies.length() == 0 and (match o.msg {
        | UResp(_) => true
        | _ => false
      })
    | NoUdp => false
  }

  // GAP-1 (pinned): an unverified source's CHALLENGE is answered with more bytes than it sent.
  val wit_gap_challenge_reflection: bool = match st.last_udp {
    | UdpSeen(o) => o.msg == UChallenge and not(o.known_before) and
        o.replies.foldl(0, (acc, x) => acc + reply_len(x)) > udp_req_len(o.msg, o.wrap)
    | NoUdp => false
  }

  // GAP-2 (pinned): under `StrictPqMac` a bare replayed beacon inserts an unverified source.
  val wit_gap_beacon_replay_insert: bool = match st.last_udp {
    | UdpSeen(o) => st.mode == Strict and o.msg == UBeacon and o.wrap == Bare and o.inserted
    | NoUdp => false
  }
}
