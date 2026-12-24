//! Desk-level end-to-end HTTP tests for the `C21` `/match-claim` transaction split,
//! single-author vouch revocation & re-vouch (`D15`, `C19`, `P1`), and partial-crash re-lock
//! repair (`P4`).
//!
//! Covers:
//! 1. End-to-end `POST /match-claim` via real Desk PIN login + `bf_desk` cookie + Desk-bound CSRF
//!    against `D15`-vouched peer authors (`author_a` vouched by `voucher_v1`, `author_b` vouched
//!    only by `voucher_v2`), verifying two separate `C21`-compliant transactions are persisted and
//!    broadcast (`AtomStanding` distinct per target author, never `WireError::MixedStanding`),
//!    surviving `POST /desk/pq-burn` (and `POST /desk/block-peer`) revocation of `voucher_v2`
//!    without poisoning `author_a`'s Need assignment on existing or fresh late-joining replicas,
//!    and waking cleanly when a live coordinator re-vouches `author_b`.
//! 2. Partial-crash repair consequence of `C21`: simulating a WAL persistence failure between the
//!    two `/match-claim` transactions (leaving the Need `TaskState::Matched` and the Offer
//!    `TaskState::Unassigned` while holding back the failed Offer transaction per `P4`), then
//!    verifying both direct `POST /match-claim` re-lock and cold-reload `POST /assign` unlock +
//!    `POST /match-claim` re-lock repair the match and converge across replicas.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use lantern::hub_access::DeskPin;
use lantern::ops_hub::{
    FIRST_LOAD_BUDGET_BYTES, HubConfig, HubServerState, RosterVouchOutcome, handle_http_stream,
};
use lantern::ops_runtime::{OpsPersistence, OpsRuntime, OpsRuntimeError};
use lantern::radio_transport::RadioInbound;
use lantern_crypto::{MaskKeypair, derive_key, derive_pq_burn_commit};
use lantern_meshcore::meshcore::MAX_RAW_PAYLOAD_LEN;
use lantern_ops::{
    AtomStanding, BoardKey, ChannelAuthMode, OpsAtom, OpsAtomWire, OpsConfig, OpsState, PeerId,
    PostKind, PostLifecycleView, PostView, ProjectedView, QCode, RosterVouchV1, SignedOpsTxV1,
    TaskState, TrustBadge, Urgency, WireError, compact_op_log, compute_sync_digest,
    encode_tx_for_mtu_pq,
};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const CH: [u8; 16] = *b"pine-ridge-c21m1";
const DAY0: u32 = 20_790;
const DESK_PIN_STR: &str = "7342-9826";
const FERRY_SECRET: [u8; 32] = [0x5Au8; 32];

const DESK_LABEL: &str = "pine-ridge-desk-hub";
const PEER_LABEL: &str = "pine-ridge-peer-replica";
const LATE_LABEL: &str = "pine-ridge-late-replica";

struct MeshFixture {
    desk_id: PeerId,
    v1_kp: MaskKeypair,
    v1_id: PeerId,
    v1_preimage: [u8; 32],
    v2_kp: MaskKeypair,
    v2_id: PeerId,
    v2_preimage: [u8; 32],
    peer_id: PeerId,
    late_id: PeerId,
    author_a_kp: MaskKeypair,
    author_a: PeerId,
    author_b_kp: MaskKeypair,
    author_b: PeerId,
}

fn deterministic_kp(label: &str) -> (MaskKeypair, PeerId) {
    let kp = MaskKeypair::from_seed(derive_key(
        "pine-ridge-c21-desk-match-kp",
        &[label.as_bytes()],
    ));
    let id = PeerId::from(kp.public_key());
    (kp, id)
}

impl MeshFixture {
    fn new() -> Self {
        let (_, desk_id) = deterministic_kp(DESK_LABEL);
        let (v1_kp, v1_id) = deterministic_kp("pine-ridge-voucher-v1");
        let (v2_kp, v2_id) = deterministic_kp("pine-ridge-voucher-v2");
        let (_, peer_id) = deterministic_kp(PEER_LABEL);
        let (_, late_id) = deterministic_kp(LATE_LABEL);
        let (author_a_kp, author_a) = deterministic_kp("pine-ridge-author-a");
        let (author_b_kp, author_b) = deterministic_kp("pine-ridge-author-b");

        let prefixes: BTreeSet<[u8; 8]> = [
            desk_id.prefix8(),
            v1_id.prefix8(),
            v2_id.prefix8(),
            peer_id.prefix8(),
            late_id.prefix8(),
            author_a.prefix8(),
            author_b.prefix8(),
        ]
        .into_iter()
        .collect();
        assert_eq!(prefixes.len(), 7);

        Self {
            desk_id,
            v1_kp,
            v1_id,
            v1_preimage: derive_key("pine-ridge-c21-pq-burn", &[b"v1"]),
            v2_kp,
            v2_id,
            v2_preimage: derive_key("pine-ridge-c21-pq-burn", &[b"v2"]),
            peer_id,
            late_id,
            author_a_kp,
            author_a,
            author_b_kp,
            author_b,
        }
    }

    fn anchors(&self) -> BTreeSet<PeerId> {
        BTreeSet::from([
            self.desk_id,
            self.v1_id,
            self.v2_id,
            self.peer_id,
            self.late_id,
        ])
    }

    fn make_hub(
        &self,
        seed: u64,
        label: &str,
        desk_pin: Option<&str>,
        persistence: Option<Box<dyn OpsPersistence>>,
    ) -> Arc<Mutex<HubServerState>> {
        let mut rng = ChaCha20Rng::seed_from_u64(seed);
        // `MaskKeypair` is not `Clone`: rebuild each Hub's key from its deterministic label.
        let (local_kp, self_id) = deterministic_kp(label);
        let a = self.anchors();
        let mut cfg = OpsConfig::production(self_id, CH, a.clone(), a.clone(), a);
        cfg.channel_auth_mode = ChannelAuthMode::StrictPqMac;
        cfg.pq_burn_commits.insert(
            self.v1_id,
            derive_pq_burn_commit(self.v1_id.as_bytes(), &self.v1_preimage),
        );
        cfg.pq_burn_commits.insert(
            self.v2_id,
            derive_pq_burn_commit(self.v2_id.as_bytes(), &self.v2_preimage),
        );

        let rt = OpsRuntime::from_parts(
            hex::encode(CH),
            "pine-ridge".to_string(),
            local_kp,
            OpsState::new(cfg, DAY0),
        );
        let mut hub_cfg = HubConfig::new("127.0.0.1:0".to_string(), None, &mut rng);
        hub_cfg.rate_limit_burst = 128.0;
        if let Some(pin_s) = desk_pin {
            hub_cfg.desk_pin = Some(DeskPin::parse(pin_s).unwrap());
        }
        let mut st = HubServerState::new(rt, Default::default(), hub_cfg, DAY0, persistence);
        st.set_ferry_secret(FERRY_SECRET);
        Arc::new(Mutex::new(st))
    }

    fn sign_vouch(&self, voucher_kp: &MaskKeypair, peer: PeerId) -> RosterVouchV1 {
        RosterVouchV1::sign(voucher_kp, &CH, peer, false, false, None).unwrap()
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_open_post_v2(
        &self,
        author_kp: &MaskKeypair,
        seq: u64,
        slot: u8,
        post_kind: PostKind,
        q_code: QCode,
        body: &str,
        place: &str,
        contact: &str,
    ) -> SignedOpsTxV1 {
        let atom = OpsAtom::OpenPostV2 {
            slot,
            slot_inc: 1,
            slot_seq: seq as u32,
            post_kind,
            q_code,
            urgency: Urgency::Urgent,
            confirmed: false,
            geo: None,
            place: place.to_string(),
            body: body.to_string(),
            contact: contact.to_string(),
        };
        let wire = vec![OpsAtomWire::from(&atom)];
        SignedOpsTxV1::sign(author_kp, &CH, 1, seq, DAY0, wire).unwrap()
    }
}

/// Fault-injecting `OpsPersistence` adapter that tracks `save_pending_ops` calls and can fail
/// deterministically on the `N`-th write (1-indexed) to simulate a storage fault / crash mid-match.
struct CountdownFailPersistence {
    writes_seen: Arc<AtomicUsize>,
    fail_on_write: Arc<AtomicUsize>,
}

impl CountdownFailPersistence {
    fn new(writes_seen: Arc<AtomicUsize>, fail_on_write: Arc<AtomicUsize>) -> Self {
        Self {
            writes_seen,
            fail_on_write,
        }
    }
}

impl OpsPersistence for CountdownFailPersistence {
    fn save_pending_ops(
        &mut self,
        _flock_id_hex: &str,
        _pending: &OpsState,
    ) -> Result<(), OpsRuntimeError> {
        let n = self.writes_seen.fetch_add(1, Ordering::SeqCst) + 1;
        let target = self.fail_on_write.load(Ordering::SeqCst);
        if target != 0 && n == target {
            return Err(OpsRuntimeError::Persistence(
                "simulated Pine Ridge SD-card brownout between C21 match transactions".into(),
            ));
        }
        Ok(())
    }

    fn sync_runtime(&mut self, _runtime: &OpsRuntime) -> Result<(), OpsRuntimeError> {
        Ok(())
    }
}

async fn raw_http_exchange(
    hub: &Arc<Mutex<HubServerState>>,
    ip: IpAddr,
    wire_req: &[u8],
) -> (u16, String, Vec<u8>) {
    let (mut client, server) = tokio::io::duplex(256 * 1024);
    let st = Arc::clone(hub);
    let srv = tokio::spawn(async move {
        handle_http_stream(server, ip, st).await;
    });
    client.write_all(wire_req).await.unwrap();
    client.shutdown().await.unwrap();
    let mut resp = Vec::new();
    client.read_to_end(&mut resp).await.unwrap();
    srv.await.unwrap();

    let split = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP response header terminator");
    let hdr = String::from_utf8_lossy(&resp[..split]).into_owned();
    let body = resp[split + 4..].to_vec();
    let code: u16 = hdr
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (code, hdr, body)
}

async fn http_get(
    hub: &Arc<Mutex<HubServerState>>,
    ip: IpAddr,
    path: &str,
    cookie: Option<&str>,
) -> (u16, String, String) {
    let cookie_hdr = cookie
        .map(|c| format!("Cookie: {c}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: 192.168.4.1:8080\r\n\
         {cookie_hdr}\
         \r\n"
    );
    let (code, hdr, body) = raw_http_exchange(hub, ip, req.as_bytes()).await;
    (code, hdr, String::from_utf8(body).unwrap())
}

fn url_encode_simple(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.') {
            out.push(b as char);
        } else if b == b' ' {
            out.push('+');
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

async fn http_post_form(
    hub: &Arc<Mutex<HubServerState>>,
    ip: IpAddr,
    path: &str,
    cookie: Option<&str>,
    fields: &[(&str, &str)],
) -> (u16, String, String) {
    let form_body = fields
        .iter()
        .map(|(k, v)| format!("{}={}", url_encode_simple(k), url_encode_simple(v)))
        .collect::<Vec<_>>()
        .join("&");
    let cookie_hdr = cookie
        .map(|c| format!("Cookie: {c}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: 192.168.4.1:8080\r\n\
         Origin: http://192.168.4.1:8080\r\n\
         Content-Type: application/x-www-form-urlencoded\r\n\
         {cookie_hdr}\
         Content-Length: {}\r\n\
         \r\n\
         {form_body}",
        form_body.len()
    );
    let (code, hdr, body) = raw_http_exchange(hub, ip, req.as_bytes()).await;
    (code, hdr, String::from_utf8(body).unwrap())
}

fn extract_header_value(headers: &str, header_name: &str) -> Option<String> {
    for line in headers.lines() {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case(header_name)
        {
            return Some(v.trim().to_string());
        }
    }
    None
}

fn extract_cookie_kv(headers: &str, cookie_prefix: &str) -> Option<String> {
    for line in headers.lines() {
        let low = line.to_ascii_lowercase();
        if low.starts_with("set-cookie:") {
            let val = line.split_once(':')?.1.trim();
            let first = val.split(';').next()?.trim();
            if first.starts_with(cookie_prefix) {
                return Some(first.to_string());
            }
        }
    }
    None
}

/// Extract `<input type=hidden name=csrf value="...">` from a rendered HTML page.
fn extract_csrf_from_html(html: &str) -> String {
    let needle = "<input type=hidden name=csrf value=\"";
    let start = html
        .find(needle)
        .expect("rendered Hub HTML must carry hidden csrf input")
        + needle.len();
    let end = html[start..].find('"').expect("closing quote on csrf") + start;
    html[start..end].to_string()
}

/// Extract the first `<option value="...">` inside `<select name={select_name}>...</select>`.
fn extract_first_select_option(html: &str, select_name: &str) -> Option<String> {
    let select_open = format!("<select name={select_name}>");
    let s_idx = html.find(&select_open)? + select_open.len();
    let s_end = html[s_idx..].find("</select>")? + s_idx;
    let slice = &html[s_idx..s_end];
    let opt_needle = "<option value=\"";
    let v_start = slice.find(opt_needle)? + opt_needle.len();
    let v_end = slice[v_start..].find('"')? + v_start;
    Some(slice[v_start..v_end].to_string())
}

/// Extract `<input type=hidden name=k value="...">` from the Unlock form on `/matches`.
fn extract_unlock_target_key(html: &str) -> Option<String> {
    let action_idx = html.find("<form class=ra method=post action=/assign>")?;
    let form_end = html[action_idx..].find("</form>")? + action_idx;
    let form_html = &html[action_idx..form_end];
    let needle = "<input type=hidden name=k value=\"";
    let start = form_html.find(needle)? + needle.len();
    let end = form_html[start..].find('"')? + start;
    Some(form_html[start..end].to_string())
}

/// Drive full Desk PIN login over HTTP (`GET /desk` -> `POST /desk/login` -> `GET /desk`),
/// returning `(bf_desk_cookie_kv, desk_session_csrf)`.
async fn desk_sign_in(
    hub: &Arc<Mutex<HubServerState>>,
    ip: IpAddr,
    pin: &str,
    coord_name: &str,
) -> (String, String) {
    let (code_get, _, login_html) = http_get(hub, ip, "/desk", None).await;
    assert_eq!(code_get, 200);
    assert!(!login_html.to_ascii_lowercase().contains("<script"));
    let login_csrf = extract_csrf_from_html(&login_html);

    let (code_post, hdr_post, _) = http_post_form(
        hub,
        ip,
        "/desk/login",
        None,
        &[("csrf", &login_csrf), ("name", coord_name), ("pin", pin)],
    )
    .await;
    assert_eq!(code_post, 303);
    assert_eq!(
        extract_header_value(&hdr_post, "Location").as_deref(),
        Some("/")
    );
    let desk_cookie =
        extract_cookie_kv(&hdr_post, "bf_desk=").expect("Desk login must mint bf_desk cookie");

    let (code_desk, _, desk_html) = http_get(hub, ip, "/desk", Some(&desk_cookie)).await;
    assert_eq!(code_desk, 200);
    assert!(desk_html.contains("Desk tools"));
    assert!(!desk_html.to_ascii_lowercase().contains("<script"));
    let desk_csrf = extract_csrf_from_html(&desk_html);
    assert_ne!(
        desk_csrf, login_csrf,
        "Desk-bound CSRF must differ from cookieless login CSRF"
    );
    (desk_cookie, desk_csrf)
}

fn raw_frame(payload: Vec<u8>) -> RadioInbound {
    RadioInbound::RawSyncFrame { payload }
}

fn deliver_vouch_over_wire(
    sender: &Arc<Mutex<HubServerState>>,
    receiver: &Arc<Mutex<HubServerState>>,
    vouch: &RosterVouchV1,
    now: Instant,
) {
    let wrapped = sender.lock().unwrap().wrap_wire_frame(vouch.encode());
    receiver
        .lock()
        .unwrap()
        .ingest_radio_inbound(0, raw_frame(wrapped), false, now)
        .unwrap();
}

fn deliver_tx_over_wire(
    sender: &Arc<Mutex<HubServerState>>,
    receiver: &Arc<Mutex<HubServerState>>,
    tx: &SignedOpsTxV1,
    now: Instant,
) {
    let mac_key = sender.lock().unwrap().pq_channel_mac_key().unwrap();
    let frames = encode_tx_for_mtu_pq(tx, MAX_RAW_PAYLOAD_LEN, Some(&mac_key)).unwrap();
    let mut guard = receiver.lock().unwrap();
    for payload in frames {
        guard
            .ingest_radio_inbound(0, raw_frame(payload), false, now)
            .unwrap();
    }
}

/// Run bidirectional `0x20 SyncDigestV1` anti-entropy over `ingest_radio_inbound` (`use_trickle = false`)
/// between `hub_a` and `hub_b`.
fn anti_entropy_sync_pair(
    hub_a: &Arc<Mutex<HubServerState>>,
    hub_b: &Arc<Mutex<HubServerState>>,
    base_salt: u32,
    now: Instant,
) {
    for round in 0..2u32 {
        let salt_ab = base_salt.wrapping_add(round * 2);
        let digest_a = hub_a.lock().unwrap().encode_sync_digest(salt_ab);
        let replies_from_b = hub_b
            .lock()
            .unwrap()
            .ingest_radio_inbound(0, raw_frame(digest_a), false, now)
            .unwrap();
        for frame in replies_from_b {
            let follow = hub_a
                .lock()
                .unwrap()
                .ingest_radio_inbound(0, raw_frame(frame), false, now)
                .unwrap();
            for f2 in follow {
                hub_b
                    .lock()
                    .unwrap()
                    .ingest_radio_inbound(0, raw_frame(f2), false, now)
                    .unwrap();
            }
        }

        let salt_ba = salt_ab.wrapping_add(1);
        let digest_b = hub_b.lock().unwrap().encode_sync_digest(salt_ba);
        let replies_from_a = hub_a
            .lock()
            .unwrap()
            .ingest_radio_inbound(0, raw_frame(digest_b), false, now)
            .unwrap();
        for frame in replies_from_a {
            let follow = hub_b
                .lock()
                .unwrap()
                .ingest_radio_inbound(0, raw_frame(frame), false, now)
                .unwrap();
            for f2 in follow {
                hub_a
                    .lock()
                    .unwrap()
                    .ingest_radio_inbound(0, raw_frame(f2), false, now)
                    .unwrap();
            }
        }
    }
}

fn find_post(view: &ProjectedView, author: PeerId, slot: u8) -> Option<PostView> {
    view.board_view.get(&BoardKey { author, slot }).cloned()
}

fn board_sorted(hub: &Arc<Mutex<HubServerState>>) -> Vec<PostView> {
    hub.lock().unwrap().project_deduped_view().board_sorted
}

fn verified_board_posts(hub: &Arc<Mutex<HubServerState>>) -> Vec<PostView> {
    hub.lock()
        .unwrap()
        .project_deduped_view()
        .board_sorted
        .into_iter()
        .filter(|p| p.trust == TrustBadge::Verified)
        .collect()
}

#[tokio::test]
async fn desk_match_claim_splits_c21_transactions_and_survives_vouch_revocation_and_revouch() {
    let fx = MeshFixture::new();
    let now = Instant::now();
    let desk_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 4, 20));

    let desk_hub = fx.make_hub(9101, DESK_LABEL, Some(DESK_PIN_STR), None);
    let peer_replica = fx.make_hub(9102, PEER_LABEL, None, None);

    // Vouch `author_a` ONLY via `v1` and `author_b` ONLY via `v2`.
    let vouch_a = fx.sign_vouch(&fx.v1_kp, fx.author_a);
    let vouch_b = fx.sign_vouch(&fx.v2_kp, fx.author_b);
    for hub in [&desk_hub, &peer_replica] {
        let mut g = hub.lock().unwrap();
        assert!(matches!(
            g.ingest_roster_vouch(vouch_a.clone(), now).unwrap(),
            RosterVouchOutcome::NewlyApplied(_)
        ));
        assert!(matches!(
            g.ingest_roster_vouch(vouch_b.clone(), now).unwrap(),
            RosterVouchOutcome::NewlyApplied(_)
        ));
        // Dynamically vouched authors MUST live in `effective_roster().members`, never `config.members`.
        assert!(!g.runtime.state.config.members.contains(&fx.author_a));
        assert!(!g.runtime.state.config.members.contains(&fx.author_b));
        let eff = g.runtime.state.effective_roster();
        assert!(eff.is_live_principal(&fx.author_a));
        assert!(eff.is_live_principal(&fx.author_b));
    }

    // `author_a` opens a Water Need; `author_b` opens a Water Offer.
    let need_tx = fx.sign_open_post_v2(
        &fx.author_a_kp,
        1,
        0,
        PostKind::Need,
        QCode::H2o,
        "20L drinking water for Pine Ridge families",
        "Pine Ridge School",
        "Ch 3 Maya",
    );
    let offer_tx = fx.sign_open_post_v2(
        &fx.author_b_kp,
        1,
        0,
        PostKind::Offer,
        QCode::H2o,
        "Clean water tank ready at Pine Ridge creek",
        "Pine Ridge Creek",
        "Ch 3 Tomas",
    );
    for hub in [&desk_hub, &peer_replica] {
        deliver_tx_over_wire(&desk_hub, hub, &need_tx, now);
        deliver_tx_over_wire(&desk_hub, hub, &offer_tx, now);
    }

    // Zero-JS + `<16 KB` first-load budget sanity check on `GET /`.
    let (idx_code, _, idx_html) = http_get(&desk_hub, desk_ip, "/", None).await;
    assert_eq!(idx_code, 200);
    assert!(!idx_html.to_ascii_lowercase().contains("<script"));
    assert!(idx_html.len() < FIRST_LOAD_BUDGET_BYTES);

    // Sign into Desk and load `GET /matches` to extract real rendered target keys + Desk CSRF.
    let (desk_cookie, desk_csrf) = desk_sign_in(&desk_hub, desk_ip, DESK_PIN_STR, "Alex").await;
    let (m_code, _, matches_html) =
        http_get(&desk_hub, desk_ip, "/matches", Some(&desk_cookie)).await;
    assert_eq!(m_code, 200);
    assert!(!matches_html.to_ascii_lowercase().contains("<script"));
    assert_eq!(extract_csrf_from_html(&matches_html), desk_csrf);
    let need_key =
        extract_first_select_option(&matches_html, "need").expect("Need option on /matches");
    let offer_key =
        extract_first_select_option(&matches_html, "offer").expect("Offer option on /matches");

    // Security gates: unauthenticated or forged-CSRF `POST /match-claim` must fail with `403`.
    let (unauth_code, _, _) = http_post_form(
        &desk_hub,
        desk_ip,
        "/match-claim",
        None,
        &[
            ("csrf", &desk_csrf),
            ("need", &need_key),
            ("offer", &offer_key),
        ],
    )
    .await;
    assert_eq!(unauth_code, 403);
    let (bad_csrf_code, _, _) = http_post_form(
        &desk_hub,
        desk_ip,
        "/match-claim",
        Some(&desk_cookie),
        &[
            ("csrf", "00000000000000000000000000000000"),
            ("need", &need_key),
            ("offer", &offer_key),
        ],
    )
    .await;
    assert_eq!(bad_csrf_code, 403);

    // Clear any prior eager queues so we inspect the exact output of `POST /match-claim`.
    {
        let mut g = desk_hub.lock().unwrap();
        let _ = g.drain_eager_udp_txs();
        let _ = g.drain_eager_rf_frames(MAX_RAW_PAYLOAD_LEN);
    }

    // Drive real Desk HTTP `POST /match-claim` locking `author_a`'s Need with `author_b`'s Offer.
    let (claim_code, claim_hdr, _) = http_post_form(
        &desk_hub,
        desk_ip,
        "/match-claim",
        Some(&desk_cookie),
        &[
            ("csrf", &desk_csrf),
            ("need", &need_key),
            ("offer", &offer_key),
            ("unit", "Runner Sam"),
            ("direction", "Meet at Pine Ridge north door"),
        ],
    )
    .await;
    assert_eq!(claim_code, 303);
    assert_eq!(
        extract_header_value(&claim_hdr, "Location").as_deref(),
        Some("/matches?notice=matched")
    );

    // Verify `C21`: two distinct single-standing transactions were persisted and queued, whereas
    // bundling both `AssignPost` atoms into one transaction is rejected with `WireError::MixedStanding`.
    let (emitted_udp_txs, emitted_rf_frames) = {
        let mut g = desk_hub.lock().unwrap();
        let bundled = g.runtime.state.build_local_tx(
            &g.runtime.local_kp,
            g.observed_epoch,
            &[
                OpsAtom::AssignPost {
                    target_author: fx.author_a,
                    slot: 0,
                    slot_inc: 1,
                    slot_seq: 1,
                    lamport: 2,
                    state: TaskState::Matched,
                    confirmed: true,
                    unit: "Runner Sam".into(),
                },
                OpsAtom::AssignPost {
                    target_author: fx.author_b,
                    slot: 0,
                    slot_inc: 1,
                    slot_seq: 1,
                    lamport: 2,
                    state: TaskState::Matched,
                    confirmed: true,
                    unit: "Runner Sam".into(),
                },
            ],
        );
        assert_eq!(bundled, Err(WireError::MixedStanding));
        (
            g.drain_eager_udp_txs(),
            g.drain_eager_rf_frames(MAX_RAW_PAYLOAD_LEN),
        )
    };
    assert_eq!(emitted_udp_txs.len(), 2);
    assert!(!emitted_rf_frames.is_empty());

    let assign_a_tx = emitted_udp_txs[0].clone();
    let assign_b_tx = emitted_udp_txs[1].clone();
    assert_eq!(assign_a_tx.signer, fx.desk_id);
    assert_eq!(assign_b_tx.signer, fx.desk_id);
    assert_eq!(assign_a_tx.inc, assign_b_tx.inc);
    assert_eq!(assign_b_tx.seq, assign_a_tx.seq + 1);
    assert_eq!(assign_a_tx.atoms.len(), 1);
    assert_eq!(assign_b_tx.atoms.len(), 1);
    assert_eq!(
        assign_a_tx.standing(),
        Some(AtomStanding {
            needs_coordinator: true,
            needs_hub: false,
            marks_entry_of: Some(fx.author_a.prefix8()),
        })
    );
    assert_eq!(
        assign_b_tx.standing(),
        Some(AtomStanding {
            needs_coordinator: true,
            needs_hub: false,
            marks_entry_of: Some(fx.author_b.prefix8()),
        })
    );

    // Relay the emitted RF wire frames to `peer_replica` and verify both Hubs show both posts matched.
    {
        let mut peer_guard = peer_replica.lock().unwrap();
        for payload in emitted_rf_frames {
            peer_guard
                .ingest_radio_inbound(0, raw_frame(payload), false, now)
                .unwrap();
        }
    }
    for hub in [&desk_hub, &peer_replica] {
        let view = hub.lock().unwrap().project_deduped_view();
        let need_view = find_post(&view, fx.author_a, 0).expect("Need post present");
        let offer_view = find_post(&view, fx.author_b, 0).expect("Offer post present");
        for pv in [&need_view, &offer_view] {
            assert_eq!(pv.trust, TrustBadge::Verified);
            assert_eq!(pv.lifecycle, PostLifecycleView::Open);
            assert_eq!(pv.task_state, TaskState::Matched);
            assert!(pv.confirmed);
            assert_eq!(pv.assigned_unit, "Runner Sam");
        }
    }
    let (_, _, locked_html) = http_get(
        &desk_hub,
        desk_ip,
        "/matches?notice=matched",
        Some(&desk_cookie),
    )
    .await;
    assert!(locked_html.contains("Matched and on the way"));
    assert!(locked_html.contains("20L drinking water for Pine Ridge families"));
    assert!(locked_html.contains("Clean water tank ready at Pine Ridge creek"));
    assert!(locked_html.contains("Meet at Pine Ridge north door"));

    // Now strip `author_b`'s ONLY vouch by burning `v2` via real Desk HTTP `POST /desk/pq-burn`.
    {
        let mut g = desk_hub.lock().unwrap();
        let _ = g.drain_rf_control_frames();
    }
    let burn_token = format!("{}:{}", fx.v2_id.to_hex(), hex::encode(fx.v2_preimage));
    let (burn_code, burn_hdr, _) = http_post_form(
        &desk_hub,
        desk_ip,
        "/desk/pq-burn",
        Some(&desk_cookie),
        &[("csrf", &desk_csrf), ("token", &burn_token)],
    )
    .await;
    assert_eq!(burn_code, 303);
    assert_eq!(
        extract_header_value(&burn_hdr, "Location").as_deref(),
        Some("/desk?ok=pq_burn")
    );

    let burn_frames = desk_hub.lock().unwrap().drain_rf_control_frames();
    assert_eq!(burn_frames.len(), 1);
    let burn_wire = burn_frames[0].clone();

    // Relay the `0x25` burn frame to `peer_replica`.
    peer_replica
        .lock()
        .unwrap()
        .ingest_radio_inbound(0, raw_frame(burn_wire.clone()), false, now)
        .unwrap();

    // Bring up a fresh third replica (`late_replica`) that learns `v1 -> author_a`, `v2 -> author_b`,
    // and the `0x25` burn of `v2` BEFORE syncing ops from `desk_hub`.
    let late_replica = fx.make_hub(9103, LATE_LABEL, None, None);
    deliver_vouch_over_wire(&desk_hub, &late_replica, &vouch_a, now);
    deliver_vouch_over_wire(&desk_hub, &late_replica, &vouch_b, now);
    late_replica
        .lock()
        .unwrap()
        .ingest_radio_inbound(0, raw_frame(burn_wire), false, now)
        .unwrap();
    anti_entropy_sync_pair(&desk_hub, &late_replica, 0x4100, now);

    // Even if `offer_tx` and `assign_b_tx` are replayed directly over the wire to `late_replica`
    // while `author_b` lacks lineage, `late_replica` refuses both cleanly.
    deliver_tx_over_wire(&desk_hub, &late_replica, &offer_tx, now);
    deliver_tx_over_wire(&desk_hub, &late_replica, &assign_b_tx, now);

    // Verify `C19` + `C21` + `P1` across ALL THREE replicas:
    // 1) `author_a`'s Need assignment is NOT poisoned or stuck waiting on any replica!
    for (name, hub) in [
        ("desk_hub", &desk_hub),
        ("peer_replica", &peer_replica),
        ("late_replica", &late_replica),
    ] {
        let g = hub.lock().unwrap();
        let eff = g.runtime.state.effective_roster();
        assert!(eff.is_live_principal(&fx.author_a), "{name}");
        assert!(!eff.is_live_principal(&fx.author_b), "{name}");
        assert!(eff.revoked.contains(&fx.author_b));

        let view = g.project_deduped_view();
        let need_view = find_post(&view, fx.author_a, 0)
            .unwrap_or_else(|| panic!("{name}: author_a Need must be present"));
        assert_eq!(need_view.trust, TrustBadge::Verified, "{name}");
        assert_eq!(need_view.task_state, TaskState::Matched, "{name}");
        assert!(need_view.confirmed, "{name}");
        assert_eq!(need_view.assigned_unit, "Runner Sam", "{name}");
    }

    // 2) Live-principal board views and salted `SyncDigestV1` agree identically across all 3 replicas (`P1`)!
    let live_desk = verified_board_posts(&desk_hub);
    let live_peer = verified_board_posts(&peer_replica);
    let live_late = verified_board_posts(&late_replica);
    assert_eq!(live_desk.len(), 1);
    assert_eq!(live_desk, live_peer);
    assert_eq!(live_desk, live_late);

    let d_desk = compute_sync_digest(&desk_hub.lock().unwrap().runtime.state, 0x7788);
    let d_peer = compute_sync_digest(&peer_replica.lock().unwrap().runtime.state, 0x7788);
    let d_late = compute_sync_digest(&late_replica.lock().unwrap().runtime.state, 0x7788);
    assert_eq!(d_desk.bucket_digests, d_peer.bucket_digests);
    assert_eq!(d_desk.bucket_digests, d_late.bucket_digests);

    // 3) `author_b`'s Offer and its assignment hide/wait while `author_b` lacks lineage:
    //    - Hidden from `GET /` and `GET /matches` on `desk_hub`;
    //    - Quarantined residue on `desk_hub` / `peer_replica`, absent (`None`) on `late_replica`;
    //    - Dormant ops (`offer_tx` + `assign_b_tx`) survive `compact_op_log` in `desk_hub`'s log (`C19`).
    let (_, _, board_after_burn) = http_get(&desk_hub, desk_ip, "/", Some(&desk_cookie)).await;
    assert!(board_after_burn.contains("20L drinking water for Pine Ridge families"));
    assert!(!board_after_burn.contains("Clean water tank ready at Pine Ridge creek"));

    let (_, _, matches_after_burn) =
        http_get(&desk_hub, desk_ip, "/matches", Some(&desk_cookie)).await;
    assert!(matches_after_burn.contains("20L drinking water for Pine Ridge families"));
    assert!(!matches_after_burn.contains("Clean water tank ready at Pine Ridge creek"));

    {
        let mut g = desk_hub.lock().unwrap();
        let offer_hash = offer_tx.op_hash().unwrap();
        let assign_b_hash = assign_b_tx.op_hash().unwrap();
        let eff = g.runtime.state.effective_roster();
        let eff_cfg = eff.apply_to(&g.runtime.state.config);
        let blocked = g.runtime.state.blocked_latch.clone();
        compact_op_log(
            &mut g.runtime.state.committed,
            &blocked,
            &eff.revoked,
            &eff_cfg,
        );
        let op_log = &g.runtime.state.committed.op_log;
        assert!(op_log.contains_key(&offer_hash));
        assert!(op_log.contains_key(&assign_b_hash));
        let q_offer = find_post(&g.project_deduped_view(), fx.author_b, 0).unwrap();
        assert_eq!(q_offer.trust, TrustBadge::Quarantined);
    }
    let late_view = late_replica.lock().unwrap().project_deduped_view();
    assert!(find_post(&late_view, fx.author_b, 0).is_none());

    // 4) Live coordinator `v1` re-vouches `author_b`: `author_b`'s Offer and its `Matched`
    //    assignment cleanly wake, reappear on `/matches`, and repair to `late_replica` (`C19`, `P1`)!
    let revouch_b = fx.sign_vouch(&fx.v1_kp, fx.author_b);
    for hub in [&desk_hub, &peer_replica, &late_replica] {
        deliver_vouch_over_wire(&desk_hub, hub, &revouch_b, now);
    }
    anti_entropy_sync_pair(&desk_hub, &late_replica, 0x5200, now);

    for (name, hub) in [
        ("desk_hub", &desk_hub),
        ("peer_replica", &peer_replica),
        ("late_replica", &late_replica),
    ] {
        let view = hub.lock().unwrap().project_deduped_view();
        let need_view = find_post(&view, fx.author_a, 0).unwrap();
        let offer_view = find_post(&view, fx.author_b, 0)
            .unwrap_or_else(|| panic!("{name}: author_b Offer must reappear after re-vouch"));
        for pv in [&need_view, &offer_view] {
            assert_eq!(pv.trust, TrustBadge::Verified, "{name}");
            assert_eq!(pv.task_state, TaskState::Matched, "{name}");
            assert!(pv.confirmed, "{name}");
            assert_eq!(pv.assigned_unit, "Runner Sam", "{name}");
        }
    }
    assert_eq!(board_sorted(&desk_hub), board_sorted(&peer_replica));
    assert_eq!(board_sorted(&desk_hub), board_sorted(&late_replica));

    let (_, _, matches_after_revouch) =
        http_get(&desk_hub, desk_ip, "/matches", Some(&desk_cookie)).await;
    let two_locked_hdr = "<h2>Matched and on the way <span class=hint>2</span></h2>";
    assert!(matches_after_revouch.contains(two_locked_hdr));
    assert!(matches_after_revouch.contains("20L drinking water for Pine Ridge families"));
    assert!(matches_after_revouch.contains("Clean water tank ready at Pine Ridge creek"));
}

#[tokio::test]
async fn desk_match_claim_survives_desk_block_peer_on_one_authors_voucher() {
    let fx = MeshFixture::new();
    let now = Instant::now();
    let desk_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 4, 21));

    let desk_hub = fx.make_hub(9201, DESK_LABEL, Some(DESK_PIN_STR), None);
    let peer_replica = fx.make_hub(9202, PEER_LABEL, None, None);

    let vouch_a = fx.sign_vouch(&fx.v1_kp, fx.author_a);
    let vouch_b = fx.sign_vouch(&fx.v2_kp, fx.author_b);
    let need_tx = fx.sign_open_post_v2(
        &fx.author_a_kp,
        1,
        0,
        PostKind::Need,
        QCode::Shl,
        "Dry blankets needed at Pine Ridge hall",
        "Pine Ridge Hall",
        "Nora",
    );
    let offer_tx = fx.sign_open_post_v2(
        &fx.author_b_kp,
        1,
        0,
        PostKind::Offer,
        QCode::Shl,
        "12 wool blankets at Pine Ridge cabin",
        "Pine Ridge Cabin",
        "Eli",
    );
    for hub in [&desk_hub, &peer_replica] {
        deliver_vouch_over_wire(&desk_hub, hub, &vouch_a, now);
        deliver_vouch_over_wire(&desk_hub, hub, &vouch_b, now);
        deliver_tx_over_wire(&desk_hub, hub, &need_tx, now);
        deliver_tx_over_wire(&desk_hub, hub, &offer_tx, now);
    }

    let (desk_cookie, desk_csrf) = desk_sign_in(&desk_hub, desk_ip, DESK_PIN_STR, "Alex").await;
    let (_, _, matches_html) = http_get(&desk_hub, desk_ip, "/matches", Some(&desk_cookie)).await;
    let need_key = extract_first_select_option(&matches_html, "need").unwrap();
    let offer_key = extract_first_select_option(&matches_html, "offer").unwrap();

    let (claim_code, _, _) = http_post_form(
        &desk_hub,
        desk_ip,
        "/match-claim",
        Some(&desk_cookie),
        &[
            ("csrf", &desk_csrf),
            ("need", &need_key),
            ("offer", &offer_key),
            ("unit", "Shelter Van 2"),
        ],
    )
    .await;
    assert_eq!(claim_code, 303);
    anti_entropy_sync_pair(&desk_hub, &peer_replica, 0x6100, now);

    // Revoke voucher `v2` via Desk HTTP `POST /desk/block-peer` on `desk_hub` (and `block_peer` on peers).
    let v2_hex = fx.v2_id.to_hex();
    let (blk_code, blk_hdr, _) = http_post_form(
        &desk_hub,
        desk_ip,
        "/desk/block-peer",
        Some(&desk_cookie),
        &[("csrf", &desk_csrf), ("peer", &v2_hex)],
    )
    .await;
    assert_eq!(blk_code, 303);
    assert_eq!(
        extract_header_value(&blk_hdr, "Location").as_deref(),
        Some("/desk?ok=blocked")
    );
    peer_replica.lock().unwrap().block_peer(fx.v2_id).unwrap();

    let late_replica = fx.make_hub(9203, LATE_LABEL, None, None);
    deliver_vouch_over_wire(&desk_hub, &late_replica, &vouch_a, now);
    deliver_vouch_over_wire(&desk_hub, &late_replica, &vouch_b, now);
    late_replica.lock().unwrap().block_peer(fx.v2_id).unwrap();
    anti_entropy_sync_pair(&desk_hub, &late_replica, 0x6200, now);

    assert_eq!(verified_board_posts(&desk_hub).len(), 1);
    assert_eq!(
        verified_board_posts(&desk_hub),
        verified_board_posts(&peer_replica)
    );
    assert_eq!(
        verified_board_posts(&desk_hub),
        verified_board_posts(&late_replica)
    );
    let late_view = late_replica.lock().unwrap().project_deduped_view();
    let late_need = find_post(&late_view, fx.author_a, 0).unwrap();
    assert_eq!(late_need.task_state, TaskState::Matched);
    assert_eq!(late_need.assigned_unit, "Shelter Van 2");
}

#[tokio::test]
async fn desk_match_claim_relock_repairs_partial_crash_between_split_c21_transactions() {
    let fx = MeshFixture::new();
    let now = Instant::now();
    let desk_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 4, 22));

    let writes_seen = Arc::new(AtomicUsize::new(0));
    let fail_on_write = Arc::new(AtomicUsize::new(0));
    let persistence = Box::new(CountdownFailPersistence::new(
        Arc::clone(&writes_seen),
        Arc::clone(&fail_on_write),
    ));

    let desk_hub = fx.make_hub(9301, DESK_LABEL, Some(DESK_PIN_STR), Some(persistence));
    let peer_replica = fx.make_hub(9302, PEER_LABEL, None, None);

    let vouch_a = fx.sign_vouch(&fx.v1_kp, fx.author_a);
    let vouch_b = fx.sign_vouch(&fx.v2_kp, fx.author_b);
    let med_need = fx.sign_open_post_v2(
        &fx.author_a_kp,
        1,
        0,
        PostKind::Need,
        QCode::Med,
        "First-aid kit needed at Pine Ridge north trail",
        "Pine Ridge Trail",
        "Samira",
    );
    let med_offer = fx.sign_open_post_v2(
        &fx.author_b_kp,
        1,
        0,
        PostKind::Offer,
        QCode::Med,
        "Trauma first-aid pack at Pine Ridge clinic",
        "Pine Ridge Clinic",
        "Dr. Chen",
    );
    let pwr_need = fx.sign_open_post_v2(
        &fx.author_a_kp,
        2,
        1,
        PostKind::Need,
        QCode::Pwr,
        "12V battery charger for Pine Ridge radio bench",
        "Pine Ridge Radio",
        "Samira",
    );
    let pwr_offer = fx.sign_open_post_v2(
        &fx.author_b_kp,
        2,
        1,
        PostKind::Offer,
        QCode::Pwr,
        "Solar 12V charger ready at Pine Ridge barn",
        "Pine Ridge Barn",
        "Dr. Chen",
    );
    for hub in [&desk_hub, &peer_replica] {
        deliver_vouch_over_wire(&desk_hub, hub, &vouch_a, now);
        deliver_vouch_over_wire(&desk_hub, hub, &vouch_b, now);
        for tx in [&med_need, &med_offer, &pwr_need, &pwr_offer] {
            deliver_tx_over_wire(&desk_hub, hub, tx, now);
        }
    }

    let (desk_cookie, desk_csrf) = desk_sign_in(&desk_hub, desk_ip, DESK_PIN_STR, "Alex").await;
    let (_, _, matches_html) = http_get(&desk_hub, desk_ip, "/matches", Some(&desk_cookie)).await;
    // QCode::Med (0x01) sorts ahead of QCode::Pwr (0x03), so the first match group is Medical.
    let med_need_key = extract_first_select_option(&matches_html, "need").unwrap();
    let med_offer_key = extract_first_select_option(&matches_html, "offer").unwrap();

    // --- Subcase A: Crash between `tx1` (Need) and `tx2` (Offer), repaired by direct re-lock ---
    {
        let mut g = desk_hub.lock().unwrap();
        let _ = g.drain_eager_udp_txs();
        let _ = g.drain_eager_rf_frames(MAX_RAW_PAYLOAD_LEN);
    }
    let base_writes = writes_seen.load(Ordering::SeqCst);
    // Fail the 2nd WAL commit inside `POST /match-claim`: `tx1` commits, `tx2` hits `DiskCommitFail`.
    fail_on_write.store(base_writes + 2, Ordering::SeqCst);

    let (crash_code, _, crash_body) = http_post_form(
        &desk_hub,
        desk_ip,
        "/match-claim",
        Some(&desk_cookie),
        &[
            ("csrf", &desk_csrf),
            ("need", &med_need_key),
            ("offer", &med_offer_key),
            ("unit", "Med Team 1"),
            ("direction", "Meet at Pine Ridge aid tent"),
        ],
    )
    .await;
    assert_eq!(crash_code, 500);
    assert!(crash_body.contains("Could not save match"));

    // Verify `P4` WAL gate + partial-match state: ONLY `tx1` (Need) committed and entered eager queues!
    let (partial_udp, partial_rf) = {
        let mut g = desk_hub.lock().unwrap();
        assert!(g.runtime.state.staged.is_none());
        (
            g.drain_eager_udp_txs(),
            g.drain_eager_rf_frames(MAX_RAW_PAYLOAD_LEN),
        )
    };
    assert_eq!(partial_udp.len(), 1);
    assert_eq!(
        partial_udp[0].standing(),
        Some(AtomStanding {
            needs_coordinator: true,
            needs_hub: false,
            marks_entry_of: Some(fx.author_a.prefix8()),
        })
    );
    for payload in partial_rf {
        peer_replica
            .lock()
            .unwrap()
            .ingest_radio_inbound(0, raw_frame(payload), false, now)
            .unwrap();
    }

    for hub in [&desk_hub, &peer_replica] {
        let view = hub.lock().unwrap().project_deduped_view();
        let n = find_post(&view, fx.author_a, 0).unwrap();
        let o = find_post(&view, fx.author_b, 0).unwrap();
        assert_eq!(n.task_state, TaskState::Matched);
        assert_eq!(n.assigned_unit, "Med Team 1");
        assert_eq!(o.task_state, TaskState::Unassigned);
    }

    // Storage recovers; Desk re-locks the Medical match via `POST /match-claim`.
    fail_on_write.store(0, Ordering::SeqCst);
    let (relock_code, relock_hdr, _) = http_post_form(
        &desk_hub,
        desk_ip,
        "/match-claim",
        Some(&desk_cookie),
        &[
            ("csrf", &desk_csrf),
            ("need", &med_need_key),
            ("offer", &med_offer_key),
            ("unit", "Med Team 1"),
            ("direction", "Meet at Pine Ridge aid tent"),
        ],
    )
    .await;
    assert_eq!(relock_code, 303);
    assert_eq!(
        extract_header_value(&relock_hdr, "Location").as_deref(),
        Some("/matches?notice=matched")
    );

    let relock_rf = desk_hub
        .lock()
        .unwrap()
        .drain_eager_rf_frames(MAX_RAW_PAYLOAD_LEN);
    for payload in relock_rf {
        peer_replica
            .lock()
            .unwrap()
            .ingest_radio_inbound(0, raw_frame(payload), false, now)
            .unwrap();
    }
    for hub in [&desk_hub, &peer_replica] {
        let view = hub.lock().unwrap().project_deduped_view();
        for (author, slot) in [(fx.author_a, 0), (fx.author_b, 0)] {
            let pv = find_post(&view, author, slot).unwrap();
            assert_eq!(pv.trust, TrustBadge::Verified);
            assert_eq!(pv.task_state, TaskState::Matched);
            assert!(pv.confirmed);
            assert_eq!(pv.assigned_unit, "Med Team 1");
        }
    }

    // --- Subcase B: Cold reload after partial crash on Power match -> Unlock half-locked Need -> Re-lock ---
    let (_, _, pwr_matches_html) =
        http_get(&desk_hub, desk_ip, "/matches", Some(&desk_cookie)).await;
    let pwr_need_key = extract_first_select_option(&pwr_matches_html, "need").unwrap();
    let pwr_offer_key = extract_first_select_option(&pwr_matches_html, "offer").unwrap();

    let base_writes_b = writes_seen.load(Ordering::SeqCst);
    fail_on_write.store(base_writes_b + 2, Ordering::SeqCst);
    let (crash_b_code, _, _) = http_post_form(
        &desk_hub,
        desk_ip,
        "/match-claim",
        Some(&desk_cookie),
        &[
            ("csrf", &desk_csrf),
            ("need", &pwr_need_key),
            ("offer", &pwr_offer_key),
            ("unit", "Power Crew"),
        ],
    )
    .await;
    assert_eq!(crash_b_code, 500);
    fail_on_write.store(0, Ordering::SeqCst);

    // Cold `GET /matches` shows the half-locked Power Need under "Matched and on the way" with an Unlock form.
    let (_, _, half_locked_html) =
        http_get(&desk_hub, desk_ip, "/matches", Some(&desk_cookie)).await;
    assert!(half_locked_html.contains("No matches right now."));
    let unlock_input = format!("<input type=hidden name=k value=\"{pwr_need_key}\">");
    assert!(half_locked_html.contains(&unlock_input));
    assert_eq!(
        extract_unlock_target_key(&half_locked_html).as_deref(),
        Some(pwr_need_key.as_str())
    );

    // Desk taps Unlock (`POST /assign`) on the half-locked Power Need, then re-locks from `/matches`.
    let (unlock_code, unlock_hdr, _) = http_post_form(
        &desk_hub,
        desk_ip,
        "/assign",
        Some(&desk_cookie),
        &[
            ("csrf", &desk_csrf),
            ("k", &pwr_need_key),
            ("state", "unassigned"),
            ("back", "matches"),
        ],
    )
    .await;
    assert_eq!(unlock_code, 303);
    assert_eq!(
        extract_header_value(&unlock_hdr, "Location").as_deref(),
        Some("/matches?notice=unlocked")
    );

    let (_, _, reopened_html) = http_get(&desk_hub, desk_ip, "/matches", Some(&desk_cookie)).await;
    let reopened_need = extract_first_select_option(&reopened_html, "need");
    let reopened_offer = extract_first_select_option(&reopened_html, "offer");
    assert_eq!(reopened_need.as_deref(), Some(pwr_need_key.as_str()));
    assert_eq!(reopened_offer.as_deref(), Some(pwr_offer_key.as_str()));

    let (relock_b_code, _, _) = http_post_form(
        &desk_hub,
        desk_ip,
        "/match-claim",
        Some(&desk_cookie),
        &[
            ("csrf", &desk_csrf),
            ("need", &pwr_need_key),
            ("offer", &pwr_offer_key),
            ("unit", "Power Crew"),
            ("direction", "Meet at Pine Ridge radio room"),
        ],
    )
    .await;
    assert_eq!(relock_b_code, 303);

    // Sync everything to `peer_replica` AND a fresh `late_replica`, verifying full 3-way `P1` convergence!
    let late_replica = fx.make_hub(9303, LATE_LABEL, None, None);
    deliver_vouch_over_wire(&desk_hub, &late_replica, &vouch_a, now);
    deliver_vouch_over_wire(&desk_hub, &late_replica, &vouch_b, now);
    anti_entropy_sync_pair(&desk_hub, &peer_replica, 0x7100, now);
    anti_entropy_sync_pair(&desk_hub, &late_replica, 0x7200, now);

    for hub in [&desk_hub, &peer_replica, &late_replica] {
        let view = hub.lock().unwrap().project_deduped_view();
        for (author, slot, expected_unit) in [
            (fx.author_a, 0, "Med Team 1"),
            (fx.author_b, 0, "Med Team 1"),
            (fx.author_a, 1, "Power Crew"),
            (fx.author_b, 1, "Power Crew"),
        ] {
            let pv = find_post(&view, author, slot).unwrap();
            assert_eq!(pv.trust, TrustBadge::Verified);
            assert_eq!(pv.task_state, TaskState::Matched);
            assert!(pv.confirmed);
            assert_eq!(pv.assigned_unit, expected_unit);
        }
    }
    let d1 = compute_sync_digest(&desk_hub.lock().unwrap().runtime.state, 0x9999);
    let d2 = compute_sync_digest(&peer_replica.lock().unwrap().runtime.state, 0x9999);
    let d3 = compute_sync_digest(&late_replica.lock().unwrap().runtime.state, 0x9999);
    assert_eq!(d1.bucket_digests, d2.bucket_digests);
    assert_eq!(d1.bucket_digests, d3.bucket_digests);
}
