//! Integration tests for the Zero-JS Shelter Hub (`crates/lantern/src/ops_hub.rs`,
//! `OPS-WP5`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use lantern::hub_access::{GuestRows, PostOwners};
use lantern::ops_hub::{
    FIRST_LOAD_BUDGET_BYTES, HubConfig, HubServerState, HubStatusView, MAX_REQUEST_BYTES,
    RadioLink, StockRadioOpsSubmission, handle_http_stream, ingest_meshcore_event,
    ingest_stock_radio_ops_text, ingest_stock_radio_ops_text_as, match_groups,
    matched_need_offer_codes, parse_stock_radio_ops_text, render_matches_html,
};
use lantern::ops_runtime::OpsRuntime;
use lantern_crypto::MaskKeypair;
use lantern_ops::{
    BlobHash, BoardKey, ClockBadge, OpsAtom, OpsConfig, OpsEvent, OpsState, PeerId, PostKind,
    PostLifecycleView, PostView, ProjectedView, QCode, SubjectKey, TrustBadge, WelfareStatus,
};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct TestHubFixture {
    state: Arc<Mutex<HubServerState>>,
    csrf: String,
    pinner_kp: MaskKeypair,
    pinner_id: PeerId,
    blob_dir: PathBuf,
}

impl Drop for TestHubFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.blob_dir);
    }
}

async fn spawn_test_hub(name: &str, rate_limit_burst: f64) -> TestHubFixture {
    let mut rng = ChaCha20Rng::seed_from_u64(0x5EED_0505_0001);
    let hub_kp = MaskKeypair::generate(&mut rng);
    let pinner_kp = MaskKeypair::generate(&mut rng);
    let hub_id = PeerId::from(hub_kp.public_key());
    let pinner_id = PeerId::from(pinner_kp.public_key());

    let channel_id = [0x42u8; 16];

    let mut members = BTreeSet::new();
    members.insert(hub_id);
    members.insert(pinner_id);
    let mut coordinators = BTreeSet::new();
    coordinators.insert(hub_id);
    let mut hub_relays = BTreeSet::new();
    hub_relays.insert(hub_id);

    let ops_cfg = OpsConfig::production(hub_id, channel_id, members, coordinators, hub_relays);
    let ops_state = OpsState::new(ops_cfg, 20_500);
    let rt = OpsRuntime::from_parts(
        hex::encode(channel_id),
        "oak-ridge".to_string(),
        hub_kp,
        ops_state,
    );

    let mut petnames = BTreeMap::new();
    petnames.insert(hub_id, "shelter-hub".to_string());
    petnames.insert(pinner_id, "dana".to_string());

    let blob_dir =
        std::env::temp_dir().join(format!("bf-ops-hub-test-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&blob_dir);
    fs::create_dir_all(&blob_dir).expect("create blob_dir");

    let mut cfg = HubConfig::new("127.0.0.1:0".to_string(), Some(blob_dir.clone()), &mut rng);
    cfg.rate_limit_burst = rate_limit_burst;
    cfg.rate_limit_refill_per_sec = 0.0; // deterministic burst testing
    let csrf = cfg.csrf_nonce.clone();

    let state = Arc::new(Mutex::new(HubServerState::new(
        rt, petnames, cfg, 20_500, None,
    )));

    TestHubFixture {
        state,
        csrf,
        pinner_kp,
        pinner_id,
        blob_dir,
    }
}

async fn send_raw_http(
    state: &Arc<Mutex<HubServerState>>,
    raw_req: &[u8],
) -> (u16, String, Vec<u8>) {
    let (mut client, server) = tokio::io::duplex(16_384);
    let st = Arc::clone(state);
    let peer_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let srv = tokio::spawn(async move {
        handle_http_stream(server, peer_ip, st).await;
    });
    let _ = client.write_all(raw_req).await;
    let _ = client.shutdown().await;
    let mut resp = Vec::new();
    client.read_to_end(&mut resp).await.expect("read");
    let _ = srv.await;
    let split = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("valid HTTP response");
    let hdr_str = String::from_utf8_lossy(&resp[..split]).into_owned();
    let body = resp[split + 4..].to_vec();
    let status_line = hdr_str.lines().next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (status, hdr_str, body)
}

/// Wire bytes a gzip-capable browser downloads on a cold first visit to `GET /`
/// (page + every subresource it references).
async fn first_load_wire_bytes(state: &Arc<Mutex<HubServerState>>) -> usize {
    let get = |path: String| {
        format!(
            "GET {path} HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip, deflate, br\r\n\r\n"
        )
    };
    let (st, _, page) = send_raw_http(state, get("/".into()).as_bytes()).await;
    assert_eq!(st, 200);
    let mut total = page.len();
    // Decompress just enough to find the subresource URLs the page links.
    let html = {
        use std::io::Read;
        let mut out = String::new();
        flate2::read::GzDecoder::new(page.as_slice())
            .read_to_string(&mut out)
            .expect("GET / must be gzip-encoded for gzip-capable clients");
        out
    };
    let css_at = html
        .find("href=\"/s.css?v=")
        .expect("versioned stylesheet link")
        + 6;
    let css_href = &html[css_at..css_at + html[css_at..].find('"').unwrap()];
    // The chart is only on /rose; the home page loads just the stylesheet and the icon.
    assert!(!html.contains("/radar.svg"), "{html}");
    for path in [css_href, "/logo.jpg"] {
        assert!(html.contains(path), "page must reference {path}");
        let (st, _, body) = send_raw_http(state, get(path.into()).as_bytes()).await;
        assert_eq!(st, 200, "GET {path}");
        total += body.len();
    }
    total
}

#[tokio::test]
async fn hub_index_fits_first_load_budget_zero_js_and_html_escapes_untrusted_input() {
    let fix = spawn_test_hub("index-xss", 50.0).await;

    // Submit a guest check-in containing malicious XSS payload in handle (<=20B) & note (<=32B).
    let form = format!(
        "csrf={}&handle=%3Cscript%3Ex%3C%2Fscript%3E&status=help&note=%3Cimg+src%3Dx+onerror%3Dalert(2)%3E",
        fix.csrf
    );
    let req = format!(
        "POST /checkin HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{}",
        form.len(),
        form
    );
    let (status, _, _) = send_raw_http(&fix.state, req.as_bytes()).await;
    assert_eq!(status, 303);

    // Also post a Mutual-Aid Need with HTML special characters.
    let post_form = format!(
        "csrf={}&kind=need&code=med&text=Insulin+%26+%3Cb%3Eice%3C%2Fb%3E+at+42+Oak",
        fix.csrf
    );
    let post_req = format!(
        "POST /post HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{}",
        post_form.len(),
        post_form
    );
    let (post_status, _, _) = send_raw_http(&fix.state, post_req.as_bytes()).await;
    assert_eq!(post_status, 303);

    // Fetch GET / and verify the first-load budget, zero <script, and HTML escaping.
    let first_load = first_load_wire_bytes(&fix.state).await;
    assert!(
        first_load <= FIRST_LOAD_BUDGET_BYTES,
        "first load is {first_load} B"
    );
    let (get_status, _, body) =
        send_raw_http(&fix.state, b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert_eq!(get_status, 200);
    let html = String::from_utf8(body).expect("valid utf-8 HTML");
    assert!(
        !html.to_ascii_lowercase().contains("<script"),
        "GET / must contain zero <script tags: {html}"
    );
    assert!(
        !html.contains("<img src=x"),
        "untrusted HTML tag must be escaped: {html}"
    );
    assert!(
        html.contains("&lt;script&gt;") && html.contains("&lt;img"),
        "expected escaped untrusted input in HTML: {html}"
    );
    assert!(
        html.contains("<a class=hot href=\"/roll?s=help\"><b>1</b>need help</a>"),
        "summary should show the HELP count: {html}"
    );
    assert!(
        html.contains("<a href=\"/board?k=need\"><b>1</b>open needs</a>"),
        "summary should show the unanswered NEED count: {html}"
    );
    assert!(
        html.contains("<div class=\"row sos\"><span class=tag>⚠ Needs help</span>"),
        "roll call row missing: {html}"
    );
}

async fn post_board(fix: &TestHubFixture, kind: &str, code: &str, text: &str) {
    let form = format!("csrf={}&kind={kind}&code={code}&text={text}", fix.csrf);
    let req = format!(
        "POST /post HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{}",
        form.len(),
        form
    );
    let (status, _, _) = send_raw_http(&fix.state, req.as_bytes()).await;
    assert_eq!(status, 303, "post {kind}/{code} failed");
}

#[tokio::test]
async fn hub_badges_matched_need_offer_pairs_and_highlights_radar_axes() {
    let fix = spawn_test_hub("match", 50.0).await;
    post_board(&fix, "need", "h2o", "Need+20L+water").await;
    post_board(&fix, "offer", "h2o", "Filter+at+gym").await;
    post_board(&fix, "need", "med", "Insulin").await;
    post_board(&fix, "offer", "none", "Spare+blankets").await;
    post_board(&fix, "need", "none", "Ride+to+clinic").await;

    let (status, _, body) =
        send_raw_http(&fix.state, b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert_eq!(status, 200);
    let html = String::from_utf8(body).unwrap();
    assert!(!html.to_ascii_lowercase().contains("<script"));
    // Both H2O and OTHER (`QCode::NONE`) pairs match (`WP-2.3`); MED has no Offer. Each of the
    // four matched posts links to /matches.
    assert_eq!(
        html.matches("<a href=/matches>Match found</a>").count(),
        4,
        "{html}"
    );
    assert!(
        html.contains("<a href=\"/board?k=offer\"><b>2</b>offers</a>"),
        "summary ready offers count missing: {html}"
    );
    // The two main actions come before the lists.
    let acts_at = html.find("href=/checkin>Check in").unwrap();
    assert!(acts_at < html.find("<h2>Needs").unwrap());
    assert!(html.find("href=/ask>Ask or offer").unwrap() < html.find("<h2>Needs").unwrap());

    let (_, _, board) = send_raw_http(
        &fix.state,
        b"GET /board HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    assert_eq!(
        String::from_utf8(board)
            .unwrap()
            .matches("<a href=/matches>Match found</a>")
            .count(),
        4
    );

    let (status, _, matches) = send_raw_http(
        &fix.state,
        b"GET /matches HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    assert_eq!(status, 200);
    let matches = String::from_utf8(matches).unwrap();
    assert!(!matches.to_ascii_lowercase().contains("<script"));
    assert_eq!(matches.matches("can be met by").count(), 2, "{matches}");
    for group in [
        "<h2>Water <span class=hint>1 need · 1 offer</span></h2>",
        "<h2>Other <span class=hint>1 need · 1 offer</span></h2>",
    ] {
        assert!(matches.contains(group), "missing {group}: {matches}");
    }
    assert!(
        matches.contains("Need 20L water")
            && matches.contains("Filter at gym")
            && matches.contains("Ride to clinic")
            && matches.contains("Spare blankets"),
        "{matches}"
    );
    assert!(!matches.contains("Insulin"), "{matches}");

    let (_, _, svg) = send_raw_http(
        &fix.state,
        b"GET /radar.svg?t=dark HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    let svg_len = svg.len();
    let svg = String::from_utf8(svg).unwrap();
    // H2O has 1 need + 1 offer (matched, balanced -> #38322c); MED has 1 need + 0 offers (-1 unmet -> #f97316 + #fb923c).
    assert!(
        svg.contains("fill=\"#14110f\"")
            && svg.contains("fill=\"#38322c\"")
            && svg.contains("fill=\"#f97316\"")
            && svg.contains("fill=\"#fb923c\"")
            && svg.contains("H2O: 1 needs, 1 offers (balanced)")
            && svg.contains("MED: 1 needs, 0 offers (-1 unmet)")
            && svg.contains(">Medical</text>")
            && svg.contains(">-1</text>")
            && svg.contains(">SHORT</text>"),
        "{svg}"
    );

    let (_, _, css) = send_raw_http(
        &fix.state,
        b"GET /s.css HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    let first_load = first_load_wire_bytes(&fix.state).await;
    eprintln!(
        "PORTAL_SIZES first_load_gz={first_load} css_raw={} radar_svg_raw={svg_len}",
        css.len()
    );
}

#[tokio::test]
async fn hub_enforces_csrf_nonce_on_posts() {
    let fix = spawn_test_hub("csrf", 50.0).await;

    // Missing CSRF -> 403 Forbidden.
    let bad_body = "handle=Ana&status=help&note=no+csrf";
    let bad_req = format!(
        "POST /checkin HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{}",
        bad_body.len(),
        bad_body
    );
    let (st1, _, _) = send_raw_http(&fix.state, bad_req.as_bytes()).await;
    assert_eq!(st1, 403);

    // Wrong CSRF -> 403 Forbidden.
    let wrong_body = "csrf=deadbeef&handle=Ana&status=help&note=wrong";
    let wrong_req = format!(
        "POST /checkin HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{}",
        wrong_body.len(),
        wrong_body
    );
    let (st2, _, _) = send_raw_http(&fix.state, wrong_req.as_bytes()).await;
    assert_eq!(st2, 403);

    // Roll call must still be empty.
    {
        let g = fix.state.lock().unwrap();
        assert!(g.runtime.project_view().roll_call_sorted.is_empty());
    }

    // Valid CSRF -> 303 See Other and updates Roll Call.
    let ok_body = format!("csrf={}&handle=Ana&status=help&note=42+Oak+St", fix.csrf);
    let ok_req = format!(
        "POST /checkin HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{}",
        ok_body.len(),
        ok_body
    );
    let (st3, _, _) = send_raw_http(&fix.state, ok_req.as_bytes()).await;
    assert_eq!(st3, 303);

    let g = fix.state.lock().unwrap();
    let view = g.runtime.project_view();
    assert_eq!(view.roll_call_sorted.len(), 1);
    assert_eq!(view.roll_call_sorted[0].handle, "Ana");
    assert_eq!(view.roll_call_sorted[0].status, WelfareStatus::Help);
    assert_eq!(view.roll_call_sorted[0].trust, TrustBadge::GuestViaHub);
}

#[tokio::test]
async fn hub_enforces_request_size_cap_and_per_ip_rate_limit() {
    let fix = spawn_test_hub("limits", 2.0).await;

    // Oversize request (> 8,192 bytes) -> 413 Payload Too Large (even before rate-limit check).
    let huge_body = "a".repeat(MAX_REQUEST_BYTES + 256);
    let huge_req = format!(
        "POST /checkin HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{}",
        huge_body.len(),
        huge_body
    );
    let (st_big, _, _) = send_raw_http(&fix.state, huge_req.as_bytes()).await;
    assert_eq!(st_big, 413);

    // Burst of 2 normal GET / requests succeed, 3rd returns 429 Too Many Requests.
    let get = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let (s1, _, _) = send_raw_http(&fix.state, get).await;
    let (s2, _, _) = send_raw_http(&fix.state, get).await;
    let (s3, _, _) = send_raw_http(&fix.state, get).await;
    assert_eq!(s1, 200);
    assert_eq!(s2, 200);
    assert_eq!(s3, 429);
}

#[tokio::test]
async fn hub_blob_shelf_verifies_blake3_rejects_traversal_and_blocks_quarantined_c6() {
    let fix = spawn_test_hub("blobs", 50.0).await;

    let payload = b"OFFLINE-MAP-TILE-DATA-V1";
    let blob_hash = BlobHash::hash_bytes(payload);
    let hex_hash = blob_hash.to_hex();
    let file_path = fix.blob_dir.join("region-map.pmtiles");
    fs::write(&file_path, payload).expect("write map file");

    // Dana (sole pinner) signs a PinBlob transaction and delivers it to the Hub.
    {
        let mut g = fix.state.lock().unwrap();
        let ch_id = g.runtime.state.config.channel_id;
        let pin_atom = OpsAtom::PinBlob {
            blob_hash,
            size: payload.len() as u32,
            kind: 1,
            filename: "region-map.pmtiles".to_string(),
        };
        let wire_atoms = vec![lantern_ops::OpsAtomWire::from(&pin_atom)];
        let tx = lantern_ops::SignedOpsTxV1::sign(&fix.pinner_kp, &ch_id, 1, 1, 20_500, wire_atoms)
            .expect("sign pin");
        let _ = g
            .runtime
            .drive_event_with_persist(
                OpsEvent::ReceiveOpsBatch {
                    carrier: fix.pinner_id,
                    carrier_sig_valid: true,
                    ops: vec![tx],
                },
                |_| Ok(()),
            )
            .expect("ingest pin");
    }

    // 1. Valid verified blob serves 200 OK with exact bytes.
    let req_ok = format!("GET /blob/{hex_hash} HTTP/1.1\r\nHost: localhost\r\n\r\n");
    let (st_ok, _, body_ok) = send_raw_http(&fix.state, req_ok.as_bytes()).await;
    assert_eq!(st_ok, 200);
    assert_eq!(body_ok, payload);

    // 2. Path traversal is rejected with 403 Forbidden.
    let req_trav = b"GET /blob/../../etc/passwd HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let (st_trav, _, _) = send_raw_http(&fix.state, req_trav).await;
    assert_eq!(st_trav, 403);

    // 3. Unpinned valid 64-hex hash returns 404 Not Found.
    let unpinned_hex = BlobHash::hash_bytes(b"not-pinned").to_hex();
    let req_404 = format!("GET /blob/{unpinned_hex} HTTP/1.1\r\nHost: localhost\r\n\r\n");
    let (st_404, _, _) = send_raw_http(&fix.state, req_404.as_bytes()).await;
    assert_eq!(st_404, 404);

    // 4. Tampering the file on disk triggers BLAKE3 mismatch -> 403 Forbidden!
    fs::write(&file_path, b"TAMPERED-MAP-DATA").expect("tamper file");
    let (st_tamper, _, _) = send_raw_http(&fix.state, req_ok.as_bytes()).await;
    assert_eq!(st_tamper, 403);

    // Restore valid bytes, verify 200 OK again.
    fs::write(&file_path, payload).expect("restore file");
    let (st_ok2, _, _) = send_raw_http(&fix.state, req_ok.as_bytes()).await;
    assert_eq!(st_ok2, 200);

    // 5. BlockPeer on the sole pinner (Dana) immediately quarantines the pin (C6) -> 403 Forbidden!
    {
        let mut g = fix.state.lock().unwrap();
        let _ = g
            .runtime
            .drive_event_with_persist(
                OpsEvent::BlockPeer {
                    peer: fix.pinner_id,
                },
                |_| Ok(()),
            )
            .expect("block pinner");
        let view = g.runtime.project_view();
        assert_eq!(view.blob_view[&blob_hash].trust, TrustBadge::Quarantined);
    }
    let (st_blocked, _, _) = send_raw_http(&fix.state, req_ok.as_bytes()).await;
    assert_eq!(st_blocked, 403);
}

#[tokio::test]
async fn stock_radio_ops_text_parser_and_hub_guest_ingestion() {
    assert_eq!(
        parse_stock_radio_ops_text("HELP 42 Oak St"),
        Some(StockRadioOpsSubmission::GuestCheckIn {
            status: WelfareStatus::Help,
            q_code: QCode::NONE,
            note: "42 Oak St".to_string(),
        })
    );
    assert_eq!(
        parse_stock_radio_ops_text("SAFE all good"),
        Some(StockRadioOpsSubmission::GuestCheckIn {
            status: WelfareStatus::Safe,
            q_code: QCode::NONE,
            note: "all good".to_string(),
        })
    );
    assert_eq!(
        parse_stock_radio_ops_text("AWAY MED at county hospital"),
        Some(StockRadioOpsSubmission::GuestCheckIn {
            status: WelfareStatus::Away,
            q_code: QCode::Med,
            note: "at county hospital".to_string(),
        })
    );
    assert_eq!(
        parse_stock_radio_ops_text("NEED insulin"),
        Some(StockRadioOpsSubmission::AidPost {
            kind: PostKind::Need,
            q_code: QCode::NONE,
            note: "insulin".to_string(),
        })
    );
    assert_eq!(
        parse_stock_radio_ops_text("NEED MED insulin at 42 Oak"),
        Some(StockRadioOpsSubmission::AidPost {
            kind: PostKind::Need,
            q_code: QCode::Med,
            note: "insulin at 42 Oak".to_string(),
        })
    );
    assert_eq!(
        parse_stock_radio_ops_text("OFFER PWR generator"),
        Some(StockRadioOpsSubmission::AidPost {
            kind: PostKind::Offer,
            q_code: QCode::Pwr,
            note: "generator".to_string(),
        })
    );
    assert_eq!(
        parse_stock_radio_ops_text("just chatting on channel 0"),
        None
    );
    // A bare aid keyword carries nothing to post: treated as chatter.
    assert_eq!(parse_stock_radio_ops_text("NEED"), None);
    assert_eq!(parse_stock_radio_ops_text("offer!"), None);
    // Unknown bracketed Q-Code is not ops text.
    assert_eq!(parse_stock_radio_ops_text("NEED[XYZ]: insulin"), None);

    // Ingest stock radio frames: check-ins -> Roll Call, NEED/OFFER -> Board.
    let fix = spawn_test_hub("stock-radio", 50.0).await;
    {
        let mut g = fix.state.lock().unwrap();
        let board_before = g.runtime.project_view().board_sorted.len();
        assert!(ingest_stock_radio_ops_text(&mut g, "mesh-ana", "HELP 42 Oak St").unwrap());
        assert!(ingest_stock_radio_ops_text(&mut g, "mesh-bo", "SAFE all good").unwrap());
        assert!(ingest_stock_radio_ops_text(&mut g, "mesh-eve", "AWAY at sister's").unwrap());
        assert!(ingest_stock_radio_ops_text(&mut g, "mesh-cal", "NEED insulin").unwrap());
        assert!(!ingest_stock_radio_ops_text(&mut g, "mesh-dan", "hello world").unwrap());

        let view = g.runtime.project_view();
        assert_eq!(
            view.roll_call_sorted.len(),
            3,
            "NEED must not become a check-in"
        );
        assert!(
            view.roll_call_sorted
                .iter()
                .all(|r| matches!(r.subject, SubjectKey::Guest { .. })
                    && r.trust == TrustBadge::GuestViaHub)
        );
        // HELP is pinned ahead of SAFE / AWAY.
        assert_eq!(view.roll_call_sorted[0].status, WelfareStatus::Help);
        assert!(
            view.roll_call_sorted[1..]
                .iter()
                .all(|r| r.status != WelfareStatus::Help)
        );
        assert_eq!(view.board_sorted.len(), board_before + 1);
        let post = view
            .board_sorted
            .iter()
            .find(|p| p.body == "mesh-cal: insulin")
            .expect("NEED lands on the Board");
        assert_eq!(post.post_kind, PostKind::Need);
        assert_eq!(post.q_code, QCode::NONE);
        assert!(matches!(post.lifecycle, PostLifecycleView::Open));
    }
}

/// Live-hub regressions: radio `NEED` / `OFFER` text in every accepted shape becomes a Board
/// post (kind, Q-Code, `"<sender>: <note>"` body) and never a Roll Call check-in; a restated
/// keyword is not duplicated into the body.
#[tokio::test]
async fn stock_radio_need_offer_become_board_posts_not_checkins() {
    for (raw, kind, q, note) in [
        (
            "NEED MED NEED insulin cooler",
            PostKind::Need,
            QCode::Med,
            "insulin cooler",
        ),
        ("NEED[MED]: insulin", PostKind::Need, QCode::Med, "insulin"),
        ("need[med] insulin", PostKind::Need, QCode::Med, "insulin"),
        ("NEED MED: insulin", PostKind::Need, QCode::Med, "insulin"),
        ("NEED: MED insulin", PostKind::Need, QCode::Med, "insulin"),
        (
            "NEED: need: insulin",
            PostKind::Need,
            QCode::NONE,
            "insulin",
        ),
        ("NEED MED", PostKind::Need, QCode::Med, ""),
        (
            "OFFER[PWR]: Solar USB charging",
            PostKind::Offer,
            QCode::Pwr,
            "Solar USB charging",
        ),
        (
            "Offer water Offer 20L jugs",
            PostKind::Offer,
            QCode::H2o,
            "20L jugs",
        ),
        (
            "OFFER 42 Oak has a saw",
            PostKind::Offer,
            QCode::NONE,
            "42 Oak has a saw",
        ),
    ] {
        assert_eq!(
            parse_stock_radio_ops_text(raw),
            Some(StockRadioOpsSubmission::AidPost {
                kind,
                q_code: q,
                note: note.to_string(),
            }),
            "input {raw:?}"
        );
    }
    // Restated-keyword stripping on check-ins is symmetric and leaves other words alone.
    assert_eq!(
        parse_stock_radio_ops_text("HELP HELP trapped in basement"),
        Some(StockRadioOpsSubmission::GuestCheckIn {
            status: WelfareStatus::Help,
            q_code: QCode::NONE,
            note: "trapped in basement".to_string(),
        })
    );

    let fix = spawn_test_hub("stock-radio-board", 50.0).await;
    let mut g = fix.state.lock().unwrap();
    let roll_before = g.runtime.project_view().roll_call_sorted.len();
    let board_before = g.runtime.project_view().board_sorted.len();

    assert!(
        ingest_stock_radio_ops_text(
            &mut g,
            "golden",
            "NEED MED NEED insulin cooler at 42 Oak St"
        )
        .unwrap()
    );
    assert!(
        ingest_stock_radio_ops_text(
            &mut g,
            "nf02",
            "OFFER[PWR]: Solar USB charging and CPAP battery"
        )
        .unwrap()
    );
    assert!(ingest_stock_radio_ops_text(&mut g, "nf02", "NEED blankets").unwrap());
    assert!(ingest_stock_radio_ops_text(&mut g, "  ", "OFFER MED").unwrap());

    let view = g.runtime.project_view();
    assert_eq!(
        view.roll_call_sorted.len(),
        roll_before,
        "aid text must not hit Roll Call"
    );
    assert_eq!(view.board_sorted.len(), board_before + 4);
    let find = |body: &str| {
        view.board_sorted
            .iter()
            .find(|p| p.body == body)
            .unwrap_or_else(|| panic!("missing board post {body:?}: {:?}", view.board_sorted))
    };
    let need = find("golden: insulin cooler at 42 Oak St");
    assert_eq!((need.post_kind, need.q_code), (PostKind::Need, QCode::Med));
    let offer = find("nf02: Solar USB charging and CPAP battery");
    assert_eq!(
        (offer.post_kind, offer.q_code),
        (PostKind::Offer, QCode::Pwr)
    );
    let plain = find("nf02: blankets");
    assert_eq!(
        (plain.post_kind, plain.q_code),
        (PostKind::Need, QCode::NONE)
    );
    // Empty sender falls back to `radio-guest`; Q-Code-only offer keeps just the handle.
    let bare = find("radio-guest");
    assert_eq!((bare.post_kind, bare.q_code), (PostKind::Offer, QCode::Med));
    // The radio NEED[MED] and OFFER[MED] pair up in matches.
    assert!(matched_need_offer_codes(&view).contains(&QCode::Med.to_byte()));
}

#[tokio::test]
async fn stock_radio_long_board_body_truncates_on_char_boundary() {
    use lantern_ops::MAX_POST_BODY_LEN;
    let fix = spawn_test_hub("stock-radio-trunc", 50.0).await;
    let mut g = fix.state.lock().unwrap();
    // `"golden: "` (8B) + 27 ASCII bytes = 35B, then 3-byte `€` chars straddle the 64B cap.
    let note = format!("{}{}", "a".repeat(27), "€".repeat(20));
    assert!(ingest_stock_radio_ops_text(&mut g, "golden", &format!("NEED MED {note}")).unwrap());
    let view = g.runtime.project_view();
    let post = view
        .board_sorted
        .iter()
        .find(|p| p.body.starts_with("golden: aaa"))
        .expect("long NEED lands on the Board");
    assert!(post.body.len() <= MAX_POST_BODY_LEN);
    // 64 - 35 = 29 bytes left -> 9 whole `€` (27B); the 10th would split a char.
    assert_eq!(
        post.body,
        format!("golden: {}{}", "a".repeat(27), "€".repeat(9))
    );
    assert_eq!(post.q_code, QCode::Med);
}

#[tokio::test]
async fn meshcore_channel_sender_prefixed_need_offer_land_on_board() {
    use lantern_meshcore::meshcore::MeshCoreEvent;
    let fix = spawn_test_hub("mc-board", 50.0).await;
    let mut g = fix.state.lock().unwrap();
    let ch = |ts: u32, text: &str| MeshCoreEvent::ChannelMsgRecv {
        channel_idx: 0,
        path_len: 1,
        txt_type: 0,
        timestamp: ts,
        text: text.to_string(),
    };
    let now = std::time::Instant::now();
    let roll_before = g.runtime.project_view().roll_call_sorted.len();
    for (ts, text) in [
        (1, "golden: NEED[MED]: NEED insulin cooler"),
        (2, "MeshCore-kestrel: OFFER PWR Solar USB charging"),
        // Unprefixed text still parses whole (`"NEED MED"` is not peeled as a sender).
        (3, "NEED H2O: bottled water"),
        // Sender name starting with a keyword must not be misread as the keyword.
        (4, "Help Desk: SAFE all good here"),
        (5, "golden: just chatting"),
    ] {
        ingest_meshcore_event(&mut g, &ch(ts, text), Some(0), now).unwrap();
    }
    let view = g.runtime.project_view();
    let bodies: Vec<(&str, PostKind, QCode)> = view
        .board_sorted
        .iter()
        .map(|p| (p.body.as_str(), p.post_kind, p.q_code))
        .collect();
    assert!(
        bodies.contains(&("golden: insulin cooler", PostKind::Need, QCode::Med)),
        "{bodies:?}"
    );
    assert!(
        bodies.contains(&(
            "MeshCore-kestrel: Solar USB charging",
            PostKind::Offer,
            QCode::Pwr
        )),
        "{bodies:?}"
    );
    assert!(
        bodies.contains(&("mc-ch0: bottled water", PostKind::Need, QCode::H2o)),
        "{bodies:?}"
    );
    assert_eq!(bodies.len(), 3, "{bodies:?}");

    // Only the SAFE check-in reaches Roll Call, under the full sender name.
    assert_eq!(view.roll_call_sorted.len(), roll_before + 1);
    let row = view.roll_call_sorted.last().unwrap();
    assert_eq!(row.status, WelfareStatus::Safe);
    assert!(matches!(&row.subject, SubjectKey::Guest { .. }));
}

#[tokio::test]
async fn meshcore_civic_event_sync_beacon_and_apk_uf2_file_shelf_labels() {
    use lantern::ops_hub::{
        file_role_label, format_civic_beacon, format_human_size, ingest_meshcore_event,
    };
    use lantern_meshcore::meshcore::MeshCoreEvent;
    use lantern_ops::compute_sync_digest;

    assert_eq!(format_human_size(70), "70B");
    assert_eq!(format_human_size(120 * 1024), "120KB");
    assert_eq!(format_human_size(14_900_000), "14.2MB");
    assert_eq!(
        file_role_label("Blackfeather-Android.apk"),
        " · Android App"
    );
    assert_eq!(file_role_label("wio-l1-pro.uf2"), " · Radio FW");
    assert_eq!(file_role_label("regional-map.pmtiles"), "");

    let fix = spawn_test_hub("mc-civic", 50.0).await;
    {
        let mut g = fix.state.lock().unwrap();
        let ch_ev = MeshCoreEvent::ChannelMsgRecv {
            channel_idx: 0,
            path_len: 1,
            txt_type: 0,
            timestamp: 100,
            text: "HELP 12 Maple Ave power out".to_string(),
        };
        let repairs =
            ingest_meshcore_event(&mut g, &ch_ev, Some(0), std::time::Instant::now()).unwrap();
        assert!(repairs.is_empty());

        // Different channel_idx is ignored when filtered.
        let other_ch = MeshCoreEvent::ChannelMsgRecv {
            channel_idx: 2,
            path_len: 1,
            txt_type: 0,
            timestamp: 101,
            text: "SAFE wrong channel".to_string(),
        };
        let _ =
            ingest_meshcore_event(&mut g, &other_ch, Some(0), std::time::Instant::now()).unwrap();
        assert_eq!(g.runtime.project_view().roll_call_sorted.len(), 1);

        // Beacon summarizes HELP/NEED counts, #lantern channel & Wi-Fi SSID cleanly.
        let beacon = format_civic_beacon(&g, "Lantern");
        assert!(
            beacon.contains("Lantern Hub [")
                && beacon.contains("1 HELP, 0 NEED | Join #lantern or Wi-Fi: Lantern"),
            "beacon={beacon}"
        );

        // An empty peer sending a 32B SyncDigestV1 via RawDataPush gets repair SignedOpsTxV1 bytes.
        let mut empty_peer = g.runtime.state.clone();
        empty_peer.committed.op_log.clear();
        let digest_bytes = compute_sync_digest(&empty_peer, 42).encode().to_vec();
        let raw_ev = MeshCoreEvent::RawDataPush {
            last_snr_quarter_db: 24,
            last_rssi_dbm: -70,
            payload: digest_bytes,
        };
        let repair_frames =
            ingest_meshcore_event(&mut g, &raw_ev, Some(0), std::time::Instant::now()).unwrap();
        assert_eq!(repair_frames.len(), 1);
        assert!(repair_frames[0].len() <= lantern_meshcore::meshcore::MAX_RAW_PAYLOAD_LEN);

        // Verify live 8-axis Needs vs Offers Polar Radar SVG renders cleanly with zero JS.
        let svg = lantern::ops_hub::render_needs_offers_radar_svg(&g.runtime.project_view());
        assert!(svg.starts_with("<svg "));
        assert!(
            svg.contains("MED")
                && svg.contains("H2O")
                && svg.contains("PWR")
                && svg.contains("COM")
        );
        assert!(!svg.to_ascii_lowercase().contains("<script"));
    }
}

fn post_view(
    author: &str,
    slot: u8,
    kind: PostKind,
    q: QCode,
    life: PostLifecycleView,
    trust: TrustBadge,
) -> PostView {
    PostView {
        key: BoardKey {
            author: PeerId::from_label(author),
            slot,
        },
        slot_inc: 1,
        slot_seq: 1,
        post_kind: kind,
        q_code: q,
        body: format!("{author}-{slot}"),
        lifecycle: life,
        trust,
        clock: ClockBadge::AgeDays(0),
        unanswered_need_top: false,
        urgency: Default::default(),
        confirmed: false,
        place: String::new(),
        contact: String::new(),
        geo: None,
        task_state: Default::default(),
        assigned_unit: String::new(),
    }
}

#[test]
fn match_groups_only_pair_open_verified_tagged_posts() {
    use PostKind::{Need, Offer};
    use PostLifecycleView::{Closed, Open};
    let answered = PostLifecycleView::Answered(BTreeSet::from([PeerId::from_label("bo")]));
    let v = TrustBadge::Verified;
    let board_sorted = vec![
        // PWR: 2 open needs share 1 open offer -> one group, 2 needs.
        post_view("ana", 0, Need, QCode::Pwr, Open, v),
        post_view("eli", 0, Need, QCode::Pwr, Open, v),
        post_view("carol", 0, Offer, QCode::Pwr, Open, v),
        // H2O: need already answered -> no match.
        post_view("ana", 1, Need, QCode::H2o, answered.clone(), v),
        post_view("bo", 1, Offer, QCode::H2o, Open, v),
        // MED: offer closed -> no match.
        post_view("dana", 0, Need, QCode::Med, Open, v),
        post_view("bo", 2, Offer, QCode::Med, Closed, v),
        // SHL: offer author blocked (quarantined) -> no match.
        post_view("dana", 1, Need, QCode::Shl, Open, v),
        post_view("mal", 0, Offer, QCode::Shl, Open, TrustBadge::Quarantined),
        // NONE never matches.
        post_view("eli", 1, Need, QCode::NONE, Open, v),
        post_view("carol", 1, Offer, QCode::NONE, Open, v),
    ];
    let view = ProjectedView {
        roll_call_view: BTreeMap::new(),
        roll_call_sorted: Vec::new(),
        board_view: BTreeMap::new(),
        board_sorted,
        blob_view: BTreeMap::new(),
        blob_sorted: Vec::new(),
        bulletin: None,
        teams_view: BTreeMap::new(),
        teams_sorted: Vec::new(),
    };
    let groups = match_groups(&view);
    assert_eq!(groups.len(), 2);
    assert_eq!(groups[0].q_code, QCode::NONE);
    assert_eq!(groups[1].q_code, QCode::Pwr);
    assert_eq!(groups[1].needs.len(), 2);
    assert_eq!(groups[1].offers.len(), 1);
    assert_eq!(
        matched_need_offer_codes(&view),
        BTreeSet::from([QCode::NONE.to_byte(), QCode::Pwr.to_byte()])
    );
    let status = HubStatusView {
        radio: RadioLink::NotConfigured,
        last_heard_secs: None,
        people_today: 0,
    };
    let (names, owners) = (BTreeMap::new(), lantern::hub_access::PostOwners::default());
    let ctx = lantern::ops_hub::PageCtx {
        channel_name: "x",
        petnames: &names,
        csrf_nonce: "n",
        status,
        rights: lantern::hub_access::CloseRights {
            viewer: lantern::hub_access::Viewer::Desk,
            hub_id: PeerId::from_label("hub"),
            hub_is_coordinator: true,
            owners: &owners,
        },
        desk_enabled: false,
        theme: lantern::hub_access::HubTheme::default(),
        telemetry: None,
        outbox_queued: 0,
        now_epoch_secs: 0,
        has_map_tiles: false,
        coordinator_name: None,
        remote_peers: &[],
        discovered_hubs: &[],
        unsaved_blocks: &[],
        unsaved_burns: &[],
        catching_up: false,
        board_addr: None,
    };
    let page = render_matches_html(&ctx, &view);
    assert_eq!(page.matches("can be met by").count(), 2, "{page}");
    assert!(page.contains("2 needs · 1 offer"), "{page}");
}

/// Publish a `C8` bulletin as the fixture hub (which is a roster coordinator).
fn hub_publish_bulletin(fix: &TestHubFixture, body: &str) {
    let mut g = fix.state.lock().unwrap();
    let tx = g
        .runtime
        .state
        .build_local_bulletin_tx(&g.runtime.local_kp, 20_500, body.to_string())
        .expect("build bulletin tx");
    g.runtime
        .drive_event_with_persist(OpsEvent::LocalPublishTx { tx }, |_| Ok(()))
        .expect("publish bulletin");
}

#[tokio::test]
async fn hub_pins_coordinator_bulletin_within_budget_even_when_board_is_full() {
    let fix = spawn_test_hub("bulletin", 80.0).await;
    for i in 0..24 {
        post_board(
            &fix,
            "need",
            "h2o",
            &format!("Need+water+for+family+number+{i}"),
        )
        .await;
    }
    // Worst case: 112 B of `"` escapes to 672 B of `&quot;`.
    let worst = "\"".repeat(lantern_ops::MAX_BULLETIN_LEN);
    hub_publish_bulletin(&fix, &worst);

    let (status, _, body) =
        send_raw_http(&fix.state, b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert_eq!(status, 200);
    let html = String::from_utf8(body).unwrap();
    let first_load = first_load_wire_bytes(&fix.state).await;
    assert!(
        first_load <= FIRST_LOAD_BUDGET_BYTES,
        "first load is {first_load} B with worst-case bulletin"
    );
    assert!(
        html.contains("<div class=note><b>Notice:</b>"),
        "bulletin card missing: {html}"
    );
    assert!(
        html.contains("From the coordinator at shelter-hub"),
        "{html}"
    );
    assert_eq!(
        html.matches("&quot;").count(),
        lantern_ops::MAX_BULLETIN_LEN
    );
    assert!(html.contains("Posted today · Verified"), "{html}");
    // The bulletin renders above the two main actions; the board overflow still links to /board.
    assert!(html.find("class=note").unwrap() < html.find("href=/checkin").unwrap());
    assert!(
        html.contains("href=\"/board?k=need\">See all 24</a>"),
        "{html}"
    );
    // Capping never drops the shared Close form that every Close button targets.
    assert!(html.contains("<form id=cl "), "{html}");

    // Replace with a real notice, then clear it.
    hub_publish_bulletin(
        &fix,
        "Water pickup at Lions Arena 2-6 pm <bring containers>",
    );
    let (_, _, body) = send_raw_http(
        &fix.state,
        b"GET /board HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    let board = String::from_utf8(body).unwrap();
    assert!(
        board.contains("Water pickup at Lions Arena 2-6 pm &lt;bring containers&gt;"),
        "{board}"
    );
    hub_publish_bulletin(&fix, "");
    let (_, _, body) =
        send_raw_http(&fix.state, b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert!(!String::from_utf8(body).unwrap().contains("class=note"));
}

#[test]
fn link_tracker_ages_last_heard_and_prunes_authors_after_24h() {
    use lantern::ops_hub::{AUTHOR_WINDOW, HubLinkTracker, RadioLink};
    use std::time::{Duration, Instant};
    let t0 = Instant::now();
    let mut tr = HubLinkTracker::new(RadioLink::Starting);
    let v = tr.view(t0);
    assert_eq!(
        (v.radio, v.last_heard_secs, v.people_today),
        (RadioLink::Starting, None, 0)
    );

    tr.set_radio(RadioLink::Up);
    tr.note_heard(t0);
    tr.note_author(t0, PeerId::from_label("ana"));
    tr.note_author(t0 + Duration::from_secs(60), PeerId::from_label("bo"));
    tr.note_author(t0 + Duration::from_secs(90), PeerId::from_label("ana")); // same person
    let v = tr.view(t0 + Duration::from_secs(150));
    assert_eq!(
        (v.radio, v.last_heard_secs, v.people_today),
        (RadioLink::Up, Some(150), 2)
    );

    // 24 h after ana's last update she drops out; bo (earlier) already has.
    let v = tr.view(t0 + Duration::from_secs(90) + AUTHOR_WINDOW);
    assert_eq!(v.people_today, 0);
    let mut tr2 = tr.clone();
    tr2.note_author(
        t0 + AUTHOR_WINDOW + Duration::from_secs(61),
        PeerId::from_label("carol"),
    );
    assert_eq!(
        tr2.view(t0 + AUTHOR_WINDOW + Duration::from_secs(61))
            .people_today,
        2
    );
}

#[test]
fn status_chips_use_plain_language_for_every_radio_state() {
    use lantern::ops_hub::{HubStatusView, RadioLink, render_status_chips};
    let chips = |radio, last_heard_secs, people_today| {
        render_status_chips(&HubStatusView {
            radio,
            last_heard_secs,
            people_today,
        })
    };
    assert_eq!(chips(RadioLink::NotConfigured, None, 0), "Wi-Fi only");
    let up = chips(RadioLink::Up, Some(125), 3);
    assert!(up.contains("Radio connected") && up.contains("Heard from mesh 2 min ago"));
    assert!(up.contains("Updates from 3 people today"), "{up}");
    assert!(chips(RadioLink::Up, Some(5), 1).contains("just now"));
    assert!(chips(RadioLink::Up, Some(5), 1).contains("Updates from 1 person today"));
    let starting = chips(RadioLink::Starting, None, 0);
    assert!(starting.contains("Radio starting") && starting.contains("No mesh messages yet"));
    let silent = chips(RadioLink::NoAnswer, None, 0);
    assert!(silent.contains("Radio not answering") && silent.contains("press its reset button"));
    let down = chips(RadioLink::Down, Some(7_200), 0);
    assert!(down.contains("Radio offline") && down.contains("Your posts are saved here"));
    assert!(down.contains("Heard from mesh 2 h ago"), "{down}");
}

#[tokio::test]
async fn hub_counts_only_verified_network_authors_and_shows_chips() {
    use lantern_meshcore::meshcore::MeshCoreEvent;
    use std::time::Instant;
    let fix = spawn_test_hub("chips", 50.0).await;
    let (_, _, body) =
        send_raw_http(&fix.state, b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert!(
        String::from_utf8(body)
            .unwrap()
            .contains("<p class=stl>Wi-Fi only</p>")
    );

    {
        let mut g = fix.state.lock().unwrap();
        let ch = g.runtime.state.config.channel_id;
        let member_tx = |kp: &MaskKeypair| {
            lantern_ops::SignedOpsTxV1::sign(
                kp,
                &ch,
                1,
                1,
                20_500,
                vec![lantern_ops::OpsAtomWire::MemberCheckIn {
                    status: WelfareStatus::Safe,
                    q_code: QCode::NONE,
                    note: String::new(),
                }],
            )
            .unwrap()
            .encode()
            .unwrap()
        };
        let now = Instant::now();
        // Verified member update over the mesh -> heard + 1 person.
        let ok = MeshCoreEvent::RawDataPush {
            last_snr_quarter_db: 20,
            last_rssi_dbm: -80,
            payload: member_tx(&fix.pinner_kp),
        };
        ingest_meshcore_event(&mut g, &ok, Some(0), now).unwrap();
        // Stranger's validly signed update is rejected by the engine -> not counted.
        let stranger = MaskKeypair::generate(&mut ChaCha20Rng::seed_from_u64(7));
        let bad = MeshCoreEvent::RawDataPush {
            last_snr_quarter_db: 20,
            last_rssi_dbm: -80,
            payload: member_tx(&stranger),
        };
        ingest_meshcore_event(&mut g, &bad, Some(0), now).unwrap();
        g.link.set_radio(lantern::ops_hub::RadioLink::Up);
        let v = g.link.view(now);
        assert_eq!((v.last_heard_secs, v.people_today), (Some(0), 1));
    }
    let (_, _, body) =
        send_raw_http(&fix.state, b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    let html = String::from_utf8(body).unwrap();
    assert!(html.contains("Radio connected"), "{html}");
    assert!(html.contains("Heard from mesh just now"), "{html}");
    assert!(html.contains("Updates from 1 person today"), "{html}");
}

#[tokio::test]
async fn lantern_warm_hearth_css_nightingale_rose_and_budgeted_populated_index() {
    let fix = spawn_test_hub("lantern-theme", 80.0).await;

    // 1. Every palette in both brightnesses + Cache-Control: no-cache. Cabin light is the default
    //    (`:root`), and the original Lantern dark colours are kept as `lantern dark`.
    let (css_st, css_hdrs, css_body) = send_raw_http(
        &fix.state,
        b"GET /s.css HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    assert_eq!(css_st, 200);
    assert!(
        css_hdrs.contains("Cache-Control: no-cache"),
        "expected no-cache on /s.css: {css_hdrs}"
    );
    let css = String::from_utf8(css_body).unwrap();
    for needle in [
        ":root{--bg:#fbf7f0;",
        "--a:#9e2b25;",
        "html.cabin.dark{",
        "html.lantern{",
        "html.lantern.dark{--bg:#14110f;--t:#f7f1e8;--m:#b0a394;",
        "--a:#f97316;",
        "html.maple{",
        "html.maple.dark{",
        "html.dark{color-scheme:dark}",
        "@media print",
    ] {
        assert!(css.contains(needle), "missing {needle} in /s.css: {css}");
    }

    // 2. Zero-gap Nightingale Rose -> center hub shows 00 DEFICITS in glacier blue (#38bdf8).
    let (svg0_st, _, svg0_body) = send_raw_http(
        &fix.state,
        b"GET /radar.svg?t=dark HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    assert_eq!(svg0_st, 200);
    let svg0 = String::from_utf8(svg0_body).unwrap();
    assert!(!svg0.to_ascii_lowercase().contains("<script"));
    assert!(
        svg0.contains("fill=\"#38bdf8\" font-size=\"17\" font-weight=\"800\">0</text>"),
        "zero-gap hub must render 0 in #38bdf8: {svg0}"
    );

    // 3. Populate board with deficit (MED: 3 needs, 1 offer -> -2), surplus (PWR: 1 need, 3 offers -> +2),
    //    balanced (H2O: 1 need, 1 offer -> OK), plus a check-in and bulletin.
    post_board(&fix, "need", "med", "Insulin+cooler").await;
    post_board(&fix, "need", "med", "Pediatric+inhaler").await;
    post_board(&fix, "need", "med", "First+aid+gauze").await;
    post_board(&fix, "offer", "med", "Spare+epipen+at+hall").await;
    post_board(&fix, "need", "pwr", "CPAP+battery").await;
    post_board(&fix, "offer", "pwr", "Solar+USB+bank").await;
    post_board(&fix, "offer", "pwr", "Inverter+12V").await;
    post_board(&fix, "offer", "pwr", "Generator+share").await;
    post_board(&fix, "need", "h2o", "20L+potable+water").await;
    post_board(&fix, "offer", "h2o", "Boil+station+open").await;
    hub_publish_bulletin(&fix, "Warming centre open at Civic Hall until 22:00");

    let (svg_st, _, svg_body) = send_raw_http(
        &fix.state,
        b"GET /radar.svg?t=dark HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    assert_eq!(svg_st, 200);
    let svg = String::from_utf8(svg_body).unwrap();
    let (_, _, svg_repeat) = send_raw_http(
        &fix.state,
        b"GET /radar.svg?t=dark HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    assert_eq!(
        svg.as_bytes(),
        svg_repeat.as_slice(),
        "SVG must be deterministic"
    );
    assert!(!svg.to_ascii_lowercase().contains("<script"));
    for needle in [
        "fill=\"#14110f\"",
        "fill=\"#38322c\"",
        "fill=\"#f97316\"",
        "fill=\"#fb923c\"",
        "fill=\"#1a5c78\" stroke=\"#38bdf8\"",
        "fill=\"#38bdf8\"",
        "fill=\"#fdba74\"",
        "fill=\"#7dd3fc\"",
        "fill=\"#9c8f81\"",
        ">Medical</text>",
        ">-2</text>",
        ">Power</text>",
        ">+2</text>",
        ">Water</text>",
        "fill=\"#f97316\" font-size=\"17\" font-weight=\"800\">2</text>",
        ">SHORT</text>",
        ">URGENT</text>",
        ">GAP</text>",
        ">SURPLUS</text>",
    ] {
        assert!(
            svg.contains(needle),
            "missing {needle} in /radar.svg: {svg}"
        );
    }

    // 4. Populated first load stays inside the wire budget, zero-JS, CSP default-src 'none', Lantern branded.
    let (idx_st, idx_hdrs, idx_body) =
        send_raw_http(&fix.state, b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert_eq!(idx_st, 200);
    assert!(
        idx_hdrs.contains("Content-Security-Policy: default-src 'none'"),
        "missing zero-JS CSP: {idx_hdrs}"
    );
    let first_load = first_load_wire_bytes(&fix.state).await;
    assert!(
        first_load <= FIRST_LOAD_BUDGET_BYTES,
        "populated first load is {first_load} B"
    );
    let html = String::from_utf8(idx_body).unwrap();
    assert!(!html.to_ascii_lowercase().contains("<script"));
    assert!(html.contains("<title>Lantern</title>"), "{html}");
    assert!(html.contains("class=brand"), "{html}");
    // The chart moved to /rose, reached from the menu with the other pages.
    assert!(!html.contains("/radar.svg"), "{html}");
    assert!(html.contains("<a class=mn href=/menu>Menu</a>"), "{html}");
    let (_, _, menu) =
        send_raw_http(&fix.state, b"GET /menu HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    let menu = String::from_utf8(menu).unwrap();
    assert!(
        menu.contains("<a href=/rose>") && menu.contains("<a href=/info>"),
        "{menu}"
    );
    let (_, _, rose) =
        send_raw_http(&fix.state, b"GET /rose HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    let rose = String::from_utf8(rose).unwrap();
    assert!(
        rose.contains("<h1>Needs vs. offers</h1>") && rose.contains("/radar.svg?t=light"),
        "{rose}"
    );
    assert!(!html.to_ascii_lowercase().contains("county"), "{html}");
}

#[tokio::test]
async fn info_pack_streaming_tamper_and_c6_quarantine_end_to_end() {
    use lantern::pack::{PACK_MANIFEST_KIND, build_pack_manifest_from_dir};

    // 1. Empty --blob-dir: GET /info still renders baked core guides (zero JS, no QR, Canada provenance).
    let fix_empty = spawn_test_hub("info-empty", 50.0).await;
    {
        fix_empty.state.lock().unwrap().config.blob_dir = None;
    }
    let (st, hdrs, body) = send_raw_http(
        &fix_empty.state,
        b"GET /info HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    assert_eq!(st, 200);
    assert!(hdrs.contains("Content-Security-Policy: default-src 'none'"));
    let empty_html = String::from_utf8(body).unwrap();
    assert!(!empty_html.to_ascii_lowercase().contains("<script"));
    assert!(empty_html.contains("Offline Basics (Built-In)"));
    assert!(empty_html.contains("Lantern"));
    assert!(empty_html.contains("Public Safety Canada"));
    assert!(empty_html.contains("Canadian Red Cross"));

    // 2. Build a pack directory with an app (.apk) and radio firmware (.uf2), pin the manifest (1 PinBlob).
    let fix = spawn_test_hub("info-pack", 50.0).await;
    let apk_bytes = [0x50u8, 0x4b, 0x03, 0x04, 0xaa, 0xbb, 0xcc, 0xdd].repeat(4096); // 32 KiB (>1 chunk)
    let uf2_bytes = b"UF2\nmeshcore-wio-l1-pro-firmware-test-image".to_vec();
    fs::write(fix.blob_dir.join("lantern-android.apk"), &apk_bytes).unwrap();
    fs::write(fix.blob_dir.join("wio-l1-pro.uf2"), &uf2_bytes).unwrap();

    let built = build_pack_manifest_from_dir(&fix.blob_dir, "Pine Ridge Winter Pack").unwrap();
    assert_eq!(built.manifest.items.len(), 2);
    let apk_item = built
        .manifest
        .items
        .iter()
        .find(|i| i.filename == "lantern-android.apk")
        .unwrap();

    // Dana (sole pinner) pins the single manifest PinBlob (1 sync record covers the whole pack).
    {
        let mut g = fix.state.lock().unwrap();
        let ch_id = g.runtime.state.config.channel_id;
        let pin_atom = OpsAtom::PinBlob {
            blob_hash: built.manifest_hash,
            size: built.manifest_bytes_len as u32,
            kind: PACK_MANIFEST_KIND,
            filename: built.manifest_filename.clone(),
        };
        let wire_atoms = vec![lantern_ops::OpsAtomWire::from(&pin_atom)];
        let tx = lantern_ops::SignedOpsTxV1::sign(&fix.pinner_kp, &ch_id, 1, 1, 20_500, wire_atoms)
            .unwrap();
        g.runtime
            .drive_event_with_persist(
                OpsEvent::ReceiveOpsBatch {
                    carrier: fix.pinner_id,
                    carrier_sig_valid: true,
                    ops: vec![tx],
                },
                |_| Ok(()),
            )
            .unwrap();
    }

    // 3. GET /info renders the grouped pack sections and download links.
    let (st_info, _, info_body) =
        send_raw_http(&fix.state, b"GET /info HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert_eq!(st_info, 200);
    let info_html = String::from_utf8(info_body).unwrap();
    assert!(info_html.contains("Pine Ridge Winter Pack"), "{info_html}");
    assert!(info_html.contains("Apps"), "{info_html}");
    assert!(info_html.contains("Radio Firmware"), "{info_html}");
    assert!(info_html.contains(&apk_item.blake3.to_hex()), "{info_html}");

    // 4. GET /blob/<child_hash> streams exact 32 KiB bytes (both cache miss and cache hit).
    let req_apk = format!(
        "GET /blob/{} HTTP/1.1\r\nHost: localhost\r\n\r\n",
        apk_item.blake3.to_hex()
    );
    let (st1, hdr1, body1) = send_raw_http(&fix.state, req_apk.as_bytes()).await;
    assert_eq!(st1, 200);
    assert!(hdr1.contains("X-Content-Type-Options: nosniff"));
    assert_eq!(body1, apk_bytes);

    let (st2, _, body2) = send_raw_http(&fix.state, req_apk.as_bytes()).await;
    assert_eq!(st2, 200);
    assert_eq!(body2, apk_bytes);

    // 5. Tamper with child file on disk -> 403 Forbidden (cache invalidated by len/mtime, BLAKE3 fails).
    let mut tampered = apk_bytes.clone();
    tampered.push(0xff);
    fs::write(fix.blob_dir.join("lantern-android.apk"), &tampered).unwrap();
    let (st_tamper, _, body_tamper) = send_raw_http(&fix.state, req_apk.as_bytes()).await;
    assert_eq!(st_tamper, 403);
    assert!(String::from_utf8_lossy(&body_tamper).contains("BLAKE3 digest mismatch"));

    // Restore valid bytes on disk before testing C6 pinner revocation.
    fs::write(fix.blob_dir.join("lantern-android.apk"), &apk_bytes).unwrap();
    let (st_restored, _, _) = send_raw_http(&fix.state, req_apk.as_bytes()).await;
    assert_eq!(st_restored, 200);

    // 6. C6 Quarantine: block Dana (the manifest pinner) -> child blob returns 403 & vanishes from /info.
    {
        let mut g = fix.state.lock().unwrap();
        g.runtime
            .drive_event_with_persist(
                OpsEvent::BlockPeer {
                    peer: fix.pinner_id,
                },
                |_| Ok(()),
            )
            .unwrap();
    }
    let (st_q, _, body_q) = send_raw_http(&fix.state, req_apk.as_bytes()).await;
    assert_eq!(st_q, 403);
    assert!(String::from_utf8_lossy(&body_q).contains("quarantined"));

    let (st_info_q, _, info_q_body) =
        send_raw_http(&fix.state, b"GET /info HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert_eq!(st_info_q, 200);
    let info_q_html = String::from_utf8(info_q_body).unwrap();
    assert!(
        !info_q_html.contains("Pine Ridge Winter Pack"),
        "{info_q_html}"
    );
    assert!(
        !info_q_html.contains(&apk_item.blake3.to_hex()),
        "{info_q_html}"
    );
    // Baked core remains available even when a coordinator's pack is quarantined.
    assert!(info_q_html.contains("Offline Basics (Built-In)"));
}

#[tokio::test]
async fn hub_negotiates_gzip_caches_versioned_css_and_rejects_bad_filters() {
    let fix = spawn_test_hub("wire", 80.0).await;
    post_board(&fix, "need", "h2o", "Need+water").await;
    post_board(&fix, "offer", "pwr", "Solar+bank").await;

    // gzip only when offered (and not refused with q=0); identity otherwise.
    for (accept, want_gzip) in [
        ("Accept-Encoding: gzip, deflate\r\n", true),
        ("Accept-Encoding: br;q=1.0, GZIP;q=0.5\r\n", true),
        ("Accept-Encoding: gzip;q=0\r\n", false),
        ("Accept-Encoding: identity\r\n", false),
        ("", false),
    ] {
        let req = format!("GET / HTTP/1.1\r\nHost: localhost\r\n{accept}\r\n");
        let (st, hdrs, body) = send_raw_http(&fix.state, req.as_bytes()).await;
        assert_eq!(st, 200);
        assert_eq!(
            hdrs.contains("Content-Encoding: gzip"),
            want_gzip,
            "{accept:?}: {hdrs}"
        );
        assert_eq!(body.starts_with(&[0x1f, 0x8b]), want_gzip, "{accept:?}");
        assert!(
            hdrs.contains("Vary: Accept-Encoding") == want_gzip,
            "{hdrs}"
        );
    }

    // The page links a content-hashed stylesheet that may be cached forever.
    let (_, _, html) =
        send_raw_http(&fix.state, b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    let html = String::from_utf8(html).unwrap();
    let at = html.find("href=\"/s.css?v=").unwrap() + 6;
    let href = &html[at..at + html[at..].find('"').unwrap()];
    let (st, hdrs, _) = send_raw_http(
        &fix.state,
        format!("GET {href} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes(),
    )
    .await;
    assert_eq!(st, 200);
    assert!(
        hdrs.contains("Cache-Control: public, max-age=31536000, immutable"),
        "{hdrs}"
    );
    let (_, stale, _) = send_raw_http(
        &fix.state,
        b"GET /s.css?v=0000000000 HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    assert!(stale.contains("Cache-Control: no-cache"), "{stale}");

    // The small logo is served as JPEG.
    let (st, hdrs, logo) = send_raw_http(
        &fix.state,
        b"GET /logo.jpg HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    assert_eq!(st, 200);
    assert!(hdrs.contains("Content-Type: image/jpeg"));
    assert!(logo.len() < 4_096, "logo is {} B", logo.len());

    // Filtered pages, and strict 400s for unknown filter values.
    let (st, _, needs) = send_raw_http(
        &fix.state,
        b"GET /board?k=need HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    assert_eq!(st, 200);
    let needs = String::from_utf8(needs).unwrap();
    assert!(
        needs.contains("Need water") && !needs.contains("Solar bank"),
        "{needs}"
    );
    assert!(
        needs.contains("<a class=on href=\"/board?k=need\">Needs 1</a>"),
        "{needs}"
    );
    for bad in ["/board?k=all", "/roll?s=dead"] {
        let (st, _, _) = send_raw_http(
            &fix.state,
            format!("GET {bad} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes(),
        )
        .await;
        assert_eq!(st, 400, "{bad}");
    }
    let (st, _, roll) = send_raw_http(
        &fix.state,
        b"GET /roll?q=nobody HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    assert_eq!(st, 200);
    assert!(
        String::from_utf8(roll)
            .unwrap()
            .contains("No check-ins yet.")
    );
}

/// `name=value` of a `Set-Cookie` header for `name`, if present.
fn set_cookie_value(hdrs: &str, name: &str) -> Option<String> {
    hdrs.lines()
        .filter_map(|l| l.strip_prefix("Set-Cookie: "))
        .find(|v| v.starts_with(&format!("{name}=")))
        .map(|v| v.split(';').next().unwrap().to_string())
}

async fn get_as(fix: &TestHubFixture, path: &str, cookie: Option<&str>) -> (u16, String, String) {
    let cookie_hdr = cookie
        .map(|c| format!("Cookie: {c}\r\n"))
        .unwrap_or_default();
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n{cookie_hdr}\r\n");
    let (st, hdrs, body) = send_raw_http(&fix.state, req.as_bytes()).await;
    (st, hdrs, String::from_utf8(body).unwrap())
}

async fn post_as(
    fix: &TestHubFixture,
    path: &str,
    form: &str,
    cookie: Option<&str>,
) -> (u16, String) {
    let cookie_hdr = cookie
        .map(|c| format!("Cookie: {c}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\n{cookie_hdr}Content-Length: {}\r\n\r\n{form}",
        form.len()
    );
    let (st, hdrs, _) = send_raw_http(&fix.state, req.as_bytes()).await;
    (st, hdrs)
}

/// The `k` value of the first Close button on a page, if any.
fn first_close_key(html: &str) -> Option<String> {
    let at = html.find("form=cl name=k value=\"")? + "form=cl name=k value=\"".len();
    Some(html[at..at + html[at..].find('"')?].to_string())
}

fn lifecycle_of(fix: &TestHubFixture, body: &str) -> PostLifecycleView {
    let g = fix.state.lock().unwrap();
    g.runtime
        .project_view()
        .board_sorted
        .iter()
        .find(|p| p.body == body)
        .unwrap_or_else(|| panic!("post {body} missing"))
        .lifecycle
        .clone()
}

#[tokio::test]
async fn guests_close_only_their_own_posts_and_desk_closes_mesh_posts() {
    let fix = spawn_test_hub("access", 500.0).await;
    let pin = lantern::hub_access::DeskPin::parse("ABCD-EFGH").unwrap();
    fix.state.lock().unwrap().desk = lantern::hub_access::DeskAccess::new(Some(pin));
    let csrf = fix.csrf.clone();

    // A guest's first post mints their browser cookie.
    let (st, hdrs) = post_as(
        &fix,
        "/post",
        &format!("csrf={csrf}&kind=need&code=h2o&text=Water+for+Ana"),
        None,
    )
    .await;
    assert_eq!(st, 303);
    let ana = set_cookie_value(&hdrs, "bf_id").expect("browser cookie minted");
    assert!(hdrs.contains("HttpOnly; SameSite=Lax"), "{hdrs}");
    // Posting again from the same browser does not mint a new identity.
    let (_, hdrs2) = post_as(
        &fix,
        "/post",
        &format!("csrf={csrf}&kind=offer&code=pwr&text=Ana+has+a+charger"),
        Some(&ana),
    )
    .await;
    assert!(set_cookie_value(&hdrs2, "bf_id").is_none(), "{hdrs2}");

    // A member's post arrives over the mesh (not authored by this Hub).
    {
        let mut g = fix.state.lock().unwrap();
        let ch_id = g.runtime.state.config.channel_id;
        let (slot, slot_inc, slot_seq) = g.runtime.state.select_post_slot(fix.pinner_id);
        let atom = OpsAtom::OpenPost {
            slot,
            slot_inc,
            slot_seq,
            post_kind: PostKind::Need,
            q_code: QCode::Med,
            body: "Mesh insulin".into(),
        };
        let tx = lantern_ops::SignedOpsTxV1::sign(
            &fix.pinner_kp,
            &ch_id,
            1,
            1,
            20_500,
            vec![lantern_ops::OpsAtomWire::from(&atom)],
        )
        .unwrap();
        g.runtime
            .drive_event_with_persist(
                OpsEvent::ReceiveOpsBatch {
                    carrier: fix.pinner_id,
                    carrier_sig_valid: true,
                    ops: vec![tx],
                },
                |_| Ok(()),
            )
            .unwrap();
    }

    // Anonymous visitors see no Close buttons; Ana sees Close on her two posts only.
    let (_, _, anon) = get_as(&fix, "/board", None).await;
    assert!(!anon.contains("form=cl name=k"), "{anon}");
    // Only the mesh post names where it came from; this Hub's own posts don't.
    assert_eq!(anon.matches("<span class=meta>From ").count(), 1, "{anon}");
    let (_, _, mine) = get_as(&fix, "/board?k=need", Some(&ana)).await;
    assert_eq!(
        mine.matches(">Close my post</button>").count(),
        1,
        "only Water for Ana: {mine}"
    );
    assert!(mine.contains("Mesh insulin"));
    let ana_key = first_close_key(&mine).unwrap();
    let ana_csrf = mine
        .split("name=csrf value=\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("ana guest csrf")
        .to_string();

    // Find the mesh post's close key from a desk view later; first prove guests can't use it.
    let mesh_key = {
        let g = fix.state.lock().unwrap();
        let p = g
            .runtime
            .project_view()
            .board_sorted
            .into_iter()
            .find(|p| p.body == "Mesh insulin")
            .unwrap();
        format!(
            "{}:{}:{}:{}",
            hex::encode(&p.key.author.0[..8]),
            p.key.slot,
            p.slot_inc,
            p.slot_seq
        )
    };
    let stranger = "bf_id=00112233445566778899aabbccddeeff";
    for (cookie, key) in [
        (None, &ana_key),
        (Some(stranger), &ana_key),
        (Some(ana.as_str()), &mesh_key),
    ] {
        let (st, _) = post_as(&fix, "/close", &format!("csrf={ana_csrf}&k={key}"), cookie).await;
        assert_eq!(st, 403, "{cookie:?} closing {key}");
    }
    assert_eq!(lifecycle_of(&fix, "Water for Ana"), PostLifecycleView::Open);
    assert_eq!(lifecycle_of(&fix, "Mesh insulin"), PostLifecycleView::Open);

    // Ana closes her own post using her bf_id-bound CSRF token.
    let (st, _) = post_as(
        &fix,
        "/close",
        &format!("csrf={ana_csrf}&k={ana_key}"),
        Some(&ana),
    )
    .await;
    assert_eq!(st, 303);
    assert_eq!(
        lifecycle_of(&fix, "Water for Ana"),
        PostLifecycleView::Closed
    );

    // Desk: wrong PIN, then right PIN.
    let (st, hdrs) = post_as(
        &fix,
        "/desk/login",
        &format!("csrf={csrf}&pin=ZZZZ-ZZZZ"),
        None,
    )
    .await;
    assert_eq!(st, 303);
    assert!(hdrs.contains("Location: /desk?e=pin"), "{hdrs}");
    let (_, _, page) = get_as(&fix, "/desk?e=pin", None).await;
    assert!(page.contains("That PIN didn&#39;t work"), "{page}");
    let (st, hdrs) = post_as(
        &fix,
        "/desk/login",
        &format!("csrf={csrf}&pin=abcd+efgh"),
        None,
    )
    .await;
    assert_eq!(st, 303);
    let desk = set_cookie_value(&hdrs, "bf_desk").expect("desk session cookie");
    assert!(hdrs.contains("HttpOnly; SameSite=Strict"), "{hdrs}");

    let (_, _, desk_board) = get_as(&fix, "/board", Some(&desk)).await;
    let desk_csrf = desk_board
        .split("name=csrf value=\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("desk csrf")
        .to_string();
    assert!(
        desk_board.contains(
            "<div class=dbar><span>● Staff desk</span><a href=/desk>Desk tools</a></div>"
        ),
        "{desk_board}"
    );
    assert!(
        desk_board.contains(&format!("value=\"{mesh_key}\">Close</button>")),
        "{desk_board}"
    );
    let (st, _) = post_as(
        &fix,
        "/close",
        &format!("csrf={desk_csrf}&k={mesh_key}"),
        Some(&desk),
    )
    .await;
    assert_eq!(st, 303);
    assert_eq!(
        lifecycle_of(&fix, "Mesh insulin"),
        PostLifecycleView::Closed
    );

    // Signing out revokes the session server-side, not just in the browser.
    let (st, hdrs) = post_as(
        &fix,
        "/desk/logout",
        &format!("csrf={desk_csrf}"),
        Some(&desk),
    )
    .await;
    assert_eq!(st, 303);
    assert!(
        hdrs.contains("Set-Cookie: bf_desk=; Path=/; Max-Age=0"),
        "{hdrs}"
    );
    let (_, _, after) = get_as(&fix, "/", Some(&desk)).await;
    assert!(!after.contains("class=dbar"), "{after}");
    let (_, _, menu) = get_as(&fix, "/menu", Some(&desk)).await;
    assert!(menu.contains("<a href=/desk>Staff desk<small>"), "{menu}");

    // Five wrong PINs lock this device out, even for the right PIN.
    for _ in 0..5 {
        post_as(
            &fix,
            "/desk/login",
            &format!("csrf={csrf}&pin=ZZZZZZZZ"),
            None,
        )
        .await;
    }
    let (_, hdrs) = post_as(
        &fix,
        "/desk/login",
        &format!("csrf={csrf}&pin=ABCDEFGH"),
        None,
    )
    .await;
    assert!(hdrs.contains("Location: /desk?e=locked"), "{hdrs}");
    assert!(set_cookie_value(&hdrs, "bf_desk").is_none());

    // CSRF still applies to desk forms; bad notices are rejected.
    let (st, _) = post_as(&fix, "/desk/login", "pin=ABCDEFGH", None).await;
    assert_eq!(st, 403);
    let (st, _, _) = get_as(&fix, "/desk?e=nope", None).await;
    assert_eq!(st, 400);
}

#[tokio::test]
async fn desk_page_states_what_desk_mode_can_close() {
    let fix = spawn_test_hub("desk-scope", 500.0).await;
    let pin = lantern::hub_access::DeskPin::parse("ABCD-EFGH").unwrap();
    fix.state.lock().unwrap().desk = lantern::hub_access::DeskAccess::new(Some(pin));
    let (_, hdrs) = post_as(
        &fix,
        "/desk/login",
        &format!("csrf={}&pin=ABCDEFGH", fix.csrf),
        None,
    )
    .await;
    let desk = set_cookie_value(&hdrs, "bf_desk").expect("desk session");

    let set_coordinator = |on: bool| {
        let mut g = fix.state.lock().unwrap();
        let cfg = &g.runtime.state.config;
        let (me, members, hub_relays) = (cfg.self_id, cfg.members.clone(), cfg.hub_relays.clone());
        let mut coordinators = cfg.coordinators.clone();
        if on {
            coordinators.insert(me);
        } else {
            coordinators.remove(&me);
        }
        g.runtime
            .drive_event_with_persist(
                OpsEvent::ConfigureRoster {
                    members,
                    coordinators,
                    hub_relays,
                },
                |_| Ok(()),
            )
            .unwrap();
    };
    set_coordinator(true);
    let (_, _, page) = get_as(&fix, "/desk", Some(&desk)).await;
    assert!(
        page.contains("You can close any post on the board."),
        "{page}"
    );
    set_coordinator(false);
    let (_, _, page) = get_as(&fix, "/desk", Some(&desk)).await;
    assert!(
        page.contains("You can close any post made at this Hub")
            && page.contains("isn&#39;t a coordinator"),
        "{page}"
    );
}

#[tokio::test]
async fn desk_page_explains_when_desk_mode_is_off() {
    let fix = spawn_test_hub("desk-off", 50.0).await;
    let (st, _, page) = get_as(&fix, "/desk", None).await;
    assert_eq!(st, 200);
    assert!(
        page.contains("Desk mode isn&#39;t set up on this Hub"),
        "{page}"
    );
    for path in ["/", "/menu"] {
        let (_, _, page) = get_as(&fix, path, None).await;
        assert!(
            !page.contains("href=/desk"),
            "no desk link without a PIN on {path}: {page}"
        );
    }
    let (st, hdrs) = post_as(
        &fix,
        "/desk/login",
        &format!("csrf={}&pin=ABCDEFGH", fix.csrf),
        None,
    )
    .await;
    assert_eq!(st, 303);
    assert!(set_cookie_value(&hdrs, "bf_desk").is_none());
}

/// `(handle, status)` of every Roll Call row, sorted for stable comparison.
fn roll_rows(fix: &TestHubFixture) -> Vec<(String, WelfareStatus)> {
    let g = fix.state.lock().unwrap();
    let mut rows: Vec<_> = g
        .runtime
        .project_view()
        .roll_call_sorted
        .iter()
        .map(|r| (r.handle.clone(), r.status))
        .collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    rows
}

async fn checkin_as(
    fix: &TestHubFixture,
    cookie: Option<&str>,
    handle: &str,
    status: &str,
) -> Option<String> {
    let form = format!("csrf={}&handle={handle}&status={status}&note=", fix.csrf);
    let (st, hdrs) = post_as(fix, "/checkin", &form, cookie).await;
    assert_eq!(st, 303, "check-in {handle}");
    set_cookie_value(&hdrs, "bf_id")
}

#[tokio::test]
async fn same_browser_same_name_updates_one_row_but_strangers_cannot_overwrite() {
    let fix = spawn_test_hub("one-row", 500.0).await;

    // Ana checks in for help, then (same phone, name typed differently) says she is safe.
    let ana = checkin_as(&fix, None, "Ana+Diaz", "help")
        .await
        .expect("cookie minted");
    assert_eq!(
        checkin_as(&fix, Some(&ana), "+ana++DIAZ+", "safe").await,
        None,
        "no new cookie"
    );
    assert_eq!(
        roll_rows(&fix),
        vec![(" ana  DIAZ ".trim().to_string(), WelfareStatus::Safe)]
    );

    // Someone else typing "Ana Diaz" on their own phone gets a separate row: they can never
    // silently replace Ana's status.
    checkin_as(
        &fix,
        Some("bf_id=00112233445566778899aabbccddeeff"),
        "Ana+Diaz",
        "away",
    )
    .await;
    // A visitor with no cookie at all also gets a separate row.
    checkin_as(&fix, None, "Ana+Diaz", "help").await;
    // Ana checks in her grandfather from her phone: different name, separate row.
    checkin_as(&fix, Some(&ana), "Grandpa+Joe", "help").await;
    let rows = roll_rows(&fix);
    assert_eq!(rows.len(), 4, "{rows:?}");
    assert_eq!(
        rows.iter().filter(|r| r.1 == WelfareStatus::Help).count(),
        2,
        "{rows:?}"
    );

    // Ana's next update still lands on her own row.
    checkin_as(&fix, Some(&ana), "ana+diaz", "help").await;
    let rows = roll_rows(&fix);
    assert_eq!(rows.len(), 4, "{rows:?}");
    assert!(
        rows.contains(&("ana diaz".to_string(), WelfareStatus::Help)),
        "{rows:?}"
    );
}

/// Simulate a Hub restart: the vault (committed rows) survives, process memory does not.
/// With `reload`, the restarted Hub reads its saved guest-row file like `lantern` does.
fn restart_hub(fix: &TestHubFixture, vault: &std::path::Path, reload: bool) {
    let mut g = fix.state.lock().unwrap();
    g.guest_rows = GuestRows::default();
    g.post_owners = PostOwners::default();
    if reload {
        g.persist_ownership_next_to(vault)
            .expect("reload ownership tables");
    }
}

#[tokio::test]
async fn guest_rows_survive_a_restart_through_the_saved_file() {
    let fix = spawn_test_hub("rows-restart", 500.0).await;
    let vault = fix.blob_dir.join("hub.enc");
    let path = fix.blob_dir.join("hub.enc.guests");
    fix.state
        .lock()
        .unwrap()
        .persist_ownership_next_to(&vault)
        .expect("no files yet is fine");

    let ana = checkin_as(&fix, None, "Ana", "help")
        .await
        .expect("cookie minted");
    {
        let mut g = fix.state.lock().unwrap();
        ingest_stock_radio_ops_text_as(&mut g, "golden", Some("pk:b2b2b2b2"), "HELP at door")
            .unwrap();
    }
    let saved = fs::read_to_string(&path).expect("saved after check-in");
    assert!(
        !saved.contains("ana") && !saved.contains(ana.trim_start_matches("bf_id=")),
        "no plaintext name or cookie: {saved}"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    restart_hub(&fix, &vault, true);
    checkin_as(&fix, Some(&ana), "Ana", "safe").await;
    {
        let mut g = fix.state.lock().unwrap();
        ingest_stock_radio_ops_text_as(&mut g, "golden", Some("pk:b2b2b2b2"), "SAFE ok").unwrap();
    }
    assert_eq!(
        roll_rows(&fix),
        vec![
            ("Ana".to_string(), WelfareStatus::Safe),
            ("golden".to_string(), WelfareStatus::Safe)
        ],
        "both updated their own rows after the restart"
    );

    // Control: a restart that forgets the table gives Ana a second row (the bug this fixes).
    restart_hub(&fix, &vault, false);
    checkin_as(&fix, Some(&ana), "Ana", "help").await;
    assert_eq!(roll_rows(&fix).len(), 3, "{:?}", roll_rows(&fix));
}

#[tokio::test]
async fn unreadable_guest_row_file_stops_the_hub_instead_of_guessing() {
    let fix = spawn_test_hub("rows-corrupt", 500.0).await;
    let vault = fix.blob_dir.join("hub.enc");
    for (ext, bad) in [
        ("guests", "lantern-guest-rows v1\n0 1 2 b nothex 616e61\n"),
        ("posts", "lantern-post-owners v1\n0 1 2 nothex\n"),
    ] {
        let path = fix.blob_dir.join(format!("hub.enc.{ext}"));
        fs::write(&path, bad).unwrap();
        let err = fix
            .state
            .lock()
            .unwrap()
            .persist_ownership_next_to(&vault)
            .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains(&format!("hub.enc.{ext}"))
                && msg.contains("line 2")
                && msg.contains("delete it to start fresh"),
            "{msg}"
        );
        fs::remove_file(&path).unwrap();
    }
}

#[tokio::test]
async fn guests_can_still_close_their_own_posts_after_a_restart() {
    let fix = spawn_test_hub("posts-restart", 500.0).await;
    let vault = fix.blob_dir.join("hub.enc");
    fix.state
        .lock()
        .unwrap()
        .persist_ownership_next_to(&vault)
        .unwrap();
    let csrf = fix.csrf.clone();
    let (_, hdrs) = post_as(
        &fix,
        "/post",
        &format!("csrf={csrf}&kind=need&code=h2o&text=Water+for+Ana"),
        None,
    )
    .await;
    let ana = set_cookie_value(&hdrs, "bf_id").expect("cookie minted");
    let saved = fs::read_to_string(fix.blob_dir.join("hub.enc.posts")).expect("saved after post");
    assert!(
        !saved.contains(ana.trim_start_matches("bf_id=")),
        "never the raw cookie: {saved}"
    );

    // Control: a restart that forgets ownership hides Ana's Close button.
    restart_hub(&fix, &vault, false);
    let (_, _, board) = get_as(&fix, "/board", Some(&ana)).await;
    assert_eq!(first_close_key(&board), None);

    restart_hub(&fix, &vault, true);
    let (_, _, board) = get_as(&fix, "/board", Some(&ana)).await;
    let key = first_close_key(&board).expect("Close is back after reload");
    let ana_csrf = board
        .split("name=csrf value=\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("ana csrf after reload")
        .to_string();
    let (_, _, stranger) = get_as(
        &fix,
        "/board",
        Some("bf_id=00112233445566778899aabbccddeeff"),
    )
    .await;
    assert_eq!(
        first_close_key(&stranger),
        None,
        "a stranger still gets no Close"
    );
    let (st, _) = post_as(
        &fix,
        "/close",
        &format!("csrf={ana_csrf}&k={key}"),
        Some(&ana),
    )
    .await;
    assert_eq!(st, 303);
    assert_eq!(
        lifecycle_of(&fix, "Water for Ana"),
        PostLifecycleView::Closed
    );
}

/// Handle currently held in this Hub's guest slot `slot`.
fn guest_slot_handle(fix: &TestHubFixture, slot: u16) -> Option<String> {
    let g = fix.state.lock().unwrap();
    let hub = g.runtime.state.config.self_id;
    g.runtime
        .state
        .committed
        .roll_call
        .get(&SubjectKey::Guest { hub, slot })
        .map(|r| r.handle.clone())
}

#[tokio::test]
async fn evicted_row_is_never_reclaimed_from_its_new_occupant() {
    let fix = spawn_test_hub("evict", 2_000.0).await;
    {
        fix.state
            .lock()
            .unwrap()
            .runtime
            .state
            .config
            .max_guests_per_hub = 32;
    }
    let cap = fix
        .state
        .lock()
        .unwrap()
        .runtime
        .state
        .config
        .max_guests_per_hub;
    let ana = checkin_as(&fix, None, "Ana", "safe").await.unwrap();
    let ana_slot = (0..cap)
        .find(|s| guest_slot_handle(&fix, *s).as_deref() == Some("Ana"))
        .unwrap();
    // Fill every guest slot from other phones; the last one evicts the oldest non-HELP row: Ana's.
    for i in 0..cap {
        checkin_as(&fix, None, &format!("Guest{i}"), "safe").await;
    }
    let occupant = guest_slot_handle(&fix, ana_slot).unwrap();
    assert_eq!(
        occupant,
        format!("Guest{}", cap - 1),
        "Ana's row went to the last guest"
    );

    // Ana returns. Her old slot now belongs to someone else, so it must not be overwritten as
    // hers; the engine's eviction policy picks the oldest remaining non-HELP row instead.
    checkin_as(&fix, Some(&ana), "Ana", "help").await;
    assert_eq!(
        guest_slot_handle(&fix, ana_slot),
        Some(occupant),
        "occupant kept their row"
    );
    let rows = roll_rows(&fix);
    assert!(
        rows.contains(&("Ana".to_string(), WelfareStatus::Help)),
        "{rows:?}"
    );
    assert!(
        !rows.iter().any(|r| r.0 == "Guest0"),
        "oldest non-HELP row evicted: {rows:?}"
    );
    assert_eq!(rows.len(), cap as usize);

    // From now on Ana's updates land on her new row.
    checkin_as(&fix, Some(&ana), "Ana", "safe").await;
    let rows = roll_rows(&fix);
    assert_eq!(rows.iter().filter(|r| r.0 == "Ana").count(), 1, "{rows:?}");
    assert_eq!(rows.len(), cap as usize);
}

#[tokio::test]
async fn radio_senders_update_their_own_row_and_unattributed_text_never_replaces() {
    use lantern_meshcore::meshcore::MeshCoreEvent;
    let fix = spawn_test_hub("radio-rows", 500.0).await;
    let now = std::time::Instant::now();
    let ch = |text: &str| MeshCoreEvent::ChannelMsgRecv {
        channel_idx: 0,
        path_len: 1,
        txt_type: 0,
        timestamp: 1,
        text: text.to_string(),
    };
    let dm = |prefix: [u8; 6], text: &str| MeshCoreEvent::ContactMsgRecv {
        pubkey_prefix: prefix,
        path_len: 1,
        txt_type: 0,
        timestamp: 1,
        text: text.to_string(),
    };
    {
        let mut g = fix.state.lock().unwrap();
        for ev in [
            ch("golden: HELP stuck on roof"),
            ch("golden: SAFE made it to the hall"),
            ch("kestrel: HELP need insulin"),
            ch("HELP unattributed one"),
            ch("HELP unattributed two"),
            dm([1, 2, 3, 4, 5, 6], "HELP trapped"),
            dm([1, 2, 3, 4, 5, 6], "SAFE out now"),
            dm([1, 2, 3, 9, 9, 9], "AWAY at shelter B"),
        ] {
            ingest_meshcore_event(&mut g, &ev, Some(0), now).unwrap();
        }
    }
    let rows = roll_rows(&fix);
    let count = |h: &str| rows.iter().filter(|r| r.0 == h).count();
    // D9 monotonic HELP protection: unauthenticated channel `SAFE` cannot overwrite `golden`'s
    // active `HELP` row (allocates a separate `"golden (radio)"` non-HELP row instead).
    assert_eq!(count("golden"), 1, "{rows:?}");
    assert!(
        rows.contains(&("golden".to_string(), WelfareStatus::Help)),
        "unauthenticated channel SAFE must not erase HELP: {rows:?}"
    );
    assert!(
        rows.contains(&("golden (radio)".to_string(), WelfareStatus::Safe)),
        "{rows:?}"
    );
    assert_eq!(count("kestrel"), 1);
    assert_eq!(
        count("mc-ch0"),
        2,
        "unattributed text never merges: {rows:?}"
    );
    // Same 3-byte display prefix, different full key: two people, two rows.
    assert_eq!(count("mc-010203"), 2, "{rows:?}");
    assert!(
        rows.contains(&("mc-010203".to_string(), WelfareStatus::Safe)),
        "{rows:?}"
    );
    assert!(
        rows.contains(&("mc-010203".to_string(), WelfareStatus::Away)),
        "{rows:?}"
    );
    assert_eq!(rows.len(), 7, "{rows:?}");
}

#[tokio::test]
async fn hub_ingest_signed_tx_and_outbound_tx_sink_deduplicate_replays() {
    use lantern::lantern_vault::{
        LanternVault, LanternVaultPersistence, derive_lantern_session_key_for_test,
        load_lantern_vault_with_session_key_for_test, save_lantern_vault_with_session_key,
    };
    use lantern_ops::{OpsAtomWire, SignedOpsTxV1};

    let mut rng = ChaCha20Rng::seed_from_u64(0x514C_0001);
    let peer_kp = MaskKeypair::generate(&mut rng);
    let peer_id = PeerId::from(peer_kp.public_key());

    let vault_path = std::env::temp_dir().join(format!(
        "bf-ops-hub-sink-persist-{}.enc",
        std::process::id()
    ));
    let _ = fs::remove_file(&vault_path);

    let mut vault = LanternVault::initialize("sink-hub", &mut rng);
    vault.ensure_channel("emergency", &mut rng).unwrap();
    vault.allow_peer("emergency", &peer_id.to_hex()).unwrap();
    let sk = derive_lantern_session_key_for_test("sink-pass", &mut rng).unwrap();
    save_lantern_vault_with_session_key(&vault_path, &sk, &mut vault, &mut rng).unwrap();

    let rt = vault.load_ops_runtime("emergency", 20_500).unwrap();
    let cid = rt.state.config.channel_id;
    let petnames = vault.build_petname_map();
    let cfg = HubConfig::new("127.0.0.1:0".to_string(), None, &mut rng);
    let persistence = Box::new(LanternVaultPersistence {
        vault,
        vault_path: vault_path.clone(),
        session_key: sk,
    });
    let mut hub = HubServerState::new(rt, petnames, cfg, 20_500, Some(persistence));

    let sink_hashes = Arc::new(Mutex::new(Vec::new()));
    let sink_ref = Arc::clone(&sink_hashes);
    hub.outbound_tx_sink = Some(Box::new(move |tx| {
        if let Ok(h) = tx.op_hash() {
            sink_ref.lock().unwrap().push(h);
        }
    }));

    // 1. Local commit invokes outbound_tx_sink once and persists to LNVT1 vault.
    assert!(ingest_stock_radio_ops_text(&mut hub, "ana", "HELP need water").unwrap());
    assert_eq!(sink_hashes.lock().unwrap().len(), 1);

    // 2. Newly committed network tx invokes outbound_tx_sink once and returns Ok(true).
    let net_tx = SignedOpsTxV1::sign(
        &peer_kp,
        &cid,
        1,
        1,
        20_500,
        vec![OpsAtomWire::MemberCheckIn {
            status: WelfareStatus::Safe,
            q_code: QCode::NONE,
            note: "bridge ok".to_string(),
        }],
    )
    .unwrap();
    let now = std::time::Instant::now();
    assert!(hub.ingest_signed_tx(net_tx.clone(), now).unwrap());
    assert_eq!(sink_hashes.lock().unwrap().len(), 2);

    // 3. Replaying the same tx returns Ok(false) and does NOT fire outbound_tx_sink again.
    assert!(!hub.ingest_signed_tx(net_tx, now).unwrap());
    assert_eq!(sink_hashes.lock().unwrap().len(), 2);

    // 4. Reloading LNVT1 vault from disk recovers both persisted ops!
    let (reloaded, _) =
        load_lantern_vault_with_session_key_for_test(&vault_path, "sink-pass").unwrap();
    let reloaded_rt = reloaded.load_ops_runtime("emergency", 20_500).unwrap();
    assert_eq!(reloaded_rt.project_view().roll_call_sorted.len(), 2);

    let _ = fs::remove_file(&vault_path);
}

#[tokio::test]
async fn wp3_http_post_v2_assign_team_theme_map_and_summary() {
    use lantern::hub_access::{DeskAccess, DeskPin};
    use lantern_ops::{TaskState, Urgency};

    let fix = spawn_test_hub("wp3-forms", 50.0).await;
    let pin = DeskPin::parse("2345-6789").unwrap();
    {
        let mut st = fix.state.lock().unwrap();
        st.desk = DeskAccess::new(Some(pin.clone()));
    }

    // 1. POST /post with urgency=emergency and place -> commits OpenPostV2.
    let post_form = format!(
        "csrf={}&kind=need&code=sar&urgency=emergency&place=Hwy+97+Br+3&text=Vehicle+trapped",
        fix.csrf
    );
    let post_req = format!(
        "POST /post HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{}",
        post_form.len(),
        post_form
    );
    let (status, _, _) = send_raw_http(&fix.state, post_req.as_bytes()).await;
    assert_eq!(status, 303);

    let target_k = {
        let st = fix.state.lock().unwrap();
        let v = st.runtime.project_view();
        assert_eq!(v.board_sorted.len(), 1);
        let p = &v.board_sorted[0];
        assert_eq!(p.urgency, Urgency::Emergency);
        assert_eq!(p.place, "Hwy 97 Br 3");
        format!(
            "{}:{}:{}:{}",
            hex::encode(&p.key.author.0[..8]),
            p.key.slot,
            p.slot_inc,
            p.slot_seq
        )
    };

    // 2. POST /assign without Desk cookie -> 403 Forbidden.
    let assign_form = format!(
        "csrf={}&k={target_k}&state=assigned&unit=Engine+1&confirmed=1",
        fix.csrf
    );
    let assign_no_auth = format!(
        "POST /assign HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{}",
        assign_form.len(),
        assign_form
    );
    let (status, _, _) = send_raw_http(&fix.state, assign_no_auth.as_bytes()).await;
    assert_eq!(status, 403);

    // 3. Login to Desk with coordinator name -> grab bf_desk cookie -> POST /assign succeeds.
    let login_form = format!("csrf={}&name=M.+Tremblay&pin={}", fix.csrf, pin.display());
    let login_req = format!(
        "POST /desk/login HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{}",
        login_form.len(),
        login_form
    );
    let (status, headers, _) = send_raw_http(&fix.state, login_req.as_bytes()).await;
    assert_eq!(status, 303);
    let desk_cookie = headers
        .lines()
        .find_map(|l| {
            let val = l.strip_prefix("Set-Cookie: ")?;
            val.starts_with("bf_desk=")
                .then(|| val.split(';').next().unwrap().to_string())
        })
        .expect("bf_desk cookie");

    let (_, _, desk_page) = get_as(&fix, "/desk", Some(&desk_cookie)).await;
    let desk_csrf = desk_page
        .split("name=csrf value=\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("desk csrf")
        .to_string();

    let desk_assign_form =
        format!("csrf={desk_csrf}&k={target_k}&state=assigned&unit=Engine+1&confirmed=1");
    let assign_auth = format!(
        "POST /assign HTTP/1.1\r\nHost: localhost\r\nCookie: {desk_cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{}",
        desk_assign_form.len(),
        desk_assign_form
    );
    let (status, _, _) = send_raw_http(&fix.state, assign_auth.as_bytes()).await;
    assert_eq!(status, 303);
    {
        let st = fix.state.lock().unwrap();
        let v = st.runtime.project_view();
        assert_eq!(v.board_sorted[0].task_state, TaskState::Assigned);
        assert_eq!(v.board_sorted[0].assigned_unit, "Engine 1");
        assert!(v.board_sorted[0].confirmed);
    }

    // 4. POST /team without Desk session -> 403 Forbidden (C-1); with Desk session -> 303.
    let unauth_team_form = format!(
        "csrf={}&callsign=Rogue+Team&sector=West&headcount=2&status=help&interval=30",
        fix.csrf
    );
    let unauth_team_req = format!(
        "POST /team HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{}",
        unauth_team_form.len(),
        unauth_team_form
    );
    let (status, _, _) = send_raw_http(&fix.state, unauth_team_req.as_bytes()).await;
    assert_eq!(status, 403, "unauthenticated POST /team must be rejected");
    assert!(
        fix.state
            .lock()
            .unwrap()
            .runtime
            .state
            .committed
            .teams
            .is_empty(),
        "rejected POST /team must not mutate committed teams"
    );

    let team_form = format!(
        "csrf={desk_csrf}&callsign=SAR+Team+2&sector=North+Creek&headcount=4&status=help&interval=30"
    );
    let team_req = format!(
        "POST /team HTTP/1.1\r\nHost: localhost\r\nCookie: {desk_cookie}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{}",
        team_form.len(),
        team_form
    );
    let (status, _, _) = send_raw_http(&fix.state, team_req.as_bytes()).await;
    assert_eq!(status, 303);

    // 5. The theme picker changes only what it names and returns to the menu; GET / and
    //    /summary render cleanly in the chosen theme.
    let (status, headers, _) = send_raw_http(
        &fix.state,
        b"GET /theme?m=dark HTTP/1.1\r\nHost: localhost\r\nCookie: bf_theme=maple-light\r\n\r\n",
    )
    .await;
    assert_eq!(status, 303);
    assert!(headers.contains("Location: /menu"), "{headers}");
    assert!(headers.contains("bf_theme=maple-dark"), "{headers}");
    let (status, _, _) = send_raw_http(
        &fix.state,
        b"GET /theme?p=sepia HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    assert_eq!(status, 400, "unknown palette");

    let (status, _, home_body) = send_raw_http(
        &fix.state,
        b"GET / HTTP/1.1\r\nHost: localhost\r\nCookie: bf_theme=maple-dark\r\n\r\n",
    )
    .await;
    assert_eq!(status, 200);
    let home = String::from_utf8(home_body).unwrap();
    assert!(
        home.contains("<html lang=en-CA class=\"maple dark\">")
            && home.contains("SAR Team 2 · 4 people")
            && home.contains("Engine 1"),
        "{home}"
    );

    let (status, _, sum_body) = send_raw_http(
        &fix.state,
        b"GET /summary HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    assert_eq!(status, 200);
    let sum = String::from_utf8(sum_body).unwrap();
    assert!(sum.contains("Shift sheet") && sum.contains("Engine 1") && sum.contains("SAR Team 2"));
}

#[tokio::test]
async fn zero_js_offline_tile_map_serves_tiles_rejects_traversal_and_projects_pins() {
    use lantern::ops_hub::{lat_lon_to_tile_xy, parse_tile_path};

    assert_eq!(
        parse_tile_path("/tile/13/1427/2804.png"),
        Some((13, 1427, 2804))
    );
    assert_eq!(parse_tile_path("/tile/13/../etc/passwd.png"), None);
    assert_eq!(parse_tile_path("/tile/19/0/0.png"), None);
    assert_eq!(parse_tile_path("/tile/2/4/0.png"), None);

    let (fx, fy) = lat_lon_to_tile_xy(49.4928, -117.2948, 13);
    let tx = fx.floor() as u32;
    let ty = fy.floor() as u32;

    let tmp_dir = std::env::temp_dir().join(format!("lantern-tile-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    let tile_dir = tmp_dir.join("13").join(tx.to_string());
    fs::create_dir_all(&tile_dir).unwrap();
    fs::write(tmp_dir.join("center.txt"), "49.4928 -117.2948 13\n").unwrap();
    let fake_png = b"\x89PNG\r\n\x1a\nfake-tile";
    fs::write(tile_dir.join(format!("{ty}.png")), fake_png).unwrap();

    let fix = spawn_test_hub("tile-map", 50.0).await;
    {
        let mut st = fix.state.lock().unwrap();
        st.config.map_tiles_dir = Some(tmp_dir.clone());
    }

    let req_tile = format!("GET /tile/13/{tx}/{ty}.png HTTP/1.1\r\nHost: localhost\r\n\r\n");
    let (status, _, body) = send_raw_http(&fix.state, req_tile.as_bytes()).await;
    assert_eq!(status, 200);
    assert_eq!(body, fake_png);

    let (status, _, _) = send_raw_http(
        &fix.state,
        b"GET /tile/13/../center.txt HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    assert_eq!(status, 400);

    let (status, _, map_html_bytes) =
        send_raw_http(&fix.state, b"GET /map HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert_eq!(status, 200);
    let map_html = String::from_utf8(map_html_bytes).unwrap();
    assert!(map_html.contains("Offline map, zoom 13"), "{map_html}");
    assert!(map_html.contains("+ Zoom in") && map_html.contains("← W"));
    assert!(map_html.contains(&format!("/tile/13/{tx}/{ty}.png")));
    assert!(!map_html.to_ascii_lowercase().contains("<script"));

    use lantern::ops_hub::parse_geo_coords;
    assert!(parse_geo_coords("51.29869, -116.96399").is_some());
    assert!(parse_geo_coords("99.0, 0.0").is_none());

    let _ = fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn wp1_1_session_bound_csrf_origin_dummy_desk_cookie_and_csp() {
    use lantern::hub_access::{DeskAccess, DeskPin};

    let fix = spawn_test_hub("wp1-1-hardening", 200.0).await;
    let pin = DeskPin::parse("3456-7892").unwrap();
    fix.state.lock().unwrap().desk = DeskAccess::new(Some(pin.clone()));

    // 1. Strict CSP on HTML and /radar.svg (L-3).
    let (st, hdrs, _) =
        send_raw_http(&fix.state, b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert_eq!(st, 200);
    assert!(hdrs.contains("base-uri 'none'"), "{hdrs}");
    assert!(hdrs.contains("frame-ancestors 'none'"), "{hdrs}");
    assert!(!hdrs.contains("object-src"), "{hdrs}");
    assert!(!hdrs.contains("frame-src"), "{hdrs}");

    let (st, hdrs, _) = send_raw_http(
        &fix.state,
        b"GET /radar.svg HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    assert_eq!(st, 200);
    assert!(hdrs.contains("Content-Security-Policy:"), "{hdrs}");
    assert!(hdrs.contains("frame-ancestors 'none'"), "{hdrs}");

    // 2. Cross-site Origin mismatch on POST -> 403 Forbidden (H-3).
    let bad_origin_body = format!("csrf={}&handle=Eve&status=safe&note=hi", fix.csrf);
    let bad_origin_req = format!(
        "POST /checkin HTTP/1.1\r\nHost: lantern.local\r\nOrigin: http://evil.example\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{bad_origin_body}",
        bad_origin_body.len()
    );
    let (st, _, _) = send_raw_http(&fix.state, bad_origin_req.as_bytes()).await;
    assert_eq!(st, 403, "mismatched Origin must be rejected");

    // Matching Origin passes.
    let good_origin_req = format!(
        "POST /checkin HTTP/1.1\r\nHost: lantern.local\r\nOrigin: http://lantern.local\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{bad_origin_body}",
        bad_origin_body.len()
    );
    let (st, _, _) = send_raw_http(&fix.state, good_origin_req.as_bytes()).await;
    assert_eq!(st, 303, "matching Origin must succeed");

    // 3. Dummy bf_desk cookie MUST NOT unlock 256 KiB upload cap on POST /desk/ferry (H-6).
    let payload_16k = vec![b'A'; 16 * 1024];
    let dummy_ferry_req = [
        format!(
            "POST /desk/ferry HTTP/1.1\r\nHost: lantern.local\r\nCookie: bf_desk=00112233445566778899aabbccddeeff\r\nContent-Length: {}\r\n\r\n",
            payload_16k.len()
        )
        .as_bytes(),
        &payload_16k,
    ]
    .concat();
    let (st, _, body) = send_raw_http(&fix.state, &dummy_ferry_req).await;
    assert_eq!(
        st, 413,
        "dummy bf_desk cookie must hit 8 KiB 413 cap, not 256 KiB"
    );
    assert!(
        String::from_utf8_lossy(&body).contains("8192"),
        "413 body must report 8192 cap: {}",
        String::from_utf8_lossy(&body)
    );

    // 4. Desk-only POST routes reject guest/anon CSRF token even with valid Desk cookie (H-3).
    let (st, hdrs) = post_as(
        &fix,
        "/desk/login",
        &format!("csrf={}&pin={}", fix.csrf, pin.display()),
        None,
    )
    .await;
    assert_eq!(st, 303);
    let desk_cookie = set_cookie_value(&hdrs, "bf_desk").expect("bf_desk cookie");
    let (st, _) = post_as(
        &fix,
        "/team",
        &format!("csrf={}&callsign=BadCsrf&status=safe", fix.csrf),
        Some(&desk_cookie),
    )
    .await;
    assert_eq!(
        st, 403,
        "anon/guest CSRF token must be rejected on Desk-only POST /team"
    );
    assert!(
        fix.state
            .lock()
            .unwrap()
            .runtime
            .state
            .committed
            .teams
            .is_empty()
    );
}

#[tokio::test]
async fn wp1_2_channel_proxy_rate_limit_and_udp_unauth_digest_drop() {
    use lantern::ops_hub::{UdpPeerTable, ingest_udp_datagram};
    use lantern_meshcore::meshcore::MeshCoreEvent;
    use lantern_ops::compute_sync_digest;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::time::{Duration, Instant};

    let fix = spawn_test_hub("wp1-2-radio-udp", 200.0).await;
    let t0 = Instant::now();

    // 1. #lantern channel proxy check-ins capped to at most 4 new guest slot allocations per 30s.
    {
        let mut g = fix.state.lock().unwrap();
        for i in 0..8usize {
            let ev = MeshCoreEvent::ChannelMsgRecv {
                channel_idx: 1,
                path_len: 1,
                txt_type: 0,
                timestamp: 1_700_000_000 + i as u32,
                text: format!("Spammer: @Victim{i} SAFE ok"),
            };
            ingest_meshcore_event(&mut g, &ev, Some(1), t0 + Duration::from_secs(1)).unwrap();
        }
    }
    assert_eq!(
        roll_rows(&fix).len(),
        4,
        "proxy burst within 30s must cap at 4 new guest slots"
    );

    // After 31s window expires, another proxy allocation is allowed.
    {
        let mut g = fix.state.lock().unwrap();
        let ev = MeshCoreEvent::ChannelMsgRecv {
            channel_idx: 1,
            path_len: 1,
            txt_type: 0,
            timestamp: 1_700_000_050,
            text: "Spammer: @VictimAfterWindow SAFE ok".to_string(),
        };
        ingest_meshcore_event(&mut g, &ev, Some(1), t0 + Duration::from_secs(32)).unwrap();
    }
    assert_eq!(roll_rows(&fix).len(), 5);

    // 2. Unauthenticated UDP SyncDigest from unknown source IP MUST NOT poison UdpPeerTable
    //    or reflect any ops (H-5).
    let mut pt = UdpPeerTable::new();
    let spoof_sa = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 99, 66)), 4242);
    let empty_digest_with_matching_flock = {
        let g = fix.state.lock().unwrap();
        let mut d = compute_sync_digest(&g.runtime.state, 42);
        d.bucket_digests = [0u16; 8];
        d.encode()
    };
    let out = {
        let mut g = fix.state.lock().unwrap();
        ingest_udp_datagram(
            &mut g,
            &mut pt,
            spoof_sa,
            &empty_digest_with_matching_flock,
            99,
            t0,
        )
        .unwrap()
    };
    assert!(
        out.is_empty(),
        "unknown UDP sender must receive zero reflected repairs"
    );
    assert!(
        pt.active_addrs(t0).is_empty(),
        "unauthenticated SyncDigest must not enter UdpPeerTable"
    );
}

#[tokio::test]
async fn wp1_3_desk_bulletin_blob_rescan_resolve_guest_and_durable_block_peer() {
    use lantern::hub_access::{DeskAccess, DeskPin};
    use lantern::ops_hub::sync_blob_dir_pins;

    let fix = spawn_test_hub("wp1-3-core-features", 200.0).await;
    let pin = DeskPin::parse("4567-8923").unwrap();
    fix.state.lock().unwrap().desk = DeskAccess::new(Some(pin.clone()));

    // Place an offline guide inside blob_dir and auto-pin via sync_blob_dir_pins.
    fs::write(
        fix.blob_dir.join("water-guide.txt"),
        b"Boil creek water for 1 minute before drinking.",
    )
    .unwrap();
    let pinned_count = {
        let mut g = fix.state.lock().unwrap();
        sync_blob_dir_pins(&mut g, &fix.blob_dir).unwrap()
    };
    assert!(
        pinned_count >= 2,
        "must pin lantern-pack.json + water-guide.txt, got {pinned_count}"
    );
    // Rescanning when unchanged is idempotent (0 new pins).
    let pinned_again = {
        let mut g = fix.state.lock().unwrap();
        sync_blob_dir_pins(&mut g, &fix.blob_dir).unwrap()
    };
    assert_eq!(pinned_again, 0);

    // Log in to Desk with coordinator name "Dana".
    let (st, hdrs) = post_as(
        &fix,
        "/desk/login",
        &format!("csrf={}&name=Dana&pin={}", fix.csrf, pin.display()),
        None,
    )
    .await;
    assert_eq!(st, 303);
    let desk_cookie = set_cookie_value(&hdrs, "bf_desk").expect("desk cookie");
    let (_, _, desk_html) = get_as(&fix, "/desk", Some(&desk_cookie)).await;
    assert!(
        desk_html.contains("<span>● Staff desk · Dana</span>"),
        "desk bar must show coordinator_name: {desk_html}"
    );
    assert!(desk_html.contains("Official notice"));
    assert!(desk_html.contains("Rescan Info &amp; Files"));
    assert!(desk_html.contains("Revoke Hub"));
    let desk_csrf = desk_html
        .split("name=csrf value=\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("desk csrf")
        .to_string();

    // 1. Official Notice: pin then clear via POST /desk/bulletin.
    let (st, hdrs) = post_as(
        &fix,
        "/desk/bulletin",
        &format!("csrf={desk_csrf}&action=pin&body=Water+truck+at+Pine+Ridge+2pm"),
        Some(&desk_cookie),
    )
    .await;
    assert_eq!(st, 303);
    assert!(hdrs.contains("/desk?ok=bulletin"), "{hdrs}");
    assert_eq!(
        fix.state
            .lock()
            .unwrap()
            .runtime
            .project_view()
            .bulletin
            .as_ref()
            .map(|b| b.body.as_str()),
        Some("Water truck at Pine Ridge 2pm")
    );
    let (st, hdrs) = post_as(
        &fix,
        "/desk/bulletin",
        &format!("csrf={desk_csrf}&action=clear"),
        Some(&desk_cookie),
    )
    .await;
    assert_eq!(st, 303);
    assert!(hdrs.contains("/desk?ok=bulletin_cleared"), "{hdrs}");
    assert!(
        fix.state
            .lock()
            .unwrap()
            .runtime
            .project_view()
            .bulletin
            .is_none()
    );

    // 2. Rescan Info & Files via POST /desk/rescan-blobs after adding a second file.
    fs::write(fix.blob_dir.join("shelter-map.txt"), b"Grid A1-D4").unwrap();
    let (st, hdrs) = post_as(
        &fix,
        "/desk/rescan-blobs",
        &format!("csrf={desk_csrf}"),
        Some(&desk_cookie),
    )
    .await;
    assert_eq!(st, 303);
    assert!(hdrs.contains("/desk?ok=blobs&n=2"), "{hdrs}");

    // 3. Guest HELP check-in -> Desk resolves Mark Safe via POST /desk/resolve-guest.
    checkin_as(&fix, None, "Pat", "help").await;
    let (hub_hex, slot, inc, seq) = {
        let g = fix.state.lock().unwrap();
        let row = g
            .runtime
            .project_view()
            .roll_call_sorted
            .into_iter()
            .find(|r| r.handle == "Pat")
            .unwrap();
        match row.subject {
            SubjectKey::Guest { hub, slot } => (hub.to_hex(), slot, row.inc, row.seq),
            _ => panic!("expected guest"),
        }
    };
    let (st, _) = post_as(
        &fix,
        "/desk/resolve-guest",
        &format!("csrf={desk_csrf}&hub={hub_hex}&slot={slot}&inc={inc}&seq={seq}&action=safe&redirect=/roll"),
        Some(&desk_cookie),
    )
    .await;
    assert_eq!(st, 303);
    assert!(
        roll_rows(&fix).contains(&("Pat".to_string(), WelfareStatus::Safe)),
        "Mark Safe must update HELP -> SAFE"
    );

    // 4. Remote Hub submits a guest row -> Desk revokes remote Hub via POST /desk/block-peer
    //    (quarantining its row), then Desk dismisses the quarantined row via POST /desk/resolve-guest!
    {
        let mut g = fix.state.lock().unwrap();
        g.runtime.state.config.hub_relays.insert(fix.pinner_id);
        let ch_id = g.runtime.state.config.channel_id;
        let guest_tx = lantern_ops::SignedOpsTxV1::sign(
            &fix.pinner_kp,
            &ch_id,
            1,
            1,
            20_500,
            vec![lantern_ops::OpsAtomWire::GuestCheckIn {
                slot: 0,
                status: WelfareStatus::Help,
                handle: "RogueGuest".into(),
                note: "spoofed".into(),
            }],
        )
        .unwrap();
        g.runtime
            .drive_event_with_persist(
                OpsEvent::ReceiveOpsBatch {
                    carrier: fix.pinner_id,
                    carrier_sig_valid: true,
                    ops: vec![guest_tx],
                },
                |_| Ok(()),
            )
            .unwrap();
    }
    assert!(roll_rows(&fix).iter().any(|r| r.0 == "RogueGuest"));
    let remote_hex = fix.pinner_id.to_hex();
    let (st, hdrs) = post_as(
        &fix,
        "/desk/block-peer",
        &format!("csrf={desk_csrf}&peer={remote_hex}"),
        Some(&desk_cookie),
    )
    .await;
    assert_eq!(st, 303);
    assert!(hdrs.contains("/desk?ok=blocked"), "{hdrs}");
    assert!(
        fix.state
            .lock()
            .unwrap()
            .runtime
            .state
            .blocked_latch
            .contains(&fix.pinner_id)
    );
    let (st, _) = post_as(
        &fix,
        "/desk/resolve-guest",
        &format!("csrf={desk_csrf}&hub={remote_hex}&slot=0&inc=1&seq=1&action=dismiss&redirect=/"),
        Some(&desk_cookie),
    )
    .await;
    assert_eq!(st, 303);
    assert!(
        !roll_rows(&fix).iter().any(|r| r.0 == "RogueGuest"),
        "Dismiss must remove quarantined guest row from active Roll Call"
    );
}

#[tokio::test]
async fn wp2_3_plain_language_matches_summary_done_autoclose_and_utf8_400_preservation() {
    let pin = lantern::hub_access::DeskPin::parse("2345-6789").unwrap();
    let fix = spawn_test_hub("wp23", 100.0).await;
    fix.state.lock().unwrap().desk = lantern::hub_access::DeskAccess::new(Some(pin.clone()));

    // 1. Overlong UTF-8 handle returns styled HTML 400 preserving typed text (no silent truncation).
    let long_handle = "Élodie-Marie-Charlottes"; // > 20 UTF-8 bytes
    let form = format!(
        "csrf={}&handle={}&status=help&note=gym",
        fix.csrf, "Élodie-Marie-Charlottes"
    );
    let req = format!(
        "POST /checkin HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{}",
        form.len(),
        form
    );
    let (st, _, body) = send_raw_http(&fix.state, req.as_bytes()).await;
    assert_eq!(st, 400);
    let body_s = String::from_utf8(body).unwrap();
    assert!(body_s.contains("Please shorten Name / Household"));
    assert!(
        body_s.contains(long_handle),
        "must preserve user text: {body_s}"
    );
    assert!(body_s.contains("← Back to board"));

    // 2. Valid HELP check-in redirects with ?notice=checked_in and appears in /summary Urgent Help table.
    let (st, hdrs) = post_as(
        &fix,
        "/checkin",
        &format!(
            "csrf={}&handle=Maria&status=help&note=42+Pine+St+no+power",
            fix.csrf
        ),
        None,
    )
    .await;
    assert_eq!(st, 303);
    assert!(hdrs.contains("Location: /?notice=checked_in"), "{hdrs}");

    let (st, _, idx_body) = send_raw_http(
        &fix.state,
        b"GET /?notice=checked_in HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    assert_eq!(st, 200);
    let idx = String::from_utf8(idx_body).unwrap();
    assert!(idx.contains("✓ You&#39;re checked in"), "{idx}");
    let (_, _, menu) = get_as(&fix, "/menu", None).await;
    assert!(
        menu.contains("<a href=/rose>Needs vs. offers")
            && menu.contains("<a href=/matches>Matches")
            && menu.contains("<a href=/info>Info &amp; files"),
        "{menu}"
    );
    let (_, _, checkin) = get_as(&fix, "/checkin", None).await;
    assert!(
        checkin.contains("value=away>I&#39;ve left the area"),
        "{checkin}"
    );
    assert!(!idx.contains("EOC NOTICE"));
    assert!(!idx.contains("Active Transponders"));
    assert!(!idx.contains("LOCAL · 0 HOPS"));
    assert!(!idx.contains("No remote hubs heard"));

    let (st, _, sum_body) = send_raw_http(
        &fix.state,
        b"GET /summary HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    assert_eq!(st, 200);
    let sum = String::from_utf8(sum_body).unwrap();
    assert!(sum.contains("<h2>Needs help now (1)</h2>"), "{sum}");
    assert!(
        sum.contains("Maria") && sum.contains("42 Pine St no power"),
        "{sum}"
    );

    // 3. Post Need + Offer with Contact -> /matches renders contact + place + hall + age_word.
    let (st, hdrs) = post_as(
        &fix,
        "/post",
        &format!(
            "csrf={}&kind=need&code=med&urgency=urgent&place=Gym&contact=Maria,+cot+4&text=Need+insulin+cooler",
            fix.csrf
        ),
        None,
    )
    .await;
    assert_eq!(st, 303);
    assert!(hdrs.contains("Location: /?notice=posted"), "{hdrs}");
    post_board(&fix, "offer", "med", "Cold+pack+at+front+desk").await;

    let (st, _, m_body) = send_raw_http(
        &fix.state,
        b"GET /matches HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    assert_eq!(st, 200);
    let m_html = String::from_utf8(m_body).unwrap();
    assert!(m_html.contains("Contact: Maria, cot 4"), "{m_html}");
    assert!(
        m_html.contains("Gym") && m_html.contains("Today"),
        "{m_html}"
    );

    // 4. Desk POST /assign state=done auto-closes the Open post!
    let (st, hdrs) = post_as(
        &fix,
        "/desk/login",
        &format!("csrf={}&name=Alex&pin={}", fix.csrf, pin.display()),
        None,
    )
    .await;
    assert_eq!(st, 303);
    let desk_cookie = set_cookie_value(&hdrs, "bf_desk").expect("desk cookie");
    let (_, _, desk_html) = get_as(&fix, "/desk", Some(&desk_cookie)).await;
    let desk_csrf = desk_html
        .split("name=csrf value=\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("desk csrf")
        .to_string();
    let target_k = {
        let g = fix.state.lock().unwrap();
        let v = g.runtime.project_view();
        let p = v
            .board_sorted
            .iter()
            .find(|p| p.body == "Need insulin cooler")
            .unwrap();
        format!(
            "{}:{}:{}:{}",
            hex::encode(&p.key.author.0[..8]),
            p.key.slot,
            p.slot_inc,
            p.slot_seq
        )
    };
    let (st, hdrs) = post_as(
        &fix,
        "/assign",
        &format!("csrf={desk_csrf}&k={target_k}&state=done&unit=Alex"),
        Some(&desk_cookie),
    )
    .await;
    assert_eq!(st, 303);
    assert!(hdrs.contains("Location: /?notice=assigned"), "{hdrs}");
    assert_eq!(
        lifecycle_of(&fix, "Need insulin cooler"),
        PostLifecycleView::Closed,
        "marking an Open post Done without keep_open must auto-close it"
    );

    // 5. Distinct Wi-Fi guests named "Maria" with empty note at two different halls are NOT collapsed.
    {
        let hub_a = PeerId::from_label("hall-a");
        let hub_b = PeerId::from_label("hall-b");
        let r_a = lantern_ops::CheckInView {
            subject: SubjectKey::Guest {
                hub: hub_a,
                slot: 0,
            },
            status: WelfareStatus::Safe,
            q_code: QCode::NONE,
            handle: "Maria".into(),
            note: String::new(),
            trust: TrustBadge::GuestViaHub,
            clock: ClockBadge::AgeDays(0),
            help_pinned_top: false,
            inc: 1,
            seq: 1,
        };
        let r_b = lantern_ops::CheckInView {
            subject: SubjectKey::Guest {
                hub: hub_b,
                slot: 0,
            },
            status: WelfareStatus::Safe,
            q_code: QCode::NONE,
            handle: "Maria".into(),
            note: String::new(),
            trust: TrustBadge::GuestViaHub,
            clock: ClockBadge::AgeDays(0),
            help_pinned_top: false,
            inc: 1,
            seq: 1,
        };
        let raw_view = ProjectedView {
            roll_call_view: BTreeMap::from([
                (r_a.subject, r_a.clone()),
                (r_b.subject, r_b.clone()),
            ]),
            roll_call_sorted: vec![r_a, r_b],
            board_view: BTreeMap::new(),
            board_sorted: Vec::new(),
            blob_view: BTreeMap::new(),
            blob_sorted: Vec::new(),
            bulletin: None,
            teams_view: BTreeMap::new(),
            teams_sorted: Vec::new(),
        };
        let deduped = lantern::ops_hub::dedup_multi_hub_echoes(
            &raw_view,
            hub_a,
            &BTreeSet::from([hub_a, hub_b]),
            &lantern::hub_access::PostOwners::default(),
        );
        assert_eq!(
            deduped.roll_call_sorted.len(),
            2,
            "distinct Wi-Fi guests sharing first name + empty note across halls must NOT collapse"
        );
    }
}

#[tokio::test]
async fn desk_lock_match_removes_offer_notifies_radio_dm_and_wifi_phone() {
    use lantern::ops_hub::{MeshCoreBridgeMode, MeshSerialIo};
    use lantern::radio_transport::{
        BeaconStyle, MeshCoreTransport, RadioBridgeParams, RadioBridgeSession, RadioInbound,
    };
    use lantern_meshcore::meshcore::{
        CMD_SEND_CHANNEL_TXT_MSG, CMD_SEND_TXT_MSG, FRAME_HOST_TO_RADIO,
    };
    use lantern_ops::TaskState;
    use std::io;
    use std::time::{Duration, Instant};

    #[derive(Default)]
    struct MockMeshSerial {
        tx: Vec<u8>,
    }
    impl MeshSerialIo for MockMeshSerial {
        fn read_chunk(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::WouldBlock, "idle"))
        }
        fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
            self.tx.extend_from_slice(buf);
            Ok(())
        }
        fn is_healthy(&self) -> bool {
            true
        }
    }

    fn parse_mc_tx(raw: &[u8]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut i = 0;
        while i + 3 <= raw.len() {
            if raw[i] != FRAME_HOST_TO_RADIO {
                i += 1;
                continue;
            }
            let len = u16::from_le_bytes([raw[i + 1], raw[i + 2]]) as usize;
            if i + 3 + len > raw.len() {
                break;
            }
            out.push(raw[i + 3..i + 3 + len].to_vec());
            i += 3 + len;
        }
        out
    }

    let fix = spawn_test_hub("lockmatch", 500.0).await;
    let pin = lantern::hub_access::DeskPin::parse("ABCD-EFGH").unwrap();
    fix.state.lock().unwrap().desk = lantern::hub_access::DeskAccess::new(Some(pin));
    let hub_id = fix.state.lock().unwrap().runtime.state.config.self_id;
    let now = Instant::now();

    // 1. Radio user ("Ranger-1", MeshCore pk:a1b2c3d4e5f6) sends a private DM Need for H2O.
    let sender_prefix: [u8; 6] = [0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6];
    let sender_key = format!("pk:{}", hex::encode(sender_prefix));
    {
        let mut g = fix.state.lock().unwrap();
        let (_rf, ack) = g
            .ingest_radio_inbound_with_ack(
                0,
                RadioInbound::HumanText {
                    handle: "Ranger-1".into(),
                    origin_key: Some(sender_key.clone()),
                    text: "NEED H2O 20L at creek".into(),
                    monotonic_only_on_help: false,
                },
                true,
                now,
            )
            .unwrap();
        assert!(ack.is_some());
    }

    // 2. Shelter Wi-Fi guest posts an H2O Offer from their phone (mints bf_id cookie).
    let guest_csrf = fix.csrf.clone();
    let (st, hdrs) = post_as(
        &fix,
        "/post",
        &format!("csrf={guest_csrf}&kind=offer&code=h2o&text=40L+bottled+water+at+north+door"),
        None,
    )
    .await;
    assert_eq!(st, 303);
    let guest_cookie = set_cookie_value(&hdrs, "bf_id").expect("guest cookie minted");

    // Both appear as a live Possible Match on /matches, and Ready Offers = 1.
    let (st, _, matches_guest) = get_as(&fix, "/matches", Some(&guest_cookie)).await;
    assert_eq!(st, 200);
    assert!(
        matches_guest.contains("Ranger-1: 20L at creek"),
        "{matches_guest}"
    );
    assert!(
        matches_guest.contains("40L bottled water at north door"),
        "{matches_guest}"
    );
    assert!(
        !matches_guest.contains("action=/match-claim"),
        "guests must not see Desk Lock Match form"
    );

    // Helper to extract (need_k, offer_k) from committed board.
    let post_keys = || {
        let g = fix.state.lock().unwrap();
        let v = g.runtime.project_view();
        let fmt_k = |p: &PostView| {
            format!(
                "{}:{}:{}:{}",
                hex::encode(&p.key.author.0[..8]),
                p.key.slot,
                p.slot_inc,
                p.slot_seq
            )
        };
        let need_k = v
            .board_sorted
            .iter()
            .find(|p| p.post_kind == PostKind::Need)
            .map(fmt_k)
            .expect("need post");
        let offer_k = v
            .board_sorted
            .iter()
            .find(|p| p.post_kind == PostKind::Offer)
            .map(fmt_k)
            .expect("offer post");
        (need_k, offer_k)
    };
    let (need_k, offer_k) = post_keys();

    // 3. Guest cannot POST /match-claim (403 Forbidden).
    let (st_forbid, _) = post_as(
        &fix,
        "/match-claim",
        &format!("csrf={guest_csrf}&need={need_k}&offer={offer_k}&unit=Sam"),
        Some(&guest_cookie),
    )
    .await;
    assert_eq!(st_forbid, 403);

    // 4. Desk signs in, views /matches with Lock Match form, and locks Need + Offer with direction.
    let (_, _, desk_login_page) = get_as(&fix, "/desk", None).await;
    let pre_csrf = desk_login_page
        .split("name=csrf value=\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("pre-login csrf")
        .to_string();
    let (st, hdrs) = post_as(
        &fix,
        "/desk/login",
        &format!("csrf={pre_csrf}&name=Alex&pin=ABCD-EFGH"),
        None,
    )
    .await;
    assert_eq!(st, 303);
    let desk_cookie = set_cookie_value(&hdrs, "bf_desk").expect("desk cookie");

    let (st, _, matches_desk) = get_as(&fix, "/matches", Some(&desk_cookie)).await;
    assert_eq!(st, 200);
    assert!(
        matches_desk.contains("action=/match-claim"),
        "{matches_desk}"
    );
    let desk_csrf = matches_desk
        .split("name=csrf value=\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("desk csrf")
        .to_string();

    let (st, hdrs) = post_as(
        &fix,
        "/match-claim",
        &format!(
            "csrf={desk_csrf}&need={need_k}&offer={offer_k}&unit=Sam&direction=Meet+at+north+door"
        ),
        Some(&desk_cookie),
    )
    .await;
    assert_eq!(st, 303);
    assert!(
        hdrs.contains("Location: /matches?notice=matched_dm"),
        "must report queued private radio DM: {hdrs}"
    );

    // Both Need and Offer are now TaskState::Matched & removed from available match_groups!
    {
        let g = fix.state.lock().unwrap();
        let v = g.runtime.project_view();
        assert!(
            match_groups(&v).is_empty(),
            "locked Offer must be removed from available match pool"
        );
        for p in &v.board_sorted {
            assert_eq!(p.task_state, TaskState::Matched);
            assert!(p.confirmed);
            assert_eq!(p.assigned_unit, "Sam");
        }
    }

    // /matches shows the "Matched and on the way" section with direction and Unlock button.
    let (st, _, matches_after) =
        get_as(&fix, "/matches?notice=matched_dm", Some(&desk_cookie)).await;
    assert_eq!(st, 200);
    assert!(matches_after.contains("Match locked"), "{matches_after}");
    assert!(
        matches_after.contains("<h2>Matched and on the way <span class=hint>"),
        "{matches_after}"
    );
    assert!(
        matches_after.contains("Meet at north door"),
        "{matches_after}"
    );
    assert!(matches_after.contains("Unlock"), "{matches_after}");

    // 5. MeshCore RadioBridgeSession transmits a private unicast DM ONLY to pk:a1b2c3d4e5f6 (zero channel broadcast!).
    let mut transport = MeshCoreTransport::connect_and_init(
        MockMeshSerial::default(),
        1,
        0,
        MeshCoreBridgeMode::DmOnly,
    )
    .unwrap();
    transport.serial_mut().tx.clear();
    let mut session = RadioBridgeSession::new(
        RadioBridgeParams {
            transport_id: 0,
            self_id: hub_id,
            mode: MeshCoreBridgeMode::DmOnly,
            ssid: "Lantern".into(),
            beacon_secs: 0,
            beacon_style: BeaconStyle::MeshCoreHashtag,
            sync_secs: 3600,
            tx_pace: Duration::ZERO,
        },
        1,
        now,
    );
    session.poll_once(&mut transport, &fix.state, |_| {}, now);
    let tx_frames = parse_mc_tx(&transport.serial_mut().tx);
    assert!(
        !tx_frames
            .iter()
            .any(|f| f.first() == Some(&CMD_SEND_CHANNEL_TXT_MSG)),
        "match notification must NEVER broadcast to a group channel"
    );
    let dm_frames: Vec<&Vec<u8>> = tx_frames
        .iter()
        .filter(|f| f.first() == Some(&CMD_SEND_TXT_MSG))
        .collect();
    assert_eq!(
        dm_frames.len(),
        1,
        "expected 1 private DM to radio Need poster"
    );
    assert_eq!(&dm_frames[0][7..13], &sender_prefix);
    let dm_text = String::from_utf8_lossy(&dm_frames[0][13..]);
    assert!(dm_text.contains("MATCH (H2O):"), "got: {dm_text}");
    assert!(dm_text.contains("Meet at north door"), "got: {dm_text}");
    assert!(
        dm_text.len() <= 135,
        "DM exceeds LoRa text budget: {}",
        dm_text.len()
    );

    // 6. Wi-Fi guest phone sees personal zero-JS MATCHED banner on GET /, while another phone does not.
    let (st, _, guest_home) = get_as(&fix, "/", Some(&guest_cookie)).await;
    assert_eq!(st, 200);
    assert!(
        guest_home.contains("✓ Matched: your Water offer"),
        "{guest_home}"
    );
    assert!(guest_home.contains("Assigned: Sam"), "{guest_home}");
    assert!(guest_home.contains("Meet at north door"), "{guest_home}");
    assert!(
        !guest_home.contains("<script"),
        "zero-JS invariant violated"
    );

    let (st, _, other_home) = get_as(&fix, "/", None).await;
    assert_eq!(st, 200);
    assert!(
        !other_home.contains("✓ Matched:"),
        "unrelated browser must not see another guest's personal match banner"
    );

    // Same browser while signed into Desk (carrying both bf_id + bf_desk) also sees its banner!
    let both_cookies = format!("{guest_cookie}; {desk_cookie}");
    let (st, _, desk_owner_home) = get_as(&fix, "/", Some(&both_cookies)).await;
    assert_eq!(st, 200);
    assert!(
        desk_owner_home.contains("✓ Matched:"),
        "owner browser signed into Desk must still see its personal MATCHED banner"
    );

    // 7. Desk Unlock returns both Need & Offer to /matches and clears match_directions.
    for k in [&offer_k, &need_k] {
        let (st, hdrs) = post_as(
            &fix,
            "/assign",
            &format!("csrf={desk_csrf}&k={k}&state=unassigned&back=matches"),
            Some(&desk_cookie),
        )
        .await;
        assert_eq!(st, 303);
        assert!(
            hdrs.contains("Location: /matches?notice=unlocked"),
            "{hdrs}"
        );
    }
    {
        let g = fix.state.lock().unwrap();
        let v = g.runtime.project_view();
        assert_eq!(
            match_groups(&v).len(),
            1,
            "unlocked pair must return to /matches"
        );
    }

    // 8. Bulk Offer (`keep_offer=1`) locks Need while keeping the Offer open in Ready Offers,
    //    and resolves radio handle origin via NodeHandleLearned fallback even without post-origin cache!
    {
        let mut g = fix.state.lock().unwrap();
        let _ = g.ingest_radio_inbound_with_ack(
            0,
            RadioInbound::NodeHandleLearned {
                origin_key: sender_key.clone(),
                handle: "Ranger-1".into(),
            },
            true,
            now,
        );
    }
    let (st, hdrs) = post_as(
        &fix,
        "/match-claim",
        &format!("csrf={desk_csrf}&need={need_k}&offer={offer_k}&unit=Sam&keep_offer=1"),
        Some(&desk_cookie),
    )
    .await;
    assert_eq!(st, 303);
    assert!(
        hdrs.contains("Location: /matches?notice=matched_dm"),
        "{hdrs}"
    );
    {
        let g = fix.state.lock().unwrap();
        let v = g.runtime.project_view();
        let need = v
            .board_sorted
            .iter()
            .find(|p| p.post_kind == PostKind::Need)
            .unwrap();
        let offer = v
            .board_sorted
            .iter()
            .find(|p| p.post_kind == PostKind::Offer)
            .unwrap();
        assert_eq!(need.task_state, TaskState::Matched);
        assert_eq!(
            offer.task_state,
            TaskState::Unassigned,
            "bulk offer with keep_offer=1 must remain open in the offer pool"
        );
    }
}

#[tokio::test]
async fn stage1_f03_strict_pq_mac_no_downgrade_burn_preservation_and_1tap_promotion() {
    use lantern::lantern_vault::{
        LanternPeerInvite, LanternVault, LanternVaultPersistence,
        derive_lantern_session_key_for_test, generate_fleet_kits,
        load_lantern_vault_with_session_key, load_lantern_vault_with_session_key_for_test,
        save_lantern_vault_with_session_key,
    };
    use lantern::ops_hub::{MeshCoreBridgeMode, ingest_meshcore_event_with_mode};
    use lantern_meshcore::meshcore::MeshCoreEvent;
    use lantern_ops::ChannelAuthMode;
    use std::time::Instant;

    let mut rng = ChaCha20Rng::seed_from_u64(0xF030_0002);
    let tmp = std::env::temp_dir().join(format!("lantern-stage1-f03-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let halls = vec![
        "Pine Ridge".to_string(),
        "River Hall".to_string(),
        "Hilltop".to_string(),
    ];
    let kits = generate_fleet_kits(&tmp, "pine-ridge", &halls, &mut rng).unwrap();

    // Load Pine Ridge (kit 0) as a live HubServerState backed by LanternVaultPersistence.
    let key0 = fs::read_to_string(kits[0].dir.join("lantern.enc.key")).unwrap();
    let vpath0 = kits[0].dir.join("lantern.enc");
    let (vault0, sk0) = load_lantern_vault_with_session_key(&vpath0, key0.trim()).unwrap();
    let ferry0 = vault0.channel_ferry_secret("pine-ridge").unwrap();
    let names0 = vault0.build_petname_map();
    let rt0 = vault0.load_ops_runtime("pine-ridge", 20_600).unwrap();
    let cfg0 = HubConfig::new("127.0.0.1:0".into(), None, &mut rng);
    let mut pine = HubServerState::new(
        rt0,
        names0,
        cfg0,
        20_600,
        Some(Box::new(LanternVaultPersistence {
            vault: vault0,
            vault_path: vpath0.clone(),
            session_key: sk0.clone(),
        })),
    );
    pine.set_ferry_secret(ferry0);
    let now = Instant::now();

    // Trigger a verified PQ Burn on Hilltop (kit 2) BEFORE adopting a new channel!
    let stolen_id = kits[2].hub_id;
    let stolen_preimage: [u8; 32] = hex::decode(&kits[2].pq_burn_preimage_hex)
        .unwrap()
        .try_into()
        .unwrap();
    assert!(matches!(
        pine.trigger_local_pq_burn(stolen_id, stolen_preimage, now),
        lantern::ops_hub::PqBurnOutcome::Applied(_)
    ));
    assert!(pine.runtime.state.blocked_latch.contains(&stolen_id));
    assert_eq!(
        pine.runtime
            .state
            .committed
            .pq_burn_proofs
            .get(&stolen_id)
            .copied(),
        Some(stolen_preimage)
    );

    // 1. Even if Pine Ridge adopts another Hub's channel via a legacy HybridOptional invite,
    //    StrictPqMac MUST NOT downgrade, and pq_burn_commits + pq_burn_proofs MUST survive!
    let other_kp = MaskKeypair::generate(&mut rng);
    let other_id = PeerId::from(other_kp.public_key());
    let new_cid = [0x99u8; 16];
    let new_ferry = [0x77u8; 32];
    let legacy_invite =
        LanternPeerInvite::sign(&other_kp, "pine-ridge-v2", new_cid, new_ferry).unwrap();
    pine.pair_peer_or_invite(&legacy_invite).unwrap();

    assert_eq!(
        pine.runtime.state.config.channel_auth_mode,
        ChannelAuthMode::StrictPqMac,
        "StrictPqMac must NEVER downgrade to HybridOptional across adopt_and_merge_channel"
    );
    assert!(
        pine.runtime
            .state
            .config
            .pq_burn_commits
            .contains_key(&stolen_id),
        "old pq_burn_commits must be preserved across channel adoption"
    );
    assert!(
        pine.runtime.state.blocked_latch.contains(&stolen_id),
        "blocked_latch must stay intact across channel adoption"
    );
    assert_eq!(
        pine.runtime
            .state
            .committed
            .pq_burn_proofs
            .get(&stolen_id)
            .copied(),
        Some(stolen_preimage),
        "verified pq_burn_proofs must be preserved in adopted OpsState"
    );

    // Reload Pine Ridge's LNVT1 vault from disk and verify StrictPqMac + commits + proofs persisted!
    let (reloaded_v0, _) = load_lantern_vault_with_session_key(&vpath0, key0.trim()).unwrap();
    let reloaded_rt0 = reloaded_v0
        .load_ops_runtime(&hex::encode(new_cid), 20_600)
        .unwrap();
    assert_eq!(
        reloaded_rt0.state.config.channel_auth_mode,
        ChannelAuthMode::StrictPqMac
    );
    assert!(
        reloaded_rt0
            .state
            .config
            .pq_burn_commits
            .contains_key(&stolen_id)
    );
    assert_eq!(
        reloaded_rt0
            .state
            .committed
            .pq_burn_proofs
            .get(&stolen_id)
            .copied(),
        Some(stolen_preimage)
    );

    // 2. Two fresh unpaired `--init` (HybridOptional) Hubs link via 1-tap HubLinkGrantV1:
    //    both sides share 256-bit `ferry_secret` and MUST promote consistently to StrictPqMac
    //    without locking out either peer!
    let make_solo_hub = |name: &str, seed: u64| -> (PathBuf, HubServerState) {
        let mut r = ChaCha20Rng::seed_from_u64(seed);
        let p = tmp.join(format!("solo-{name}.enc"));
        let mut v = LanternVault::initialize(name, &mut r);
        v.ensure_channel("pine-ridge", &mut r).unwrap();
        let sk = derive_lantern_session_key_for_test("pass-pine-ridge", &mut r).unwrap();
        save_lantern_vault_with_session_key(&p, &sk, &mut v, &mut r).unwrap();
        let rt = v.load_ops_runtime("pine-ridge", 20_600).unwrap();
        assert_eq!(
            rt.state.config.channel_auth_mode,
            ChannelAuthMode::HybridOptional
        );
        let names = v.build_petname_map();
        let cfg = HubConfig::new("127.0.0.1:0".into(), None, &mut r);
        let hs = HubServerState::new(
            rt,
            names,
            cfg,
            20_600,
            Some(Box::new(LanternVaultPersistence {
                vault: v,
                vault_path: p.clone(),
                session_key: sk,
            })),
        );
        (p, hs)
    };
    let (p_west, mut west) = make_solo_hub("Pine West", 0x00F0_3011);
    let (p_east, mut east) = make_solo_hub("Pine East", 0x00F0_3022);
    let id_west = west.runtime.state.config.self_id;
    let id_east = east.runtime.state.config.self_id;

    let b_west = west.build_hub_beacon().unwrap().encode().unwrap();
    let b_east = east.build_hub_beacon().unwrap().encode().unwrap();
    ingest_meshcore_event_with_mode(
        &mut east,
        &MeshCoreEvent::RawDataPush {
            last_snr_quarter_db: 20,
            last_rssi_dbm: -70,
            payload: b_west,
        },
        Some(1),
        MeshCoreBridgeMode::Bridge,
        false,
        now,
    )
    .unwrap();
    ingest_meshcore_event_with_mode(
        &mut west,
        &MeshCoreEvent::RawDataPush {
            last_snr_quarter_db: 20,
            last_rssi_dbm: -70,
            payload: b_east,
        },
        Some(1),
        MeshCoreBridgeMode::Bridge,
        false,
        now,
    )
    .unwrap();

    west.approve_discovered_hub_link(id_east, now).unwrap();
    east.approve_discovered_hub_link(id_west, now).unwrap();

    for _ in 0..4 {
        let mut from_w = west.drain_rf_control_frames();
        from_w.extend(west.drain_eager_rf_frames(172));
        for raw in from_w {
            let rep = ingest_meshcore_event_with_mode(
                &mut east,
                &MeshCoreEvent::RawDataPush {
                    last_snr_quarter_db: 20,
                    last_rssi_dbm: -70,
                    payload: raw,
                },
                Some(1),
                MeshCoreBridgeMode::Bridge,
                false,
                now,
            )
            .unwrap();
            for r in rep {
                let _ = ingest_meshcore_event_with_mode(
                    &mut west,
                    &MeshCoreEvent::RawDataPush {
                        last_snr_quarter_db: 20,
                        last_rssi_dbm: -70,
                        payload: r,
                    },
                    Some(1),
                    MeshCoreBridgeMode::Bridge,
                    false,
                    now,
                )
                .unwrap();
            }
        }
        let mut from_e = east.drain_rf_control_frames();
        from_e.extend(east.drain_eager_rf_frames(172));
        for raw in from_e {
            let rep = ingest_meshcore_event_with_mode(
                &mut west,
                &MeshCoreEvent::RawDataPush {
                    last_snr_quarter_db: 20,
                    last_rssi_dbm: -70,
                    payload: raw,
                },
                Some(1),
                MeshCoreBridgeMode::Bridge,
                false,
                now,
            )
            .unwrap();
            for r in rep {
                let _ = ingest_meshcore_event_with_mode(
                    &mut east,
                    &MeshCoreEvent::RawDataPush {
                        last_snr_quarter_db: 20,
                        last_rssi_dbm: -70,
                        payload: r,
                    },
                    Some(1),
                    MeshCoreBridgeMode::Bridge,
                    false,
                    now,
                )
                .unwrap();
            }
        }
    }

    assert_eq!(
        west.runtime.state.config.channel_id,
        east.runtime.state.config.channel_id
    );
    assert_eq!(
        west.runtime.state.config.channel_auth_mode,
        ChannelAuthMode::StrictPqMac
    );
    assert_eq!(
        east.runtime.state.config.channel_auth_mode,
        ChannelAuthMode::StrictPqMac
    );
    assert_eq!(west.pq_channel_mac_key(), east.pq_channel_mac_key());
    assert!(west.pq_channel_mac_key().is_some());

    // Reload both vaults from disk and confirm StrictPqMac + matching ferry_secret persisted!
    let (vw_disk, _) =
        load_lantern_vault_with_session_key_for_test(&p_west, "pass-pine-ridge").unwrap();
    let (ve_disk, _) =
        load_lantern_vault_with_session_key_for_test(&p_east, "pass-pine-ridge").unwrap();
    assert_eq!(
        vw_disk.channel_ferry_secret("pine-ridge").unwrap(),
        ve_disk.channel_ferry_secret("pine-ridge").unwrap()
    );
    assert_eq!(
        vw_disk
            .load_ops_runtime("pine-ridge", 20_600)
            .unwrap()
            .state
            .config
            .channel_auth_mode,
        ChannelAuthMode::StrictPqMac
    );
    assert_eq!(
        ve_disk
            .load_ops_runtime("pine-ridge", 20_600)
            .unwrap()
            .state
            .config
            .channel_auth_mode,
        ChannelAuthMode::StrictPqMac
    );
    let _ = other_id;
    let _ = fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn stage1_f11_live_desk_pq_burn_route_csrf_persistence_and_broadcast() {
    use lantern::hub_access::DeskPin;
    use lantern::lantern_vault::{
        LanternVaultPersistence, generate_fleet_kits, load_lantern_vault_with_session_key,
    };

    let mut rng = ChaCha20Rng::seed_from_u64(0xF110_0001);
    let tmp = std::env::temp_dir().join(format!("lantern-stage1-f11-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let halls = vec!["Pine Ridge".to_string(), "Hilltop".to_string()];
    let kits = generate_fleet_kits(&tmp, "pine-ridge", &halls, &mut rng).unwrap();

    let key0 = fs::read_to_string(kits[0].dir.join("lantern.enc.key")).unwrap();
    let vpath0 = kits[0].dir.join("lantern.enc");
    let (vault0, sk0) = load_lantern_vault_with_session_key(&vpath0, key0.trim()).unwrap();
    let ferry0 = vault0.channel_ferry_secret("pine-ridge").unwrap();
    let names0 = vault0.build_petname_map();
    let rt0 = vault0.load_ops_runtime("pine-ridge", 20_600).unwrap();
    let pin = DeskPin::parse(&kits[0].desk_pin_display).unwrap();
    let mut cfg0 = HubConfig::new("127.0.0.1:0".into(), None, &mut rng);
    cfg0.rate_limit_burst = 200.0;
    cfg0.rate_limit_refill_per_sec = 200.0;
    cfg0.desk_pin = Some(pin.clone());
    let anon_csrf = cfg0.csrf_nonce.clone();
    let mut hs = HubServerState::new(
        rt0,
        names0,
        cfg0,
        20_600,
        Some(Box::new(LanternVaultPersistence {
            vault: vault0,
            vault_path: vpath0.clone(),
            session_key: sk0,
        })),
    );
    hs.set_ferry_secret(ferry0);
    let fix = TestHubFixture {
        state: Arc::new(Mutex::new(hs)),
        csrf: anon_csrf,
        pinner_kp: MaskKeypair::generate(&mut rng),
        pinner_id: PeerId::from_label("unused"),
        blob_dir: tmp.join("blobs"),
    };

    let stolen_id = kits[1].hub_id;
    let valid_token = format!("{}:{}", stolen_id.to_hex(), kits[1].pq_burn_preimage_hex);

    // 1. Unauthenticated guest POST /desk/pq-burn MUST be rejected with 403 Forbidden.
    let (st_unauth, _) = post_as(
        &fix,
        "/desk/pq-burn",
        &format!("csrf={}&token={valid_token}", fix.csrf),
        None,
    )
    .await;
    assert_eq!(st_unauth, 403);

    // 2. Sign in at /desk.
    let (st_login, hdrs_login) = post_as(
        &fix,
        "/desk/login",
        &format!("csrf={}&name=Dana&pin={}", fix.csrf, pin.display()),
        None,
    )
    .await;
    assert_eq!(st_login, 303);
    let desk_cookie = set_cookie_value(&hdrs_login, "bf_desk").expect("desk cookie");
    let (_, _, desk_html) = get_as(&fix, "/desk", Some(&desk_cookie)).await;
    assert!(desk_html.contains("action=/desk/pq-burn"), "{desk_html}");
    let desk_csrf = desk_html
        .split("name=csrf value=\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("desk csrf")
        .to_string();

    // 3. Bad CSRF with valid Desk cookie MUST be rejected with 403 Forbidden.
    let (st_bad_csrf, _) = post_as(
        &fix,
        "/desk/pq-burn",
        &format!("csrf=00000000000000000000000000000000&token={valid_token}"),
        Some(&desk_cookie),
    )
    .await;
    assert_eq!(st_bad_csrf, 403);

    // 4. Wrong preimage redirects to /desk?e=pq_burn and does NOT block Hilltop.
    let wrong_token = format!("{}:{}", stolen_id.to_hex(), "aa".repeat(32));
    let (st_wrong, hdrs_wrong) = post_as(
        &fix,
        "/desk/pq-burn",
        &format!("csrf={desk_csrf}&token={wrong_token}"),
        Some(&desk_cookie),
    )
    .await;
    assert_eq!(st_wrong, 303);
    assert!(hdrs_wrong.contains("/desk?e=pq_burn"), "{hdrs_wrong}");
    assert!(
        !fix.state
            .lock()
            .unwrap()
            .runtime
            .state
            .blocked_latch
            .contains(&stolen_id)
    );

    // 5. Valid BURN-CODES.txt token `<target_pk_hex>:<preimage_hex>` revokes Hilltop live,
    //    persists to LNVT1 vault, and queues 87B 0x26(0x25) eagerly on RF + UDP!
    let (st_ok, hdrs_ok) = post_as(
        &fix,
        "/desk/pq-burn",
        &format!("csrf={desk_csrf}&token={}", valid_token.replace(':', "%3A")),
        Some(&desk_cookie),
    )
    .await;
    assert_eq!(st_ok, 303);
    assert!(hdrs_ok.contains("/desk?ok=pq_burn"), "{hdrs_ok}");

    {
        let mut g = fix.state.lock().unwrap();
        assert!(g.runtime.state.blocked_latch.contains(&stolen_id));
        let rf = g.drain_rf_control_frames();
        assert_eq!(rf.len(), 1, "must queue single 0x26(0x25) frame on RF");
        assert_eq!(rf[0].len(), 87);
        let udp = g.drain_udp_control_frames();
        assert_eq!(udp.len(), 1, "must queue single 0x26(0x25) frame on UDP");
        assert_eq!(udp[0].1.len(), 87);
    }

    // Verify LNVT1 vault persistence on disk without shutting down the Hub!
    let (reloaded, _) = load_lantern_vault_with_session_key(&vpath0, key0.trim()).unwrap();
    let reloaded_rt = reloaded.load_ops_runtime("pine-ridge", 20_600).unwrap();
    assert!(reloaded_rt.state.blocked_latch.contains(&stolen_id));
    assert!(
        reloaded_rt
            .state
            .committed
            .pq_burn_proofs
            .contains_key(&stolen_id)
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn stage1_f09_stateless_udp_cookie_defeats_49b_replay_eviction_and_reflection() {
    use lantern::lantern_vault::generate_fleet_kits;
    use lantern::lantern_vault::load_lantern_vault_with_session_key;
    use lantern::ops_hub::{UdpDatagramIo, UdpPeerTable, ingest_udp_datagram, run_udp_sync_loop};
    use lantern_ops::{OPS_TAG_PQ_AUTH_V1, OpsWireFrame, decode_wire_frame_with_auth};
    use std::net::SocketAddr;
    use std::time::{Duration, Instant};

    let mut rng = ChaCha20Rng::seed_from_u64(0xF090_0001);
    let tmp = std::env::temp_dir().join(format!("lantern-stage1-f09-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let halls = vec!["Pine Ridge".to_string(), "River Hall".to_string()];
    let kits = generate_fleet_kits(&tmp, "pine-ridge", &halls, &mut rng).unwrap();

    let load_hub = |idx: usize, rng: &mut ChaCha20Rng| -> HubServerState {
        let key = fs::read_to_string(kits[idx].dir.join("lantern.enc.key")).unwrap();
        let (v, _) =
            load_lantern_vault_with_session_key(&kits[idx].dir.join("lantern.enc"), key.trim())
                .unwrap();
        let ferry = v.channel_ferry_secret("pine-ridge").unwrap();
        let names = v.build_petname_map();
        let rt = v.load_ops_runtime("pine-ridge", 20_600).unwrap();
        let cfg = HubConfig::new("127.0.0.1:0".into(), None, rng);
        let mut hs = HubServerState::new(rt, names, cfg, 20_600, None);
        hs.set_ferry_secret(ferry);
        hs
    };

    let mut pine = load_hub(0, &mut rng);
    let river = load_hub(1, &mut rng);
    let now = Instant::now();

    // Seed Pine Ridge with 16 check-ins across buckets so a naive bucket dump would blast >2 KB!
    for i in 0..16usize {
        let _ = pine
            .runtime
            .publish_guest_checkin(
                20_600,
                WelfareStatus::Safe,
                format!("PineGuest{i:02}"),
                "shelter cot".into(),
                |_| Ok(()),
            )
            .unwrap();
    }

    // Fill Pine Ridge's UdpPeerTable with 64 legitimate dynamic peers!
    let mut pine_peers = UdpPeerTable::new();
    let mut legit_peers = Vec::new();
    for i in 1..=64u8 {
        let sa: SocketAddr = format!("10.20.0.{i}:4970").parse().unwrap();
        assert!(pine_peers.touch(sa, now));
        legit_peers.push(sa);
    }
    assert_eq!(pine_peers.active_addrs(now).len(), 64);

    // Attacker captures ONE genuine 49B 0x26(SyncDigestV1) from River Hall and replays it from
    // 80 spoofed UDP SocketAddrs!
    let captured_49b = river.encode_sync_digest(55);
    assert_eq!(captured_49b.len(), 49);
    let mac_key = pine.pq_channel_mac_key();

    for i in 1..=80u8 {
        let spoof_sa: SocketAddr = format!("198.51.100.{i}:9999").parse().unwrap();
        let replies = ingest_udp_datagram(
            &mut pine,
            &mut pine_peers,
            spoof_sa,
            &captured_49b,
            100 + u32::from(i),
            now,
        )
        .unwrap();
        // MUST NOT dump any bucket repair txs or enter UdpPeerTable!
        assert!(!pine_peers.is_known(spoof_sa, now));
        assert!(
            replies.len() <= 1,
            "unverified UDP source must receive at most 1 stateless cookie challenge"
        );
        for (_, pkt) in &replies {
            assert!(
                pkt.len() < captured_49b.len(),
                "cookie challenge ({} B) must be strictly smaller than 49 B input (zero amplification)",
                pkt.len()
            );
            assert!(
                !matches!(
                    decode_wire_frame_with_auth(
                        pkt,
                        lantern_ops::ChannelAuthMode::StrictPqMac,
                        mac_key.as_ref(),
                    ),
                    Ok((OpsWireFrame::SignedTx(_), _))
                ),
                "must NEVER reflect SignedTx repairs to unverified dynamic UDP source"
            );
        }
    }
    // All 64 legitimate dynamic peers MUST still be intact in UdpPeerTable!
    for sa in &legit_peers {
        assert!(
            pine_peers.is_known(*sa, now),
            "replayed 49B digests must NEVER evict legitimate dynamic peers from UdpPeerTable"
        );
    }

    // Static `--udp-peer` entry MUST bypass the cookie challenge for instant 1-RTT repair!
    let static_river_sa: SocketAddr = "10.99.0.2:4970".parse().unwrap();
    let mut static_table = UdpPeerTable::new();
    static_table.add_static(static_river_sa);
    let instant_repairs = ingest_udp_datagram(
        &mut pine,
        &mut static_table,
        static_river_sa,
        &captured_49b,
        500,
        now,
    )
    .unwrap();
    assert_eq!(
        instant_repairs.len(),
        16,
        "static --udp-peer must receive immediate 1-RTT bucket repairs"
    );
    assert_eq!(instant_repairs[0].1[0], OPS_TAG_PQ_AUTH_V1);

    // Dynamic DHCP Spoke (`run_udp_sync_loop`) with NO static entry on Pine Ridge:
    // River Hall has Pine Ridge as static `--udp-peer`, while Pine Ridge has an empty UdpPeerTable.
    // `run_udp_sync_loop` must automatically complete the stateless BLAKE3 cookie echo and converge!
    struct ChanUdp {
        rx: tokio::sync::mpsc::UnboundedReceiver<(Vec<u8>, SocketAddr)>,
        peers: BTreeMap<SocketAddr, tokio::sync::mpsc::UnboundedSender<(Vec<u8>, SocketAddr)>>,
        local: SocketAddr,
    }
    impl UdpDatagramIo for ChanUdp {
        async fn recv_from(&mut self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
            match self.rx.recv().await {
                Some((pkt, src)) => {
                    let n = pkt.len().min(buf.len());
                    buf[..n].copy_from_slice(&pkt[..n]);
                    Ok((n, src))
                }
                None => Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "closed",
                )),
            }
        }
        async fn send_to(&mut self, buf: &[u8], target: SocketAddr) -> std::io::Result<usize> {
            if let Some(tx) = self.peers.get(&target) {
                let _ = tx.send((buf.to_vec(), self.local));
            }
            Ok(buf.len())
        }
    }

    let pine_addr: SocketAddr = "10.88.0.1:4970".parse().unwrap();
    let river_dhcp_addr: SocketAddr = "10.88.9.77:4970".parse().unwrap();
    let (tx_pine, rx_pine) = tokio::sync::mpsc::unbounded_channel();
    let (tx_river, rx_river) = tokio::sync::mpsc::unbounded_channel();

    // Seed River Hall with a fresh SyncDigest kick into Pine Ridge once loops start.
    let init_digest = river.encode_sync_digest(901);
    let pine_id = pine.runtime.state.config.self_id;
    let river_id = river.runtime.state.config.self_id;
    let pine_arc = Arc::new(Mutex::new(pine));
    let river_arc = Arc::new(Mutex::new(river));
    let n_pine = pine_arc.lock().unwrap().udp_notify();
    let n_river = river_arc.lock().unwrap().udp_notify();

    let sock_pine = ChanUdp {
        rx: rx_pine,
        peers: BTreeMap::from([(river_dhcp_addr, tx_river.clone())]),
        local: pine_addr,
    };
    let sock_river = ChanUdp {
        rx: rx_river,
        peers: BTreeMap::from([(pine_addr, tx_pine.clone())]),
        local: river_dhcp_addr,
    };
    let mut river_table = UdpPeerTable::new();
    river_table.add_static(pine_addr);

    let t_pine = tokio::spawn(run_udp_sync_loop(
        sock_pine,
        Arc::clone(&pine_arc),
        n_pine,
        UdpPeerTable::new(), // Pine Ridge does NOT know River Hall's new DHCP IP!
        pine_id,
        60,
    ));
    let t_river = tokio::spawn(run_udp_sync_loop(
        sock_river,
        Arc::clone(&river_arc),
        n_river,
        river_table,
        river_id,
        60,
    ));

    let _ = tx_pine.send((init_digest, river_dhcp_addr));
    let mut converged = false;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(15)).await;
        if river_arc
            .lock()
            .unwrap()
            .runtime
            .project_view()
            .roll_call_sorted
            .len()
            == 16
        {
            converged = true;
            break;
        }
    }
    t_pine.abort();
    t_river.abort();
    assert!(
        converged,
        "run_udp_sync_loop must automatically echo stateless UDP cookie and converge all 16 ops"
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn stage1_f07_trickle_repairs_triage_priority_salted_rank_and_bounds() {
    use lantern::lantern_vault::{generate_fleet_kits, load_lantern_vault_with_session_key};
    use lantern::ops_hub::{
        MAX_SPECULATIVE_RF_REPAIRS_PER_DIGEST, MAX_TRICKLE_REPAIRS, MeshCoreBridgeMode,
        ingest_meshcore_event_with_mode, tx_triage_tier,
    };
    use lantern_meshcore::meshcore::{MAX_RAW_PAYLOAD_LEN, MeshCoreEvent};
    use lantern_ops::{OpsWireFrame, TaskState, Urgency, decode_wire_frame_with_auth};
    use std::time::{Duration, Instant};

    let mut rng = ChaCha20Rng::seed_from_u64(0xF070_0001);
    let tmp = std::env::temp_dir().join(format!("lantern-stage1-f07-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let halls = vec![
        "Pine Ridge".to_string(),
        "River Hall".to_string(),
        "Hilltop".to_string(),
    ];
    let kits = generate_fleet_kits(&tmp, "pine-ridge", &halls, &mut rng).unwrap();

    let load_hub = |idx: usize, rng: &mut ChaCha20Rng| -> HubServerState {
        let key = fs::read_to_string(kits[idx].dir.join("lantern.enc.key")).unwrap();
        let (v, _) =
            load_lantern_vault_with_session_key(&kits[idx].dir.join("lantern.enc"), key.trim())
                .unwrap();
        let ferry = v.channel_ferry_secret("pine-ridge").unwrap();
        let names = v.build_petname_map();
        let rt = v.load_ops_runtime("pine-ridge", 20_600).unwrap();
        let cfg = HubConfig::new("127.0.0.1:0".into(), None, rng);
        let mut hs = HubServerState::new(rt, names, cfg, 20_600, None);
        hs.set_ferry_secret(ferry);
        hs
    };

    let mut pine = load_hub(0, &mut rng);
    let cold_river = load_hub(1, &mut rng);
    let now = Instant::now();

    // 0. Trigger a PQ Burn on Hilltop (Tier 0: PqBurn) so Pine Ridge holds a verified pq_burn_proof.
    let stolen_id = kits[2].hub_id;
    let stolen_pre: [u8; 32] = hex::decode(&kits[2].pq_burn_preimage_hex)
        .unwrap()
        .try_into()
        .unwrap();
    assert!(matches!(
        pine.trigger_local_pq_burn(stolen_id, stolen_pre, now),
        lantern::ops_hub::PqBurnOutcome::Applied(_)
    ));
    let _ = pine.drain_rf_control_frames();

    // Seed 96 low-priority Tier 5 Safe check-ins (~12 per bucket, so every bucket has > 4 ops!).
    for i in 0..96usize {
        let _ = pine
            .runtime
            .publish_guest_checkin(
                20_600,
                WelfareStatus::Safe,
                format!("SafeGuest{i:02}"),
                "ok".into(),
                |_| Ok(()),
            )
            .unwrap();
    }
    // Seed 1 Tier 4 TeamCheckIn, 1 Tier 3 OpenPostV2(Need), 1 Tier 2 GuestCheckIn(Help), 1 Tier 1 SetBulletin.
    let (team_tx, _) = pine
        .runtime
        .publish_local_atoms(
            20_600,
            &[OpsAtom::TeamCheckIn {
                slot: 0,
                status: WelfareStatus::Safe,
                active_in_field: true,
                headcount: 4,
                interval_mins: 30,
                geo: None,
                callsign: "SAR-1".into(),
                sector: "North Ridge".into(),
            }],
            |_| Ok(()),
        )
        .unwrap();
    let (need_tx, _) = pine
        .runtime
        .publish_local_atoms(
            20_600,
            &[OpsAtom::OpenPostV2 {
                slot: 0,
                slot_inc: 1,
                slot_seq: 1,
                post_kind: PostKind::Need,
                q_code: QCode::Med,
                urgency: Urgency::Emergency,
                confirmed: true,
                geo: None,
                place: "Pine Gym".into(),
                body: "Need oxygen".into(),
                contact: String::new(),
            }],
            |_| Ok(()),
        )
        .unwrap();
    let (assign_tx, _) = pine
        .runtime
        .publish_local_atoms(
            20_600,
            &[OpsAtom::AssignPost {
                target_author: pine.runtime.state.config.self_id,
                slot: 0,
                slot_inc: 1,
                slot_seq: 1,
                lamport: 1,
                state: TaskState::Assigned,
                confirmed: true,
                unit: "Medic-1".into(),
            }],
            |_| Ok(()),
        )
        .unwrap();
    let (help_tx, _) = pine
        .runtime
        .publish_guest_checkin(
            20_600,
            WelfareStatus::Help,
            "UrgentMaria".into(),
            "chest pain".into(),
            |_| Ok(()),
        )
        .unwrap();
    let bul_tx = pine
        .runtime
        .state
        .build_local_bulletin_tx(
            &pine.runtime.local_kp,
            20_600,
            "Boil water order in Pine Ridge".into(),
        )
        .unwrap();
    pine.runtime
        .drive_event_with_persist(OpsEvent::LocalPublishTx { tx: bul_tx.clone() }, |_| Ok(()))
        .unwrap();
    let _ = pine.drain_eager_rf_frames(MAX_RAW_PAYLOAD_LEN);

    assert_eq!(tx_triage_tier(&bul_tx), 1);
    assert_eq!(tx_triage_tier(&help_tx), 2);
    assert_eq!(tx_triage_tier(&need_tx), 3);
    assert_eq!(tx_triage_tier(&assign_tx), 3);
    assert_eq!(tx_triage_tier(&team_tx), 4);

    // Cold River Hall sends ONE SyncDigestV1 over RF with Trickle enabled!
    let cold_digest = cold_river.encode_sync_digest(12345);
    let immediate_rf = ingest_meshcore_event_with_mode(
        &mut pine,
        &MeshCoreEvent::RawDataPush {
            last_snr_quarter_db: 20,
            last_rssi_dbm: -70,
            payload: cold_digest,
        },
        Some(1),
        MeshCoreBridgeMode::Bridge,
        true,
        now,
    )
    .unwrap();

    // Tier 0 (`PqBurn`) emits immediately ahead of Trickle queue!
    let mac_key = pine.pq_channel_mac_key();
    assert_eq!(immediate_rf.len(), 1);
    assert!(matches!(
        decode_wire_frame_with_auth(
            &immediate_rf[0],
            lantern_ops::ChannelAuthMode::StrictPqMac,
            mac_key.as_ref(),
        ),
        Ok((OpsWireFrame::PqBurn(_), true))
    ));

    // Speculative full-bucket RF emissions per digest MUST be capped at <= 8 (`MAX_SPECULATIVE_RF_REPAIRS_PER_DIGEST`)!
    assert_eq!(MAX_SPECULATIVE_RF_REPAIRS_PER_DIGEST, 8);
    const { assert!(MAX_TRICKLE_REPAIRS <= 256) };
    let flushed = pine.flush_due_rf_repairs(
        now + Duration::from_secs(15),
        MAX_RAW_PAYLOAD_LEN,
        64, // ask for up to 64 txs, must only have queued <= 8 speculative txs from the 1 digest!
    );

    // Reassemble any 2-half frames to inspect exact tx order!
    let mut decoded_txs = Vec::new();
    let mut reasm = lantern_ops::OpsHalfReassembler::default();
    for frame in &flushed {
        match decode_wire_frame_with_auth(
            frame,
            lantern_ops::ChannelAuthMode::StrictPqMac,
            mac_key.as_ref(),
        )
        .unwrap()
        .0
        {
            OpsWireFrame::SignedTx(tx) => decoded_txs.push(tx),
            OpsWireFrame::TxHalf(half) => {
                if let Ok(Some(tx)) = reasm.push_half(half) {
                    decoded_txs.push(tx);
                }
            }
            other => panic!("unexpected repair frame: {other:?}"),
        }
    }
    assert_eq!(
        decoded_txs.len(),
        MAX_SPECULATIVE_RF_REPAIRS_PER_DIGEST,
        "must cap speculative RF emissions per digest to <= 8 txs (not all 45 ops!)"
    );

    // Verify flush order is strictly non-decreasing by triage_tier:
    // Tier 1 (Bulletin) -> Tier 2 (Help) -> Tier 3 (Need + AssignPost) -> Tier 4 (Team) -> Tier 5 (Safe)!
    let tiers: Vec<u8> = decoded_txs.iter().map(tx_triage_tier).collect();
    assert_eq!(
        &tiers[..5],
        &[1, 2, 3, 3, 4],
        "Trickle queue must flush Bulletin(1) < Help(2) < Need/Assign(3) < Team(4) < Safe(5), got {tiers:?}"
    );
    for w in tiers.windows(2) {
        assert!(w[0] <= w[1], "triage tiers must be monotonic: {tiers:?}");
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn stage2_f05_f06_desk_set_guest_disposition_active_hub_slot_reuse_and_assign_lamport_recovery()
 {
    use lantern::hub_access::{DeskAccess, DeskPin};
    use lantern_ops::{OpsAtomWire, SignedOpsTxV1, TaskState};

    let fix = spawn_test_hub("stage2-f05-f06", 200.0).await;
    let pin = DeskPin::parse("6789-2345").unwrap();
    {
        let mut g = fix.state.lock().unwrap();
        g.desk = DeskAccess::new(Some(pin.clone()));
        // Authorize `pinner_id` as a second coordinator + hub_relay so we can test both active
        // remote-Hub dismissal AND rogue-coordinator u32::MAX-1 Lamport recovery!
        let mut members = g.runtime.state.config.members.clone();
        let mut coordinators = g.runtime.state.config.coordinators.clone();
        let mut hub_relays = g.runtime.state.config.hub_relays.clone();
        members.insert(fix.pinner_id);
        coordinators.insert(fix.pinner_id);
        hub_relays.insert(fix.pinner_id);
        g.runtime
            .drive_event_with_persist(
                OpsEvent::ConfigureRoster {
                    members,
                    coordinators,
                    hub_relays,
                },
                |_| Ok(()),
            )
            .unwrap();
    }

    let (st, hdrs) = post_as(
        &fix,
        "/desk/login",
        &format!("csrf={}&name=Dana&pin={}", fix.csrf, pin.display()),
        None,
    )
    .await;
    assert_eq!(st, 303);
    let desk_cookie = set_cookie_value(&hdrs, "bf_desk").expect("desk cookie");
    let (_, _, desk_html) = get_as(&fix, "/desk", Some(&desk_cookie)).await;
    let desk_csrf = desk_html
        .split("name=csrf value=\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("desk csrf")
        .to_string();

    // --- Part A (F-05): Active-Hub Desk [Dismiss] via `0x0C SetGuestDisposition` + Slot Reuse ---
    // 1. Active (unblocked!) remote Hub `pinner_id` submits a duplicate/spam HELP guest row on slot 0.
    let ch_id = fix.state.lock().unwrap().runtime.state.config.channel_id;
    let spam_tx = SignedOpsTxV1::sign(
        &fix.pinner_kp,
        &ch_id,
        1,
        1,
        20_500,
        vec![OpsAtomWire::GuestCheckIn {
            slot: 0,
            status: WelfareStatus::Help,
            handle: "DuplicateSpam".into(),
            note: "test".into(),
        }],
    )
    .unwrap();
    fix.state
        .lock()
        .unwrap()
        .ingest_signed_tx(spam_tx, std::time::Instant::now())
        .unwrap();
    assert!(
        roll_rows(&fix).iter().any(|(h, _)| h == "DuplicateSpam"),
        "spam row should initially appear on active Roll Call"
    );

    // 2. Desk clicks [Dismiss] on the ACTIVE (unblocked) remote Hub's guest row!
    let remote_hex = fix.pinner_id.to_hex();
    let (st_dis, _) = post_as(
        &fix,
        "/desk/resolve-guest",
        &format!(
            "csrf={desk_csrf}&hub={remote_hex}&slot=0&inc=1&seq=1&action=dismiss&redirect=/roll"
        ),
        Some(&desk_cookie),
    )
    .await;
    assert_eq!(st_dis, 303);
    assert!(
        !roll_rows(&fix).iter().any(|(h, _)| h == "DuplicateSpam"),
        "F-05: POST /desk/resolve-guest must dismiss guest row even when its Hub is active/unblocked"
    );

    // 3. Later, a real family reuses `(pinner_id, slot=0)` at `(inc=1, seq=2)`:
    //    `0x0C SetGuestDisposition` bound to `(1, 1)` MUST NOT poison `(1, 2)`!
    let real_family_tx = SignedOpsTxV1::sign(
        &fix.pinner_kp,
        &ch_id,
        1,
        2,
        20_500,
        vec![OpsAtomWire::GuestCheckIn {
            slot: 0,
            status: WelfareStatus::Help,
            handle: "PineFamily".into(),
            note: "need blankets".into(),
        }],
    )
    .unwrap();
    fix.state
        .lock()
        .unwrap()
        .ingest_signed_tx(real_family_tx, std::time::Instant::now())
        .unwrap();
    assert!(
        roll_rows(&fix)
            .iter()
            .any(|(h, s)| h == "PineFamily" && *s == WelfareStatus::Help),
        "F-05: reused guest slot at higher (inc, seq) must NEVER be poisoned by prior dismissal"
    );

    // 4. Rogue coordinator `pinner_id` maliciously dismisses a local guest row `(hub_id, slot=0)`,
    //    then `pinner_id` is blocked via POST /desk/block-peer -> honest guest row immediately reappears!
    checkin_as(&fix, None, "HonestNeighbor", "help").await;
    let (local_hub_id, local_slot, local_inc, local_seq) = {
        let g = fix.state.lock().unwrap();
        let row = g
            .runtime
            .project_view()
            .roll_call_sorted
            .into_iter()
            .find(|r| r.handle == "HonestNeighbor")
            .unwrap();
        match row.subject {
            SubjectKey::Guest { hub, slot } => (hub, slot, row.inc, row.seq),
            _ => panic!("expected guest"),
        }
    };
    let rogue_dismiss = SignedOpsTxV1::sign(
        &fix.pinner_kp,
        &ch_id,
        1,
        3,
        20_500,
        vec![OpsAtomWire::SetGuestDisposition {
            action: lantern_ops::ClearQuarantineAction::Dismiss,
            hub_prefix: local_hub_id.prefix8(),
            slot: local_slot,
            target_inc: local_inc,
            target_seq: local_seq,
        }],
    )
    .unwrap();
    fix.state
        .lock()
        .unwrap()
        .ingest_signed_tx(rogue_dismiss, std::time::Instant::now())
        .unwrap();
    assert!(
        !roll_rows(&fix).iter().any(|(h, _)| h == "HonestNeighbor"),
        "unblocked coordinator dismissal hides row"
    );

    // --- Part B (F-06): Rogue coordinator inflates AssignPost lamport to u32::MAX - 1 ---
    post_board(&fix, "need", "med", "Pine+Ridge+first+aid").await;
    let post_view = {
        let g = fix.state.lock().unwrap();
        g.runtime
            .project_view()
            .board_sorted
            .into_iter()
            .find(|p| p.body == "Pine Ridge first aid")
            .unwrap()
    };
    let rogue_assign = SignedOpsTxV1::sign(
        &fix.pinner_kp,
        &ch_id,
        1,
        4,
        20_500,
        vec![OpsAtomWire::AssignPost {
            target_author_prefix: post_view.key.author.prefix8(),
            slot: post_view.key.slot,
            slot_inc: post_view.slot_inc,
            slot_seq: post_view.slot_seq,
            lamport: u32::MAX - 1,
            state: TaskState::Hold,
            confirmed: false,
            unit: "RogueHold".into(),
        }],
    )
    .unwrap();
    fix.state
        .lock()
        .unwrap()
        .ingest_signed_tx(rogue_assign, std::time::Instant::now())
        .unwrap();

    // Honest Desk assigns the post BEFORE blocking the rogue coordinator (hitting lamport = u32::MAX!).
    let post_k = format!(
        "{}:{}:{}:{}",
        hex::encode(&post_view.key.author.0[..8]),
        post_view.key.slot,
        post_view.slot_inc,
        post_view.slot_seq
    );
    let (st_a1, _) = post_as(
        &fix,
        "/assign",
        &format!("csrf={desk_csrf}&k={post_k}&state=assigned&unit=Medic-1"),
        Some(&desk_cookie),
    )
    .await;
    assert_eq!(st_a1, 303);

    // Now Desk blocks rogue coordinator `pinner_id`!
    // 1) `HonestNeighbor` reappears immediately (`C6`), AND
    // 2) Honest Desk can STILL update `/assign` cleanly (self-excluding `next_assign_lamport_for` recovers to 1)!
    let (st_blk, _) = post_as(
        &fix,
        "/desk/block-peer",
        &format!("csrf={desk_csrf}&peer={remote_hex}"),
        Some(&desk_cookie),
    )
    .await;
    assert_eq!(st_blk, 303);
    assert!(
        roll_rows(&fix).iter().any(|(h, _)| h == "HonestNeighbor"),
        "C6: blocking rogue coordinator must immediately reverse their 0x0C dismissal"
    );

    let (st_a2, _) = post_as(
        &fix,
        "/assign",
        &format!("csrf={desk_csrf}&k={post_k}&state=assigned&unit=Medic-2"),
        Some(&desk_cookie),
    )
    .await;
    assert_eq!(
        st_a2, 303,
        "F-06: POST /assign must self-heal from u32::MAX after rogue coordinator is blocked"
    );
    let updated_post = fix
        .state
        .lock()
        .unwrap()
        .runtime
        .project_view()
        .board_sorted
        .into_iter()
        .find(|p| p.body == "Pine Ridge first aid")
        .unwrap();
    assert_eq!(updated_post.assigned_unit, "Medic-2");
}

#[test]
fn stage2_f04_transitive_4hub_one_tap_link_and_roster_vouch_convergence() {
    use lantern::lantern_vault::LanternVault;
    use lantern::ops_hub::{MeshCoreBridgeMode, ingest_meshcore_event_with_mode};
    use lantern_meshcore::meshcore::{MAX_RAW_PAYLOAD_LEN, MeshCoreEvent};
    use lantern_ops::ChannelAuthMode;
    use std::time::{Duration, Instant};

    let make_hub = |name: &str, seed: u64| -> HubServerState {
        let mut r = ChaCha20Rng::seed_from_u64(seed);
        let mut v = LanternVault::initialize(name, &mut r);
        v.ensure_channel("pine-ridge", &mut r).unwrap();
        let rt = v.load_ops_runtime("pine-ridge", 20_600).unwrap();
        let names = v.build_petname_map();
        let cfg = HubConfig::new("127.0.0.1:0".into(), None, &mut r);
        HubServerState::new(rt, names, cfg, 20_600, None)
    };

    // 4 initially unlinked ad-hoc Shelter Hubs!
    let mut hubs = [
        make_hub("Pine North", 0x0404_0001),
        make_hub("Pine South", 0x0404_0002),
        make_hub("Pine East", 0x0404_0003),
        make_hub("Pine West", 0x0404_0004),
    ];
    let ids: Vec<PeerId> = hubs
        .iter()
        .map(|h| h.runtime.state.config.self_id)
        .collect();
    let mut now = Instant::now();

    // Seed each hall with a local guest check-in BEFORE linking so `Adopt & Merge` + transitive
    // `0x28 RosterVouchV1` must preserve and converge all 4 halls' check-ins!
    for (idx, label) in ["NorthFam", "SouthFam", "EastFam", "WestFam"]
        .iter()
        .enumerate()
    {
        let _ = hubs[idx]
            .runtime
            .publish_guest_checkin(
                20_600,
                WelfareStatus::Safe,
                (*label).to_string(),
                "present".into(),
                |_| Ok(()),
            )
            .unwrap();
        let _ = hubs[idx].drain_eager_rf_frames(MAX_RAW_PAYLOAD_LEN);
    }

    let pump_rf_mesh = |hubs: &mut [HubServerState; 4], now: &mut Instant, rounds: usize| {
        for r in 0..rounds {
            *now += Duration::from_secs(6);
            let mut broadcast_bus: Vec<(usize, Vec<u8>)> = Vec::new();
            for (src, h) in hubs.iter_mut().enumerate() {
                for f in h.drain_rf_control_frames() {
                    assert!(
                        f.len() <= MAX_RAW_PAYLOAD_LEN,
                        "control frame {}B > 172B",
                        f.len()
                    );
                    broadcast_bus.push((src, f));
                }
                for f in h.drain_eager_rf_frames(MAX_RAW_PAYLOAD_LEN) {
                    assert!(f.len() <= MAX_RAW_PAYLOAD_LEN);
                    broadcast_bus.push((src, f));
                }
                for f in h.flush_due_rf_repairs(*now, MAX_RAW_PAYLOAD_LEN, 8) {
                    assert!(f.len() <= MAX_RAW_PAYLOAD_LEN);
                    broadcast_bus.push((src, f));
                }
                if r % 2 == 1 {
                    let d = h.encode_sync_digest(500 + (src as u32) * 31 + r as u32);
                    broadcast_bus.push((src, d));
                }
            }
            let mut depth = 0usize;
            while !broadcast_bus.is_empty() && depth < 6 {
                depth += 1;
                let batch = std::mem::take(&mut broadcast_bus);
                for (src, payload) in batch {
                    for (dst, h_dst) in hubs.iter_mut().enumerate() {
                        if dst == src {
                            continue;
                        }
                        let replies = ingest_meshcore_event_with_mode(
                            h_dst,
                            &MeshCoreEvent::RawDataPush {
                                last_snr_quarter_db: 20,
                                last_rssi_dbm: -70,
                                payload: payload.clone(),
                            },
                            Some(1),
                            MeshCoreBridgeMode::Bridge,
                            false,
                            *now,
                        )
                        .unwrap();
                        for rep in replies {
                            assert!(
                                rep.len() <= MAX_RAW_PAYLOAD_LEN,
                                "RF reply {}B exceeded 172B MTU",
                                rep.len()
                            );
                            broadcast_bus.push((dst, rep));
                        }
                    }
                }
            }
        }
    };

    // Step 1: 1-tap link Hub 0 (North) <-> Hub 1 (South).
    for h in &mut hubs {
        h.queue_hub_beacon();
    }
    pump_rf_mesh(&mut hubs, &mut now, 2);
    hubs[0].approve_discovered_hub_link(ids[1], now).unwrap();
    hubs[1].approve_discovered_hub_link(ids[0], now).unwrap();
    pump_rf_mesh(&mut hubs, &mut now, 3);

    // Step 2: 1-tap link ONLY Hub 0 (North) <-> Hub 2 (East) — Hub 1 (South) NEVER taps East!
    // Deliberately stagger taps so North taps first, RF frames fly, and East taps 6s later!
    for h in &mut hubs {
        h.queue_hub_beacon();
    }
    pump_rf_mesh(&mut hubs, &mut now, 2);
    hubs[0].approve_discovered_hub_link(ids[2], now).unwrap();
    pump_rf_mesh(&mut hubs, &mut now, 2);
    hubs[2].approve_discovered_hub_link(ids[0], now).unwrap();
    pump_rf_mesh(&mut hubs, &mut now, 4);

    // Step 3: 1-tap link ONLY Hub 2 (East) <-> Hub 3 (West) — neither North nor South taps West!
    for h in &mut hubs {
        h.queue_hub_beacon();
    }
    pump_rf_mesh(&mut hubs, &mut now, 2);
    hubs[2].approve_discovered_hub_link(ids[3], now).unwrap();
    hubs[3].approve_discovered_hub_link(ids[2], now).unwrap();
    pump_rf_mesh(&mut hubs, &mut now, 5);

    // Verify ALL 4 hubs share the exact same channel_id, StrictPqMac, 4-peer roster, and Roll Call!
    let expected_cid = hubs[0].runtime.state.config.channel_id;
    let expected_members: BTreeSet<PeerId> = ids.iter().copied().collect();
    let expected_view = hubs[0].runtime.project_view();
    assert_eq!(expected_view.roll_call_sorted.len(), 4);

    for (idx, h) in hubs.iter().enumerate() {
        assert_eq!(h.runtime.state.config.channel_id, expected_cid);
        assert_eq!(
            h.runtime.state.config.channel_auth_mode,
            ChannelAuthMode::StrictPqMac
        );
        // D15: transitively vouched Hubs live in the effective roster, not the Desk anchors.
        assert_eq!(
            h.runtime.state.effective_roster().members,
            expected_members,
            "Hub {idx} failed transitive 0x28 RosterVouchV1 convergence"
        );
        assert_eq!(
            h.runtime.project_view(),
            expected_view,
            "Hub {idx} view diverged after 4-hub transitive pairing"
        );
    }

    // Verify 0 repair storm once converged!
    let digest0 = hubs[0].encode_sync_digest(9999);
    for h in hubs.iter_mut().skip(1) {
        let rep = ingest_meshcore_event_with_mode(
            h,
            &MeshCoreEvent::RawDataPush {
                last_snr_quarter_db: 20,
                last_rssi_dbm: -70,
                payload: digest0.clone(),
            },
            Some(1),
            MeshCoreBridgeMode::Bridge,
            false,
            now + Duration::from_secs(30),
        )
        .unwrap();
        assert!(
            rep.is_empty(),
            "converged 4-hub network must emit 0 repair frames on SyncDigest"
        );
    }
}

#[test]
fn stage2_f07_sync_sub_digest_512_guest_single_loss_drilldown_and_toa_trickle_window() {
    use lantern::lantern_vault::{generate_fleet_kits, load_lantern_vault_with_session_key};
    use lantern::ops_hub::{MeshCoreBridgeMode, ingest_meshcore_event_with_mode};
    use lantern::radio_transport::{MeshCoreTransport, RadioBridgeParams, RadioBridgeSession};
    use lantern_meshcore::meshcore::{MAX_RAW_PAYLOAD_LEN, MeshCoreEvent};
    use lantern_ops::{OPS_TAG_PQ_AUTH_V1, OpsWireFrame, decode_wire_frame_with_auth};
    use std::time::{Duration, Instant};

    let mut rng = ChaCha20Rng::seed_from_u64(0x2700_0512);
    let tmp = std::env::temp_dir().join(format!("lantern-stage2-f07-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let halls = vec!["Pine Ridge".to_string(), "River Hall".to_string()];
    let kits = generate_fleet_kits(&tmp, "pine-ridge", &halls, &mut rng).unwrap();

    let load_hub = |idx: usize, rng: &mut ChaCha20Rng| -> HubServerState {
        let key = fs::read_to_string(kits[idx].dir.join("lantern.enc.key")).unwrap();
        let (v, _) =
            load_lantern_vault_with_session_key(&kits[idx].dir.join("lantern.enc"), key.trim())
                .unwrap();
        let ferry = v.channel_ferry_secret("pine-ridge").unwrap();
        let names = v.build_petname_map();
        let rt = v.load_ops_runtime("pine-ridge", 20_600).unwrap();
        let cfg = HubConfig::new("127.0.0.1:0".into(), None, rng);
        let mut hs = HubServerState::new(rt, names, cfg, 20_600, None);
        hs.set_ferry_secret(ferry);
        hs
    };

    let mut pine = load_hub(0, &mut rng);
    let mut river = load_hub(1, &mut rng);
    let now = Instant::now();

    // Populate Pine Ridge with 512 guests (~64 ops per bucket!), replicating 511 of them to River Hall
    // and dropping guest #333 (simulating 1 dropped LoRa packet in a 512-guest shelter!).
    for i in 0..512usize {
        let (tx, _) = pine
            .runtime
            .publish_guest_checkin(
                20_600,
                if i == 333 {
                    WelfareStatus::Help
                } else {
                    WelfareStatus::Safe
                },
                format!("Guest{i:03}"),
                "cot".into(),
                |_| Ok(()),
            )
            .unwrap();
        if i != 333 {
            river.ingest_signed_tx(tx, now).unwrap();
        }
    }
    let _ = pine.drain_eager_rf_frames(MAX_RAW_PAYLOAD_LEN);
    let _ = river.drain_eager_rf_frames(MAX_RAW_PAYLOAD_LEN);
    assert_eq!(river.runtime.project_view().roll_call_sorted.len(), 511);

    // River Hall broadcasts its 49B 0x26(SyncDigestV1) over RF!
    // Without 0x27 SyncSubDigestV1, Pine Ridge would dump ~64 full txs from the mismatched bucket.
    // With 0x27 SyncSubDigestV1:
    //   1. Pine Ridge emits 1 `0x26(0x27 SyncSubDigestV1)` (`155 B <= 172 B`), 0 full-bucket ops!
    //   2. River Hall replies with 1 `0x26(0x27 SyncSubDigestV1)` (`155 B <= 172 B`)!
    //   3. Pine Ridge emits ONLY the ~1-2 ops in the differing 1/512th sub-bucket!
    let mac_key = pine.pq_channel_mac_key();
    let river_digest = river.encode_sync_digest(777);
    let step1_from_pine = ingest_meshcore_event_with_mode(
        &mut pine,
        &MeshCoreEvent::RawDataPush {
            last_snr_quarter_db: 20,
            last_rssi_dbm: -70,
            payload: river_digest,
        },
        Some(1),
        MeshCoreBridgeMode::Bridge,
        true,
        now,
    )
    .unwrap();
    assert_eq!(
        step1_from_pine.len(),
        1,
        "must emit single 0x27 SyncSubDigestV1 drill-down instead of full bucket"
    );
    assert_eq!(step1_from_pine[0][0], OPS_TAG_PQ_AUTH_V1);
    assert_eq!(
        step1_from_pine[0].len(),
        155,
        "0x26(SyncSubDigestV1) must be exact 155B <= 172B"
    );
    assert!(matches!(
        decode_wire_frame_with_auth(
            &step1_from_pine[0],
            lantern_ops::ChannelAuthMode::StrictPqMac,
            mac_key.as_ref(),
        ),
        Ok((OpsWireFrame::SyncSubDigest(_), true))
    ));
    // And 0 speculative full-bucket ops were dumped into trickle_repairs!
    assert!(
        pine.flush_due_rf_repairs(now + Duration::from_secs(20), MAX_RAW_PAYLOAD_LEN, 64)
            .is_empty(),
        "crowded bucket drill-down must wait for SyncSubDigestV1 instead of dumping full bucket"
    );

    // Deliver Pine's SyncSubDigestV1 to River -> River echoes its SyncSubDigestV1.
    let step2_from_river = ingest_meshcore_event_with_mode(
        &mut river,
        &MeshCoreEvent::RawDataPush {
            last_snr_quarter_db: 20,
            last_rssi_dbm: -70,
            payload: step1_from_pine[0].clone(),
        },
        Some(1),
        MeshCoreBridgeMode::Bridge,
        true,
        now + Duration::from_secs(1),
    )
    .unwrap();
    assert_eq!(step2_from_river.len(), 1);
    assert_eq!(step2_from_river[0].len(), 155);

    // Deliver River's SyncSubDigestV1 to Pine -> Pine queues ONLY the exact sub-bucket's ~1-2 ops!
    let step3_ctrl = ingest_meshcore_event_with_mode(
        &mut pine,
        &MeshCoreEvent::RawDataPush {
            last_snr_quarter_db: 20,
            last_rssi_dbm: -70,
            payload: step2_from_river[0].clone(),
        },
        Some(1),
        MeshCoreBridgeMode::Bridge,
        true,
        now + Duration::from_secs(2),
    )
    .unwrap();
    assert!(
        step3_ctrl.is_empty(),
        "must not ping-pong a 3rd SyncSubDigestV1 on the same (salt, bucket)"
    );

    let sub_repairs =
        pine.flush_due_rf_repairs(now + Duration::from_secs(20), MAX_RAW_PAYLOAD_LEN, 64);
    assert!(
        !sub_repairs.is_empty() && sub_repairs.len() <= 4,
        "sub-bucket drill-down must emit <= 4 frames (vs 64+ full-bucket dump), got {}",
        sub_repairs.len()
    );
    for f in &sub_repairs {
        assert!(f.len() <= MAX_RAW_PAYLOAD_LEN);
        ingest_meshcore_event_with_mode(
            &mut river,
            &MeshCoreEvent::RawDataPush {
                last_snr_quarter_db: 20,
                last_rssi_dbm: -70,
                payload: f.clone(),
            },
            Some(1),
            MeshCoreBridgeMode::Bridge,
            true,
            now + Duration::from_secs(3),
        )
        .unwrap();
    }
    assert_eq!(river.runtime.project_view().roll_call_sorted.len(), 512);
    assert_eq!(river.runtime.project_view(), pine.runtime.project_view());

    // Also verify `RadioBridgeSession` wires `rf_trickle_listen_window_ms()` (~4,060..9,744 ms on
    // LongFast) directly into `HubServerState`'s Trickle repair `due_at`!
    struct DummySerial;
    impl lantern::ops_hub::MeshSerialIo for DummySerial {
        fn read_chunk(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            Ok(0)
        }
        fn write_all(&mut self, _data: &[u8]) -> std::io::Result<()> {
            Ok(())
        }
        fn is_healthy(&self) -> bool {
            true
        }
    }
    let pine_self = pine.runtime.state.config.self_id;
    let slot0 = pine.register_radio_transport(RadioLink::Up);
    let pine_arc = Arc::new(Mutex::new(pine));
    let mut mc =
        MeshCoreTransport::connect_and_init(DummySerial, 1, 0, MeshCoreBridgeMode::Bridge).unwrap();
    let mut sess = RadioBridgeSession::new(
        RadioBridgeParams::meshtastic_default(
            slot0,
            pine_self,
            MeshCoreBridgeMode::Bridge,
            "Lantern".into(),
            0,
            60,
        ),
        1,
        now,
    );
    let (win_min_ms, _win_max_ms) = sess.rf_trickle_listen_window_ms();
    assert!(win_min_ms >= 3_800);
    sess.poll_once(&mut mc, &pine_arc, |_| {}, now);

    // Create 1 new op on Pine so bucket has 1 new diff against River's small-bucket / sub-digest,
    // feed River's SyncSubDigestV1 at `t_sub`, and confirm it does NOT flush at `t_sub + 1,500 ms`
    // (old 150..1,150 ms UDP window), only flushing after `>= win_min_ms` (~4,060..9,744 ms)!
    let t_sub = now + Duration::from_secs(30);
    let missing_sub = {
        let mut g = pine_arc.lock().unwrap();
        let (tx_new, _) = g
            .runtime
            .publish_guest_checkin(
                20_600,
                WelfareStatus::Help,
                "ToaWindowCheck".into(),
                "urgent".into(),
                |_| Ok(()),
            )
            .unwrap();
        let _ = g.drain_eager_rf_frames_for(slot0, MAX_RAW_PAYLOAD_LEN);
        let b_idx = lantern_ops::bucket_index(&tx_new.op_hash().unwrap()) as u8;
        let sub = lantern_ops::compute_sync_sub_digest(&river.runtime.state, 888, b_idx);
        river.wrap_wire_frame(sub.encode().to_vec())
    };
    {
        let mut g = pine_arc.lock().unwrap();
        g.ingest_radio_inbound(
            slot0,
            lantern::radio_transport::RadioInbound::RawSyncFrame {
                payload: missing_sub,
            },
            true,
            t_sub,
        )
        .unwrap();
        assert!(
            g.flush_due_rf_repairs_for(
                slot0,
                t_sub + Duration::from_millis(1_500),
                MAX_RAW_PAYLOAD_LEN,
                4,
            )
            .is_empty(),
            "ToA-scaled Trickle window ({win_min_ms}ms+) must not expire after 1.5s"
        );
        assert!(
            !g.flush_due_rf_repairs_for(
                slot0,
                t_sub + Duration::from_millis(11_000),
                MAX_RAW_PAYLOAD_LEN,
                4,
            )
            .is_empty(),
            "ToA-scaled Trickle repair must flush once LongFast listen window elapses"
        );
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn stage2_guest_batching_adopt_and_merge_packs_4_guests_per_tx_and_preserves_ownership() {
    use lantern::lantern_vault::LanternPeerInvite;
    use lantern_meshcore::meshcore::MAX_RAW_PAYLOAD_LEN;

    let fix = spawn_test_hub("stage2-guest-batch", 500.0).await;

    // 1. Check in 20 distinct Wi-Fi households (capturing browser cookie for household #7!).
    let mut cookie_7: Option<String> = None;
    for i in 0..20usize {
        let (st, hdrs) = post_as(
            &fix,
            "/checkin",
            &format!("csrf={}&handle=Fam{i:02}&status=safe&note=hall", fix.csrf),
            None,
        )
        .await;
        assert_eq!(st, 303);
        if i == 7 {
            cookie_7 = set_cookie_value(&hdrs, "bf_id");
        }
    }
    let cookie_7 = cookie_7.expect("browser cookie for Fam07");
    {
        let mut g = fix.state.lock().unwrap();
        let _ = g.drain_eager_rf_frames(MAX_RAW_PAYLOAD_LEN);
        let _ = g.drain_eager_udp_txs();
    }

    // 2. Adopt a peer channel via `lantern1:` invite -> `adopt_and_merge_channel` must use
    //    `OpsState::build_local_guest_batch_txs` to pack 20 guests into 5 `SignedOpsTxV1`s (4 per tx)!
    let mut rng = ChaCha20Rng::seed_from_u64(0xBA7C_0020);
    let inviter_kp = MaskKeypair::generate(&mut rng);
    let new_cid = [0x5Au8; 16];
    let new_ferry = [0xA5u8; 32];
    let invite = LanternPeerInvite::sign(&inviter_kp, "pine-ridge", new_cid, new_ferry).unwrap();

    let (eager_udp, eager_rf, committed_tx_count) = {
        let mut g = fix.state.lock().unwrap();
        g.pair_peer_or_invite(&invite).unwrap();
        let udp = g.drain_eager_udp_txs();
        let rf = g.drain_eager_rf_frames(MAX_RAW_PAYLOAD_LEN);
        let cnt = g.runtime.state.committed.op_log.len();
        (udp, rf, cnt)
    };

    assert_eq!(
        committed_tx_count, 5,
        "20 compact GuestCheckIns must batch 4-per-tx into 5 SignedOpsTxV1s (got {committed_tx_count})"
    );
    assert_eq!(eager_udp.len(), 5);
    assert!(
        eager_rf.len() <= 10,
        "batched RF frames ({}) must be drastically smaller than 20 unbatched frames",
        eager_rf.len()
    );
    assert_eq!(roll_rows(&fix).len(), 20);

    // 3. Household #7 (`cookie_7`) updates its status to HELP after channel adoption:
    //    `new_guest_rows` must recognize `(slot, tx.inc, tx.seq)` from the 4-atom batch tx so
    //    Fam07 updates its existing slot in place (still 20 rows total, not 21)!
    let (_, _, home_7) = get_as(&fix, "/", Some(&cookie_7)).await;
    let guest_csrf = home_7
        .split("name=csrf value=\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("guest csrf");
    let (st_upd, _) = post_as(
        &fix,
        "/checkin",
        &format!("csrf={guest_csrf}&handle=Fam07&status=help&note=medical"),
        Some(&cookie_7),
    )
    .await;
    assert_eq!(st_upd, 303);
    let rows_after = roll_rows(&fix);
    assert_eq!(
        rows_after.len(),
        20,
        "browser cookie ownership must survive 4-atom batched Adopt & Merge"
    );
    assert!(rows_after.contains(&("Fam07".to_string(), WelfareStatus::Help)));
}

/// The fields a browser would submit for the `action` button on the only guest row of `html`.
fn guest_form(html: &str, action: &str) -> String {
    let form = html
        .split("<form ")
        .find(|f| {
            f.contains("action=/desk/resolve-guest") && f.contains(&format!("value={action}>"))
        })
        .expect("guest action form");
    let form = &form[..form.find("</form>").unwrap()];
    form.split("<input type=hidden name=")
        .skip(1)
        .map(|i| {
            let (name, rest) = i.split_once(" value=").unwrap();
            let value = rest[..rest.find('>').unwrap()].trim_matches('"');
            format!("{name}={value}")
        })
        .collect::<Vec<_>>()
        .join("&")
}

/// `C15`: a Desk action applies only to the exact entry staff were looking at. While a page is
/// open, the guest's slot can be reused for someone else.
#[tokio::test]
async fn c15_stale_desk_page_never_acts_on_a_different_guest() {
    let pin = lantern::hub_access::DeskPin::parse("2345-6789").unwrap();
    let fix = spawn_test_hub("c15stale", 100.0).await;
    fix.state.lock().unwrap().desk = lantern::hub_access::DeskAccess::new(Some(pin.clone()));
    let (st, hdrs) = post_as(
        &fix,
        "/desk/login",
        &format!("csrf={}&pin={}", fix.csrf, pin.display()),
        None,
    )
    .await;
    assert_eq!(st, 303);
    let desk = set_cookie_value(&hdrs, "bf_desk").expect("desk session");

    let self_id = fix.state.lock().unwrap().runtime.state.config.self_id;
    let put_guest = |handle: &str| {
        let mut g = fix.state.lock().unwrap();
        let tx = g
            .runtime
            .state
            .build_local_tx(
                &g.runtime.local_kp,
                20_500,
                &[OpsAtom::GuestCheckIn {
                    slot: 0,
                    status: WelfareStatus::Help,
                    handle: handle.into(),
                    note: "needs insulin".into(),
                }],
            )
            .unwrap();
        g.runtime
            .drive_event_with_persist(OpsEvent::LocalPublishTx { tx }, |_| Ok(()))
            .unwrap();
        assert!(
            g.runtime
                .state
                .committed
                .roll_call
                .contains_key(&SubjectKey::Guest {
                    hub: self_id,
                    slot: 0
                })
        );
    };
    let help = |who: &str| (who.to_string(), WelfareStatus::Help);

    put_guest("Rosa");
    let (_, _, page) = get_as(&fix, "/roll", Some(&desk)).await;
    put_guest("Sam");
    for action in ["safe", "dismiss"] {
        let (st, _) = post_as(
            &fix,
            "/desk/resolve-guest",
            &guest_form(&page, action),
            Some(&desk),
        )
        .await;
        assert_eq!(
            roll_rows(&fix),
            vec![help("Sam")],
            "'{action}' on Rosa's old entry must not touch Sam"
        );
        assert_eq!(st, 409, "staff must be told the entry changed");
    }

    // On a fresh page the same buttons work.
    let (_, _, page) = get_as(&fix, "/roll", Some(&desk)).await;
    let (st, _) = post_as(
        &fix,
        "/desk/resolve-guest",
        &guest_form(&page, "dismiss"),
        Some(&desk),
    )
    .await;
    assert_eq!(st, 303);
    assert!(roll_rows(&fix).is_empty());
}
