//! Pure rendering tests for the Shelter Hub UI: first-load wire budget under adversarial
//! content (property-sampled over seeded views), overview caps, Roll Call tiles, and the
//! `/roll` + `/board` query parsers.

use std::collections::{BTreeMap, BTreeSet};

use lantern::hub_access::{CloseRights, PostOwners, Viewer};
use lantern::ops_hub::{
    FIRST_LOAD_BUDGET_BYTES, HUB_LOGO_JPG, HUB_STYLESHEET_CSS, HubQueryError, HubStatusView,
    MAX_ROLL_QUERY_LEN, OVERVIEW_MAX_FILES, OVERVIEW_MAX_POSTS, OVERVIEW_MAX_TILES, PageCtx,
    RadioLink, RollFilter, gzip_bytes, parse_board_filter, parse_roll_filter,
    render_hub_index_html, render_needs_offers_radar_svg, render_roll_page_html, render_roll_tile,
};
use lantern_ops::{
    BlobHash, BlobPinView, BoardKey, BulletinView, CheckInView, ClockBadge, MAX_BULLETIN_LEN,
    MAX_GUEST_HANDLE_LEN, MAX_GUEST_NOTE_LEN, MAX_POST_BODY_LEN, PeerId, PostKind,
    PostLifecycleView, PostView, ProjectedView, QCode, SubjectKey, TrustBadge, WelfareStatus,
};
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;

/// Characters chosen to defeat gzip and maximise HTML escaping: 4-byte emoji, 3-byte CJK,
/// and every character `html_escape` expands.
const HOSTILE: &[char] = &[
    '🔥', '🚑', '💧', '🧯', '漢', '字', '水', '電', '"', '<', '>', '&', '\'', 'é', 'ß', 'Z',
];

/// Random string of at most `max_bytes` UTF-8 bytes, filled as close to the cap as possible.
fn hostile_text(rng: &mut ChaCha8Rng, max_bytes: usize) -> String {
    let mut s = String::new();
    loop {
        let c = HOSTILE[rng.gen_range(0..HOSTILE.len())];
        if s.len() + c.len_utf8() > max_bytes {
            return s;
        }
        s.push(c);
    }
}

fn status() -> HubStatusView {
    HubStatusView {
        radio: RadioLink::Up,
        last_heard_secs: Some(7_200),
        people_today: 12,
    }
}

/// Guest page context with no browser identity (sees no Close buttons).
fn guest_ctx<'a>(
    channel: &'a str,
    names: &'a BTreeMap<PeerId, String>,
    owners: &'a PostOwners,
    csrf: &'a str,
) -> PageCtx<'a> {
    PageCtx {
        channel_name: channel,
        petnames: names,
        csrf_nonce: csrf,
        status: status(),
        rights: CloseRights {
            viewer: Viewer::Guest { browser: None },
            hub_id: PeerId::from_label("hub"),
            hub_is_coordinator: true,
            owners,
        },
        desk_enabled: true,
        theme: lantern::hub_access::HubTheme::Dark,
        telemetry: None,
        outbox_queued: 0,
        now_epoch_secs: 0,
        has_map_tiles: false,
        coordinator_name: None,
        remote_peers: &[],
        discovered_hubs: &[],
    }
}

fn welfare(i: usize) -> WelfareStatus {
    [
        WelfareStatus::Help,
        WelfareStatus::Safe,
        WelfareStatus::Away,
    ][i % 3]
}

fn trust(i: usize) -> TrustBadge {
    [
        TrustBadge::Verified,
        TrustBadge::GuestViaHub,
        TrustBadge::Quarantined,
    ][i % 3]
}

fn check_in(rng: &mut ChaCha8Rng, i: usize) -> CheckInView {
    let status = welfare(rng.gen_range(0..3));
    CheckInView {
        subject: SubjectKey::Guest {
            hub: PeerId::from_label(&format!("hub-{}", i / 32)),
            slot: (i % 32) as u16,
        },
        status,
        q_code: QCode::NONE,
        handle: hostile_text(rng, MAX_GUEST_HANDLE_LEN),
        note: hostile_text(rng, MAX_GUEST_NOTE_LEN),
        trust: trust(rng.gen_range(0..3)),
        clock: ClockBadge::AgeDays(rng.gen_range(0..9)),
        help_pinned_top: status == WelfareStatus::Help,
        inc: 1,
        seq: i as u64,
    }
}

fn post(rng: &mut ChaCha8Rng, i: usize) -> PostView {
    let codes = [
        QCode::NONE,
        QCode::Med,
        QCode::H2o,
        QCode::Pwr,
        QCode::Shl,
        QCode::Sar,
        QCode::Tool,
        QCode::Haz,
        QCode::Com,
    ];
    let post_kind = if rng.gen_bool(0.6) {
        PostKind::Need
    } else {
        PostKind::Offer
    };
    let lifecycle = match rng.gen_range(0..3) {
        0 => PostLifecycleView::Open,
        1 => PostLifecycleView::Answered(
            (0..4)
                .map(|r| PeerId::from_label(&format!("responder-{i}-{r}")))
                .collect(),
        ),
        _ => PostLifecycleView::Closed,
    };
    PostView {
        key: BoardKey {
            author: PeerId::from_label(&format!("author-{}", i / 32)),
            slot: (i % 32) as u8,
        },
        slot_inc: 1,
        slot_seq: 1,
        post_kind,
        q_code: codes[rng.gen_range(0..codes.len())],
        body: hostile_text(rng, MAX_POST_BODY_LEN),
        lifecycle: lifecycle.clone(),
        trust: trust(rng.gen_range(0..3)),
        clock: ClockBadge::AgeDays(rng.gen_range(0..9)),
        unanswered_need_top: post_kind == PostKind::Need && lifecycle == PostLifecycleView::Open,
        urgency: Default::default(),
        confirmed: false,
        place: String::new(),
        contact: String::new(),
        geo: None,
        task_state: Default::default(),
        assigned_unit: String::new(),
    }
}

fn blob(rng: &mut ChaCha8Rng, i: usize) -> BlobPinView {
    BlobPinView {
        blob_hash: BlobHash::from_label(&format!("blob-{i}")),
        size: rng.r#gen(),
        kind: 0,
        filename: format!("{}.apk", hostile_text(rng, 60)),
        active_pinners: BTreeSet::new(),
        trust: trust(i),
    }
}

/// A busy shelter: far more people, posts and files than the overview shows.
fn hostile_view(seed: u64, people: usize, posts: usize, files: usize) -> ProjectedView {
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let mut roll: Vec<CheckInView> = (0..people).map(|i| check_in(&mut rng, i)).collect();
    roll.sort_by_key(|r| !r.help_pinned_top);
    let mut board: Vec<PostView> = (0..posts).map(|i| post(&mut rng, i)).collect();
    board.sort_by_key(|p| !p.unanswered_need_top);
    ProjectedView {
        roll_call_view: roll.iter().map(|r| (r.subject, r.clone())).collect(),
        roll_call_sorted: roll,
        board_view: board.iter().map(|p| (p.key, p.clone())).collect(),
        board_sorted: board,
        blob_view: BTreeMap::new(),
        blob_sorted: (0..files).map(|i| blob(&mut rng, i)).collect(),
        bulletin: Some(BulletinView {
            author: PeerId::from_label("coordinator"),
            lamport: 1,
            body: hostile_text(&mut rng, MAX_BULLETIN_LEN),
            clock: ClockBadge::AgeDays(0),
        }),
        teams_view: BTreeMap::new(),
        teams_sorted: Vec::new(),
    }
}

/// Wire bytes of a cold first visit: gzip(page) + gzip(css) + logo + gzip(radar).
fn first_load_bytes(view: &ProjectedView) -> usize {
    let (channel, csrf, names, owners) = (
        "x".repeat(32),
        "f".repeat(32),
        BTreeMap::new(),
        PostOwners::default(),
    );
    let html = render_hub_index_html(&guest_ctx(&channel, &names, &owners, &csrf), view);
    gzip_bytes(html.as_bytes()).len()
        + gzip_bytes(HUB_STYLESHEET_CSS.as_bytes()).len()
        + HUB_LOGO_JPG.len()
        + gzip_bytes(render_needs_offers_radar_svg(view).as_bytes()).len()
}

#[test]
fn first_load_fits_budget_for_hostile_busy_shelters_property() {
    let mut worst = 0usize;
    for seed in 0..48u64 {
        let view = hostile_view(seed, 400, 600, 40);
        let bytes = first_load_bytes(&view);
        worst = worst.max(bytes);
        assert!(
            bytes <= FIRST_LOAD_BUDGET_BYTES,
            "seed {seed}: first load {bytes} B exceeds {FIRST_LOAD_BUDGET_BYTES} B"
        );
    }
    eprintln!("FIRST_LOAD_WORST_HOSTILE={worst} budget={FIRST_LOAD_BUDGET_BYTES}");
}

#[test]
fn overview_caps_each_list_and_links_to_the_rest() {
    let view = hostile_view(7, 400, 600, 40);
    let (names, owners) = (BTreeMap::new(), PostOwners::default());
    let html = render_hub_index_html(&guest_ctx("oak", &names, &owners, "n"), &view);
    assert_eq!(
        html.matches("<span class=\"rc ").count(),
        OVERVIEW_MAX_TILES
    );
    assert_eq!(html.matches("<tr data-k=").count(), OVERVIEW_MAX_POSTS);
    assert!(html.contains("href=/roll>See all 400 people →"), "{html}");
    assert!(html.contains("href=/board>See all 600 posts →"), "{html}");
    assert!(html.contains("href=/info>All files →"), "{html}");
    let shown_files = html
        .matches("<div class=l>✓ Verified file</div><div><a href=\"/blob/")
        .count()
        + html.matches("<div class=l>Unverified</div>").count();
    assert_eq!(shown_files, OVERVIEW_MAX_FILES);
    // HELP sorts first, so every visible tile is HELP while more HELP rows exist than fit.
    let helps = view
        .roll_call_sorted
        .iter()
        .filter(|r| r.help_pinned_top)
        .count();
    assert!(helps > OVERVIEW_MAX_TILES);
    let visible = &view.roll_call_sorted[..OVERVIEW_MAX_TILES];
    assert!(visible.iter().all(|r| r.help_pinned_top));
    assert!(!html.to_ascii_lowercase().contains("<script"));
}

#[test]
fn roll_tile_marks_notes_quarantine_and_escapes() {
    let mut row = CheckInView {
        subject: SubjectKey::Guest {
            hub: PeerId::from_label("hub"),
            slot: 0,
        },
        status: WelfareStatus::Help,
        q_code: QCode::NONE,
        handle: "<b>Ana</b>".into(),
        note: "insulin \"low\"".into(),
        trust: TrustBadge::GuestViaHub,
        clock: ClockBadge::AgeDays(1),
        help_pinned_top: true,
        inc: 1,
        seq: 1,
    };
    let hub_peer = PeerId::from_label("hub");
    let mut petnames = BTreeMap::new();
    petnames.insert(hub_peer, "Pine Ridge".to_string());
    let t = render_roll_tile(&row, &petnames);
    // Everything is visible at once: no <details>, nothing to tap open.
    assert_eq!(
        t,
        "<div class=\"t h\"><i>Need help</i><b>&lt;b&gt;Ana&lt;/b&gt;</b><p>insulin &quot;low&quot;</p><small>Yesterday · at Pine Ridge</small></div>"
    );

    row.note.clear();
    row.status = WelfareStatus::Safe;
    let safe = render_roll_tile(&row, &petnames);
    assert!(
        safe.starts_with("<div class=\"t s\">") && !safe.contains("<p>"),
        "no empty note: {safe}"
    );

    row.trust = TrustBadge::Quarantined;
    let q = render_roll_tile(&row, &petnames);
    assert!(
        q.starts_with("<div class=\"t q\">") && q.contains("<i>Unverified</i>"),
        "{q}"
    );
    assert!(q.contains("Yesterday · Unverified"), "{q}");
}

#[test]
fn roll_filter_parses_strictly() {
    assert_eq!(parse_roll_filter(""), Ok(RollFilter::default()));
    assert_eq!(parse_roll_filter("s=&q=+++"), Ok(RollFilter::default()));
    assert_eq!(
        parse_roll_filter("s=help&q=John+D."),
        Ok(RollFilter {
            status: Some(WelfareStatus::Help),
            query: Some("John D.".into()),
        })
    );
    assert_eq!(
        parse_roll_filter("q=%C3%A9lise").unwrap().query.as_deref(),
        Some("élise")
    );
    assert_eq!(
        parse_roll_filter("s=dead"),
        Err(HubQueryError::UnknownStatus("dead".into()))
    );
    // Over-long search text is truncated on a char boundary.
    let long = "%E6%BC%A2".repeat(40); // 40 x 3-byte '漢'
    let q = parse_roll_filter(&format!("q={long}"))
        .unwrap()
        .query
        .unwrap();
    assert!(
        q.len() <= MAX_ROLL_QUERY_LEN && q.chars().all(|c| c == '漢'),
        "{q}"
    );

    use lantern::ops_hub::{BoardCategory, BoardFilter};
    assert_eq!(parse_board_filter(""), Ok(BoardFilter::default()));
    assert_eq!(
        parse_board_filter("k=need").unwrap().kind,
        Some(PostKind::Need)
    );
    assert_eq!(
        parse_board_filter("k=offer&c=").unwrap().kind,
        Some(PostKind::Offer)
    );
    assert_eq!(
        parse_board_filter("k=need&c=H2O"),
        Ok(BoardFilter {
            kind: Some(PostKind::Need),
            category: Some(BoardCategory::Rose(QCode::H2o)),
            query: None,
        })
    );
    assert_eq!(
        parse_board_filter("c=other&q=++gas+leak+").unwrap(),
        BoardFilter {
            kind: None,
            category: Some(BoardCategory::Other),
            query: Some("gas leak".into()),
        }
    );
    assert_eq!(
        parse_board_filter("k=all"),
        Err(HubQueryError::UnknownPostKind("all".into()))
    );
    // Only the eight Triage Rose categories are filters; "none" and custom codes are not.
    for bad in ["none", "zzz", "0x40"] {
        assert_eq!(
            parse_board_filter(&format!("c={bad}")),
            Err(HubQueryError::UnknownCategory(bad.into()))
        );
    }
}

fn simple_row(name: &str, note: &str, status: WelfareStatus, slot: u16) -> CheckInView {
    CheckInView {
        subject: SubjectKey::Guest {
            hub: PeerId::from_label("hub"),
            slot,
        },
        status,
        q_code: QCode::NONE,
        handle: name.into(),
        note: note.into(),
        trust: TrustBadge::GuestViaHub,
        clock: ClockBadge::AgeDays(0),
        help_pinned_top: status == WelfareStatus::Help,
        inc: 1,
        seq: 1,
    }
}

fn roll_view(rows: Vec<CheckInView>) -> ProjectedView {
    ProjectedView {
        roll_call_view: rows.iter().map(|r| (r.subject, r.clone())).collect(),
        roll_call_sorted: rows,
        board_view: BTreeMap::new(),
        board_sorted: Vec::new(),
        blob_view: BTreeMap::new(),
        blob_sorted: Vec::new(),
        bulletin: None,
        teams_view: BTreeMap::new(),
        teams_sorted: Vec::new(),
    }
}

#[test]
fn roll_page_filters_by_status_and_searches_names_and_notes() {
    let view = roll_view(vec![
        simple_row("John D.", "", WelfareStatus::Help, 0),
        simple_row("Ana", "with john's kids", WelfareStatus::Safe, 1),
        simple_row("Bea", "gym", WelfareStatus::Away, 2),
    ]);
    let (names, owners) = (BTreeMap::new(), PostOwners::default());
    let ctx = guest_ctx("oak", &names, &owners, "n");
    let page = |q: &str| render_roll_page_html(&ctx, &view, &parse_roll_filter(q).unwrap());

    let all = page("");
    assert_eq!(all.matches("<div class=\"t ").count(), 3);
    assert!(
        all.contains("class=\"fc on\" href=\"/roll\">All <b>3</b>"),
        "{all}"
    );

    let help = page("s=help");
    assert_eq!(help.matches("<div class=\"t ").count(), 1);
    assert!(help.contains("<b>John D.</b>"));
    assert!(help.contains("class=\"fc h on\""), "{help}");
    assert!(
        help.contains("<input type=hidden name=s value=help>"),
        "{help}"
    );
    assert!(help.contains("1 of 3 needing help"), "{help}");

    // Case-insensitive across names and notes; chips keep the search text, URL-encoded.
    let john = page("q=JOHN");
    assert_eq!(john.matches("<div class=\"t ").count(), 2, "{john}");
    assert!(
        john.contains("href=\"/roll?s=safe&amp;q=JOHN\">Safe"),
        "{john}"
    );
    assert!(john.contains("value=\"JOHN\""), "{john}");

    let both = page("s=safe&q=john");
    assert_eq!(both.matches("<div class=\"t ").count(), 1);
    assert!(both.contains("<b>Ana</b>"));

    let none = page("q=zz%3Cscript%3E");
    assert!(none.contains("No one matches"), "{none}");
    assert!(
        !none.contains("<script"),
        "search text must be escaped: {none}"
    );
    assert!(none.contains("matching “zz&lt;script&gt;”"), "{none}");
}

fn fixed_post(slot: u8, kind: PostKind, q: QCode, life: PostLifecycleView) -> PostView {
    PostView {
        key: BoardKey {
            author: PeerId::from_label("hub"),
            slot,
        },
        slot_inc: 1,
        slot_seq: 1,
        post_kind: kind,
        q_code: q,
        body: format!("post {slot}"),
        lifecycle: life,
        trust: TrustBadge::Verified,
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
fn rose_page_table_matches_chart_and_explains_codes() {
    use PostKind::{Need, Offer};
    use PostLifecycleView::{Closed, Open};
    use lantern::ops_hub::{category_tallies, render_rose_page_html};
    let board = vec![
        fixed_post(0, Need, QCode::Med, Open),
        fixed_post(1, Need, QCode::Med, Open),
        fixed_post(2, Need, QCode::Med, Open),
        fixed_post(3, Offer, QCode::Med, Open),
        fixed_post(4, Offer, QCode::Pwr, Open),
        fixed_post(5, Offer, QCode::Pwr, Open),
        fixed_post(6, Need, QCode::H2o, Open),
        fixed_post(7, Offer, QCode::H2o, Open),
        fixed_post(8, Need, QCode::Com, Closed), // closed posts never count
        fixed_post(9, Need, QCode::NONE, Open),  // "Other" is not a rose category
    ];
    let view = ProjectedView {
        roll_call_view: BTreeMap::new(),
        roll_call_sorted: Vec::new(),
        board_view: board.iter().map(|p| (p.key, p.clone())).collect(),
        board_sorted: board,
        blob_view: BTreeMap::new(),
        blob_sorted: Vec::new(),
        bulletin: None,
        teams_view: BTreeMap::new(),
        teams_sorted: Vec::new(),
    };
    let t = category_tallies(&view);
    assert_eq!(
        (t[0].needs, t[0].offers, t[0].short(), t[0].spare()),
        (3, 1, 2, 0)
    ); // Medical
    assert_eq!((t[1].needs, t[1].offers, t[1].short()), (1, 1, 0)); // Water
    assert_eq!((t[2].offers, t[2].spare()), (2, 2)); // Power
    assert_eq!(t[7].needs, 0, "closed Comms need is not counted");

    let (names, owners) = (BTreeMap::new(), PostOwners::default());
    let ctx = guest_ctx("oak", &names, &owners, "n");
    let page = render_rose_page_html(&ctx, &view);
    for row in [
        "<tr><td><a href=\"/board?c=med\">Medical</a><small class=cd>Medicine, first aid, a nurse or doctor, prescriptions</small></td><td>3</td><td>1</td><td><span class=kr>2 short</span></td><td><code>MED</code></td></tr>",
        "<tr><td><a href=\"/board?c=h2o\">Water</a><small class=cd>Drinking water, filters, containers</small></td><td>1</td><td>1</td><td><span class=ok2>Covered</span></td><td><code>H2O</code></td></tr>",
        "<tr><td><a href=\"/board?c=pwr\">Power</a><small class=cd>Charging, batteries, generators, fuel</small></td><td>0</td><td>2</td><td><span class=kk>2 spare</span></td><td><code>PWR</code></td></tr>",
        "<tr><td><a href=\"/board?c=haz\">Hazard</a><small class=cd>Danger to report or fix: gas leak, downed power line, fire, flooding</small></td><td>0</td><td>0</td><td><span class=z>None posted</span></td><td><code>HAZ</code></td></tr>",
        "<tr><td><a href=\"/board?c=sar\">Search &amp; rescue</a><small class=cd>Someone missing or trapped</small></td>",
    ] {
        assert!(page.contains(row), "missing {row}: {page}");
    }
    assert!(
        page.contains("<code>NEED H2O urgent 20L</code>") && page.contains("<code>EVAC</code>"),
        "{page}"
    );
    assert!(!page.to_ascii_lowercase().contains("<script"));
    assert_no_bare_amp(&page);

    // The chart labels categories in words; the codes stay in the hover titles.
    let svg = render_needs_offers_radar_svg(&view);
    // XML well-formedness: every '&' starts an entity (a bare '&' blanks the whole chart).
    for (i, _) in svg.match_indices('&') {
        let rest = &svg[i..];
        assert!(
            ["&amp;", "&lt;", "&gt;", "&quot;", "&#39;"]
                .iter()
                .any(|e| rest.starts_with(e)),
            "bare '&' at {i}: {}",
            &rest[..rest.len().min(30)]
        );
    }
    assert!(svg.contains("<title>Search &amp; rescue · SAR:"), "{svg}");
    assert!(
        svg.contains(">Medical</text>")
            && svg.contains(">-2</text>")
            && svg.contains(">Rescue</text>")
            && svg.contains(">Power</text>")
            && svg.contains(">+2</text>"),
        "{svg}"
    );
    assert!(
        svg.contains("<title>Medical · MED: 3 needs, 1 offers (-2 unmet)</title>"),
        "{svg}"
    );

    // The overview's post form uses plain names, triage matrix uses category badges, and the rose links to /rose.
    let home = render_hub_index_html(&ctx, &view);
    assert!(
        home.contains("<option value=h2o>Water</option>")
            && home.contains("<option value=none>Other</option>"),
        "{home}"
    );
    assert!(
        !home.contains(">H2O</option>") && !home.contains(">Gen</option>"),
        "{home}"
    );
    assert!(home.contains("<span class=catb>MEDICAL</span>"), "{home}");
    assert!(home.contains("<a class=rcard href=/rose>"), "{home}");
}

fn board_view(board: Vec<PostView>) -> ProjectedView {
    ProjectedView {
        roll_call_view: BTreeMap::new(),
        roll_call_sorted: Vec::new(),
        board_view: board.iter().map(|p| (p.key, p.clone())).collect(),
        board_sorted: board,
        blob_view: BTreeMap::new(),
        blob_sorted: Vec::new(),
        bulletin: None,
        teams_view: BTreeMap::new(),
        teams_sorted: Vec::new(),
    }
}

#[test]
fn most_needed_is_the_category_furthest_short_with_deterministic_ties() {
    use PostKind::{Need, Offer};
    use PostLifecycleView::{Closed, Open};
    use lantern::ops_hub::most_needed;
    let mut slot = 0u8;
    let mut p = |k, q, life| {
        slot += 1;
        fixed_post(slot, k, q, life)
    };

    // Nothing short: no tile winner (offers cover needs; closed and "Other" never count).
    let covered = board_view(vec![
        p(Need, QCode::Med, Open),
        p(Offer, QCode::Med, Open),
        p(Need, QCode::Com, Closed),
        p(Need, QCode::NONE, Open),
        p(Need, QCode::NONE, Open),
    ]);
    assert_eq!(most_needed(&covered), None);

    // Water is 3 short; Power has more needs but only 2 short.
    let v = board_view(vec![
        p(Need, QCode::H2o, Open),
        p(Need, QCode::H2o, Open),
        p(Need, QCode::H2o, Open),
        p(Need, QCode::Pwr, Open),
        p(Need, QCode::Pwr, Open),
        p(Need, QCode::Pwr, Open),
        p(Need, QCode::Pwr, Open),
        p(Offer, QCode::Pwr, Open),
        p(Offer, QCode::Pwr, Open),
    ]);
    let m = most_needed(&v).unwrap();
    assert_eq!((m.q_code, m.short()), (QCode::H2o, 3));

    // Tie on shortfall: more needs overall wins (Shelter 2 short of 4 beats Tools 2 short of 2).
    let v = board_view(vec![
        p(Need, QCode::Tool, Open),
        p(Need, QCode::Tool, Open),
        p(Need, QCode::Shl, Open),
        p(Need, QCode::Shl, Open),
        p(Need, QCode::Shl, Open),
        p(Need, QCode::Shl, Open),
        p(Offer, QCode::Shl, Open),
        p(Offer, QCode::Shl, Open),
    ]);
    assert_eq!(most_needed(&v).unwrap().q_code, QCode::Shl);

    // Full tie: Triage Rose order decides (Medical before Comms), regardless of post order.
    let v = board_view(vec![p(Need, QCode::Com, Open), p(Need, QCode::Med, Open)]);
    assert_eq!(most_needed(&v).unwrap().q_code, QCode::Med);
}

#[test]
fn header_shows_most_needed_tile_and_board_filters_by_category() {
    use PostKind::{Need, Offer};
    use PostLifecycleView::Open;
    use lantern::ops_hub::render_full_board_html;
    let v = board_view(vec![
        fixed_post(1, Need, QCode::Sar, Open),
        fixed_post(2, Need, QCode::Sar, Open),
        fixed_post(3, Need, QCode::Med, Open),
        fixed_post(4, Offer, QCode::Sar, Open),
    ]);
    let (names, owners) = (BTreeMap::new(), PostOwners::default());
    let ctx = guest_ctx("oak", &names, &owners, "n");
    let home = render_hub_index_html(&ctx, &v);
    // Order inside switchboard KPI row: Need Help, Open Needs, Checked Safe, Ready Offers.
    let at = |needle: &str| {
        home.find(needle)
            .unwrap_or_else(|| panic!("{needle}: {home}"))
    };
    assert!(
        at("Need Help</span>") < at("Open Needs</span>")
            && at("Open Needs</span>") < at("Checked Safe</span>")
            && at("Checked Safe</span>") < at("Ready Offers</span>")
    );
    assert!(at("<a class=\"ch inf\" href=/info>") < at("<nav class=kp"));
    assert!(
        !home.contains("<a class=\"k i\""),
        "info tile moved out of the stat bar"
    );

    let page = render_full_board_html(&ctx, &v, parse_board_filter("k=need&c=sar").unwrap());
    assert_eq!(page.matches("<div class=l>NEED").count(), 2, "{page}");
    assert!(
        !page.contains("<div class=l>OFFER") && !page.contains("· Medical"),
        "{page}"
    );
    assert!(
        page.contains("<b>Search &amp; rescue</b>: Someone missing or trapped"),
        "{page}"
    );
    assert!(page.contains("NEED · Search &amp; rescue"), "{page}");
    assert_no_bare_amp(&page);
    assert_no_bare_amp(&home);
    assert!(
        page.contains("class=\"fc h on\" href=\"/board?k=need&amp;c=sar\">Needs <b>2</b>"),
        "{page}"
    );
    assert!(
        page.contains("href=\"/board?c=sar\">All <b>3</b>"),
        "{page}"
    );
    assert!(
        page.contains("<a class=\"fc\" href=\"/board?k=need\">Any category <b>3</b></a>"),
        "{page}"
    );
    assert!(
        page.contains(
            "<a class=\"fc on\" href=\"/board?k=need&amp;c=sar\">Search &amp; rescue <b>2</b></a>"
        ),
        "{page}"
    );
    assert!(
        page.contains("<a class=\"fc zc\" href=\"/board?k=need&amp;c=other\">Other <b>0</b></a>"),
        "{page}"
    );
    assert!(
        page.contains("<p class=rs>2 of 4 posts · <a href=/board>Clear</a></p>"),
        "{page}"
    );

    let nothing = render_hub_index_html(&ctx, &board_view(Vec::new()));
    assert!(
        nothing.contains("<span>Open Needs</span><b>0</b>"),
        "{nothing}"
    );
}

#[test]
fn stat_tile_classes_never_collide_with_layout_classes() {
    // `.w` is the page-width wrapper (margin:auto + padding); a stat tile carrying it shrinks
    // and drifts inside its grid column.
    let (names, owners) = (BTreeMap::new(), PostOwners::default());
    let ctx = guest_ctx("oak", &names, &owners, "n");
    let html = render_hub_index_html(&ctx, &hostile_view(3, 20, 40, 2));
    let nav = &html[html.find("<nav class=kp").unwrap()..];
    let nav = &nav[..nav.find("</nav>").unwrap()];
    for class_attr in nav
        .split("class=\"")
        .skip(1)
        .map(|c| &c[..c.find('"').unwrap()])
    {
        assert!(
            !class_attr.split(' ').any(|c| c == "w"),
            "tile class {class_attr:?}"
        );
    }
}

#[test]
fn rose_labels_clear_the_rim_and_stay_inside_the_chart() {
    use lantern::ops_hub::{
        ROSE_LABEL_GAP, ROSE_LABEL_Y_SPAN, ROSE_RIM_OUT, ROSE_VIEWBOX, rose_label_position,
    };
    // Widest possible label: a 7-letter name at 10.5 px in a bold monospace face (~0.62 em).
    let width = 7.0 * 0.62 * 10.5;
    let (vx, vy, vw, vh) = ROSE_VIEWBOX;
    for i in 0..8 {
        let (x, y, anchor) = rose_label_position(i);
        let (left, right) = match anchor {
            "start" => (x, x + width),
            "end" => (x - width, x),
            _ => (x - width / 2.0, x + width / 2.0),
        };
        let (top, bottom) = (y + ROSE_LABEL_Y_SPAN.0, y + ROSE_LABEL_Y_SPAN.1);
        // Nearest point of the label box to the centre must clear the rim highlight.
        let near = (0.0f64.clamp(left, right)).hypot(0.0f64.clamp(top, bottom));
        assert!(
            near >= ROSE_RIM_OUT + 2.0 + ROSE_LABEL_GAP - 1e-9,
            "label {i} ({anchor}) is {near:.1} from centre, overlapping the rim"
        );
        assert!(
            left >= vx && right <= vx + vw,
            "label {i} leaves the chart: {left:.1}..{right:.1}"
        );
        assert!(
            top >= vy && bottom <= vy + vh,
            "label {i} leaves the chart vertically"
        );
    }
}

/// Every `&` in rendered markup must start an entity: a bare `&` from "Search & rescue" breaks
/// the SVG outright and is invalid HTML.
fn assert_no_bare_amp(markup: &str) {
    for (i, _) in markup.match_indices('&') {
        let rest = &markup[i..];
        assert!(
            ["&amp;", "&lt;", "&gt;", "&quot;", "&#39;"]
                .iter()
                .any(|e| rest.starts_with(e)),
            "bare '&' at {i}: {}",
            &rest[..rest.len().min(40)]
        );
    }
}

#[test]
fn no_page_emits_a_bare_ampersand() {
    use lantern::ops_hub::{render_full_board_html, render_matches_html, render_rose_page_html};
    let (names, owners) = (BTreeMap::new(), PostOwners::default());
    let ctx = guest_ctx("oak & co", &names, &owners, "n");
    // Random views rarely hold a verified, open Need *and* Offer in every category, so add one
    // matching pair per category: every category name then reaches every page (incl. /matches).
    let mut pairs = Vec::new();
    for (i, q) in lantern::ops_hub::CATEGORIES.into_iter().enumerate() {
        pairs.push(fixed_post(
            200 + 2 * i as u8,
            PostKind::Need,
            q,
            PostLifecycleView::Open,
        ));
        pairs.push(fixed_post(
            201 + 2 * i as u8,
            PostKind::Offer,
            q,
            PostLifecycleView::Open,
        ));
    }
    for seed in 0..8 {
        let mut v = hostile_view(seed, 60, 120, 8);
        v.board_sorted.extend(pairs.iter().cloned());
        v.board_view = v.board_sorted.iter().map(|p| (p.key, p.clone())).collect();
        assert_no_bare_amp(&render_hub_index_html(&ctx, &v));
        assert_no_bare_amp(&render_rose_page_html(&ctx, &v));
        assert_no_bare_amp(&render_matches_html(&ctx, &v));
        assert_no_bare_amp(&render_needs_offers_radar_svg(&v));
        for q in ["", "k=need&c=sar", "k=offer&c=haz"] {
            assert_no_bare_amp(&render_full_board_html(
                &ctx,
                &v,
                parse_board_filter(q).unwrap(),
            ));
        }
    }
}

#[test]
fn roll_and_board_search_tolerate_typos_and_rank_best_first() {
    use PostKind::{Need, Offer};
    use PostLifecycleView::Open;
    use lantern::ops_hub::render_full_board_html;
    let (names, owners) = (BTreeMap::new(), PostOwners::default());
    let ctx = guest_ctx("oak", &names, &owners, "n");

    // Roll Call: "dvae" finds Dave; an exact name outranks a typo match, whatever the view order.
    let view = roll_view(vec![
        simple_row("Davis", "", WelfareStatus::Help, 0),
        simple_row("Dave", "All good", WelfareStatus::Safe, 1),
        simple_row("Bea", "with dave's kids", WelfareStatus::Away, 2),
    ]);
    let page = render_roll_page_html(&ctx, &view, &parse_roll_filter("q=dvae").unwrap());
    assert!(page.contains("<b>Dave</b>"), "{page}");
    let exact = render_roll_page_html(&ctx, &view, &parse_roll_filter("q=dave").unwrap());
    let at = |p: &str, n: &str| p.find(n).unwrap_or_else(|| panic!("{n}: {p}"));
    assert!(
        at(&exact, "<b>Dave</b>") < at(&exact, "<b>Davis</b>"),
        "exact before typo: {exact}"
    );
    assert!(at(&exact, "<b>Dave</b>") < at(&exact, "<b>Bea</b>"));

    // Board: search covers text, kind, category and author; chip counts follow the search.
    let mut charger = fixed_post(1, Offer, QCode::Pwr, Open);
    charger.body = "Phone charging at the gym".into();
    let mut water = fixed_post(2, Need, QCode::H2o, Open);
    water.body = "20L for a family of 5".into();
    let mut gas = fixed_post(3, Need, QCode::Haz, Open);
    gas.body = "Gas leak on Oak St".into();
    let v = board_view(vec![charger, water, gas]);

    let typo = render_full_board_html(&ctx, &v, parse_board_filter("q=chargng").unwrap());
    assert!(
        typo.contains("Phone charging at the gym") && !typo.contains("Gas leak"),
        "{typo}"
    );
    assert!(typo.contains("1 of 3 posts matching “chargng”"), "{typo}");

    // "need water" matches the Water need by kind + category even though its text says neither.
    let nw = render_full_board_html(&ctx, &v, parse_board_filter("q=need+water").unwrap());
    assert!(
        nw.contains("20L for a family of 5") && !nw.contains("Phone charging"),
        "{nw}"
    );
    assert!(
        nw.contains("href=\"/board?c=h2o&amp;q=need%20water\">Water <b>1</b>"),
        "{nw}"
    );
    assert!(
        nw.contains("class=\"fc zc\" href=\"/board?c=pwr&amp;q=need%20water\">Power <b>0</b>"),
        "{nw}"
    );
    // The search box keeps the chosen kind and category.
    let kept = render_full_board_html(&ctx, &v, parse_board_filter("k=need&c=haz").unwrap());
    assert!(
        kept.contains(
            "<input type=hidden name=k value=\"need\"><input type=hidden name=c value=\"haz\">"
        ),
        "{kept}"
    );

    let none = render_full_board_html(&ctx, &v, parse_board_filter("q=zzzz").unwrap());
    assert!(none.contains("Nothing matches"), "{none}");
}

#[test]
fn wp3_lantern_warm_light_mode_and_shift_summary_are_zero_js() {
    use lantern::hub_access::HubTheme;
    use lantern::ops_hub::render_shift_summary_html;
    use lantern_ops::{GeoPoint, TaskState, TeamKey, TeamView, Urgency};

    let mut p = fixed_post(0, PostKind::Need, QCode::Sar, PostLifecycleView::Open);
    p.urgency = Urgency::Emergency;
    p.confirmed = true;
    p.place = "Hwy 97 Bridge 3".into();
    p.geo = GeoPoint::new(49_51234, -117_29456);
    p.task_state = TaskState::Assigned;
    p.assigned_unit = "Engine 1".into();
    p.body = "Vehicle trapped (2 people)".into();

    let team = TeamView {
        key: TeamKey {
            hub: PeerId::from_label("hub"),
            slot: 0,
        },
        status: WelfareStatus::Help,
        active_in_field: true,
        headcount: 4,
        interval_mins: 30,
        geo: GeoPoint::new(49_52000, -117_28000),
        callsign: "SAR Team 2".into(),
        sector: "North Creek".into(),
        trust: TrustBadge::Verified,
        clock: ClockBadge::AgeDays(0),
        inc: 1,
        seq: 1,
    };

    let mut view = board_view(vec![p]);
    view.teams_view.insert(team.key, team.clone());
    view.teams_sorted.push(team);

    let (names, owners) = (BTreeMap::new(), PostOwners::default());
    let mut ctx = guest_ctx("cedar-creek", &names, &owners, "n");
    let dark_home = render_hub_index_html(&ctx, &view);
    assert!(
        dark_home.contains("aria-label=\"Switch to Daylight mode\">☀</a>")
            && !dark_home.contains("/map.svg")
    );
    assert!(
        dark_home.contains("Check In")
            && dark_home.contains("Post Need or Offer")
            && dark_home.contains("<option value=away>Evac / Left Area</option>")
    );
    assert!(dark_home.contains("Emergency") && dark_home.contains("Engine 1"));
    assert!(dark_home.contains("SAR Team 2 · 4 people"));
    assert!(!dark_home.to_ascii_lowercase().contains("<script"));
    assert_no_bare_amp(&dark_home);

    ctx.theme = HubTheme::Light;
    let light_home = render_hub_index_html(&ctx, &view);
    assert!(
        light_home.contains("class=light")
            && light_home.contains("aria-label=\"Switch to Night mode\">☾</a>")
            && light_home.contains("/radar.svg?t=light")
    );
    let light_svg = lantern::ops_hub::render_needs_offers_radar_svg_themed(&view, HubTheme::Light);
    assert!(light_svg.contains("fill=\"#f1ece4\""));
    assert!(lantern::ops_hub::render_rose_page_html(&ctx, &view).contains("class=light"));
    assert!(lantern::ops_hub::render_matches_html(&ctx, &view).contains("class=light"));
    assert!(
        lantern::ops_hub::render_roll_page_html(&ctx, &view, &RollFilter::default())
            .contains("class=light")
    );
    assert!(lantern::ops_hub::render_info_page_html(&ctx, &view, None).contains("class=light"));

    let summary = render_shift_summary_html(&ctx, &view);
    assert!(summary.contains("Shift Summary · cedar-creek"));
    assert!(summary.contains("SAR Team 2") && summary.contains("Engine 1"));
    assert!(!summary.to_ascii_lowercase().contains("<script"));
    assert_no_bare_amp(&summary);

    let guide = lantern::ops_hub::render_guide_page_html(&ctx, &view);
    assert!(dark_home.contains("href=/guide"));
    assert!(guide.contains("Quickstart Guide · cedar-creek"));
    assert!(guide.contains("NEED H2O 20L drinking water"));
    assert!(guide.contains("SAFE all good at home"));
    assert!(!guide.to_ascii_lowercase().contains("<script"));
    assert_no_bare_amp(&guide);
}

#[test]
fn stage1_f11_desk_emergency_pq_revoke_form_zero_js_and_budget() {
    use lantern::hub_access::HubTheme;
    use lantern::ops_hub::{DeskNotice, DiscoveredHub, parse_desk_notice, render_desk_page_html};
    use lantern_ops::FlockTag;

    assert_eq!(
        parse_desk_notice("ok=pq_burn").unwrap(),
        DeskNotice::PqBurned
    );
    assert_eq!(
        parse_desk_notice("e=pq_burn").unwrap(),
        DeskNotice::PqBurnInvalid
    );

    let view = hostile_view(42, 40, 40, 10);
    let mut names = BTreeMap::new();
    let mut remote_peers = Vec::new();
    for i in 0..31usize {
        let p = PeerId::from_label(&format!("pine-ridge-peer-{i}"));
        names.insert(p, format!("Pine Hall {i:02}"));
        remote_peers.push(p);
    }
    let mut discovered = Vec::new();
    for i in 0..16usize {
        let p = PeerId::from_label(&format!("pine-ridge-disc-{i}"));
        discovered.push(DiscoveredHub {
            hub_pk: p,
            petname: format!("Ridge {i:02}"),
            flock_tag: FlockTag([0xAA, 0xBB, 0xCC, i as u8]),
            has_ops: true,
            peer_count: 0,
            last_heard: std::time::Instant::now(),
            udp_addr: None,
            approved_by_local_desk: i % 2 == 0,
        });
    }
    let owners = PostOwners::default();
    let ctx = PageCtx {
        channel_name: "pine-ridge",
        petnames: &names,
        csrf_nonce: &"f".repeat(32),
        status: status(),
        rights: CloseRights {
            viewer: Viewer::Desk,
            hub_id: PeerId::from_label("pine-ridge-main"),
            hub_is_coordinator: true,
            owners: &owners,
        },
        desk_enabled: true,
        theme: HubTheme::Dark,
        telemetry: None,
        outbox_queued: 0,
        now_epoch_secs: 0,
        has_map_tiles: true,
        coordinator_name: Some("Dana"),
        remote_peers: &remote_peers,
        discovered_hubs: &discovered,
    };

    for notice in [
        DeskNotice::None,
        DeskNotice::PqBurned,
        DeskNotice::PqBurnInvalid,
    ] {
        let html = render_desk_page_html(&ctx, &view, notice);
        assert!(html.contains("action=/desk/pq-burn"), "{html}");
        assert!(html.contains("Emergency PQ Revoke"), "{html}");
        assert!(!html.to_ascii_lowercase().contains("<script"));
        assert_no_bare_amp(&html);
        let wire_bytes = gzip_bytes(html.as_bytes()).len()
            + gzip_bytes(HUB_STYLESHEET_CSS.as_bytes()).len()
            + HUB_LOGO_JPG.len();
        assert!(
            wire_bytes < FIRST_LOAD_BUDGET_BYTES,
            "maximally populated /desk first-load wire size {wire_bytes} B must stay < {FIRST_LOAD_BUDGET_BYTES} B"
        );
    }
}
