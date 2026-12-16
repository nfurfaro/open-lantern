//! Pure tests for Hub browser access: desk PIN, desk sessions & lockout, browser cookies, and
//! the close-rights matrix shared by the renderer and `POST /close`.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Instant;

use lantern::hub_access::{
    CloseRights, CookieSecret, DESK_LOCKOUT, DESK_MAX_FAILURES, DESK_SESSION_TTL, DeskAccess,
    DeskLogin, DeskPin, DeskPinError, HubCookies, MAX_DESK_SESSIONS, PostOwners, Viewer,
};
use lantern_ops::{
    BoardKey, ClockBadge, PeerId, PostKind, PostLifecycleView, PostView, QCode, TrustBadge,
};
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;

fn ip(last: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 0, 0, last))
}

#[test]
fn desk_pin_generates_parses_and_rejects_ambiguous_symbols() {
    let mut rng = ChaCha8Rng::seed_from_u64(7);
    let mut seen = BTreeSet::new();
    for _ in 0..500 {
        let pin = DeskPin::generate(&mut rng);
        let shown = pin.display();
        assert_eq!(shown.len(), 9, "{shown}");
        assert_eq!(DeskPin::parse(&shown), Ok(pin.clone()));
        assert_eq!(
            DeskPin::parse(&shown.to_lowercase().replace('-', " ")),
            Ok(pin)
        );
        seen.extend(shown.chars().filter(|c| *c != '-'));
    }
    // Every symbol of the 31-symbol alphabet shows up; none of the look-alikes do.
    assert_eq!(seen.len(), 31, "{seen:?}");
    for bad in ['0', 'O', '1', 'I', 'L'] {
        assert!(!seen.contains(&bad));
        assert_eq!(
            DeskPin::parse(&format!("ABCD-EFG{bad}")),
            Err(DeskPinError::BadSymbol(bad))
        );
    }
    assert_eq!(
        DeskPin::parse("ABCD-EFG"),
        Err(DeskPinError::WrongLength(7))
    );
    assert_eq!(DeskPin::parse(""), Err(DeskPinError::WrongLength(0)));
    assert_eq!(
        format!("{:?}", DeskPin::parse("ABCD-EFGH").unwrap()),
        "DeskPin(..)"
    );
}

#[test]
fn cookies_parse_only_well_formed_hub_secrets() {
    let mut rng = ChaCha8Rng::seed_from_u64(1);
    let a = CookieSecret::generate(&mut rng);
    let d = CookieSecret::generate(&mut rng);
    let mut c = HubCookies::default();
    c.absorb_header(&format!(
        " theme=dark; bf_id={}; junk; bf_desk={} ",
        a.to_hex(),
        d.to_hex()
    ));
    assert_eq!(c.browser, Some(a));
    assert_eq!(c.desk, Some(d));

    for bad in [
        "bf_id=abc",
        "bf_id=",
        "bf_id=zz000000000000000000000000000000",
        &format!("bf_id={}0", a.to_hex()),
    ] {
        let mut c = HubCookies::default();
        c.absorb_header(bad);
        assert_eq!(c.browser, None, "{bad}");
    }
    assert_eq!(CookieSecret::parse_hex(&a.to_hex()), Some(a));
    assert_ne!(a.fingerprint(), d.fingerprint());
    assert_eq!(format!("{a:?}"), "CookieSecret(..)");
}

#[test]
fn desk_login_locks_out_per_ip_and_sessions_expire() {
    let mut rng = ChaCha8Rng::seed_from_u64(2);
    let pin = DeskPin::parse("ABCD-EFGH").unwrap();
    let mut desk = DeskAccess::new(Some(pin));
    let t0 = Instant::now();

    for _ in 1..DESK_MAX_FAILURES {
        assert_eq!(
            desk.login(ip(1), "WRONG-PIN", t0, &mut rng),
            DeskLogin::WrongPin
        );
    }
    assert_eq!(
        desk.login(ip(1), "WRONG-PIN", t0, &mut rng),
        DeskLogin::LockedOut
    );
    // Even the right PIN is refused while locked out; other devices are unaffected.
    assert_eq!(
        desk.login(ip(1), "abcd efgh", t0, &mut rng),
        DeskLogin::LockedOut
    );
    assert!(desk.locked_out(ip(1), t0));
    let other = desk.login(ip(2), "abcdefgh", t0, &mut rng);
    assert!(matches!(other, DeskLogin::Granted(_)), "{other:?}");

    // The lockout lifts after DESK_LOCKOUT.
    let later = t0 + DESK_LOCKOUT;
    assert!(!desk.locked_out(ip(1), later));
    let DeskLogin::Granted(session) = desk.login(ip(1), "ABCD-EFGH", later, &mut rng) else {
        panic!("login after lockout should succeed");
    };

    assert!(desk.is_desk(Some(session), later));
    assert!(desk.is_desk(
        Some(session),
        later + DESK_SESSION_TTL - std::time::Duration::from_secs(1)
    ));
    assert!(
        !desk.is_desk(Some(session), later + DESK_SESSION_TTL),
        "session must expire"
    );
    assert!(
        !desk.is_desk(Some(CookieSecret::generate(&mut rng)), later),
        "unknown token"
    );
    assert!(!desk.is_desk(None, later));

    desk.logout(Some(session));
    assert!(!desk.is_desk(Some(session), later), "logout must revoke");
}

#[test]
fn desk_sessions_are_bounded_and_disabled_without_pin() {
    let mut rng = ChaCha8Rng::seed_from_u64(3);
    let mut desk = DeskAccess::new(Some(DeskPin::parse("ABCDEFGH").unwrap()));
    let t0 = Instant::now();
    let mut sessions = Vec::new();
    for i in 0..=MAX_DESK_SESSIONS {
        let at = t0 + std::time::Duration::from_secs(i as u64);
        let DeskLogin::Granted(s) = desk.login(ip(9), "ABCDEFGH", at, &mut rng) else {
            panic!("grant");
        };
        sessions.push((s, at));
    }
    let now = t0 + std::time::Duration::from_secs(MAX_DESK_SESSIONS as u64 + 1);
    let live = sessions
        .iter()
        .filter(|(s, _)| desk.is_desk(Some(*s), now))
        .count();
    assert_eq!(live, MAX_DESK_SESSIONS);
    assert!(
        !desk.is_desk(Some(sessions[0].0), now),
        "oldest session is evicted first"
    );

    let mut off = DeskAccess::new(None);
    assert!(!off.enabled());
    assert_eq!(
        off.login(ip(1), "ABCDEFGH", t0, &mut rng),
        DeskLogin::NotConfigured
    );
}

fn post(
    author: PeerId,
    slot: u8,
    inc: u32,
    life: PostLifecycleView,
    trust: TrustBadge,
) -> PostView {
    PostView {
        key: BoardKey { author, slot },
        slot_inc: inc,
        slot_seq: 1,
        post_kind: PostKind::Need,
        q_code: QCode::NONE,
        body: "x".into(),
        lifecycle: life,
        trust,
        clock: ClockBadge::AgeDays(0),
        unanswered_need_top: true,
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
fn close_rights_matrix() {
    let mut rng = ChaCha8Rng::seed_from_u64(4);
    let hub = PeerId::from_label("hub");
    let mesh = PeerId::from_label("mesh-member");
    let owner = CookieSecret::generate(&mut rng).fingerprint();
    let stranger = CookieSecret::generate(&mut rng).fingerprint();
    let mut owners = PostOwners::default();
    owners.record(3, 2, 1, owner);
    // A mesh author's post in the same slot number must not inherit the Hub-post owner.
    let mine = post(hub, 3, 2, PostLifecycleView::Open, TrustBadge::Verified);
    let reused = post(hub, 3, 3, PostLifecycleView::Open, TrustBadge::Verified);
    let theirs = post(mesh, 3, 2, PostLifecycleView::Open, TrustBadge::Verified);
    let answered = post(
        hub,
        3,
        2,
        PostLifecycleView::Answered(BTreeSet::from([mesh])),
        TrustBadge::Verified,
    );
    let closed = post(hub, 3, 2, PostLifecycleView::Closed, TrustBadge::Verified);
    let quarantined = post(hub, 3, 2, PostLifecycleView::Open, TrustBadge::Quarantined);

    let rights = |viewer, coord| CloseRights {
        viewer,
        hub_id: hub,
        hub_is_coordinator: coord,
        owners: &owners,
    };
    let owner_v = Viewer::Guest {
        browser: Some(owner),
    };
    let stranger_v = Viewer::Guest {
        browser: Some(stranger),
    };
    let anon_v = Viewer::Guest { browser: None };

    // (viewer, hub is coordinator, post, expected)
    let cases: Vec<(Viewer, bool, &PostView, bool)> = vec![
        (owner_v, true, &mine, true),
        (owner_v, true, &answered, true),
        (owner_v, true, &reused, false),
        (owner_v, true, &theirs, false),
        (stranger_v, true, &mine, false),
        (anon_v, true, &mine, false),
        (Viewer::Desk, true, &mine, true),
        (Viewer::Desk, true, &theirs, true),
        (Viewer::Desk, false, &theirs, false),
        (Viewer::Desk, false, &mine, true),
    ];
    for (i, (viewer, coord, p, want)) in cases.iter().enumerate() {
        assert_eq!(
            rights(*viewer, *coord).may_close(p),
            *want,
            "case {i}: {viewer:?} coord={coord}"
        );
    }
    // Nobody closes a closed or quarantined post.
    for viewer in [owner_v, stranger_v, anon_v, Viewer::Desk] {
        for coord in [true, false] {
            assert!(!rights(viewer, coord).may_close(&closed));
            assert!(!rights(viewer, coord).may_close(&quarantined));
        }
    }
}

#[test]
fn guest_rows_match_only_same_origin_at_same_version() {
    use lantern::hub_access::{GuestOrigin, GuestRows, handle_key};
    assert_eq!(handle_key("  Ana   DIAZ "), Some("ana diaz".into()));
    assert_eq!(handle_key("ÉLODIE"), handle_key("élodie"));
    assert_eq!(handle_key(" \t "), None);

    let mut rng = ChaCha8Rng::seed_from_u64(5);
    let phone = CookieSecret::generate(&mut rng).fingerprint();
    let other = CookieSecret::generate(&mut rng).fingerprint();
    let ana = |b| GuestOrigin::Browser {
        browser: b,
        name: "ana".into(),
    };
    let mut rows = GuestRows::default();
    rows.record(4, 7, 70, ana(phone));
    rows.record(
        5,
        7,
        71,
        GuestOrigin::Radio {
            sender: "ch0:golden".into(),
        },
    );

    let current = |slot: u16| match slot {
        4 => Some((7, 70)),
        5 => Some((7, 71)),
        _ => None,
    };
    assert_eq!(rows.reusable_slot(&ana(phone), current), Some(4));
    assert_eq!(
        rows.reusable_slot(&ana(other), current),
        None,
        "other phone, same name"
    );
    let joe = GuestOrigin::Browser {
        browser: phone,
        name: "joe".into(),
    };
    assert_eq!(
        rows.reusable_slot(&joe, current),
        None,
        "same phone, other name"
    );
    assert_eq!(
        rows.reusable_slot(
            &GuestOrigin::Radio {
                sender: "ch0:golden".into()
            },
            current
        ),
        Some(5)
    );
    // Slot 4 was overwritten by someone else since: no longer Ana's.
    let evicted = |slot: u16| (slot == 4).then_some((7, 99));
    assert_eq!(rows.reusable_slot(&ana(phone), evicted), None);
}

#[test]
fn guest_rows_file_round_trips_any_table_property() {
    use lantern::hub_access::{GuestOrigin, GuestRows, handle_key};
    use rand::Rng;
    let mut rng = ChaCha8Rng::seed_from_u64(6);
    let pool = [
        "ana",
        "Élodie  Roux",
        "漢字",
        "a b",
        "x\nnew line",
        "  ",
        "\"quoted\" & <tag>",
        "pk:a1a1a1a1",
    ];
    for _ in 0..500 {
        let mut rows = GuestRows::default();
        for _ in 0..rng.gen_range(0..8) {
            let Some(key) = handle_key(pool[rng.gen_range(0..pool.len())]) else {
                continue;
            };
            let origin = if rng.gen_bool(0.5) {
                GuestOrigin::Browser {
                    browser: CookieSecret::generate(&mut rng).fingerprint(),
                    name: key,
                }
            } else {
                GuestOrigin::Radio { sender: key }
            };
            rows.record(rng.r#gen(), rng.r#gen(), rng.r#gen(), origin);
        }
        let text = rows.to_text();
        assert_eq!(GuestRows::parse(&text), Ok(rows), "{text}");
    }
}

#[test]
fn guest_rows_file_rejects_anything_the_hub_did_not_write() {
    use lantern::hub_access::{GuestRows, OwnerFileError};
    let fp = "ab".repeat(32);
    let ana = "616e61"; // "ana"
    let ok = format!("lantern-guest-rows v1\n3 1 2 b {fp} {ana}\n4 1 5 r {ana}\n");
    assert!(GuestRows::parse(&ok).is_ok());
    assert_eq!(
        GuestRows::parse("lantern-guest-rows v1\n"),
        Ok(GuestRows::default())
    );

    let bad_line =
        |n| move |e: OwnerFileError| matches!(e, OwnerFileError::BadLine { line, .. } if line == n);
    let header = Err(OwnerFileError::BadHeader {
        expected: "lantern-guest-rows v1",
    });
    assert_eq!(GuestRows::parse(""), header);
    assert_eq!(GuestRows::parse("lantern-guest-rows v2\n"), header);
    assert_eq!(
        GuestRows::parse("lantern-post-owners v1\n"),
        header,
        "a posts file is not a guests file"
    );
    for (line, why) in [
        (format!("65536 1 2 r {ana}"), "slot range"),
        (format!("x 1 2 r {ana}"), "slot nan"),
        (format!("3 4294967296 2 r {ana}"), "inc range"),
        (format!("3 1 -2 r {ana}"), "seq negative"),
        (format!("3 1 2 z {ana}"), "origin tag"),
        (format!("3 1 2 b {ana}"), "browser missing name"),
        (format!("3 1 2 r {ana} {ana}"), "radio extra field"),
        (format!("3 1 2 b {} {ana}", &fp[2..]), "short fingerprint"),
        ("3 1 2 r 414e41".to_string(), "not normalized (ANA)"),
        ("3 1 2 r 616e6120".to_string(), "trailing space"),
        ("3 1 2 r ff".to_string(), "not utf-8"),
        ("3 1 2 r ".to_string(), "empty sender"),
        ("".to_string(), "blank line"),
    ] {
        let text = format!("lantern-guest-rows v1\n{line}\n");
        let e = GuestRows::parse(&text).unwrap_err();
        assert!(bad_line(2)(e.clone()), "{why}: {e:?}");
    }
    let dup = format!("lantern-guest-rows v1\n3 1 2 r {ana}\n3 1 9 r {ana}\n");
    assert_eq!(
        GuestRows::parse(&dup),
        Err(OwnerFileError::DuplicateSlot { line: 3, slot: 3 })
    );
}

#[test]
fn post_owner_file_round_trips_and_rejects_anything_else_property() {
    use lantern::hub_access::OwnerFileError;
    use rand::Rng;
    let mut rng = ChaCha8Rng::seed_from_u64(8);
    for _ in 0..500 {
        let mut owners = PostOwners::default();
        for _ in 0..rng.gen_range(0..10) {
            owners.record(
                rng.r#gen(),
                rng.r#gen(),
                rng.r#gen(),
                CookieSecret::generate(&mut rng).fingerprint(),
            );
        }
        assert_eq!(PostOwners::parse(&owners.to_text()), Ok(owners));
    }
    // Ownership survives the round trip with its version pin intact.
    let me = CookieSecret::generate(&mut rng).fingerprint();
    let mut owners = PostOwners::default();
    owners.record(3, 2, 1, me);
    let back = PostOwners::parse(&owners.to_text()).unwrap();
    assert!(back.owns(3, 2, 1, me) && !back.owns(3, 2, 2, me));

    let fp = "ab".repeat(32);
    assert_eq!(
        PostOwners::parse("lantern-guest-rows v1\n"),
        Err(OwnerFileError::BadHeader {
            expected: "lantern-post-owners v1"
        })
    );
    for (line, why) in [
        (format!("3 1 4294967296 {fp}"), "seq range"),
        (format!("3 1 2 {fp} extra"), "extra field"),
        ("3 1 2".to_string(), "missing fingerprint"),
        (format!("3 1 2 {}", &fp[1..]), "odd hex"),
        (format!("300 1 2 {fp}"), "slot range"),
    ] {
        let e = PostOwners::parse(&format!("lantern-post-owners v1\n{line}\n")).unwrap_err();
        assert!(
            matches!(e, OwnerFileError::BadLine { line: 2, .. }),
            "{why}: {e:?}"
        );
    }
    let dup = format!("lantern-post-owners v1\n3 1 2 {fp}\n3 1 3 {fp}\n");
    assert_eq!(
        PostOwners::parse(&dup),
        Err(OwnerFileError::DuplicateSlot { line: 3, slot: 3 })
    );
}

#[test]
fn wp2_theme_cookie_coordinator_name_and_telemetry_freshness() {
    use lantern::hub_access::{Brightness, HubTheme, Palette, set_theme_cookie};
    use lantern::ops_runtime::{HubFreshness, HubTelemetry, hub_freshness};
    use lantern_ops::TeamKey;

    let mut cookies = HubCookies::default();
    assert_eq!(
        cookies.theme,
        HubTheme::new(Palette::Cabin, Brightness::Light),
        "new visitors get Cabin light"
    );
    cookies.absorb_header("bf_theme=maple-dark; other=1");
    assert_eq!(
        cookies.theme,
        HubTheme::new(Palette::Maple, Brightness::Dark)
    );
    cookies.absorb_header("bf_theme=bogus");
    assert_eq!(
        cookies.theme,
        HubTheme::new(Palette::Maple, Brightness::Dark),
        "malformed cookie ignored"
    );
    // Cookies written before palettes existed keep their look.
    cookies.absorb_header("bf_theme=light");
    assert_eq!(
        cookies.theme,
        HubTheme::new(Palette::Lantern, Brightness::Light)
    );
    cookies.absorb_header("bf_theme=dark");
    assert_eq!(
        cookies.theme,
        HubTheme::new(Palette::Lantern, Brightness::Dark)
    );
    for p in Palette::ALL {
        for b in Brightness::ALL {
            let t = HubTheme::new(p, b);
            assert_eq!(HubTheme::parse(&t.as_cookie_value()), Some(t), "round trip");
            assert!(set_theme_cookie(t).contains(&format!("bf_theme={}", t.as_cookie_value())));
        }
    }
    for bad in [
        "",
        "cabin",
        "cabin-",
        "-light",
        "cabin-light-x",
        "sepia-light",
    ] {
        assert_eq!(HubTheme::parse(bad), None, "{bad:?} must be rejected");
    }
    assert_eq!(
        HubTheme::parse(" Maple-DARK "),
        Some(HubTheme::new(Palette::Maple, Brightness::Dark)),
        "case and surrounding spaces are ignored"
    );

    let mut rng = ChaCha8Rng::seed_from_u64(99);
    let pin = DeskPin::generate(&mut rng);
    let mut desk = DeskAccess::new(Some(pin.clone()));
    let ip: IpAddr = "192.168.4.10".parse().unwrap();
    let t0 = Instant::now();
    let DeskLogin::Granted(tok) =
        desk.login_with_name(ip, &pin.display(), Some("  M. Tremblay \n"), t0, &mut rng)
    else {
        panic!("expected granted");
    };
    assert_eq!(desk.coordinator_name(Some(tok), t0), Some("M. Tremblay"));

    assert_eq!(hub_freshness(1000, 1000 + 180), HubFreshness::Live);
    assert_eq!(hub_freshness(1000, 1000 + 48 * 60), HubFreshness::Stale);
    assert_eq!(hub_freshness(1000, 1000 + 3 * 3600), HubFreshness::Silent);

    let mut tel = HubTelemetry::default();
    let h1 = PeerId::from_label("fire-hall-1");
    tel.record_hub_heard(h1, 2000, Some(7), Some(-82));
    assert_eq!(tel.hub_links[&h1].last_snr_db, Some(7));
    tel.record_team_heard(TeamKey { hub: h1, slot: 0 }, 2000);
    assert_eq!(
        tel.team_last_heard_secs[&TeamKey { hub: h1, slot: 0 }],
        2000
    );
}

#[test]
fn wp1_1_pin_lockout_eviction_preserves_locked_out_attacker_ip() {
    let mut rng = ChaCha8Rng::seed_from_u64(1101);
    let pin = DeskPin::parse("2345-6789").unwrap();
    let mut desk = DeskAccess::new(Some(pin.clone()));
    let t0 = Instant::now();
    let attacker: IpAddr = "10.0.0.1".parse().unwrap();

    // Lock out attacker IP (5 wrong PINs).
    for i in 0..5 {
        let res = desk.login(
            attacker,
            "9999-9999",
            t0 + std::time::Duration::from_secs(i),
            &mut rng,
        );
        if i < 4 {
            assert_eq!(res, DeskLogin::WrongPin);
        } else {
            assert_eq!(res, DeskLogin::LockedOut);
        }
    }
    assert!(desk.locked_out(attacker, t0 + std::time::Duration::from_secs(10)));

    // Rotate 1,200 single-attempt IPs to attempt evicting the locked-out attacker.
    for n in 2..1202u32 {
        let spoof = IpAddr::V4(std::net::Ipv4Addr::new(
            10,
            ((n >> 16) & 0xff) as u8,
            ((n >> 8) & 0xff) as u8,
            (n & 0xff) as u8,
        ));
        let res = desk.login(
            spoof,
            "8888-8888",
            t0 + std::time::Duration::from_secs(20),
            &mut rng,
        );
        assert_eq!(res, DeskLogin::WrongPin);
    }

    // Attacker MUST STILL be locked out even with the correct PIN!
    assert!(
        desk.locked_out(attacker, t0 + std::time::Duration::from_secs(25)),
        "single-attempt IP rotation must never evict an actively locked-out IP"
    );
    assert_eq!(
        desk.login(
            attacker,
            &pin.display(),
            t0 + std::time::Duration::from_secs(25),
            &mut rng
        ),
        DeskLogin::LockedOut
    );
}
