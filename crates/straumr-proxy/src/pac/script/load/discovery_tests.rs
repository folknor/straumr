use super::*;
use crate::WpadCandidate;
use crate::pac::wpad::Candidate;

fn search(
    candidates: impl IntoIterator<Item = crate::pac::wpad::Found>,
    budget: &Cutoff,
    runtime: &Runtime,
) -> Judged {
    fetch::search(candidates, budget, runtime, &TlsPolicy::default())
}

fn lease(url: String) -> Candidate {
    Candidate::fixture(
        WpadCandidate::Lease {
            index: crate::model::CandidateIndex::new(0),
        },
        url,
    )
}
fn guess(url: String) -> Candidate {
    Candidate::fixture(
        WpadCandidate::Guess {
            index: crate::model::CandidateIndex::new(0),
        },
        url,
    )
}

/// What a server says is judged by who named the address. A guess may meet
/// a server that has nothing to do with it, and only one that says so, or
/// that gives something else than a script, lets the search go on.
#[test]
fn an_answer_is_judged_by_who_named_the_address() {
    const TRUNCATED: &str = "Http(Truncated)";
    const CODING: &str = "Fetch(ContentCoding)";
    const BROKEN: &str = "Evaluate(DoesNotLoad)";
    const LIMIT: &str = "Evaluate(Shortage(WorkLimit))";
    const PAC_TYPE: &str = "Content-Type: Application/x-ns-proxy-autoconfig; a=b\r\n";
    const GZIP: &[u8] = &[
        31, 139, 8, 0, 0, 0, 0, 0, 2, 255, 75, 43, 205, 75, 46, 201, 204, 207, 83, 112, 203, 204,
        75, 9, 40, 202, 175, 168, 116, 203, 47, 10, 13, 242, 209, 40, 213, 81, 200, 208, 84, 168,
        86, 40, 74, 45, 41, 45, 202, 83, 80, 119, 241, 12, 114, 117, 14, 81, 183, 86, 168, 5, 0,
        115, 161, 240, 85, 51, 0, 0, 0,
    ];
    let dead = straumr_test_support::ClosedPort::new();
    let ok = |body: &str| plain("200 OK", "", body);
    let to = |place: &str| plain("302 Found", &format!("Location: {place}\r\n"), "");
    let gzipped = [
        b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: ",
        GZIP.len().to_string().as_bytes(),
        b"\r\n\r\n",
        GZIP,
    ]
    .concat();
    let mut cases = vec![
        ("script", ok(PAC), "script", "script"),
        // It never spells the name, and works.
        (
            "computed",
            ok("this['FindProxyFor' + 'URL'] = function () { return 'DIRECT'; }"),
            "script",
            "script",
        ),
        ("gzip", gzipped, "script", "script"),
        (
            "identity",
            plain("200 OK", "Content-Encoding: identity\r\n", PAC),
            "script",
            "script",
        ),
        (
            "unknown-coding",
            plain("200 OK", "Content-Encoding: x\r\n", "x"),
            CODING,
            CODING,
        ),
        // Not a script, though the second parses and throws.
        ("page", ok("<html>welcome</html>"), "absent", BROKEN),
        ("word", ok("OK"), "absent", BROKEN),
        ("nothing", ok(""), "absent", BROKEN),
        // A script, and broken.
        ("syntax", ok("function FindProxyForURL( {"), BROKEN, BROKEN),
        ("throws", ok(&format!("{PAC} throw 1;")), BROKEN, BROKEN),
        ("declared", plain("200 OK", PAC_TYPE, "x"), BROKEN, BROKEN),
        (
            "declared-second",
            plain("200 OK", &format!("Content-Type: a/b\r\n{PAC_TYPE}"), "x"),
            BROKEN,
            BROKEN,
        ),
        // Stopped by a limit of this side, so nobody knows what it was.
        (
            "deep",
            ok("function f() { f(); } f();"),
            "Evaluate(ExecutionLimit)",
            "Evaluate(ExecutionLimit)",
        ),
        (
            "glob",
            ok("shExpMatch('a'.repeat(7000000), '*' + 'a'.repeat(900000) + '?b*');"),
            LIMIT,
            LIMIT,
        ),
        (
            "caught",
            ok(
                "try { shExpMatch('a'.repeat(7000000), '*' + 'a'.repeat(900000) + '?b*'); }
                catch (e) {} throw 1;",
            ),
            "Evaluate(Inconclusive)",
            "Evaluate(Inconclusive)",
        ),
        ("closes", Vec::new(), "unreachable", "unreachable"),
        (
            "half-a-head",
            b"HTTP/1.1 200 OK\r\nContent-Le".to_vec(),
            TRUNCATED,
            TRUNCATED,
        ),
        (
            "half-a-body",
            b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nx".to_vec(),
            TRUNCATED,
            TRUNCATED,
        ),
        (
            "too-long",
            ok(&" ".repeat(limits::SCRIPT_BYTES + 1)),
            "Fetch(TooLong)",
            "Fetch(TooLong)",
        ),
        ("not-http", b"SSH-2.0-x\r\n".to_vec(), TRUNCATED, TRUNCATED),
        ("to-script", to("/script"), "script", "script"),
        ("to-page", to("/page"), "absent", BROKEN),
        ("to-404", to("/404"), "absent", "Status(404)"),
        ("to-503", to("/503"), "Status(503)", "Status(503)"),
        (
            "to-closes",
            to("/closes"),
            "Http(Truncated) after a redirect",
            "Http(Truncated) after a redirect",
        ),
        (
            "to-dead",
            to(&format!("http://{}/", dead.address())),
            "Http(Connect) after a redirect",
            "Http(Connect) after a redirect",
        ),
        (
            "to-itself",
            to("/to-itself"),
            "Redirect(302, TooManyRedirects)",
            "Redirect(302, TooManyRedirects)",
        ),
        (
            "to-nowhere",
            to("/%zz"),
            "Redirect(302, InvalidLocation)",
            "Redirect(302, InvalidLocation)",
        ),
    ];
    const STATUSES: [&str; 14] = [
        "404", "410", "421", "204", "206", "302", "400", "401", "403", "407", "408", "429", "500",
        "503",
    ];
    let refused = STATUSES.map(|status| format!("Status({status})"));
    for (i, status) in STATUSES.into_iter().enumerate() {
        let refused = refused[i].as_str();
        let guess = if i < 3 { "absent" } else { refused };
        // A script in the body of a refusal is not taken.
        let reply = match status {
            "204" => b"HTTP/1.1 204 X\r\n\r\n".to_vec(),
            _ => plain(&format!("{status} X"), "", PAC),
        };
        cases.push((status, reply, guess, refused));
    }
    let server = answering(
        cases
            .iter()
            .map(|(path, reply, ..)| (format!("/{path}"), reply.clone()))
            .collect(),
    );
    for (path, _, guessed, leased) in &cases {
        let url = format!("http://{}/{path}", server.address());
        for (candidate, expected) in [(guess(url.clone()), guessed), (lease(url.clone()), leased)] {
            let (budget, runtime) = within(SCRIPT_TIME);
            let at = candidate.at();
            let judged = search([Ok(candidate)], &budget, &runtime);
            // What is not there is passed over, however that is known.
            let expected = match *expected {
                "unreachable" => "absent",
                expected => expected,
            };
            assert_eq!(verdict(&judged.loaded), expected, "{path}, {at:?}");
            let decided = (expected != "absent").then_some(at);
            assert_eq!(
                judged.discovery,
                crate::PacDiscovery::Wpad(decided),
                "{path}"
            );
        }
        // A script that somebody named is judged as a leased one.
        let (budget, runtime) = within(SCRIPT_TIME);
        let loaded = load_from(&Source::Location(url.as_str().into()), &budget, &runtime);
        assert_eq!(verdict(&loaded), *leased, "{path}");
    }
}

/// A script that discovery found is told apart by its place, also when it is loaded
/// already and only its answer fails.
#[test]
fn a_failed_answer_names_the_candidate_that_gave_the_script() {
    let server = answering(vec![(
        "/script".into(),
        plain("200 OK", "", "function FindProxyForURL() { throw 1; }"),
    )]);
    let url = format!("http://{}/script", server.address());
    let clock: Arc<dyn straumr_base::time::Clock> = Arc::new(straumr_host::SystemClock);
    let cache = cache(Arc::clone(&clock));
    let target = Target::parse("https://example.test/").unwrap();
    let at = WpadCandidate::Guess {
        index: crate::model::CandidateIndex::new(2),
    };
    let runtime = cache.runtime.clone();
    let load = move |budget: &Cutoff| search([Ok(Candidate::fixture(at, url))], budget, &runtime);
    let mut time = Allowance::new(Arc::clone(&clock), SCRIPT_TIME);
    let entry = cache.entry(&Source::Detect).unwrap();
    block_on(entry.join(&Runner::Caller, &mut time, load)).unwrap();
    for _ in 0..2 {
        let mut time = Allowance::new(Arc::clone(&clock), SCRIPT_TIME);
        let ask = cache.evaluate(&Source::Detect, &target, &Runner::Caller, &mut time);
        let Err(error) = block_on(ask) else {
            panic!("the script throws");
        };
        assert!(matches!(
            &error,
            Error::PacLookup { discovery: crate::PacDiscovery::Wpad(Some(found)), cause }
                if *found == at && matches!(**cause, Cause::Evaluate(ScriptFailure::Threw { .. }))
        ));
        assert!(error.to_string().contains("index 2"), "{error}");
    }
}

/// The search ends at the first candidate that is not known to be absent,
/// and never gets to a script behind it.
#[test]
fn the_first_candidate_that_is_not_absent_decides() {
    let failing = || {
        Err(crate::WpadFailure::Lease(
            crate::SettingsProgramFailure::InvalidUtf8,
        ))
    };
    const FAILED: &str = "Discovery(Lease(InvalidUtf8))";
    let server = answering(vec![
        ("/script".into(), plain("200 OK", "", PAC)),
        ("/404".into(), plain("404 X", "", "")),
        ("/503".into(), plain("503 X", "", "")),
    ]);
    let at = |path: &str| format!("http://{}/{path}", server.address());
    let guess = |path| Ok(self::guess(at(path)));
    let lease = |url: &str| Ok(self::lease(url.into()));
    let port = server.address().port();
    for (candidates, expected) in [
        (vec![], "absent"),
        (vec![guess("404"), guess("closes")], "absent"),
        (
            vec![guess("404"), guess("closes"), guess("script")],
            "script",
        ),
        (vec![guess("503"), guess("script")], "Status(503)"),
        (vec![lease(&at("404")), guess("script")], "Status(404)"),
        (vec![lease(&at("closes")), guess("script")], "script"),
        (vec![failing(), guess("script")], FAILED),
        (vec![guess("script"), failing()], "script"),
        (vec![guess("404"), failing()], FAILED),
        (
            vec![lease("file:///etc/hosts"), guess("script")],
            "Fetch(Location)",
        ),
        (
            vec![lease("http:/x/p.pac"), guess("script")],
            "Fetch(Location)",
        ),
        (
            vec![lease(&format!("http:///127.0.0.1:{port}/script"))],
            "Fetch(Location)",
        ),
        (vec![lease(&at("script").replace("http", "HTTP"))], "script"),
    ] {
        let (budget, runtime) = within(SCRIPT_TIME);
        let (judged, events) =
            straumr_diagnostics::gather(|| search(candidates, &budget, &runtime));
        // The HTTP client has its own to tell of the same.
        let mut events: Vec<Event> = events
            .iter()
            .filter_map(straumr_diagnostics::Event::get)
            .collect();
        events.retain(|event| matches!(event, Event::ProxyDiscovery { .. }));
        assert_eq!(verdict(&judged.loaded), expected);
        if matches!(expected, "absent" | "script") {
            assert!(events.is_empty());
        } else {
            assert!(matches!(
                events[..],
                [Event::ProxyDiscovery {
                    action: crate::model::DiscoveryAction::Fail,
                    ..
                }]
            ));
        }
    }
}

/// A host that swallows what it is sent may have the script, so the search
/// ends in an error there, as for a script that is named.
#[test]
fn silence_is_not_absence() {
    let clock = straumr_test_support::HandClock::new();
    let runtime = Runtime {
        clock: clock.handle(),
        ..Runtime::default()
    };
    let replies = vec![
        ("/script".into(), plain("200 OK", "", PAC)),
        (
            "/to-silent".into(),
            plain("302 Found", "Location: /silent\r\n", ""),
        ),
    ];
    // The time is up once the silent one was asked, and no sooner.
    let server = answering_and(replies, move || clock.advance(SCRIPT_TIME));
    let at = |path| format!("http://{}/{path}", server.address());
    let within = || Cutoff::after(Arc::clone(&runtime.clock), SCRIPT_TIME);
    let budget = within();
    let candidates = ["silent", "script"].map(|path| Ok(guess(at(path))));
    let judged = search(candidates, &budget, &runtime);
    assert_eq!(verdict(&judged.loaded), "Http(TotalTimeout)");
    // Also at the end of a redirect.
    {
        let candidates = [Ok(guess(at("to-silent")))];
        let judged = search(candidates, &within(), &runtime);
        assert_eq!(
            verdict(&judged.loaded),
            "Http(TotalTimeout) after a redirect"
        );
    }
    // Nor is it a verdict on an address that no time was left for.
    let next = [Ok(guess(at("script")))];
    assert_eq!(
        verdict(&search(next, &budget, &runtime).loaded),
        "Fetch(Deadline)"
    );
}

/// Every candidate was judged in time, and the time ends after that.
#[test]
fn time_that_ends_after_the_last_candidate_changes_nothing() {
    let server = answering(vec![("/404".into(), plain("404 X", "", ""))]);
    let clock = HandClock::new();
    let runtime = Runtime {
        clock: clock.handle(),
        ..Runtime::default()
    };
    let budget = Cutoff::after(Arc::clone(&runtime.clock), SCRIPT_TIME);
    let mut left = Some(format!("http://{}/404", server.address()));
    let candidates = std::iter::from_fn(|| {
        let next = left.take().map(|url| Ok(guess(url)));
        if next.is_none() {
            clock.advance(SCRIPT_TIME);
        }
        next
    });
    let judged = search(candidates, &budget, &runtime);
    assert_eq!(verdict(&judged.loaded), "absent");
    assert!(budget.expired());
}
