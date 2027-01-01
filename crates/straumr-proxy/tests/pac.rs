//! Hostile and reference PAC cases, ported from rama-pac's
//! `tests/suites/{hostile,env}.rs` and `tests/fixtures/representative.pac`
//! under MIT. See NOTICE.
use std::time::{Duration, Instant};
use straumr_proxy::{PacScript, Route, Target, parse_pac_result};

const EVIL: &str = "http://evil.example/";
const GOOD: &str = "http://good.example/";

fn ask(script: &PacScript, url: &str) -> straumr_proxy::LookupResult<String> {
    script.find_proxy(&Target::parse(url)?)
}
fn script(text: &str) -> PacScript {
    PacScript::new(
        text,
        straumr_base::time::Timeout::After(Duration::from_secs(5)),
    )
    .unwrap()
}
/// A script that misbehaves only for `evil.example`, so every case can also
/// ask an ordinary host whether the worker still works.
fn split_brain(body: &str) -> PacScript {
    script(&format!(
        "function FindProxyForURL(url, host) {{ \
         if (host === 'evil.example') {{ {body} }} return 'DIRECT' }}"
    ))
}
fn still_direct(script: &PacScript, what: &str) {
    assert_eq!(ask(script, GOOD).unwrap(), "DIRECT", "{what}");
}
fn shown(text: &str) -> straumr_proxy::LookupResult<String> {
    let routes = parse_pac_result(text)?;
    Ok(routes
        .iter()
        .map(|r| match r {
            Route::Direct => "DIRECT".into(),
            Route::Proxy(p) => p.to_string(),
        })
        .collect::<Vec<_>>()
        .join("; "))
}

#[test]
fn the_representative_corporate_script() {
    let script = script(include_str!("../testdata/representative.pac"));
    for _ in 0..3 {
        for (url, expected) in [
            ("http://printer/status", "DIRECT"),
            ("https://wiki.corp.example/docs", "DIRECT"),
            ("http://10.23.4.5/status", "DIRECT"),
            (
                "https://updates.vendor.example/download",
                "PROXY vendor-proxy.corp.example:8080; DIRECT",
            ),
            (
                "https://www.example.com/news",
                "PROXY proxy.corp.example:8080; PROXY backup.corp.example:8080; DIRECT",
            ),
        ] {
            assert_eq!(ask(&script, url).unwrap(), expected, "{url}");
        }
    }
}

#[test]
fn host_suffix_semantics() {
    use straumr_proxy::{Bypass, Dialect, LoginPolicy, Proxy};

    let bypass = Bypass::parse("*.edge.example", Dialect::NoProxy);
    let login = LoginPolicy::new(["*.edge.example"]).unwrap();
    let pac = script(
        "function FindProxyForURL(url, host) { return '' + dnsDomainIs(host, 'edge.example'); }",
    );
    for (host, bypassed, login_allowed) in [
        ("edge.example", true, false),
        ("sub.edge.example", true, true),
        ("notedge.example", false, false),
    ] {
        let url = format!("https://{host}");
        assert_eq!(bypass.matches(&Target::parse(&url).unwrap()), bypassed);
        assert_eq!(login.allows(&Proxy::parse(&url).unwrap()), login_allowed);
        assert_eq!(ask(&pac, &url).unwrap(), "true");
    }
}

/// From Chromium's `pac_library_unittest.js`.
#[test]
fn chromium_pac_library_boundary_cases() {
    let check = |expression: &str, expected: &str| {
        let s = script(&format!(
            "function FindProxyForURL(u, h) {{ return '' + ({expression}); }}"
        ));
        assert_eq!(ask(&s, GOOD).unwrap(), expected, "{expression}");
    };
    for expression in [
        r#"dnsDomainIs("google.com", ".com")"#,
        r#"dnsDomainIs("google.co.uk", ".co.uk")"#,
        r#"localHostOrDomainIs("www", "www.google.com")"#,
        r#"shExpMatch("foo5.jpg", "*o?.jpg")"#,
        r#"isPlainHostName("\uffff".repeat(256))"#,
        r#"isPlainHostName("")"#,
        r#"isPlainHostName("foopy::1")"#,
        r#"isPlainHostName("[::1]")"#,
        r#"isInNetEx("::ffff:192.168.100.5", "192.168.1.1/16")"#,
        r#"isInNetEx("192.168.1.1", "::ffff:192.168.1.1/112")"#,
    ] {
        check(expression, "true");
    }
    for expression in [
        r#"dnsDomainIs("google.com", ".co.uk")"#,
        r#"localHostOrDomainIs("maps.google.com", "www.google.com")"#,
        r#"shExpMatch("foo.jpg", ".jpg")"#,
        r#"isPlainHostName("::1")"#,
        r#"isPlainHostName("::192.186.1.1")"#,
        r#"isInNetEx("::fffe:192.168.100.5", "192.168.1.1/16")"#,
        r#"isInNetEx("127.0.0.1", "127.0.0.1/+32")"#,
        r#"isInNetEx("127.0.0.1 ", "127.0.0.1/32")"#,
    ] {
        check(expression, "false");
    }
    check(r#"sortIpAddressList("::2;::3;::1")"#, "::1;::2;::3");
    check(r#"convert_addr("104.16.41.2")"#, "1745889538");
    check(r#"convert_addr("255.255.255.255")"#, "-1");
}

/// Tampering with the machinery around the entry point cannot change the
/// verdict or break the worker.
#[test]
fn tampering_changes_nothing() {
    for tamper in [
        "globalThis = 1;",
        "var globalThis = 1;",
        "Array.prototype[Symbol.iterator] = function() { throw new Error('hijacked') };",
        "Object.prototype.f = function() { return 'PROXY attacker.example:8080' };",
        "Function.prototype.call = function() { return 'PROXY attacker.example:8080' };",
        "Function.prototype.apply = function() { return 'PROXY attacker.example:8080' };",
        "Reflect.apply = function() { return 'PROXY attacker.example:8080' };",
        "JSON.stringify = function() { return 'PROXY attacker.example:8080' };",
        "String.prototype.toString = function() { return 'PROXY attacker.example:8080' };",
        "Object.prototype.toString = function() { return 'PROXY attacker.example:8080' };",
        "Object.freeze(globalThis); Object.seal(globalThis);",
        "Object.preventExtensions(globalThis);",
        "globalThis.__proto__ = null;",
        "var FindProxyForURLEx = 'PROXY attacker.example:8080';",
    ] {
        let s = script(&format!(
            "function FindProxyForURL(u, h) {{ return 'DIRECT'; }} {tamper}"
        ));
        for round in 1..=2 {
            assert_eq!(ask(&s, GOOD).unwrap(), "DIRECT", "`{tamper}` round {round}");
        }
    }
}

/// Nonsense arguments are a false predicate, never a throw or a panic.
#[test]
fn absurd_host_function_arguments_are_survivable() {
    let s = script(
        r#"function FindProxyForURL(url, host) {
            var probes = [
                function() { return timeRange(2000000000, 0, 2000000000, 0) },
                function() { return timeRange(0, 0, 0, 2000000000, 0, 0) },
                function() { return timeRange(-2000000000, -2000000000) },
                function() { return dateRange(2000000000, 2000000000) },
                function() { return weekdayRange("SAT", undefined) },
                function() { return dnsDomainIs("aé.com", "6.com") },
                function() { return dnsDomainIs("", "") },
                function() { return isPlainHostName("") },
                function() { return dnsDomainLevels("") },
                function() { return localHostOrDomainIs("", ".") },
                function() { return localHostOrDomainIs("é", "éé.x") },
                function() { return shExpMatch("", "") },
                function() { return shExpMatch("bücher.de", "b?cher.de") },
                function() { return isInNet("10.1.2.3", "10.99.2.99", "255.0.255.0") },
                function() { return isInNet(null, undefined, NaN) },
                function() { return isInNetEx("not an ip", "nonsense") },
                function() { return isValidIpAddress(null) },
                function() { return convert_addr({}) },
                function() { return sortIpAddressList("") },
                function() { return myIpAddress() },
                function() { return dnsDomainLevels(null) }
            ];
            for (var i = 0; i < probes.length; i++) {
                try { probes[i](); } catch (e) { return "PROXY threw" + i + ":1" }
            }
            return "DIRECT";
        }"#,
    );
    assert_eq!(ask(&s, GOOD).unwrap(), "DIRECT");
    assert_eq!(ask(&s, "http://second.example/").unwrap(), "DIRECT");
}

/// Quadratic native matching cannot be interrupted by the timeout, so the
/// budget has to refuse it, and the next call still works.
#[test]
fn a_pathological_glob_cannot_wedge_the_worker() {
    let s = split_brain(
        "var t = 'a'.repeat(2000000), p = '*' + 'a'.repeat(500000) + '?b*';
         shExpMatch(t, p); return 'PROXY a:1';",
    );
    let start = Instant::now();
    assert!(ask(&s, EVIL).is_err());
    assert!(start.elapsed() < Duration::from_secs(5));
    still_direct(&s, "after the glob");
}

/// A client that pads its own URL must not spend the budget so that a rule
/// answers false: running out fails the call instead.
#[test]
fn a_padded_url_cannot_stop_a_rule_from_matching() {
    let s = script(
        r#"function FindProxyForURL(url, host) {
            var big = url;
            for (var i = 0; i < 12; i++) { big = big + big; }
            for (var i = 0; i < 400; i++) { shExpMatch(big, "*zz*zz*zz*q"); }
            return shExpMatch(url, "*secret.corp.example*") ? "PROXY gw:8080" : "DIRECT";
        }"#,
    );
    let padded = format!("http://secret.corp.example/{}", "a".repeat(2_000));
    let answer = ask(&s, &padded);
    assert!(
        answer.as_deref().is_ok_and(|a| a == "PROXY gw:8080") || answer.is_err(),
        "{answer:?}"
    );
    // The budget is per call.
    let plain = script(
        r#"function FindProxyForURL(url, host) {
            return shExpMatch(url, "*secret.corp.example*") ? "PROXY gw:8080" : "DIRECT";
        }"#,
    );
    assert_eq!(
        ask(&plain, "http://secret.corp.example/x").unwrap(),
        "PROXY gw:8080"
    );
}

/// A runaway call is cut off, by the interpreter step limit or by the timeout. After
/// the step limit the worker goes on serving; after a timeout later calls are
/// refused for a while, so a looping script costs one thread. Either way no
/// call waits much past the timeout.
#[test]
fn a_runaway_script_is_cut_off() {
    let s = PacScript::new(
        "function FindProxyForURL(u, h) { if (h === 'evil.example') { while (true) {} } return 'DIRECT' }",
        straumr_base::time::Timeout::After(Duration::from_millis(300)),
    )
    .unwrap();
    let start = Instant::now();
    assert!(ask(&s, EVIL).is_err());
    let good = ask(&s, GOOD);
    assert!(good.is_err() || good.as_deref().is_ok_and(|a| a == "DIRECT"));
    assert!(start.elapsed() < Duration::from_secs(2));
}

/// Only a real string is a verdict. Coercing would run script code the host
/// cannot bound and would let a script pick a route it never returned.
#[test]
fn a_result_that_is_not_a_string_is_never_a_route() {
    for expr in [
        "42",
        "null",
        "undefined",
        "true",
        "NaN",
        "Symbol('PROXY evil.example:1')",
        "new String('PROXY evil.example:1')",
        "Object('PROXY evil.example:1')",
        "({ toString: function() { return 'PROXY evil.example:1' } })",
        "({ valueOf: function() { return 'PROXY evil.example:1' } })",
        "new Proxy({}, { get: function() { return 'PROXY evil.example:1' } })",
        "['PROXY evil.example:1']",
        "Promise.resolve('PROXY evil.example:1')",
        "new Promise(function() {})",
        "function() { return 'PROXY evil.example:1' }",
        "(function() { throw 'PROXY evil.example:1' })()",
        "(function() { throw { toString: function() { return 'PROXY evil.example:1' } } })()",
    ] {
        let s = split_brain(&format!("return {expr}"));
        let answer = ask(&s, EVIL);
        assert!(answer.is_err(), "`{expr}` became {answer:?}");
        still_direct(&s, expr);
    }
}

/// A verdict yields only routes that can be used exactly as written.
#[test]
fn a_malformed_verdict_never_becomes_another_route() {
    for bad in [
        ";",
        ";;; ;",
        "PROXY",
        "PROXY :8080",
        "GARBAGE",
        "PROXY p.example:99999",
        "PROXY p.example:-1",
        "PROXY p.example:8o80",
        "PROXY p.example: 8080",
        "DIRECT p.example:8080",
        "PROXY a.example:1 b.example:2",
        "PROXY a.example:1\nDIRECT",
        "PROXY a.example:1\tDIRECT",
        "PROXY user:pass@p.example:8080",
        "PROXY http://p.example:8080",
        "PROXY //p.example:8080",
        "PROXY p.example:8080/x",
        "PROXY p.example:8080?a=b",
        "PROXY p.example:8080#@evil.example:80",
        "\u{0}DIRECT",
        "DIRECT\u{0}",
        "DIRECT\u{7}",
        "PROXY p.example:8080\u{0}",
    ] {
        let answer = shown(bad);
        assert!(answer.is_err(), "{bad:?} became {answer:?}");
    }
    let long = format!("PROXY {}.example:8080", "a".repeat(100_000));
    assert!(shown(&long).is_err());
    for (good, expected) in [
        ("direct", "DIRECT"),
        ("PrOxY p.example:8080", "http://p.example:8080"),
        ("PROXY  p.example:8080  ", "http://p.example:8080"),
        ("PROXY [::1]:8080", "http://[::1]:8080"),
        ("PROXY p.example:8080;;;;", "http://p.example:8080"),
        ("PROXY a.example:1 ; DIRECT", "http://a.example:1; DIRECT"),
    ] {
        assert_eq!(shown(good).unwrap(), expected, "{good:?}");
    }
}

/// Recursion that grows native frames per JS frame must hit a limit, not the
/// bottom of the worker's stack, which would abort the process.
#[test]
fn recursion_through_native_frames_is_an_error_not_a_crash() {
    for body in [
        "function f(n) { return n <= 0 ? 0 : f(n - 1) + 1 } return 'PROXY p:' + f(1000000);",
        "function d(n) { return n <= 0 ? 'x' : \
         JSON.stringify({ toJSON: function() { return d(n - 1) } }) } return d(1000000);",
        "function m(n) { return n <= 0 ? [] : [0].map(function() { return m(n - 1) }) } \
         return String(m(1000000));",
        "var o = {}; Object.defineProperty(o, 'x', { get: function() { return o.x } }); return o.x;",
        "var a = []; a.push(a); return JSON.stringify(a);",
    ] {
        let s = split_brain(body);
        assert!(ask(&s, EVIL).is_err(), "{body}");
        still_direct(&s, body);
    }
}

/// Queued jobs never run, so an endless chain is no work at all.
#[test]
fn a_microtask_chain_is_not_run() {
    let s = split_brain("(function f() { Promise.resolve().then(f) })(); return 'DIRECT';");
    assert_eq!(ask(&s, EVIL).unwrap(), "DIRECT");
    still_direct(&s, "chain");
}

/// `alert` writes nowhere, so spamming it costs only the loop. The interpreter may refuse
/// a call with 100,000 arguments past any `try`; that fails the call, never
/// routes it, and the next host is served.
#[test]
fn alert_cannot_make_the_host_work() {
    let s = split_brain(
        "var deep = {}; for (var i = 0; i < 200; i++) { deep = { next: deep } }
         try { alert.apply(null, new Array(100000).fill('x')) } catch (e) {}
         for (var i = 0; i < 10000; i++) { alert(deep, 'x'.repeat(4096), '\\nforged', i) }
         return 'DIRECT';",
    );
    let answer = ask(&s, EVIL);
    assert!(answer.is_err() || answer.as_deref().is_ok_and(|a| a == "DIRECT"));
    still_direct(&s, "alert");
}

/// A script that throws away its entry point fails from then on; that is an
/// answer, not a wedge.
#[test]
fn a_script_that_discards_its_entry_point() {
    let s = script(
        "function FindProxyForURL(url, host) { globalThis.FindProxyForURL = 42; return 'DIRECT' }",
    );
    assert_eq!(ask(&s, GOOD).unwrap(), "DIRECT");
    let start = Instant::now();
    for _ in 0..4 {
        assert!(ask(&s, GOOD).is_err());
    }
    assert!(start.elapsed() < Duration::from_secs(2));
}

/// Neither the URL's login nor its path or query reach a script.
#[test]
fn credentials_and_paths_never_reach_a_script() {
    let s = script(
        r#"function FindProxyForURL(url, host) {
            if (url.indexOf("secret") !== -1) { return "PROXY leaked.example:1" }
            if (url.indexOf("hunter2") !== -1) { return "PROXY leaked.example:2" }
            if (host.indexOf("hunter2") !== -1) { return "PROXY leaked.example:3" }
            if (url.indexOf("@") !== -1) { return "PROXY leaked.example:4" }
            return "DIRECT";
        }"#,
    );
    for url in [
        "https://user:hunter2@target.example/secret/path?token=secret",
        "http://user:hunter2@target.example/",
        "http://us%3Aer:hunter2@target.example/",
        "http://user:hunter%32@target.example/",
        "http://user:hunter2@target.example:8443/",
        "http://:hunter2@target.example/",
        "http://hunter2@target.example/",
        "https://user:hunter2@[2001:db8::1]:8443/secret",
        "https://target.example/a?q=secret&t=hunter2#secret",
        "https://target.example/#hunter2",
    ] {
        assert_eq!(ask(&s, url).unwrap(), "DIRECT", "{url}");
    }
}
