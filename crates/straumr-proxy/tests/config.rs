use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use straumr_proxy::{
    Bypass, ConfigIssue::*, Dialect, InvalidInput, LookupError as Error, Origin, PacFailure,
    PacSource, Proxy, ProxyConfig, ProxyConnector, ProxySlot, Resolver, SettingsSource,
    SystemRules, Target,
};

#[test]
fn startup_inspection_is_redacted_and_only_reads_on_request() {
    let calls = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&calls);
    let builder = Resolver::builder()
        .environment([("NO_PROXY", "secret/99")])
        .settings(SettingsSource::Disabled)
        .settings(SettingsSource::reader(move |_| {
            count.fetch_add(1, Ordering::SeqCst);
            let mut s = SystemRules::new(Origin::Application);
            s.proxies.ftp = ProxySlot::Invalid(straumr_proxy::SlotFailure::Malformed);
            s.bypass = Bypass::parse("secret/99", Dialect::NoProxy);
            s.pac = Some(PacSource::url("htp:/secret"));
            Ok(Some(s.into()))
        }))
        .login(Proxy::parse("u:secret@private.example").unwrap())
        .unwrap()
        .pac_failure(PacFailure::Error);
    assert!(!format!("{builder:?}").contains("secret"));
    let c = ProxyConnector::new(builder.build())
        .with_timeout(straumr_base::time::Timeout::After(Duration::ZERO));
    let shown = format!("{c:?}");
    for word in [
        "Reader",
        "login_backoff",
        "down_ttl",
        "socks_addresses",
        "refresh",
        "limits",
        "pac_failure",
    ] {
        assert!(shown.contains(word), "{shown}");
    }
    assert!(!shown.contains("secret") && !shown.contains("private.example"));
    let issues = c.validate();
    assert!(issues.contains(&SkippedBypass {
        source: straumr_proxy::model::ProxyBypassList::Environment,
        count: 1
    }));
    assert!(issues.contains(&ZeroTimeout(straumr_proxy::ConfigOption::Timeout)));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    for _ in 0..2 {
        let (live, read) = c.validate_with_settings();
        read.unwrap();
        assert!(issues.iter().all(|issue| live.contains(issue)));
        assert!(live.contains(&InvalidPacLocation));
        assert!(live.contains(&Unreadable(straumr_proxy::SystemProblem {
            origin: Origin::Application,
            field: straumr_proxy::SettingField::Slot(straumr_proxy::RouteSlot::Ftp),
            cause: straumr_proxy::SettingCause::Malformed,
            index: None,
        })));
        assert!(live.contains(&SkippedSystemBypass {
            origin: Origin::Application,
            count: 1
        }));
        assert!(!format!("{live:?}").contains("secret"));
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn shadowed_settings_never_run_and_bad_slots_remain_target_specific() {
    let r = Resolver::builder()
        .environment([("HTTPS_PROXY", "secret:bad")])
        .settings(SettingsSource::reader(|_| panic!("shadowed")))
        .refresh(straumr_base::time::Timeout::Off)
        .settings_failure_ttl(straumr_base::time::Timeout::After(Duration::ZERO))
        .lookup_timeout(straumr_base::time::Timeout::After(Duration::ZERO))
        .pac_failure(PacFailure::Error)
        .pac_auto_logon(true)
        .build();
    let (issues, read) = r.validate_with_settings();
    read.unwrap();
    assert!(matches!(issues[0],InvalidVariable(name) if name.variable.name()=="HTTPS_PROXY"));
    let error = r
        .lookup(&Target::parse("https://example.test").unwrap())
        .unwrap_err();
    assert!(
        matches!((&issues[0],&error),(InvalidVariable(a),Error::InvalidEnvironment(b)) if a==b)
    );
    assert!(!format!("{error:?} {error}").contains("secret"));
    for name in [
        straumr_proxy::ConfigOption::Settings,
        straumr_proxy::ConfigOption::Refresh,
        straumr_proxy::ConfigOption::SettingsFailureTtl,
        straumr_proxy::ConfigOption::LookupTimeout,
        straumr_proxy::ConfigOption::PacFailure,
        straumr_proxy::ConfigOption::PacAutoLogon,
    ] {
        assert!(issues.contains(&Ignored(name)));
    }
    assert!(
        r.lookup(&Target::parse("https://example.test").unwrap())
            .is_err()
    );
    assert!(
        r.lookup(&Target::parse("http://example.test").unwrap())
            .is_ok()
    );
    assert!(!format!("{r:?}").contains("secret"));
    let disabled = Resolver::builder()
        .environment([] as [(&str, &str); 0])
        .settings(SettingsSource::reader(|_| panic!("replaced")))
        .settings(SettingsSource::Disabled)
        .build();
    let (issues, read) = disabled.validate_with_settings();
    read.unwrap();
    assert!(issues.is_empty());
}

#[test]
fn pac_admission_and_direct_tuning() {
    assert_eq!(
        Resolver::routes(vec![]).checked().unwrap_err(),
        [EmptyRoutes]
    );
    assert!(
        Resolver::builder()
            .environment([("HTTPS_PROXY", "p:bad")])
            .build()
            .checked()
            .is_err()
    );
    Resolver::builder()
        .environment([] as [(&str, &str); 0])
        .settings(SettingsSource::reader(|_| {
            panic!("static inspection read settings")
        }))
        .build()
        .checked()
        .unwrap();
    let mut file = SystemRules::new(Origin::Application);
    file.pac = Some(PacSource::url("file:///tmp/script.pac"));
    let file = Resolver::builder()
        .environment([] as [(&str, &str); 0])
        .settings(file)
        .pac_failure(PacFailure::Error)
        .build();
    assert_eq!(
        file.validate()
            .contains(&Ignored(straumr_proxy::ConfigOption::PacFailure)),
        !cfg!(any(windows, target_os = "macos"))
    );
    for url in ["http://w/pac\0other", "http://w/pac\0"] {
        assert!(
            Resolver::pac_url(url)
                .validate()
                .contains(&InvalidPacLocation)
        );
    }
    let text = Resolver::builder()
        .lookup_timeout(straumr_base::time::Timeout::After(Duration::ZERO))
        .pac_script("");
    let available = cfg!(any(feature = "pac", target_os = "macos"));
    assert_eq!(text.validate().contains(&MissingPacEngine), !available);
    assert_eq!(
        text.validate()
            .contains(&ZeroTimeout(straumr_proxy::ConfigOption::LookupTimeout)),
        available
    );
    #[cfg(all(feature = "pac", not(target_os = "macos")))]
    for size in [1 << 20, (1 << 20) + 1] {
        let text = " ".repeat(size);
        assert_eq!(
            Resolver::pac_script(&text)
                .validate()
                .contains(&InlineScriptTooLong),
            size > 1 << 20
        );
    }
}

#[test]
fn unconditional_and_conditional_settings() {
    assert_eq!(Resolver::routes(vec![]).validate(), [EmptyRoutes]);
    assert!(
        Resolver::pac_url("htp:/secret")
            .validate()
            .contains(&InvalidPacLocation)
    );
    let config = ProxyConfig {
        all: "secret".into(),
        no_proxy: "secret/99".into(),
        ..Default::default()
    };
    let explicit = Resolver::explicit(&config).unwrap();
    assert!(!format!("{explicit:?} {config:?}").contains("secret"));
    assert_eq!(
        explicit.validate(),
        [SkippedBypass {
            source: straumr_proxy::model::ProxyBypassList::Config,
            count: 1
        }]
    );
    let mut fixed = SystemRules::new(Origin::Application);
    fixed.pac = Some(PacSource::url("https://secret/"));
    let r = Resolver::builder()
        .environment([] as [(&str, &str); 0])
        .settings(fixed)
        .refresh(straumr_base::time::Timeout::Off)
        .pac_failure(PacFailure::Error)
        .build();
    let issues = r.validate();
    assert!(issues.contains(&Ignored(straumr_proxy::ConfigOption::Refresh)));
    assert_eq!(
        issues.contains(&Ignored(straumr_proxy::ConfigOption::PacFailure)),
        !cfg!(any(feature = "pac", windows, target_os = "macos"))
    );
    assert!(!format!("{r:?}").contains("secret"));
    let calls = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&calls);
    let live = Resolver::builder()
        .environment([] as [(&str, &str); 0])
        .settings(SettingsSource::reader(move |_| {
            if count.fetch_add(1, Ordering::SeqCst) != 0 {
                return Ok(None);
            }
            Err(Error::Invalid(InvalidInput::LoginHost))
        }))
        .refresh(straumr_base::time::Timeout::After(Duration::ZERO))
        .settings_failure_ttl(straumr_base::time::Timeout::After(Duration::ZERO))
        .build();
    let (issues, read) = live.validate_with_settings();
    assert!(issues.is_empty());
    assert!(
        matches!(read, Err(Error::SystemRead(e)) if matches!(&*e, Error::Invalid(InvalidInput::LoginHost)))
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    live.validate_with_settings().1.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[test]
fn default_logins_reject_headers_and_keep_the_first_mask() {
    let mask = Proxy::parse("peer").unwrap();
    for name in ["Proxy-Authorization", "X-Example"] {
        let login = mask.clone().with_header(name, "secret").unwrap();
        assert!(matches!(
            Resolver::builder().login(login),
            Err(Error::Invalid(InvalidInput::LoginHeaders))
        ));
    }
    let r = Resolver::builder()
        .environment([("ALL_PROXY", "peer")])
        .login(mask)
        .unwrap()
        .login(Proxy::parse("u:secret@PEER.").unwrap())
        .unwrap()
        .build();
    assert_eq!(r.validate(), [ShadowedLogins(1)]);
    assert!(
        matches!(&r.lookup(&Target::parse("https://example.test").unwrap()).unwrap()[0],straumr_proxy::Route::Proxy(p) if !p.has_credentials())
    );
}

/// It is ignored where nothing would start a helper, and that depends on the build.
#[test]
fn a_helper_environment_matters_only_where_helpers_run() {
    let helpers = cfg!(all(unix, not(target_os = "macos")));
    let builder = || {
        Resolver::builder()
            .environment([] as [(&str, &str); 0])
            .helper_environment([("PATH", "/usr/bin"), ("TOKEN", "secret")])
            .unwrap()
    };
    let ignored = |r: Resolver| {
        assert!(!format!("{r:?}").contains("secret"));
        r.validate()
            .contains(&Ignored(straumr_proxy::ConfigOption::HelperEnvironment))
    };
    assert_eq!(ignored(builder().build()), !helpers);
    let mut search = SystemRules::new(Origin::Application);
    search.discovery = straumr_proxy::Discovery::Search;
    let engine = helpers && cfg!(feature = "pac");
    assert_eq!(ignored(builder().settings(search).build()), !engine);
    let reader = SettingsSource::reader(|_| Ok(None));
    assert_eq!(ignored(builder().settings(reader).build()), !engine);
    let manual = SystemRules::new(Origin::Application);
    assert!(ignored(builder().settings(manual).build()));
    assert!(ignored(
        builder().settings(SettingsSource::Disabled).build()
    ));
    // Elsewhere the variables of a process are taken as they are.
    let without = Resolver::builder().helper_environment([("TOKEN", "secret")]);
    if helpers {
        let Err(Error::Invalid(why)) = without else {
            panic!("no place to look for a program");
        };
        assert_eq!(why, InvalidInput::HelperPath);
    } else {
        assert!(without.is_ok());
    }
}

/// Of use where this crate can come to ask a web server, and nowhere else.
#[cfg(feature = "pac")]
#[test]
fn trust_for_scripts_matters_only_where_they_are_fetched() {
    let native = cfg!(any(windows, target_os = "macos"));
    let given = |change: &dyn Fn(&mut SystemRules)| {
        let mut s = SystemRules::new(Origin::Application);
        change(&mut s);
        let environment = [] as [(&str, &str); 0];
        let builder = Resolver::builder().environment(environment);
        builder.settings(s).build()
    };
    let named = |url: &str| {
        let url = url.to_owned();
        given(&move |s| s.pac = Some(PacSource::url(&url)))
    };
    let reader = SettingsSource::reader(|_| Ok(None));
    let live = Resolver::builder().environment([] as [(&str, &str); 0]);
    for (case, resolver, fetches) in [
        ("https", Resolver::pac_url("HTTPS://w.test/p"), true),
        // It can redirect.
        ("http", Resolver::pac_url("http://w.test/p"), true),
        ("file", Resolver::pac_url("FILE:///w/p"), false),
        (
            "userinfo",
            Resolver::pac_url("https://user:pass@w/p"),
            false,
        ),
        ("text", Resolver::pac_script(""), false),
        ("direct", Resolver::direct(), false),
        ("named", named("https://w.test/p"), true),
        ("named file", named("file:///w/p"), false),
        (
            "search",
            given(&|s| s.discovery = straumr_proxy::Discovery::Search),
            true,
        ),
        ("manual", given(&|_| ()), false),
        ("live", live.settings(reader).build(), true),
    ] {
        let ignored = |r: &Resolver| {
            r.validate()
                .contains(&Ignored(straumr_proxy::ConfigOption::PacTls))
        };
        assert!(!ignored(&resolver), "{case}");
        let resolver = resolver.with_pac_tls(straumr_proxy::TlsPolicy::disabled());
        assert_eq!(ignored(&resolver), native || !fetches, "{case}");
    }
}

/// What a script knows is not lost over a policy that nothing asks.
#[cfg(all(feature = "pac", not(target_os = "macos")))]
#[test]
fn a_script_that_is_not_fetched_goes_on() {
    let text = "var n = 0; function FindProxyForURL() { return 'PROXY p:' + ++n; }";
    let target = Target::parse("http://a.test/").unwrap();
    let port = |r: &Resolver| match &r.lookup(&target).unwrap()[..] {
        [straumr_proxy::Route::Proxy(p)] => p.port(),
        other => panic!("{other:?}"),
    };
    let one = Resolver::pac_script(text);
    assert_eq!(port(&one), 1);
    let other = one.with_pac_tls(straumr_proxy::TlsPolicy::disabled());
    assert_eq!(port(&other), 2);
}

#[cfg(feature = "pac")]
#[test]
fn portable_tuning_depends_on_platform_and_source() {
    let mut tuning = straumr_proxy::PacTuning::default();
    tuning.script.dns_timeout = straumr_base::time::Timeout::After(Duration::ZERO);
    tuning.script_ttl = straumr_base::time::Timeout::After(Duration::ZERO);
    let mut s = SystemRules::new(Origin::Application);
    s.pac = Some(PacSource::inline("secret"));
    let r = Resolver::builder()
        .environment([] as [(&str, &str); 0])
        .settings(s)
        .pac_auto_logon(true)
        .pac_tuning(tuning)
        .lookup_timeout(straumr_base::time::Timeout::After(Duration::ZERO))
        .build();
    let issues = r.validate();
    assert!(issues.contains(&ZeroTimeout(straumr_proxy::ConfigOption::LookupTimeout)));
    assert!(issues.contains(&Ignored(straumr_proxy::ConfigOption::PacAutoLogon)));
    assert_eq!(
        issues.contains(&ZeroTimeout(straumr_proxy::ConfigOption::DnsTimeout)),
        !cfg!(target_os = "macos")
    );
    assert_eq!(
        issues.contains(&Ignored(straumr_proxy::ConfigOption::PacTuning)),
        cfg!(target_os = "macos")
    );
}

#[test]
fn named_scripts_report_discarded_discovery_settings() {
    use straumr_proxy::ConfigOption;
    let builder = || {
        Resolver::builder()
            .environment([("NO_PROXY", "*")])
            .settings(SettingsSource::Disabled)
    };
    for resolver in [builder().pac_script(""), builder().pac_url(" http://w/p ")] {
        let issues = resolver.validate();
        assert!(issues.contains(&Ignored(ConfigOption::Environment)));
        assert!(issues.contains(&Ignored(ConfigOption::Settings)));
    }
    assert!(
        builder()
            .pac_url(" http://w/p ")
            .validate()
            .contains(&InvalidPacLocation)
    );
}
