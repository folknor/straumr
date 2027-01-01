use super::{desktop::KdeEnvironment, *};
use crate::{Bypass, Dialect, Route, RouteSlot, Target};

#[cfg(all(unix, not(target_os = "macos")))]
#[test]
fn desktop_helpers_share_one_cutoff_and_classify_exits_before_decoding() {
    use crate::SettingsHelper::{Gsettings, Nmcli};
    use std::{
        cell::RefCell, os::unix::process::ExitStatusExt, process::ExitStatus, sync::Arc,
        time::Duration,
    };
    let end = straumr_base::time::Cutoff::after(
        Arc::new(straumr_host::SystemClock),
        Duration::from_secs(5),
    );
    let env = DesktopEnvironment::from_vars(vec![("XDG_CURRENT_DESKTOP".into(), "GNOME".into())]);
    let gnome = ["list-recursively", SCHEMA];
    let active = ["-g", "UUID", "connection", "show", "--active"];
    let methods = [
        "-g",
        "proxy.method",
        "connection",
        "show",
        "uuid",
        "a",
        "uuid",
        "b",
    ];
    let profile = [
        "-g",
        "proxy.method,proxy.pac-url,proxy.pac-script",
        "connection",
        "show",
        "uuid",
        "b",
    ];
    let exit = |code: i32, bytes: &[u8]| {
        Some((
            Zeroizing::new(bytes.to_vec()),
            ExitStatus::from_raw(code << 8),
            straumr_host::process::ProcessId(1),
        ))
    };
    type Call<'a> = (
        crate::SettingsHelper,
        &'a [&'a str],
        Option<crate::helpers::process::Ended>,
    );
    let query = |calls: Vec<Call<'_>>| {
        let queue = RefCell::new(calls.into_iter());
        let result = read_with(&end, &env, |query, cutoff| {
            let program = query.program();
            let args = query.args();
            assert!(std::ptr::eq(cutoff, &end));
            let (expected, arguments, output) = queue.borrow_mut().next().unwrap();
            assert_eq!(program, expected);
            assert_eq!(args, arguments);
            crate::helpers::process::classify(
                crate::model::HelperInvocation::new(query.purpose()),
                Ok(output),
            )
        });
        assert_eq!(queue.into_inner().len(), 0);
        result
    };
    let auto = format!("{SCHEMA} mode 'auto'\n{SCHEMA} autoconfig-url 'http://p/x'\n");
    let winner = query(vec![(Gsettings, &gnome, exit(0, auto.as_bytes()))])
        .unwrap()
        .unwrap();
    assert_eq!(winner.origin(), Origin::Gnome);
    let winner = query(vec![
        (Gsettings, &gnome, None),
        (Nmcli, &active, exit(0, b"a\nb\n")),
        (Nmcli, &methods, exit(10, b"auto\n\xff")),
        (Nmcli, &active, exit(0, b"a\nb\n")),
        (Nmcli, &methods, exit(0, b"none\n\nauto\n")),
        (Nmcli, &profile, exit(0, b"auto\nhttp://p/x\n\n")),
    ])
    .unwrap()
    .unwrap();
    assert_eq!(winner.origin(), Origin::NetworkManager);
    assert_eq!(
        winner.rules().unwrap().pac,
        Some(PacSource::Location("http://p/x".into()))
    );
    assert!(
        query(vec![
            (Gsettings, &gnome, exit(1, b"")),
            (Nmcli, &active, exit(8, b""))
        ])
        .unwrap()
        .is_none()
    );
    for failed in [
        vec![(Gsettings, &gnome[..], exit(2, b"partial"))],
        vec![
            (Gsettings, &gnome[..], None),
            (Nmcli, &active[..], exit(2, b"partial")),
        ],
    ] {
        assert!(matches!(
            query(failed),
            Err(crate::LookupError::SettingsProgram {
                cause: crate::SettingsProgramFailure::Exit(Some(2)),
                ..
            })
        ));
    }
    let (result, events) = straumr_test_support::observed(|| {
        query(vec![
            (Gsettings, &gnome, exit(0, b"")),
            (Nmcli, &active, exit(10, b"partial")),
            (Nmcli, &active, exit(10, b"partial")),
        ])
    });
    let Err(crate::LookupError::SettingsProgram {
        cause: crate::SettingsProgramFailure::Vanished { helper, pid, code },
        ..
    }) = result
    else {
        panic!("expected a vanished profile")
    };
    assert_eq!(code, 10);
    assert_eq!(
        events,
        [crate::telemetry::Event::ProxyHelperFailed {
            helper,
            pid,
            code,
            exit: crate::model::ProxyHelperExit::Vanished
        }]
    );
    let signal = Some((
        Zeroizing::new(Vec::new()),
        ExitStatus::from_raw(9),
        straumr_host::process::ProcessId(1),
    ));
    assert!(matches!(
        query(vec![(Gsettings, &gnome, signal)]),
        Err(crate::LookupError::SettingsProgram {
            program: Gsettings,
            cause: crate::SettingsProgramFailure::Exit(None)
        })
    ));
}

#[test]
fn missing_proxy_sections_do_not_shift_later_methods() {
    let ids = ["port", "vpn", "wifi"];
    assert_eq!(with_proxy(&ids, "\nauto\n\nnone\n").unwrap(), ["vpn"]);
    assert_eq!(with_proxy(&ids, "none\n\n\nauto\n").unwrap(), ["wifi"]);
    assert_eq!(with_proxy(&ids, "\n\nauto\n").unwrap(), ["wifi"]);
    assert_eq!(with_proxy(&ids, "\n\nauto\n\nnone\n").unwrap(), ["vpn"]);
}

#[test]
fn active_methods_follow_profile_order() {
    let ids = ["bridge", "vpn", "wifi"];
    assert_eq!(
        with_proxy(&ids, "none\n\nauto\n\nauto\n").unwrap(),
        ["vpn", "wifi"]
    );
    assert!(with_proxy(&ids, "\n\n--\n\nnone\n").unwrap().is_empty());
    assert_eq!(
        with_proxy(&ids[..2], "new\n\nauto\n").unwrap(),
        ["bridge", "vpn"]
    );
    // Two complete methods for three IDs cannot rule out a missing profile.
    assert!(with_proxy(&ids, "new\n\nauto\n").is_none());
    for malformed in [
        "none\nauto\n",
        "auto\n\nnone\nextra\n",
        "auto\n",
        "auto\n\n",
    ] {
        assert!(with_proxy(&ids[..2], malformed).is_none());
    }
}

/// What each start of nmcli prints, and what comes of it. None is an exit that means nothing
/// to read.
#[test]
fn nmcli_is_started_no_more_than_the_profiles_need() {
    let mode = |found: Option<SystemSettings>| {
        found.map(|s| match s.rules() {
            Err(_) => "unreadable".into(),
            Ok(r) => match &r.pac {
                Some(PacSource::Location(url)) => url.to_string(),
                other => format!("{:?} {other:?}", r.auto_detect()),
            },
        })
    };
    let b = Some("http://b/x");
    for (case, outputs, expected) in [
        ("none active", vec![Some("\n")], None),
        ("one without", vec![Some("a\n"), Some("none\n\n\n")], None),
        ("one", vec![Some("b\n"), Some("auto\nhttp://b/x\n\n")], b),
        (
            "no winner",
            vec![Some("a\nlo\n"), Some("none\n\nnone\n")],
            None,
        ),
        (
            "a winner",
            vec![
                Some("b\nlo\n"),
                Some("auto\n\nnone\n"),
                Some("auto\nhttp://b/x\n\n"),
            ],
            b,
        ),
        (
            "missing separator",
            vec![
                Some("a\nb\n"),
                Some("none\nauto\n"),
                Some("none\n"),
                Some("auto\nhttp://b/x\n\n"),
            ],
            b,
        ),
        (
            "one that was changed meanwhile",
            vec![
                Some("a\nb\n"),
                Some("auto\n\nauto\n"),
                Some("none\n\n\n"),
                Some("auto\nhttp://b/x\n\n"),
            ],
            b,
        ),
        (
            "one that cannot be read",
            vec![Some("a\nb\n"), Some("new\n\nauto\n"), Some("new\n\n\n")],
            Some("unreadable"),
        ),
        (
            "NetworkManager is stopped",
            vec![Some("a\nb\n"), Some("auto\n\nauto\n"), None],
            None,
        ),
    ] {
        let mut left = outputs.into_iter();
        let found = active_proxy(|_| {
            let output = left.next().expect(case);
            Ok(output.map(|text| Zeroizing::new(text.to_owned())))
        });
        assert_eq!(mode(found.unwrap()).as_deref(), expected, "{case}");
        assert_eq!(left.len(), 0, "{case}");
    }
}

fn vanished() -> crate::SettingsProgramFailure {
    crate::SettingsProgramFailure::Vanished {
        helper: crate::model::HelperInvocation::new(Query::Active.purpose()),
        pid: straumr_host::process::ProcessId(1),
        code: 10,
    }
}

#[test]
fn vanished_profiles_restart_from_the_active_list_once() {
    for lost in [1, 2] {
        let mut calls = 0;
        let missing = || {
            Err(crate::LookupError::SettingsProgram {
                program: crate::SettingsHelper::Nmcli,
                cause: vanished(),
            })
        };
        let settings = active_proxy(|query| {
            let args = query.args();
            let step = calls;
            calls += 1;
            let output = match step {
                0 => {
                    assert_eq!(args.last(), Some(&"--active"));
                    "old\nvpn"
                }
                1 if lost == 1 => return missing(),
                1 => "auto\n\nnone",
                2 if lost == 2 => return missing(),
                n if n == lost + 1 => {
                    assert_eq!(args.last(), Some(&"--active"));
                    "vpn"
                }
                _ => {
                    assert_eq!(&args[4..], &["uuid", "vpn"]);
                    "auto\n--\n--"
                }
            };
            Ok(Some(Zeroizing::new(output.to_owned())))
        })
        .unwrap()
        .unwrap();
        assert!(settings.rules().unwrap().auto_detect());
        assert_eq!(calls, lost + 3);
    }
}

#[test]
fn missing_profiles_retry_once_and_other_exits_are_final() {
    for code in [1, 10] {
        let mut calls = 0;
        let result = active_proxy(|query| {
            let args = query.args();
            calls += 1;
            if args.last() == Some(&"--active") {
                return Ok(Some(Zeroizing::new("vpn".to_owned())));
            }
            Err(crate::LookupError::SettingsProgram {
                program: crate::SettingsHelper::Nmcli,
                cause: if code == 10 {
                    vanished()
                } else {
                    crate::SettingsProgramFailure::Exit(Some(code))
                },
            })
        });
        if code == 10 {
            assert!(result.is_err());
            assert_eq!(calls, 4);
        } else {
            assert!(result.is_err());
            assert_eq!(calls, 2);
        }
    }
}

fn direct(s: &SystemSettings, url: &str) -> bool {
    s.manual(&Target::parse(url).unwrap()).unwrap() == [Route::Direct]
}
fn gnome(text: &str) -> Option<SystemSettings> {
    gsettings(&parse_gsettings(text))
}
fn merged(files: &[&str], env: &KdeEnvironment) -> Option<SystemSettings> {
    let files = files.iter().map(|text| Ok(Zeroizing::new((*text).into())));
    let values = merge_kde::<std::convert::Infallible>(files).unwrap();
    values.and_then(|values| super::kde(&values, env))
}
fn kde(text: &str) -> Option<SystemSettings> {
    merged(&[text], &KdeEnvironment::new())
}

/// Behind a lock nothing is read, and so nothing can fail.
#[test]
fn a_locked_kde_file_ends_the_reading() {
    let own = |text: &str| {
        let first = Ok(Zeroizing::new(text.to_string()));
        merge_kde([first, Err("the home")]).map(|values| values.is_some())
    };
    assert_eq!(own("[$i]\n[Proxy Settings]\nProxyType=0"), Ok(true));
    assert_eq!(own("[Proxy Settings][$i]\nProxyType=0"), Ok(true));
    assert_eq!(own("[$i]\n[Other]\nProxyType=0"), Ok(false));
    assert_eq!(own("[Proxy Settings]\nProxyType[$i]=0"), Err("the home"));
}

/// Nothing interrupts the opening of a pipe that nobody writes to.
#[cfg(all(unix, not(target_os = "macos")))]
#[test]
fn a_kioslaverc_that_cannot_be_read_in_time_is_left_behind() {
    use crate::{FileFailure as Failure, LookupError as Error, Resolver};
    use std::time::Duration;
    let scratch = straumr_test_support::Scratch::new("kde-pipe");
    let file = scratch.path().join("kioslaverc");
    assert!(
        straumr_test_support::HostTool::Mkfifo
            .command()
            .arg(&file)
            .status()
            .unwrap()
            .success()
    );
    let budget = Duration::from_secs(2);
    let result = straumr_test_support::expire_fifo(&file, budget, |clock| {
        let resolver = Resolver::builder()
            .environment([
                ("XDG_CURRENT_DESKTOP".into(), "KDE".into()),
                ("XDG_CONFIG_DIRS".into(), "relative".into()),
                (
                    "XDG_CONFIG_HOME".into(),
                    scratch.path().as_os_str().to_owned(),
                ),
            ] as [(std::ffi::OsString, std::ffi::OsString); 3])
            .clock(clock.handle())
            .lookup_timeout(straumr_base::time::Timeout::After(budget))
            .build();
        resolver.lookup(&Target::parse("http://a.x/").unwrap())
    });
    let Err(Error::SystemRead(why)) = result else {
        panic!("a pipe without a writer has no settings");
    };
    assert!(
        matches!(
            *why,
            Error::KdeSettings {
                cause: Failure::Deadline,
                ..
            }
        ),
        "{why:?}"
    );
}

#[cfg(all(unix, not(target_os = "macos")))]
#[test]
fn kde_files_share_one_limit() {
    use crate::{FileFailure as Failure, tuning::files};
    let scratch = straumr_test_support::Scratch::new("kde-limit");
    let dirs = ["a", "b", "missing"].map(|dir| scratch.path().join(dir));
    let end = straumr_base::time::Cutoff::after(
        std::sync::Arc::new(straumr_host::SystemClock),
        std::time::Duration::from_secs(10),
    );
    let write = |dir: usize, bytes: &[u8]| {
        std::fs::create_dir_all(&dirs[dir]).unwrap();
        std::fs::write(dirs[dir].join("kioslaverc"), bytes).unwrap();
    };
    let roots =
        std::array::from_fn::<_, 3, _>(|i| (crate::DesktopRoot::Shared(i), dirs[i].clone()));
    let mut half = b"[Proxy Settings]\nProxyType=3\n".to_vec();
    half.resize(files::BYTES / 2, b' ');
    write(0, &half);
    write(1, &half);
    assert!(read_kde(&roots, &end).unwrap().is_some());
    half.push(b' ');
    write(1, &half);
    assert!(matches!(
        read_kde(&roots, &end),
        Err(crate::LookupError::KdeSettings {
            root: Some(crate::DesktopRoot::Shared(1)),
            cause: Failure::TooLong
        })
    ));
    write(1, b"\xff");
    assert!(matches!(
        read_kde(&roots, &end),
        Err(crate::LookupError::KdeSettings {
            root: Some(crate::DesktopRoot::Shared(1)),
            cause: Failure::InvalidUtf8
        })
    ));
    std::fs::remove_file(dirs[1].join("kioslaverc")).unwrap();
    std::fs::create_dir(dirs[1].join("kioslaverc")).unwrap();
    assert!(matches!(
        read_kde(&roots, &end),
        Err(crate::LookupError::KdeSettings {
            root: Some(crate::DesktopRoot::Shared(1)),
            cause: Failure::Read(_)
        })
    ));
}

/// Only a mode that says so means that there is nothing here.
#[test]
fn an_unknown_mode_is_not_an_absent_one() {
    let target = Target::parse("https://a.x/").unwrap();
    for (settings, origin) in [
        (gnome(&format!("{SCHEMA} mode 'other'")), Origin::Gnome),
        (gnome(&format!("{SCHEMA} mode ''")), Origin::Gnome),
        (gnome(&format!("{SCHEMA} mode")), Origin::Gnome),
        (kde("[Proxy Settings]\nhttpProxy=p"), Origin::Kde),
        (kde("[Proxy Settings]\nProxyType=0\nhttpProxy"), Origin::Kde),
        (kde("[Proxy Settings]\nProxyType=5"), Origin::Kde),
        (kde("[Proxy Settings]\nProxyType=manual"), Origin::Kde),
        (network_manager("other\n\n\n"), Origin::NetworkManager),
    ] {
        let settings = settings.unwrap();
        assert!(
            settings.rules().is_err() && settings.covers_more_than_ftp(),
            "{origin:?}"
        );
        assert!(matches!(
            settings.manual(&target),
            Err(crate::LookupError::InvalidSystemSettings(of)) if of.origin == origin
        ));
    }
    for absent in ["", "\n\n", "--\n--\n--\n", "none\n\n\n"] {
        assert!(network_manager(absent).is_none(), "{absent:?}");
    }
}

/// A section can be there for something else than a proxy, or be left over.
#[test]
fn a_kde_section_without_a_mode_or_a_proxy_has_no_settings() {
    for rest in ["", "NoProxyFor=\nReversedException=false", "httpProxy="] {
        let s = kde(&format!("[Proxy Settings]\n{rest}")).unwrap();
        assert!(!s.covers_more_than_ftp(), "{rest}");
        assert!(direct(&s, "https://a.x/"), "{rest}");
    }
    for rest in ["ProxyType=", "Proxy Config Script=http://p/x"] {
        let s = kde(&format!("[Proxy Settings]\n{rest}")).unwrap();
        assert!(s.rules().is_err(), "{rest}");
    }
}

/// A service can have a home that is no directory, such as `/dev/null`.
#[cfg(all(unix, not(target_os = "macos")))]
#[test]
fn a_home_that_is_no_directory_has_no_kioslaverc() {
    let end = straumr_base::time::Cutoff::after(
        std::sync::Arc::new(straumr_host::SystemClock),
        std::time::Duration::from_secs(10),
    );
    let home = (crate::DesktopRoot::Home, "/dev/null/.config".into());
    assert!(read_kde(&[home], &end).unwrap().is_none());
}

#[test]
fn discovery_kde_looks_up_the_merged_names_once() {
    let mut vars = kde_variables(crate::environment::EnvironmentSnapshot::new(
        crate::environment::hold_variables(
            [
                ("REQUEST_METHOD".into(), "".into()),
                ("HTTP_PROXY".into(), "header".into()),
                ("HTTP_SKIP".into(), "*".into()),
                ("EMPTY".into(), "  ".into()),
                ("Office".into(), " https://u:p@p.example ".into()),
                ("ONLY".into(), "inside.example".into()),
            ]
            .into_iter(),
        ),
        false,
    ));
    vars.insert("INVALID".into(), Zeroizing::new(vec![0xff]));
    let admin = "[Proxy Settings]\nProxyType=4\nhttpProxy[$i]=Office\nReversedException=true";
    let settings = |name: &str| {
        let user =
            format!("[Proxy Settings]\nhttpProxy=changed\nhttpsProxy={name}\nNoProxyFor={name}");
        merged(&[admin, &user], &vars).unwrap()
    };
    for name in [
        "office",
        "HTTP_PROXY",
        "HTTP_SKIP",
        "EMPTY",
        "INVALID",
        "proxy:3128",
    ] {
        let s = settings(name);
        let proxy = s.rules().unwrap().proxies.http.expect_proxy();
        assert_eq!(proxy.to_string(), "https://p.example:443");
        assert!(proxy.has_credentials());
        assert!(!direct(&s, "http://outside.example/"));
        assert!(matches!(
            s.rules().unwrap().proxies.https,
            crate::ProxySlot::Invalid(_)
        ));
    }
    // ReversedException is left over from the manual mode, and is not
    // taken for a list of the only hosts that use the proxy.
    assert_eq!(
        settings("INVALID").rules().unwrap().bypass.skipped().len(),
        1
    );
    let s = settings("ONLY");
    assert!(direct(&s, "http://inside.example/"));
    assert!(!direct(&s, "http://outside.example/"));
}

#[cfg(all(unix, not(target_os = "macos")))]
#[test]
fn only_possible_kde_readers_keep_named_variables() {
    for (desktop, kept) in [("GNOME", false), ("", true), ("other:kDe", true)] {
        let env = DesktopEnvironment::from_vars(vec![
            ("XDG_CURRENT_DESKTOP".into(), desktop.into()),
            ("Office".into(), "first".into()),
        ]);
        assert_eq!(env.variables.contains_key("Office"), kept);
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
#[test]
fn the_first_of_two_variables_with_one_name_counts() {
    let env = DesktopEnvironment::from_vars(vec![
        ("Office".into(), "first".into()),
        ("Office".into(), "second".into()),
    ]);
    assert_eq!(env.variables["Office"].as_slice(), b"first");
}

#[test]
fn kde_files_are_merged_and_can_be_locked() {
    let proxy = |files: &[&str]| {
        let s = merged(files, &KdeEnvironment::new()).unwrap();
        match &s.rules().unwrap().proxies.http {
            slot if slot.is_unset() => "Unset".into(),
            slot @ crate::ProxySlot::Set(_) => slot.expect_proxy().to_string(),
            other => format!("{other:?}"),
        }
    };
    const OWN: &str = "[Proxy Settings]\nProxyType=0\nhttpProxy=http://own 1\n";
    let shared = |section: &str, option: &str| {
        format!("{section}\nProxyType{option}=1\nhttpProxy{option}=http://shared 1\n")
    };
    for (section, option, both) in [
        ("[Proxy Settings]", "", "Unset"),
        ("[Proxy Settings]", "[$e]", "Unset"),
        ("[Proxy Settings]", "[$i]", "http://shared:1"),
        ("[Proxy Settings]", "[$ie]", "http://shared:1"),
        ("[Proxy Settings]", "[$e][$i]", "http://shared:1"),
        ("[Proxy Settings][$i]", "", "http://shared:1"),
        ("[$i]\n[Proxy Settings]", "", "http://shared:1"),
    ] {
        let shared = shared(section, option);
        assert_eq!(proxy(&[&shared]), "http://shared:1", "{shared}");
        assert_eq!(proxy(&[&shared, OWN]), both, "{shared}");
    }
    // The user's file wins key by key.
    let shared = shared("[Proxy Settings]", "");
    let host = "[Proxy Settings]\nhttpProxy=http://own 1\n";
    assert_eq!(proxy(&[&shared, host]), "http://own:1");
    assert_eq!(proxy(&[&shared, "[Other]\nhttpProxy=x"]), "http://shared:1");
    assert!(kde("[Proxy Settings][Inner]\nProxyType=1").is_none());
    assert!(merged(&[], &KdeEnvironment::new()).is_none());
}

/// The list means the opposite, so nothing else than a no may be one.
#[test]
fn a_reversed_kde_list_is_known_by_any_yes() {
    for (value, reversed) in [
        ("true", true),
        ("True", true),
        ("1", true),
        ("yes", true),
        ("on", true),
        ("false", false),
        ("No", false),
        ("off", false),
        ("0", false),
        ("", false),
    ] {
        let s = kde(&format!(
            "[Proxy Settings]\nProxyType=1\nhttpProxy=http://p 1\n\
                 NoProxyFor=a.x\nReversedException={value}\n"
        ))
        .unwrap();
        assert_eq!(direct(&s, "http://a.x/"), !reversed, "{value}");
        assert_eq!(direct(&s, "http://b.x/"), reversed, "{value}");
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
#[test]
fn kde_directories_end_with_the_users_own() {
    let dirs = |vars: &[(&str, &str)]| {
        let vars: Vec<(std::ffi::OsString, std::ffi::OsString)> =
            vars.iter().map(|(k, v)| (k.into(), v.into())).collect();
        let env = DesktopEnvironment::from_vars(vars);
        let shown = env.config_dirs.iter().map(|(_, dir)| dir.to_str().unwrap());
        shown.collect::<Vec<_>>().join(" ")
    };
    for (vars, expected) in [
        (&[][..], "/etc/xdg"),
        (&[("HOME", "")], "/etc/xdg"),
        (&[("HOME", "relative")], "/etc/xdg"),
        (
            &[("HOME", "/h"), ("XDG_CONFIG_HOME", "relative")],
            "/etc/xdg /h/.config",
        ),
        (&[("HOME", "/h")], "/etc/xdg /h/.config"),
        (&[("HOME", "/h"), ("XDG_CONFIG_HOME", "/c")], "/etc/xdg /c"),
        (
            &[("HOME", "/h"), ("XDG_CONFIG_DIRS", "/first:relative:/last")],
            "/last /first /h/.config",
        ),
        (&[("XDG_CONFIG_DIRS", "one:two")], ""),
        (&[("XDG_CONFIG_DIRS", "")], "/etc/xdg"),
    ] {
        assert_eq!(dirs(vars), expected);
    }
}

#[test]
fn discovery_gsettings_preserves_escaped_values() {
    let values = strings(r#"['a\tb', 'c\\d', 'x\ny', 'a\u0007b']"#).unwrap();
    let decoded: Vec<_> = values
        .iter()
        .map(|v| v.as_ref().unwrap().as_str())
        .collect();
    assert_eq!(decoded, ["a\tb", "c\\d", "x\ny", "a\u{7}b"]);
}

#[test]
fn discovery_gnome_enabled_slots_and_https_default() {
    let settings = |port, https| {
        gnome(&format!(
            "{SCHEMA} mode 'manual'\n{SCHEMA} use-same-proxy false\n\
                {SCHEMA}.http host 'p'\n{SCHEMA}.http port {port}\n\
                {SCHEMA}.http use-authentication true\n\
                {SCHEMA}.http authentication-user 'alice'\n\
                {SCHEMA}.https host 'q'\n{SCHEMA}.https port {https}"
        ))
        .unwrap()
    };
    let off = settings("0", "0");
    assert!(off.rules().unwrap().proxies.is_empty());
    let inherited = settings("3128", "0");
    assert!(
        inherited
            .rules()
            .unwrap()
            .proxies
            .http
            .expect_proxy()
            .has_credentials()
    );
    assert_eq!(
        inherited.rules().unwrap().proxies.https,
        inherited.rules().unwrap().proxies.http
    );
    assert!(matches!(
        settings("bad", "0").rules().unwrap().proxies.https,
        crate::ProxySlot::Invalid(_)
    ));
    let own = settings("3128", "3129");
    assert!(
        !own.rules()
            .unwrap()
            .proxies
            .https
            .expect_proxy()
            .has_credentials()
    );
    assert_eq!(
        own.rules().unwrap().proxies.https.expect_proxy().host(),
        "q"
    );
    for s in [off, inherited, own, settings("bad", "0")] {
        assert!(s.rules().unwrap().proxies.fallback.is_unset());
    }
}

#[test]
fn a_gnome_http_proxy_is_used_for_all_protocols() {
    const HTTP: &str = "http host 'p'|http port 1|http use-authentication true|\
                            http authentication-user 'u'";
    let read = |same: &str, slots: &str| {
        let mut text = format!("{SCHEMA} mode 'manual'\n{SCHEMA} ignore-hosts ['near.x']\n");
        if !same.is_empty() {
            text += &format!("{SCHEMA} use-same-proxy {same}\n");
        }
        for line in slots.split('|') {
            text += &format!("{SCHEMA}.{line}\n");
        }
        gnome(&text).unwrap()
    };
    for (same, slots, imap, ftp) in [
        ("true", HTTP, "http://p:1", "http://p:1"),
        ("", HTTP, "http://p:1", "http://p:1"),
        ("false", HTTP, "direct", "direct"),
        // Off, or not there.
        ("true", "http host 'p'|http port 0", "direct", "direct"),
        ("true", "https host 'p'|https port 1", "direct", "direct"),
        // What cannot be read is not taken for unset, in either slot.
        ("true", "http host 'p'|http port bad", "refused", "refused"),
        ("false", "http host 'p'|http port bad", "direct", "direct"),
        (
            "true",
            "http host 'p'|http port 1|socks host 's'|socks port bad",
            "refused",
            "refused",
        ),
        (
            "true",
            "http host 'p'|http port 1|socks host 's'|socks port 2",
            "socks5h://s:2",
            "socks5h://s:2",
        ),
        (
            "true",
            "http host 'p'|http port 1|socks host 's'|socks port 0",
            "http://p:1",
            "http://p:1",
        ),
        (
            "true",
            "http host 'p'|http port 1|ftp host 'f'|ftp port 2",
            "http://p:1",
            "http://f:2",
        ),
    ] {
        let s = read(same, slots);
        let found = [via(&s, "imap://mail.x:143"), via(&s, "ftp://a.x/")];
        assert_eq!(found, [imap, ftp], "{same:?} {slots}");
        assert_eq!(via(&s, "imap://near.x:143"), "direct");
    }
    let s = read("true", HTTP);
    assert!(
        s.rules()
            .unwrap()
            .proxies
            .fallback
            .expect_proxy()
            .has_credentials()
    );
}

#[test]
fn gnome_settings() {
    let s = gnome(
            "org.gnome.system.proxy mode 'manual'
org.gnome.system.proxy ignore-hosts ['localhost', 'pc?.office', 'blå.office', '*.internal', '10.0.0.0/8', '::1']
org.gnome.system.proxy autoconfig-url 'http://stale/p.pac'
org.gnome.system.proxy use-same-proxy true
org.gnome.system.proxy.http host 'proxy.corp'
org.gnome.system.proxy.http port 3128
org.gnome.system.proxy.http use-authentication true
org.gnome.system.proxy.http authentication-user 'al\\'ice'
org.gnome.system.proxy.http authentication-password 'sø?ret'
org.gnome.system.proxy.https host 'proxy.corp'
org.gnome.system.proxy.https port 3129
org.gnome.system.proxy.socks host ''
org.gnome.system.proxy.socks port 0
",
        )
        .unwrap();
    assert!(!s.rules().unwrap().uses_pac());
    let http = s.rules().unwrap().proxies.http.expect_proxy().clone();
    assert_eq!(http.to_string(), "http://proxy.corp:3128");
    assert_eq!(
        http.http_password().cloned(),
        Some(crate::Credentials::new("al'ice", "sø?ret"))
    );
    assert!(!format!("{s:?}").contains("sø?ret"));
    assert_eq!(s.rules().unwrap().proxies.https.expect_proxy().port(), 3129);
    assert_eq!(
        s.rules().unwrap().proxies.fallback,
        s.rules().unwrap().proxies.http
    );
    assert!(direct(&s, "http://a.internal/") && direct(&s, "http://10.9.9.9/"));
    assert!(direct(&s, "http://blå.office/"));
    // GLib has no such wildcard, so this entry is skipped, and only this one.
    assert!(!direct(&s, "http://pc1.office/"));
    assert_eq!(s.rules().unwrap().bypass.skipped()[0].text(), "pc?.office");
    assert_eq!(s.rules().unwrap().bypass.skipped().len(), 1);
    assert!(!direct(&s, "http://a.x/"));

    // A password the endpoint cannot carry is not dropped: the entry
    // is unusable, and an HTTP target is refused rather than sent direct.
    let s = gnome(
        "org.gnome.system.proxy mode 'manual'
org.gnome.system.proxy.http host 'socks4://proxy.corp'
org.gnome.system.proxy.http port 1080
org.gnome.system.proxy.http use-authentication true
org.gnome.system.proxy.http authentication-user 'alice'
org.gnome.system.proxy.http authentication-password 's3cret'
",
    )
    .unwrap();
    assert!(matches!(
        s.rules().unwrap().proxies.http,
        crate::ProxySlot::Invalid(_)
    ));
    assert!(s.manual(&Target::parse("http://a.x/").unwrap()).is_err());

    let s = gnome("org.gnome.system.proxy mode 'auto'").unwrap();
    assert!(s.rules().unwrap().auto_detect());
    let s = gnome(
        "org.gnome.system.proxy mode 'auto'\norg.gnome.system.proxy autoconfig-url 'http://p/x'",
    )
    .unwrap();
    assert!(!s.rules().unwrap().auto_detect());
    assert_eq!(
        s.rules().unwrap().pac,
        Some(PacSource::Location("http://p/x".into()))
    );
    let s = gnome("org.gnome.system.proxy mode 'none'").unwrap();
    assert!(!s.rules().unwrap().covers_more_than_ftp() && s.rules().unwrap().proxies.is_empty());
    assert!(gnome("").is_none());
    assert!(strings("@as []").unwrap().is_empty());
}
#[test]
fn kde_settings() {
    let text = "[General]\nProxyType=3\n[Proxy Settings]\nProxyType[$e]=1\n\
            httpProxy=http://proxy.corp 3128\nsocksProxy=socks://s.corp 1081\n\
            NoProxyFor=corp.example,10.0.0.0/8\nReversedException=false\n";
    let s = kde(text).unwrap();
    assert_eq!(
        s.rules().unwrap().proxies.http.expect_proxy().to_string(),
        "http://proxy.corp:3128"
    );
    assert_eq!(
        s.rules()
            .unwrap()
            .proxies
            .fallback
            .expect_proxy()
            .to_string(),
        "socks5h://s.corp:1081"
    );
    assert!(direct(&s, "http://a.corp.example/") && !direct(&s, "https://a.x/"));
    let s = kde(&text.replace("=false", "=true")).unwrap();
    assert!(!direct(&s, "http://a.corp.example/") && direct(&s, "http://a.x/"));
    let mode = |body: &str| kde(&format!("[Proxy Settings]\n{body}"));
    assert!(mode("ProxyType=4").is_none());
    assert!(mode("ProxyType=3").unwrap().rules().unwrap().auto_detect());
    assert!(
        !mode("ProxyType=0")
            .unwrap()
            .rules()
            .unwrap()
            .covers_more_than_ftp()
    );
    let pac = mode("ProxyType=2\nProxy Config Script=http://p/x.pac").unwrap();
    assert_eq!(
        pac.rules().unwrap().pac,
        Some(PacSource::Location("http://p/x.pac".into()))
    );
    assert_eq!(
        mode("ProxyType=2").unwrap().rules().unwrap().pac,
        Some(PacSource::Unreadable)
    );
    assert!(kde("[Other]\nProxyType=1").is_none());
    for host in ["::1", "http://::1", "http://[::1]"] {
        let ipv6 = mode(&format!("ProxyType=1\nhttpProxy={host} 3128")).unwrap();
        assert_eq!(
            ipv6.rules()
                .unwrap()
                .proxies
                .http
                .expect_proxy()
                .to_string(),
            "http://[::1]:3128"
        );
    }
    let logged_in = mode("ProxyType=1\nhttpProxy=http://u:p@::1 3128").unwrap();
    assert_eq!(
        logged_in
            .rules()
            .unwrap()
            .proxies
            .http
            .expect_proxy()
            .to_string(),
        "http://[::1]:3128"
    );
    let extra = mode("ProxyType=1\nhttpProxy=http://p 3128 extra").unwrap();
    assert!(matches!(
        extra.rules().unwrap().proxies.http,
        crate::ProxySlot::Invalid(_)
    ));
    let broken = mode("ProxyType=1\nhttpsProxy=http://p notaport").unwrap();
    let target = Target::parse("https://a.x/").unwrap();
    assert!(broken.manual(&target).is_err());
}

fn via(s: &SystemSettings, url: &str) -> String {
    match s.manual(&Target::parse(url).unwrap()).as_deref() {
        Ok([Route::Direct]) => "direct".into(),
        Ok([Route::Proxy(proxy)]) => proxy.to_string(),
        Err(crate::LookupError::InvalidSystemSettings(_)) => "refused".into(),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_gnome_proxy_for_ftp() {
    let read = |host: &str, port: &str, rest: &str| {
        gnome(&format!(
            "{SCHEMA} mode 'manual'\n{SCHEMA}.ftp host '{host}'\n{SCHEMA}.ftp port {port}\n{rest}"
        ))
        .unwrap()
    };
    let gnome = |host: &str, port: &str, rest: &str| {
        let s = read(host, port, rest);
        [via(&s, "ftp://a.x/"), via(&s, "https://a.x/")]
    };
    assert_eq!(gnome("p", "3128", ""), ["http://p:3128", "direct"]);
    assert_eq!(gnome("ftp://p", "21", ""), ["refused", "direct"]);
    // HTTPS always inherits the HTTP proxy, and FTP only as one of all the
    // protocols. A proxy of its own does not borrow the login.
    let http = format!(
        "{SCHEMA} use-same-proxy false\n{SCHEMA}.http host 'q'\n{SCHEMA}.http port 1\n\
             {SCHEMA}.http use-authentication true\n{SCHEMA}.http authentication-user 'u'\n"
    );
    assert_eq!(gnome("p", "0", &http), ["direct", "http://q:1"]);
    let s = read("p", "2", &http);
    assert!(
        s.rules()
            .unwrap()
            .proxies
            .http
            .expect_proxy()
            .has_credentials()
    );
    assert!(
        !s.rules()
            .unwrap()
            .proxies
            .ftp
            .expect_proxy()
            .has_credentials()
    );
    let socks = format!("{SCHEMA}.socks host 's'\n{SCHEMA}.socks port 3\n");
    assert_eq!(gnome("p", "0", &socks), ["socks5h://s:3", "socks5h://s:3"]);
}

#[test]
fn a_kde_proxy_for_ftp() {
    let manual = |value: &str| {
        let s = kde(&format!(
            "[Proxy Settings]\nProxyType=1\nftpProxy={value}\nsocksProxy=socks://s 3\n\
                 NoProxyFor=near.x"
        ))
        .unwrap();
        assert_eq!(via(&s, "https://a.x/"), "socks5h://s:3");
        assert_eq!(via(&s, "ftp://near.x/"), "direct");
        via(&s, "ftp://a.x/")
    };
    assert_eq!(manual("p 3128"), "http://p:3128");
    assert_eq!(manual("http://p 3128"), "http://p:3128");
    assert_eq!(manual("socks://p 3128"), "socks5h://p:3128");
    assert_eq!(manual("ftp://p 3128"), "refused");
    assert_eq!(manual(""), "socks5h://s:3");

    // The usual name of the variable, which is not read by itself.
    let vars =
        |value: &str| KdeEnvironment::from([("FTP_PROXY".into(), Zeroizing::new(value.into()))]);
    let named = |value: &str| {
        let text = "[Proxy Settings]\nProxyType=4\nftpProxy=FTP_PROXY";
        let s = merged(&[text], &vars(value)).expect("a proxy is named");
        assert_eq!(via(&s, "https://a.x/"), "direct");
        via(&s, "ftp://a.x/")
    };
    assert_eq!(named("p:3128"), "http://p:3128");
    assert_eq!(named("ftp://p:21"), "refused");
    assert_eq!(named(""), "refused");
}

#[test]
fn manual_endpoint_validation_agrees_across_readers() {
    let target = Target::parse("http://website.example/").unwrap();
    for (host, port, invalid) in [
        ("proxy.example", "80", false),
        ("proxy.example", "99999", true),
        ("/", "80", true),
    ] {
        let linux = gnome(&format!(
            "{SCHEMA} mode 'manual'\n{SCHEMA}.http host '{host}'\n{SCHEMA}.http port {port}"
        ));
        let kde = kde(&format!(
            "[Proxy Settings]\nProxyType=1\nhttpProxy={host} {port}"
        ));
        let mac = {
            use super::super::macos::{Value, settings, tests as macos};
            settings(&macos::of([
                ("HTTPEnable", Value::Number(1)),
                ("HTTPProxy", macos::text(host)),
                ("HTTPPort", Value::Number(port.parse().unwrap())),
            ]))
        };
        for settings in [linux, kde, mac] {
            assert_eq!(settings.unwrap().manual(&target).is_err(), invalid);
        }
    }
}

#[test]
fn discovery_configured_script_is_never_replaced_by_wpad() {
    let s = network_manager("auto\n\nthrow 1;\n").unwrap();
    assert_eq!(
        s.rules().unwrap().pac,
        Some(PacSource::Text("throw 1;".into()))
    );
    assert!(!s.rules().unwrap().auto_detect());
    let s = network_manager("auto\n  http\\://p/x  \n\n").unwrap();
    assert_eq!(s.rules().unwrap().pac, Some(PacSource::InvalidLocation));
    assert!(!s.rules().unwrap().auto_detect());
    let s = network_manager("auto\n").unwrap();
    assert_eq!(s.rules().unwrap().pac, Some(PacSource::Unreadable));
    assert!(!s.rules().unwrap().auto_detect());
}

#[test]
fn discovery_separate_port_must_be_a_port() {
    for (host, port) in [
        ("proxy.example", "80/extra"),
        ("proxy.example", "80@other.example"),
        ("proxy.example/path", "bad"),
        ("proxy.example?query", "3128"),
        ("proxy.example:81", "3128"),
    ] {
        let mut s = crate::SystemRules::new(Origin::Gnome);
        s.set_at(RouteSlot::Http, Some((host, port)));
        assert!(
            matches!(s.proxies.http, crate::ProxySlot::Invalid(_)),
            "{host} {port}"
        );
    }
}

#[test]
fn network_manager_settings() {
    assert!(network_manager("none\n\n\n").is_none());
    assert!(
        network_manager("auto\n\n\n")
            .unwrap()
            .rules()
            .unwrap()
            .auto_detect()
    );
    let s = network_manager("auto\nhttp\\://p/x.pac\n\n").unwrap();
    assert_eq!(
        s.rules().unwrap().pac,
        Some(PacSource::Location("http://p/x.pac".into()))
    );
    let s = network_manager("auto\n\nfunction FindProxyForURL(u, h) {}\n").unwrap();
    assert!(
        matches!(s.rules().unwrap().pac, Some(PacSource::Text(_)))
            && !s.rules().unwrap().auto_detect()
    );
    let both =
        network_manager("auto\nhttp\\://p/x.pac\nfunction FindProxyForURL(u, h) {}\n").unwrap();
    assert_eq!(
        both.rules().unwrap().pac,
        Some(PacSource::Location("http://p/x.pac".into()))
    );
}
#[test]
fn the_running_desktop_decides() {
    let of = |origin, on| {
        move || {
            let mut s = crate::SystemRules::new(origin);
            if on {
                s.discovery = crate::Discovery::Search;
            }
            Ok(Some(s.into()))
        }
    };
    let pick = |desktop: &str, gnome_on, kde_on, net: bool| {
        choose(
            desktop.into(),
            &of(Origin::Gnome, gnome_on),
            &of(Origin::Kde, kde_on),
            &|| match net {
                true => of(Origin::NetworkManager, true)(),
                false => Ok(None),
            },
        )
        .unwrap()
        .unwrap()
        .origin()
    };
    assert_eq!(pick("KDE", true, false, false), Origin::Kde);
    assert_eq!(pick("ubuntu:GNOME", false, true, false), Origin::Gnome);
    assert_eq!(pick("", false, true, false), Origin::Kde);
    assert_eq!(pick("KDE", false, false, true), Origin::NetworkManager);
    assert_eq!(pick("GNOME:KDE", true, false, true), Origin::NetworkManager);
    // MATE and the others keep theirs in GNOME's schema.
    let network = of(Origin::NetworkManager, true);
    for desktop in ["MATE", "vendor:MaTe", "X-Cinnamon"] {
        assert_eq!(pick(desktop, true, true, true), Origin::Gnome);
        assert_eq!(pick(desktop, false, true, true), Origin::NetworkManager);
        // Without the schema.
        let found = choose(
            desktop.into(),
            &|| Ok(None),
            &of(Origin::Kde, true),
            &network,
        );
        assert_eq!(found.unwrap().unwrap().origin(), Origin::NetworkManager);
    }
}

/// It takes no other target from the sources after it, and is not lost
/// where these have nothing.
#[test]
fn a_proxy_for_ftp_alone_waits_for_the_other_sources() {
    let empty = |origin| move || Ok(Some(crate::SystemRules::new(origin).into()));
    let ftp = |origin, slot: crate::ProxySlot| {
        move || {
            let mut s = crate::SystemRules::new(origin);
            s.proxies.ftp = slot.clone();
            Ok(Some(s.into()))
        }
    };
    let script = || {
        let mut s = crate::SystemRules::new(Origin::NetworkManager);
        s.discovery = crate::Discovery::Search;
        Ok(Some(s.into()))
    };
    let none = || Ok(None);
    let fails = || Err(crate::LookupError::MissingEngine);
    let gnome = empty(Origin::Gnome);
    let usable = crate::ProxySlot::from(crate::Proxy::parse("p").unwrap());
    for slot in [
        usable,
        crate::ProxySlot::Invalid(crate::SlotFailure::Malformed),
    ] {
        let of = |found: Result<Option<SystemSettings>>| found.unwrap().unwrap().origin();
        let kde = ftp(Origin::Kde, slot.clone());
        for desktop in ["", "KDE"] {
            let pick = |network: Reader<'_>| choose(desktop.into(), &gnome, &kde, network);
            assert_eq!(of(pick(&none)), Origin::Kde);
            assert_eq!(of(pick(&script)), Origin::NetworkManager);
            // What cannot be read may cover the other targets.
            assert!(pick(&fails).is_err());
        }
        // The first of two.
        let gnome = ftp(Origin::Gnome, slot);
        assert_eq!(
            of(choose(Desktop::Unnamed, &gnome, &kde, &none)),
            Origin::Gnome
        );
    }
}

#[test]
fn damaged_strings_never_enable_discovery_or_disable_a_proxy() {
    for bad in ["", "raw", "'open", "'\\uZZZZ'", "'x' 'y'", "['x']"] {
        let auto = gnome(&format!(
            "{SCHEMA} mode 'auto'\n{SCHEMA} autoconfig-url {bad}"
        ))
        .unwrap();
        assert!(!auto.rules().unwrap().auto_detect());
        assert_eq!(auto.rules().unwrap().pac, Some(PacSource::Unreadable));
        let manual = gnome(&format!("{SCHEMA} mode 'manual'\n{SCHEMA}.http host {bad}")).unwrap();
        assert!(matches!(
            manual.rules().unwrap().proxies.http,
            crate::ProxySlot::Invalid(_)
        ));
    }
    assert!(
        gnome(&format!("{SCHEMA} mode 'auto'\n{SCHEMA} autoconfig-url ''"))
            .unwrap()
            .rules()
            .unwrap()
            .auto_detect()
    );
}

#[cfg(all(unix, not(target_os = "macos")))]
#[test]
fn ignored_desktop_inputs_keep_only_kind_and_ordinal() {
    use crate::{DesktopIssue as Issue, DesktopRoot as Root};
    use std::os::unix::ffi::OsStringExt;
    let plan = DesktopEnvironment::from_vars([
        (
            "XDG_CURRENT_DESKTOP".into(),
            std::ffi::OsString::from_vec(vec![255]),
        ),
        ("XDG_CONFIG_DIRS".into(), "a:/b:c".into()),
    ]);
    assert_eq!(
        plan.issues,
        [
            Issue::InvalidDesktopEncoding,
            Issue::Relative(Root::Shared(0)),
            Issue::Relative(Root::Shared(2)),
            Issue::MissingUserRoot
        ]
    );
    assert_eq!(plan.config_dirs[0].0, Root::Shared(1));
    let plan = DesktopEnvironment::from_vars([("XDG_CURRENT_DESKTOP".into(), "unknown".into())]);
    assert!(plan.issues.is_empty());
    assert_eq!(plan.desktop, Desktop::GSettings);
}

#[test]
fn nmcli_preserves_priority_across_batches() {
    let mut next = 0;
    let found = active_proxy(|query| {
        let args = query.args();
        let output = match args[1] {
            "UUID" => (0..130).map(|i| format!("{i}\n")).collect(),
            "proxy.method" => {
                assert!(args.len() <= 4 + 128);
                let mut methods = Vec::new();
                let (pairs, rest) = args[4..].as_chunks::<2>();
                assert!(rest.is_empty());
                for pair in pairs {
                    assert_eq!(pair[1], next.to_string());
                    methods.push(if next >= 65 { "auto" } else { "none" });
                    next += 1;
                }
                methods.join("\n\n")
            }
            _ => {
                assert_eq!(args.last(), Some(&"65"));
                "auto\n\n\n".to_owned()
            }
        };
        Ok(Some(Zeroizing::new(output)))
    })
    .unwrap()
    .unwrap();
    assert!(found.rules().unwrap().auto_detect());
    assert_eq!(next, 128);
}

#[test]
fn bypass_damage_stays_with_the_entry_when_framing_survives() {
    let damaged = b"one.test,*\xff,two.test";
    let mut vars = KdeEnvironment::new();
    vars.insert("skip".into(), Zeroizing::new(damaged.to_vec()));
    vars.insert("proxy".into(), Zeroizing::new(b"p".to_vec()));
    let kde = merged(
        &["[Proxy Settings]\nProxyType=4\nhttpProxy=proxy\nNoProxyFor=skip"],
        &vars,
    )
    .unwrap();
    let gnome = gnome(&format!(
        "{SCHEMA} mode 'manual'\n{SCHEMA} ignore-hosts ['one.test', '*\\uZZZZ', 'two.test']"
    ))
    .unwrap();
    for list in [
        &Bypass::bytes(damaged, Dialect::NoProxy),
        &kde.rules().unwrap().bypass,
        &gnome.rules().unwrap().bypass,
    ] {
        for (name, bypassed) in [
            ("one.test", true),
            ("two.test", true),
            ("other.test", false),
        ] {
            assert_eq!(
                list.matches(&crate::Target::new("http", name, 80).unwrap()),
                bypassed
            );
        }
        assert_eq!(list.skipped().len(), 1);
        assert_eq!(list.skipped()[0].index.get(), 1);
        assert_eq!(list.skipped()[0].reason, crate::BypassProblem::Unreadable);
    }
}

/// GLib applies the list in `auto` too, before the script. The script here cannot be read, so
/// whoever asks it is refused.
#[test]
fn gnome_exceptions_hold_in_the_mode_auto() {
    let read = |mode: &str| {
        gnome(&format!(
            "{SCHEMA} mode '{mode}'\n{SCHEMA} autoconfig-url broken\n\
             {SCHEMA} ignore-hosts ['near.x', 'pc?.x', '10.0.0.0/8']"
        ))
        .unwrap()
    };
    let s = read("auto");
    assert!(s.rules().unwrap().uses_pac());
    let resolver = crate::Resolver::builder()
        .environment([("", ""); 0])
        .settings(s)
        .build();
    for (url, direct) in [
        ("http://a.near.x/", true),
        ("https://10.1.1.1/", true),
        ("http://pc1.x/", false),
        ("http://far.x/", false),
    ] {
        let routes = resolver.lookup(&Target::parse(url).unwrap());
        assert_eq!(routes.is_ok(), direct, "{url}");
        assert!(
            routes.is_err() || routes.unwrap() == [Route::Direct],
            "{url}"
        );
    }
    let skipped = crate::ConfigIssue::SkippedSystemBypass {
        origin: Origin::Gnome,
        count: 1,
    };
    assert!(resolver.validate().contains(&skipped));
    assert!(format!("{resolver:?}").contains("system_bypass: Bypass { rules: 2,"));
    // Without a proxy the list means nothing, and nothing is told of it.
    let none = read("none");
    assert!(none.rules().unwrap().bypass.skipped().is_empty());
}

#[test]
fn recovered_exceptions_do_not_override_a_refusal() {
    let gnome=gnome(&format!("{SCHEMA} mode 'manual'\n{SCHEMA}.http host broken\n{SCHEMA} ignore-hosts ['one.test', '*\\uZZZZ']")).unwrap();
    assert!(
        gnome
            .manual(&Target::parse("http://one.test").unwrap())
            .is_err()
    );
    let bypass = Bypass::bytes(b"\xff\xe2\x80\x83<-loopback>", Dialect::NoProxy);
    assert!(!bypass.matches(&Target::parse("http://localhost").unwrap()));
}
