use super::*;

#[test]
fn empty_search_entries_follow_the_platform() {
    let path = std::env::join_paths(["a", "", "b", ""]).unwrap();
    let dirs: Vec<_> = search_dirs(&path).collect();
    if cfg!(windows) {
        assert_eq!(dirs, ["a", "b"].map(PathBuf::from));
    } else {
        assert_eq!(dirs, ["a", "", "b", ""].map(PathBuf::from));
    }
}

#[test]
fn empty_path_uses_the_preparation_directory_only_on_unix() {
    let exe = std::env::current_exe().unwrap();
    let mut paths = Paths::new(None, exe.parent()).unwrap();
    let name = Path::new(exe.file_name().unwrap());
    assert!(paths.resolve_program(Some(name), None).is_err());
    let found = paths.resolve_program(Some(name), Some(OsStr::new("")));
    if cfg!(windows) {
        assert!(found.is_err());
    } else {
        assert_eq!(found.unwrap().0.as_ref(), exe);
    }
}

#[test]
fn hosts_cannot_carry_options_users_or_urls() {
    for host in ["example.com", "a_b", "10.0.0.1", "::1", "fe80::1%eth0"] {
        assert!(check_host(host).is_ok(), "{host}");
    }
    for host in [
        "",
        "-oProxyCommand=x",
        "a b",
        "u@h",
        "ssh://h",
        "h/x",
        "h\n",
        "h\0",
        "$(x)",
        "[::1]",
        "a:22",
        "::1%",
        "::1%-x;y",
        "..",
        "a..b",
    ] {
        assert!(check_host(host).is_err(), "{host:?}");
    }
}

#[test]
fn the_host_in_the_question_for_a_password_is_that_of_ssh() {
    let asked = |host: &str, options: &[(&str, &str)]| {
        let options: Vec<_> = options
            .iter()
            .map(|&(name, value)| (OptionName(name.to_owned()), value.to_owned()))
            .collect();
        asked_host(&check_host(host).unwrap(), Options(&options))
    };
    for (host, name) in [
        ("Example.COM", "example.com"),
        ("example.com.", "example.com."),
        ("storage.42", "storage.42"),
        ("1.2.3.4.5", "1.2.3.4.5"),
        ("0xg", "0xg"),
        ("0X", "0x"),
        ("10.0.0.1", "10.0.0.1"),
        ("0:0:0:0:0:0:0:1", "::1"),
        ("FE80::0:1%Eth0", "fe80::1%eth0"),
        ("::ffff:1.2.3.4", "::ffff:1.2.3.4"),
    ] {
        assert_eq!(asked(host, &[]).unwrap(), name);
        let replaced = asked("h", &[("HOSTNAME", host)]);
        assert_eq!(replaced.is_ok(), !host.contains('%'), "{host}");
    }
    for host in [
        "127.1",
        "1",
        "0X7f.1",
        "010.0.0.1",
        "::1.2.3.4",
        "fe80::1%2",
    ] {
        let open = RequiredBy::UnforeseenPrompt(Setting::Host);
        assert_eq!(asked(host, &[]).unwrap_err(), open, "{host}");
    }
    assert!(asked("::1", &[("AddressFamily", "inet")]).is_err());
    assert!(
        asked(
            "::1",
            &[("AddressFamily", "inet6"), ("AddressFamily", "inet")]
        )
        .is_ok()
    );
    // The first counts, and an alias before all others.
    for (options, name) in [
        (
            [("hostkeyalias", "[H]:2222"), ("HostKeyAlias", "x")],
            "[h]:2222",
        ),
        (
            [("HostName", "a b"), ("HostKeyAlias", "[fe80::1%Eth0]:1")],
            "[fe80::1%eth0]:1",
        ),
        ([("HostName", "Real"), ("HostName", "x")], "real"),
        ([("CanonicalizeHostname", "No"), ("Port", "1")], "h"),
    ] {
        assert_eq!(asked("H", &options).unwrap(), name);
    }
    for (name, value) in [
        ("HostKeyAlias", "a=b"),
        ("HostKeyAlias", "\"a\""),
        ("HostKeyAlias", ""),
        ("HostName", "%h.example"),
        ("HostName", "a:b"),
        ("CanonicalizeHostname", "always"),
    ] {
        let open =
            RequiredBy::UnforeseenPrompt(Setting::OptionValue(crate::model::OptionIndex::new(1)));
        let options = [("Port", "1"), (name, value)];
        assert_eq!(asked("h", &options).unwrap_err(), open, "{name}={value}");

        // It is no matter where nobody has to foresee the question.
        let own = std::env::current_exe().unwrap();
        let config = SshConfig::new("h")
            .unwrap()
            .program(&own)
            .user("u")
            .unwrap()
            .option(name, value)
            .unwrap();
        let password = config.clone().auth(Auth::Password(
            User::new("u").unwrap(),
            AnswerSource::Helper(own.clone()),
        ));
        password.validate().unwrap();
        let key = Auth::Key {
            path: own,
            passphrase: cfg!(unix).then(|| Secret::passphrase("x").unwrap().into()),
        };
        config.auth(key).validate().unwrap();
    }
}

#[test]
fn users_cannot_carry_options_or_shell_syntax() {
    for user in ["alice", "svc@corp.example", "DOMAIN\\alice", "a-b", "a b"] {
        assert!(check_user(user).is_ok(), "{user}");
    }
    for user in [
        "a*",
        "a?",
        "[a",
        "a]",
        "a -b",
        "",
        "-oProxyCommand=x",
        "a;b",
        "$(x)",
        "a`b`",
        "a\nb",
        "a\\",
    ] {
        assert!(check_user(user).is_err(), "{user:?}");
    }
}

#[test]
fn preparation_uses_only_the_supplied_environment() {
    let exe = std::env::current_exe().unwrap();
    let parent = exe.parent().unwrap();
    let name = exe.file_name().unwrap();
    let timeout = SessionTimeout::new(Duration::from_secs(1)).unwrap();
    let config = SshConfig::new("h")
        .unwrap()
        .program(name)
        .environment([
            ("PATH", OsString::new()),
            (
                if cfg!(windows) { "Path" } else { "PATH" },
                parent.as_os_str().to_owned(),
            ),
            ("SSH_AUTH_SOCK", "agent".into()),
            ("SSH_ASKPASS_REQUIRE", "never".into()),
            ("EXTRA", "zero".into()),
            ("EXTRA", "one".into()),
            ("some.name", "hidden".into()),
        ])
        .unwrap()
        .inherit_env("EXTRA")
        .unwrap();
    for (auth, agent) in [
        (Auth::Default, true),
        (
            Auth::Key {
                path: exe.clone(),
                passphrase: None,
            },
            false,
        ),
        (
            Auth::Password(
                User::new("alice").unwrap(),
                AnswerSource::Helper(exe.clone()),
            ),
            false,
        ),
    ] {
        let config = config.clone().user("alice").unwrap().auth(auth);
        for prepared in [
            config.command(timeout).unwrap(),
            config.validate().unwrap().command(timeout),
        ] {
            let command = prepared.into_command();
            assert_eq!(Path::new(command.get_program()), exe);
            let has = |key: &str, value: &str| {
                command
                    .get_envs()
                    .any(|(k, v)| k == key && v == Some(value.as_ref()))
            };
            assert_eq!(has("SSH_AUTH_SOCK", "agent"), agent);
            assert!(has("EXTRA", "one"));
            assert!(!has("some.name", "hidden"));
            assert!(has("SSH_ASKPASS_REQUIRE", "force"));
            assert!(!command.get_envs().any(|(k, _)| k == "HOME"));
        }
    }
    let user = config
        .config_file(SshConfigFile::User)
        .command(timeout)
        .unwrap()
        .into_command();
    assert_eq!(
        user.get_envs()
            .filter(|(k, _)| *k == "EXTRA")
            .map(|(_, v)| v)
            .collect::<Vec<_>>(),
        [Some(OsStr::new("one"))]
    );
    assert!(
        user.get_envs()
            .any(|(k, v)| k == "SSH_ASKPASS_REQUIRE" && v == Some(OsStr::new("force")))
    );
    assert!(user.get_envs().any(|(k, _)| k == "some.name"));
    assert!(!user.get_envs().any(|(k, _)| k == "HOME"));
    let explicit = SshConfig::new("h")
        .unwrap()
        .base_directory(parent)
        .program(Path::new(".").join(name))
        .environment([("OTHER", "value")])
        .unwrap();
    assert_eq!(
        Path::new(
            explicit
                .command(timeout)
                .unwrap()
                .into_command()
                .get_program()
        ),
        exe
    );
    let missing = explicit.program(name);
    for err in [
        missing.validate().unwrap_err().into(),
        missing.command(timeout).unwrap_err().into(),
        crate::Sftp::connect(&missing).unwrap_err(),
    ] {
        assert!(
            matches!(&err, crate::Error::InvalidConfig(e) if e.setting() == Setting::Program
                && e.fault() == SettingFault::ProgramNotFound)
        );
    }
}

#[test]
fn invalid_snapshots_are_rejected_without_printing_the_entry() {
    for entry in [("", "sentinel"), ("a=b", "sentinel"), ("sentinel", "a\0b")] {
        let config = SshConfig::new("h").unwrap().environment([entry]);
        let error = config.as_ref().unwrap_err();
        assert!(!format!("{config:?} {error:?} {error}").contains("sentinel"));
        assert_eq!(error.fault(), SettingFault::InvalidEnvironment);
    }
}

#[cfg(windows)]
#[test]
fn rooted_settings_keep_the_base_drive_or_share() {
    for base in [r"C:\keys", r"\\server\share\keys"] {
        let base = Path::new(base);
        let mut paths = Paths::new(Some(base), None).unwrap();
        let rooted = Path::new(r"\key");
        assert_eq!(
            paths
                .absolute(rooted, Setting::PrivateKey)
                .unwrap()
                .as_ref(),
            base.join(rooted)
        );
        assert!(
            paths
                .absolute(Path::new("D:key"), Setting::PrivateKey)
                .is_err()
        );
    }
}

#[test]
fn invalid_environment_names_are_rejected_before_lookup() {
    for name in ["", "1PATH", "A=B", "A\0B"] {
        let config = SshConfig::new("host").unwrap().inherit_env(name);
        assert!(config.is_err());
    }
}

#[test]
fn passphrase_prompts_keep_distinct_complete_forms() {
    for len in [99, 100, 101] {
        let path = "x".repeat(len);
        let prompts = passphrase_prompts(Path::new(&path)).unwrap();
        assert_eq!(prompts.len(), if len <= 100 { 1 } else { 2 });
        assert_eq!(
            prompts[0],
            format!("Enter passphrase for key '{}': ", &path[..len.min(100)])
        );
        assert_eq!(
            prompts.last().unwrap(),
            &format!("Enter passphrase for key '{path}': ")
        );
    }
}

/// Any setting can be given a whole URL by mistake. The error says which
/// setting it was and what is wrong, and nothing of the text.
#[test]
fn refused_settings_are_named_and_never_quoted() {
    use crate::Sftp;
    use SettingFault as Fault;

    const PASTED: &str = "ssh://u5er:pa55word@h0st/pa7h?t0ken=qu3ry";
    const MARKERS: [&str; 6] = ["u5er", "pa55word", "h0st", "pa7h", "t0ken", "qu3ry"];
    let config = || SshConfig::new("h").unwrap();
    let secret = |text: &str| {
        config().user("u5er").unwrap().auth(Auth::Password(
            User::new("u5er").unwrap(),
            Secret::password(text).unwrap().into(),
        ))
    };
    let key = |path: &str| {
        config().auth(Auth::Key {
            path: path.into(),
            passphrase: None,
        })
    };
    let refused = |config: SshConfig| {
        let timeout = SessionTimeout::new(Duration::from_secs(1)).unwrap();
        config.command(timeout).unwrap_err()
    };
    let own = std::env::current_exe().unwrap();
    let own = own.to_str().unwrap();
    let needs = |by| (Setting::Askpass, Fault::Required(by));
    let pasted_with = |end: &str| format!("{PASTED}{end}");

    let mut cases = vec![
        (
            SshConfig::new("").unwrap_err(),
            (Setting::Host, Fault::Empty),
        ),
        (
            SshConfig::new(PASTED).unwrap_err(),
            (Setting::Host, Fault::NotAHost),
        ),
        (
            crate::settings::Port::new(0).unwrap_err(),
            (Setting::Port, Fault::OutOfRange),
        ),
        (
            config().user("").unwrap_err(),
            (Setting::User, Fault::Empty),
        ),
        (
            config().user(pasted_with(";")).unwrap_err(),
            (Setting::User, Fault::UnsafeText),
        ),
        (
            Secret::password("").unwrap_err(),
            (Setting::Password, Fault::Empty),
        ),
        (
            Secret::password(pasted_with("\0")).unwrap_err(),
            (Setting::Password, Fault::LineBreakOrNul),
        ),
        (
            Secret::password(PASTED.repeat(30)).unwrap_err(),
            (
                Setting::Password,
                Fault::TooLong {
                    max: crate::model::ByteCount::new(1023),
                },
            ),
        ),
        (
            Secret::passphrase("pa55word\n").unwrap_err(),
            (Setting::Passphrase, Fault::LineBreakOrNul),
        ),
        (
            refused(key(PASTED)),
            (Setting::PrivateKey, Fault::Unreadable),
        ),
        (
            refused(config().known_hosts(PASTED)),
            (Setting::KnownHosts, Fault::Unreadable),
        ),
        (
            refused(config().known_hosts(std::env::temp_dir())),
            (Setting::KnownHosts, Fault::NotAFile),
        ),
        (
            refused(
                config()
                    .known_hosts("pa7h${qu3ry}")
                    .host_key_policy(HostKeyPolicy::AcceptNew),
            ),
            (Setting::KnownHosts, Fault::UnquotablePath),
        ),
        (
            refused(config().config_file(SshConfigFile::File(PASTED.into()))),
            (Setting::ConfigFile, Fault::Unreadable),
        ),
        (
            refused(config().user("u").unwrap().auth(Auth::Password(
                User::new("u").unwrap(),
                AnswerSource::Helper("".into()),
            ))),
            (Setting::Askpass, Fault::Empty),
        ),
        (
            refused(secret("pa55word").config_file(SshConfigFile::User)),
            needs(RequiredBy::ConfigFile),
        ),
        (
            config().option("", PASTED).unwrap_err(),
            (
                Setting::OptionName(crate::model::OptionIndex::new(0)),
                Fault::Empty,
            ),
        ),
        (
            config()
                .option("Good", PASTED)
                .unwrap()
                .option(PASTED, PASTED)
                .unwrap_err(),
            (
                Setting::OptionName(crate::model::OptionIndex::new(1)),
                Fault::NotAlphanumeric,
            ),
        ),
        (
            config().option("t0ken", pasted_with("\n")).unwrap_err(),
            (
                Setting::OptionValue(crate::model::OptionIndex::new(0)),
                Fault::LineBreakOrNul,
            ),
        ),
        (
            config().program("").validate().unwrap_err(),
            (Setting::Program, Fault::Empty),
        ),
        (
            config().program(PASTED).validate().unwrap_err(),
            (Setting::Program, Fault::Unreadable),
        ),
        (
            config()
                .program(std::env::temp_dir())
                .validate()
                .unwrap_err(),
            (Setting::Program, Fault::NotAFile),
        ),
        (
            config()
                .program("qu3ry")
                .environment([] as [(&str, &str); 0])
                .unwrap()
                .validate()
                .unwrap_err(),
            (Setting::Program, Fault::ProgramNotFound),
        ),
        (
            config().program("..").validate().unwrap_err(),
            (Setting::Program, Fault::NotAFile),
        ),
    ];
    if cfg!(unix) {
        for path in [format!("{own}/."), format!("{own}/")] {
            cases.push((
                config().program(&path).validate().unwrap_err(),
                (Setting::Program, Fault::NotAFile),
            ));
            cases.push((
                refused(config().known_hosts(&path)),
                (Setting::KnownHosts, Fault::NotAFile),
            ));
        }
        let cut = format!("/{}é", "x".repeat(98));
        assert!(matches!(
            passphrase_prompts(Path::new(&cut)),
            Err(error) if error.fault() == Fault::CutByPrompt
        ));
        cases.extend([
            (
                refused(secret("pa55word").user("u5er=x").unwrap()),
                needs(RequiredBy::EqualsSign(Setting::User)),
            ),
            (
                refused(
                    secret("pa55word")
                        .option("Good", PASTED)
                        .unwrap()
                        .option("sendenv", PASTED)
                        .unwrap(),
                ),
                needs(RequiredBy::LeakingOption(crate::model::OptionIndex::new(1))),
            ),
            (
                refused(secret("pa55word").option("HostKeyAlias", PASTED).unwrap()),
                needs(RequiredBy::UnforeseenPrompt(Setting::OptionValue(
                    crate::model::OptionIndex::new(0),
                ))),
            ),
            // An askpass would not help with this one.
            (
                secret("pa55word")
                    .option("HostName", pasted_with("\n"))
                    .unwrap_err(),
                (
                    Setting::OptionValue(crate::model::OptionIndex::new(0)),
                    Fault::LineBreakOrNul,
                ),
            ),
        ]);
    }
    let quiet = |shown: String| {
        for marker in MARKERS {
            assert!(!shown.contains(marker), "{shown}");
        }
    };
    let check = |error: crate::client::Error| {
        quiet(format!("{error} {error:?} {error:#?}"));
        let error = std::io::Error::from(error);
        quiet(format!("{error} {error:?} {error:#?}"));
        error.kind()
    };
    for (error, expected) in cases {
        assert_eq!((error.setting(), error.fault()), expected);
        let cause = std::error::Error::source(&error);
        if matches!(expected.1, Fault::Unresolved | Fault::Unreadable) {
            assert!(cause.unwrap().is::<std::io::Error>(), "{error}");
        } else {
            assert!(cause.is_none(), "{error}");
        }
        assert_eq!(check(error.into()), std::io::ErrorKind::InvalidInput);
    }
    // Even a cause that quotes the text is only there for who asks for it.
    let quoting = std::io::Error::other(PASTED);
    let error = InvalidConfig::unreadable(Setting::PrivateKey, quoting);
    let cause = std::error::Error::source(&error).unwrap();
    assert_eq!(cause.to_string(), PASTED);
    assert!(format!("{error:?}").contains("Other"), "{error:?}");
    check(error.into());
    // Connecting runs the same checks as validation.
    let error = Sftp::connect(&config().program(PASTED)).unwrap_err();
    assert!(
        matches!(&error, crate::client::Error::InvalidConfig(e) if e.setting() == Setting::Program
        && e.fault() == Fault::Unreadable),
        "{error}"
    );
    check(error);
}

#[test]
fn paths_are_one_literal_word() {
    assert_eq!(
        quote(Path::new(r#"/a b/%h "x" \ #~"#), Setting::PrivateKey)
            .unwrap()
            .0,
        r#""/a b/%%h \"x\" \\ #~""#
    );
    for bad in ["/a/${HOME}", "/a\nb"] {
        assert!(quote(Path::new(bad), Setting::PrivateKey).is_err());
    }
}

#[test]
fn secrets_ssh_would_garble_are_refused() {
    assert!(Secret::password("x".repeat(1023)).is_ok());
    for bad in [
        String::new(),
        "x".repeat(1024),
        "a\nb".into(),
        "a\rb".into(),
        "a\0".into(),
    ] {
        assert!(Secret::password(bad).is_err());
    }
    assert_eq!(
        format!("{:?}", Secret::password("hunter2").unwrap()),
        "Secret(..)"
    );
}

#[test]
fn marks_come_first_and_only_where_the_program_can_have_them() {
    let timeout = SessionTimeout::new(Duration::from_secs(1)).unwrap();
    let scratch = straumr_test_support::Scratch::new("sftp-marks");
    for (name, policy, marked) in [
        (
            "ordinary",
            HostKeyPolicy::Strict,
            Some(HostKeyPolicy::Strict),
        ),
        (
            "accept",
            HostKeyPolicy::AcceptNew,
            Some(HostKeyPolicy::AcceptNew),
        ),
        ("100%s", HostKeyPolicy::Strict, None),
    ] {
        let directory = scratch.path().join(name);
        std::fs::create_dir(&directory).unwrap();
        let file = directory.join(if cfg!(windows) { "ssh.exe" } else { "ssh" });
        std::fs::write(&file, b"fixture").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let launch = SshConfig::new("example.invalid")
            .unwrap()
            .program("ssh")
            .environment([("PATH", directory)])
            .unwrap()
            .host_key_policy(policy)
            .command(timeout)
            .unwrap()
            .launch();
        assert_eq!(launch.login.marking == Marking::Enabled, marked.is_some());
        assert_eq!(launch.login.log_verbose() == "none", marked.is_none());
        let first = launch
            .command
            .get_args()
            .find_map(|arg| arg.to_str()?.strip_prefix("LogVerbose="))
            .unwrap();
        assert_eq!(first, launch.login.log_verbose());
    }
}

#[cfg(windows)]
#[test]
fn default_search_has_no_drive_relative_prefix() {
    let mut paths = Paths::new(None, None).unwrap();
    assert!(matches!(paths.resolve_program(None, None), Err(error)
        if error.fault() == SettingFault::ProgramNotFound));
}

#[test]
fn fixed_options_are_rejected_case_insensitively() {
    let timeout = SessionTimeout::new(Duration::from_secs(1)).unwrap();
    for name in ["port", "USER", "BatchMode", "ConnectTimeout", "LogVerbose"] {
        let error = SshConfig::new("example.invalid")
            .unwrap()
            .port(crate::settings::Port::new(2222).unwrap())
            .user("alice")
            .unwrap()
            .option(name, "ignored")
            .unwrap()
            .command(timeout)
            .unwrap_err();
        assert!(matches!(error, e
            if e.fault() == SettingFault::AlreadySet));
    }
    SshConfig::new("h")
        .unwrap()
        .program(std::env::current_exe().unwrap())
        .option("IdentityFile", "first")
        .unwrap()
        .option("IdentityFile", "second")
        .unwrap()
        .command(timeout)
        .unwrap();
}

#[test]
fn connect_timeout_rounds_up_for_openssh() {
    let cfg = SshConfig::new("example.invalid")
        .unwrap()
        .program(std::env::current_exe().unwrap());
    let timeout = Duration::from_millis(1900);
    let command = cfg
        .command(SessionTimeout::new(timeout).unwrap())
        .unwrap()
        .into_command();
    assert!(command.get_args().any(|arg| arg == "ConnectTimeout=2"));
    assert!(SessionTimeout::new(Duration::ZERO).is_err());
    assert!(SessionTimeout::new(crate::limits::MAX_TIMEOUT + timeout).is_err());
}

#[test]
fn custom_askpass_checks_the_helper_without_predicting_the_prompt() {
    let scratch = straumr_test_support::Scratch::new("sftp-askpass");
    let dir = scratch.path();
    // Put é across byte 100 wherever the scratch directory leaves room.
    let padding = "x".repeat(98usize.saturating_sub(dir.as_os_str().len()));
    let key = dir.join(format!("{padding}é"));
    std::fs::write(&key, b"fixture").unwrap();
    let own = std::env::current_exe().unwrap();
    let config = |program: PathBuf| {
        SshConfig::new("h")
            .unwrap()
            .program(&own)
            .base_directory(dir)
            .auth(Auth::Key {
                path: key.clone(),
                passphrase: Some(AnswerSource::Helper(program)),
            })
    };
    let validated = config(own.clone()).validate().unwrap();
    assert!(matches!(validated.0.askpass, PromptPlan::External(path) if path.as_ref() == own));
    for (path, fault) in [
        ("missing", SettingFault::Unreadable),
        (".", SettingFault::NotAFile),
    ] {
        let error = config(path.into()).validate().unwrap_err();
        assert!(matches!(error, e
            if e.setting() == Setting::Askpass && e.fault() == fault));
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn path_search_skips_a_program_only_others_can_execute() {
    use std::os::unix::fs::PermissionsExt;

    // Root can execute a file with any execute bit set.
    if rustix::process::geteuid().is_root() {
        return;
    }
    let scratch = straumr_test_support::Scratch::new("sftp-search");
    let own = std::env::current_exe().unwrap();
    let name = own.file_name().unwrap();
    let first = scratch.path().join(name);
    std::fs::write(&first, b"fixture").unwrap();
    std::fs::set_permissions(&first, std::fs::Permissions::from_mode(0o601)).unwrap();
    let search = std::env::join_paths([scratch.path(), own.parent().unwrap()]).unwrap();
    let config = SshConfig::new("h")
        .unwrap()
        .environment([("PATH", search)])
        .unwrap();
    let error = config.clone().program(first).validate().unwrap_err();
    assert!(matches!(error, e
        if e.setting() == Setting::Program && e.fault() == SettingFault::NotExecutable));
    let found = config.program(name).validate().unwrap();
    assert_eq!(found.0.program.0.as_ref(), own);
}

#[test]
fn accepting_new_keys_checks_the_destination_without_creating_it() {
    let scratch = straumr_test_support::Scratch::new("sftp-store");
    let dir = scratch.path();
    let config = SshConfig::new("h")
        .unwrap()
        .program(std::env::current_exe().unwrap())
        .host_key_policy(HostKeyPolicy::AcceptNew);
    assert!(config.clone().known_hosts(dir).validate().is_err());
    assert!(
        config
            .clone()
            .known_hosts(dir.join("absent/keys"))
            .validate()
            .is_err()
    );
    // The parent is there, but `ssh` could never write a file of these names.
    for name in ["keys/", "keys/."] {
        let error = config.clone().known_hosts(dir.join(name)).validate();
        assert!(matches!(error, Err(e)
            if e.setting() == Setting::KnownHosts && e.fault() == SettingFault::NotAFile));
    }
    let file = dir.join("keys");
    config.clone().known_hosts(&file).validate().unwrap();
    assert!(!file.exists());
    std::fs::write(&file, []).unwrap();
    config.known_hosts(file).validate().unwrap();
}

#[test]
fn pinned_search_and_child_agree_and_report_the_failed_candidate() {
    let exe = std::env::current_exe().unwrap();
    let dir = exe.parent().unwrap();
    let config = SshConfig::new("h")
        .unwrap()
        .working_directory(dir)
        .environment([("PATH", ".")])
        .unwrap();
    let command = config
        .clone()
        .program(exe.file_name().unwrap())
        .validate()
        .unwrap()
        .command(SessionTimeout::new(Duration::from_secs(1)).unwrap())
        .into_command();
    assert_eq!(command.get_current_dir(), Some(dir));
    assert_eq!(Path::new(command.get_program()), exe);
    let e = config
        .program("missing-ssh-fixture")
        .validate()
        .unwrap_err();
    let (index, cause) = e.candidate().unwrap();
    assert_eq!(index.get(), 0);
    assert_eq!(cause.fault(), SettingFault::Unreadable);
}

#[cfg(unix)]
#[test]
fn built_in_lookup_also_sees_unrelated_inherited_names() {
    let cfg = SshConfig::new("h")
        .unwrap()
        .program(std::env::current_exe().unwrap())
        .environment([("EXTRA", "visible")])
        .unwrap()
        .inherit_env("EXTRA")
        .unwrap()
        .user("first")
        .unwrap()
        .auth(Auth::Password(
            User::new("second").unwrap(),
            Secret::password("example").unwrap().into(),
        ));
    assert_eq!(cfg.remote_user().unwrap().0, "second");
    let cfg = cfg.user("alice").unwrap();
    assert_eq!(
        cfg.clone().auth(Auth::Default).remote_user().unwrap().0,
        "alice"
    );
    let command = cfg
        .command(SessionTimeout::new(Duration::from_secs(1)).unwrap())
        .unwrap()
        .into_command();
    assert!(command.get_args().any(|arg| arg == "alice"));
    assert!(
        command
            .get_envs()
            .any(|(k, v)| k == "alice@h's password: " && v == Some(OsStr::new("example")))
    );
    assert!(
        command
            .get_envs()
            .any(|(k, v)| k == "EXTRA" && v == Some(OsStr::new("visible")))
    );
}

#[test]
fn standalone_settings_hide_paths() {
    let key = Auth::Key {
        path: "secret-path".into(),
        passphrase: None,
    };
    let file = SshConfigFile::File("secret-path".into());
    assert!(!format!("{key:?}{key:#?}{file:?}{file:#?}").contains("secret-path"));
}
