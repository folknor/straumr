use super::*;

on_both! {
    listing_budget_includes_the_filename,
    an_endless_listing_is_cut_off,
    names_that_are_paths_are_refused,
    an_error_in_the_middle_of_a_listing_is_not_its_end,
    bad_paths_are_refused_before_anything_is_sent,
    invalid_atomic_destinations_and_server_paths_are_rejected,
    attributes_without_content_count_against_a_listing,
    mkdir_all_checks_directory_type_when_stat_omits_it,
    mkdir_all_takes_a_mode_without_a_type_for_no_answer,
    mkdir_all_reports_a_known_non_directory,
    mkdir_all_retains_both_failures_and_delivers_the_end_once,
}

#[test]
fn caller_supplied_remote_name() {
    for (name, expected) in [
        (&b""[..], PathFault::Empty),
        (b"a\0b", PathFault::Nul),
        (b".", PathFault::InvalidComponent),
        (b"..", PathFault::InvalidComponent),
        (b"a/b", PathFault::InvalidComponent),
    ] {
        assert!(matches!(RemoteName::new(name), Err(reason) if reason == expected));
    }
    let directory = RemotePath::new("/out").unwrap();
    let name = RemoteName::new("report").unwrap();
    assert_eq!(directory.join(&name).as_bytes(), b"/out/report");
    let raw = RemoteName::new(b"a:\\b\xff").unwrap();
    assert_eq!(directory.join(&raw).as_bytes(), b"/out/a:\\b\xff");
    assert_eq!(raw.as_local(), None);
}

fn listing_budget_includes_the_filename(driver: Driver) {
    let limit = size_of::<straumr_sftp::DirEntry>();
    let options = SessionOptions {
        max_listing_bytes: straumr_sftp::ListingBytes::new(limit),
        ..quick()
    };
    let mut sftp = answering(driver, options, &[], |r| {
        Some(match r.kind {
            OPENDIR => handle(r.id, b"d"),
            READDIR => names(r.id, &[b"a"]),
            _ => status(r.id, StatusCode::Ok),
        })
    });
    assert!(matches!(
        sftp.read_dir(common::remote("/")),
        Err(Error::LimitExceeded(Limit::ListingBytes { limit: n, path })) if n.get() == limit && path.as_bytes() == b"/"
    ));
    assert!(sftp.is_usable());
}

fn an_endless_listing_is_cut_off(driver: Driver) {
    const ENTRIES: [[&[u8]; 2]; 2] = [[b"a", b"b"], [b".", b".."]];
    for (entries, limit) in [
        (&ENTRIES[0], 1000),
        (&ENTRIES[1], 1000),
        (&ENTRIES[1], usize::MAX),
    ] {
        let options = SessionOptions {
            max_entries: straumr_sftp::EntryLimit::new(limit),
            ..quick()
        };
        let mut sftp = answering(driver, options, &[], move |r| {
            Some(match r.kind {
                OPENDIR => handle(r.id, b"d"),
                READDIR => names(r.id, entries),
                _ => status(r.id, StatusCode::Ok),
            })
        });
        let error = sftp.read_dir(common::remote("/")).unwrap_err();
        if entries == &ENTRIES[1] {
            assert!(matches!(
                error,
                Error::UnsafeName(_, _, PathFault::ExcessDotEntries)
            ));
        } else {
            assert!(matches!(
                error,
                Error::LimitExceeded(Limit::MaxEntries { limit: n, .. }) if n.get() == limit
            ));
        }
        assert!(sftp.is_usable(), "the server kept to the protocol");
    }
}

fn listing_of(
    driver: Driver,
    name: &'static [u8],
) -> straumr_sftp::Result<Vec<straumr_sftp::DirEntry>> {
    let mut sent = false;
    let mut sftp = answering(driver, quick(), &[], move |r| {
        Some(match r.kind {
            OPENDIR => handle(r.id, b"d"),
            READDIR if !std::mem::replace(&mut sent, true) => names(r.id, &[b".", name, b".."]),
            READDIR => status(r.id, StatusCode::Eof),
            _ => status(r.id, StatusCode::Ok),
        })
    });
    let result = sftp.read_dir(common::remote("/in"));
    assert!(sftp.is_usable());
    assert!(matches!(sftp.read_dir(common::remote("/in")), Ok(entries) if entries.is_empty()));
    result
}

fn names_that_are_paths_are_refused(driver: Driver) {
    for name in [
        b"".as_slice(),
        b"/",
        b"../x",
        b"/etc/passwd",
        b"a/b",
        b"a\0b",
    ] {
        let error = listing_of(driver, name).unwrap_err();
        assert!(matches!(error, Error::UnsafeName(..)), "{name:?}: {error}");
    }
    // Harmless on the server, not all of them here.
    for (name, local) in [
        (b"order.edi".as_slice(), true),
        ("ordre-æøå.edi".as_bytes(), true),
        (b"...x", true),
        (b"COMMON.txt", true),
        (b"\xff", false),
        (b"..\\x", false),
        (b"C:x", false),
        (b"x\x1b[2J", false),
        (b"con.txt", false),
        (b"COM1", false),
        ("lpt\u{b2}.a".as_bytes(), false),
        (b"x.", false),
        (b"x ", false),
    ] {
        let entries = listing_of(driver, name).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name.as_bytes(), name);
        assert_eq!(entries[0].name.as_local().is_some(), local, "{name:?}");
        assert!(!entries[0].name.to_string().contains('\x1b'));
        assert_eq!(
            remote("/in").join(&entries[0].name).as_bytes(),
            [b"/in/", name].concat()
        );
    }
}

fn an_error_in_the_middle_of_a_listing_is_not_its_end(driver: Driver) {
    let mut first = true;
    let mut sftp = answering(driver, quick(), &[], move |r| {
        Some(match r.kind {
            OPENDIR => handle(r.id, b"d"),
            READDIR if std::mem::take(&mut first) => names(r.id, &[b"a"]),
            READDIR => status(r.id, StatusCode::Failure),
            _ => status(r.id, StatusCode::Ok),
        })
    });
    assert_eq!(
        sftp.read_dir(common::remote("/")).unwrap_err().status(),
        Some(StatusCode::Failure)
    );
}

fn bad_paths_are_refused_before_anything_is_sent(driver: Driver) {
    let mut sftp = answering(driver, quick(), &[], |r| panic!("request {}", r.kind));
    assert!(matches!(RemotePath::new(""), Err(PathFault::Empty)));
    assert!(matches!(RemotePath::new("a\0b"), Err(PathFault::Nul)));
    assert!(matches!(
        straumr_sftp::SymlinkTarget::new("b\0"),
        Err(PathFault::Nul)
    ));
    assert!(matches!(
        sftp.upload_atomic(
            common::remote("/dir/"),
            io::empty(),
            &UploadOptions::default()
        ),
        Err(Error::Unsupported(_))
    ));
}

fn invalid_atomic_destinations_and_server_paths_are_rejected(driver: Driver) {
    let mut sftp = answering(driver, quick(), POSIX_RENAME, |r| {
        Some(match r.kind {
            kind::REALPATH => names(r.id, &[b""]),
            kind::READLINK => names(r.id, &[b"a\0b"]),
            _ => panic!("unexpected request {}", r.kind),
        })
    });
    for dest in ["/dir/", ".", "/dir/.."] {
        assert!(matches!(
            sftp.upload_atomic(common::remote(dest), io::empty(), &UploadOptions::default()),
            Err(Error::InvalidPath(PathFault::MissingFileName))
        ));
    }
    let id = sftp.session();
    let error = sftp.real_path(common::remote(".")).unwrap_err();
    assert_eq!(error.session(), Some(id));
    assert!(matches!(
        error,
        Error::Protocol {
            violation: straumr_sftp::Violation::BadPath(_),
            ..
        }
    ));
    assert!(!sftp.is_usable());
    assert!(matches!(
        sftp.stat(common::remote(".")),
        Err(Error::Disconnected)
    ));
    let mut sftp = answering(driver, quick(), &[], |r| Some(names(r.id, &[b"a\0b"])));
    assert!(matches!(
        sftp.read_link(common::remote("link")),
        Err(Error::Protocol {
            violation: straumr_sftp::Violation::BadPath(_),
            ..
        })
    ));
    assert!(!sftp.is_usable());
}

fn attributes_without_content_count_against_a_listing(driver: Driver) {
    // Thirty thousand empty pairs per entry: small on the wire, not in memory.
    let mut attrs = fields().u32(0x8000_0000).u32(30_000);
    for _ in 0..30_000 {
        attrs = attrs.bytes(b"").bytes(b"");
    }
    let mut sftp = answering(driver, quick(), &[], move |r| {
        Some(match r.kind {
            OPENDIR => handle(r.id, b"d"),
            READDIR => {
                let mut body = fields().u32(r.id).u32(1).bytes(b"a").bytes(b"");
                body.0.extend(&attrs.0);
                body.message(straumr_sftp::proto::kinds::NAME)
            }
            _ => status(r.id, StatusCode::Ok),
        })
    });
    assert!(matches!(
        sftp.read_dir(common::remote("/")),
        Err(Error::LimitExceeded(_))
    ));
}

fn mkdir_all_checks_directory_type_when_stat_omits_it(driver: Driver) {
    let mut sftp = answering(driver, quick(), &[], |r| {
        Some(match r.kind {
            STAT => fields().u32(r.id).u32(0).message(kind::ATTRS),
            OPENDIR => status(r.id, StatusCode::Failure),
            _ => panic!("unexpected request {}", r.kind),
        })
    });
    assert_eq!(
        sftp.create_dir_all(common::remote("/file"))
            .unwrap_err()
            .status(),
        Some(StatusCode::Failure)
    );

    let mut sftp = answering(driver, quick(), &[], |r| {
        Some(match r.kind {
            STAT => fields().u32(r.id).u32(0).message(kind::ATTRS),
            OPENDIR if r.field().0 == b"/parent" => handle(r.id, b"d"),
            OPENDIR => status(r.id, StatusCode::NoSuchFile),
            CLOSE | MKDIR => status(r.id, StatusCode::Ok),
            _ => panic!("unexpected request {}", r.kind),
        })
    });
    sftp.create_dir_all(common::remote("/parent/child"))
        .unwrap();
}

/// Permission bits alone are all that the draft asks for. They do not say that
/// a directory is none.
fn mkdir_all_takes_a_mode_without_a_type_for_no_answer(driver: Driver) {
    let mut sftp = answering(driver, quick(), &[], |r| {
        Some(match r.kind {
            STAT if r.field().0 == b"/parent" => {
                fields().u32(r.id).u32(4).u32(0o755).message(kind::ATTRS)
            }
            STAT => status(r.id, StatusCode::NoSuchFile),
            OPENDIR => {
                assert_eq!(r.field().0, b"/parent");
                handle(r.id, b"d")
            }
            CLOSE | MKDIR => status(r.id, StatusCode::Ok),
            _ => panic!("unexpected request {}", r.kind),
        })
    });
    sftp.create_dir_all(common::remote("/parent/child"))
        .unwrap();
}

fn mkdir_all_reports_a_known_non_directory(driver: Driver) {
    let mut sftp = answering(driver, quick(), &[], |r| {
        assert_eq!(r.kind, STAT);
        Some(fields().u32(r.id).u32(4).u32(0o100644).message(kind::ATTRS))
    });
    let error = sftp.create_dir_all(common::remote("/file")).unwrap_err();
    assert!(matches!(&error, Error::NotADirectory { path } if path.as_bytes() == b"/file"));
    assert_eq!(error.status(), None);
    assert_eq!(
        std::io::Error::from(error).kind(),
        std::io::ErrorKind::NotADirectory
    );
}

fn mkdir_all_retains_both_failures_and_delivers_the_end_once(driver: Driver) {
    for reply in 0..4 {
        let mut refused = false;
        let mut sftp = answering(driver, quick(), &[], move |r| {
            Some(match r.kind {
                STAT if !refused => status(r.id, StatusCode::NoSuchFile),
                MKDIR => {
                    refused = true;
                    status(r.id, StatusCode::Failure)
                }
                STAT => match reply {
                    0 => fields().u32(r.id).u32(4).u32(0o40755).message(kind::ATTRS),
                    1 => status(r.id, StatusCode::NoSuchFile),
                    2 => status(r.id, StatusCode::PermissionDenied),
                    _ => status(r.id + 1, StatusCode::PermissionDenied),
                },
                _ => panic!("unexpected request {}", r.kind),
            })
        });
        let result = sftp.create_dir_all(common::remote("/dir"));
        if reply == 0 {
            result.unwrap();
            continue;
        }
        let error = result.unwrap_err();
        assert_eq!(error.status(), Some(StatusCode::Failure));
        if reply == 1 {
            assert!(matches!(error, Error::Status { .. }));
            continue;
        }
        let Error::DirectoryCheck { creation, source } = error else {
            panic!("{error}")
        };
        assert!(matches!(*creation, Error::Status { ref path, .. } if path.as_bytes() == b"/dir"));
        if reply == 2 {
            assert!(source.is_permission_denied());
        } else {
            assert!(source.session().is_some());
            assert!(matches!(
                sftp.stat(common::remote("/dir")),
                Err(Error::Disconnected)
            ));
        }
    }
}
