use super::*;

fn ready() -> Session {
    let mut session = Session::new();
    session.take_output();
    session.receive(&version(&[])).unwrap();
    session
}

fn opened(session: &mut Session, bytes: &[u8]) -> straumr_sftp::FileHandle {
    let p = common::remote("p");
    let ticket = session
        .request(calls::open_read(&p, &AttrPatch::default()))
        .unwrap();
    let request = session.take_output();
    let id = u32::from_be_bytes(request[5..9].try_into().unwrap());
    session.receive(&handle(id, bytes)).unwrap();
    session.take_reply(ticket).unwrap().unwrap().unwrap()
}

fn directory(session: &mut Session, bytes: &[u8]) -> straumr_sftp::DirHandle {
    let p = common::remote("p");
    let ticket = session.request(calls::open_dir(&p)).unwrap();
    let request = session.take_output();
    let id = u32::from_be_bytes(request[5..9].try_into().unwrap());
    session.receive(&handle(id, bytes)).unwrap();
    session.take_reply(ticket).unwrap().unwrap().unwrap()
}

#[test]
fn foreign_handles_are_not_queued() {
    let mut a = ready();
    let mut b = ready();
    let file = opened(&mut a, b"h");
    let dir = directory(&mut a, b"h");
    assert!(matches!(
        b.request(calls::close(&file)),
        Err(Error::ForeignHandle)
    ));
    assert!(matches!(
        b.close_abandoned(&file),
        Err(Error::ForeignHandle)
    ));
    assert!(matches!(
        b.request(calls::read_dir(&dir)),
        Err(Error::ForeignHandle)
    ));
    assert!(matches!(
        b.request(calls::read(
            &file,
            straumr_sftp::Offset::new(0),
            straumr_sftp::ReadLength::new(1)
        )),
        Err(Error::ForeignHandle)
    ));
    assert!(matches!(
        b.request(calls::fstat(&dir)),
        Err(Error::ForeignHandle)
    ));
    assert!(a.output().is_empty() && b.output().is_empty());
}

#[test]
fn replies_may_come_in_any_order() {
    let mut session = ready();
    let first = session
        .request(calls::stat(&RemotePath::new(b"a").unwrap()))
        .unwrap();
    let second = session
        .request(calls::open_dir(&RemotePath::new(b"b").unwrap()))
        .unwrap();
    session.take_output();
    session.receive(&handle(1, b"h")).unwrap();
    assert_eq!(session.take_reply(first).unwrap(), None);
    assert_eq!(
        session
            .take_reply(second)
            .unwrap()
            .unwrap()
            .unwrap()
            .as_bytes(),
        b"h"
    );
    assert_eq!(session.take_reply(second).unwrap(), None);
    session.receive(&attrs(0, 1, 2)).unwrap();
    assert!(session.take_reply(first).unwrap().is_some());
    assert_eq!(session.outstanding().get(), 0);
}

/// Neither as text nor as the numbers of the bytes.
#[test]
fn debug_shows_no_file_contents() {
    let secret = b"sent1nel";
    let hidden = decoded(secret);
    let name = Answer::RealPath(RemotePath::new(secret).unwrap());
    let extension = straumr_sftp::ExtensionRecord {
        name: secret.to_vec(),
        data: secret.to_vec(),
    };
    let status = straumr_sftp::proto::Status {
        code: straumr_sftp::proto::StatusCode::from_raw(4),
        message: secret.to_vec(),
    };
    for value in [&hidden as &dyn std::fmt::Debug, &name, &extension, &status] {
        let text = format!("{value:?} {value:#?}");
        assert!(
            !text.contains("sent1nel") && !text.contains("115"),
            "{text}"
        );
    }
    let mut session = ready();
    let file = opened(&mut session, b"h");
    let write = calls::write(&file, straumr_sftp::Offset::new(0), secret);
    let mut shown = format!("{write:?}");
    session.request(write).unwrap();
    shown += &format!("{session:?}");
    let ticket = session
        .request(
            calls::read(
                &file,
                straumr_sftp::Offset::new(0),
                straumr_sftp::ReadLength::new(64),
            )
            .erase(),
        )
        .unwrap();
    session.take_output();
    session.receive(&data(2, secret)).unwrap();
    shown += &format!("{session:?}");
    let answer = session.take_reply(ticket).unwrap().unwrap().unwrap();
    assert_eq!(answer, Answer::Data(Some(secret.to_vec())));
    shown += &format!("{answer:?} {:?}", Reply::Extended(secret.to_vec()));
    assert!(
        !shown.contains("sent1nel") && !shown.contains("115, 101"),
        "{shown}"
    );
    assert!(shown.contains("<8 bytes>"), "{shown}");
}

#[test]
fn a_foreign_ticket_cannot_consume_a_reply() {
    let path = common::remote("p");
    let mut first = ready();
    let foreign = first.request(calls::stat(&path)).unwrap();
    let mut second = ready();
    let ticket = second.request(calls::open_dir(&path)).unwrap();
    second.take_output();
    second.receive(&handle(0, b"h")).unwrap();
    assert_eq!(second.take_reply(foreign).unwrap(), None);
    assert_eq!(
        second
            .take_reply(ticket)
            .unwrap()
            .unwrap()
            .unwrap()
            .as_bytes(),
        b"h"
    );
}

#[test]
fn every_typed_call_takes_its_wire_reply() {
    fn check<R, E>(
        seen: &mut Headers,
        session: &mut Session,
        call: Call<'_, R, E>,
        response: &[u8],
    ) -> R {
        let ticket = session.request(call).unwrap();
        let request = session.take_output();
        seen.insert(header(&request));
        let mut reply = response.to_vec();
        reply[5..9].copy_from_slice(&request[5..9]);
        session.receive(&reply).unwrap();
        session.take_reply(ticket).unwrap().unwrap().unwrap()
    }
    let mut seen = Headers::new();
    let mut session = Session::new();
    session.take_output();
    session
        .receive(&version(&[
            ("posix-rename@openssh.com", "1"),
            ("fsync@openssh.com", "1"),
            ("hardlink@openssh.com", "1"),
            ("statvfs@openssh.com", "2"),
            ("limits@openssh.com", "1"),
        ]))
        .unwrap();
    let p = common::remote("a");
    let q = common::remote("b");
    let pair = PathPair { from: &p, to: &q };
    let target = SymlinkTarget::new("t").unwrap();
    let file = opened(&mut session, b"h");
    let directory = directory(&mut session, b"h");
    let a = AttrPatch::default();
    assert_eq!(
        check(
            &mut seen,
            &mut session,
            calls::open(&p, OpenOptions::read(), &a),
            &handle(0, b"h")
        )
        .as_bytes(),
        file.as_bytes()
    );
    assert_eq!(
        check(
            &mut seen,
            &mut session,
            calls::open_dir(&p),
            &handle(0, b"h")
        )
        .as_bytes(),
        file.as_bytes()
    );
    for call in [calls::stat(&p), calls::lstat(&p), calls::fstat(&file)] {
        assert_eq!(
            check(&mut seen, &mut session, call, &attrs(0, 7, 1))
                .size
                .map(straumr_sftp::ByteCount::get),
            Some(7)
        );
    }
    check(
        &mut seen,
        &mut session,
        calls::write(&file, straumr_sftp::Offset::new(0), b"a"),
        &status(0, 0),
    );
    for call in [
        calls::close(&file),
        calls::set_stat(&p, &a),
        calls::fset_stat(&file, &a),
        calls::remove(&p),
        calls::mkdir(&p, &a),
        calls::rmdir(&p),
        calls::rename(pair),
        calls::symlink(&target, &p),
        calls::posix_rename(pair),
        calls::fsync(&file),
        calls::hard_link(pair),
    ] {
        check(&mut seen, &mut session, call, &status(0, 0));
    }
    assert_eq!(
        check(
            &mut seen,
            &mut session,
            calls::read(
                &file,
                straumr_sftp::Offset::new(1),
                straumr_sftp::ReadLength::new(2)
            ),
            &status(0, 1)
        ),
        None
    );
    assert_eq!(
        check(
            &mut seen,
            &mut session,
            calls::read_dir(&directory),
            &status(0, 1)
        ),
        None
    );
    assert_eq!(
        check(
            &mut seen,
            &mut session,
            calls::read_dir(&directory),
            &names(0, &[])
        ),
        None
    );
    assert_eq!(
        check(
            &mut seen,
            &mut session,
            calls::read(
                &file,
                straumr_sftp::Offset::new(1),
                straumr_sftp::ReadLength::new(2)
            ),
            &data(0, b"ab")
        )
        .unwrap(),
        b"ab"
    );
    assert_eq!(
        check(
            &mut seen,
            &mut session,
            calls::read_link(&p),
            &names(0, &[b"abc"])
        )
        .as_bytes(),
        b"abc"
    );
    assert_eq!(
        check(
            &mut seen,
            &mut session,
            calls::real_path(&p),
            &names(0, &[b"abc"])
        )
        .as_bytes(),
        b"abc"
    );
    assert_eq!(
        check(
            &mut seen,
            &mut session,
            calls::read_dir(&directory),
            &names(0, &[b"a", b"b"])
        )
        .unwrap()
        .len(),
        2
    );
    let extended = |count| (0..count).fold(fields().u32(0), Fields::u64).message(201);
    check(&mut seen, &mut session, calls::stat_vfs(&p), &extended(11));
    check(&mut seen, &mut session, calls::limits(), &extended(4));
    assert_eq!(seen, examples());
}

#[test]
fn unfit_replies_end_the_session() {
    use straumr_sftp::Op;
    let path = common::remote("p");
    for (operation, reply) in [
        (Op::Stat, status(2, 2)),
        (Op::Stat, status(1, 0)),
        (Op::Stat, handle(1, b"h")),
        (Op::OpenDir, status(1, 0)),
        (Op::Read, data(1, b"")),
        (Op::Read, data(1, b"12345")),
        (Op::Read, status(1, 0)),
        (Op::Close, attrs(1, 1, 1)),
        (Op::Stat, version(&[])),
        (Op::Stat, [attrs(1, 1, 1), attrs(1, 1, 1)].concat()),
    ] {
        let mut session = ready();
        let file = opened(&mut session, b"h");
        let request = |session: &mut Session| match operation {
            Op::Read => session.request(
                calls::read(
                    &file,
                    straumr_sftp::Offset::new(0),
                    straumr_sftp::ReadLength::new(4),
                )
                .erase(),
            ),
            Op::Close => session.request(calls::close(&file).erase()),
            Op::Stat => session.request(calls::stat(&path).erase()),
            Op::OpenDir => session.request(calls::open_dir(&path).erase()),
            _ => unreachable!(),
        };
        request(&mut session).unwrap();
        session.take_output();
        let error = session.receive(&reply).unwrap_err();
        assert!(
            matches!(error, Error::Protocol { .. }),
            "{operation:?}: {error}"
        );
        assert!(!error.to_string().contains("not yet sent"));
        assert!(!session.is_usable());
        assert!(matches!(request(&mut session), Err(Error::Disconnected)));
        assert!(matches!(
            session.close_abandoned(&file),
            Err(Error::Disconnected)
        ));
        assert!(session.output().is_empty());
        // A good reply comes too late.
        assert!(matches!(
            session.receive(&status(0, 4)),
            Err(Error::Disconnected)
        ));
    }
}

#[test]
fn opening_uses_the_first_fragment_of_version() {
    let reply = version(&[]);
    let init = Session::new().output().len();
    for count in 0..=init {
        for split in 1..reply.len() {
            let mut session = Session::new();
            session
                .consume_output(straumr_sftp::model::OutputBytes::new(count))
                .unwrap();
            session.receive(&reply[..split]).unwrap();
            session.take_output();
            let result = session.receive(&reply[split..]);
            if count == init {
                result.unwrap();
                assert!(session.is_ready());
            } else {
                assert!(matches!(
                    result,
                    Err(Error::Protocol {
                        violation: straumr_sftp::Violation::EarlyVersion,
                        ..
                    })
                ));
                assert!(!session.is_ready());
            }
        }
    }
}

#[test]
fn abandoned_path_replies_are_validated() {
    let mut session = ready();
    session
        .request(calls::read_link(&common::remote("link")))
        .unwrap();
    session.take_output();
    session.abandon_all().unwrap();
    assert!(matches!(
        session.receive(&names(0, &[b""])),
        Err(Error::Protocol {
            violation: straumr_sftp::Violation::BadPath(_),
            ..
        })
    ));
}

#[test]
fn only_version_three_will_do() {
    for other in [0, 2, 4, 6, u32::MAX] {
        let mut session = Session::new();
        session.take_output();
        assert!(
            matches!(session.receive(&fields().u32(other).message(2)), Err(Error::Protocol { violation: straumr_sftp::Violation::Version(n), .. }) if n.get() == other)
        );
    }
    let mut session = Session::new();
    assert!(
        session.request(calls::limits()).is_err(),
        "before the version"
    );
}

#[test]
fn abandoned_handles_are_closed_whenever_they_arrive() {
    let mut session = ready();
    let closed = |session: &mut Session, handle: &[u8], id: u32| {
        let expected = fields().u32(id).bytes(handle).message(4);
        assert_eq!(session.take_output(), expected);
    };
    // One handle is decoded but not collected, one is still on its way.
    for path in [b"a", b"b"] {
        session
            .request(calls::open_dir(&RemotePath::new(path).unwrap()))
            .unwrap();
    }
    session.take_output();
    session.receive(&handle(0, b"first")).unwrap();
    session.abandon_all().unwrap();
    closed(&mut session, b"first", 2);
    session.receive(&handle(1, b"second")).unwrap();
    closed(&mut session, b"second", 3);
    session
        .receive(&[status(2, 0), status(3, 4)].concat())
        .unwrap();
    assert_eq!(session.outstanding().get(), 0);
}

#[test]
fn outstanding_requests_are_bounded_but_cleanup_still_fits() {
    let mut session = ready();
    for _ in 0..straumr_sftp::session::MAX_OUTSTANDING {
        session
            .request(calls::open_dir(&RemotePath::new(b"p").unwrap()))
            .unwrap();
    }
    assert!(matches!(
        session.request(calls::open_dir(&common::remote("p"))),
        Err(Error::LimitExceeded(Limit::Outstanding(_)))
    ));
    session.take_output();
    session.abandon_all().unwrap();
    for id in 0..u32::try_from(straumr_sftp::session::MAX_OUTSTANDING).expect("the cap fits a u32")
    {
        session.receive(&handle(id, b"h")).unwrap();
    }
    assert_eq!(
        session.outstanding().get(),
        straumr_sftp::session::MAX_OUTSTANDING
    );
}

#[test]
fn output_is_kept_until_it_is_consumed() {
    let mut session = ready();
    session
        .request(calls::stat(&RemotePath::new(b"/a").unwrap()))
        .unwrap();
    let whole = session.output().to_vec();
    assert!(
        session
            .consume_output(straumr_sftp::model::OutputBytes::new(whole.len() + 1))
            .is_err()
    );
    assert_eq!(session.output(), whole);
    for at in 0..whole.len() {
        assert_eq!(session.output(), &whole[at..]);
        session
            .consume_output(straumr_sftp::model::OutputBytes::new(1))
            .unwrap();
    }
    assert!(session.output().is_empty());
    session
        .request(calls::stat(&RemotePath::new(b"/a").unwrap()))
        .unwrap();
    session
        .consume_output(straumr_sftp::model::OutputBytes::new(3))
        .unwrap();
    assert_eq!(session.take_output()[..1], whole[3..4]);
}

proptest! {
    /// No input makes the session panic, and what it accepts does not depend
    /// on how the input is cut.
    #[test]
    fn damaged_streams_are_handled_alike_at_any_split(
        damage in proptest::collection::vec((0_usize..4096, any::<u8>()), 0..4),
        cut in 0_usize..4096,
    ) {
        let start = || {
            let mut session = ready();
            let dir=directory(&mut session, b"h");
            let file=opened(&mut session, b"i");
            for _ in 0..3 {
                session.request(calls::open_dir(&RemotePath::new(b"p").unwrap())).unwrap();
            }
            session.request(calls::read_dir(&dir)).unwrap();
            session.request(calls::read(&file, straumr_sftp::Offset::new(0), straumr_sftp::ReadLength::new(9))).unwrap();
            session.request(calls::stat(&RemotePath::new(b"p").unwrap())).unwrap();
            session.take_output();
            session
        };
        let mut stream = [
            handle(2, b"h"), status(3, 4), handle(4, b"i"),
            names(5, &[b"a", b"..", b"c"]), data(6, b"123"), attrs(7, 6, 7),
        ].concat();
        for (at, value) in damage {
            let at = at % stream.len();
            stream[at] = value;
        }
        let cut = cut % stream.len();
        let mut whole = start();
        let one = whole.receive(&stream).map_err(|e| e.to_string());
        let mut parts = start();
        let two = parts
            .receive(&stream[..cut])
            .and_then(|()| parts.receive(&stream[cut..]))
            .map_err(|e| e.to_string());
        prop_assert_eq!(one.is_ok(), two.is_ok());
        prop_assert_eq!(whole.outstanding(), parts.outstanding());
    }

    #[test]
    fn arbitrary_bodies_never_panic(body in proptest::collection::vec(any::<u8>(), 0..200)) {
        drop(Message::decode(&body));
        drop(Limits::decode(&body));
        drop(StatVfs::decode(&body));
    }
}

#[test]
fn a_request_cannot_be_answered_before_it_is_sent() {
    let start = || {
        let mut session = ready();
        session
            .request(calls::stat(&RemotePath::new(b"a").unwrap()))
            .unwrap();
        session
            .request(calls::stat(&RemotePath::new(b"b").unwrap()))
            .unwrap();
        session
    };
    let length = start().output().len() / 2;
    let mut session = start();
    session
        .consume_output(straumr_sftp::model::OutputBytes::new(length - 1))
        .unwrap();
    assert!(session.receive(&attrs(0, 1, 1)).is_err());
    let mut session = start();
    session
        .consume_output(straumr_sftp::model::OutputBytes::new(length))
        .unwrap();
    session.receive(&attrs(0, 1, 1)).unwrap();
    assert!(session.receive(&attrs(1, 1, 1)).is_err());
}

#[test]
fn extension_requests_require_the_advertised_version() {
    let extension = Extension::LIMITS;
    for advertised in [&[][..], &[(extension.name, "2")][..]] {
        let mut session = Session::new();
        session.take_output();
        session.receive(&version(advertised)).unwrap();
        assert!(matches!(
            session.request(calls::limits()),
            Err(Error::Unsupported(Capability::Extension(required))) if required == extension
        ));
        assert!(session.output().is_empty());
        assert_eq!(session.outstanding().get(), 0);
    }
}

#[test]
fn duplicate_extensions_keep_wire_order_and_match_any_advertised_version() {
    let extension = Extension::LIMITS;
    let mut session = Session::new();
    assert!(!session.extensions().supports(extension));
    session.take_output();
    session
        .receive(&version(&[(extension.name, "2"), (extension.name, "1")]))
        .unwrap();
    assert_eq!(
        session.extensions().get(extension.name.as_bytes()),
        Some(b"2".as_slice())
    );
    assert_eq!(session.extensions().iter().len(), 2);
    assert!(session.extensions().supports(extension));
    session.request(calls::limits()).unwrap();
}

#[test]
fn abandoned_replies_are_checked_like_any_other() {
    let short = fields().u32(0).u64(1).message(201);
    for request in [
        calls::stat_vfs(&RemotePath::new(b"p").unwrap()).erase(),
        calls::limits().erase(),
    ] {
        let extension = request.extension().unwrap();
        let version_data = std::str::from_utf8(extension.version).unwrap();
        let mut session = Session::new();
        session.take_output();
        session
            .receive(&version(&[(extension.name, version_data)]))
            .unwrap();
        session.request(request).unwrap();
        session.take_output();
        session.abandon_all().unwrap();
        assert!(session.receive(&short).is_err());
    }
    let mut session = ready();
    session
        .request(calls::real_path(&RemotePath::new(b"p").unwrap()))
        .unwrap();
    session.take_output();
    assert!(session.receive(&names(0, &[b"a", b"b"])).is_err());
}

#[test]
fn uncollected_replies_count_as_outstanding() {
    let mut session = ready();
    for id in 0..u32::try_from(straumr_sftp::session::MAX_OUTSTANDING).expect("the cap fits a u32")
    {
        session
            .request(calls::stat(&RemotePath::new(b"p").unwrap()))
            .unwrap();
        session.take_output();
        session.receive(&attrs(id, 1, 1)).unwrap();
    }
    assert_eq!(session.outstanding().get(), 0);
    assert_eq!(session.remaining_capacity().get(), 0);
    assert!(
        session
            .request(calls::stat(&RemotePath::new(b"p").unwrap()))
            .is_err()
    );
}

#[test]
fn the_longest_handle_fits_an_abandoned_close() {
    let mut session = ready();
    let bytes = [0xff; 256];
    let handle = opened(&mut session, &bytes);
    session.close_abandoned(&handle).unwrap();
    assert_eq!(
        session.take_output(),
        fields().u32(1).bytes(&bytes).message(4)
    );
}

#[test]
fn cleanup_respects_slots_held_by_uncollected_handles() {
    use straumr_sftp::session::MAX_OUTSTANDING;
    let mut session = ready();
    let path = common::remote("dir");
    let handle_to_close = opened(&mut session, b"h");
    for _ in 0..MAX_OUTSTANDING {
        session.request(calls::open_dir(&path)).unwrap();
    }
    session.take_output();
    for id in 0..u32::try_from(MAX_OUTSTANDING).unwrap() {
        session.receive(&handle(id + 1, &id.to_be_bytes())).unwrap();
        session.close_abandoned(&handle_to_close).unwrap();
    }
    assert!(matches!(
        session.close_abandoned(&handle_to_close),
        Err(Error::LimitExceeded(Limit::Cleanup(_)))
    ));
    session.abandon_all().unwrap();
    assert_eq!(session.outstanding().get(), 2 * MAX_OUTSTANDING);
}
