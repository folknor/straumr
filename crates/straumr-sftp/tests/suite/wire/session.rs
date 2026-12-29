use super::*;

fn ready() -> Session {
    let mut session = Session::new();
    session.take_output();
    session.receive(&version(&[])).unwrap();
    session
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
    assert_eq!(session.take_reply(second).unwrap(), Some(Ok(decoded(b"h"))));
    assert_eq!(session.take_reply(second).unwrap(), None);
    session.receive(&attrs(0, 1, 2)).unwrap();
    assert!(session.take_reply(first).unwrap().is_some());
    assert_eq!(session.outstanding(), 0);
}

/// Neither as text nor as the numbers of the bytes.
#[test]
fn debug_shows_no_file_contents() {
    let secret = b"sent1nel";
    let hidden = decoded(secret);
    let name = Answer::OneName(secret.to_vec());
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
    let file = decoded(b"h");
    let write = calls::write(&file, 0, secret);
    let mut session = ready();
    let mut shown = format!("{write:?}");
    session.request(write).unwrap();
    shown += &format!("{session:?}");
    let ticket = session.request(calls::read(&file, 0, 64).erase()).unwrap();
    session.take_output();
    session.receive(&data(1, secret)).unwrap();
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
    assert_eq!(second.take_reply(ticket).unwrap(), Some(Ok(decoded(b"h"))));
}

#[test]
fn every_typed_call_takes_its_wire_reply() {
    fn check<R>(call: Call<'_, R>, response: &[u8]) -> R {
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
        let ticket = session.request(call).unwrap();
        session.take_output();
        session.receive(response).unwrap();
        session.take_reply(ticket).unwrap().unwrap().unwrap()
    }
    let p = common::remote("a");
    let q = common::remote("b");
    let pair = PathPair { from: &p, to: &q };
    let target = SymlinkTarget::new("t").unwrap();
    let file = decoded(b"h");
    let a = Attrs::default();
    for call in [
        calls::open(&p, OpenOptions::read(), &a),
        calls::open_dir(&p),
    ] {
        assert_eq!(check(call, &handle(0, b"h")), file);
    }
    for call in [calls::stat(&p), calls::lstat(&p), calls::fstat(&file)] {
        assert_eq!(check(call, &attrs(0, 7, 1)).size, Some(7));
    }
    for call in [
        calls::close(&file),
        calls::write(&file, 0, b"a"),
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
        check(call, &status(0, 0));
    }
    assert_eq!(check(calls::read(&file, 1, 2), &status(0, 1)), None);
    assert_eq!(check(calls::read_dir(&file), &status(0, 1)), None);
    assert_eq!(check(calls::read_dir(&file), &names(0, &[])), None);
    assert_eq!(
        check(calls::read(&file, 1, 2), &data(0, b"ab")).unwrap(),
        b"ab"
    );
    for call in [calls::read_link(&p), calls::real_path(&p)] {
        assert_eq!(check(call, &names(0, &[b"abc"])), b"abc");
    }
    assert_eq!(
        check(calls::read_dir(&file), &names(0, &[b"a", b"b"]))
            .unwrap()
            .len(),
        2
    );
    let extended = |count| (0..count).fold(fields().u32(0), Fields::u64).message(201);
    check(calls::stat_vfs(&p), &extended(11));
    check(calls::limits(), &extended(4));
}

#[test]
fn unfit_replies_end_the_session() {
    let read_handle = decoded(b"h");
    let path = common::remote("p");
    let read = calls::read(&read_handle, 0, 4).erase();
    let open = calls::open_dir(&path).erase();
    let stat = calls::stat(&path).erase();
    let close_handle = decoded(b"h");
    let cases: Vec<(Call<'_, Answer>, Vec<u8>)> = vec![
        (stat, status(1, 2)),
        (stat, status(0, 0)),
        (stat, handle(0, b"h")),
        (open, status(0, 0)),
        (read, data(0, b"")),
        (read, data(0, b"12345")),
        (read, status(0, 0)),
        (calls::close(&close_handle).erase(), attrs(0, 1, 1)),
        (stat, version(&[])),
        (stat, [attrs(0, 1, 1), attrs(0, 1, 1)].concat()),
    ];
    for (request, reply) in cases {
        let mut session = ready();
        session.request(request).unwrap();
        session.take_output();
        let error = session.receive(&reply).unwrap_err();
        assert!(
            matches!(error, Error::Protocol { .. }),
            "{request:?}: {error}"
        );
        assert!(!error.to_string().contains("not yet sent"));
        assert!(!session.is_usable());
        assert!(matches!(session.request(request), Err(Error::Disconnected)));
        assert!(matches!(
            session.close_abandoned(&decoded(b"h")),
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
fn only_version_three_will_do() {
    for other in [0, 2, 4, 6, u32::MAX] {
        let mut session = Session::new();
        assert!(session.receive(&fields().u32(other).message(2)).is_err());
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
    assert_eq!(session.outstanding(), 0);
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
        Err(Error::LimitExceeded(Limit::Outstanding))
    ));
    session.take_output();
    session.abandon_all().unwrap();
    for id in 0..u32::try_from(straumr_sftp::session::MAX_OUTSTANDING).expect("the cap fits a u32")
    {
        session.receive(&handle(id, b"h")).unwrap();
    }
    assert_eq!(
        session.outstanding(),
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
    assert!(session.consume_output(whole.len() + 1).is_err());
    assert_eq!(session.output(), whole);
    for at in 0..whole.len() {
        assert_eq!(session.output(), &whole[at..]);
        session.consume_output(1).unwrap();
    }
    assert!(session.output().is_empty());
    session
        .request(calls::stat(&RemotePath::new(b"/a").unwrap()))
        .unwrap();
    session.consume_output(3).unwrap();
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
            for _ in 0..3 {
                session.request(calls::open_dir(&RemotePath::new(b"p").unwrap())).unwrap();
            }
            session.request(calls::read_dir(&decoded(b"h"))).unwrap();
            session.request(calls::read(&decoded(b"h"), 0, 9)).unwrap();
            session.request(calls::stat(&RemotePath::new(b"p").unwrap())).unwrap();
            session.take_output();
            session
        };
        let mut stream = [
            handle(0, b"h"), status(1, 4), handle(2, b"i"),
            names(3, &[b"a", b"..", b"c"]), data(4, b"123"), attrs(5, 6, 7),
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
    session.consume_output(length - 1).unwrap();
    assert!(session.receive(&attrs(0, 1, 1)).is_err());
    let mut session = start();
    session.consume_output(length).unwrap();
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
        assert_eq!(session.outstanding(), 0);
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
    assert_eq!(session.outstanding(), 0);
    assert_eq!(session.remaining_capacity(), 0);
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
    let handle = decoded(&bytes);
    session.close_abandoned(&handle).unwrap();
    assert_eq!(
        session.take_output(),
        fields().u32(0).bytes(&bytes).message(4)
    );
}

#[test]
fn cleanup_respects_slots_held_by_uncollected_handles() {
    use straumr_sftp::session::MAX_OUTSTANDING;
    let mut session = ready();
    let path = common::remote("dir");
    let handle_to_close = decoded(b"h");
    for _ in 0..MAX_OUTSTANDING {
        session.request(calls::open_dir(&path)).unwrap();
    }
    session.take_output();
    for id in 0..u32::try_from(MAX_OUTSTANDING).unwrap() {
        session.receive(&handle(id, &id.to_be_bytes())).unwrap();
        session.close_abandoned(&handle_to_close).unwrap();
    }
    assert!(matches!(
        session.close_abandoned(&handle_to_close),
        Err(Error::LimitExceeded(Limit::Cleanup))
    ));
    session.abandon_all().unwrap();
    assert_eq!(session.outstanding(), 2 * MAX_OUTSTANDING);
}
