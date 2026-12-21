//! The codec and the session, without any I/O.

mod common;

use common::{attrs, data, fields, handle, names, status, version};
use proptest::prelude::*;
use straumr_sftp::session::Session;
use straumr_sftp::wire::{
    Capability, Decoder, Extension, Limits, MAX_PACKET, Message, Reply, Request, StatVfs, init,
    open,
};
use straumr_sftp::{Attrs, Error, ExtensionRecord, Extensions, Owner, Times};

fn extensions(entries: &[(&[u8], &[u8])]) -> Extensions {
    let mut extensions = Extensions::new();
    for &(name, data) in entries {
        extensions.push(ExtensionRecord {
            name: name.to_vec(),
            data: data.to_vec(),
        });
    }
    extensions
}

fn full_attrs() -> Attrs {
    Attrs {
        size: Some(1 << 40),
        owner: Some(Owner {
            uid: 1000,
            gid: 1001,
        }),
        permissions: Some(0o100_644),
        times: Some(Times {
            accessed: 1,
            modified: 2,
        }),
        extended: extensions(&[(b"k", b"v")]),
    }
}

/// `full_attrs` as the draft lays it out.
fn full_attrs_bytes() -> Vec<u8> {
    fields()
        .u32(0x8000_000f)
        .u64(1 << 40)
        .u32(1000)
        .u32(1001)
        .u32(0o100_644)
        .u32(1)
        .u32(2)
        .u32(1)
        .bytes(b"k")
        .bytes(b"v")
        .0
}

#[test]
fn requests_have_the_layout_of_the_draft() {
    assert_eq!(init(), [0, 0, 0, 5, 1, 0, 0, 0, 3]);
    let attrs = full_attrs();
    let (p, h, to) = (b"/a".as_slice(), b"hh".as_slice(), b"/b".as_slice());
    let id = || fields().u32(7);
    let with_attrs = |mut f: common::Fields| {
        f.0.extend(full_attrs_bytes());
        f
    };
    let extended = |name: &str| id().bytes(name.as_bytes());
    let flags = open::WRITE | open::CREATE | open::EXCLUSIVE;
    let cases: Vec<(Request<'_>, Vec<u8>)> = vec![
        (
            Request::Open {
                path: p,
                flags,
                attrs: &attrs,
            },
            with_attrs(id().bytes(p).u32(0x2a)).message(3),
        ),
        (Request::Close { handle: h }, id().bytes(h).message(4)),
        (
            Request::Read {
                handle: h,
                offset: 9,
                len: 5,
            },
            id().bytes(h).u64(9).u32(5).message(5),
        ),
        (
            Request::Write {
                handle: h,
                offset: 9,
                data: b"xyz",
            },
            id().bytes(h).u64(9).bytes(b"xyz").message(6),
        ),
        (Request::Lstat { path: p }, id().bytes(p).message(7)),
        (Request::Fstat { handle: h }, id().bytes(h).message(8)),
        (
            Request::SetStat {
                path: p,
                attrs: &attrs,
            },
            with_attrs(id().bytes(p)).message(9),
        ),
        (
            Request::FsetStat {
                handle: h,
                attrs: &attrs,
            },
            with_attrs(id().bytes(h)).message(10),
        ),
        (Request::OpenDir { path: p }, id().bytes(p).message(11)),
        (Request::ReadDir { handle: h }, id().bytes(h).message(12)),
        (Request::Remove { path: p }, id().bytes(p).message(13)),
        (
            Request::Mkdir {
                path: p,
                attrs: &attrs,
            },
            with_attrs(id().bytes(p)).message(14),
        ),
        (Request::Rmdir { path: p }, id().bytes(p).message(15)),
        (Request::RealPath { path: p }, id().bytes(p).message(16)),
        (Request::Stat { path: p }, id().bytes(p).message(17)),
        (
            Request::Rename { from: p, to },
            id().bytes(p).bytes(to).message(18),
        ),
        (Request::ReadLink { path: p }, id().bytes(p).message(19)),
        (
            Request::Symlink {
                target: p,
                link: to,
            },
            id().bytes(p).bytes(to).message(20),
        ),
        (
            Request::PosixRename { from: p, to },
            extended("posix-rename@openssh.com")
                .bytes(p)
                .bytes(to)
                .message(200),
        ),
        (
            Request::HardLink { from: p, to },
            extended("hardlink@openssh.com")
                .bytes(p)
                .bytes(to)
                .message(200),
        ),
        (
            Request::Fsync { handle: h },
            extended("fsync@openssh.com").bytes(h).message(200),
        ),
        (
            Request::StatVfs { path: p },
            extended("statvfs@openssh.com").bytes(p).message(200),
        ),
        (Request::Limits, extended("limits@openssh.com").message(200)),
    ];
    for (request, expected) in cases {
        let mut out = b"before".to_vec();
        request.encode(7, &mut out).unwrap();
        assert_eq!(&out[6..], expected, "{request:?}");
    }
}

#[test]
fn a_request_that_is_too_long_leaves_no_trace() {
    let path = vec![b'a'; MAX_PACKET];
    let mut out = b"before".to_vec();
    let error = Request::Stat { path: &path }
        .encode(1, &mut out)
        .unwrap_err();
    assert!(matches!(error, Error::LimitExceeded(_)));
    assert_eq!(out, b"before");
    for path in [b"".as_slice(), b"a\0b"] {
        let error = Request::Stat { path }.encode(1, &mut out).unwrap_err();
        assert!(matches!(error, Error::InvalidPath(_)));
        assert_eq!(out, b"before");
    }
}

/// One of every message a server sends, with how it must read.
fn messages() -> Vec<(Vec<u8>, Message)> {
    let reply = |id, reply| Message::Reply { id, reply };
    let status_of = |message: &[u8]| {
        Reply::Status(straumr_sftp::wire::Status {
            code: straumr_sftp::wire::StatusCode::Failure,
            message: message.to_vec(),
        })
    };
    let mut attrs_body = fields().u32(5);
    attrs_body.0.extend(full_attrs_bytes());
    let mut name_body = fields().u32(6).u32(2).bytes(b"one").bytes(b"long");
    name_body.0.extend(full_attrs_bytes());
    let name_body = name_body.bytes(b"two").bytes(b"").u32(0);
    let name = |filename: &[u8], attrs| straumr_sftp::wire::Name {
        filename: filename.to_vec(),
        attrs,
    };
    vec![
        (
            version(&[("a@b", "1"), ("c@d", "2")]),
            Message::Version {
                version: 3,
                extensions: extensions(&[(b"a@b", b"1"), (b"c@d", b"2")]),
            },
        ),
        (
            status(1, u32::MAX),
            reply(
                1,
                Reply::Status(straumr_sftp::wire::Status {
                    code: straumr_sftp::wire::StatusCode::Other(u32::MAX),
                    message: b"text".to_vec(),
                }),
            ),
        ),
        (status(1, 4), reply(1, status_of(b"text"))),
        (
            fields().u32(1).u32(4).bytes(b"text").message(101),
            reply(1, status_of(b"text")),
        ),
        (
            fields().u32(1).u32(4).message(101),
            reply(1, status_of(b"")),
        ),
        (handle(2, b"hh"), reply(2, Reply::Handle(b"hh".to_vec()))),
        (data(3, b"bytes"), reply(3, Reply::Data(b"bytes".to_vec()))),
        (
            attrs_body.message(105),
            reply(5, Reply::Attrs(full_attrs())),
        ),
        (
            name_body.message(104),
            reply(
                6,
                Reply::Name(vec![
                    name(b"one", full_attrs()),
                    name(b"two", Attrs::default()),
                ]),
            ),
        ),
        (
            fields().u32(8).u64(9).message(201),
            reply(8, Reply::Extended(9_u64.to_be_bytes().to_vec())),
        ),
    ]
}

#[test]
fn every_message_survives_every_split() {
    for (bytes, expected) in messages() {
        for cut in 0..=bytes.len() {
            let mut decoder = Decoder::default();
            decoder.feed(&bytes[..cut]);
            let early = decoder.next_message().unwrap();
            if cut < bytes.len() {
                assert_eq!(early, None, "cut at {cut}");
                decoder.feed(&bytes[cut..]);
                assert_eq!(decoder.next_message().unwrap().as_ref(), Some(&expected));
            } else {
                assert_eq!(early.as_ref(), Some(&expected));
            }
            assert_eq!(decoder.next_message().unwrap(), None);
        }
    }
}

#[test]
fn a_stream_of_messages_reads_the_same_at_any_chunk_size() {
    let all = messages();
    let stream: Vec<u8> = all.iter().flat_map(|(bytes, _)| bytes.clone()).collect();
    let expected: Vec<Message> = all.into_iter().map(|(_, message)| message).collect();
    for size in 1..=stream.len() {
        let mut decoder = Decoder::default();
        let mut got = Vec::new();
        for chunk in stream.chunks(size) {
            decoder.feed(chunk);
            while let Some(message) = decoder.next_message().unwrap() {
                got.push(message);
            }
        }
        assert_eq!(got, expected, "chunks of {size}");
    }
}

#[test]
fn every_truncated_or_extended_message_is_an_error() {
    for (bytes, expected) in messages() {
        let body = &bytes[4..];
        for length in 0..body.len() {
            match Message::decode(&body[..length]) {
                Err(Error::Protocol(_)) => {}
                // These have optional or open-ended tails.
                Ok(
                    Message::Version { .. }
                    | Message::Reply {
                        reply: Reply::Status(_) | Reply::Extended(_),
                        ..
                    },
                ) => {}
                other => panic!("{expected:?} cut to {length}: {other:?}"),
            }
        }
        if !matches!(
            expected,
            Message::Reply {
                reply: Reply::Extended(_),
                ..
            }
        ) {
            let mut longer = body.to_vec();
            longer.push(0);
            assert!(Message::decode(&longer).is_err(), "{expected:?}");
        }
    }
}

#[test]
fn bad_lengths_are_refused_from_the_prefix_alone() {
    for length in [
        0,
        u32::try_from(MAX_PACKET).expect("MAX_PACKET fits a u32") + 1,
        u32::MAX,
    ] {
        let mut decoder = Decoder::default();
        decoder.feed(&length.to_be_bytes());
        assert!(decoder.next_message().is_err(), "{length}");
    }
    let mut decoder = Decoder::default();
    decoder.feed(
        &u32::try_from(MAX_PACKET)
            .expect("MAX_PACKET fits a u32")
            .to_be_bytes(),
    );
    assert!(decoder.next_message().unwrap().is_none());
}

#[test]
fn text_from_a_login_script_is_named_as_such() {
    let mut decoder = Decoder::default();
    decoder.feed(b"Welcome to the server\x1b[0m\n");
    let error = decoder.next_message().unwrap_err().to_string();
    assert!(
        error.contains("text instead of SFTP: Welcome to the server"),
        "{error}"
    );
    assert!(!error.contains('\x1b'));
}

#[test]
fn lying_counts_and_unknown_flags_are_errors() {
    for body in [
        // A NAME and extended attributes that promise four billion entries.
        fields().u32(1).u32(u32::MAX).message(104),
        fields().u32(1).u32(0x8000_0000).u32(u32::MAX).message(105),
        fields().u32(1).u32(0x10).message(105),
        fields().u32(1).u32(u32::MAX).message(102),
        fields().u32(1).bytes(&[0; 257]).message(102),
        fields().message(150),
        fields().u32(1).message(3),
    ] {
        assert!(Message::decode(&body[4..]).is_err(), "{body:?}");
    }
}

#[test]
fn extension_payloads_must_fit_exactly() {
    let limits = fields().u64(262_144).u64(0).u64(261_120).u64(1019).0;
    let decoded = Limits::decode(&limits).unwrap();
    assert_eq!(
        (decoded.packet, decoded.read, decoded.write, decoded.handles),
        (Some(262_144), None, Some(261_120), Some(1019))
    );
    assert!(Limits::decode(&limits[1..]).is_err());
    assert!(Limits::decode(&[limits, vec![0]].concat()).is_err());
    let vfs: Vec<u8> = (1..=11_u64).flat_map(u64::to_be_bytes).collect();
    assert_eq!(StatVfs::decode(&vfs).unwrap().available_bytes(), 10);
    assert!(StatVfs::decode(&vfs[8..]).is_err());
}

fn ready() -> Session {
    let mut session = Session::new();
    session.take_output();
    session.receive(&version(&[])).unwrap();
    session
}

#[test]
fn replies_may_come_in_any_order() {
    let mut session = ready();
    let first = session.request(&Request::Stat { path: b"a" }).unwrap();
    let second = session.request(&Request::OpenDir { path: b"b" }).unwrap();
    session.take_output();
    session.receive(&handle(1, b"h")).unwrap();
    assert_eq!(session.take_reply(first), None);
    assert_eq!(
        session.take_reply(second),
        Some(Reply::Handle(b"h".to_vec()))
    );
    assert_eq!(session.take_reply(second), None);
    session.receive(&attrs(0, 1, 2)).unwrap();
    assert!(session.take_reply(first).is_some());
    assert_eq!(session.outstanding(), 0);
}

#[test]
fn unfit_replies_end_the_session() {
    let read = Request::Read {
        handle: b"h",
        offset: 0,
        len: 4,
    };
    let open = Request::OpenDir { path: b"p" };
    let stat = Request::Stat { path: b"p" };
    let cases: Vec<(Request<'_>, Vec<u8>)> = vec![
        (stat, status(1, 2)),
        (stat, status(0, 0)),
        (stat, handle(0, b"h")),
        (open, status(0, 0)),
        (read, data(0, b"")),
        (read, data(0, b"12345")),
        (read, status(0, 0)),
        (Request::Close { handle: b"h" }, attrs(0, 1, 1)),
        (stat, version(&[])),
        (stat, [attrs(0, 1, 1), attrs(0, 1, 1)].concat()),
    ];
    for (request, reply) in cases {
        let mut session = ready();
        session.request(&request).unwrap();
        session.take_output();
        let error = session.receive(&reply).unwrap_err();
        assert!(matches!(error, Error::Protocol(_)), "{request:?}: {error}");
        assert!(!error.to_string().contains("not yet sent"));
        assert!(!session.is_usable());
        assert!(matches!(
            session.request(&request),
            Err(Error::Disconnected)
        ));
        assert!(matches!(
            session.close_abandoned(b"h"),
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
        session.request(&Request::Limits).is_err(),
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
        session.request(&Request::OpenDir { path }).unwrap();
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
        session.request(&Request::OpenDir { path: b"p" }).unwrap();
    }
    assert!(session.request(&Request::OpenDir { path: b"p" }).is_err());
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
    session.request(&Request::Stat { path: b"/a" }).unwrap();
    let whole = session.output().to_vec();
    for at in 0..whole.len() {
        assert_eq!(session.output(), &whole[at..]);
        session.consume_output(1);
    }
    assert!(session.output().is_empty());
    session.request(&Request::Stat { path: b"/a" }).unwrap();
    session.consume_output(3);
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
                session.request(&Request::OpenDir { path: b"p" }).unwrap();
            }
            session.request(&Request::ReadDir { handle: b"h" }).unwrap();
            session.request(&Request::Read { handle: b"h", offset: 0, len: 9 }).unwrap();
            session.request(&Request::Stat { path: b"p" }).unwrap();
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
        session.request(&Request::Stat { path: b"a" }).unwrap();
        session.request(&Request::Stat { path: b"b" }).unwrap();
        session
    };
    let length = start().output().len() / 2;
    let mut session = start();
    session.consume_output(length - 1);
    assert!(session.receive(&attrs(0, 1, 1)).is_err());
    let mut session = start();
    session.consume_output(length);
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
            session.request(&Request::Limits),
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
    session.request(&Request::Limits).unwrap();
}

#[test]
fn abandoned_replies_are_checked_like_any_other() {
    let short = fields().u32(0).u64(1).message(201);
    for request in [Request::StatVfs { path: b"p" }, Request::Limits] {
        let extension = request.extension().unwrap();
        let version_data = std::str::from_utf8(extension.version).unwrap();
        let mut session = Session::new();
        session.take_output();
        session
            .receive(&version(&[(extension.name, version_data)]))
            .unwrap();
        session.request(&request).unwrap();
        session.take_output();
        session.abandon_all().unwrap();
        assert!(session.receive(&short).is_err());
    }
    let mut session = ready();
    session.request(&Request::RealPath { path: b"p" }).unwrap();
    session.take_output();
    assert!(session.receive(&names(0, &[b"a", b"b"])).is_err());
}

#[test]
fn uncollected_replies_count_as_outstanding() {
    let mut session = ready();
    for id in 0..u32::try_from(straumr_sftp::session::MAX_OUTSTANDING).expect("the cap fits a u32")
    {
        session.request(&Request::Stat { path: b"p" }).unwrap();
        session.take_output();
        session.receive(&attrs(id, 1, 1)).unwrap();
    }
    assert_eq!(session.outstanding(), 0);
    assert!(session.request(&Request::Stat { path: b"p" }).is_err());
}
