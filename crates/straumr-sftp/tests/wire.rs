//! The codec and the session, without any I/O.
//!
//! The codec is compared with the bytes the draft lays out, written down here
//! with `common::Fields` and literal numbers. There is no server codec for the
//! typed messages to go through and back: a mistake made in both of its halves
//! would cancel out, and here it does not.

mod common;

use std::collections::BTreeSet;

use common::{Fields, attrs, data, fields, handle, names, status, version};
use proptest::prelude::*;
use straumr_sftp::proto::{Decoder, Extension, MAX_PACKET, Message, Reply, Request, init};
use straumr_sftp::session::{Answer, Call, Session, calls};
use straumr_sftp::{
    Attrs, Capability, Error, ExtensionRecord, Extensions, FileType, Handle, Limit, Limits, Mode,
    OpenOptions, Owner, PathPair, RemotePath, StatVfs, SymlinkTarget, Times,
};

fn decoded(bytes: &[u8]) -> Handle {
    let Message::Reply {
        reply: Reply::Handle(value),
        ..
    } = Message::decode(&handle(0, bytes)[4..]).unwrap()
    else {
        panic!("expected handle")
    };
    assert_eq!(value.as_bytes(), bytes);
    value
}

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

/// Attributes as the draft has them on the wire, which says more than
/// [`Attrs`] can: a mode has type bits, and a list of extended attributes may
/// be sent with nothing in it.
#[derive(Debug, Clone, Default)]
struct WireAttrs {
    size: Option<u64>,
    owner: Option<(u32, u32)>,
    mode: Option<u32>,
    times: Option<(u32, u32)>,
    extended: Option<Vec<(Vec<u8>, Vec<u8>)>>,
}

impl WireAttrs {
    fn full(mode: u32) -> Self {
        Self {
            size: Some(1 << 40),
            owner: Some((1000, 1001)),
            mode: Some(mode),
            times: Some((1, 2)),
            extended: Some(vec![(b"k".to_vec(), b"v".to_vec())]),
        }
    }

    /// What a client sends of these: no type bits and no empty list.
    fn sent_by_client(&self) -> Self {
        Self {
            mode: self.mode.map(|mode| mode & 0o7777),
            extended: self.extended.clone().filter(|list| !list.is_empty()),
            ..self.clone()
        }
    }

    /// Add these to `fields` as the draft lays them out.
    fn put(&self, fields: Fields) -> Fields {
        let flags = u32::from(self.size.is_some())
            | u32::from(self.owner.is_some()) << 1
            | u32::from(self.mode.is_some()) << 2
            | u32::from(self.times.is_some()) << 3
            | u32::from(self.extended.is_some()) << 31;
        let mut fields = fields.u32(flags);
        if let Some(size) = self.size {
            fields = fields.u64(size);
        }
        if let Some((uid, gid)) = self.owner {
            fields = fields.u32(uid).u32(gid);
        }
        if let Some(mode) = self.mode {
            fields = fields.u32(mode);
        }
        if let Some((accessed, modified)) = self.times {
            fields = fields.u32(accessed).u32(modified);
        }
        if let Some(list) = &self.extended {
            fields = fields.u32(u32::try_from(list.len()).unwrap());
            for (name, data) in list {
                fields = fields.bytes(name).bytes(data);
            }
        }
        fields
    }

    /// How these must read.
    fn typed(&self) -> Attrs {
        Attrs {
            size: self.size,
            owner: self.owner.map(|(uid, gid)| Owner { uid, gid }),
            permissions: self.mode.map(|mode| {
                let typed = Mode::new(mode);
                assert_eq!(typed.bits(), mode & 0o7777);
                typed
            }),
            file_type: self.mode.map(|mode| match mode & 0o170_000 {
                0o100_000 => FileType::Regular,
                0o040_000 => FileType::Directory,
                0o120_000 => FileType::Symlink,
                other => FileType::Other(other),
            }),
            times: self
                .times
                .map(|(accessed, modified)| Times { accessed, modified }),
            extended: records(self.extended.as_deref().unwrap_or_default()),
        }
    }
}

fn records(list: &[(Vec<u8>, Vec<u8>)]) -> Extensions {
    let mut extensions = Extensions::new();
    for (name, data) in list {
        extensions.push(ExtensionRecord {
            name: name.clone(),
            data: data.clone(),
        });
    }
    extensions
}

/// What the requests of one case are made from.
#[derive(Debug, Clone)]
struct Operands {
    id: u32,
    path: Vec<u8>,
    to: Vec<u8>,
    target: Vec<u8>,
    handle: Vec<u8>,
    offset: u64,
    len: u32,
    data: Vec<u8>,
    /// The options, and the flags they stand for.
    options: (OpenOptions, u32),
    attrs: WireAttrs,
    /// Set in the attributes, but never sent.
    file_type: Option<FileType>,
}

/// Encode every request there is from these operands and compare each with the
/// layout of the draft, or with that of OpenSSH for its extensions and for the
/// order of the paths in SYMLINK.
fn check_requests(operands: &Operands) {
    let path = &RemotePath::new(&operands.path).unwrap();
    let to = &RemotePath::new(&operands.to).unwrap();
    let target = &SymlinkTarget::new(&operands.target).unwrap();
    let handle = &decoded(&operands.handle);
    let (offset, len, data) = (operands.offset, operands.len, operands.data.as_slice());
    let (options, flags) = operands.options;
    let attrs = &Attrs {
        file_type: operands.file_type,
        ..operands.attrs.typed()
    };
    let pair = PathPair { from: path, to };

    let id = || fields().u32(operands.id);
    let on_path = || id().bytes(&operands.path);
    let on_handle = || id().bytes(&operands.handle);
    let with_attrs = |fields| operands.attrs.sent_by_client().put(fields);
    let extended = |name: &[u8]| id().bytes(name);
    let cases = [
        (
            Request::Open {
                path,
                options,
                attrs,
            },
            with_attrs(on_path().u32(flags)).message(3),
        ),
        (Request::Close { handle }, on_handle().message(4)),
        (
            Request::Read {
                handle,
                offset,
                len,
            },
            on_handle().u64(offset).u32(len).message(5),
        ),
        (
            Request::Write {
                handle,
                offset,
                data,
            },
            on_handle().u64(offset).bytes(data).message(6),
        ),
        (Request::Lstat { path }, on_path().message(7)),
        (Request::Fstat { handle }, on_handle().message(8)),
        (
            Request::SetStat { path, attrs },
            with_attrs(on_path()).message(9),
        ),
        (
            Request::FsetStat { handle, attrs },
            with_attrs(on_handle()).message(10),
        ),
        (Request::OpenDir { path }, on_path().message(11)),
        (Request::ReadDir { handle }, on_handle().message(12)),
        (Request::Remove { path }, on_path().message(13)),
        (
            Request::Mkdir { path, attrs },
            with_attrs(on_path()).message(14),
        ),
        (Request::Rmdir { path }, on_path().message(15)),
        (Request::RealPath { path }, on_path().message(16)),
        (Request::Stat { path }, on_path().message(17)),
        (
            Request::Rename(pair),
            on_path().bytes(&operands.to).message(18),
        ),
        (Request::ReadLink { path }, on_path().message(19)),
        (
            Request::Symlink { target, link: to },
            id().bytes(&operands.target).bytes(&operands.to).message(20),
        ),
        (
            Request::PosixRename(pair),
            extended(b"posix-rename@openssh.com")
                .bytes(&operands.path)
                .bytes(&operands.to)
                .message(200),
        ),
        (
            Request::HardLink(pair),
            extended(b"hardlink@openssh.com")
                .bytes(&operands.path)
                .bytes(&operands.to)
                .message(200),
        ),
        (
            Request::Fsync { handle },
            extended(b"fsync@openssh.com")
                .bytes(&operands.handle)
                .message(200),
        ),
        (
            Request::StatVfs { path },
            extended(b"statvfs@openssh.com")
                .bytes(&operands.path)
                .message(200),
        ),
        (
            Request::Limits,
            extended(b"limits@openssh.com").message(200),
        ),
    ];
    // What tells the operations apart must do so whatever the operands are.
    let mut operations = BTreeSet::new();
    for (request, expected) in &cases {
        let mut out = b"before".to_vec();
        request.encode(operands.id, &mut out).unwrap();
        assert_eq!(
            out,
            [b"before", expected.as_slice()].concat(),
            "{request:?}"
        );
        let (kind, body) = (out[10], &out[15..]);
        let name = if kind == 200 {
            common::split(body).0
        } else {
            &[]
        };
        assert!(operations.insert((kind, name.to_vec())), "{request:?}");
    }
}

#[test]
fn requests_have_the_layout_of_the_draft() {
    assert_eq!(init(), [0, 0, 0, 5, 1, 0, 0, 0, 3]);
    check_requests(&Operands {
        id: 7,
        path: b"/a".to_vec(),
        to: b"/b".to_vec(),
        target: b"../c".to_vec(),
        handle: b"hh".to_vec(),
        offset: 9,
        len: 5,
        data: b"xyz".to_vec(),
        options: (OpenOptions::write().create_new(), 0x2a),
        attrs: WireAttrs::full(0o100_644),
        file_type: Some(FileType::Directory),
    });
}

#[test]
fn write_accepts_a_full_packet_and_rejects_one_extra_byte() {
    let handle = decoded(b"h");
    let data = vec![0; MAX_PACKET];
    let fit = MAX_PACKET - 22;
    let mut out = b"before".to_vec();
    Request::Write {
        handle: &handle,
        offset: 0,
        data: &data[..fit],
    }
    .encode(1, &mut out)
    .unwrap();
    assert_eq!(out.len(), 6 + 4 + MAX_PACKET);

    let before = out.clone();
    let error = Request::Write {
        handle: &handle,
        offset: 0,
        data: &data[..fit + 1],
    }
    .encode(2, &mut out)
    .unwrap_err();
    assert!(matches!(error, Error::LimitExceeded(Limit::RequestTooLong)));
    assert_eq!(out, before);
}

#[test]
fn a_request_that_is_too_long_leaves_no_trace() {
    let path = RemotePath::new(vec![b'a'; MAX_PACKET]).unwrap();
    let mut out = b"before".to_vec();
    let error = Request::Stat { path: &path }
        .encode(1, &mut out)
        .unwrap_err();
    assert!(matches!(error, Error::LimitExceeded(Limit::RequestTooLong)));
    assert_eq!(out, b"before");
    for path in [b"".as_slice(), b"a\0b"] {
        let error = RemotePath::new(path).unwrap_err();
        assert!(matches!(error, Error::InvalidPath(_)));
        assert_eq!(out, b"before");
    }
}

/// One of every message a server sends, how it must read, and the lengths to
/// which its body, type included, may be cut and still be a message.
fn messages() -> Vec<(Vec<u8>, Message, Vec<usize>)> {
    let reply = |id, reply| Message::Reply { id, reply };
    let status_of = |message: &[u8]| {
        Reply::Status(straumr_sftp::proto::Status {
            code: straumr_sftp::proto::StatusCode::Failure,
            message: message.to_vec(),
        })
    };
    let full = WireAttrs::full(0o100_644);
    let attrs_body = full.put(fields().u32(5));
    let name_body = full
        .put(fields().u32(6).u32(2).bytes(b"one").bytes(b"long"))
        .bytes(b"two")
        .bytes(b"")
        .u32(0);
    let name = |filename: &[u8], attrs| straumr_sftp::proto::Name {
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
            vec![5, 17],
        ),
        (
            status(1, u32::MAX),
            reply(
                1,
                Reply::Status(straumr_sftp::proto::Status {
                    code: straumr_sftp::proto::StatusCode::Other(u32::MAX),
                    message: b"text".to_vec(),
                }),
            ),
            vec![9, 17],
        ),
        (status(1, 4), reply(1, status_of(b"text")), vec![9, 17]),
        (
            fields().u32(1).u32(4).bytes(b"text").message(101),
            reply(1, status_of(b"text")),
            vec![9],
        ),
        (
            fields().u32(1).u32(4).message(101),
            reply(1, status_of(b"")),
            vec![],
        ),
        (
            handle(2, b"hh"),
            reply(2, Reply::Handle(decoded(b"hh"))),
            vec![],
        ),
        (
            data(3, b"bytes"),
            reply(3, Reply::Data(b"bytes".to_vec())),
            vec![],
        ),
        (
            attrs_body.message(105),
            reply(5, Reply::Attrs(full.typed())),
            vec![],
        ),
        (
            name_body.message(104),
            reply(
                6,
                Reply::Name(vec![
                    name(b"one", full.typed()),
                    name(b"two", Attrs::default()),
                ]),
            ),
            vec![],
        ),
        (
            fields().u32(8).u64(9).message(201),
            reply(8, Reply::Extended(9_u64.to_be_bytes().to_vec())),
            (5..13).collect(),
        ),
    ]
}

/// Feed these messages to a decoder in chunks of the given sizes. Each must
/// come out as soon as its last byte is in, taking no byte more than its own.
fn deliver(messages: &[(Vec<u8>, Message)], sizes: impl IntoIterator<Item = usize>) {
    let stream: Vec<u8> = messages.iter().flat_map(|(b, _)| b.clone()).collect();
    let mut end = 0;
    let mut expected = messages
        .iter()
        .map(|(bytes, message)| {
            end += bytes.len();
            (end, message)
        })
        .peekable();
    let mut decoder = Decoder::default();
    let mut fed = 0;
    for size in sizes {
        let chunk = &stream[fed..];
        let mut input = &chunk[..size.min(chunk.len())];
        fed += input.len();
        while let Some(message) = decoder.next_message(&mut input).unwrap() {
            let (end, expected) = expected.next().unwrap();
            assert_eq!(&message, expected);
            assert_eq!(fed - input.len(), end, "bytes used");
        }
        assert!(input.is_empty(), "bytes dropped at {fed}");
        assert!(
            expected.peek().is_none_or(|&(end, _)| end > fed),
            "a message is held back at {fed}"
        );
        assert_eq!(decoder.next_message(&mut &[][..]).unwrap(), None);
        if fed == stream.len() {
            assert!(expected.next().is_none());
            return;
        }
    }
    panic!("the sizes end at {fed} of {}", stream.len());
}

#[test]
fn every_message_survives_every_split() {
    // The message after it shows a body that took too much or too little.
    let next = Message::Reply {
        id: 9,
        reply: Reply::Data(b"next".to_vec()),
    };
    for (bytes, expected, _) in messages() {
        let pair = [(bytes, expected), (data(9, b"next"), next.clone())];
        for cut in 0..=pair[0].0.len() + pair[1].0.len() {
            deliver(&pair, [cut, usize::MAX]);
        }
    }
}

#[test]
fn a_stream_of_messages_reads_the_same_at_any_chunk_size() {
    let all: Vec<_> = messages().into_iter().map(|(b, m, _)| (b, m)).collect();
    let length = all.iter().map(|(bytes, _)| bytes.len()).sum();
    for size in 1..=length {
        deliver(&all, std::iter::repeat(size));
    }
}

#[test]
fn every_truncated_or_extended_message_is_an_error() {
    for (bytes, expected, shorter) in messages() {
        let body = &bytes[4..];
        for length in 0..body.len() {
            match Message::decode(&body[..length]) {
                Err(Error::Protocol { .. }) => assert!(
                    !shorter.contains(&length),
                    "{expected:?} may be cut to {length}"
                ),
                Ok(_) if shorter.contains(&length) => {}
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
    let most = u32::try_from(MAX_PACKET).expect("MAX_PACKET fits a u32");
    for length in [0, most + 1, u32::MAX] {
        let mut decoder = Decoder::default();
        let error = decoder.next_message(&mut &length.to_be_bytes()[..]);
        assert!(matches!(error, Err(Error::Protocol { .. })), "{length}");
    }
    for length in [1, most] {
        let mut decoder = Decoder::default();
        let message = decoder.next_message(&mut &length.to_be_bytes()[..]);
        assert_eq!(message.unwrap(), None, "{length}");
    }
}

/// After an error no later bytes may be read as a message.
#[test]
fn a_decoder_that_failed_stays_failed() {
    let good = data(1, b"good");
    let surplus = fields().u32(1).bytes(b"data").u32(0).message(103);
    for bad in [&[0; 4][..], &[0xff; 4], b"Welcome", &surplus] {
        for cut in 0..=bad.len() {
            let mut decoder = Decoder::default();
            let error = [&bad[..cut], &bad[cut..]].into_iter().find_map(|mut part| {
                match decoder.next_message(&mut part) {
                    Ok(None) => None,
                    other => Some(other),
                }
            });
            assert!(
                matches!(error, Some(Err(Error::Protocol { .. }))),
                "{bad:?} cut at {cut}: {error:?}"
            );
            for mut later in [&good[..], &[], &good] {
                assert!(matches!(
                    decoder.next_message(&mut later),
                    Err(Error::Disconnected)
                ));
            }
        }
    }
}

#[test]
fn text_from_a_login_script_is_named_as_such() {
    let banner = [b"Welcome to the server\x1b[0m\n", [b'a'; 120].as_slice()].concat();
    let quoted = |parts: &[&[u8]]| {
        let mut decoder = Decoder::default();
        for mut part in parts.iter().copied() {
            loop {
                match decoder.next_message(&mut part) {
                    Ok(Some(_)) => {}
                    Ok(None) => break,
                    Err(error) => return error.to_string(),
                }
            }
        }
        panic!("the text was accepted")
    };
    let error = quoted(&[&banner]);
    assert!(
        error.contains("text instead of SFTP: Welcome to the server"),
        "{error}"
    );
    assert!(!error.contains('\x1b'));
    // 120 bytes are quoted, the first 26 of them not an `a`.
    assert!(error.ends_with(&"a".repeat(94)), "{error}");
    assert!(!error.ends_with(&"a".repeat(95)), "{error}");
    for cut in 1..4 {
        assert_eq!(quoted(&[&banner[..cut], &banner[cut..]]), error);
    }
    assert_eq!(
        quoted(&[&[data(1, b"good"), banner.clone()].concat()]),
        error
    );
    // The error does not wait for more to quote.
    assert!(quoted(&[&banner[..4]]).ends_with("SFTP: Welc"));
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

fn blob() -> impl Strategy<Value = Vec<u8>> {
    proptest::collection::vec(any::<u8>(), 0..40)
}

fn path_bytes() -> impl Strategy<Value = Vec<u8>> {
    proptest::collection::vec(1_u8.., 1..40)
}

fn handle_bytes() -> impl Strategy<Value = Vec<u8>> {
    proptest::collection::vec(any::<u8>(), 0..=256)
}

/// Extension records, among them ones that share a name.
fn record_list() -> impl Strategy<Value = Vec<(Vec<u8>, Vec<u8>)>> {
    let name = prop_oneof![blob(), Just(b"same".to_vec())];
    proptest::collection::vec((name, blob()), 0..4)
}

fn wire_attrs() -> impl Strategy<Value = WireAttrs> {
    let extended = proptest::option::of(record_list());
    (
        any::<[Option<u32>; 3]>(),
        any::<[u32; 2]>(),
        any::<Option<u64>>(),
        extended,
    )
        .prop_map(
            |([uid, mode, accessed], [gid, modified], size, extended)| WireAttrs {
                size,
                owner: uid.map(|uid| (uid, gid)),
                mode,
                times: accessed.map(|accessed| (accessed, modified)),
                extended,
            },
        )
}

/// Options built in any order, and the flags they stand for.
fn open_options() -> impl Strategy<Value = (OpenOptions, u32)> {
    let steps = proptest::collection::vec(0_u8..4, 0..5);
    (0_u8..3, steps).prop_map(|(access, steps)| {
        let mut options = match access {
            0 => OpenOptions::read(),
            1 => OpenOptions::write(),
            _ => OpenOptions::read_write(),
        };
        for step in &steps {
            options = match step {
                0 => options.append(),
                1 => options.create(),
                2 => options.truncate(),
                _ => options.create_new(),
            };
        }
        let (read, write) = (access != 1, access != 0 || !steps.is_empty());
        let (append, exclusive) = (steps.contains(&0), steps.contains(&3));
        let creates = steps.iter().any(|&step| step != 0);
        let truncate = steps.contains(&2) && !exclusive;
        let flags = [read, write, append, creates, truncate, exclusive];
        let flags = (0..).zip(flags).map(|(bit, set)| u32::from(set) << bit);
        (options, flags.sum())
    })
}

fn operands() -> impl Strategy<Value = Operands> {
    let file_type = prop_oneof![
        Just(None),
        Just(Some(FileType::Regular)),
        Just(Some(FileType::Directory)),
        Just(Some(FileType::Symlink)),
        any::<u32>().prop_map(|bits| Some(FileType::Other(bits))),
    ];
    let paths = (path_bytes(), path_bytes(), path_bytes(), handle_bytes());
    let numbers = (any::<u32>(), any::<u64>(), any::<u32>(), blob());
    (paths, numbers, open_options(), wire_attrs(), file_type).prop_map(
        |((path, to, target, handle), (id, offset, len, data), options, attrs, file_type)| {
            Operands {
                id,
                path,
                to,
                target,
                handle,
                offset,
                len,
                data,
                options,
                attrs,
                file_type,
            }
        },
    )
}

/// Any message a server may send, and how it must read. Both sides are made
/// from the fields on the wire, since a [`Message`] no longer shows what the
/// decoder drops: a listing's long names, a status's language, type bits.
fn server_message() -> impl Strategy<Value = (Vec<u8>, Message)> {
    let status_code = prop_oneof![0_u32..=8, any::<u32>()];
    let status = (status_code, blob(), blob(), 0..3).prop_map(|(raw, text, language, strings)| {
        use straumr_sftp::proto::{Status, StatusCode as S};
        let code = match raw {
            0 => S::Ok,
            1 => S::Eof,
            2 => S::NoSuchFile,
            3 => S::PermissionDenied,
            4 => S::Failure,
            5 => S::BadMessage,
            6 => S::NoConnection,
            7 => S::ConnectionLost,
            8 => S::OpUnsupported,
            other => S::Other(other),
        };
        let mut body = fields().u32(raw);
        if strings > 0 {
            body = body.bytes(&text);
        }
        if strings > 1 {
            body = body.bytes(&language);
        }
        let message = if strings > 0 { text } else { Vec::new() };
        (101, body, Reply::Status(Status { code, message }))
    });
    let handle = handle_bytes()
        .prop_map(|bytes| (102, fields().bytes(&bytes), Reply::Handle(decoded(&bytes))));
    let data = proptest::collection::vec(any::<u8>(), 0..2000)
        .prop_map(|bytes| (103, fields().bytes(&bytes), Reply::Data(bytes)));
    let names = proptest::collection::vec((blob(), blob(), wire_attrs()), 0..4).prop_map(|list| {
        let mut body = fields().u32(u32::try_from(list.len()).unwrap());
        let mut names = Vec::new();
        for (filename, long, attrs) in list {
            body = attrs.put(body.bytes(&filename).bytes(&long));
            names.push(straumr_sftp::proto::Name {
                filename,
                attrs: attrs.typed(),
            });
        }
        (104, body, Reply::Name(names))
    });
    let attrs =
        wire_attrs().prop_map(|attrs| (105, attrs.put(fields()), Reply::Attrs(attrs.typed())));
    let extended = blob().prop_map(|tail| (201, Fields(tail.clone()), Reply::Extended(tail)));
    let reply = (
        any::<u32>(),
        prop_oneof![status, handle, data, names, attrs, extended],
    )
        .prop_map(|(id, (kind, body, reply))| {
            let mut whole = fields().u32(id);
            whole.0.extend(body.0);
            (whole.message(kind), Message::Reply { id, reply })
        });
    let version = (any::<u32>(), record_list()).prop_map(|(version, list)| {
        let mut body = fields().u32(version);
        for (name, data) in &list {
            body = body.bytes(name).bytes(data);
        }
        let extensions = records(&list);
        (
            body.message(2),
            Message::Version {
                version,
                extensions,
            },
        )
    });
    prop_oneof![1 => version, 6 => reply]
}

proptest! {
    #[test]
    fn requests_have_the_layout_of_the_draft_whatever_they_hold(operands in operands()) {
        check_requests(&operands);
    }

    #[test]
    fn server_messages_read_as_laid_out_in_any_chunks(
        messages in proptest::collection::vec(server_message(), 1..6),
        sizes in proptest::collection::vec(prop_oneof![1_usize..8, 1_usize..1500], 1..12),
    ) {
        deliver(&messages, sizes.iter().copied().cycle());
    }

    #[test]
    fn extension_payloads_read_field_by_field(
        limits in any::<[Option<std::num::NonZeroU64>; 4]>(),
        vfs in any::<[u64; 11]>(),
    ) {
        let limits = limits.map(|limit| limit.map(std::num::NonZeroU64::get));
        let [packet, read, write, handles] = limits;
        // Zero stands for a limit that is not stated.
        let payload = limits.map(|limit| limit.unwrap_or(0).to_be_bytes()).concat();
        prop_assert_eq!(
            Limits::decode(&payload).unwrap(),
            Limits { packet, read, write, handles }
        );
        for length in 0..payload.len() {
            prop_assert!(Limits::decode(&payload[..length]).is_err());
        }
        prop_assert!(Limits::decode(&[payload.as_slice(), &[0]].concat()).is_err());

        let payload = vfs.map(u64::to_be_bytes).concat();
        prop_assert_eq!(
            StatVfs::decode(&payload).unwrap(),
            StatVfs {
                block_size: vfs[0],
                fragment_size: vfs[1],
                blocks: vfs[2],
                blocks_free: vfs[3],
                blocks_available: vfs[4],
                files: vfs[5],
                files_free: vfs[6],
                files_available: vfs[7],
                filesystem_id: vfs[8],
                flags: vfs[9],
                max_name_length: vfs[10],
            }
        );
        for length in 0..payload.len() {
            prop_assert!(StatVfs::decode(&payload[..length]).is_err());
        }
        prop_assert!(StatVfs::decode(&[payload.as_slice(), &[0]].concat()).is_err());
    }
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
    assert_eq!(answer, Answer::Data(secret.to_vec()));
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
    assert_eq!(check(calls::read(&file, 1, 2), &data(0, b"ab")), b"ab");
    for call in [calls::read_link(&p), calls::real_path(&p)] {
        assert_eq!(check(call, &names(0, &[b"abc"])), b"abc");
    }
    assert_eq!(
        check(calls::read_dir(&file), &names(0, &[b"a", b"b"])).len(),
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
    for at in 0..whole.len() {
        assert_eq!(session.output(), &whole[at..]);
        session.consume_output(1);
    }
    assert!(session.output().is_empty());
    session
        .request(calls::stat(&RemotePath::new(b"/a").unwrap()))
        .unwrap();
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
    assert!(
        session
            .request(calls::stat(&RemotePath::new(b"p").unwrap()))
            .is_err()
    );
}

#[test]
fn open_options_supply_the_required_access_and_creation_bits() {
    let path = common::remote("f");
    let attrs = Attrs::with_permissions(Mode::new(0o047755));
    assert_eq!(attrs.permissions.unwrap().bits(), 0o7755);
    for (options, flags) in [
        (OpenOptions::read(), 0x01),
        (OpenOptions::write(), 0x02),
        (OpenOptions::read_write(), 0x03),
        (OpenOptions::read().append(), 0x07),
        (OpenOptions::write().create(), 0x0a),
        (OpenOptions::write().truncate(), 0x1a),
        (OpenOptions::read().create_new(), 0x2b),
        (OpenOptions::write().truncate().create_new(), 0x2a),
        (OpenOptions::write().create_new().truncate(), 0x2a),
    ] {
        let mut packet = Vec::new();
        Request::Open {
            path: &path,
            options,
            attrs: &attrs,
        }
        .encode(9, &mut packet)
        .unwrap();
        assert_eq!(
            packet,
            fields()
                .u32(9)
                .bytes(b"f")
                .u32(flags)
                .u32(4)
                .u32(0o7755)
                .message(3)
        );
    }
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
fn paths_keep_exact_bytes_and_share_the_same_component_rules() {
    let path = common::remote("//root///a/./b/");
    assert_eq!(
        path.ancestors().collect::<Vec<_>>(),
        [
            "//root///a/./b/",
            "//root///a/.",
            "//root///a",
            "//root",
            "//"
        ]
        .map(common::remote)
    );
    for path in ["/", "a/", "../.", "a/.."] {
        assert_eq!(common::remote(path).file_name(), None);
    }
    assert_eq!(common::remote("file").parent(), None);
    let path = RemotePath::new(b"dir/\xff\n").unwrap();
    assert_eq!(path.file_name(), Some(&b"\xff\n"[..]));
    assert!(!path.to_string().contains(char::is_control));
    let target = SymlinkTarget::new(b"../broken/\xff").unwrap();
    assert_eq!(target.as_bytes(), b"../broken/\xff");
}

#[test]
fn decoding_a_body_respects_the_same_packet_limit_as_the_stream() {
    let full = data(1, &vec![0; MAX_PACKET - 9]);
    assert!(Message::decode(&full[4..]).is_ok());
    let too_long = data(1, &vec![0; MAX_PACKET - 8]);
    assert!(matches!(
        Message::decode(&too_long[4..]),
        Err(Error::Protocol {
            violation: straumr_sftp::Violation::MessageLength(_),
            ..
        })
    ));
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
