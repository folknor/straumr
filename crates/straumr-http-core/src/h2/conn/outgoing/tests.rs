use super::super::{
    AfterHeaders, Client, ClientConn, Config, Connection, RequestMarks, ResponsePlan, Role, Scheme,
    SendProgress, Server, ServerConn,
};
use super::*;
use crate::h2::frame::{self, Decoded, Frame, Parameter};
use crate::h2::hpack::{Decoder, HeaderList};
use crate::h2::tests::{initial_decoder, sid};
use crate::status;

fn plain(name: &'static [u8], value: &'static [u8]) -> HeaderField<'static> {
    HeaderField::new(name, value)
}

fn get<'a>(fields: &'a [HeaderField<'a>]) -> RequestParts<'a> {
    RequestParts {
        target: crate::h2::conn::RequestTarget::origin(
            crate::Method::GET,
            Scheme::Https,
            crate::Authority::parse("a.example").unwrap(),
            crate::OriginForm::parse("/").unwrap(),
        )
        .unwrap(),
        fields,
        marks: RequestMarks::default(),
    }
}

/// Feeds `wire`, and drops the events and what is written in answer.
fn feed<R: Role>(conn: &mut Connection<R>, wire: &[u8]) {
    assert_eq!(conn.feed(wire), wire.len());
    while conn.poll().unwrap().is_some() {}
    conn.consume_output(conn.output().len()).unwrap();
}

fn settings<R: Role>(conn: &mut Connection<R>, params: &[Parameter]) {
    let mut wire = vec![];
    frame::settings_frame(params, frame::DEFAULT_MAX_FRAME_SIZE, &mut wire).unwrap();
    feed(conn, &wire);
}

/// The peer empties its table and then allows 100 bytes, both of which the
/// next block has to say first.
fn resize<R: Role>(conn: &mut Connection<R>) {
    let size = Parameter::HeaderTableSize;
    settings(conn, &[size(0), size(100)]);
}

/// The two size updates [`resize`] leaves waiting.
const RESIZED: &[u8] = b"\x20\x3f\x45";

fn client() -> ClientConn {
    let mut conn = Connection::<Client>::new(Config::new());
    settings(&mut conn, &[]);
    conn
}

/// A server with streams 1, 3, 5 and 7 open and nothing sent on them.
fn server() -> ServerConn {
    let mut conn = Connection::<Server>::new(Config::new());
    let mut wire = crate::H2_PREFACE.to_vec();
    frame::settings_frame(&[], frame::DEFAULT_MAX_FRAME_SIZE, &mut wire).unwrap();
    // Independent HPACK input. Static GET, https and / followed by a
    // literal :authority without indexing so all four blocks stand alone.
    let block = b"\x82\x87\x84\x01\x09a.example";
    for stream in [1, 3, 5, 7] {
        frame::encode(
            &Frame::Headers {
                stream: sid(stream),
                end_stream: true,
                end_headers: true,
                priority: None,
                fragment: block,
                padding: None,
            },
            frame::DEFAULT_MAX_FRAME_SIZE,
            &mut wire,
        )
        .unwrap();
    }
    feed(&mut conn, &wire);
    assert_eq!(conn.open_streams(), 4);
    conn
}

/// Takes the output, which is one whole `HEADERS` frame: its field block and
/// whether it ends the stream.
fn sent<R: Role>(conn: &mut Connection<R>) -> (Vec<u8>, bool) {
    let out = conn.output().to_vec();
    conn.consume_output(out.len()).unwrap();
    let Decoded::Frame {
        frame:
            Frame::Headers {
                end_stream,
                end_headers: true,
                fragment,
                ..
            },
        len,
    } = frame::decode(&out, frame::DEFAULT_MAX_FRAME_SIZE).unwrap()
    else {
        panic!("not a HEADERS frame: {out:?}")
    };
    assert_eq!(len, out.len());
    (fragment.to_vec(), end_stream)
}

fn decode(decoder: &mut Decoder, block: &[u8]) -> HeaderList {
    let mut list = HeaderList::new(4096);
    decoder.decode(block, &mut list).unwrap();
    list
}

/// Runs `refused` on one of two equal connections, then `valid` on both,
/// twice. What the first sends must not show that anything was refused, with
/// table size updates waiting and with a table still full of entries.
fn refusal_leaves_no_trace<R: Role>(
    open: impl Fn() -> Connection<R>,
    refused: impl Fn(&mut Connection<R>),
    valid: impl Fn(&mut Connection<R>, u32),
) {
    for resized in [false, true] {
        let mut conns = [open(), open()];
        let mut peer = initial_decoder();
        let mut both = |conns: &mut [Connection<R>; 2], round| {
            conns.iter_mut().for_each(|conn| valid(conn, round));
            assert_eq!(conns[0].output(), conns[1].output(), "round {round}");
            let [block, _] = conns.each_mut().map(|conn| sent(conn).0);
            let list = decode(&mut peer, &block);
            assert_eq!(list.complete().unwrap().get("x-a"), Some(&b"1"[..]));
            assert_eq!(peer.table_size(), conns[0].out.encoder.table_size());
            // "x-a: 1" is small enough for the resized table too, so a
            // refused section that had begun encoding would have left it.
            assert!(peer.table_size() >= 36);
            block
        };
        let _ = both(&mut conns, 0);
        if resized {
            conns.iter_mut().for_each(resize);
        }

        let table = conns[0].out.encoder.table_size();
        assert_eq!(table == 0, resized);
        conns[0].write_frame(&Frame::Ping {
            ack: true,
            payload: [7; 8],
        });
        let queued = conns[0].output().to_vec();
        refused(&mut conns[0]);
        assert_eq!(conns[0].output(), queued);
        assert_eq!(conns[0].out.encoder.table_size(), table);
        conns[0].consume_output(queued.len()).unwrap();

        assert_eq!(both(&mut conns, 1).starts_with(RESIZED), resized);
        assert!(!both(&mut conns, 2).starts_with(RESIZED));
    }
}

#[test]
fn a_refused_request_leaves_no_trace() {
    refusal_leaves_no_trace(
        client,
        |conn| {
            let bad = [plain(b"x-a", b"1"), plain(b"a b", b"1")];
            assert_eq!(
                conn.send_request(&get(&bad), AfterHeaders::End),
                Err(SendError::Field(
                    crate::FieldSection::Request.field(1),
                    Malformed::FieldName
                ))
            );
            let body = [plain(b"x-a", b"1"), plain(b"content-length", b"3")];
            assert_eq!(
                conn.send_request(&get(&body), AfterHeaders::End),
                Err(SendError::PrematureEnd)
            );
            let bad = [plain(b"x-a", b"1"), plain(b"a", b"\x01")];
            let marked = RequestParts {
                marks: ALL,
                ..get(&bad)
            };
            assert_eq!(
                conn.send_request(&marked, AfterHeaders::End),
                Err(SendError::Field(
                    crate::FieldSection::Request.field(1),
                    Malformed::FieldValue
                ))
            );
        },
        |conn, _| {
            let _ = conn
                .send_request(&get(&[plain(b"x-a", b"1")]), AfterHeaders::End)
                .unwrap();
        },
    );
}

#[test]
fn a_refused_response_leaves_no_trace() {
    refusal_leaves_no_trace(
        server,
        |conn| {
            let bad = [plain(b"x-a", b"1"), plain(b"a b", b"1")];
            assert_eq!(
                conn.send_headers(sid(3), status::OK, &bad, AfterHeaders::End),
                Err(SendError::Field(
                    crate::FieldSection::Response.field(1),
                    Malformed::FieldName
                ))
            );
            let body = [plain(b"x-a", b"1"), plain(b"content-length", b"3")];
            assert_eq!(
                conn.send_headers(sid(3), status::OK, &body, AfterHeaders::End),
                Err(SendError::PrematureEnd)
            );
            assert_eq!(
                conn.send_headers(sid(3), status::RESET_CONTENT, &body, AfterHeaders::More),
                Err(SendError::BodyForbidden)
            );
            let marked = StatusField {
                status: status::EARLY_HINTS,
                sensitive: true,
            };
            let bad = [plain(b"x-a", b"1"), plain(b"a", b"\x01")];
            assert_eq!(
                conn.send_headers(sid(3), marked, &bad, AfterHeaders::More),
                Err(SendError::Field(
                    crate::FieldSection::Response.field(1),
                    Malformed::FieldValue
                ))
            );
        },
        |conn, round| {
            let stream = sid(1 + 2 * round);
            assert_eq!(
                conn.send_headers(
                    stream,
                    status::OK,
                    &[plain(b"x-a", b"1")],
                    AfterHeaders::End
                ),
                Ok(ResponsePlan::Ended)
            );
        },
    );
}

#[test]
fn a_zero_length_still_leaves_room_for_trailers() {
    let mut conn = server();
    let length = [plain(b"content-length", b"0")];
    assert_eq!(
        conn.send_headers(sid(1), status::OK, &length, AfterHeaders::More),
        Ok(ResponsePlan::Body)
    );
    assert!(!sent(&mut conn).1);
    conn.send_trailers(sid(1), &[plain(b"x-sum", b"0")])
        .unwrap();
    assert!(sent(&mut conn).1);
    assert_eq!(
        conn.send_headers(sid(3), status::OK, &length, AfterHeaders::End),
        Ok(ResponsePlan::Ended)
    );
    assert!(sent(&mut conn).1);
}

#[test]
fn refused_trailers_leave_no_trace() {
    let open = || {
        let mut conn = server();
        for stream in [1, 3, 5] {
            assert_eq!(
                conn.send_headers(sid(stream), status::OK, &[], AfterHeaders::More),
                Ok(ResponsePlan::Body)
            );
        }
        conn.consume_output(conn.output().len()).unwrap();
        conn
    };
    refusal_leaves_no_trace(
        open,
        |conn| {
            let bad = [plain(b"x-a", b"1"), plain(b"vary", b"x")];
            assert_eq!(
                conn.send_trailers(sid(3), &bad),
                Err(SendError::Field(
                    crate::FieldSection::Trailers.field(1),
                    Malformed::ForbiddenTrailer
                ))
            );
            let bad = [plain(b"x-a", b"1"), plain(b"a", b"\x7f")];
            assert_eq!(
                conn.send_trailers(sid(3), &bad),
                Err(SendError::Field(
                    crate::FieldSection::Trailers.field(1),
                    Malformed::FieldValue
                ))
            );
        },
        |conn, round| {
            let stream = sid(1 + 2 * round);
            conn.send_trailers(stream, &[plain(b"x-a", b"1")]).unwrap();
        },
    );
}

/// RFC 9110 section 15.3.6 lets a server put no content in a 205, so its head
/// ends the stream, as that of a 204 does. It may say that it is empty.
/// `HEAD` is told what `GET` would be, and a successful `CONNECT` opens a
/// tunnel, whose bytes are no content.
#[test]
fn a_205_ends_its_stream_unless_it_opens_a_tunnel() {
    let section = |method, fields: &[HeaderField<'_>], end| {
        Section::response(method, status::RESET_CONTENT.into(), fields, end)
            .map(|(section, framing)| (section.end_stream(), framing))
    };
    let length = |n: &'static [u8]| [plain(b"content-length", n)];
    for end in [false, true] {
        for method in [Kind::Get, Kind::Head, Kind::Other] {
            for fields in [&[][..], &length(b"0")] {
                assert_eq!(
                    section(method, fields, end),
                    Ok((true, ResponseFraming::Empty))
                );
            }
            assert_eq!(
                section(method, &length(b"5"), end),
                Err(SendError::BodyForbidden),
                "{method:?}"
            );
        }
        assert_eq!(
            section(Kind::Connect, &[], end),
            Ok((end, ResponseFraming::Tunnel))
        );
        assert_eq!(
            section(Kind::Connect, &length(b"0"), end),
            Err(SendError::Field(
                crate::FieldSection::Response.field(0),
                Malformed::ContentLength
            ))
        );
    }

    let mut conn = server();
    assert_eq!(
        conn.send_headers(sid(1), status::RESET_CONTENT, &[], AfterHeaders::More),
        Ok(ResponsePlan::Ended)
    );
    assert!(sent(&mut conn).1);
    assert_eq!(conn.open_streams(), 3);
}

/// A section without a single field is still a block, and the next one.
#[test]
fn empty_trailers_carry_a_waiting_size_update() {
    let mut conn = server();
    for stream in [1, 3] {
        assert_eq!(
            conn.send_headers(sid(stream), status::OK, &[], AfterHeaders::More),
            Ok(ResponsePlan::Body)
        );
        conn.consume_output(conn.output().len()).unwrap();
    }
    conn.send_trailers(sid(1), &[]).unwrap();
    assert_eq!(sent(&mut conn), (vec![], true));
    resize(&mut conn);
    conn.send_trailers(sid(3), &[]).unwrap();
    assert_eq!(sent(&mut conn), (RESIZED.to_vec(), true));
    assert_eq!(conn.open_streams(), 2);
}

/// The names trip no credential rule, so only the mark can keep them out of
/// the table; it has to survive their lowercasing.
#[test]
fn a_sensitive_field_stays_so_in_every_section() {
    let marked = [
        HeaderField::sensitive(b"X-Private", b"1"),
        plain(b"X-Public", b"2"),
        HeaderField::sensitive(b"x-lower", b"3"),
    ];
    let check = |decoder: &mut Decoder, block: &[u8]| {
        let list = decode(decoder, block);
        let regular: Vec<_> = list.complete().unwrap().regular().collect();
        assert_eq!(
            regular,
            [
                HeaderField::sensitive(b"x-private", b"1"),
                plain(b"x-public", b"2"),
                HeaderField::sensitive(b"x-lower", b"3"),
            ]
        );
    };
    let public = b"x-public".len() + 1 + 32;

    let mut conn = client();
    let mut decoder = initial_decoder();
    let _ = conn.send_request(&get(&marked), AfterHeaders::End).unwrap();
    check(&mut decoder, &sent(&mut conn).0);
    let authority = b":authority".len() + b"a.example".len() + 32;
    assert_eq!(conn.out.encoder.table_size(), authority + public);

    let mut conn = server();
    let mut decoder = initial_decoder();
    assert_eq!(
        conn.send_headers(sid(1), status::OK, &marked, AfterHeaders::More),
        Ok(ResponsePlan::Body)
    );
    check(&mut decoder, &sent(&mut conn).0);
    assert_eq!(conn.out.encoder.table_size(), public);
    conn.send_trailers(sid(1), &marked).unwrap();
    check(&mut decoder, &sent(&mut conn).0);
    assert_eq!(conn.out.encoder.table_size(), public);
}

const ALL: RequestMarks = RequestMarks {
    method: true,
    scheme: true,
    authority: true,
    path: true,
};

/// A marked pseudo-field is a never-indexed literal whatever the tables hold:
/// `GET`, `https`, `/` and `200` are in the static one, and the first request
/// puts the authority in the dynamic one, unless the peer allows none. It adds
/// nothing to the table, and unmarked the same fields are indices again.
#[test]
fn a_marked_pseudo_field_ignores_the_tables() {
    for size in [0, 4096] {
        let mut conn = client();
        let mut decoder = initial_decoder();
        settings(&mut conn, &[Parameter::HeaderTableSize(size)]);
        let mut send = |marks| {
            let request = RequestParts { marks, ..get(&[]) };
            let _ = conn.send_request(&request, AfterHeaders::End).unwrap();
            let block = sent(&mut conn).0;
            let marks: Vec<_> = decode(&mut decoder, &block)
                .complete()
                .unwrap()
                .iter()
                .map(|f| f.sensitive)
                .collect();
            (block.len(), marks, conn.out.encoder.table_size())
        };
        let (_, marks, table) = send(RequestMarks::default());
        assert_eq!((marks, table == 0), (vec![false; 4], size == 0));
        let (_, marks, after) = send(ALL);
        assert_eq!((marks, after), (vec![true; 4], table));
        let (len, marks, after) = send(RequestMarks::default());
        assert_eq!((marks, after), (vec![false; 4], table));
        assert_eq!(len == 4, size > 0, "an index for each field");
    }

    let mut conn = server();
    let mut decoder = initial_decoder();
    let entry = b":status".len() + b"103".len() + 32;
    for (stream, status, sensitive, table) in [
        (1, status::OK, true, 0),
        (3, status::EARLY_HINTS, true, 0),
        (3, status::EARLY_HINTS, false, entry),
        (3, status::EARLY_HINTS, true, entry),
        (3, status::OK, false, entry),
    ] {
        let field = StatusField { status, sensitive };
        let _plan = conn
            .send_headers(sid(stream), field, &[], AfterHeaders::More)
            .unwrap();
        let list = decode(&mut decoder, &sent(&mut conn).0);
        assert_eq!(
            list.complete().unwrap().iter().next().map(|f| f.sensitive),
            Some(sensitive)
        );
        assert_eq!(conn.out.encoder.table_size(), table);
    }
}

/// Which fault is reported when a section has two.
#[test]
fn the_first_fault_is_the_one_reported() {
    let request = |fields: &[HeaderField<'_>], end| Section::request(&get(fields), end).err();
    let response = |code: u16, fields: &[HeaderField<'_>], end| {
        let code = crate::Status::new(code).unwrap();
        Section::response(Kind::Get, code.into(), fields, end).err()
    };
    let trailers = |fields: &[HeaderField<'_>]| Section::trailers(fields, false).err();
    let field = |section: crate::FieldSection, i, m| Some(SendError::Field(section.field(i), m));

    assert_eq!(
        request(&[plain(b"Host", b" a")], true),
        field(crate::FieldSection::Request, 0, Malformed::FieldValue)
    );
    assert_eq!(
        request(
            &[plain(b"content-length", b"x"), plain(b"connection", b"a")],
            false
        ),
        field(crate::FieldSection::Request, 0, Malformed::ContentLength)
    );
    assert_eq!(
        request(
            &[plain(b"content-length", b"3"), plain(b"te", b"gzip")],
            true
        ),
        field(crate::FieldSection::Request, 1, Malformed::Te)
    );
    assert_eq!(
        request(&[plain(b"content-length", b"3")], true),
        Some(SendError::PrematureEnd)
    );
    let origin = |method, path| {
        crate::h2::conn::RequestTarget::origin(
            method,
            Scheme::Https,
            crate::Authority::parse("a").unwrap(),
            crate::OriginForm::parse(path).unwrap(),
        )
    };
    assert_eq!(
        origin(crate::Method::GET, "*").err(),
        Some(SendError::Control(Malformed::Path))
    );
    assert_eq!(
        origin(crate::Method::CONNECT, "/").err(),
        Some(SendError::Control(Malformed::MissingPseudo))
    );
    assert!(origin(crate::Method::OPTIONS, "*").is_ok());

    assert_eq!(
        response(103, &[plain(b"a b", b"1")], true),
        Some(SendError::InterimEnd)
    );
    assert_eq!(
        response(204, &[plain(b"content-length", b" 0")], true),
        field(crate::FieldSection::Response, 0, Malformed::FieldValue)
    );
    assert_eq!(
        response(204, &[plain(b"Content-Length", b"0")], true),
        field(crate::FieldSection::Response, 0, Malformed::ContentLength)
    );
    assert_eq!(
        response(
            200,
            &[plain(b"content-length", b"3"), plain(b"te", b"trailers")],
            true
        ),
        field(crate::FieldSection::Response, 1, Malformed::Te)
    );

    assert_eq!(
        trailers(&[plain(b"Content-Length", b"abc")]),
        field(
            crate::FieldSection::Trailers,
            0,
            Malformed::ForbiddenTrailer
        )
    );
    // A body that is still owed comes before any field.
    let mut conn = server();
    let length = [plain(b"content-length", b"2")];
    assert_eq!(
        conn.send_headers(sid(1), status::OK, &length, AfterHeaders::More),
        Ok(ResponsePlan::Body)
    );
    assert_eq!(
        conn.send_data(sid(1), crate::h2::conn::DataOffer::More(b"a"))
            .map(SendProgress::accepted),
        Ok(1)
    );
    assert_eq!(
        conn.send_trailers(sid(1), &[plain(b"vary", b"x")]),
        Err(SendError::PrematureEnd)
    );
}

#[test]
fn empty_requests_announce_the_method_default_once() {
    for method in [
        crate::Method::POST,
        crate::Method::PUT,
        crate::Method::PATCH,
        crate::Method::GET,
    ] {
        for explicit in [false, true] {
            let mut conn = client();
            let zero = plain(b"content-length", b"0");
            let mut request = get(if explicit {
                std::slice::from_ref(&zero)
            } else {
                &[]
            });
            request.target = crate::h2::conn::RequestTarget::origin(
                method.clone(),
                Scheme::Https,
                crate::Authority::parse("a.example").unwrap(),
                crate::OriginForm::parse("/").unwrap(),
            )
            .unwrap();
            let _ = conn.send_request(&request, AfterHeaders::End).unwrap();
            let (block, end) = sent(&mut conn);
            assert!(end);
            let list = decode(&mut initial_decoder(), &block);
            let fields: Vec<_> = list.complete().unwrap().regular().collect();
            assert_eq!(
                fields,
                (explicit || method != crate::Method::GET)
                    .then_some(zero)
                    .as_slice()
            );
        }
    }
}

#[test]
fn a_304_can_describe_only_a_retrieved_representation() {
    let fields = [plain(b"content-length", b"25")];
    for method in [Kind::Get, Kind::Head] {
        let (section, framing) = Section::response(
            method,
            status::NOT_MODIFIED.into(),
            fields.as_slice(),
            false,
        )
        .unwrap();
        assert_eq!(framing, ResponseFraming::Empty);
        assert!(section.end_stream());
    }
    assert_eq!(
        Section::response(
            Kind::Post,
            status::NOT_MODIFIED.into(),
            fields.as_slice(),
            false
        )
        .err(),
        Some(SendError::Field(
            crate::FieldSection::Response.field(0),
            Malformed::ContentLength
        ))
    );
}
