//! HTTP/2 without a stream under it: the blocks of HPACK, and either end of a connection.

use std::time::Duration;
use straumr_test_support::http2 as wire;

use straumr_fuzz_engine::{Marks, Seed, Target};
use straumr_http_core::Scheme;
use straumr_http_core::h2::{
    ErrorCode,
    conn::{self, ClientConn, Event, RequestMarks, RequestParts, ServerConn},
    frame::{self, StreamId},
    hpack::{Decoder, HeaderList},
};

/// One table across blocks, so a block can poison the next one's state. A
/// decoded list stays within its budget in RFC 9113 terms. (An empty name is
/// HPACK-legal; the connection's field checks refuse it.) The first byte says where to
/// cut and is in neither block.
fn hpack(data: &[u8], marks: &mut Marks) {
    const BUDGET: usize = 16 * 1024;
    let mut decoder = Decoder::new(straumr_http_core::h2::hpack::TableSize::INITIAL);
    let mut list = HeaderList::new(BUDGET);
    let Some((&split, data)) = data.split_first() else {
        return;
    };
    let (first, second) = data.split_at(usize::from(split).min(data.len()));
    for block in [first, second] {
        list.clear();
        if decoder.decode(block, &mut list).is_err() {
            return;
        }
        let size: usize = list
            .stored_prefix()
            .map(|f| f.name.len() + f.value.len() + 32)
            .sum();
        assert!(size <= BUDGET, "{size}");
        if !list.is_empty() {
            marks.reached("fields");
        }
    }
}

// Keep control bytes off the wire so a mutation can change the application's
// timing without corrupting a frame. Zero drains everything.
fn application<R: conn::Role>(c: &mut conn::Connection<R>, action: u8, stream: StreamId) {
    if action & 0x40 != 0 {
        c.reset(stream, ErrorCode::CANCEL);
    }
    if action & 0x80 != 0 {
        c.shutdown();
    }
    let available = c.output().len();
    let take = match action & 63 {
        0 => available,
        n => available.min(usize::from(n - 1)),
    };
    c.consume_output(take);
}

fn pieces(mut rest: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    std::iter::from_fn(move || {
        let [size, action, tail @ ..] = rest else {
            return None;
        };
        let (piece, next) = tail.split_at(tail.len().min(1 + usize::from(*size) * 7));
        rest = next;
        Some((*action, piece))
    })
}

fn drive(c: &mut ClientConn, data: &[u8], marks: &mut Marks) {
    // It has to move, or no sample of the round trip can grow a window.
    let mut now = straumr_time::Reading::system();
    let mut settled = false;
    for (action, mut piece) in pieces(data) {
        now += Duration::from_millis(1 + u64::from(action));
        while !piece.is_empty() {
            let n = c.feed(piece);
            piece = &piece[n..];
            loop {
                match c.poll_at(now) {
                    Ok(Some(Event::Response { .. })) => marks.reached("response"),
                    Ok(Some(Event::Data { stream, data, .. })) => {
                        let n = data.len();
                        c.release(stream, n);
                        if n > 0 {
                            marks.reached("data");
                        }
                    }
                    Ok(Some(_)) => {}
                    Ok(None) => break,
                    Err(_) => return,
                }
            }
            // Only a window that grows makes a client send SETTINGS again.
            if settled && !c.settings_acked() {
                marks.reached("grown");
            }
            settled = c.settings_acked();
            let id = if action & 32 == 0 { 1 } else { 3 };
            application(c, action, StreamId::new(id).unwrap());
            if n == 0 {
                return;
            }
        }
    }
}

fn h2_client(data: &[u8], marks: &mut Marks) {
    let small = conn::Config::new()
        .try_stream_window(frame::INITIAL_WINDOW_SIZE)
        .unwrap();
    let mut c = ClientConn::new(small);
    let get = RequestParts {
        target: conn::RequestTarget::origin(
            straumr_http_core::Method::GET,
            Scheme::Https,
            straumr_http_core::Authority::parse("example.com").unwrap(),
            straumr_http_core::OriginForm::parse("/").unwrap(),
        )
        .unwrap(),
        fields: &[],
        marks: RequestMarks::default(),
    };
    let _outcome = c.send_request(&get, conn::AfterHeaders::End);
    let _outcome = c.send_request(&get, conn::AfterHeaders::More);
    let expanded = expand_data(data);
    drive(&mut c, expanded.as_deref().unwrap_or(data), marks);
}

// An optional prefix inserts up to seven full DATA frames between two
// literal frame sequences. Keep the same cuts, drains and clock ticks as
// the ordinary script, including the short first piece before the ACK.
const REPEAT_DATA: &[u8] = b"DATA";

fn expand_data(data: &[u8]) -> Option<Vec<u8>> {
    let [count, fill, split, frames @ ..] = data.strip_prefix(REPEAT_DATA)? else {
        return None;
    };
    let (before, after) = frames.split_at_checked(usize::from(*split))?;
    let block = wire::built(wire::DATA, 0, 3, &[*fill; 16_384]);
    Some(h2_script(&[
        before.to_vec(),
        block.repeat(usize::from(*count & 7)),
        after.to_vec(),
    ]))
}

fn h2_server(data: &[u8], marks: &mut Marks) {
    let mut s = ServerConn::new(conn::Config::new().connect_protocol(true));
    let preface = straumr_http_core::H2_PREFACE;
    assert_eq!(s.feed(preface), preface.len());
    let mut stream_to_reset = StreamId::new(1).unwrap();
    for (action, mut piece) in pieces(data) {
        while !piece.is_empty() {
            let n = s.feed(piece);
            piece = &piece[n..];
            loop {
                match s.poll() {
                    Ok(Some(Event::Request {
                        reply_to,
                        request: Err(oversized),
                        ..
                    })) => {
                        let stream = reply_to.stream();
                        stream_to_reset = stream;
                        let status = oversized.over().status().as_status();
                        assert!(matches!(status.as_u16(), 414 | 431));
                        let refused = s.send_headers(
                            stream,
                            straumr_http_core::status::OK,
                            &[],
                            conn::AfterHeaders::More,
                        );
                        assert_eq!(refused, Err(conn::SendError::RefusalRequired));
                        let sent = s.send_headers(stream, status, &[], conn::AfterHeaders::More);
                        if oversized.method().is_some() {
                            assert!(sent.is_ok(), "{sent:?}");
                            let _outcome = s
                                .send_data(stream, conn::DataOffer::End(b"no"))
                                .map(conn::SendProgress::accepted);
                            marks.reached("oversized");
                        } else {
                            // It could have been HEAD, so there is no body in reply.
                            assert_eq!(sent, Err(conn::SendError::UnknownMethodBody));
                            let sent = s.send_headers(stream, status, &[], conn::AfterHeaders::End);
                            assert_eq!(sent, Ok(conn::ResponsePlan::Ended));
                            marks.reached("unknown method");
                        }
                    }
                    Ok(Some(Event::Request {
                        reply_to,
                        request: Ok(received),
                        ..
                    })) => {
                        let stream = reply_to.stream();
                        stream_to_reset = stream;
                        let fields = received.fields;
                        let head = received.into_head();
                        let lent = fields.regular().map(|f| (f.name, f.value));
                        let view = head.view();
                        assert_eq!(fields.get(":method"), Some(view.method_str().as_bytes()));
                        assert!(head.http1().is_none());
                        let read = view.headers().map(|(name, value)| (name.as_bytes(), value));
                        assert!(lent.eq(read));
                        marks.reached("request");
                        let plan = s.send_headers(
                            stream,
                            straumr_http_core::status::OK,
                            &[],
                            conn::AfterHeaders::More,
                        );
                        let sent = s
                            .send_data(stream, conn::DataOffer::End(b"hello"))
                            .map(conn::SendProgress::accepted);
                        if plan == Ok(conn::ResponsePlan::Ended) {
                            assert!(matches!(
                                sent,
                                Err(conn::SendError::Ended | conn::SendError::UnknownStream)
                            ));
                        }
                    }
                    Ok(Some(Event::Data { stream, data, .. })) => {
                        let n = data.len();
                        stream_to_reset = stream;
                        s.release(stream, n);
                        if n > 0 {
                            marks.reached("data");
                        }
                    }
                    Ok(Some(_)) => {}
                    Ok(None) => break,
                    Err(_) => return,
                }
            }
            application(&mut s, action, stream_to_reset);
            if n == 0 {
                return;
            }
        }
    }
}

const WORDS: &[&[u8]] = &[
    b"\x00\x00\x00\x04\x00\x00\x00\x00\x00",
    b"\x00\x00\x00\x04\x01\x00\x00\x00\x00",
    b"\x00\x00\x08\x06\x00\x00\x00\x00\x00",
    // The answer to the PING that measures the round trip.
    b"\x00\x00\x08\x06\x01\x00\x00\x00\x00straum\x00\x02",
    b"\x00\x00\x04\x08\x00\x00\x00\x00\x00",
    b"\x01\x04\x00\x00\x00\x01",
    b"\x00\x00\x09\x01\x05\x00\x00\x00\x01",
    b"\x00\x00\x00\x09\x04\x00\x00\x00\x01",
    b"\x00\x00\x08\x07\x00\x00\x00\x00\x00",
    b"\x88",
    b"\x82",
    b"\x00\x00\x03\x01\x05\x00\x00\x00\x01\x82\x87\x84",
    b"\x00\x00\x0a\x01\x05\x00\x00\x00\x03\x82\x87\x84\x10\x03x-a\x011",
    b"\x3f\xe1\x1f",
    b"\x40\x0a",
    b"\x7f\xff\xff\xff\x0f",
];

/// All of the frames at once, or as much of them as a script can say, with the output drained
/// after each part. The first part is short: nobody can acknowledge a `SETTINGS` that has
/// yet to leave.
fn h2_script(frames: &[Vec<u8>]) -> Vec<u8> {
    let settings = wire::built(wire::SETTINGS, 0, 0, &[]);
    let wire = [settings, frames.concat()].concat();
    let (first, rest) = wire.split_at(1 + 7);
    let parts = rest
        .chunks(1 + 255 * 7)
        .flat_map(|part| [&[255, 0][..], part].concat());
    [&[1, 0][..], first]
        .concat()
        .into_iter()
        .chain(parts)
        .collect()
}

fn growing_window() -> Vec<u8> {
    let heads = [
        wire::built(wire::SETTINGS, wire::ACK, 0, &[]),
        wire::built(wire::HEADERS, wire::END_HEADERS, 3, &[0x88]),
    ]
    .concat();
    let ping = wire::built(wire::PING, wire::ACK, 0, b"straum\x00\x02");
    let split = u8::try_from(heads.len()).unwrap();
    [REPEAT_DATA, &[3, 0, split], &heads, &ping].concat()
}

#[test]
fn repeated_data_keeps_the_window_script_mutable() {
    let mut seed = growing_window();
    assert!(seed.len() <= straumr_fuzz_engine::MAX_INPUT);
    for fill in [0, 1] {
        seed[REPEAT_DATA.len() + 1] = fill;
        let expected = h2_script(&[
            wire::built(wire::SETTINGS, wire::ACK, 0, &[]),
            wire::built(wire::HEADERS, wire::END_HEADERS, 3, &[0x88]),
            wire::built(wire::DATA, 0, 3, &[fill; 16_384]).repeat(3),
            wire::built(wire::PING, wire::ACK, 0, b"straum\x00\x02"),
        ]);
        assert_eq!(expand_data(&seed).unwrap(), expected);
    }
}

fn h2_responses() -> Vec<Seed> {
    let empty = wire::built(
        wire::HEADERS,
        wire::END_HEADERS | wire::END_STREAM,
        1,
        &[0x88],
    );
    let whole = [
        wire::built(wire::HEADERS, wire::END_HEADERS, 3, &[0x88]),
        wire::built(wire::DATA, wire::END_STREAM, 3, b"hello"),
    ];
    vec![
        Seed::new("without a body", h2_script(&[empty]), &["response"]),
        Seed::new("with a body", h2_script(&whole), &["response", "data"]),
        Seed::new(
            "a window that grows",
            growing_window(),
            &["response", "data", "grown"],
        ),
    ]
}

fn h2_requests() -> Vec<Seed> {
    let get = b"\x82\x87\x84\x41\x0bexample.com";
    let post = b"\x83\x87\x84\x41\x0bexample.com";
    // A field of 3000 bytes that goes into the table, and then six more of it.
    let mut large = get.to_vec();
    large.extend(b"\x40\x01x\x7f\xb9\x16");
    large.extend([b'v'; 3000]);
    large.extend([0xbe; 6]);
    // More than the whole list may have. With less, no method is a mistake and no excess.
    let nameless = [&large[1..], &[0xbe; 10]].concat();
    vec![
        Seed::new(
            "get",
            h2_script(&[wire::built(
                wire::HEADERS,
                wire::END_HEADERS | wire::END_STREAM,
                1,
                get,
            )]),
            &["request"],
        ),
        Seed::new(
            "post",
            h2_script(&[
                wire::built(wire::HEADERS, wire::END_HEADERS, 1, post),
                wire::built(wire::DATA, wire::END_STREAM, 1, b"hello"),
            ]),
            &["request", "data"],
        ),
        Seed::new(
            "large fields",
            h2_script(&[wire::built(
                wire::HEADERS,
                wire::END_HEADERS | wire::END_STREAM,
                1,
                &large,
            )]),
            &["oversized"],
        ),
        Seed::new(
            "large fields without a method",
            h2_script(&[wire::built(
                wire::HEADERS,
                wire::END_HEADERS | wire::END_STREAM,
                1,
                &nameless,
            )]),
            &["unknown method"],
        ),
    ]
}

pub const TARGETS: &[Target] = &[
    Target {
        name: "hpack",
        run: hpack,
        words: WORDS,
        seeds: || {
            let blocks = b"\x02\x82\x86\x84\x41\x0bexample.com";
            vec![Seed::new("request", blocks, &["fields"])]
        },
        mutate: None,
    },
    Target {
        name: "h2_client",
        run: h2_client,
        words: WORDS,
        seeds: h2_responses,
        mutate: None,
    },
    Target {
        name: "h2_server",
        run: h2_server,
        words: WORDS,
        seeds: h2_requests,
        mutate: None,
    },
];
