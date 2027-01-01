#![cfg(feature = "h2")]
//! Both roles against an independent wire peer. Keep the model in wire
//! order: future grants cannot justify bytes already sent.
use proptest::prelude::*;
use straumr_http_core::{
    Authority, H2_PREFACE, Method, OriginForm, Scheme,
    h2::{
        ErrorCode,
        conn::{
            AfterHeaders, ClientConfig, ClientConn, Connection, DataOffer, Event, RequestMarks,
            RequestParts, RequestTarget, Role, ServerConfig, ServerConn,
        },
        frame::StreamId,
    },
    status,
};
use straumr_test_support::http2 as wire;

fn id(n: u32) -> StreamId {
    StreamId::new(n).unwrap()
}

fn drain<R: Role>(conn: &mut Connection<R>) -> Vec<u8> {
    let output = conn.output().to_vec();
    conn.consume_output(output.len()).unwrap();
    output
}

fn input<R: Role>(conn: &mut Connection<R>, bytes: &[u8]) {
    assert_eq!(conn.feed(bytes), bytes.len());
}

fn controls<R: Role>(conn: &mut Connection<R>, bytes: &[u8]) {
    input(conn, bytes);
    while let Some(event) = conn.poll().unwrap() {
        assert!(matches!(event, Event::Writable { .. }), "{event:?}");
    }
}

// Unlike a mutator, a test must never complete a partial frame for the writer.
fn frames(mut bytes: &[u8]) -> impl Iterator<Item = wire::Frame<'_>> {
    std::iter::from_fn(move || {
        if bytes.is_empty() {
            return None;
        }
        let frame = wire::frame(bytes).expect("complete output frame");
        bytes = &bytes[frame.len..];
        Some(frame)
    })
}

fn start<R: Role>(conn: &mut Connection<R>) {
    // Advertise a zero advisory list size. It must not block either role.
    controls(
        conn,
        &wire::built(wire::SETTINGS, 0, 0, &[0, 6, 0, 0, 0, 0]),
    );
    let out = drain(conn);
    let bytes = out.strip_prefix(H2_PREFACE).unwrap_or(&out);
    let mut settings = false;
    for f in frames(bytes) {
        settings |= f.kind == wire::SETTINGS && f.flags == 0;
    }
    assert!(settings && !conn.settings_acked());
    controls(conn, &wire::built(wire::SETTINGS, wire::ACK, 0, &[]));
    assert!(conn.settings_acked());
}

fn server() -> ServerConn {
    let mut c = ServerConn::new(ServerConfig::new().try_stream_window(65535).unwrap());
    input(&mut c, H2_PREFACE);
    start(&mut c);
    for n in [1, 3] {
        // POST, https, /, literal :authority a
        input(
            &mut c,
            &wire::built(
                wire::HEADERS,
                wire::END_HEADERS,
                n,
                &[0x83, 0x87, 0x84, 1, 1, b'a'],
            ),
        );
        assert!(
            matches!(c.poll().unwrap(), Some(Event::Request {reply_to,request:Ok(_),end_stream:false,..}) if reply_to.stream()==id(n))
        );
        assert_eq!(
            c.send_headers(id(n), status::OK, &[], AfterHeaders::More)
                .unwrap(),
            straumr_http_core::h2::conn::ResponsePlan::Body
        );
    }
    c
}

fn client() -> ClientConn {
    let mut c = ClientConn::new(ClientConfig::new().try_stream_window(65535).unwrap());
    start(&mut c);
    let request = RequestParts {
        target: RequestTarget::origin(
            Method::POST,
            Scheme::Https,
            Authority::parse("a").unwrap(),
            OriginForm::parse("/").unwrap(),
        )
        .unwrap(),
        fields: &[],
        marks: RequestMarks::default(),
    };
    for n in [1, 3] {
        assert_eq!(c.send_request(&request, AfterHeaders::More).unwrap(), id(n));
        input(
            &mut c,
            &wire::built(wire::HEADERS, wire::END_HEADERS, n, &[0x88]),
        );
        assert!(
            matches!(c.poll().unwrap(),Some(Event::Response {stream,end_stream:false,..}) if stream==id(n))
        );
    }
    c
}

fn exercise<R: Role>(mut c: Connection<R>, steps: &[(bool, u8, u16)]) {
    let heads = drain(&mut c);
    let mut sections = wire::Sections::default();
    let mut streams = Vec::new();
    for frame in frames(&heads) {
        if let Some((n, _, _)) = sections.take(&frame).unwrap() {
            streams.push(n);
        }
    }
    assert_eq!(streams, [1, 3]);
    // The peer can lower the initial window below what has already been
    // spent. Carry the debt through subsequent SETTINGS and WINDOW_UPDATE.
    let mut initial = 65535_i64;
    let mut connection = initial;
    let mut windows = [initial; 2];
    for &(second, op, amount) in steps {
        let index = usize::from(second);
        let n = if second { 3 } else { 1 };
        let delta = u32::from(amount) + 1;
        let mut expected = 0;
        match op {
            0 => {
                let mut setting = vec![0, 4];
                setting.extend(delta.to_be_bytes());
                controls(&mut c, &wire::built(wire::SETTINGS, 0, 0, &setting));
                for w in &mut windows {
                    *w += i64::from(delta) - initial;
                }
                initial = i64::from(delta);
            }
            1 | 2 => {
                let target = if op == 1 {
                    connection += i64::from(delta);
                    0
                } else {
                    windows[index] += i64::from(delta);
                    n
                };
                controls(
                    &mut c,
                    &wire::built(wire::WINDOW, 0, target, &delta.to_be_bytes()),
                );
            }
            _ => {
                let len = 1 + usize::from(amount) % 16384;
                let room = usize::try_from(connection.min(windows[index]).max(0)).unwrap();
                expected = len.min(room);
                let sent = c
                    .send_data(id(n), DataOffer::More(&vec![amount.to_le_bytes()[0]; len]))
                    .unwrap();
                assert_eq!(sent.accepted(), expected);
            }
        }
        let mut actual = 0;
        let mut ack = false;
        for f in frames(&drain(&mut c)) {
            match f.kind {
                wire::DATA => {
                    assert_eq!((f.stream, f.flags), (n, 0));
                    assert!(f.payload.iter().all(|&b| b == amount.to_le_bytes()[0]));
                    actual += f.payload.len();
                }
                wire::SETTINGS => {
                    assert_eq!((f.flags, f.stream, f.payload.len()), (wire::ACK, 0, 0));
                    assert!(!ack);
                    ack = true;
                }
                _ => panic!("unexpected frame {}", f.kind),
            }
        }
        assert_eq!(ack, op == 0);
        assert_eq!(actual, expected);
        let spent = i64::try_from(actual).unwrap();
        connection -= spent;
        windows[index] -= spent;
        assert_eq!(c.open_streams(), 2);
        assert_eq!(
            c.connection_send_window(),
            usize::try_from(connection).unwrap()
        );
        for (stream, w) in [1, 3].into_iter().zip(windows) {
            assert_eq!(
                c.stream_send_window(id(stream)),
                usize::try_from(w.max(0)).unwrap()
            );
        }
    }

    retire(c, connection, steps[0].2);
}

fn retire<R: Role>(mut c: Connection<R>, connection: i64, amount: u16) {
    // Exhaust the advertised receive credit. A partial release must be
    // visible on the wire before the peer can send another byte.
    for len in [16384, 16384, 16384, 16383] {
        input(&mut c, &wire::built(wire::DATA, 0, 1, &vec![1; len]));
        assert!(
            matches!(c.poll().unwrap(),Some(Event::Data{stream,data,end_stream:false}) if stream==id(1) && data.len()==len)
        );
    }
    assert!(drain(&mut c).is_empty());
    let grant = 1 + usize::from(amount) % 16384;
    c.release(id(1), grant);
    let bytes = drain(&mut c);
    let update = wire::frame(&bytes).unwrap();
    assert_eq!(
        (update.kind, update.stream, update.len),
        (wire::WINDOW, 1, bytes.len())
    );
    assert_eq!(
        wire::number(update.payload),
        Some(u32::try_from(grant).unwrap())
    );
    c.reset(id(1), ErrorCode::CANCEL);
    assert_eq!(c.open_streams(), 1);
    assert_eq!(
        drain(&mut c),
        wire::built(wire::RESET, 0, 1, &8u32.to_be_bytes())
    );
    controls(
        &mut c,
        &wire::built(wire::DATA, wire::END_STREAM, 1, &vec![2; grant]),
    );
    // Late updates on reset and normally closed streams leave the other
    // stream and connection window untouched.
    controls(
        &mut c,
        &wire::built(wire::WINDOW, 0, 1, &1_u32.to_be_bytes()),
    );
    assert_eq!(c.open_streams(), 1);
    assert_eq!(c.stream_send_window(id(1)), 0);
    assert_eq!(
        c.send_data(id(3), DataOffer::End(&[])).unwrap().accepted(),
        0
    );
    assert_eq!(c.open_streams(), 1);
    assert_eq!(c.stream_send_window(id(3)), 0);
    let end = drain(&mut c);
    assert_eq!(end, wire::built(wire::DATA, wire::END_STREAM, 3, &[]));
    input(&mut c, &wire::built(wire::DATA, wire::END_STREAM, 3, b"x"));
    assert!(
        matches!(c.poll().unwrap(),Some(Event::Data {stream,end_stream:true,..}) if stream==id(3))
    );
    assert_eq!(c.open_streams(), 0);
    controls(
        &mut c,
        &wire::built(wire::WINDOW, 0, 3, &1_u32.to_be_bytes()),
    );
    assert_eq!(
        c.connection_send_window(),
        usize::try_from(connection).unwrap()
    );
    assert!(drain(&mut c).is_empty());
}

proptest! {
    #[test]
    fn both_roles_obey_flow_and_retirement(steps in proptest::collection::vec((any::<bool>(),0u8..9,any::<u16>()), 10..65)) {
        exercise(server(),&steps);
        exercise(client(),&steps);
    }
}
