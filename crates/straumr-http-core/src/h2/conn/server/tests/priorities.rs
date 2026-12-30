use super::*;

// ---- Priorities (RFC 9218).

fn priorities(conn: &mut ServerConn, wire: &[u8]) -> Vec<(u32, PriorityParams, bool)> {
    feed_all(conn, wire);
    let mut got = vec![];
    while let Some(e) = conn.poll().unwrap() {
        match e {
            Event::Request {
                reply_to, priority, ..
            } => got.push((reply_to.stream().value(), priority, true)),
            Event::Priority { stream, priority } => got.push((stream.value(), priority, false)),
            _ => {}
        }
    }
    got
}

fn pp(urgency: u8, incremental: bool) -> PriorityParams {
    PriorityParams {
        urgency: Urgency::new(urgency).unwrap(),
        incremental,
    }
}

/// Not all of its fields are there, and one that is missing could change what the
/// others say. An update that came before is whole.
#[test]
fn an_oversized_request_has_the_priority_that_is_known() {
    let big = [b'a'; 300];
    for updated in [false, true] {
        let (mut conn, _) = open(Config::new().try_max_header_list_size(300).unwrap());
        let mut c = Client::bare();
        if updated {
            let _ = c.frame(&Frame::PriorityUpdate {
                prioritized: sid(1),
                field: b"u=5",
            });
        }
        get_with(&mut c, 1, &[(b"priority", b"u=1"), (b"x-big", &big)]);
        let want = if updated {
            pp(5, false)
        } else {
            PriorityParams::default()
        };
        assert_eq!(priorities(&mut conn, &c.take()), [(1, want, true)]);
        assert_eq!(conn.priority(sid(1)), Some(want));
    }
}

fn get_with(c: &mut Client, stream: u32, extra: &[(&[u8], &[u8])]) {
    let mut f: Vec<(&[u8], &[u8])> = vec![
        (b":method", b"GET"),
        (b":scheme", b"https"),
        (b":authority", b"a"),
        (b":path", b"/"),
    ];
    f.extend_from_slice(extra);
    let _ = c.headers(stream, &f, true);
}

#[test]
fn test_priority_field_and_defaults() {
    let (mut conn, _) = open(Config::new());
    let mut c = Client::bare();
    get_with(&mut c, 1, &[(b"priority", b"u=1, i")]);
    get_with(&mut c, 3, &[]);
    // Two fields are one dictionary.
    get_with(&mut c, 5, &[(b"priority", b"u=6"), (b"priority", b"i")]);
    // Not a dictionary: the defaults.
    get_with(&mut c, 7, &[(b"priority", b"u=1,")]);
    assert_eq!(
        priorities(&mut conn, &c.take()),
        [
            (1, pp(1, true), true),
            (3, pp(3, false), true),
            (5, pp(6, true), true),
            (7, pp(3, false), true)
        ]
    );
    assert_eq!(conn.priority(sid(1)), Some(pp(1, true)));
    assert_eq!(conn.priority(sid(99)), None);
}

#[test]
fn test_priority_update_for_open_and_idle_streams() {
    let (mut conn, _) = open(Config::new());
    let mut c = Client::bare();
    get_with(&mut c, 1, &[(b"priority", b"u=5")]);
    let _ = c.frame(&Frame::PriorityUpdate {
        prioritized: sid(1),
        field: b"u=0",
    });
    // Before stream 3 opens: it wins over the field.
    let _ = c.frame(&Frame::PriorityUpdate {
        prioritized: sid(3),
        field: b"u=2, i",
    });
    get_with(&mut c, 3, &[(b"priority", b"u=7")]);
    // Not a dictionary: ignored, no event.
    let _ = c.frame(&Frame::PriorityUpdate {
        prioritized: sid(1),
        field: b"u=",
    });
    assert_eq!(
        priorities(&mut conn, &c.take()),
        [
            (1, pp(5, false), true),
            (1, pp(0, false), false),
            (3, pp(2, true), true)
        ]
    );
    assert_eq!(conn.priority(sid(1)), Some(pp(0, false)));
}

#[test]
fn test_priority_update_for_a_push_stream_is_an_error() {
    let (mut conn, _) = open(Config::new());
    let mut c = Client::bare();
    let _ = c.frame(&Frame::PriorityUpdate {
        prioritized: sid(2),
        field: b"u=1",
    });
    assert_eq!(
        run(&mut conn, &c.take()),
        [Ev::Error(ConnErrorKind::Protocol(Violation::BadStreamId {
            stream: sid(2)
        }))]
    );
}

#[test]
fn test_pending_priority_updates_are_bounded() {
    let (mut conn, _) = open(Config::new().try_max_concurrent_streams(2).unwrap());
    let mut c = Client::bare();
    for id in [101u32, 103, 105] {
        let _ = c.frame(&Frame::PriorityUpdate {
            prioritized: sid(id),
            field: b"u=0",
        });
    }
    run_ok(&mut conn, &c.take());
    assert_eq!(conn.side.pending_priority.len(), 2);
    // Opening stream 103 drops the update for 101, which can never open.
    let mut c = Client::bare();
    get_with(&mut c, 103, &[]);
    assert_eq!(
        priorities(&mut conn, &c.take()),
        [(103, pp(0, false), true)]
    );
    assert!(conn.side.pending_priority.is_empty());
}
