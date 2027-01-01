//! Memory per connection, measured by a counting allocator: the peak heap
//! of each scenario against the budgets it runs under, zero heap for an idle connection after `release_memory`, and
//! no allocation per message in steady state.
//!
//! The allocator counts every allocation of the process, so all scenarios
//! run one after another in one child process.

use straumr_ws::{
    CloseCode, Connection, ConnectionOptions, Event, Keepalive, Limits, Moment, PreparedMessage,
    SendRefusal, ServerHandshake, Tick, WsError,
};

use straumr_test_support::Heap;

#[global_allocator]
static GLOBAL: Heap = Heap::new();

use straumr_test_ws::frames as common;

fn frame_into(out: &mut Vec<u8>, b0: u8, payload: &[u8]) {
    common::raw_into(out, b0, true, payload);
}

// Keep borrowed events in the measured path. Owning them would allocate.
fn drive(conn: &mut Connection, mut rest: &[u8], expected: usize, phase: &str) {
    let mut events = 0;
    loop {
        match conn.poll() {
            Ok(Event::NeedInput) if rest.is_empty() => break,
            Ok(Event::NeedInput) => {
                let n = common::feed_progress(conn, rest, phase);
                rest = &rest[n..];
            }
            Ok(Event::Text(_) | Event::Binary(_) | Event::Ping(_)) => {
                events += 1;
                assert!(
                    events <= expected,
                    "{phase}: extra event, {} bytes left",
                    rest.len()
                );
            }
            other => panic!("{phase}: {other:?}, {} bytes left", rest.len()),
        }
    }
    assert_eq!(events, expected, "{phase}");
}

straumr_test_support::isolated_test!(
    test_memory_per_connection_matches_formula,
    run_test_memory_per_connection_matches_formula
);

fn run_test_memory_per_connection_matches_formula() {
    // 1. Reassembly: a 4 MiB message in 64 KiB frames. Peak is the input
    //    buffer plus at most the message budget, and half of it more while
    //    the buffer regrows: the old one is held until copied and zeroed.
    let limits = Limits::new().with_max_message(4 << 20);
    let mut wire = Vec::new();
    let piece = vec![b'a'; 64 * 1024];
    for i in 0..64 {
        let b0 = match (i, i == 63) {
            (0, _) => 0x02,
            (_, true) => 0x80,
            _ => 0x00,
        };
        frame_into(&mut wire, b0, &piece);
    }
    let base = GLOBAL.begin();
    let mut conn = ConnectionOptions::new().with_limits(limits).server();
    drive(&mut conn, &wire, 1, "reassembly");
    let peak = GLOBAL.peak_since(base);
    let bound = limits.input_buffer() + (4 << 20);
    let regrow = bound + (2 << 20);
    assert!(peak <= regrow, "reassembly peak {peak} > {regrow}");
    assert!(conn.memory_in_use() <= bound);
    drop(conn);

    // 2. Slow consumer: send until the output budget refuses. Peak is at
    //    most twice the budget plus headroom (vector doubling). No prefix
    //    has been written, so no compaction allowance applies here.
    let limits = Limits::new().with_max_output(1 << 20);
    let base = GLOBAL.begin();
    let mut conn = ConnectionOptions::new().with_limits(limits).server();
    let chunk = [7u8; 1000];
    // An unmasked 1000-byte frame has a four-byte header.
    let sent = usize::try_from(limits.max_output()).unwrap() / (chunk.len() + 4);
    for _ in 0..sent {
        conn.send_binary(&chunk).unwrap();
    }
    assert_eq!(conn.send_binary(&chunk), Err(SendRefusal::Busy));
    assert!(conn.buffered_output() as u64 <= limits.max_output());
    let peak = GLOBAL.peak_since(base);
    let bound = 2 * usize::try_from(limits.max_output() + Limits::CONTROL_HEADROOM).unwrap();
    assert!(
        peak <= bound,
        "output peak {peak} > {bound} after {sent} sends"
    );
    drop(conn);

    //    What is refused is not copied first, in whatever form it comes.
    let text = "x".repeat(1 << 20);
    let mut narrow = ConnectionOptions::new()
        .with_limits(Limits::new().with_max_output(2))
        .server();
    let mut closing = Connection::server();
    closing.close(CloseCode::NORMAL).unwrap();
    for (conn, refused) in [
        (&mut narrow, None),
        (&mut closing, Some(SendRefusal::CloseAlreadySent)),
    ] {
        let before = GLOBAL.allocations();
        let results = [conn.send(text.as_str()), conn.send(text.as_bytes())];
        assert_eq!(GLOBAL.allocations(), before);
        for result in results {
            match refused {
                Some(refused) => assert_eq!(result, Err(refused)),
                None => assert!(matches!(result, Err(SendRefusal::TooLarge { .. }))),
            }
        }
    }
    drop((text, narrow, closing));

    // 3. Idle after release_memory: no heap held at all.
    let mut small = Vec::new();
    frame_into(&mut small, 0x81, b"hello");
    let base = GLOBAL.begin();
    let mut conn = Connection::server();
    drive(&mut conn, &small, 1, "idle release");
    conn.send_text("reply").unwrap();
    let n = conn.output().len();
    conn.advance_output(n).unwrap();
    conn.release_memory();
    assert_eq!(conn.memory_in_use(), 0);
    assert_eq!(GLOBAL.current(), base);
    drop(conn);

    // 4. Steady state: after warm-up, receiving and sending small messages
    //    allocates nothing.
    let mut wire = Vec::new();
    for _ in 0..1000 {
        frame_into(&mut wire, 0x81, br#"{"jsonrpc":"2.0","id":1}"#);
        frame_into(&mut wire, 0x82, &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
        frame_into(&mut wire, 0x89, b"");
    }
    let mut conn = Connection::server();
    // Warm-up: one full round grows every buffer to its working size.
    drive(&mut conn, &wire, 3_000, "small messages");
    for _ in 0..100 {
        conn.send_text("ok").unwrap();
    }
    let n = conn.output().len();
    conn.advance_output(n).unwrap();
    let before = GLOBAL.allocations();
    for _ in 0..10 {
        drive(&mut conn, &wire, 3_000, "small messages");
        for _ in 0..100 {
            conn.send_text("ok").unwrap();
        }
        let n = conn.output().len();
        conn.advance_output(n).unwrap();
    }
    assert_eq!(
        GLOBAL.allocations() - before,
        0,
        "allocations in steady state"
    );

    // 5. The handshake record takes one allocation: a browser's
    //    request, validated from raw bytes, and the 101 written into a
    //    buffer that already has room.
    let request: &[u8] = b"GET /chat HTTP/1.1\r\nHost: 127.0.0.1:53817\r\nConnection: Upgrade\r\n\
        Pragma: no-cache\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\n\
        Upgrade: websocket\r\nOrigin: http://127.0.0.1:53817\r\nSec-WebSocket-Version: 13\r\n\
        Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Protocol: rpc.v1, rpc.v2\r\n\
        Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n\r\n";
    let mut response = Vec::with_capacity(512);
    let before = GLOBAL.allocations();
    let (handshake, _) = ServerHandshake::from_head(request).unwrap().unwrap();
    straumr_ws::AcceptPolicy::new()
        .check(&handshake)
        .unwrap()
        .write_response(&mut response)
        .unwrap();
    assert_eq!(
        GLOBAL.allocations() - before,
        1,
        "allocations per handshake"
    );
    head_allocations(&handshake);
    drop(handshake);

    // 6. More steady-state paths that allocate nothing once warm:
    //    fragmented messages after the reassembly buffer grew, automatic
    //    Pong replacement under a Ping flood, idle keepalive ticks, and
    //    prepared sends.
    let mut fragments = Vec::new();
    for _ in 0..100 {
        frame_into(&mut fragments, 0x01, b"part one, ");
        frame_into(&mut fragments, 0x89, b"ping");
        frame_into(&mut fragments, 0x80, b"part two");
    }
    let prepared = PreparedMessage::new("broadcast", &Default::default()).unwrap();
    let mut conn = ConnectionOptions::new()
        .with_keepalive(Keepalive::new().with_ping_interval(
            straumr_ws::NonZeroDuration::new(core::time::Duration::from_secs(60)).unwrap(),
        ))
        .server();
    assert_eq!(conn.on_time(Moment::ZERO), Ok(Tick::Nothing));
    drive(&mut conn, &fragments, 200, "fragments and pings");
    for _ in 0..100 {
        conn.send_prepared(&prepared).unwrap();
    }
    let n = conn.output().len();
    conn.advance_output(n).unwrap();
    let before = GLOBAL.allocations();
    for round in 0..10 {
        drive(&mut conn, &fragments, 200, "fragments and pings");
        assert_eq!(conn.on_time(Moment::from_millis(round)), Ok(Tick::Nothing));
        for _ in 0..100 {
            conn.send_prepared(&prepared).unwrap();
        }
        let n = conn.output().len();
        conn.advance_output(n).unwrap();
    }
    assert_eq!(
        GLOBAL.allocations() - before,
        0,
        "allocations on fragments, pings, ticks, prepared"
    );

    //    And the Close echo.
    let mut close = Vec::new();
    frame_into(&mut close, 0x88, &[0x03, 0xE8]);
    let before = GLOBAL.allocations();
    assert_eq!(conn.feed(&close), close.len());
    assert!(matches!(conn.poll(), Ok(Event::Close(Some(_)))));
    assert!(matches!(conn.poll(), Ok(Event::Closed)));
    assert_eq!(conn.output(), [0x88, 0x02, 0x03, 0xE8]);
    assert_eq!(
        GLOBAL.allocations() - before,
        0,
        "allocations on the Close echo"
    );
    drop(conn);

    // 7. Allocation failure fails the connection with 1011 instead of
    //    aborting the process (try_reserve on every reassembly growth).
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
    use straumr_diagnostics::Level;
    use straumr_ws::model::{Role, WsFailure};
    use straumr_ws::telemetry::Event as Diagnostic;
    static PING_FAILURES: AtomicUsize = AtomicUsize::new(0);
    static FAILURES: AtomicUsize = AtomicUsize::new(0);
    straumr_diagnostics::set_observer(|event| {
        let event = event.get::<Diagnostic>().unwrap();
        if matches!(event, Diagnostic::WsPingAllocationFailed { .. }) {
            PING_FAILURES.fetch_add(1, Relaxed);
            return;
        }
        assert!(matches!(
            event,
            Diagnostic::WsFailed {
                role: Role::Server,
                cause: WsFailure::AllocationFailed,
                ..
            }
        ));
        assert_eq!(event.level(), Level::Warn);
        FAILURES.fetch_add(1, Relaxed);
    })
    .unwrap();
    let limits = Limits::new()
        .try_with_max_frame(64 << 20)
        .unwrap()
        .with_max_message(64 << 20);
    let mut big = Vec::new();
    frame_into(&mut big, 0x82, &vec![1u8; 8 << 20]);
    let mut conn = ConnectionOptions::new().with_limits(limits).server();
    let mut sender = ConnectionOptions::new()
        .with_limits(limits.with_max_output(32 << 20))
        .server();
    sender.send_binary(b"prior").unwrap();
    let previous = sender.output().to_vec();
    GLOBAL.fail_above(512 * 1024);
    let refused = sender.send_binary(&big);
    let refused_fragment = sender.send_binary_fragment(&big, straumr_ws::frame::Finality::Last);
    assert_eq!(FAILURES.load(Relaxed), 0);
    let mut buffered = Connection::server();
    buffered.feed_all(&big);
    let input_error = buffered.poll().err();
    let mut rest = &big[..];
    let reassembly_error = loop {
        let n = common::feed_progress(&mut conn, rest, "reassembly allocation failure");
        rest = &rest[n..];
        match conn.poll() {
            Ok(Event::NeedInput) if !rest.is_empty() => {}
            Err(error) => break error,
            Ok(other) => panic!("expected reassembly failure, got {other:?}"),
        }
    };
    GLOBAL.fail_above(usize::MAX);
    assert_eq!(input_error, Some(WsError::AllocationFailed));
    let no_memory = SendRefusal::AllocationFailed;
    assert_eq!(refused, Err(no_memory));
    assert_eq!(refused_fragment, Err(no_memory));
    assert!(sender.is_open());
    assert_eq!(
        straumr_ws::Error::from(no_memory).to_string(),
        "the WebSocket refused the call"
    );
    assert_eq!(sender.output(), previous);
    assert!(sender.is_open());
    sender.send_binary(b"next").unwrap();
    assert_eq!(
        sender.output(),
        [previous.as_slice(), b"\x82\x04next"].concat()
    );
    assert_eq!(reassembly_error, WsError::AllocationFailed);
    assert_eq!(
        WsError::AllocationFailed.close_code(),
        Some(CloseCode::INTERNAL_ERROR)
    );
    assert_eq!(conn.output(), [0x88, 0x02, 0x03, 0xF3]);
    assert_eq!(FAILURES.load(Relaxed), 2);

    // Lowering the budget behind queued data defers a Pong. Making room
    // for it fails in advance_output. Poll must not deliver that error a second time.
    for (release, wipe) in [(false, false), (true, false), (true, true)] {
        let before = FAILURES.load(Relaxed);
        let mut conn = Connection::server();
        conn.send_binary(&[0; 300]).unwrap();
        conn.set_limits(Limits::new().with_max_output(2));
        conn.feed_all(&common::client_frame(9, true, &[1; 125]));
        assert!(matches!(conn.poll(), Ok(Event::Ping(_))));
        GLOBAL.fail_above(400);
        let failed = conn.advance_output(200);
        GLOBAL.fail_above(usize::MAX);
        assert_eq!(FAILURES.load(Relaxed), before + 1);
        if release {
            conn.release_memory();
        }
        if wipe {
            conn.wipe();
            assert_eq!(conn.memory_in_use(), 0);
        }
        assert_eq!(
            failed,
            Err(straumr_ws::AdvanceError::Failed(WsError::AllocationFailed))
        );
        assert!(matches!(conn.poll(), Ok(Event::Closed)));
        assert_eq!(FAILURES.load(Relaxed), before + 1);
    }

    let mut conn = Connection::server();
    conn.feed_all(&common::client_frame(2, true, &[7; 1024]));
    let event = conn.poll().unwrap();
    let before = FAILURES.load(Relaxed);
    GLOBAL.fail_above(512);
    let copied = event.to_message();
    GLOBAL.fail_above(usize::MAX);
    assert_eq!(copied, Err(straumr_ws::AllocationFailed));
    assert!(conn.is_open());
    assert_eq!(FAILURES.load(Relaxed), before);
    assert!(conn.output().is_empty());
    GLOBAL.fail_above(512);
    let detached = conn.detach_message(&mut Vec::new());
    GLOBAL.fail_above(usize::MAX);
    assert_eq!(detached, Err(WsError::AllocationFailed));
    assert!(matches!(conn.poll(), Ok(Event::Closed)));
    assert_eq!(FAILURES.load(Relaxed), before + 1);

    // Copies of validated controls and bounded preparation have no
    // connection to fail, even when the allocator refuses every request.
    let close = straumr_ws::CloseFrame::new(CloseCode::NORMAL, "bye").unwrap();
    let control = straumr_ws::frame::ControlRef::new(b"ping").unwrap();
    GLOBAL.fail_above(0);
    let ping = Event::Ping(control).to_message();
    let pong = Event::Pong(control).to_message();
    let reason = straumr_ws::OwnedCloseFrame::try_from(close);
    let payload = straumr_ws::frame::ControlPayload::new(b"ping");
    let frame = straumr_ws::OwnedCloseFrame::new(CloseCode::NORMAL, "bye");
    let prepared = PreparedMessage::new(
        "text",
        &straumr_ws::PreparationLimits::from(&Limits::new()).with_max_encoded(10),
    );
    GLOBAL.fail_above(usize::MAX);
    assert_eq!(ping, Err(straumr_ws::AllocationFailed));
    assert_eq!(pong, Err(straumr_ws::AllocationFailed));
    assert_eq!(reason, Err(straumr_ws::AllocationFailed));
    assert_eq!(payload, Err(straumr_ws::ValueError::AllocationFailed));
    assert_eq!(frame, Err(straumr_ws::ValueError::AllocationFailed));
    assert_eq!(prepared, Err(straumr_ws::ValueError::AllocationFailed));
    assert_eq!(FAILURES.load(Relaxed), before + 1);

    // Both the initial field spill and later growth can fail. No partial
    // index survives a retry, even when the last line was already charged.
    let fields = "x:\r\n".repeat(200);
    let wire = format!("GET / HTTP/1.1\r\nHost: a\r\n{fields}\r\n");
    let response = format!("HTTP/1.1 101 Switching Protocols\r\n{fields}\r\n");
    let client = straumr_ws::ClientHandshake::with_nonce([0; 16]);
    for cap in [0, 1024] {
        let mut scan = straumr_http_core::h1::UpgradeHeadScan::default();
        GLOBAL.fail_above(cap);
        let failed = scan.request(wire.as_bytes(), wire.len()).err();
        let refused = ServerHandshake::from_head(wire.as_bytes()).err();
        let rejected = client.verify_head(response.as_bytes()).err();
        GLOBAL.fail_above(usize::MAX);
        assert_eq!(
            failed,
            Some(straumr_http_core::h1::UpgradeScanError::AllocationFailed)
        );
        assert_eq!(refused, Some(straumr_ws::RequestRefusal::AllocationFailed));
        assert_eq!(refused.unwrap().status(), 503);
        assert_eq!(
            rejected,
            Some(straumr_ws::ResponseRejected::AllocationFailed)
        );
        let straumr_http_core::h1::Parsed::Complete { head, .. } =
            scan.request(wire.as_bytes(), wire.len()).unwrap()
        else {
            panic!()
        };
        assert_eq!(head.view().headers().count(), 201);
    }

    // A doubled output allocation fails, but the additional frame still fits.
    let mut conn = Connection::server();
    conn.send_binary(&[0; 300]).unwrap();
    GLOBAL.fail_above(400);
    let result = conn.send_ping(b"ok");
    GLOBAL.fail_above(usize::MAX);
    result.unwrap();
    assert_eq!(conn.output().len(), 308);

    let mut conn = ConnectionOptions::new()
        .with_keepalive(straumr_ws::Keepalive::new().with_ping_interval(
            straumr_ws::NonZeroDuration::new(std::time::Duration::from_millis(1)).unwrap(),
        ))
        .server();
    conn.on_time(Moment::ZERO).unwrap();
    GLOBAL.fail_above(0);
    let tick = conn.on_time(Moment::from_millis(1));
    GLOBAL.fail_above(usize::MAX);
    assert_eq!(tick, Ok(Tick::PingFailed(SendRefusal::AllocationFailed)));
    assert_eq!(PING_FAILURES.load(Relaxed), 1);
    assert!(conn.is_open());
    assert_eq!(conn.next_deadline(), None);

    // Every other way to send is refused alike, and can be tried again.
    let prepared = PreparedMessage::new("abc", &Default::default()).unwrap();
    type Send = fn(&mut Connection, &PreparedMessage) -> Result<(), SendRefusal>;
    let sends: [Send; 3] = [
        |conn, _| conn.send_ping(b"abc"),
        |conn, prepared| conn.send_prepared(prepared),
        |conn, _| conn.close(straumr_ws::CloseFrame::new(CloseCode::NORMAL, "abc").unwrap()),
    ];
    for send in sends {
        let mut conn = Connection::server();
        GLOBAL.fail_above(0);
        let refused = send(&mut conn, &prepared);
        GLOBAL.fail_above(usize::MAX);
        assert_eq!(refused, Err(no_memory));
        assert!(conn.is_open() && conn.output().is_empty());
        send(&mut conn, &prepared).unwrap();
    }

    // A preferred doubling can fail while the exact response still fits.
    let open = || {
        straumr_ws::ClientOpening::new(
            straumr_ws::ClientHandshake::with_nonce([0; 16]),
            straumr_ws::Destination::new("a", "/").unwrap(),
        )
        .unwrap()
    };
    let mut first = b"HTTP/1.1 403 Forbidden\r\nX-Pad: ".to_vec();
    first.resize(300, b'a');
    let opening = common::more(open().feed(&first).unwrap());
    GLOBAL.fail_above(400);
    let retry = opening.feed(&[b'x'; 50]);
    GLOBAL.fail_above(usize::MAX);
    let opening = common::more(retry.unwrap());
    GLOBAL.fail_above(400);
    let failed = opening.feed(&[b'x'; 100]);
    GLOBAL.fail_above(usize::MAX);
    assert!(matches!(
        failed,
        Err(straumr_ws::NotOpened::Response(
            straumr_ws::ResponseRejected::AllocationFailed
        ))
    ));
}

fn head_allocations(handshake: &ServerHandshake) {
    use straumr_ws::{
        AcceptPolicy, AllocationFailed, ClientHandshake, ClientOpening, Destination, HeadError,
        PreparationError, RefusalHead, RequestRefusal,
    };
    let decision = AcceptPolicy::new().check(handshake).unwrap();
    let mut out = vec![42];
    let client = ClientHandshake::with_nonce([0; 16])
        .with_header("x-large", &[b'a'; 1024])
        .unwrap();
    let template = ClientHandshake::template()
        .with_header("x-test", b"value")
        .unwrap()
        .with_origin("null")
        .unwrap()
        .with_protocols(&["chat"])
        .unwrap();
    let source = straumr_base::entropy::SharedEntropy::default();
    let to = Destination::new("localhost", "/").unwrap();

    GLOBAL.fail_above(0);
    let opening = ClientOpening::with_entropy(&template, to, source);
    let scratch = client.write_request(to, &mut out);
    let plain = decision.write_response(&mut out);
    let extra = decision.write_response_with(&[("x-test", b"value")], &mut out);
    let bounded = decision.write_bounded(&[], 512, &mut out);
    let refused = RequestRefusal::AllocationFailed.head();
    let delayed = RefusalHead::new(
        straumr_http_core::RefusalStatus::UPGRADE_REQUIRED,
        Some(u32::MAX),
    );
    GLOBAL.fail_above(512);
    let growth = client.write_request(to, &mut out);
    GLOBAL.fail_above(usize::MAX);
    assert_eq!(
        opening.unwrap_err(),
        PreparationError::Allocation(AllocationFailed)
    );
    assert_eq!(plain, Err(AllocationFailed));
    for result in [scratch, growth, extra, bounded] {
        assert_eq!(result, Err(HeadError::Allocation(AllocationFailed)));
    }
    assert_eq!(out, [42]);
    assert!(refused.as_slice().starts_with(b"HTTP/1.1 503 "));
    assert!(
        delayed
            .as_slice()
            .ends_with(b"retry-after: 4294967295\r\n\r\n")
    );
}
