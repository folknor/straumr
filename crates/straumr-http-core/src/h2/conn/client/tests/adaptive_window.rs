use super::*;
use std::time::Duration;
use std::time::Instant;

/// Moves the client's output into the server, and drains the server.
fn to_server(c: &mut ClientConn, s: &mut ServerConn) {
    deliver(s, c.output(), usize::MAX, |s| {
        let _ = drain_server(s);
        Ok(())
    })
    .unwrap();
    c.consume_output(c.output().len()).unwrap();
}

/// Moves all the server's output into the client; returns the body bytes.
fn to_client(s: &mut ServerConn, c: &mut ClientConn, now: Option<Instant>) -> usize {
    let mut body = 0;
    deliver(c, s.output(), usize::MAX, |c| {
        for e in drain_client_at(c, now) {
            match e {
                C::Data { data, .. } => body += data.len(),
                C::Error(e) => panic!("{e:?}"),
                _ => {}
            }
        }
        Ok(())
    })
    .unwrap();
    s.consume_output(s.output().len()).unwrap();
    body
}

#[test]
fn adaptive_window_keeps_growing_across_samples() {
    let mut c = ClientConn::new(Config::new().try_stream_window(65_535).unwrap());
    let mut s = ServerConn::new(Config::new().try_max_output(1 << 26).unwrap());
    let mut now = Instant::now();
    pump(&mut c, &mut s);
    let stream = c.send_request(&get("/big"), AfterHeaders::End).unwrap();
    to_server(&mut c, &mut s);
    assert_eq!(
        s.send_headers(stream, crate::status::OK, &[], AfterHeaders::More),
        Ok(ResponsePlan::Body)
    );
    let chunk = vec![7u8; 1 << 20];
    let mut windows = vec![c.windows.stream_window.value()];
    let mut per_trip = vec![];
    for _ in 0..12 {
        // One round trip: the server fills what window it has, the client
        // reads it and pings, and the answer comes back 100 ms later.
        now += Duration::from_secs(11);
        while s
            .send_data(stream, DataOffer::More(&chunk))
            .map(SendProgress::accepted)
            .unwrap()
            > 0
        {}
        per_trip.push(to_client(&mut s, &mut c, Some(now)));
        to_server(&mut c, &mut s);
        now += Duration::from_millis(100);
        to_client(&mut s, &mut c, Some(now));
        to_server(&mut c, &mut s);
        windows.push(c.windows.stream_window.value());
    }
    // Only adaptive probes went out. Their answers leave read confirmation alone.
    assert_eq!(c.acknowledged(), OutputEnd::default());
    // Growth does not stop after the first sample, and it reaches the cap.
    let grown = windows.windows(2).filter(|w| w[1] > w[0]).count();
    assert!(grown >= 5, "{windows:?}");
    assert_eq!(
        windows.last(),
        Some(&crate::h2::tuning::WIDEST_WINDOW),
        "{windows:?}"
    );
    assert!(c.windows.connection_window.value() >= crate::h2::tuning::WIDEST_WINDOW);
    // And the server could use it: a round trip carries the window.
    assert!(
        per_trip.last().is_some_and(|n| *n > 8 << 20),
        "{per_trip:?}"
    );

    // Without the time nothing pings and nothing grows.
    let mut c = ClientConn::new(Config::new().try_stream_window(65_535).unwrap());
    let mut s = ServerConn::new(Config::new());
    pump(&mut c, &mut s);
    let stream = c.send_request(&get("/big"), AfterHeaders::End).unwrap();
    to_server(&mut c, &mut s);
    assert_eq!(
        s.send_headers(stream, crate::status::OK, &[], AfterHeaders::More),
        Ok(ResponsePlan::Body)
    );
    while s
        .send_data(stream, DataOffer::More(&chunk))
        .map(SendProgress::accepted)
        .unwrap()
        > 0
    {}
    to_client(&mut s, &mut c, None);
    assert!(!c.output().windows(8).any(|w| w == BDP_PING));
    assert_eq!(c.windows.stream_window.value(), 65_535);
}

#[test]
fn adaptive_window_grows_when_the_connection_limits_the_stream() {
    for (policy, expected) in [
        (WindowGrowth::FIXED, 65535),
        (WindowGrowth::adaptive(80000).unwrap(), 80000),
        (WindowGrowth::DEFAULT, 2 * 65535),
    ] {
        let config = Config::new()
            .window_growth(policy)
            .try_connection_window(65_535)
            .unwrap()
            .auto_release(true);
        let mut c = ClientConn::new(config);
        let mut s = ServerConn::new(Config::new());
        let now = Instant::now();
        pump(&mut c, &mut s);
        let stream = c.send_request(&get("/big"), AfterHeaders::End).unwrap();
        to_server(&mut c, &mut s);
        assert_eq!(
            s.send_headers(stream, crate::status::OK, &[], AfterHeaders::More),
            Ok(ResponsePlan::Body)
        );
        assert_eq!(
            s.send_data(stream, DataOffer::More(&vec![7; 100_000]))
                .map(SendProgress::accepted),
            Ok(65_535)
        );
        assert_eq!(to_client(&mut s, &mut c, Some(now)), 65_535);
        to_server(&mut c, &mut s);
        to_client(&mut s, &mut c, Some(now + Duration::from_millis(100)));
        to_server(&mut c, &mut s);
        assert_eq!(s.connection_send_window(), expected);
        assert_eq!(c.config.connection_window.value(), 65_535);
        assert_eq!(s.stream_send_window(stream), 256 * 1024 - 65_535);
    }
}

/// An answer of which nobody knows when it came says nothing about the round trip. It is
/// ours all the same, so it costs the peer nothing, and it does not keep the next sample
/// from beginning.
#[test]
fn a_sample_whose_answer_has_no_time_is_dropped() {
    let config = Config::new()
        .try_stream_window(65_535)
        .unwrap()
        .auto_release(true);
    let mut c = ClientConn::new(config);
    let mut s = ServerConn::new(Config::new());
    let now = Instant::now();
    pump(&mut c, &mut s);
    // From here on a control frame that is not paid for would end the connection.
    c.config = c.config.control_budget(ControlBudget {
        burst: 0,
        per_work: 0,
    });
    c.ledger = Ledger::new(&c.config);
    let stream = c.send_request(&get("/big"), AfterHeaders::End).unwrap();
    to_server(&mut c, &mut s);
    let head = s.send_headers(stream, crate::status::OK, &[], AfterHeaders::More);
    assert_eq!(head, Ok(ResponsePlan::Body));
    let pings = |c: &ClientConn| c.output().windows(8).filter(|w| *w == BDP_PING).count();
    // Two full frames are more than a third of a window, so the credit for them is all given back.
    let body = vec![7; 45_000];
    for (sent, pinged, answered, window) in [
        (32_768, Some(now), None, 65_535),
        (32_768, None, None, 65_535),
        (
            45_000,
            Some(now),
            Some(now + Duration::from_millis(100)),
            98_303,
        ),
    ] {
        assert_eq!(
            s.send_data(stream, DataOffer::More(&body[..sent]))
                .map(SendProgress::accepted),
            Ok(sent)
        );
        assert_eq!(to_client(&mut s, &mut c, pinged), sent);
        assert_eq!(pings(&c), usize::from(pinged.is_some()));
        to_server(&mut c, &mut s);
        to_client(&mut s, &mut c, answered);
        assert_eq!(c.windows.stream_window.value(), window);
        to_server(&mut c, &mut s);
    }
}

/// A connection over a link that takes its time: what one side writes is with the other
/// half a round trip later, and no more than `RATE` bytes go down in a millisecond.
struct Link {
    client: ClientConn,
    server: ServerConn,
    now: Instant,
    up: VecDeque<(Instant, Vec<u8>)>,
    down: VecDeque<(Instant, Vec<u8>)>,
    /// The body bytes that came, for each stream.
    came: std::collections::BTreeMap<u32, usize>,
}

impl Link {
    const HALF: Duration = Duration::from_millis(50);
    const RATE: usize = 10_000;

    fn new(stream_window: u32, connection_window: u32) -> Self {
        let config = Config::new().try_stream_window(stream_window);
        let config = config.and_then(|config| config.try_connection_window(connection_window));
        let mut client = ClientConn::new(config.unwrap());
        let mut server = ServerConn::new(Config::new().try_max_output(1 << 26).unwrap());
        pump(&mut client, &mut server);
        Self {
            client,
            server,
            now: Instant::now(),
            up: VecDeque::new(),
            down: VecDeque::new(),
            came: std::collections::BTreeMap::new(),
        }
    }

    /// A stream whose response has begun. Before the first [`run`](Self::run) only.
    fn open(&mut self) -> StreamId {
        let stream = self
            .client
            .send_request(&get("/big"), AfterHeaders::End)
            .unwrap();
        pump(&mut self.client, &mut self.server);
        let ok = crate::status::OK;
        let head = self
            .server
            .send_headers(stream, ok, &[], AfterHeaders::More);
        assert_eq!(head, Ok(ResponsePlan::Body));
        pump(&mut self.client, &mut self.server);
        stream
    }

    fn window(&self) -> usize {
        let config = &self.client.windows;
        config.stream_window.min(config.connection_window).value() as usize
    }

    /// So many milliseconds, in which the server sends what it may on `streams`, a frame of each
    /// in turn. The body bytes that came.
    fn run(&mut self, milliseconds: u32, streams: &[StreamId]) -> usize {
        fn due(queue: &mut VecDeque<(Instant, Vec<u8>)>, now: Instant) -> Option<Vec<u8>> {
            queue.pop_front_if(|(at, _)| *at <= now).map(|(_, b)| b)
        }
        let chunk = [7; 16_384];
        let before: usize = self.came.values().sum();
        for _ in 0..milliseconds {
            self.now += Duration::from_millis(1);
            while let Some(bytes) = due(&mut self.up, self.now) {
                deliver(&mut self.server, &bytes, usize::MAX, |server| {
                    let _ = drain_server(server);
                    Ok(())
                })
                .unwrap();
            }
            let mut sent = true;
            while sent {
                sent = false;
                for &stream in streams {
                    sent |= self
                        .server
                        .send_data(stream, DataOffer::More(&chunk))
                        .map(SendProgress::accepted)
                        .unwrap()
                        > 0;
                }
            }
            let out = self.server.output();
            let out = out[..out.len().min(Self::RATE)].to_vec();
            self.server.consume_output(out.len()).unwrap();
            self.down.push_back((self.now + Self::HALF, out));
            while let Some(bytes) = due(&mut self.down, self.now) {
                deliver(&mut self.client, &bytes, usize::MAX, |client| {
                    for event in drain_client_at(client, Some(self.now)) {
                        match event {
                            C::Data { stream, data, .. } => {
                                *self.came.entry(stream).or_default() += data.len();
                            }
                            C::Error(error) => panic!("{error:?}"),
                            _ => {}
                        }
                    }
                    Ok(())
                })
                .unwrap();
            }
            let out = self.client.output().to_vec();
            self.client.consume_output(out.len()).unwrap();
            self.up.push_back((self.now + Self::HALF, out));
        }
        self.came.values().sum::<usize>() - before
    }
}

/// Whichever window holds the peer up, and whether or not the first sample is one that
/// says nothing, the windows come to carry what the link does.
#[test]
fn the_windows_grow_to_what_a_slow_link_carries() {
    let product = Link::RATE * 100;
    for (stream_window, connection_window) in [
        (65_535, 8 << 20),
        (256 << 10, 65_535),
        (256 << 10, 100_000),
        (8 << 20, 200_000),
    ] {
        for count in [1, 3] {
            for small_first in [false, true] {
                let case = (stream_window, connection_window, count, small_first);
                let mut link = Link::new(stream_window, connection_window);
                let first = link.open();
                let streams: Vec<_> = (0..count).map(|_| link.open()).collect();
                if small_first {
                    let body = [7; 1000];
                    assert_eq!(
                        link.server
                            .send_data(first, DataOffer::End(&body))
                            .map(SendProgress::accepted),
                        Ok(1000)
                    );
                    assert_eq!(link.run(150, &[]), 1000);
                }
                link.run(2500, &streams);
                assert!(link.window() >= product, "{case:?}: {}", link.window());
                let last = link.run(300, &streams);
                assert!(last >= Link::RATE * 300 / 10 * 9, "{case:?}: {last}");
                // No stream waited for the others to end.
                let total: usize = link.came.values().sum();
                for stream in &streams {
                    let came = link.came.get(&stream.value()).copied();
                    assert!(came >= Some(total / count / 2), "{case:?}: {:?}", link.came);
                }
            }
        }
    }
}

/// A window that does not grow is worth at least two thirds of its size in a round trip, on
/// the average, to a peer that sends all it may. That is what is left when the most credit waits
/// for an update.
#[test]
fn a_window_that_stays_carries_two_thirds_of_itself() {
    for window in [65_535, 100_000, 200_000, 300_000] {
        let mut link = Link::new(8 << 20, window);
        // As wide as it gets, so nothing grows.
        link.client.config.growth = WindowGrowth::FIXED;
        let stream = link.open();
        link.run(1000, &[stream]);
        let came = link.run(1000, &[stream]);
        assert!(came >= window as usize * 10 * 2 / 3, "{window}: {came}");
    }
}
