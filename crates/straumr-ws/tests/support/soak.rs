//! The workload of the soak and what it concludes from the heap. The binary that measures
//! holds one test, since the allocator counts for the whole process. The tests of what is in
//! here are in `soak_parts.rs`.
//!
//! Every pair is a client and a server joined in memory, with a clock of their own: a shared
//! one would run faster the more pairs there are, until every look at it is an idle timeout.
//! Each step picks a pair at random and does one thing: send a message (sizes from a
//! heavy-tailed distribution up to the budget), ping, deliver some of the bytes in flight
//! (slow readers take a little at a time), close, replace the pair, release memory, or
//! advance its clock. A round is as many steps as there are pairs. Nothing depends on the
//! speed of the machine, so a run with the same settings does the same again.

#[path = "../common/masks.rs"]
mod masks;

use std::time::Duration;

use straumr_ws::{
    CallRefusal, CloseCode, Connection, Event, Keepalive, Limits, Millis, Role, State, Tick,
    WsError,
};

/// xorshift64*: a small deterministic generator for the workload.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % n as u64).unwrap()
    }

    /// Heavy-tailed sizes: mostly small, sometimes up to [`MAX_MESSAGE`].
    fn size(&mut self) -> usize {
        let bits = self.below(18);
        self.below((1 << bits).min(MAX_MESSAGE))
    }
}

const MAX_MESSAGE: usize = 128 * 1024;
const MAX_OUTPUT: usize = 256 * 1024;
const INPUT: usize = 4096;
const RETAIN: usize = 4096;

fn configured(conn: Connection) -> Connection {
    conn.with_limits(
        Limits::new()
            .try_with_max_frame(MAX_MESSAGE as u64)
            .unwrap()
            .with_max_message(MAX_MESSAGE as u64)
            .with_max_output(MAX_OUTPUT as u64)
            .try_with_input_buffer(INPUT)
            .unwrap()
            .with_retain(RETAIN),
    )
    .with_keepalive(
        Keepalive::new()
            .with_ping_interval(straumr_ws::NonZeroDuration::new(Duration::from_secs(30)).unwrap())
            .with_idle_timeout(Duration::from_secs(600))
            .with_message_timeout(Duration::from_secs(120)),
    )
}

/// What has happened. A workload in which nothing works any more meets every bound.
#[derive(Clone, Copy, Debug, Default)]
pub struct Seen {
    pub messages_to_server: u64,
    pub messages_to_client: u64,
    /// Both ends got the Close of the other.
    pub closes: u64,
    pub replaced: u64,
    /// Those of the keepalive.
    pub pings: u64,
    pub idle_timeouts: u64,
    pub message_timeouts: u64,
}

impl Seen {
    #[track_caller]
    pub fn assert_ordinary_traffic(&self) {
        assert!(
            self.messages_to_server > 0
                && self.messages_to_client > 0
                && self.closes > 0
                && self.replaced > 0,
            "the workload stopped working: {self:?}"
        );
    }

    #[track_caller]
    pub fn assert_timers(&self) {
        assert!(
            self.pings > 0 && self.idle_timeouts > 0 && self.message_timeouts > 0,
            "a timer never fired: {self:?}"
        );
    }

    pub fn add(&mut self, other: Self) {
        self.messages_to_server += other.messages_to_server;
        self.messages_to_client += other.messages_to_client;
        self.closes += other.closes;
        self.replaced += other.replaced;
        self.pings += other.pings;
        self.idle_timeouts += other.idle_timeouts;
        self.message_timeouts += other.message_timeouts;
    }
}

struct End {
    conn: Connection,
    got_close: bool,
}

impl End {
    fn new(conn: Connection) -> Self {
        let mut conn = configured(conn);
        // Silence counts from the first look at the clock.
        assert_eq!(conn.on_time(Millis(0)), Ok(Tick::Nothing));
        Self {
            conn,
            got_close: false,
        }
    }

    #[track_caller]
    fn assert_bounds(&self) {
        let output = MAX_OUTPUT + usize::try_from(Limits::CONTROL_HEADROOM).unwrap();
        // The input buffer, a message, and the output, the last two as a growing vector
        // holds them.
        let memory = INPUT + 2 * MAX_MESSAGE + 2 * output + 64 * 1024;
        assert!(self.conn.memory_in_use() <= memory);
        assert!(self.conn.buffered_output() <= output);
    }

    /// Queues one frame with `len` bytes of payload, unless the output is full.
    #[track_caller]
    fn queue(&mut self, len: usize, call: impl FnOnce(&mut Connection) -> Result<(), WsError>) {
        let queued = self.conn.buffered_output();
        self.call(|conn| match call(conn) {
            Err(WsError::OutputFull) => {
                let mask = if conn.role() == Role::Client { 4 } else { 0 };
                let header = match len {
                    0..=125 => 2,
                    126..=0xffff => 4,
                    _ => 10,
                };
                // It leaves out that some control frames in the queue are not counted.
                assert!(
                    queued + header + mask + len > MAX_OUTPUT,
                    "{len} bytes refused behind {queued}"
                );
                Ok(())
            }
            result => result,
        });
    }

    fn close(&mut self) {
        self.call(|conn| conn.close(CloseCode::NORMAL, "soak"));
    }

    /// Whether a call may be refused goes by the state before.
    #[track_caller]
    fn call(&mut self, call: impl FnOnce(&mut Connection) -> Result<(), WsError>) {
        use CallRefusal::{CloseAlreadySent, ConnectionFailed};
        let state = self.conn.state();
        match (state, call(&mut self.conn)) {
            (State::Open, Ok(()))
            | (State::Closing | State::Closed, Err(WsError::Refused(CloseAlreadySent)))
            | (State::Closed, Err(WsError::Refused(ConnectionFailed))) => {}
            (state, result) => panic!("{result:?} while {state:?}"),
        }
        self.assert_bounds();
    }

    fn look_at_clock(&mut self, clock: u64, seen: &mut Seen) {
        let state = self.conn.state();
        match self.conn.on_time(Millis(clock)) {
            Ok(Tick::PingQueued) => seen.pings += 1,
            Ok(_) => {}
            Err(error) => {
                assert_ne!(state, State::Closed, "{error:?}");
                match error {
                    WsError::IdleTimeout => seen.idle_timeouts += 1,
                    WsError::MessageTimeout => seen.message_timeouts += 1,
                    WsError::CloseTimeout => assert_eq!(state, State::Closing),
                    other => panic!("{other:?} while {state:?}"),
                }
                assert_eq!(self.conn.state(), State::Closed);
            }
        }
        self.assert_bounds();
    }

    /// Up to `budget` bytes of the output of `from` arrive here and are read. Gives the
    /// number of messages. Only a closed end leaves bytes.
    fn receive(&mut self, from: &mut Self, budget: usize) -> u64 {
        let queued = from.conn.output().len();
        assert_eq!(from.conn.buffered_output(), queued);
        let take = queued.min(budget);
        let mut rest = &from.conn.output()[..take];
        let mut messages = 0;
        while !rest.is_empty() {
            let n = self.conn.feed(rest);
            if n == 0 {
                assert_eq!(self.conn.state(), State::Closed, "it takes nothing");
                break;
            }
            rest = &rest[n..];
            loop {
                self.assert_bounds();
                match self.conn.poll().unwrap() {
                    Event::NeedInput | Event::Closed => break,
                    Event::Text(_) | Event::Binary(_) => messages += 1,
                    Event::Close(_) => self.got_close = true,
                    _ => {}
                }
            }
            self.assert_bounds();
        }
        from.conn.advance_output(take);
        from.assert_bounds();
        self.assert_bounds();
        messages
    }
}

struct Pair {
    client: End,
    server: End,
    clock: u64,
}

impl Pair {
    fn new(seed: u64) -> Self {
        let mut s = [0; 32];
        s[..8].copy_from_slice(&seed.to_le_bytes());
        Self {
            client: End::new(masks::client(s)),
            server: End::new(Connection::server()),
            clock: 0,
        }
    }

    fn exchange(&mut self, budget: usize, seen: &mut Seen) {
        let closed = self.client.got_close && self.server.got_close;
        seen.messages_to_server += self.server.receive(&mut self.client, budget);
        seen.messages_to_client += self.client.receive(&mut self.server, budget);
        if !closed && self.client.got_close && self.server.got_close {
            seen.closes += 1;
        }
        // What arrived has done so now, and not when the clock is next advanced.
        self.look_at_clock(seen);
    }

    fn look_at_clock(&mut self, seen: &mut Seen) {
        self.client.look_at_clock(self.clock, seen);
        self.server.look_at_clock(self.clock, seen);
    }
}

pub struct Soak {
    rng: Rng,
    pairs: Vec<Pair>,
    /// How many there have been, for their seeds.
    born: u64,
    payload: String,
    seen: Seen,
}

impl Soak {
    pub fn new(pairs: usize) -> Self {
        assert!(pairs > 0);
        Self {
            rng: Rng(0x9E37_79B9_7F4A_7C15),
            pairs: (0..pairs as u64).map(Pair::new).collect(),
            born: pairs as u64,
            payload: "x".repeat(MAX_MESSAGE),
            seen: Seen::default(),
        }
    }

    /// What has happened since the last call.
    pub fn take_seen(&mut self) -> Seen {
        std::mem::take(&mut self.seen)
    }

    pub fn round(&mut self) {
        for _ in 0..self.pairs.len() {
            self.step();
        }
    }

    fn step(&mut self) {
        let Self {
            rng, pairs, seen, ..
        } = self;
        let i = rng.below(pairs.len());
        let pair = &mut pairs[i];
        match rng.below(100) {
            0..=39 => {
                let text = &self.payload[..rng.size()];
                if rng.below(2) == 0 {
                    pair.client.queue(text.len(), |c| c.send_text(text));
                } else {
                    let bytes = text.as_bytes();
                    pair.client.queue(bytes.len(), |c| c.send_binary(bytes));
                }
            }
            40..=49 => {
                let bytes = &self.payload.as_bytes()[..rng.size()];
                pair.server.queue(bytes.len(), |c| c.send_binary(bytes));
            }
            50..=54 => pair.client.queue(4, |c| c.send_ping(b"soak")),
            55..=79 => {
                // Slow readers take a little; fast ones take it all.
                let budget = if rng.below(4) == 0 { 512 } else { usize::MAX };
                pair.exchange(budget, seen);
            }
            80..=89 => {
                pair.client.conn.release_memory();
                pair.server.conn.release_memory();
                pair.client.assert_bounds();
                pair.server.assert_bounds();
            }
            90..=94 => {
                // Within the ping interval, past it, and past every timeout.
                let most = [5_000, 60_000, 700_000][rng.below(3)];
                pair.clock += rng.below(most) as u64;
                pair.look_at_clock(seen);
            }
            95..=96 => {
                pair.client.close();
                pair.exchange(usize::MAX, seen);
            }
            _ => {
                if pair.server.conn.state() == State::Closed || rng.below(8) == 0 {
                    *pair = Pair::new(self.born);
                    self.born += 1;
                    seen.replaced += 1;
                }
            }
        }
    }
}

/// Where a run is after a round.
#[derive(Debug, PartialEq, Eq)]
pub enum Progress {
    WarmUp,
    Measuring,
    /// This round ended a tenth of those that are measured.
    Tenth,
}

/// Compares the mean of the heap over the first tenth of the measured rounds with that over
/// the last. It keeps the two totals and no samples, which would grow with the run.
pub struct Trend {
    rounds: u64,
    warm_up: u64,
    tenth: u64,
    done: u64,
    early: u128,
    late: u128,
}

impl Trend {
    /// The heap first rises above where it settles, and has settled well within this.
    pub const WARM_UP: u64 = 100;
    pub const LEAST_ROUNDS: u64 = 500;
    /// What growth is allowed beside a tenth of the heap.
    pub const NOISE: u64 = 1 << 20;

    pub fn over(rounds: u64) -> Self {
        assert!(
            rounds >= Self::LEAST_ROUNDS,
            "{rounds} rounds are too few for a trend"
        );
        let measured = rounds - Self::WARM_UP;
        Self {
            rounds,
            // The tenths are equal, and what is left over warms up.
            warm_up: Self::WARM_UP + measured % 10,
            tenth: measured / 10,
            done: 0,
            early: 0,
            late: 0,
        }
    }

    /// The heap at the end of a round.
    pub fn add(&mut self, heap: usize) -> Progress {
        assert!(self.done < self.rounds, "more than {} rounds", self.rounds);
        self.done += 1;
        let Some(measured) = self.done.checked_sub(self.warm_up).filter(|n| *n > 0) else {
            return Progress::WarmUp;
        };
        if measured <= self.tenth {
            self.early += heap as u128;
        }
        if measured > 9 * self.tenth {
            self.late += heap as u128;
        }
        if measured.is_multiple_of(self.tenth) {
            Progress::Tenth
        } else {
            Progress::Measuring
        }
    }

    /// The early and the late mean, or the same as an error when the heap grew.
    pub fn verdict(self) -> Result<(u128, u128), (u128, u128)> {
        assert_eq!(self.done, self.rounds, "the run ended early");
        let tenth = u128::from(self.tenth);
        let means = (self.early / tenth, self.late / tenth);
        // On the totals, where no fraction is lost.
        if 10 * self.late <= 11 * self.early + 10 * tenth * u128::from(Self::NOISE) {
            Ok(means)
        } else {
            Err(means)
        }
    }
}
