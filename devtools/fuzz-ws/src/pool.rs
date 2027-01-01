//! The pool of the HTTP client with several connections of HTTP/1.1. The input says how many requests
//! are under way at once, how each connection behaves and how its calls go, and lets time pass
//! between two rounds. The servers live: each answers what it was asked, with the number of the
//! request in the body.
//!
//! - Every answer is that of its own request, whole.
//! - A connection has one request at a time, and none behind an answer after which it cannot be
//!   trusted or used.
//! - A request that fails has a server to blame for it, or found no place. If it says that nobody has
//!   seen it, nobody has. Only a silent loss can lead to a second GET on a different connection.
//! - A connection that was idle for too long takes no request, and one that can be used again is.
//!
//! What a single connection makes of a transport that fails is for [`pump`](crate::pump).

use std::{
    io,
    num::NonZeroUsize,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};
use straumr_fuzz_engine::wire::{Cue, code};

use futures_lite::{AsyncRead, AsyncWrite, future};
use straumr_dial::{Connect, Connector, HttpProtocol, Target, Transport};
use straumr_fuzz_engine::{
    Marks, Seed, Target as Fuzzed,
    wire::{Answer, End, Wire},
};
use straumr_http::{Client, Config, ErrorKind, IdlePool, NonZeroDuration, Replay, Request};

use crate::line::{Input, Said, Time, Virtual, ms};

const NOW: Duration = Duration::ZERO;
/// How long a connection may be idle.
const IDLE: u64 = 60_000;
const LIMIT: usize = 3;
/// What nobody has asked for.
const SURPLUS: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nwrong";

/// What a server does with its connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Conduct {
    Keeps,
    /// The second write takes no bytes.
    WriteZero,
    /// It says with its first answer that there is no other.
    SaysClose,
    /// It closes behind its first answer without a word.
    Closes,
    /// More than the answer comes with it.
    Surplus,
    /// The body of its first answer ends early.
    Cuts,
    /// It leaves the second request without an answer.
    Leaves,
}

impl Conduct {
    fn of(byte: u8) -> Self {
        match byte % 8 {
            2 => Self::WriteZero,
            3 => Self::SaysClose,
            4 => Self::Closes,
            5 => Self::Surplus,
            6 => Self::Cuts,
            7 => Self::Leaves,
            _ => Self::Keeps,
        }
    }
    /// What has to become of its request number `nth`.
    fn fate(self, nth: usize) -> Fate {
        match (self, nth) {
            (Self::Surplus, _) => Fate::Either,
            (Self::Cuts, _) | (Self::Closes | Self::Leaves, 1..) => Fate::Fails,
            _ => Fate::Answered,
        }
    }
    /// The most requests that it can have.
    fn most(self) -> usize {
        match self {
            Self::Keeps => usize::MAX,
            Self::WriteZero | Self::SaysClose | Self::Surplus | Self::Cuts => 1,
            // The client can ask again before it has heard of the end.
            Self::Closes | Self::Leaves => 2,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fate {
    Answered,
    Fails,
    /// The answer is there, and what comes with it breaks the rules. Either can be told.
    Either,
}

/// One connection, as the client and the target have it.
struct Server {
    wire: Wire,
    conduct: Conduct,
    chunked: bool,
    /// How much of the output was looked at.
    read: usize,
    /// The numbers of the requests, each with the round in which it came.
    asked: Vec<(usize, usize)>,
    waiter: straumr_fuzz_engine::wire::ReplyWaiter,
    open: bool,
    /// It was idle for too long.
    expired: bool,
    refused: Option<usize>,
}

/// All that the client has to do with.
#[derive(Default)]
struct World {
    servers: Vec<Server>,
    conducts: Vec<u8>,
    answers: Vec<u8>,
    round: usize,
}

type Shared = Arc<Mutex<World>>;

fn body(n: usize) -> Vec<u8> {
    let fill = u8::try_from(n % 26).unwrap() + b'a';
    [format!("{n}:").into_bytes(), vec![fill; n * 7 % 50]].concat()
}

impl Server {
    /// The client has read what makes the connection of no more use, or it was idle for too long. Until
    /// then a request is under way on it, or it can take one.
    fn retired(&self) -> bool {
        let answered = !self.asked.is_empty();
        self.expired
            || self.refused.is_some()
            || self.wire.told_end()
            || match self.conduct {
                Conduct::SaysClose => answered && self.wire.unread() == 0,
                Conduct::Surplus => answered && self.wire.unread() < SURPLUS.len(),
                _ => false,
            }
    }

    /// It has gone without a word in this round, and can have taken along a request that had not begun. In
    /// the next round the client knows. If a request of its own was lost with it, that was the one.
    fn vanished(&self, round: usize) -> bool {
        let gone = match self.conduct {
            Conduct::WriteZero => return self.refused == Some(round),
            Conduct::Closes => self.asked.len() == 1,
            Conduct::Surplus => true,
            _ => false,
        };
        gone && self.asked.last().is_some_and(|(_, last)| *last == round)
    }

    /// Answers the requests that a flush has passed on.
    fn respond(&mut self, round: usize) {
        loop {
            straumr_fuzz_engine::turn();
            let output = &self.wire.output()[self.read..];
            let Some(end) = output.windows(4).position(|at| at == b"\r\n\r\n") else {
                return;
            };
            let head = std::str::from_utf8(&output[..end]).unwrap();
            let path = head.strip_prefix("GET /").expect("a request line");
            let n = path.split(' ').next().unwrap().parse().unwrap();
            assert_eq!(output.len(), end + 4, "another request behind this one");
            // An end that nobody has heard of yet is no reason.
            assert_eq!(self.wire.unread(), 0, "the last answer was not read");
            self.read += end + 4;
            self.asked.push((n, round));
            assert!(
                self.asked.len() <= self.conduct.most(),
                "a request where nothing can be trusted: {:?}",
                self.conduct
            );
            self.answer(n);
        }
    }

    fn answer(&mut self, n: usize) {
        let first = self.asked.len() == 1;
        let over = match self.conduct {
            Conduct::Leaves => !first,
            // It has closed before.
            Conduct::Closes if !first => return,
            _ => false,
        };
        if over {
            return self.wire.end(NOW, End::Eof);
        }
        let body = body(n);
        let close = if self.conduct == Conduct::SaysClose {
            "Connection: close\r\n"
        } else {
            ""
        };
        let mut answer = format!("HTTP/1.1 200 OK\r\n{close}").into_bytes();
        if self.chunked {
            answer.extend(b"Transfer-Encoding: chunked\r\n\r\n");
            answer.extend(format!("{:x}\r\n", body.len()).bytes());
            answer.extend(&body);
            answer.extend(b"\r\n0\r\n\r\n");
        } else {
            answer.extend(format!("Content-Length: {}\r\n\r\n", body.len()).bytes());
            answer.extend(&body);
        }
        match self.conduct {
            Conduct::Surplus => answer.extend(SURPLUS),
            Conduct::Cuts => drop(answer.pop()),
            _ => {}
        }
        self.wire.push(NOW, &answer);
        if matches!(self.conduct, Conduct::Closes | Conduct::Cuts) {
            self.wire.end(NOW, End::Eof);
        }
    }
}

struct Line {
    world: Shared,
    at: usize,
}

impl Line {
    fn call<T>(
        &self,
        cx: &Context<'_>,
        run: impl FnOnce(&mut Server, usize) -> Answer<T>,
    ) -> Poll<io::Result<T>> {
        let mut world = self.world.lock().unwrap();
        let round = world.round;
        let server = &mut world.servers[self.at];
        let before = server.asked.len();
        let answer = run(server, round);
        // A ready flush without a complete request, and WriteZero, wake nobody.
        let wake = (server.asked.len() != before)
            .then(|| server.waiter.take())
            .flatten();
        server.waiter.observe(cx, &answer);
        drop(world);
        if let Some(waker) = wake {
            waker.wake();
        }
        answer.poll(cx)
    }
}

impl Drop for Line {
    fn drop(&mut self) {
        if let Ok(mut world) = self.world.lock() {
            world.servers[self.at].open = false;
        }
    }
}

impl AsyncRead for Line {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        self.call(cx, |server, _| server.wire.read(NOW, buf))
    }
}

impl AsyncWrite for Line {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.call(cx, |server, round| {
            if server.conduct == Conduct::WriteZero && !server.asked.is_empty() {
                assert!(server.refused.replace(round).is_none());
                server.wire.end(NOW, End::Eof);
                return Answer::Ready(0);
            }
            server.wire.write(NOW, bytes)
        })
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.call(cx, |server, round| {
            let answer = server.wire.flush(NOW);
            if matches!(answer, Answer::Ready(())) {
                server.respond(round);
            }
            answer
        })
    }
    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.call(cx, |server, _| server.wire.close(NOW))
    }
}

struct Dialer(Shared);
impl Connector for Dialer {
    fn connect(&self, _: Target) -> Connect<'_> {
        let mut world = self.0.lock().unwrap();
        let at = world.servers.len();
        // One that is only closing does not count.
        let open = world.servers.iter();
        let open = open.filter(|server| server.open && !server.retired());
        let open = open.count();
        assert!(open < LIMIT, "more connections than there may be");
        let conduct = world.conducts.get(at % world.conducts.len().max(1));
        let conduct = conduct.copied().unwrap_or(0);
        let wire = Wire::new(&world.answers).without_yields();
        world.servers.push(Server {
            wire,
            conduct: Conduct::of(conduct),
            chunked: conduct & 8 != 0,
            read: 0,
            asked: Vec::new(),
            waiter: Default::default(),
            open: true,
            expired: false,
            refused: None,
        });
        let line = Line {
            world: Arc::clone(&self.0),
            at,
        };
        Box::pin(async move { Ok(Transport::origin(line, HttpProtocol::Http1)) })
    }
}

/// What came of a request.
#[derive(Debug)]
struct Got {
    n: usize,
    result: Result<Vec<u8>, ErrorKind>,
    unprocessed: bool,
    /// The attempts that were lost before.
    lost: Vec<(ErrorKind, bool)>,
}

async fn get(client: &Client, n: usize) -> Got {
    let request = Request::get(&format!("http://peer.invalid/{n}"))
        .build()
        .unwrap();
    let kinds = |lost: &[straumr_http::Error]| {
        lost.iter()
            .map(|error| {
                assert_eq!(
                    error.unprocessed(),
                    error.dispatch() == Some(straumr_dial::Dispatch::NotSent)
                );
                (error.kind(), error.unprocessed())
            })
            .collect()
    };
    let mut lost = Vec::new();
    let result = async {
        let mut response = client.send(request).await?;
        lost = kinds(response.lost_attempts());
        assert_eq!(response.status.as_u16(), 200);
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            straumr_fuzz_engine::turn();
            body.extend(chunk);
        }
        Ok::<_, straumr_http::Error>(body)
    };
    let result = result.await;
    if let Err(error) = &result {
        lost = kinds(error.lost_attempts());
    }
    Got {
        n,
        lost,
        unprocessed: result.as_ref().is_err_and(straumr_http::Error::unprocessed),
        result: result.map_err(|error| error.kind()),
    }
}

/// So many at once, and whether a connection has been idle for too long before.
#[derive(Clone, Copy, Debug)]
struct Round {
    requests: usize,
    late: bool,
}

const REPLAY: u8 = 1;
// Only the two counted blocks have a length byte. A missing length is
// zero, and a short block consumes the entire remaining input.
macro_rules! plan {
    ($($field:ident % $limit:literal),+) => {
        struct Plan {
            replays: bool,
            $($field: Vec<u8>,)+
            rounds: Vec<u8>,
        }
        impl Plan {
            fn read(data: &[u8]) -> Self {
                let mut input = Input(data);
                let replays = input.byte() & REPLAY != 0;
                $(let count = usize::from(input.byte() % $limit);
                  let $field = input.take(count);)+
                Self { replays, $($field,)+ rounds: input.take(12) }
            }

            fn encode(&self) -> Vec<u8> {
                let mut out = vec![if self.replays { REPLAY } else { 0 }];
                $(let n = u8::try_from(self.$field.len()).unwrap();
                  assert!(n < $limit);
                  out.push(n);
                  out.extend(&self.$field);)+
                out.extend(&self.rounds);
                out
            }
        }
    };
}
plan!(conducts % 6, answers % 32);

#[test]
fn pool_counts() {
    assert_eq!(Plan::read(&[]).encode(), [0, 0, 0]);
    assert_eq!(Plan::read(&[255, 8, 9]).encode(), [1, 1, 9, 0]);
    assert_eq!(
        Plan::read(&[2, 7, 5, 33, 6, 7]).encode(),
        [0, 1, 5, 1, 6, 7]
    );
    assert_eq!(seed(true, &[1, 2], &[4], &[5]), [1, 2, 1, 2, 1, 4, 5]);
}

fn pool(data: &[u8], marks: &mut Marks) {
    let Plan {
        replays,
        conducts,
        answers,
        rounds,
    } = Plan::read(data);
    let rounds: Vec<Round> = rounds
        .into_iter()
        .map(|byte| Round {
            requests: 1 + usize::from(byte % 5),
            late: byte & 0x80 != 0,
        })
        .collect();

    let world: Shared = Arc::new(Mutex::new(World {
        conducts,
        answers,
        ..World::default()
    }));
    let clock = Virtual::new(false, straumr_fuzz_engine::turn);
    let config = Config {
        clock: Some(straumr_base::Shared::new(Arc::<Virtual>::clone(&clock))),
        connector: straumr_base::Shared::new(Arc::new(Dialer(Arc::clone(&world)))),
        idle_pool: Some(IdlePool {
            timeout: straumr_base::time::Timeout::After(NonZeroDuration::new(ms(IDLE)).unwrap()),
            max_per_host: NonZeroUsize::new(LIMIT).unwrap(),
        }),
        max_connections_per_host: straumr_http::ConnectionsPerHost::new(LIMIT).unwrap(),
        replay: if replays {
            Replay::StaleConnection
        } else {
            Replay::Never
        },
        ..Config::default()
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap();
    let got = runtime.block_on(async {
        let client = Client::try_tokio(config).unwrap();
        // The runtime's own time stands still while any of its tasks has something to do.
        let settled = || tokio::time::sleep(ms(1));
        let mut got: Vec<Vec<Got>> = Vec::new();
        let mut next = 0;
        for (at, round) in rounds.iter().enumerate() {
            settled().await;
            if round.late {
                // Virtual wakes due sleepers here, unlike HandClock::slip.
                clock.slip(ms(IDLE + 1));
                for server in &mut world.lock().unwrap().servers {
                    server.expired = true;
                }
                settled().await;
            }
            world.lock().unwrap().round = at;
            let requests: Vec<_> = (next..next + round.requests)
                .map(|n| Box::pin(get(&client, n)))
                .collect();
            next += round.requests;
            let stuck = async {
                settled().await;
                panic!("a request waits for nothing");
            };
            got.push(future::or(all(requests), stuck).await);
        }
        got
    });
    drop(runtime);
    let world = world.lock().unwrap();
    let known: Vec<_> = world
        .servers
        .iter()
        .map(|server| (server.conduct, server.asked.clone()))
        .collect();
    let known = (&rounds, &known, &got);
    let _known = Said(&known);
    check(&world, &rounds, &got, replays, marks);
}

/// All of them, which are polled in turn.
async fn all<T>(work: Vec<Pin<Box<impl Future<Output = T>>>>) -> Vec<T> {
    let mut work: Vec<_> = work.into_iter().map(|work| (Some(work), None)).collect();
    std::future::poll_fn(|cx| {
        for (work, done) in &mut work {
            if let Some(Poll::Ready(result)) = work.as_mut().map(|work| work.as_mut().poll(cx)) {
                (*work, *done) = (None, Some(result));
            }
        }
        if work.iter().any(|(work, _)| work.is_some()) {
            return Poll::Pending;
        }
        Poll::Ready(())
    })
    .await;
    work.into_iter().filter_map(|(_, done)| done).collect()
}

fn check(world: &World, rounds: &[Round], got: &[Vec<Got>], replays: bool, marks: &mut Marks) {
    let kept = |server: &&Server| server.conduct == Conduct::Keeps;
    let sound = world.servers.iter().all(|server| kept(&server));
    for (at, (round, got)) in rounds.iter().zip(got).enumerate() {
        assert_eq!(got.len(), round.requests);
        let mut unseen = 0;
        for got in got {
            let asked: Vec<_> = world
                .servers
                .iter()
                .enumerate()
                .flat_map(|(which, server)| {
                    let own = server.asked.iter().enumerate();
                    own.filter(|(_, (n, _))| *n == got.n)
                        .map(move |(nth, _)| (which, nth, server))
                })
                .collect();
            let again = got.lost.len() == 1;
            assert!(
                got.lost.len() <= usize::from(replays),
                "made again too often"
            );
            assert!(asked.len() <= 1 + got.lost.len(), "too many requests");
            if let [(first, nth, server), (second, ..)] = asked[..] {
                assert_ne!(first, second, "reused the failed connection");
                assert!(!got.lost[0].1, "the first server saw it");
                assert_eq!(server.conduct.fate(nth), Fate::Fails);
                assert_ne!(server.conduct, Conduct::Cuts, "the answer had begun");
            }
            let gone = |kind: &ErrorKind| {
                use ErrorKind::{ConnectionClosed, Transport, Truncated};
                matches!(kind, ConnectionClosed | Transport | Truncated)
            };
            assert!(
                got.lost.iter().all(|(kind, _)| gone(kind)),
                "made again for {:?}",
                got.lost
            );
            if again {
                marks.reached("made again");
            }
            // A partial write can be lost before a flush. Only a complete
            // request is visible to a server, even when dispatch is uncertain.
            let last = asked
                .last()
                .map(|&(_, nth, server)| server.conduct.fate(nth));
            match &got.result {
                Ok(found) => {
                    assert_eq!(*found, body(got.n), "the answer of another request");
                    assert!(last.is_some_and(|fate| fate != Fate::Fails), "no answer");
                    marks.reached("answer");
                }
                Err(ErrorKind::PoolFull(_)) => {
                    assert!(round.requests > LIMIT, "there was a place");
                    assert!(got.unprocessed || again, "it was refused at once");
                    marks.reached("no place");
                }
                Err(kind) => {
                    let right = match last {
                        Some(Fate::Answered) => false,
                        Some(Fate::Fails) => gone(kind),
                        Some(Fate::Either) => *kind == ErrorKind::Protocol,
                        None => {
                            *kind == ErrorKind::ConnectionClosed
                                || *kind == ErrorKind::Transport
                                    && world.servers.iter().any(|s| s.refused == Some(at))
                        }
                    };
                    assert!(right, "{kind:?} for {last:?}");
                    marks.reached("lost");
                }
            }
            if got.unprocessed {
                assert!(asked.is_empty(), "somebody has seen it");
            }
            let found_none = matches!(got.result, Err(ErrorKind::PoolFull(_)));
            unseen += 1 + got.lost.len() - asked.len() - usize::from(found_none);
        }
        // Each attempt that nobody has seen went with a connection that was on its way out, and a
        // connection has one request at a time.
        let vanished = world.servers.iter().filter(|server| server.vanished(at));
        assert!(unseen <= vanished.count(), "an attempt is lost for nothing");
    }
    let mut reused = false;
    for server in &world.servers {
        for pair in server.asked.windows(2) {
            let (before, after) = (pair[0].1, pair[1].1);
            let late = rounds[before + 1..=after].iter().any(|round| round.late);
            assert!(!late, "a connection that was idle for too long");
            reused = true;
        }
    }
    if reused {
        marks.reached("used again");
    }
    if sound && !rounds.iter().any(|round| round.late) {
        // No more than were under way at once.
        let most = rounds.iter().map(|round| round.requests).max().unwrap_or(0);
        assert!(
            world.servers.len() <= most.min(LIMIT),
            "a connection that nobody needs"
        );
    }
    if world.servers.len() > 1 && rounds.iter().any(|round| round.late) {
        marks.reached("another after a while");
    }
}

fn seed(replays: bool, conducts: &[u8], answers: &[u8], rounds: &[u8]) -> Vec<u8> {
    Plan {
        replays,
        conducts: conducts.to_vec(),
        answers: answers.to_vec(),
        rounds: rounds.to_vec(),
    }
    .encode()
}

fn seeds() -> Vec<Seed> {
    const HOLDS: &[u8] = &[
        code(70, Cue::Take(7)),
        code(25, Cue::PutOff),
        code(45, Cue::Interrupted),
        code(100, Cue::Take(5)),
        code(200, Cue::Take(usize::MAX)),
        code(150, Cue::Take(7)),
    ];
    vec![
        Seed::new(
            "one after the other",
            seed(false, &[0, 8], HOLDS, &[0, 0, 0]),
            &["answer", "used again"],
        ),
        Seed::new(
            "several at once",
            seed(false, &[0, 8], HOLDS, &[2, 1, 2]),
            &["answer", "used again"],
        ),
        Seed::new(
            "too many at once",
            seed(false, &[0], &[], &[4, 0]),
            &["answer", "no place", "used again"],
        ),
        Seed::new(
            "idle for too long",
            seed(false, &[0], HOLDS, &[0, 0x82, 0]),
            &["answer", "another after a while", "used again"],
        ),
        Seed::new(
            "a server that says it closes",
            seed(false, &[3, 11], HOLDS, &[0, 1, 0]),
            &["answer"],
        ),
        Seed::new(
            "a server that closes",
            seed(false, &[4], &[], &[0, 0, 0]),
            &["answer"],
        ),
        Seed::new(
            "more than an answer",
            seed(false, &[5, 13], &[], &[0, 0, 0]),
            &["lost"],
        ),
        Seed::new(
            "a body that is cut short",
            seed(false, &[6, 0], HOLDS, &[0, 0]),
            &["answer", "lost"],
        ),
        Seed::new(
            "a request without an answer",
            seed(false, &[7, 0], HOLDS, &[0, 0, 0]),
            &["answer", "lost", "used again"],
        ),
        Seed::new(
            "a sent GET is repeated after a silent loss",
            seed(true, &[7, 0], HOLDS, &[0, 0, 0]),
            &["answer", "made again", "used again"],
        ),
        Seed::new(
            "a request that is made again",
            seed(true, &[2, 0], HOLDS, &[0, 0, 0]),
            &["answer", "made again", "used again"],
        ),
    ]
}

pub const TARGETS: &[Fuzzed] = &[Fuzzed {
    name: "http_pool",
    run: pool,
    words: &[],
    seeds,
    mutate: None,
}];
