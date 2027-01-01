//! Many callers at once on several threads, which are parked and given up at any point. What the
//! connector and the callers do comes from a fixed stream of numbers. How the threads meet does not.
use super::*;
use straumr_test_base::random::Stream;
use straumr_test_wait::woken_within;

const CALLERS: u64 = 16;
const ROUNDS: usize = 40;

/// Dials that fail, and peers that only speak HTTP/1.1.
struct Peers {
    /// The most connections of the client at a time.
    most: usize,
    choices: std::sync::Mutex<Stream>,
    live: Arc<AtomicUsize>,
    peers: std::sync::Mutex<Vec<DuplexStream>>,
}
impl Connector for Peers {
    fn connect(&self, _: Target) -> Connect<'_> {
        let (steps, way) = {
            let mut choices = self.choices.lock().unwrap();
            (choices.index(6), choices.index(8))
        };
        Box::pin(async move {
            for _ in 0..steps {
                tokio::task::yield_now().await;
            }
            if way == 0 {
                return Err(crate::ConnectError::new(crate::ConnectReason::Other));
            }
            let before = self.live.fetch_add(1, SeqCst);
            assert!(before < self.most, "more sockets than there may be");
            let (io, peer) = tokio::io::duplex(4096);
            self.peers.lock().unwrap().push(peer);
            let live = Arc::clone(&self.live);
            let io = Io {
                inner: io.compat(),
                closes: Arc::default(),
                closing: Some(Box::new(move || {
                    live.fetch_sub(1, SeqCst);
                })),
            };
            let protocol = if way == 7 {
                HttpProtocol::Http1
            } else {
                HttpProtocol::Http2
            };
            Ok(Transport::origin(io, protocol))
        })
    }
}

async fn call(client: &Client, peers: &Peers, choices: &mut Stream) {
    // A server closes one of its connections, whoever is on it.
    let closes = choices.index(4) == 0;
    drop(closes.then(|| peers.peers.lock().unwrap().pop()));
    let host = ["a.test", "b.test"][choices.index(2)];
    let after = (choices.index(8) == 0).then(|| client.pool.lost());
    let mut caller = acquiring(client.clone(), host, after, Timeout::Off);
    let got = match choices.index(4) {
        // It is given up after so many polls.
        0 => {
            for _ in 0..choices.index(5) {
                if poll_once(&mut caller).await.is_some() {
                    break;
                }
                tokio::task::yield_now().await;
            }
            return;
        }
        // It is not polled for a while, which can be longer than an offer lasts.
        1 if choices.index(8) == 0 => match poll_once(&mut caller).await {
            None => {
                // real-time: a clock that stands still moves only while every thread is idle
                tokio::time::sleep(OFFER_TIME * 3 / 2).await;
                caller.await
            }
            Some(got) => got,
        },
        _ => caller.await,
    };
    match got {
        Ok((place, _)) => {
            for _ in 0..choices.index(5) {
                tokio::task::yield_now().await;
            }
            drop(place);
        }
        Err(error) => {
            let kind = error.kind();
            let expected = matches!(kind, ErrorKind::Connect | ErrorKind::PoolFull(_));
            assert!(expected, "{error:?}");
            // A thread that is never done would keep the tasks from running.
            tokio::task::yield_now().await;
        }
    }
}

/// Each caller is polled on a thread of its own, and one of those runs the tasks as well.
#[test]
fn a_crowd_leaves_nothing_behind() {
    for (streams, per_host, most) in [(2, 3, 5), (1, 2, 3), (1, 1, 1), (3, 1, 2)] {
        crowd(streams, per_host, most);
    }
}

fn crowd(streams: u32, per_host: usize, most: usize) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let live = Arc::<AtomicUsize>::default();
    let peers = Arc::new(Peers {
        most,
        choices: std::sync::Mutex::new(Stream::seeded(1)),
        live: Arc::clone(&live),
        peers: std::sync::Mutex::default(),
    });
    let mut cfg = Config {
        connector: straumr_base::Shared::new(Arc::<Peers>::clone(&peers)),
        protocol: ProtocolPolicy::Http2PriorKnowledgeOnHttp,
        max_connections_per_host: crate::ConnectionsPerHost::new(per_host).unwrap(),
        connect_timeout: Timeout::Off,
        ..Config::default()
    };
    cfg.limits.h2_streams(crate::StreamCount(streams)).unwrap();
    cfg.limits.connections = crate::ConnectionCount::new(most).unwrap();
    let client = Client::try_tokio(cfg).unwrap();
    std::thread::scope(|scope| {
        for seed in 0..CALLERS {
            let (client, peers, runtime) = (&client, &peers, &runtime);
            scope.spawn(move || {
                let mut choices = Stream::seeded(seed + 2);
                let calls = async {
                    for _ in 0..ROUNDS {
                        let ended = woken_within(patience(), call(client, peers, &mut choices));
                        ended.await.unwrap();
                    }
                };
                runtime.block_on(calls);
            });
        }
    });
    client.pool.assert_quiet();
    drop(client);
    drop(runtime);
    assert_eq!(live.load(SeqCst), 0, "a socket outlives its runtime");
}
