//! What idle WebSocket connections cost over TCP on loopback, measured on
//! Linux from `/proc`: the server process's resident memory per connection,
//! its CPU time while nothing happens, and a broadcast to all of them. The
//! clients run in a process of their own, started by this one.

use crate::common::{Args, Outcome, Report, millis};
use crate::common::{Origin, Unit};
use crate::process::SpawnPeer as _;
use std::{
    error::Error,
    net::{Ipv4Addr, SocketAddr},
    process::Stdio,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use straumr_bench::figure::field;
use straumr_bench::procfs::{cpu_ticks as cpu, resident_kib as resident};

use straumr_ws::{AcceptPolicy, ConnectionOptions, Keepalive, PreparedMessage, tokio as ws};
use tokio::{
    net::{TcpListener, TcpSocket, TcpStream},
    sync::broadcast,
    task::JoinSet,
    time::sleep,
};

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

const PING: Duration = Duration::from_secs(30);
const TIMEOUT: Duration = Duration::from_secs(90);
const BROADCASTS: usize = 5;

/// Clients per loopback source address: ephemeral ports run out otherwise.
const PER_ADDRESS: usize = 10_000;

fn runtime(args: &mut Args) -> Result<(usize, tokio::runtime::Runtime)> {
    if !cfg!(target_os = "linux") {
        return Err("ws-idle requires Linux process counters in /proc".into());
    }
    let count = usize::try_from(args.u64("connections")?)?;
    args.finish()?;
    #[cfg(target_os = "linux")]
    preflight(count)?;
    Ok((count, crate::runtime::host().enable_all().build()?))
}
pub fn peer(args: &mut Args) -> Outcome {
    #[expect(
        clippy::print_stdout,
        reason = "report the worker count for the idle benchmark"
    )]
    fn client_run(args: &mut Args) -> Result<()> {
        let addr = args.string("address")?.parse()?;
        let (count, rt) = runtime(args)?;
        println!("workers={}", rt.metrics().num_workers());
        rt.block_on(async {
            tokio::time::timeout(
                PING * 2 + crate::process::Step::Reply.limit(),
                client(addr, count),
            )
            .await?
        })
    }
    client_run(args).map_err(|e| format!("ws-client: {}", straumr_proxy::WithCauses(&*e)).into())
}
pub fn run(
    args: &mut Args,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    let (count, rt) = runtime(args).map_err(|e| crate::common::Class::Unavailable.error(e))?;
    let workers = rt.metrics().num_workers();
    crate::runtime::observed(report, workers);
    report.measure(field::SERVER_WORKERS, workers);
    rt.block_on(server(count, report, setup)).map_err(|e| {
        match e.downcast::<crate::common::Failure>() {
            Ok(error) => *error,
            Err(e) => format!("ws-idle: {}", straumr_proxy::WithCauses(&*e)).into(),
        }
    })
}

async fn serve(
    stream: TcpStream,
    policy: Arc<AcceptPolicy>,
    mut updates: broadcast::Receiver<PreparedMessage>,
    open: Arc<AtomicUsize>,
) -> Result<()> {
    #[expect(clippy::disallowed_methods, reason = "every client has to stay")]
    stream.set_nodelay(true)?;
    let (mut ws, _) = ws::accept_with(stream, &policy).await?;
    // One round of traffic each, so that none of them is a fresh one.
    let hello = ws.recv().await.ok_or("closed")??;
    ws.send(hello).await?;
    let _ = open.fetch_add(1, Ordering::SeqCst);
    loop {
        tokio::select! {
            message = ws.recv() => match message {
                Some(Ok(_)) => {}
                Some(Err(error)) => return Err(error.into()),
                None => return Err("closed before teardown".into()),
            },
            update = updates.recv() => match update {
                Ok(update) => ws.send(&update).await?,
                Err(broadcast::error::RecvError::Closed) => return Ok(()),
                Err(error) => return Err(error.into()),
            },
        }
    }
}

async fn server(
    count: usize,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> Result<straumr_bench::window::Finished> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let mut child = crate::process::Role::WsClient
        .command()?
        .args(["--address", &addr.to_string()])
        .args(["--connections", &count.to_string()])
        .stdout(Stdio::piped())
        .stdin(Stdio::piped())
        .spawn_peer()?;
    // Pings, so that the timers are part of the measurement.
    let keepalive = Keepalive::new()
        .with_ping_interval(straumr_ws::NonZeroDuration::new(PING).unwrap())
        .with_idle_timeout(TIMEOUT);
    let policy = Arc::new(
        AcceptPolicy::new().with_connection(ConnectionOptions::new().with_keepalive(keepalive)),
    );
    let (send, _) = broadcast::channel(16);
    let open = Arc::new(AtomicUsize::new(0));
    let before = resident()?;
    let mut tasks = JoinSet::new();
    let started = Instant::now();
    for id in 0..count {
        let (stream, _) = loop {
            check_idle(started.elapsed())?;
            match tokio::time::timeout(Duration::from_secs(1), listener.accept()).await {
                Ok(result) => break result?,
                Err(_) => {
                    if let Some(status) = child.try_wait()? {
                        return Err(format!("client exited during setup with {status}").into());
                    }
                }
            }
        };
        let work = serve(
            stream,
            Arc::clone(&policy),
            send.subscribe(),
            Arc::clone(&open),
        );
        let _task = tasks.spawn(async move {
            work.await
                .map_err(|e| format!("server connection {id}: {e}"))
        });
    }
    while open.load(Ordering::SeqCst) < count {
        check_idle(started.elapsed())?;
        if let Some(result) = tasks.try_join_next() {
            result??;
            return Err("server ended during setup".into());
        }
        if let Some(status) = child.try_wait()? {
            return Err(format!("client exited during setup with {status}").into());
        }
        sleep(Duration::from_millis(10)).await;
    }
    report.measure(field::ASKED_CONNECTIONS, count);
    sleep(Duration::from_secs(1)).await;
    let idle = resident()?;
    report.measure(
        field::IDLE_BYTES_PER_CONNECTION,
        idle.saturating_sub(before) * 1024 / count,
    );
    let measuring = setup.open();
    let ticks = cpu()?;
    sleep(Duration::from_secs(10)).await;
    report.measure(field::IDLE_TICKS, cpu()?.saturating_sub(ticks));
    check_idle(started.elapsed())?;
    let ticks = cpu()?;
    sleep(PING).await;
    report.measure(field::KEEPALIVE_TICKS, cpu()?.saturating_sub(ticks));
    let measured = measuring.close();
    for sequence in 0..BROADCASTS {
        let update = PreparedMessage::new(&payload(sequence), &Default::default())?;
        if send.send(update)? != count {
            return Err("a connection closed before the broadcast".into());
        }
        sleep(Duration::from_secs(1)).await;
    }
    report.measure(
        field::BROADCAST_BYTES_PER_CONNECTION,
        resident()?.saturating_sub(before) * 1024 / count,
    );
    drop(send);
    while let Some(result) = tasks.join_next().await {
        result??;
    }
    drop(child.stdin.take());
    let samples = child.lines(|_| true)?.rest()?;
    child.finish()?;
    let [workers, timings @ ..] = samples.as_slice() else {
        return Err("missing client worker count".into());
    };
    let workers = workers
        .strip_prefix("workers=")
        .ok_or("missing client worker count")?
        .parse::<std::num::NonZeroUsize>()?;
    report.measure(field::CLIENT_WORKERS, workers.get());
    let mut broadcasts = 0;
    for sample in timings {
        let sample = sample
            .strip_prefix("broadcast_ms=")
            .ok_or("invalid broadcast record")?
            .parse::<f64>()?;
        if !sample.is_finite() || sample < 0.0 {
            return Err("invalid broadcast time".into());
        }
        broadcasts += 1;
        report.number(
            &format!("broadcast_{broadcasts}_ms"),
            Origin::Observed,
            Unit::Millis,
            sample,
        );
    }
    if broadcasts != BROADCASTS {
        return Err("missing broadcast timings".into());
    }
    let finished = measured.finish(report);
    Ok(finished)
}

// No keepalive can have been armed before the first accept. Reject even a
// possible overlap, including scheduler delays during the ten idle seconds.
fn check_idle(elapsed: Duration) -> Result<()> {
    if elapsed >= PING {
        return Err(crate::common::Class::Void
            .error("setup and idle sample reached the first ping deadline")
            .into());
    }
    Ok(())
}

fn payload(sequence: usize) -> String {
    format!(
        r#"{{"type":"entity","pad":"{sequence}{}"}}"#,
        "x".repeat(199)
    )
}

fn spans(arrivals: &[[Instant; BROADCASTS]]) -> [Duration; BROADCASTS] {
    std::array::from_fn(|i| {
        let times = arrivals.iter().map(|row| row[i]);
        times
            .clone()
            .max()
            .unwrap()
            .duration_since(times.min().unwrap())
    })
}

#[expect(
    clippy::print_stdout,
    reason = "report broadcast latency to the runner"
)]
async fn client(addr: SocketAddr, count: usize) -> Result<()> {
    let mut tasks = JoinSet::new();
    let expected = Arc::new(std::array::from_fn::<_, BROADCASTS, _>(payload));
    for i in 0..count {
        let socket = TcpSocket::new_v4()?;
        let source = Ipv4Addr::new(127, 0, 0, u8::try_from(1 + i / PER_ADDRESS)?);
        socket.bind(SocketAddr::from((source, 0)))?;
        let stream = socket.connect(addr).await?;
        #[expect(clippy::disallowed_methods, reason = "the run ends without its server")]
        stream.set_nodelay(true)?;
        let mut ws = ws::connect(
            stream,
            straumr_ws::Destination::new(&addr.to_string(), "/")?,
        )
        .await?;
        ws.send("hello").await?;
        let expected = Arc::clone(&expected);
        let _task = tasks.spawn(async move {
            let mut arrivals = [Instant::now(); BROADCASTS];
            for (sequence, text) in std::iter::once("hello")
                .chain(expected.iter().map(String::as_str))
                .enumerate()
            {
                loop {
                    let message = ws
                        .recv()
                        .await
                        .ok_or_else(|| format!("client {i} closed at batch {sequence}"))?
                        .map_err(|e| format!("client {i} batch {sequence}: {e}"))?;
                    let at = Instant::now();
                    if !message.is_data() {
                        continue;
                    }
                    if message.as_text() != Some(text) {
                        return Err(format!("client {i} unexpected batch {sequence}"));
                    }
                    if sequence != 0 {
                        arrivals[sequence - 1] = at;
                    }
                    break;
                }
            }
            Ok((arrivals, ws))
        });
    }
    let mut arrivals = Vec::with_capacity(count);
    let mut sockets = Vec::with_capacity(count);
    while let Some(result) = tasks.join_next().await {
        let (times, socket) = result??;
        arrivals.push(times);
        sockets.push(socket);
    }
    for span in spans(&arrivals) {
        println!("broadcast_ms={}", millis(span));
    }
    // Keep the sockets until the server has sampled resident memory.
    let _bytes = std::io::copy(&mut std::io::stdin(), &mut std::io::sink())?;
    Ok(())
}

#[test]
fn idle_arrivals_between_polls() {
    assert!(check_idle(PING).is_err());
    assert!(check_idle(PING - Duration::from_millis(1)).is_ok());
    let first = Instant::now();
    let gap = Duration::from_micros(35);
    assert_eq!(
        spans(&[[first + gap; BROADCASTS], [first; BROADCASTS]]),
        [gap; BROADCASTS]
    );
}

#[cfg(target_os = "linux")]
fn preflight(count: usize) -> Result<()> {
    use rustix::process::{Resource, getrlimit};
    let read = |name: &str| std::fs::read_to_string(format!("/proc/sys/net/ipv4/{name}"));
    let occupied = std::fs::read_dir("/proc/self/fd")?
        .collect::<std::io::Result<Vec<_>>>()?
        .len();
    let limit = getrlimit(Resource::Nofile).current.unwrap_or(u64::MAX);
    let sources = plan(
        count,
        limit.saturating_sub(occupied as u64),
        &read("ip_local_port_range")?,
        &read("ip_local_reserved_ports")?,
    )?;
    for index in 1..=sources {
        let source = Ipv4Addr::new(127, 0, 0, index);
        drop(
            std::net::TcpListener::bind((source, 0))
                .map_err(|e| format!("loopback {source}: {e}"))?,
        );
    }
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
fn plan(count: usize, available: u64, range: &str, reserved: &str) -> Result<u8> {
    // Leave space for the listening socket, control pipes and procfs reads.
    if available < count as u64 + 8 {
        return Err(
            format!("only {available} descriptors available for {count} connections").into(),
        );
    }
    let bounds = range
        .split_whitespace()
        .map(str::parse::<u16>)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let [first, last] = bounds.as_slice() else {
        return Err("invalid ephemeral range".into());
    };
    let mut ports = vec![false; 65536];
    for item in reserved.trim().split(',').filter(|s| !s.is_empty()) {
        let (start, end) = item.split_once('-').unwrap_or((item, item));
        let (start, end) = (start.parse::<u16>()?, end.parse::<u16>()?);
        if start > end {
            return Err("invalid reserved range".into());
        }
        ports[usize::from(start)..=usize::from(end)].fill(true);
    }
    let free = (*first..=*last).filter(|n| !ports[usize::from(*n)]).count();
    if free <= count.min(PER_ADDRESS) {
        return Err(
            format!("only {free} ephemeral ports per address including the listener").into(),
        );
    }
    Ok(count.div_ceil(PER_ADDRESS).try_into()?)
}

#[test]
fn idle_resources_cover_each_source() {
    assert!(plan(2, 9, "100 200", "").is_err());
    assert!(plan(2, 10, "100 104", "101-102,104").is_err());
    assert_eq!(plan(2, 10, "100 104", "101-102").unwrap(), 1);
    assert_eq!(plan(10001, 20000, "100 50000", "").unwrap(), 2);
    assert!(plan(2550001, u64::MAX, "100 50000", "").is_err());
}
