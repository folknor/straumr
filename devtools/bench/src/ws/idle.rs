//! What idle WebSocket connections cost over TCP on loopback, measured on
//! Linux from `/proc`: the server process's resident memory per connection,
//! its CPU time while nothing happens, and a broadcast to all of them. The
//! clients run in a process of their own, started by this one.

use crate::common::{Args, Markers, Outcome, Phases, Report, millis};
use crate::process::SpawnPeer as _;
use std::{
    error::Error,
    net::{Ipv4Addr, SocketAddr},
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use straumr_bench::procfs::{cpu_ticks as cpu, resident_kib as resident};

use straumr_ws::{AcceptPolicy, Keepalive, PreparedMessage, tokio as ws};
use tokio::{
    net::{TcpListener, TcpSocket, TcpStream},
    sync::broadcast,
    time::sleep,
};

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

/// Clients per loopback source address: ephemeral ports run out otherwise.
const PER_ADDRESS: usize = 10_000;

pub fn run(name: &str, args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    measure(name, args, report, markers).map_err(|e| e.to_string())
}

fn measure(name: &str, args: &mut Args, report: &mut Report, markers: &Markers) -> Result<()> {
    if !cfg!(target_os = "linux") {
        return Err("ws-idle requires Linux process counters in /proc".into());
    }
    let count = usize::try_from(args.u64("connections")?)?;
    if !(1..=PER_ADDRESS * usize::from(u8::MAX)).contains(&count) {
        return Err("connections outside the loopback address range".into());
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    #[cfg(target_os = "linux")]
    preflight(count)?;
    let workers = runtime.metrics().num_workers();
    if name == "ws-client" {
        println!("workers={workers}");
        let addr = args.string("address")?.parse()?;
        runtime.block_on(client(addr, count))
    } else {
        report.put("server_workers", workers);
        runtime.block_on(server(count, report, markers))
    }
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
                _ => return Ok(()),
            },
            update = updates.recv() => ws.send_prepared(&update?).await?,
        }
    }
}

async fn server(count: usize, report: &mut Report, markers: &Markers) -> Result<()> {
    let mut phases = Phases::start(markers);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let mut child = Command::new(std::env::current_exe()?)
        .args(["ws-client", "--address", &addr.to_string()])
        .args(["--connections", &count.to_string()])
        .stdout(Stdio::piped())
        .stdin(Stdio::null())
        .spawn_peer()?;
    // Pings, so that the timers are part of the measurement.
    let keepalive = Keepalive::new()
        .with_ping_interval(straumr_ws::NonZeroDuration::new(Duration::from_secs(30)).unwrap())
        .with_idle_timeout(Duration::from_secs(90));
    let policy = Arc::new(AcceptPolicy::new().with_keepalive(keepalive));
    let (send, _) = broadcast::channel(16);
    let open = Arc::new(AtomicUsize::new(0));
    let before = resident()?;
    for _ in 0..count {
        let (stream, _) = loop {
            match tokio::time::timeout(Duration::from_secs(1), listener.accept()).await {
                Ok(result) => break result?,
                Err(_) => {
                    if let Some(status) = child.try_wait()? {
                        return Err(format!("client exited during setup with {status}").into());
                    }
                }
            }
        };
        drop(tokio::spawn(serve(
            stream,
            Arc::clone(&policy),
            send.subscribe(),
            Arc::clone(&open),
        )));
    }
    while open.load(Ordering::SeqCst) < count {
        if let Some(status) = child.try_wait()? {
            return Err(format!("client exited during setup with {status}").into());
        }
        sleep(Duration::from_millis(10)).await;
    }
    report.put("connections", count);
    sleep(Duration::from_secs(1)).await;
    let idle = resident()?;
    report.put(
        "idle_bytes_per_connection",
        idle.saturating_sub(before) * 1024 / count,
    );
    phases.open_window();
    let ticks = cpu()?;
    sleep(Duration::from_secs(10)).await;
    report.put("idle_ticks", cpu()?.saturating_sub(ticks));
    let ticks = cpu()?;
    sleep(Duration::from_secs(30)).await;
    report.put("keepalive_ticks", cpu()?.saturating_sub(ticks));
    let _ = phases.close_window();
    let update = PreparedMessage::text(&format!(
        r#"{{"type":"entity","pad":"{}"}}"#,
        "x".repeat(200)
    ));
    for _ in 0..5 {
        if send.send(update.clone())? != count {
            return Err("a connection closed before the broadcast".into());
        }
        sleep(Duration::from_secs(1)).await;
    }
    report.put(
        "broadcast_bytes_per_connection",
        resident()?.saturating_sub(before) * 1024 / count,
    );
    drop(send);
    let samples = child.lines(|_| true)?.rest()?;
    child.finish()?;
    let [workers, timings @ ..] = samples.as_slice() else {
        return Err("missing client worker count".into());
    };
    let workers = workers
        .strip_prefix("workers=")
        .ok_or("missing client worker count")?
        .parse::<std::num::NonZeroUsize>()?;
    report.put("client_workers", workers);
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
        report.put(&format!("broadcast_{broadcasts}_ms"), sample);
    }
    if broadcasts != 5 {
        return Err("missing broadcast timings".into());
    }
    phases.finish(report);
    Ok(())
}

async fn client(addr: SocketAddr, count: usize) -> Result<()> {
    let received = Arc::new(AtomicUsize::new(0));
    let mut tasks = Vec::with_capacity(count);
    for i in 0..count {
        let socket = TcpSocket::new_v4()?;
        let source = Ipv4Addr::new(127, 0, 0, u8::try_from(1 + i / PER_ADDRESS)?);
        socket.bind(SocketAddr::from((source, 0)))?;
        let stream = socket.connect(addr).await?;
        #[expect(clippy::disallowed_methods, reason = "the run ends without its server")]
        stream.set_nodelay(true)?;
        let mut ws = ws::connect(stream, &addr.to_string(), "/").await?;
        ws.send("hello").await?;
        let received = Arc::clone(&received);
        tasks.push(tokio::spawn(async move {
            while let Some(Ok(message)) = ws.recv().await {
                if message.is_data() {
                    let _ = received.fetch_add(1, Ordering::SeqCst);
                }
            }
        }));
    }
    // The echoes, then each broadcast: from the first arrival to the last.
    let mut target = count;
    let mut first = None;
    let mut deadline = Instant::now() + Duration::from_secs(90);
    loop {
        if Instant::now() >= deadline {
            return Err(format!("timed out waiting for {target} messages").into());
        }
        let now = received.load(Ordering::SeqCst);
        if now >= target {
            if target > count {
                let took = first.map(|t: Instant| t.elapsed());
                println!("broadcast_ms={}", millis(took.unwrap_or_default()));
            }
            target += count;
            deadline = Instant::now() + Duration::from_secs(90);
            first = None;
            if target > 6 * count {
                return Ok(());
            }
        } else if now > target - count && first.is_none() {
            first = Some(Instant::now());
        }
        sleep(Duration::from_micros(200)).await;
    }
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
fn peer_idle_resources_cover_each_source() {
    assert!(plan(2, 9, "100 200", "").is_err());
    assert!(plan(2, 10, "100 104", "101-102,104").is_err());
    assert_eq!(plan(2, 10, "100 104", "101-102").unwrap(), 1);
    assert_eq!(plan(10001, 20000, "100 50000", "").unwrap(), 2);
    assert!(plan(2550001, u64::MAX, "100 50000", "").is_err());
}
