//! What idle WebSocket connections cost over TCP on loopback, measured on
//! Linux from `/proc`: the server process's resident memory per connection,
//! its CPU time while nothing happens, and a broadcast to all of them. The
//! clients run in a process of their own, started by this one.
//!
//! Each connection needs a descriptor in each process: raise the limit first.
//!
//! ```sh
//! ulimit -n 30000
//! brokkr run --features tokio connections 10000
//! ```

use std::{
    error::Error,
    fs,
    net::{Ipv4Addr, SocketAddr},
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use straumr_ws::{AcceptPolicy, Keepalive, PreparedMessage, tokio as ws};
use tokio::{
    net::{TcpListener, TcpSocket, TcpStream},
    sync::broadcast,
    time::sleep,
};

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

/// Clients per loopback source address: ephemeral ports run out otherwise.
const PER_ADDRESS: usize = 10_000;

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("client") => client(args[1].parse()?, args[2].parse()?).await,
        count => server(count.unwrap_or("10000").parse()?).await,
    }
}

/// Resident memory in KiB.
fn resident() -> Result<usize> {
    let status = fs::read_to_string("/proc/self/status")?;
    let line = status.lines().find(|l| l.starts_with("VmRSS:"));
    let value = line.and_then(|l| l.split_whitespace().nth(1));
    Ok(value.ok_or("no VmRSS")?.parse()?)
}

/// CPU time of this process in clock ticks (10 ms).
fn cpu() -> Result<u64> {
    let stat = fs::read_to_string("/proc/self/stat")?;
    let fields: Vec<&str> = stat
        .rsplit(')')
        .next()
        .ok_or("no stat")?
        .split_whitespace()
        .collect();
    Ok(fields[11].parse::<u64>()? + fields[12].parse::<u64>()?)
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

async fn server(count: usize) -> Result<()> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let mut child = Command::new(std::env::current_exe()?)
        .args(["client", &addr.to_string(), &count.to_string()])
        .stdin(Stdio::null())
        .spawn()?;
    // Pings, so that the timers are part of the measurement.
    let keepalive = Keepalive::new()
        .with_ping_interval(straumr_ws::NonZeroDuration::new(Duration::from_secs(30)).unwrap())
        .with_idle_timeout(Duration::from_secs(90));
    let policy = Arc::new(AcceptPolicy::new().with_keepalive(keepalive));
    let (send, _) = broadcast::channel(16);
    let open = Arc::new(AtomicUsize::new(0));
    let before = resident()?;
    let start = Instant::now();
    for _ in 0..count {
        let (stream, _) = listener.accept().await?;
        drop(tokio::spawn(serve(
            stream,
            Arc::clone(&policy),
            send.subscribe(),
            Arc::clone(&open),
        )));
    }
    while open.load(Ordering::SeqCst) < count {
        sleep(Duration::from_millis(10)).await;
    }
    println!("{count} connections open after {:?}", start.elapsed());
    sleep(Duration::from_secs(1)).await;
    let idle = resident()?;
    println!(
        "resident: {} KiB more than empty, {} bytes per connection",
        idle - before,
        (idle - before) * 1024 / count
    );
    let ticks = cpu()?;
    sleep(Duration::from_secs(10)).await;
    println!("CPU over 10 idle seconds: {} ms", (cpu()? - ticks) * 10);
    let ticks = cpu()?;
    sleep(Duration::from_secs(30)).await;
    println!(
        "CPU over 30 s with one keepalive Ping to each: {} ms",
        (cpu()? - ticks) * 10
    );
    let update = PreparedMessage::text(&format!(
        r#"{{"type":"entity","pad":"{}"}}"#,
        "x".repeat(200)
    ));
    for _ in 0..5 {
        let _ = send.send(update.clone())?;
        sleep(Duration::from_secs(1)).await;
    }
    println!(
        "resident after five broadcasts: {} bytes per connection",
        (resident()? - before) * 1024 / count
    );
    drop(send);
    let status = child.wait()?;
    println!("client: {status}");
    Ok(())
}

async fn client(addr: SocketAddr, count: usize) -> Result<()> {
    let received = Arc::new(AtomicUsize::new(0));
    let mut tasks = Vec::with_capacity(count);
    for i in 0..count {
        let socket = TcpSocket::new_v4()?;
        let source = Ipv4Addr::new(127, 0, 0, 1 + u8::try_from(i / PER_ADDRESS)?);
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
    loop {
        let now = received.load(Ordering::SeqCst);
        if now >= target {
            if target > count {
                let took = first.map(|t: Instant| t.elapsed());
                println!("client: broadcast received by {count} in {took:?}");
            }
            target += count;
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
