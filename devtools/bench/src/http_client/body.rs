//! `http-body`: transfers of one size, one after another, down or up, by
//! an application that reads or gives `--read` bytes at a time and can take
//! `--pause-us` for each of those pieces.
//!
//! `http-decode`: the download again, of one compressed file.

use super::content::Content;
use super::{Agent, Bench, Driver, Files, Wire, get};
use crate::common::{Args, Failure, Markers, Outcome, Phases, Report, read_fixture};
use std::io::Read;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::task::{Context, Poll};
use std::time::Duration;
use straumr_http::{Body, BufferedBytes, Method, Request};
use tokio::io::ReadBuf;

/// The largest transfer, below what the client allows a body by default.
const MOST: u64 = 1 << 30;

/// An application at work on a body.
#[derive(Clone)]
struct App {
    driver: Driver,
    agent: Agent,
    wire: Wire,
    url: String,
    content: Content,
    /// Bytes at a time, 0 for the calls that take a body whole.
    read: usize,
    pause: Duration,
    /// Whether a request with a body says how long that is.
    sized: bool,
    pieces: Arc<AtomicU64>,
}

impl App {
    async fn download(&self) -> Outcome {
        let answer = self.agent.send(get(&self.url)?).await;
        let mut answer = answer.map_err(|e| format!("send: {e}"))?;
        answer.check(self.wire)?;
        if self.read == 0 {
            let body = answer.bytes().await.map_err(|e| format!("body: {e}"))?;
            self.pieces.fetch_add(1, Relaxed);
            if body.len() as u64 != self.content.len() {
                return Err(format!("a body of {} bytes", body.len()));
            }
            return self.content.check(0, &body);
        }
        let mut buf = vec![0; self.read];
        let mut at = 0;
        let mut pieces = 0;
        loop {
            let read = answer.read(&mut buf).await;
            let n = read.map_err(|e| format!("body: {e}"))?;
            if n == 0 {
                break;
            }
            self.content.check(at, buf.get(..n).unwrap_or_default())?;
            at += n as u64;
            pieces += 1;
            if !self.pause.is_zero() {
                self.driver.sleep(self.pause).await;
            }
        }
        self.pieces.fetch_add(pieces, Relaxed);
        if at == self.content.len() {
            Ok(())
        } else {
            Err(format!("a body of {at} bytes"))
        }
    }

    async fn upload(&self) -> Outcome {
        let mut request =
            Request::new(Method::POST, &self.url).map_err(|e| format!("{}: {e}", self.url))?;
        let len = self.sized.then(|| self.content.len());
        let source = || Source {
            content: self.content.clone(),
            at: 0,
            read: self.read,
            pause: self.pause,
            sleep: None,
            pieces: Arc::clone(&self.pieces),
        };
        request.body = if self.read == 0 {
            let mut whole = Vec::new();
            let mut source = Source {
                read: usize::MAX,
                pause: Duration::ZERO,
                ..source()
            };
            source.read_to_end(&mut whole).map_err(|e| e.to_string())?;
            Body::bytes(whole)
        } else if self.driver == Driver::Blocking {
            Body::reader(source(), len)
        } else {
            Body::tokio(source(), len)
        };
        let answer = self.agent.send(request).await;
        let mut answer = answer.map_err(|e| format!("send: {e}"))?;
        answer.check(self.wire)?;
        answer.finish(&Content::pattern(2), &mut [0; 64]).await?;
        Ok(())
    }
}

/// The application's own reader of an upload.
struct Source {
    content: Content,
    at: u64,
    read: usize,
    pause: Duration,
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    pieces: Arc<AtomicU64>,
}

impl Source {
    fn next(&mut self, room: usize) -> &[u8] {
        let left = usize::try_from(self.content.len() - self.at).unwrap_or(usize::MAX);
        let piece = self.content.piece(self.at, room.min(self.read).min(left));
        self.at += piece.len() as u64;
        if !piece.is_empty() {
            self.pieces.fetch_add(1, Relaxed);
        }
        piece
    }
}

impl Read for Source {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if !self.pause.is_zero() {
            std::thread::sleep(self.pause);
        }
        let piece = self.next(buf.len());
        if let Some(to) = buf.get_mut(..piece.len()) {
            to.copy_from_slice(piece);
        }
        Ok(piece.len())
    }
}

impl tokio::io::AsyncRead for Source {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if !self.pause.is_zero() {
            let pause = self.pause;
            let sleep = self
                .sleep
                .get_or_insert_with(|| Box::pin(tokio::time::sleep(pause)));
            std::task::ready!(sleep.as_mut().poll(cx));
            self.sleep = None;
        }
        let room = buf.remaining();
        buf.put_slice(self.next(room));
        Poll::Ready(Ok(()))
    }
}

pub fn run(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let driver = Driver::parse(args)?;
    let wire = Wire::parse(args)?;
    let files = Files::parse(args)?;
    let up = args.choice("direction", &["down", "up"])? == "up";
    let size = args.u64("size")?;
    let total = args.u64("total")?;
    let read = args.u64("read")?;
    let pause = args.u64("pause-us")?;
    let sized = args.choice("length", &["known", "unknown"])? == "known";
    let window = args.u64("peer-window")?;
    args.finish()?;
    crate::network::own(report)?;
    if size == 0 || size > MOST || !total.is_multiple_of(size) || total == 0 {
        return Err(args.reject(format!(
            "--total {total} is no positive multiple of --size {size}, at most {MOST}"
        )));
    }
    if read == 0 && (pause > 0 || up && !sized) {
        return Err(
            args.reject("--read 0 hands the body over whole: no pause, and its length is known")
        );
    }
    if window == 0 {
        return Err(args.reject("--peer-window must be positive"));
    }
    let transfers = total / size;

    let mut phases = Phases::start(markers);
    let mut script = vec![("window", window.to_string()), ("unit", read.to_string())];
    script.push((if up { "upload" } else { "body" }, size.to_string()));
    if !up && !sized {
        script.push(("unsized", "yes".to_owned()));
    }
    let mut bench = Bench::start(driver, wire, &files, &script, false)?;
    let mut config = bench.config(&files)?;
    config.limits.buffered_body = BufferedBytes(size.max(config.limits.buffered_body.0));
    let app = App {
        driver,
        agent: bench.agent(config)?,
        wire,
        url: bench.url.clone(),
        content: Content::pattern(size),
        read: usize::try_from(read).map_err(|e| args.reject(format!("--read {read}: {e}")))?,
        pause: Duration::from_micros(pause),
        sized,
        pieces: Arc::default(),
    };
    let transfer = async |n: u64| {
        for _ in 0..n {
            if up {
                app.upload().await?;
            } else {
                app.download().await?;
            }
        }
        Ok::<(), Failure>(())
    };
    // As the window will be: a faster start would leave another HTTP/2 window
    // behind than the workload itself comes to.
    bench.engine.run(transfer(1))?;
    let before = bench.edge(0)?;
    let warmed = app.pieces.load(Relaxed);

    phases.open_window();
    bench.engine.run(transfer(transfers))?;
    let window_len = phases.close_window();

    let pieces = app.pieces.load(Relaxed) - warmed;
    let after = bench.edge(0)?;
    drop(app);
    bench.put(report);
    report.put("direction", if up { "up" } else { "down" });
    report.put("size", size);
    report.put("transfers", transfers);
    report.put("bytes", total);
    report.put("app_pieces", pieces);
    report.put("app_piece_bytes", total / pieces.max(1));
    let mib = total as f64 / f64::from(1 << 20);
    report.put(
        "mib_per_s",
        format!("{:.1}", mib / window_len.as_secs_f64()),
    );
    let (mut opened, mut closed) = (before.snapshot.get("stream_window"), 0);
    if wire.h2 {
        closed = after.snapshot.get("stream_window");
    } else {
        opened = 0;
    }
    let writes = after.tally.writes - before.tally.writes;
    let span = bench.span(before, after, report)?;
    span.put(
        report,
        &[
            "accepted",
            "requests",
            "received",
            "sent",
            "data_in",
            "data_out",
            "data_out_small",
            "updates_stream",
            "updates_connection",
            "updates_unit",
            "settings",
            "pings",
        ],
    );
    // What the client let its peer send on a stream, at both edges.
    report.put("client_window_first", opened);
    report.put("client_window_last", closed);
    report.put("update_bytes_median_below", span.median("update"));
    report.put("data_bytes_median_below", span.median("data"));
    let updates = span.get("updates_stream") + span.get("updates_connection");
    let per_mib = |n: u64| format!("{:.3}", n as f64 / mib);
    report.put("updates_per_mib", per_mib(updates));
    report.put("writes_per_mib", per_mib(writes));
    let frames = span.get(if up { "data_in" } else { "data_out" });
    report.put("data_frames_per_mib", per_mib(frames));
    bench.finish()?;
    phases.finish(report);
    Ok(())
}

pub fn decode(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let driver = Driver::parse(args)?;
    let wire = Wire::parse(args)?;
    let files = Files::parse(args)?;
    let coding = args.choice("coding", &["identity", "gzip", "br", "zstd"])?;
    let encoded = args.path("encoded")?;
    let plain = args.path("plain")?;
    let read = super::count(args, "read", 1 << 20)?;
    let requests = args.u64("requests")?;
    args.finish()?;
    crate::network::own(report)?;
    if requests == 0 {
        return Err(args.reject("--requests must be positive"));
    }

    let mut phases = Phases::start(markers);
    let mut script = vec![("file", encoded.display().to_string())];
    if coding != "identity" {
        script.push(("coding", coding.clone()));
    }
    let mut bench = Bench::start(driver, wire, &files, &script, false)?;
    let mut config = bench.config(&files)?;
    config.decode = true;
    let content = Content::file(&plain)?;
    let app = App {
        driver,
        agent: bench.agent(config)?,
        wire,
        url: bench.url.clone(),
        content: content.clone(),
        read,
        pause: Duration::ZERO,
        sized: true,
        pieces: Arc::default(),
    };
    // Once in full. In the window the ends of every piece have to do.
    let whole = bench.engine.run(async {
        let answer = app.agent.send(get(&app.url)?).await;
        let answer = answer.map_err(|e| format!("send: {e}"))?;
        let left = answer.response().headers.get("content-encoding").is_some();
        let body = answer.bytes().await.map_err(|e| format!("body: {e}"))?;
        Ok::<_, Failure>((left, body))
    })?;
    if whole.0 || whole.1 != read_fixture(&plain)? {
        return Err("the decoded body is not the plain file".to_owned());
    }
    let transfer = async |n: u64| {
        for _ in 0..n {
            app.download().await?;
        }
        Ok::<(), Failure>(())
    };
    bench.engine.run(transfer(10))?;
    let before = bench.edge(0)?;

    phases.open_window();
    bench.engine.run(transfer(requests))?;
    let window = phases.close_window();

    let after = bench.edge(0)?;
    drop(app);
    bench.put(report);
    report.put("coding", coding);
    report.put("requests", requests);
    report.put("decoded_bytes", content.len());
    let span = bench.span(before, after, report)?;
    span.put(report, &["accepted", "requests", "sent"]);
    report.put("encoded_bytes", span.get("sent") / requests);
    let mib = content.len() as f64 * requests as f64 / f64::from(1 << 20);
    report.put(
        "decoded_mib_per_s",
        format!("{:.1}", mib / window.as_secs_f64()),
    );
    bench.finish()?;
    phases.finish(report);
    Ok(())
}
